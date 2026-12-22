package sdk_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspacesec/gxx/sdk"
)

// closedAddress 返回一个刚关闭的本机端口。
func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("无法监听本机端口: %v", err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

const targetTCPRule = "id: target-tcp\ninfo:\n  name: target-tcp\nrules:\n  r0:\n    request:\n      type: tcp\n      data: ping\n    expression: response.raw.bcontains(b\"pong\")\nexpression: r0()\n"

// 内置库含 TCP 规则：连不上的目标仍要返回连接错误，不能变成没有命中的成功结果；
// 直接连接目标本身的 TCP 规则也不再重复等待一次连接失败。
func TestUnreachableTargetReturnsEntryError(t *testing.T) {
	var dials atomic.Int64
	e, err := sdk.NewEngine(context.Background(), sdk.WithTimeout(2*time.Second), sdk.WithNetworkPolicy(sdk.NetworkPolicy{
		CheckTarget: func(context.Context, sdk.TargetRequest) error { dials.Add(1); return nil },
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, target := range []string{"http://" + closedAddress(t), closedAddress(t)} {
		dials.Store(0)
		var report sdk.EvaluationReport
		result, err := e.ScanWith(context.Background(), target, sdk.ScanEvaluationReport(&report))
		if result != nil || !errors.Is(err, sdk.ErrScanFailed) || !strings.Contains(err.Error(), "refused") {
			t.Fatalf("%s 应返回连接错误: result=%+v err=%v", target, result, err)
		}
		if n := dials.Load(); n != 1 {
			t.Fatalf("%s 只应尝试连接一次，实际 %d 次", target, n)
		}
		if report.Complete || len(report.Rules) != e.FingerCount() {
			t.Fatalf("每条规则都应记录为未执行: complete=%v rules=%d", report.Complete, len(report.Rules))
		}
	}
}

// 能连上但不是 HTTP 服务：TCP 规则照常执行，命中时返回结果，都没有命中时返回入口请求的错误。
func TestNonHTTPServiceRunsTCPRules(t *testing.T) {
	http := "id: page\ninfo:\n  name: page\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 200\nexpression: r0()\n"
	e := newRuleEngine(t, map[string]string{"http": http, "tcp": targetTCPRule}, sdk.WithTimeout(2*time.Second))
	result, err := e.Scan(context.Background(), replayServer(t, nil, []byte("pong")))
	if err != nil || len(result.Matches) != 1 || result.Matches[0].Info.ID != "target-tcp" {
		t.Fatalf("应命中 TCP 规则: %+v %v", result, err)
	}
	result, err = e.Scan(context.Background(), replayServer(t, nil, []byte("other")))
	if result != nil || !errors.Is(err, sdk.ErrScanFailed) {
		t.Fatalf("没有规则命中时应返回入口请求的错误: %+v %v", result, err)
	}
}

// 规则自己写了连接地址时，入口端口关闭不影响它。
func TestUnreachableTargetStillRunsRulesWithOwnHost(t *testing.T) {
	service := replayServer(t, nil, []byte("pong"))
	http := "id: page\ninfo:\n  name: page\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 200\nexpression: r0()\n"
	other := strings.NewReplacer("target-tcp", "other-tcp", "type: tcp", "type: tcp\n      host: "+service).Replace(targetTCPRule)
	e := newRuleEngine(t, map[string]string{"http": http, "tcp": targetTCPRule, "other": other}, sdk.WithTimeout(2*time.Second))
	result, err := e.Scan(context.Background(), closedAddress(t))
	if err != nil || len(result.Matches) != 1 || result.Matches[0].Info.ID != "other-tcp" {
		t.Fatalf("自带连接地址的 TCP 规则应照常执行: %+v %v", result, err)
	}
}

// 网络策略拒绝 HTTP 时目标未必不可达，允许的 TCP 规则照常执行。
func TestDeniedEntryStillRunsAllowedTCPRules(t *testing.T) {
	http := "id: page\ninfo:\n  name: page\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 200\nexpression: r0()\n"
	e := newRuleEngine(t, map[string]string{"http": http, "tcp": targetTCPRule}, sdk.WithTimeout(2*time.Second), sdk.WithNetworkPolicy(sdk.NetworkPolicy{
		CheckTarget: func(_ context.Context, r sdk.TargetRequest) error {
			if r.Kind != sdk.RequestTCP {
				return errors.New("只允许 TCP")
			}
			return nil
		},
	}))
	result, err := e.Scan(context.Background(), replayServer(t, nil, []byte("pong")))
	if err != nil || len(result.Matches) != 1 {
		t.Fatalf("应执行允许的 TCP 规则: %+v %v", result, err)
	}
}

// probeCounter 统计扫描中按用途区分的连接次数，以及 TCP 规则的标识。
type probeCounter struct {
	mu    sync.Mutex
	kinds map[sdk.RequestKind]int
	rules []string
}

func (c *probeCounter) policy() sdk.NetworkPolicy {
	return sdk.NetworkPolicy{CheckTarget: func(_ context.Context, r sdk.TargetRequest) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.kinds == nil {
			c.kinds = map[sdk.RequestKind]int{}
		}
		c.kinds[r.Kind]++
		if r.Kind == sdk.RequestTCP {
			c.rules = append(c.rules, r.RuleID)
		}
		return nil
	}}
}

// take 返回并清零本次统计。
func (c *probeCounter) take() (map[sdk.RequestKind]int, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kinds, rules := c.kinds, c.rules
	c.kinds, c.rules = nil, nil
	slices.Sort(rules)
	return kinds, rules
}

// 内置库的 TCP 规则只连接可能是对应服务的目标：HTTP 服务不再连接；最先发来的数据表明协议时
// 只执行该协议的规则；无法判断时全部执行，相同的探测只发一次。
func TestBuiltinTCPProbesFollowService(t *testing.T) {
	counter := &probeCounter{}
	e, err := sdk.NewEngine(context.Background(), sdk.WithTimeout(3*time.Second), sdk.WithNetworkPolicy(counter.policy()))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<title>ordinary</title>") }))
	defer web.Close()
	var report sdk.EvaluationReport
	if _, err := e.ScanWith(context.Background(), web.URL, sdk.ScanEvaluationReport(&report)); err != nil {
		t.Fatal(err)
	}
	if kinds, rules := counter.take(); kinds[sdk.RequestTCP] != 0 {
		t.Fatalf("HTTP 服务不应再收到 TCP 探测: %v", rules)
	}
	if !report.Complete || len(report.Rules) != e.FingerCount() {
		t.Fatalf("不需要执行的规则结论确定，报告应完整: complete=%v rules=%d/%d", report.Complete, len(report.Rules), e.FingerCount())
	}

	for _, test := range []struct {
		name   string
		banner string
		probes int
		rules  []string // 可能发出探测的规则
	}{
		{"ssh", "SSH-2.0-OpenSSH_9.6\r\n", 1, []string{"cowrie", "kippo"}}, // 两条规则的探测相同
		{"220", "220 ready\r\n", 2, []string{"dionaea-ftp", "mailoney"}},
		{"redis", "-ERR unknown command 'GET'\r\n", 1, []string{"redishoneypot"}},
		{"imap", "* OK IMAP4rev1 ready\r\n", 0, nil},
		{"unknown", "\x00\x01\x02\x03", 7, []string{"adbhoney", "cowrie", "dionaea-ftp", "dionaea-smb", "gaspot", "kippo", "mailoney", "redishoneypot"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			address := replayServer(t, []byte(test.banner), []byte("bye"))
			// 已写协议的目标只尝试一次明文 HTTP，未写协议的目标先做一次 TLS 握手，两者都能取得首段数据。
			for _, target := range []string{"http://" + address, address} {
				var report sdk.EvaluationReport
				if _, err := e.ScanWith(context.Background(), target, sdk.ScanEvaluationReport(&report)); !errors.Is(err, sdk.ErrScanFailed) {
					t.Fatalf("%s 没有规则命中时应返回入口请求的错误: %v", target, err)
				}
				kinds, rules := counter.take()
				if kinds[sdk.RequestTCP] != test.probes {
					t.Fatalf("%s 期望 %d 次 TCP 探测，实际 %v", target, test.probes, rules)
				}
				for _, rule := range rules {
					if !slices.Contains(test.rules, rule) {
						t.Fatalf("%s 不应执行规则 %s", target, rule)
					}
				}
				if len(report.Rules) != e.FingerCount() {
					t.Fatalf("%s 每条规则都应有记录: %d/%d", target, len(report.Rules), e.FingerCount())
				}
			}
		})
	}
}

// 调试单条规则时按要求执行，不因为目标是 HTTP 服务而省略。
func TestDebugRuleStillProbesHTTPTarget(t *testing.T) {
	counter := &probeCounter{}
	e, err := sdk.NewEngine(context.Background(), sdk.WithTimeout(3*time.Second), sdk.WithNetworkPolicy(counter.policy()))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer web.Close()
	debug, err := e.DebugRule(context.Background(), web.URL, "cowrie")
	if err != nil || len(debug.SubRules) != 1 || len(debug.SubRules[0].Exchanges) != 1 {
		t.Fatalf("应执行指定的规则并返回交换记录: %+v %v", debug, err)
	}
	if kinds, _ := counter.take(); kinds[sdk.RequestTCP] != 1 {
		t.Fatalf("应连接目标一次: %v", kinds)
	}
}

// 不同规则的相同探测共用一次应答；同一条规则重复相同的探测时每次都发送。自定义规则库的
// TCP 规则不因目标是 HTTP 服务而省略。
func TestSameProbeIsSentOnce(t *testing.T) {
	var accepted atomic.Int64
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("无法监听本机端口: %v", err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			n := accepted.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buffer := make([]byte, 64)
				if _, err := conn.Read(buffer); err == nil {
					fmt.Fprintf(conn, "pong %d;", n)
				}
			}()
		}
	}()
	service := listener.Addr().String()
	rule := func(id, rules, expression string) string {
		return "id: " + id + "\ninfo:\n  name: " + id + "\n  services:\n    - protocol: demo\n      transport: tcp\n      ports: [1]\nrules:\n" + rules + "expression: " + expression + "\n"
	}
	sub := func(key, data string) string {
		return "  " + key + ":\n    request:\n      type: tcp\n      host: " + service + "\n      data: " + data + "\n    expression: response.raw.bcontains(b\"pong\")\n"
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer web.Close()
	page := "id: page\ninfo:\n  name: page\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 200\nexpression: r0()\n"
	scan := func(rules map[string]string, want int64) []string {
		t.Helper()
		accepted.Store(0)
		result, err := newRuleEngine(t, rules).Scan(context.Background(), web.URL)
		if err != nil {
			t.Fatal(err)
		}
		if got := accepted.Load(); got != want {
			t.Fatalf("期望连接 %d 次，实际 %d 次", want, got)
		}
		return resultIDs(result)
	}
	if ids := scan(map[string]string{"page": page, "a": rule("a", sub("r0", "ping"), "r0()"), "b": rule("b", sub("r0", "ping"), "r0()"), "c": rule("c", sub("r0", "other"), "r0()")}, 2); !slices.Equal(ids, []string{"a", "b", "c", "page"}) {
		t.Fatalf("共用应答的规则都应命中: %v", ids)
	}
	scan(map[string]string{"page": page, "twice": rule("twice", sub("r0", "ping")+sub("r1", "ping"), "r0() && r1()")}, 2)
}

// 总表达式必须成立的子规则没有成立时，不再发送其余子规则的请求。
func TestRequiredSubRuleStopsRequests(t *testing.T) {
	var extra atomic.Int64
	status := http.StatusOK
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			extra.Add(1)
			fmt.Fprint(w, "admin")
			return
		}
		w.WriteHeader(status)
	}))
	defer web.Close()
	rule := func(expression string) map[string]string {
		return map[string]string{"r": "id: r\ninfo:\n  name: r\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 404\n  r1:\n    request:\n      method: GET\n      path: /admin\n    expression: response.body.bcontains(b\"admin\")\nexpression: '" + expression + "'\n"}
	}
	for _, test := range []struct {
		expression string
		status     int
		requests   int64
		matched    bool
	}{
		{"r0() && r1()", 200, 0, false},
		{"r0() && r1()", 404, 1, true},
		{"r0() || r1()", 200, 1, true},
		{"!r0() && r1()", 200, 1, true},
	} {
		extra.Store(0)
		status = test.status
		result, err := newRuleEngine(t, rule(test.expression)).Scan(context.Background(), web.URL)
		if err != nil {
			t.Fatal(err)
		}
		if extra.Load() != test.requests || (len(result.Matches) == 1) != test.matched {
			t.Fatalf("%s（%d）：请求 %d 次，命中 %v", test.expression, test.status, extra.Load(), len(result.Matches) == 1)
		}
	}
}

// 带请求头的规则自己请求根路径：表达式没有用到 icon_hash 时不为这个响应下载图标，用到时照常下载。
func TestHeaderRuleFetchesIconOnlyWhenUsed(t *testing.T) {
	icon := []byte("\x89PNG\r\n\x1a\nheader-rule-icon")
	for _, uses := range []bool{false, true} {
		t.Run(fmt.Sprintf("uses_%v", uses), func(t *testing.T) {
			var icons atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/favicon.ico" {
					if r.Header.Get("X-Probe") != "" {
						icons.Add(1)
					}
					w.Header().Set("Content-Type", "image/png")
					_, _ = w.Write(icon)
					return
				}
				_, _ = fmt.Fprint(w, "<html><head><title>page</title></head></html>")
			}))
			defer server.Close()
			expression := `response.status == 200`
			if uses {
				expression = `response.icon_hash == "` + sdk.IconHash(icon) + `"`
			}
			rule := "id: probe\ninfo:\n  name: probe\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n      headers:\n        X-Probe: \"1\"\n    expression: '" + expression + "'\nexpression: r0()\n"
			result, err := newRuleEngine(t, map[string]string{"probe": rule}).Scan(context.Background(), server.URL)
			if err != nil || len(result.Matches) != 1 {
				t.Fatalf("规则应命中: %+v %v", result, err)
			}
			if got := icons.Load(); got > 0 != uses {
				t.Fatalf("用到图标=%v，规则请求下载图标 %d 次", uses, got)
			}
		})
	}
}
