package sdk_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cyberspacesec/gxx/sdk"
)

type exchangeLog struct {
	mu   sync.Mutex
	list []sdk.Exchange
}

func (l *exchangeLog) observe(ex sdk.Exchange) {
	l.mu.Lock()
	l.list = append(l.list, ex)
	l.mu.Unlock()
}

func (l *exchangeLog) find(match func(sdk.Exchange) bool) []sdk.Exchange {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []sdk.Exchange
	for _, ex := range l.list {
		if match(ex) {
			out = append(out, ex)
		}
	}
	return out
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// 大响应、分块与压缩响应：ResponseBody 是前 MaxBody 字节，BodyBytes 与 BodySHA256
// 覆盖引擎实际读取的完整正文；正文超过引擎读取上限时只覆盖读到的部分并标记截断。
func TestObserverBodyTruncationAndDigest(t *testing.T) {
	large := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, _ = gz.Write(large)
	_ = gz.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large":
			_, _ = w.Write(large)
		case "/chunked":
			flusher := w.(http.Flusher)
			for i := 0; i < len(large); i += 4096 {
				_, _ = w.Write(large[i : i+4096])
				flusher.Flush()
			}
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(compressed.Bytes())
		default:
			_, _ = w.Write([]byte("<html>index</html>"))
		}
	}))
	defer server.Close()
	rules := map[string]string{}
	for _, path := range []string{"/large", "/chunked", "/gzip"} {
		id := "body" + strings.ReplaceAll(path, "/", "-")
		rules[id] = subRuleRule(id, path, `response.status == 200`, "")
	}
	for _, limit := range []int64{0, 10000} {
		var opts []sdk.Option
		if limit > 0 {
			opts = append(opts, sdk.WithBodyLimit(limit))
		}
		e := newRuleEngine(t, rules, opts...)
		var log exchangeLog
		if _, err := e.ScanWith(context.Background(), server.URL, sdk.ScanObserver(log.observe, sdk.ExchangeLimits{MaxBody: 1024})); err != nil {
			t.Fatal(err)
		}
		read := large
		if limit > 0 {
			read = large[:limit]
		}
		for _, path := range []string{"/large", "/chunked", "/gzip"} {
			found := log.find(func(ex sdk.Exchange) bool { return strings.HasSuffix(ex.URL, path) && !ex.Cached })
			if len(found) != 1 {
				t.Fatalf("%s: 记录数 %d", path, len(found))
			}
			ex := found[0]
			if ex.BodyBytes != int64(len(read)) || ex.BodySHA256 != digest(read) || !bytes.Equal(ex.ResponseBody, read[:1024]) || !ex.BodyTruncated || ex.StatusCode != 200 || ex.Kind != sdk.RequestHTTP {
				t.Fatalf("limit=%d %s: bytes=%d sha=%s body=%d truncated=%v", limit, path, ex.BodyBytes, ex.BodySHA256, len(ex.ResponseBody), ex.BodyTruncated)
			}
		}
		index := log.find(func(ex sdk.Exchange) bool {
			return ex.RuleID == "" && !ex.Cached && strings.HasSuffix(ex.URL, server.URL[7:])
		})
		if len(index) != 1 || index[0].BodyTruncated || string(index[0].ResponseBody) != "<html>index</html>" || len(index[0].ResponseHeaderOrder) == 0 {
			t.Fatalf("入口记录: %+v", index)
		}
	}
}

// 序号按回调顺序单调递增；规则复用入口响应时回调 Cached 记录，标注所属规则。
func TestObserverSequenceAndCached(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>page</html>")) }))
	defer server.Close()
	e := newRuleEngine(t, map[string]string{"a": exprRule("a", `response.status == 200`), "b": exprRule("b", `response.body.bcontains(b"page")`)})
	var log exchangeLog
	if _, err := e.ScanWith(context.Background(), server.URL, sdk.ScanObserver(log.observe, sdk.ExchangeLimits{})); err != nil {
		t.Fatal(err)
	}
	for i, ex := range log.list {
		if ex.Sequence != i+1 {
			t.Fatalf("第 %d 条的序号为 %d", i+1, ex.Sequence)
		}
	}
	network := log.find(func(ex sdk.Exchange) bool { return !ex.Cached && ex.Kind == sdk.RequestHTTP })
	cached := log.find(func(ex sdk.Exchange) bool { return ex.Cached })
	if len(network) != 1 || len(cached) != 2 {
		t.Fatalf("network=%d cached=%d", len(network), len(cached))
	}
	for _, ex := range cached {
		if (ex.RuleID != "a" && ex.RuleID != "b") || ex.SubRule != "r0" || ex.BodySHA256 != network[0].BodySHA256 || ex.StatusCode != 200 {
			t.Fatalf("缓存记录: %+v", ex)
		}
	}
	// 记录上限之外不再回调。
	var limited exchangeLog
	if _, err := e.ScanWith(context.Background(), server.URL, sdk.ScanObserver(limited.observe, sdk.ExchangeLimits{MaxExchanges: 2})); err != nil {
		t.Fatal(err)
	}
	if len(limited.list) != 2 {
		t.Fatalf("上限 2，实际 %d", len(limited.list))
	}
}

// 并发扫描各自回调自己的交换，互不串扰。
func TestObserverConcurrentScansAreIsolated(t *testing.T) {
	servers := make([]*httptest.Server, 4)
	for i := range servers {
		body := []byte("<html>site" + string(rune('A'+i)) + "</html>")
		servers[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
		defer servers[i].Close()
	}
	e := newRuleEngine(t, map[string]string{"a": exprRule("a", `response.status == 200`)})
	logs := make([]exchangeLog, len(servers))
	var wg sync.WaitGroup
	for round := 0; round < 5; round++ {
		for i := range servers {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, err := e.ScanWith(context.Background(), servers[i].URL, sdk.ScanObserver(logs[i].observe, sdk.ExchangeLimits{})); err != nil {
					t.Error(err)
				}
			}(i)
		}
	}
	wg.Wait()
	for i := range servers {
		if len(logs[i].list) == 0 {
			t.Fatalf("扫描 %d 没有记录", i)
		}
		for _, ex := range logs[i].list {
			if !strings.HasPrefix(ex.URL, servers[i].URL) {
				t.Fatalf("扫描 %d 收到了其他扫描的记录: %s", i, ex.URL)
			}
		}
	}
}

// 请求正文：HTTP 请求（含 307 跳转保留的正文）、原始报文与 TCP 数据都记录发出的内容，
// 超过 MaxBody 时截断，MaxBody 为负数时不复制；没有正文的请求不标记截断。
func TestObserverRecordsRequestBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect307" {
			http.Redirect(w, r, "/echo", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	listener := bannerServer(t, "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	rule := func(id, request, expression string) string {
		return "id: " + id + "\ninfo:\n  name: " + id + "\nrules:\n  r0:\n    request:\n" + request + "    expression: " + expression + "\nexpression: r0()\n"
	}
	rules := map[string]string{
		"post-body":     rule("post-body", "      method: POST\n      path: /echo\n      body: \"user=admin&pass=x\"\n", "response.status == 200"),
		"post-redirect": rule("post-redirect", "      method: POST\n      path: /redirect307\n      follow_redirects: true\n      body: \"keep=1\"\n", "response.status == 200"),
		"raw-body":      rule("raw-body", "      raw: |\n        POST /raw HTTP/1.1\n        Host: {{Hostname}}\n        Content-Type: text/plain\n\n        raw-payload\n", "response.status == 200"),
		"tcp-data":      rule("tcp-data", "      type: tcp\n      host: \"127.0.0.1:"+port+"\"\n      data: \"68656c6c6f\"\n      data-type: hex\n", "response.raw.bcontains(b\"SSH-\")"),
		"get-page":      rule("get-page", "      method: GET\n      path: /page\n", "response.status == 200"),
	}
	e := newRuleEngine(t, rules)
	scan := func(limits sdk.ExchangeLimits) *exchangeLog {
		t.Helper()
		var log exchangeLog
		result, err := e.ScanWith(context.Background(), server.URL, sdk.ScanObserver(log.observe, limits))
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Matches) != len(rules) {
			t.Fatalf("命中 %v，应当全部命中", resultIDs(result))
		}
		return &log
	}
	one := func(log *exchangeLog, match func(sdk.Exchange) bool) sdk.Exchange {
		t.Helper()
		found := log.find(func(ex sdk.Exchange) bool { return !ex.Cached && match(ex) })
		if len(found) != 1 {
			t.Fatalf("应当恰好一条记录，实际 %d", len(found))
		}
		return found[0]
	}
	byRule := func(id string) func(sdk.Exchange) bool {
		return func(ex sdk.Exchange) bool { return ex.RuleID == id }
	}

	log := scan(sdk.ExchangeLimits{})
	for id, want := range map[string]string{"post-body": "user=admin&pass=x", "tcp-data": "hello"} {
		if ex := one(log, byRule(id)); string(ex.RequestBody) != want || ex.RequestBodyTruncated {
			t.Fatalf("%s: body=%q truncated=%v", id, ex.RequestBody, ex.RequestBodyTruncated)
		}
	}
	if ex := one(log, byRule("raw-body")); ex.Kind != sdk.RequestRaw || !strings.HasPrefix(string(ex.RequestBody), "raw-payload") || ex.RequestBodyTruncated {
		t.Fatalf("raw-body: kind=%s body=%q truncated=%v", ex.Kind, ex.RequestBody, ex.RequestBodyTruncated)
	}
	redirected := log.find(func(ex sdk.Exchange) bool { return ex.RuleID == "post-redirect" && !ex.Cached })
	if len(redirected) != 2 || redirected[0].Redirect || !redirected[1].Redirect || !strings.HasSuffix(redirected[1].URL, "/echo") {
		t.Fatalf("307 跳转记录: %+v", redirected)
	}
	for _, ex := range redirected {
		if string(ex.RequestBody) != "keep=1" || ex.Method != http.MethodPost {
			t.Fatalf("307 跳转应保留 POST 正文: %s %s %q", ex.Method, ex.URL, ex.RequestBody)
		}
	}
	if ex := one(log, byRule("get-page")); ex.RequestBody != nil || ex.RequestBodyTruncated {
		t.Fatalf("GET 请求不应有正文: %q %v", ex.RequestBody, ex.RequestBodyTruncated)
	}

	short := scan(sdk.ExchangeLimits{MaxBody: 4})
	for id, want := range map[string]string{"post-body": "user", "tcp-data": "hell"} {
		if ex := one(short, byRule(id)); string(ex.RequestBody) != want || !ex.RequestBodyTruncated {
			t.Fatalf("MaxBody=4 %s: body=%q truncated=%v", id, ex.RequestBody, ex.RequestBodyTruncated)
		}
	}
	none := scan(sdk.ExchangeLimits{MaxBody: -1})
	for _, id := range []string{"post-body", "raw-body", "tcp-data"} {
		if ex := one(none, byRule(id)); ex.RequestBody != nil || !ex.RequestBodyTruncated {
			t.Fatalf("MaxBody=-1 %s: body=%q truncated=%v", id, ex.RequestBody, ex.RequestBodyTruncated)
		}
	}
	if ex := one(none, byRule("get-page")); ex.RequestBodyTruncated {
		t.Fatal("没有正文的请求不应标记截断")
	}
}

// 一次扫描的入口、规则请求与图标请求（图标在其他主机上）用同一个桌面浏览器 User-Agent。
func TestScanSharesUserAgent(t *testing.T) {
	var mu sync.Mutex
	agents := make(map[string]string)
	record := func(r *http.Request) {
		mu.Lock()
		agents[r.Host+r.URL.Path] = r.Header.Get("User-Agent")
		mu.Unlock()
	}
	icons := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte("icon bytes"))
	}))
	defer icons.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if r.URL.Path == "/api" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = w.Write([]byte(`<html><head><link rel="icon" href="` + icons.URL + `/favicon.ico"></head></html>`))
	}))
	defer server.Close()
	rule := "id: ua\ninfo:\n  name: ua\nrules:\n" +
		"  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.icon_hash != \"0\"\n" +
		"  r1:\n    request:\n      method: GET\n      path: /api\n    expression: response.body.bcontains(b\"ok\")\n" +
		"expression: r0() && r1()\n"
	e := newRuleEngine(t, map[string]string{"ua": rule})
	result, err := e.Scan(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(resultIDs(result)) != 1 {
		t.Fatalf("规则应命中: %v", resultIDs(result))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(agents) < 3 {
		t.Fatalf("入口、规则与图标请求都应发出: %v", agents)
	}
	var ua string
	for path, got := range agents {
		if ua == "" {
			ua = got
		}
		if got != ua || got == "" || strings.Contains(got, "Mobile") {
			t.Fatalf("%s 的 User-Agent 与其他请求不同或不是桌面浏览器: %v", path, agents)
		}
	}
}

// 规则使用的记录带有 response 中由引擎计算的字段，与规则看到的值相同；入口的原始记录在构造
// 规则响应之前生成，没有这些字段，规则复用入口页时另有 Cached 记录。
func TestExchangeResponseFields(t *testing.T) {
	icons := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte("icon bytes"))
	}))
	defer icons.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = w.Write([]byte(`<html><head><link rel="icon" href="` + icons.URL + `/favicon.ico"></head></html>`))
	}))
	defer server.Close()
	page, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL, FollowRedirects: true}, sdk.RequestOptions{})
	if err != nil || page.IconHash == "" {
		t.Fatalf("%v %+v", err, page)
	}
	rule := "id: fields\ninfo:\n  name: fields\nrules:\n" +
		"  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.icon_hash == \"" + page.IconHash + "\"\n" +
		"  r1:\n    request:\n      method: GET\n      path: /api\n    expression: response.icon_hash == \"\"\n" +
		"expression: r0() && r1()\n"
	e := newRuleEngine(t, map[string]string{"fields": rule})
	var log exchangeLog
	debug, err := e.DebugRule(context.Background(), server.URL, "fields", sdk.ScanObserver(log.observe, sdk.ExchangeLimits{}))
	if err != nil || debug.Match == nil {
		t.Fatalf("规则应命中: %v %+v", err, debug)
	}
	want := map[string]string{"r0": page.IconHash, "r1": ""}
	for _, ex := range log.list {
		switch {
		case ex.Kind == sdk.RequestIcon:
		case ex.SubRule == "":
			if ex.ResponseFields != nil {
				t.Fatalf("入口的原始记录: %+v", ex.ResponseFields)
			}
		default:
			if ex.ResponseFields == nil || ex.ResponseFields.IconHash != want[ex.SubRule] {
				t.Fatalf("%s 的记录: %+v", ex.SubRule, ex.ResponseFields)
			}
			delete(want, ex.SubRule)
		}
	}
	if len(want) != 0 {
		t.Fatalf("缺少子规则的记录: %v", want)
	}
}

// 每条记录带有服务器发送的状态行与响应头原文：保留非标准原因短语、名称大小写、重复的行与 net/http
// 处理后移走的行；复用入口响应的记录与原始记录相同，没有得到响应时为空，超过 MaxHeader 时只留完整的行。
func TestExchangeResponseHead(t *testing.T) {
	var body bytes.Buffer
	zipped := gzip.NewWriter(&body)
	_, _ = zipped.Write([]byte("page"))
	_ = zipped.Close()
	page := "HTTP/1.0 200 Fine\r\nserver: demo\r\nContent-Encoding: gzip\r\nSet-Cookie: a=1\r\nX-Empty:\r\nSet-Cookie: b=2\r\nContent-Length: " + strconv.Itoa(body.Len()) + "\r\nConnection: close"
	raw := "HTTP/1.1 403 Blocked By Gateway\r\nContent-Length: 4\r\nx-node: 7"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				switch request.URL.Path {
				case "/drop":
				case "/raw":
					_, _ = io.WriteString(conn, raw+"\r\n\r\npage")
				default:
					_, _ = io.WriteString(conn, page+"\r\n\r\n"+body.String())
				}
			}()
		}
	}()
	target := "http://" + listener.Addr().String()
	rule := "id: head\ninfo:\n  name: head\nrules:\n" +
		"  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.body == b\"page\"\n" +
		"  r1:\n    request:\n      raw: |\n        GET /raw HTTP/1.1\n        Host: {{Hostname}}\n\n    expression: response.status == 403\n" +
		"  r2:\n    request:\n      method: GET\n      path: /drop\n    expression: response.status == 200\n" +
		"expression: r0() && r1() && r2()\n"
	e := newRuleEngine(t, map[string]string{"head": rule})
	type line struct{ proto, status, head string }
	for limit, want := range map[int]map[string]line{
		0: {"": {"HTTP/1.0", "200 Fine", page}, "r0": {"HTTP/1.0", "200 Fine", page}, "r1": {"HTTP/1.1", "403 Blocked By Gateway", raw}, "r2": {}},
		40: {"": {"HTTP/1.0", "200 Fine", "HTTP/1.0 200 Fine\r\nserver: demo"}, "r0": {"HTTP/1.0", "200 Fine", "HTTP/1.0 200 Fine\r\nserver: demo"},
			"r1": {"HTTP/1.1", "403 Blocked By Gateway", "HTTP/1.1 403 Blocked By Gateway"}, "r2": {}},
	} {
		var log exchangeLog
		if _, err := e.DebugRule(context.Background(), target, "head", sdk.ScanObserver(log.observe, sdk.ExchangeLimits{MaxHeader: limit})); err != nil {
			t.Fatal(err)
		}
		seen := make(map[string]bool, len(want))
		for _, ex := range log.list {
			if ex.Kind == sdk.RequestIcon {
				continue
			}
			if got := (line{ex.Proto, ex.Status, ex.ResponseHead}); got != want[ex.SubRule] {
				t.Fatalf("上限 %d，%q 的响应头原文 %+v，期望 %+v", limit, ex.SubRule, got, want[ex.SubRule])
			}
			seen[ex.SubRule] = true
		}
		for name := range want {
			if !seen[name] {
				t.Fatalf("缺少 %q 的记录: %+v", name, log.list)
			}
		}
	}
	for path, want := range map[string]string{"/": page, "/raw": raw} {
		out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: target + path}, sdk.RequestOptions{})
		if err != nil || out.Head != want {
			t.Fatalf("%s: %v %q", path, err, out.Head)
		}
	}
}
