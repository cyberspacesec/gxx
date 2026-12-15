package sdk_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cyberspacesec/gxx/sdk"
)

func requestServer(t *testing.T, tls bool) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/page", http.StatusFound)
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10})
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "%s %s %s", r.Method, r.Header.Get("X-A"), body)
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		default:
			// Windows 的单调时钟精度约 15.6 ms，本机请求可能测得 0 耗时；页面稍慢于一个时钟周期。
			time.Sleep(20 * time.Millisecond)
			w.Header().Set("Server", "nginx/1.25.3")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>欢迎页</title></head><body>hi</body></html>`))
		}
	})
	var server *httptest.Server
	if tls {
		server = httptest.NewTLSServer(handler)
	} else {
		server = httptest.NewServer(handler)
	}
	t.Cleanup(server.Close)
	return server
}

// GET 页面与扫描入口相同：跟随跳转得到最终页面，提取标题、Server 与图标哈希；交换记录的第一条是发出的请求。
func TestSendRequestURLMode(t *testing.T) {
	server := requestServer(t, false)
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/start", Header: map[string]string{"X-Test": "1"}, FollowRedirects: true}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if out.StatusCode != 200 || out.Status != "200 OK" || !strings.HasSuffix(out.URL, "/page") || out.Title != "欢迎页" || out.Server == nil || out.Server.OriginalServer != "nginx/1.25.3" || out.IconHash == "" {
		t.Fatalf("%+v", out)
	}
	if out.IconURL != server.URL+"/favicon.ico" {
		t.Fatalf("IconURL = %q, want %q", out.IconURL, server.URL+"/favicon.ico")
	}
	if len(out.Redirects) != 1 || out.Redirects[0].Type != "http" || out.Redirects[0].Status != http.StatusFound || !out.Redirects[0].Followed || out.Redirects[0].To != server.URL+"/page" {
		t.Fatalf("跳转链: %+v", out.Redirects)
	}
	if !strings.Contains(string(out.Body), "<title>欢迎页</title>") || out.BodyTruncated || len(out.HeaderOrder) == 0 || out.Latency <= 0 {
		t.Fatalf("正文与响应头: %+v", out)
	}
	if len(out.Exchanges) < 3 {
		t.Fatalf("交换记录: %+v", out.Exchanges)
	}
	first := out.Exchanges[0]
	if first.Method != http.MethodGet || !strings.HasSuffix(first.URL, "/start") || first.RequestHeader.Get("X-Test") != "1" || first.StatusCode != http.StatusFound {
		t.Fatalf("第一条应是发出的请求: %+v", first)
	}
	if icon := out.Exchanges[len(out.Exchanges)-1]; icon.Kind != sdk.RequestIcon {
		t.Fatalf("最后一条应是图标请求: %+v", icon)
	}
	// 发出的请求、跳转与图标请求用同一个桌面浏览器 User-Agent。
	ua := first.RequestHeader.Get("User-Agent")
	if ua == "" || strings.Contains(ua, "Mobile") {
		t.Fatalf("User-Agent 应是桌面浏览器: %q", ua)
	}
	for _, ex := range out.Exchanges {
		if got := ex.RequestHeader.Get("User-Agent"); got != ua {
			t.Fatalf("%s %s 的 User-Agent %q 与入口请求的 %q 不同", ex.Method, ex.URL, got, ua)
		}
	}
	// 自定义请求头中的 User-Agent 优先，图标请求也用它。
	custom, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/start", Header: map[string]string{"User-Agent": "rule-agent"}, FollowRedirects: true}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, ex := range custom.Exchanges {
		if got := ex.RequestHeader.Get("User-Agent"); got != "rule-agent" {
			t.Fatalf("%s %s 的 User-Agent: %q", ex.Method, ex.URL, got)
		}
	}
	// 不跟随跳转：只取第一个响应（30x 不计算图标）。
	single, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/start"}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil || single.StatusCode != http.StatusFound || !strings.HasSuffix(single.URL, "/start") || single.IconHash != "" || len(single.Redirects) != 0 || len(single.Exchanges) != 1 {
		t.Fatalf("不跟随跳转: %v %+v", err, single)
	}
	// 没有可用的图标时为空，而不是 CEL 中表示没有图标的 "0"。
	noIcon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>x</title></head></html>`))
	}))
	defer noIcon.Close()
	plain, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: noIcon.URL}, sdk.RequestOptions{})
	if err != nil || plain.IconHash != "" {
		t.Fatalf("没有图标: %q %v", plain.IconHash, err)
	}
}

// 其他方法或带请求体时与 HTTP 规则请求相同：只跟随 30x；图标只为根路径 GET 的 HTML 响应计算。
func TestSendRequestRuleRequest(t *testing.T) {
	server := requestServer(t, false)
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/start", Method: "post", Header: map[string]string{"X-Test": "1"}, Body: "q=1", FollowRedirects: true}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if out.StatusCode != 200 || !strings.HasSuffix(out.URL, "/page") || out.Title != "欢迎页" || out.IconHash != "" || len(out.Redirects) != 0 || out.Latency <= 0 {
		t.Fatalf("%+v", out)
	}
	first := out.Exchanges[0]
	if first.Method != http.MethodPost || !strings.HasSuffix(first.URL, "/start") || string(first.RequestBody) != "q=1" || first.RequestHeader.Get("X-Test") != "1" || first.StatusCode != http.StatusFound {
		t.Fatalf("第一条应是发出的请求: %+v", first)
	}
	for _, ex := range out.Exchanges {
		if ex.Kind == sdk.RequestIcon {
			t.Fatalf("规则请求不是根路径 GET，不应请求图标: %+v", ex)
		}
	}
}

// 请求测试与扫描看到同一个页面：只对 IE 执行的脚本跳转不跟随；无条件的脚本跳转跟随。
// 图标只为跳转链的最后一页计算：跳转壳上的 response.icon_hash 为空，不请求跳转壳声明的图标；
// 不跟随时取到的跳转壳与 follow_redirects: false 的规则看到的一样没有图标。
func TestSendRequestMatchesScan(t *testing.T) {
	var iconMu sync.Mutex
	iconHits := map[string]int{}
	iconServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iconMu.Lock()
		iconHits[r.URL.Path]++
		iconMu.Unlock()
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte("icon:" + r.URL.Path))
	}))
	defer iconServer.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/ie":
			fmt.Fprintf(w, `<html><head><title>邮箱</title><link rel="icon" href="%s/mail.ico"></head><body><script>if (isIE || isIE11) { window.location.href = 'browser.html' }</script></body></html>`, iconServer.URL)
		case "/browser.html":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":"404"}`))
		case "/shell":
			fmt.Fprintf(w, `<html><head><title>跳转中</title><link rel="icon" href="%s/shell.ico"></head><body><script>window.location.href = '/login'</script></body></html>`, iconServer.URL)
		case "/login":
			fmt.Fprintf(w, `<html><head><title>登录</title><link rel="icon" href="%s/login.ico"></head><body>login</body></html>`, iconServer.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	send := func(path string, follow bool) *sdk.HTTPResponse {
		t.Helper()
		out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: site.URL + path, FollowRedirects: follow}, sdk.RequestOptions{Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	ie := send("/ie", true)
	if !strings.HasSuffix(ie.URL, "/ie") || ie.Title != "邮箱" || ie.IconHash == "" || len(ie.Redirects) != 0 {
		t.Fatalf("只对 IE 的跳转不应跟随: %+v", ie)
	}
	shell, login := send("/shell", false), send("/shell", true)
	if !strings.HasSuffix(shell.URL, "/shell") || shell.Title != "跳转中" || shell.IconHash != "" {
		t.Fatalf("不跟随时是跳转壳本身，扫描会继续跳转，不计算图标: %+v", shell)
	}
	if !strings.HasSuffix(login.URL, "/login") || login.Title != "登录" || login.IconHash == "" ||
		len(login.Redirects) != 1 || login.Redirects[0].Type != "javascript" || !login.Redirects[0].Followed {
		t.Fatalf("跟随时是脚本跳转后的页面: %+v", login)
	}
	if direct := send("/login", false); direct.IconHash != login.IconHash {
		t.Fatalf("不跟随、页面也不再跳转时它就是最后一页，应计算图标: %+v", direct)
	}

	// 规则看到的 response.icon_hash 与请求测试显示的相同。
	rule := func(id, follow, expr string) string {
		return "id: " + id + "\ninfo:\n  name: " + id + "\n  author: test\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n" + follow + "    expression: " + expr + "\nexpression: r0()\n"
	}
	rules := map[string]string{
		"ie":          rule("ie", "", `response.icon_hash == "`+ie.IconHash+`"`),
		"login":       rule("login", "", `response.icon_hash == "`+login.IconHash+`" && response.body.bcontains(b"login")`),
		"shell":       rule("shell", "", `response.icon_hash == "" && response.body.bcontains(b"跳转中")`),
		"shell-first": rule("shell-first", "      follow_redirects: false\n", `response.icon_hash == "" && response.body.bcontains(b"跳转中")`),
	}
	e := newRuleEngine(t, rules)
	for target, want := range map[string][]string{"/ie": {"ie"}, "/shell": {"login", "shell", "shell-first"}} {
		result, err := e.Scan(context.Background(), site.URL+target)
		if err != nil {
			t.Fatal(err)
		}
		got := resultIDs(result)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: 命中 %v，应为 %v", target, got, want)
		}
	}
	iconMu.Lock()
	defer iconMu.Unlock()
	if iconHits["/shell.ico"] != 0 || iconHits["/login.ico"] == 0 {
		t.Fatalf("只应请求最后一页的图标: %v", iconHits)
	}
}

// 首页用 meta refresh 跳到登录页、两页都没有声明图标时，只为最后一页请求默认的 /favicon.ico
// （失败时按设计再试一次），跳转前的首页不请求；根路径规则在跳转后的页面上照样命中。
func TestEntryIconOnlyForLastPage(t *testing.T) {
	var mu sync.Mutex
	favicon := 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><meta http-equiv="refresh" content="0;url=/ymail/cgi/index.cgi"></head></html>`))
		case "/ymail/cgi/index.cgi":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>YMail</title><script src="/ymail/default/js/menu.js"></script></head></html>`))
		case "/favicon.ico":
			mu.Lock()
			favicon++
			mu.Unlock()
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	e := newRuleEngine(t, map[string]string{"ymail": "id: ymail\ninfo:\n  name: ymail\n  author: test\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n" +
		"    expression: response.body.bcontains(b\"/ymail/default/js/\") && response.icon_hash == \"0\"\nexpression: r0()\n"})
	result, err := e.Scan(context.Background(), site.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got := resultIDs(result); !slices.Equal(got, []string{"ymail"}) {
		t.Fatalf("命中 %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if favicon != 2 {
		t.Fatalf("/favicon.ico 请求了 %d 次，应只为最后一页请求 2 次", favicon)
	}
}

// 图标哈希与 FOFA 相同：1,880 字节的图标（除以 57 余 56，Base64 最后一行恰好 76 个字符）
// 按 FOFA 的 icon_hash 写的规则能命中，请求测试显示同一个值。期望值由 Python 对同样的字节计算：
// data[i] = byte(i*31+7)、前 8 字节换成 PNG 签名，mmh3.hash(base64.encodebytes(data))。
func TestIconHashMatchesFOFAEndToEnd(t *testing.T) {
	icon := make([]byte, 1880)
	for i := range icon {
		icon[i] = byte(i*31 + 7)
	}
	copy(icon, "\x89PNG\r\n\x1a\n")
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/i.png" {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><link rel="icon" href="/i.png"></head><body>fofa</body></html>`))
	}))
	defer site.Close()
	const want = "-287647055"
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: site.URL, FollowRedirects: true}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil || out.IconHash != want {
		t.Fatalf("请求测试的图标哈希应与 FOFA 相同: %v %q", err, out.IconHash)
	}
	e := newRuleEngine(t, map[string]string{"fofa-icon": "id: fofa-icon\ninfo:\n  name: fofa-icon\n  author: test\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.icon_hash == \"" + want + "\"\nexpression: r0()\n"})
	result, err := e.Scan(context.Background(), site.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got := resultIDs(result); !slices.Equal(got, []string{"fofa-icon"}) {
		t.Fatalf("按 FOFA 图标哈希写的规则应命中: %v", got)
	}
}

// Raw 模式与 raw 规则相同：报文发往 URL 的主机，自定义请求头覆盖同名的头。
func TestSendRequestRawMode(t *testing.T) {
	server := requestServer(t, false)
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL, Raw: "POST /echo HTTP/1.1\nHost: ignored\nX-A: 1\n\nbody", Header: map[string]string{"x-a": "2"}}, sdk.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Body) != "POST 2 body" || out.Exchanges[0].Kind != sdk.RequestRaw || string(out.Exchanges[0].RequestBody) != "body" {
		t.Fatalf("%q %+v", out.Body, out.Exchanges)
	}
}

// Raw 报文前的空行与缩进、没有换行的单行报文都能发送；无法解析的报文返回 ErrInvalidRequest。
func TestSendRequestRawNormalization(t *testing.T) {
	server := requestServer(t, false)
	for _, raw := range []string{"\n\n  GET /echo HTTP/1.1\nX-A: 1\n\n", "GET /echo HTTP/1.1"} {
		out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL, Raw: raw}, sdk.RequestOptions{})
		if err != nil || !strings.HasPrefix(string(out.Body), "GET ") {
			t.Fatalf("%q: %v %+v", raw, err, out)
		}
	}
	for _, raw := range []string{"   ", "not-a-request\n"} {
		if _, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL, Raw: raw}, sdk.RequestOptions{}); !errors.Is(err, sdk.ErrInvalidRequest) {
			t.Fatalf("%q: %v", raw, err)
		}
	}
}

// HTTPS 返回证书与 TLS 信息；正文按 BodyLimit 截断。
func TestSendRequestTLSAndBodyLimit(t *testing.T) {
	server := requestServer(t, true)
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/large"}, sdk.RequestOptions{InsecureSkipVerify: true, BodyLimit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Certs) == 0 || out.TLS == nil || out.TLS.Version == "" || len(out.Body) != 10 || !out.BodyTruncated || out.IconHash != "" {
		t.Fatalf("%+v", out)
	}
	if _, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/large"}, sdk.RequestOptions{}); err == nil {
		t.Fatal("默认校验证书，自签名证书应失败")
	}
}

func TestSendRequestErrors(t *testing.T) {
	if _, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: " "}, sdk.RequestOptions{}); !errors.Is(err, sdk.ErrEmptyTarget) {
		t.Fatalf("空地址: %v", err)
	}
	for _, target := range []string{"ftp://example.com", "example.com", "http://"} {
		if _, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: target}, sdk.RequestOptions{}); !errors.Is(err, sdk.ErrInvalidRequest) {
			t.Fatalf("%s: %v", target, err)
		}
	}
	server := requestServer(t, false)
	deny := sdk.NetworkPolicy{CheckTarget: func(context.Context, sdk.TargetRequest) error { return errors.New("blocked") }}
	_, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{NetworkPolicy: deny})
	var denied *sdk.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("应被网络策略拒绝: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sdk.SendRequest(ctx, sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消: %v", err)
	}
}

// GET 页面带有与扫描结果相同的图标证据、技术栈与两种备案号；IconEvidenceData 控制保留的图标原始字节。
func TestSendRequestPageDetails(t *testing.T) {
	icon := []byte{0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 'g', 'x', 'x'}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(icon)
			return
		}
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>备案页</title></head><body>京ICP备12345678号-1 京公网安备 11010502012345号</body></html>`))
	}))
	defer server.Close()
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL, FollowRedirects: true}, sdk.RequestOptions{Timeout: 3 * time.Second, IconEvidenceData: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if out.ICP != "京ICP备12345678号-1" || out.Gongan != "京公网安备11010502012345号" || out.TechStack == nil || !slices.ContainsFunc(out.TechStack.WebServers, func(name string) bool { return strings.HasPrefix(name, "Nginx") }) {
		t.Fatalf("备案号与技术栈: icp=%q gongan=%q tech=%+v", out.ICP, out.Gongan, out.TechStack)
	}
	if out.Icon == nil || out.Icon.MMH3 != out.IconHash || out.Icon.URL != server.URL+"/favicon.ico" || out.Icon.Bytes != int64(len(icon)) || string(out.Icon.Data) != string(icon) || out.Icon.SHA256 == "" {
		t.Fatalf("图标证据: %+v", out.Icon)
	}
	// 不保留原始字节时只有摘要。
	plain, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil || plain.Icon == nil || plain.Icon.Data != nil || plain.Icon.MMH3 != out.IconHash {
		t.Fatalf("%v %+v", err, plain.Icon)
	}
	if _, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{IconEvidenceData: -1}); !errors.Is(err, sdk.ErrInvalidRequest) {
		t.Fatalf("负数上限: %v", err)
	}
}
