package sdk_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

// URL 模式：跟随跳转得到最终页面，提取标题、Server 与图标哈希；交换记录的第一条是发出的请求。
func TestSendRequestURLMode(t *testing.T) {
	server := requestServer(t, false)
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL + "/start", Method: "post", Header: map[string]string{"X-Test": "1"}, Body: "q=1", FollowRedirects: true}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if out.StatusCode != 200 || out.Status != "200 OK" || !strings.HasSuffix(out.URL, "/page") || out.Title != "欢迎页" || out.Server == nil || out.Server.OriginalServer != "nginx/1.25.3" || out.IconHash == "" {
		t.Fatalf("%+v", out)
	}
	if out.IconURL != server.URL+"/favicon.ico" {
		t.Fatalf("IconURL = %q, want %q", out.IconURL, server.URL+"/favicon.ico")
	}
	if !strings.Contains(string(out.Body), "<title>欢迎页</title>") || out.BodyTruncated || len(out.HeaderOrder) == 0 || out.Latency <= 0 {
		t.Fatalf("正文与响应头: %+v", out)
	}
	if len(out.Exchanges) < 3 {
		t.Fatalf("交换记录: %+v", out.Exchanges)
	}
	first := out.Exchanges[0]
	if first.Method != http.MethodPost || !strings.HasSuffix(first.URL, "/start") || string(first.RequestBody) != "q=1" || first.RequestHeader.Get("X-Test") != "1" || first.StatusCode != http.StatusFound {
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
