package sdk_test

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// orderedHeaderServer 对每个请求返回同一个响应：响应头不按字母顺序，Set-Cookie 出现两次。
func orderedHeaderServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-B: 2\r\nSet-Cookie: a=1\r\nX-A: 1\r\nSet-Cookie: b=2\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"))
			}()
		}
	}()
	return "http://" + listener.Addr().String()
}

// Raw 报文与普通 HTTP 请求得到的 response 构造方式相同：多值头以 ", " 连接，raw_header 按服务器
// 发送的顺序逐行写出，raw 是 raw_header、空行与正文，url 是实际请求的地址；request.headers 的键为小写。
func TestRawAndHTTPBuildSameVariables(t *testing.T) {
	target := orderedHeaderServer(t)
	response := `response.status == 200 && response.headers["set-cookie"] == "a=1, b=2" && ` +
		`response.raw_header.bcontains(b"HTTP/1.1 200 OK\nX-B: 2\nSet-Cookie: a=1\nX-A: 1\nSet-Cookie: b=2\n") && ` +
		`response.raw.bcontains(b"\n\nbody") && !response.raw.bcontains(b"\r") && response.body == b"body"`
	rule := func(id, request, expression string) string {
		return "id: " + id + "\ninfo:\n  name: " + id + "\nrules:\n  r0:\n    request:\n" + request + "    expression: '" + expression + "'\nexpression: r0()\n"
	}
	rules := map[string]string{
		"http-vars": rule("http-vars", "      method: GET\n      path: /page?x=1\n",
			response+` && response.url.path == "/page" && "user-agent" in request.headers && request.raw.bcontains(b"GET /page?x=1 HTTP/1.1\nHost: ")`),
		"raw-vars": rule("raw-vars", "      raw: |\n        GET /raw HTTP/1.1\n        Host: {{Hostname}}\n        X-Test: 1\n        X-Test: 2\n\n",
			response+` && response.url.path == "/raw" && request.headers["x-test"] == "1, 2" && request.method == "GET"`),
	}
	e := newRuleEngine(t, rules)
	result, err := e.Scan(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if ids := resultIDs(result); len(ids) != 2 {
		for _, id := range []string{"http-vars", "raw-vars"} {
			debug, err := e.DebugRule(context.Background(), target, id)
			if err != nil {
				t.Fatal(err)
			}
			for _, sub := range debug.SubRules {
				t.Logf("%s %s: result=%v evidence=%+v", id, sub.Key, sub.Result, sub.Evidence)
			}
		}
		t.Fatalf("命中 %v，两条规则都应命中", ids)
	}
}
