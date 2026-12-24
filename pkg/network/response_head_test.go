package network

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// serveWire 对每个连接上的每个请求调用 handle，由它直接写出响应报文；handle 返回 false 时关闭连接。
func serveWire(t *testing.T, handle func(conn net.Conn, r *http.Request) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					r, err := http.ReadRequest(reader)
					if err != nil || !handle(conn, r) {
						return
					}
				}
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// 响应头原文与服务器发送的一致：冒号后的空白、空值、行尾空白、没有原因短语的状态行与重复的行都不整理，
// 普通请求与 Raw 请求相同。
func TestResponseHeadVerbatim(t *testing.T) {
	for name, head := range map[string]string{
		"空白":    "HTTP/1.1 200 OK\r\nServer:nginx\r\nX-Empty:\r\nX-Pad:   v  \r\nset-cookie:a=1\r\nSet-Cookie:  b=2\r\nContent-Length: 2",
		"无原因短语": "HTTP/1.1 200\r\nServer: a\r\nContent-Length: 2",
	} {
		t.Run(name, func(t *testing.T) {
			target := serveWire(t, func(conn net.Conn, _ *http.Request) bool {
				_, _ = io.WriteString(conn, head+"\r\n\r\nok")
				return false
			})
			client := NewHTTPClient()
			defer client.Close()
			options := OptionsRequest{Timeout: 5 * time.Second}
			plain, err := client.SendRequestHttp(context.Background(), http.MethodGet, target+"/", "", options)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := client.SendRawRequest(context.Background(), "GET / HTTP/1.1\nHost: {{Hostname}}\n\n", target, options)
			if err != nil {
				t.Fatal(err)
			}
			for kind, resp := range map[string]*http.Response{"普通请求": plain, "Raw 请求": raw} {
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != "ok" {
					t.Fatalf("%s 的正文 %q: %v", kind, body, err)
				}
				if got := ResponseHead(resp); got != head {
					t.Fatalf("%s 的原文 %q，期望 %q", kind, got, head)
				}
			}
		})
	}
}

// Raw 请求以收到的第一个响应为结果，1xx 也不例外，原文与它对应。
func TestRawResponseHeadInterim(t *testing.T) {
	target := serveWire(t, func(conn net.Conn, _ *http.Request) bool {
		_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink:</a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		return false
	})
	client := NewHTTPClient()
	defer client.Close()
	resp, err := client.SendRawRequest(context.Background(), "GET / HTTP/1.1\nHost: {{Hostname}}\n\n", target, OptionsRequest{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := ResponseHead(resp); resp.StatusCode != http.StatusEarlyHints || got != "HTTP/1.1 103 Early Hints\r\nLink:</a>" {
		t.Fatalf("状态 %d，原文 %q", resp.StatusCode, got)
	}
}

// 服务器在请求正文发完之前回应时，之后写入的正文不影响已收到的响应头。
func TestResponseHeadBeforeRequestBodySent(t *testing.T) {
	const head = "HTTP/1.1 413 Too Large\r\nServer: demo\r\nContent-Length: 2"
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	go func() {
		_, _ = io.ReadFull(remote, make([]byte, 4))
		_, _ = io.WriteString(remote, head+"\r\n\r\nok")
		_, _ = io.Copy(io.Discard, remote)
	}()
	conn := newTrackedConn(local, nil, nil)
	conn.expectResponse()
	if _, err := conn.Write([]byte("head")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("body")); err != nil {
		t.Fatal(err)
	}
	if got, _ := conn.takeHead(); got != head {
		t.Fatalf("响应头原文 %q，期望 %q", got, head)
	}

	target := serveWire(t, func(conn net.Conn, r *http.Request) bool {
		_, _ = io.WriteString(conn, head+"\r\n\r\nok")
		_, _ = io.Copy(io.Discard, r.Body)
		return true
	})
	client := NewHTTPClient()
	defer client.Close()
	body := strings.Repeat("x", 4<<20)
	for range 30 {
		resp, err := client.SendRequestHttp(context.Background(), http.MethodPost, target+"/", body, OptionsRequest{Timeout: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := ResponseHead(resp); got != head {
			t.Fatalf("响应头原文 %q，期望 %q", got, head)
		}
	}
}

// 截断只丢弃放不下的行：上限恰好在行尾、落在行尾的 CRLF 之间时，该行完整保留。
func TestClipHead(t *testing.T) {
	const first, second = "HTTP/1.1 200 OK", "HTTP/1.1 200 OK\r\nA: 1"
	const head = second + "\r\nB: 2"
	names := []string{"A", "B"}
	for limit, want := range map[int]string{
		-1:              "",
		len(first) - 1:  "",
		len(first):      first,
		len(first) + 1:  first,
		len(second) - 1: first,
		len(second):     second,
		len(second) + 1: second,
		len(second) + 2: second,
		len(head) - 1:   second,
		len(head):       head,
	} {
		rec := &Recorder{limits: ExchangeLimits{MaxHeader: limit}}
		if got, order := rec.clipHead(head, names); got != want || !reflect.DeepEqual(order, names) {
			t.Fatalf("上限 %d：%q %q，期望 %q", limit, got, order, want)
		}
	}
}

// 截断后的记录只占用留下的内容，不引用整块响应头。
func TestClippedHeadReleasesOriginal(t *testing.T) {
	const count = 32
	rec := NewRecorder(nil, ExchangeLimits{MaxHeader: 64})
	heads, orders := make([]string, count), make([][]string, count)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range count {
		head := "HTTP/1.1 200 OK\r\nServer: demo\r\nX-Pad: " + strings.Repeat("x", 1<<20)
		heads[i], orders[i] = rec.clipHead(head, headerNames(head))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if held := int64(after.HeapAlloc) - int64(before.HeapAlloc); held > 4<<20 {
		t.Fatalf("%d 条截断后的记录占用 %d MiB", count, held>>20)
	}
	if heads[0] != "HTTP/1.1 200 OK\r\nServer: demo" || !reflect.DeepEqual(orders[0], []string{"Server", "X-Pad"}) {
		t.Fatalf("%q %q", heads[0], orders[0])
	}
	runtime.KeepAlive(heads)
	runtime.KeepAlive(orders)
}
