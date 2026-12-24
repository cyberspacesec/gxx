package network

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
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
