package finger

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// 报文头部取到第一个空行为止，CRLF 与 LF 换行都适用；没有空行时为整个报文。
func TestHeaderPart(t *testing.T) {
	for raw, want := range map[string]string{
		"POST / HTTP/1.1\r\nHost: a\r\n\r\nsecret=1": "POST / HTTP/1.1\r\nHost: a",
		"POST / HTTP/1.1\nHost: a\n\nsecret=1":       "POST / HTTP/1.1\nHost: a",
		"GET / HTTP/1.1\nHost: a\n\nx\r\n\r\ny":      "GET / HTTP/1.1\nHost: a",
		"GET / HTTP/1.1\nHost: a":                    "GET / HTTP/1.1\nHost: a",
	} {
		if got := string(headerPart([]byte(raw))); got != want {
			t.Errorf("%q: %q，应为 %q", raw, got, want)
		}
	}
}

// 没有请求头时请求报文在 Host 之后直接是空行与正文，不多出空行。
func TestRequestRawWithoutHeaders(t *testing.T) {
	u, _ := url.Parse("http://h/login?x=1")
	if got := string(NewRequestVariable("POST", u, nil, []byte("a=1")).Raw); got != "POST /login?x=1 HTTP/1.1\nHost: h\n\na=1" {
		t.Fatalf("%q", got)
	}
}

// 常见头名的小写表与 strings.ToLower 一致；不在表中的名称照常转为小写。
func TestLowerHeaderKey(t *testing.T) {
	for key, lower := range commonHeaderKeys {
		if key != http.CanonicalHeaderKey(key) || lower != strings.ToLower(key) || lowerHeaderKey(key) != lower {
			t.Errorf("%q → %q", key, lower)
		}
	}
	for _, key := range []string{"X-Custom-Header", "x-already-lower", "ÄBC", ""} {
		if got := lowerHeaderKey(key); got != strings.ToLower(key) {
			t.Errorf("%q → %q", key, got)
		}
	}
}

// 有请求头时请求报文为请求行、Host、按名称排序的请求头（多值各占一行）、空行与正文，raw_header 为请求头部分。
func TestRequestRawWithHeaders(t *testing.T) {
	u, _ := url.Parse("http://h:8080/a%20b?x=1")
	header := http.Header{"User-Agent": {"ua"}, "Accept": {"*/*"}, "Cookie": {"a=1", "b=2"}}
	request := NewRequestVariable("POST", u, header, []byte("body"))
	want := "POST /a%20b?x=1 HTTP/1.1\nHost: h:8080\nAccept: */*\nCookie: a=1\nCookie: b=2\nUser-Agent: ua\n\nbody"
	if got := string(request.Raw); got != want {
		t.Fatalf("raw: %q，应为 %q", got, want)
	}
	if got := string(request.RawHeader); got != "Accept: */*\nCookie: a=1\nCookie: b=2\nUser-Agent: ua" {
		t.Fatalf("raw_header: %q", got)
	}
	if request.Headers["cookie"] != "a=1, b=2" || request.Headers["user-agent"] != "ua" || len(request.Headers) != 3 {
		t.Fatalf("headers: %v", request.Headers)
	}
	if size := headerLinesSize(header); size != len(request.RawHeader)+1 {
		t.Fatalf("headerLinesSize = %d，实际写出 %d", size, len(request.RawHeader)+1)
	}
}
