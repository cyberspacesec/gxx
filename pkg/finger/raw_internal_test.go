package finger

import (
	"net/url"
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
