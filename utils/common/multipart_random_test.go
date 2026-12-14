package common

import (
	"strings"
	"sync"
	"testing"
)

func TestDealMultipart(t *testing.T) {
	body := "------B\nContent-Disposition: form-data; name=\"a\"\n\nvalue\n------B\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\nContent-Type: text/plain\n\nline1\n\nline3\n------B--\n"
	want := "------B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n" +
		"------B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nline1\n\nline3\r\n" +
		"------B--\r\n"
	for _, contentType := range []string{
		"multipart/form-data; boundary=----B",
		"Multipart/Form-Data; BOUNDARY=----B",
		`multipart/form-data; boundary="----B"`,
		"multipart/form-data; charset=utf-8; boundary=----B",
		"multipart/form-data;boundary=----B; foo=bar",
	} {
		got, err := DealMultipart(contentType, body)
		if err != nil {
			t.Fatalf("%q: %v", contentType, err)
		}
		if got != want {
			t.Fatalf("%q:\ngot  %q\nwant %q", contentType, got, want)
		}
	}
	if _, err := DealMultipart("application/json", body); err == nil {
		t.Fatal("非 multipart 应返回错误")
	}
}

func TestRandomStrings(t *testing.T) {
	if RandomString(0) != "" || RandomString(-1) != "" || RandLetters(-3) != "" {
		t.Fatal("非正长度应返回空串")
	}
	if s := RandLetters(32); len(s) != 32 || strings.Trim(s, letterBytes) != "" {
		t.Fatalf("RandLetters=%q", s)
	}
	if s := RandomString(32); len(s) != 32 || strings.Trim(s, alphanumeric) != "" {
		t.Fatalf("RandomString=%q", s)
	}
	// 并发调用不能因共享种子得到相同结果。
	var mu sync.Mutex
	seen := make(map[string]struct{})
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value := RandLetters(16)
			mu.Lock()
			seen[value] = struct{}{}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != 64 {
		t.Fatalf("64 次并发调用只得到 %d 个不同结果", len(seen))
	}
}

// RandomUA 只返回桌面浏览器：规则按桌面页面编写，手机浏览器常被带到移动版页面。
func TestRandomUAIsDesktop(t *testing.T) {
	browsers := make(map[string]bool)
	for i := 0; i < 5000; i++ {
		ua := RandomUA()
		if !strings.HasPrefix(ua, "Mozilla/5.0 (") {
			t.Fatalf("格式不对: %q", ua)
		}
		for _, mobile := range []string{"Mobile", "Android", "iPhone", "iPad"} {
			if strings.Contains(ua, mobile) {
				t.Fatalf("出现了手机浏览器: %q", ua)
			}
		}
		switch {
		case strings.Contains(ua, "Edg/"):
			browsers["edge"] = true
		case strings.Contains(ua, "Firefox/"):
			browsers["firefox"] = true
		case strings.Contains(ua, "Chrome/"):
			browsers["chrome"] = true
		case strings.Contains(ua, "Version/") && strings.Contains(ua, "Safari/"):
			if !strings.Contains(ua, "Macintosh") {
				t.Fatalf("Safari 只应出现在 Mac 上: %q", ua)
			}
			browsers["safari"] = true
		default:
			t.Fatalf("未知的浏览器: %q", ua)
		}
	}
	if len(browsers) != 4 {
		t.Fatalf("应覆盖 Chrome、Edge、Firefox 与 Safari: %v", browsers)
	}
}
