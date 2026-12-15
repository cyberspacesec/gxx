package sdk_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/cyberspacesec/gxx/sdk"
)

// ExtractPageMetadata 在已经取得的正文上得到与扫描相同的标题与备案号：字符集解码、HTML 实体、
// document.title、被行内标签拆开的备案号与备案官网链接优先都一致。
func TestExtractPageMetadataMatchesScan(t *testing.T) {
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(`<html><head><title>中文 标题</title></head><body>粤ICP备12345678号</body></html>`))
	if err != nil {
		t.Fatal(err)
	}
	longTitle := "这是一个很长很长的加载中占位标题，用来让脚本给出的较短标题替换它的位置"
	pages := []struct {
		name, contentType string
		body              []byte
		title, icp        string
	}{
		{"gbk header", "text/html; charset=gbk", gbk, "中文 标题", "粤ICP备12345678号"},
		{"gbk without declaration", "text/html", gbk, "中文 标题", "粤ICP备12345678号"},
		{"meta charset", "", append([]byte(`<meta charset="gbk">`), gbk...), "中文 标题", "粤ICP备12345678号"},
		{"entities and spaces", "text/html", []byte("<title>\n  A &amp; B\t</title><footer>京ICP备<span>1234</span>5678号-2</footer>"), "A & B", "京ICP备12345678号-2"},
		{"document.title", "text/html", []byte(`<title>` + longTitle + `</title><script>document.title = ("控制台")</script>`), "控制台", ""},
		{"official link first", "text/html", []byte(`<p>沪ICP备11111111号</p><a href="https://beian.miit.gov.cn/">沪ICP备22222222号</a>`), "", "沪ICP备22222222号"},
		{"comment sample ignored", "text/html", []byte(`<title>t</title><!-- 京ICP备00000000号 --><script>var s="京ICP备99999999号"</script>`), "t", ""},
	}
	for _, page := range pages {
		t.Run(page.name, func(t *testing.T) {
			got := sdk.ExtractPageMetadata(page.body, page.contentType)
			if got.Title != page.title || got.ICP != page.icp {
				t.Fatalf("ExtractPageMetadata = %+v, want title=%q icp=%q", got, page.title, page.icp)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					http.NotFound(w, r)
					return
				}
				if page.contentType != "" {
					w.Header().Set("Content-Type", page.contentType)
				}
				_, _ = w.Write(page.body)
			}))
			defer server.Close()
			out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if out.Title != got.Title || out.ICP != got.ICP {
				t.Fatalf("扫描 title=%q icp=%q，ExtractPageMetadata %+v", out.Title, out.ICP, got)
			}
			if again := sdk.ExtractPageMetadata(out.Body, out.Header.Get("Content-Type")); again != got {
				t.Fatalf("对 SendRequest 返回的正文提取: %+v, want %+v", again, got)
			}
		})
	}
}

// 页面通过 i18n 脚本设置标题时扫描读取该脚本，ExtractPageMetadata 不发请求，返回 <title> 中的标题。
func TestExtractPageMetadataDoesNotFetchScripts(t *testing.T) {
	page := []byte(`<html><head><title>loading</title><script type="text/javascript" src="/js/i18n.js"></script></head></html>`)
	var scripts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/js/i18n.js":
			scripts.Add(1)
			_, _ = w.Write([]byte(`var lang = {"top.login.title": "管理平台",};`))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(page)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	out, err := sdk.SendRequest(context.Background(), sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil || out.Title != "管理平台" || scripts.Load() != 1 {
		t.Fatalf("扫描读取 i18n 脚本: %v title=%q scripts=%d", err, out.Title, scripts.Load())
	}
	if got := sdk.ExtractPageMetadata(page, "text/html"); got.Title != "loading" || scripts.Load() != 1 {
		t.Fatalf("ExtractPageMetadata = %+v scripts=%d", got, scripts.Load())
	}
	if got := sdk.ExtractPageMetadata(nil, ""); got != (sdk.PageMetadata{}) {
		t.Fatalf("空正文: %+v", got)
	}
}
