package finger

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/utils/common"
)

// legacyIconBase64 以另一种写法给出同一编码：整段编码后每 76 个字符换行，最后一行
// 不足 76 个字符时再补一个换行，独立验证补齐、行宽以及最终换行。
func legacyIconBase64(raw []byte) []byte {
	encoded := base64.StdEncoding.EncodeToString(raw)
	var out bytes.Buffer
	for i := range encoded {
		out.WriteByte(encoded[i])
		if (i+1)%76 == 0 {
			out.WriteByte('\n')
		}
	}
	if len(encoded)%76 != 0 {
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// pythonIconHashes 由 Python 计算：data[i] = byte(i*31+7)，mmh3.hash(base64.encodebytes(data))。
// 覆盖字节数除以 57 余 0、55、56 的情况：最后一行恰好 76 个字符，只以一个换行结束。
var pythonIconHashes = []struct {
	size int
	hash int32
}{
	{1, 1615126829}, {2, 786329593}, {3, -1182640635},
	{54, 11228822}, {55, -445779949}, {56, 1459111812}, {57, 562879395}, {58, 93851409}, {59, -2146234155},
	{111, -959211624}, {112, 1847644934}, {113, 980767208}, {114, -1965086512}, {115, -1285375202},
	{1823, -653521719}, {1824, -636969445}, {1825, -612724504},
	{1879, -1364351183}, {1880, 340723247}, {1881, 57270502},
	{3648, -905503566}, {4286, 984898072},
}

// 图标哈希与 FOFA、Shodan 相同：流式实现（扫描、请求测试）、data URL 与 CEL 的 faviconHash
// 都得到 Python 计算的值。
func TestIconHashMatchesFOFA(t *testing.T) {
	for _, tc := range pythonIconHashes {
		data := make([]byte, tc.size)
		for i := range data {
			data[i] = byte(i*31 + 7)
		}
		for _, step := range []int{1, 7, 57, 1824, 4096} {
			got, err := hashIconReader(&iconFragmentReader{data, step, io.EOF}, nil)
			if err != nil || got != tc.hash {
				t.Fatalf("流式哈希与 FOFA 不同: size=%d step=%d got=%d want=%d err=%v", tc.size, step, got, tc.hash, err)
			}
		}
		if got := common.Mmh3Hash32(common.Base64Encode(data)); got != tc.hash {
			t.Fatalf("faviconHash 与 FOFA 不同: size=%d got=%d want=%d", tc.size, got, tc.hash)
		}
		if got := (&GetIconHash{}).hashDataURL("data:image/png;base64," + base64.StdEncoding.EncodeToString(data)); got != tc.hash {
			t.Fatalf("data URL 哈希与 FOFA 不同: size=%d got=%d want=%d", tc.size, got, tc.hash)
		}
	}
}

func TestIconEncodingAndHashParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(17, 29))
	data := make([]byte, network.MaxDefaultBody)
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	lengths := make([]int, 4097)
	for i := range lengths {
		lengths[i] = i
	}
	lengths = append(lengths, 8191, 8192, 16384, 65535, 65536, len(data))
	for _, size := range lengths {
		raw := data[:size]
		want := legacyIconBase64(raw)
		if got := StandBase64(raw); !bytes.Equal(got, want) {
			t.Fatalf("编码内容变化: size=%d", size)
		}
		if got := hashIconBytes(raw); got != common.Mmh3Hash32(want) {
			t.Fatalf("图标哈希变化: size=%d hash=%d", size, got)
		}
	}
}

func TestTitleSourcesPreserveContent(t *testing.T) {
	client := network.NewHTTPClient()
	defer client.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"top.login.title": "国际化标题",}`)
	}))
	defer s.Close()
	for _, tc := range []struct{ name, body, contentType, want string }{
		{"HTML", "<TITLE>  中文\t\r\n 标题  </TITLE>", "text/html; charset=utf-8", "中文 标题"},
		{"DOM", "<title>" + strings.Repeat("x", 80) + `</title><script>document.title = ("动态标题")</script>`, "text/html", "动态标题"},
		{"i18n", `<title>静态标题</title><script type="text/javascript" src="/assets/i18n/messages.js"></script>`, "text/html", "国际化标题"},
		{"多个脚本", `<title>静态标题</title><script type="text/javascript" src=""></script><script type="text/javascript" src="/ordinary.js"></script><script type="text/javascript" src="/i18n/data.txt"></script><script TYPE="text/javascript" src="/assets/i18n/messages.js"></script><script type="text/javascript" src="/later/i18n/messages.js"></script>`, "text/html", "国际化标题"},
		{"注释中的 i18n 脚本", `<title>静态标题</title><!-- <script type="text/javascript" src="/assets/i18n/messages.js"></script> -->`, "text/html", "静态标题"},
		{"脚本字符串中的 i18n 脚本", `<title>静态标题</title><script>var s = '<script type="text/javascript" src="/assets/i18n/messages.js">';</script>`, "text/html", "静态标题"},
		{"注释之后的 i18n 脚本", `<title>静态标题</title><!-- <script type="text/javascript" src="/old/i18n.js"></script> --><script type="text/javascript" src="/assets/i18n/messages.js"></script>`, "text/html", "国际化标题"},
		{"GB18030", "<title>\xc4\xe3\xba\xc3</title>", "text/html; charset=gb18030", "你好"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{Header: http.Header{"Content-Type": {tc.contentType}}}
			got := GetTitleFromBody(context.Background(), s.URL, resp, []byte(tc.body), client, network.OptionsRequest{Timeout: network.DefaultTimeout})
			if got != tc.want {
				t.Fatalf("标题变化: got=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestICPExtractionBoundaries(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"<html>没有备案信息</html>", ""},
		{`<a href="https://beian.miit.gov.cn/">京ICP备12345678号</a>`, "京ICP备12345678号"},
		{"<div>备案号：京iCp备12345678号</div>", "京iCp备12345678号"},
		{"<html>\xbe\xa9ICP\xb1\xb8" + "12345678" + "\xba\xc5</html>", "京ICP备12345678号"},
		{"京ICP备12345678号", "京ICP备12345678号"},
		{`<a href="https://beian.miit.gov.cn/">其他登记号</a>`, ""},
		{`<a href="https://beian.miit.gov.cn/">京ICP备12345678号.js</a>`, ""},
	} {
		if got := ExtractICPRecord(tc.body); got != tc.want {
			t.Fatalf("备案号变化: body=%q got=%q want=%q", tc.body, got, tc.want)
		}
		if got := ExtractICPRecordFromBody([]byte(tc.body)); got != tc.want {
			t.Fatalf("字节正文备案号变化: body=%q got=%q want=%q", tc.body, got, tc.want)
		}
	}
}

func TestMetadataFieldsReleaseLargePages(t *testing.T) {
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}}
	// 先建立正则工作区，内存断言只关注长期持有字段的正文引用。
	GetTitleFromBody(context.Background(), "http://example.com/", resp, []byte("<title>warmup</title>"), nil, network.OptionsRequest{})
	ExtractICPRecord("<p>京ICP备12345678号</p>")
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fields := make([]string, 96)
	for i := 0; i < len(fields); i += 3 {
		body := "<title>短标题</title><link rel='icon' href='/favicon.ico'><p>京ICP备12345678号</p>" + strings.Repeat("x", 512<<10)
		fields[i] = GetTitleFromBody(context.Background(), "http://example.com/", resp, []byte(body), nil, network.OptionsRequest{})
		fields[i+1] = ExtractICPRecord(body)
		fields[i+2] = GetIconURL("https://example.com/", body)
		if fields[i] != "短标题" || fields[i+1] != "京ICP备12345678号" || fields[i+2] != "https://example.com/favicon.ico" {
			t.Fatal("字段内容变化")
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(fields)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("96 个短字段的存活堆增量: %d 字节", retained)
	if retained > 4<<20 {
		t.Fatalf("短字段保留了大页正文: retained=%d", retained)
	}
}

func BenchmarkIconHash(b *testing.B) {
	for _, size := range []int{1024, 65536, int(network.MaxDefaultBody)} {
		data := bytes.Repeat([]byte("x"), size)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for i := 0; i < b.N; i++ {
				hashIconBytes(data)
			}
		})
	}
}

func BenchmarkICPWithoutRecord(b *testing.B) {
	body := strings.Repeat(`<div><span>普通正文</span></div>`, 8000)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractICPRecord(body)
	}
}

func BenchmarkServerVersion(b *testing.B) {
	header := http.Header{"Server": {"nginx/1.26.0 (Unix)"}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ExtractServerInfo(header)
	}
}

func BenchmarkTitleExtraction(b *testing.B) {
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}}
	for _, size := range []int{256, 256 << 10} {
		data := []byte("<title>短标题</title>" + strings.Repeat("x", size))
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				GetTitleFromBody(context.Background(), "http://example.com/", resp, data, nil, network.OptionsRequest{})
			}
		})
	}
}
