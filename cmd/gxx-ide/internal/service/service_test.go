package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/response"
	"github.com/cyberspacesec/gxx/sdk"
)

func TestLibraryRestrictsPathsAndPreservesFailedSaves(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	s := NewLibraryService()
	if _, e := s.Catalog(context.Background(), dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "a.yaml")
	if e := s.Save(&model.SaveYAMLInput{Path: path, Content: "id: a"}); e != nil {
		t.Fatal(e)
	}
	if e := s.Save(&model.SaveYAMLInput{Path: path, Content: "rules: ["}); e == nil {
		t.Fatal("invalid YAML saved")
	}
	r, e := s.Load(path)
	if e != nil || r.Content != "id: a" {
		t.Fatalf("%+v %v", r, e)
	}
	external := filepath.Join(outside, "b.yaml")
	os.WriteFile(external, []byte("id: b"), 0600)
	if _, e := s.Load(external); e == nil {
		t.Fatal("external path allowed")
	}
	link := filepath.Join(dir, "escape")
	if e := os.Symlink(outside, link); e != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 上创建符号链接需要管理员权限或开发者模式: %v", e)
		}
		t.Fatal(e)
	}
	escaped := filepath.Join(link, "b.yaml")
	if _, e := s.Load(escaped); e == nil {
		t.Fatal("symlink escaped root")
	}
	if e := s.Save(&model.SaveYAMLInput{Path: escaped, Content: "id: replaced"}); e == nil {
		t.Fatal("symlink save escaped root")
	}
	data, _ := os.ReadFile(external)
	if string(data) != "id: b" {
		t.Fatal("external content changed")
	}
	if e := s.Save(&model.SaveYAMLInput{Path: filepath.Join(dir, "plain.conf"), Content: "id: a"}); e == nil {
		t.Fatal("non YAML allowed")
	}
}
func TestRawRespectsCancellationAndProxy(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "ok") }))
	defer srv.Close()
	in := &model.SendRequestInput{Mode: model.RequestModeRaw, Raw: "GET / HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n", Proxy: "http://127.0.0.1:1", TimeoutSeconds: 1}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := NewRequestService().Send(ctx, in); e == nil {
		t.Fatal("cancellation ignored")
	}
	if _, e := NewRequestService().Send(context.Background(), in); e == nil {
		t.Fatal("proxy ignored")
	}
	if hits.Load() != 0 {
		t.Fatal("sent direct request")
	}
}
func TestCELDebugCanBeCanceled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := NewCELService().Evaluate(ctx, &model.EvaluateCELInput{Expression: "sleep(1000)"})
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("%v %v", time.Since(start), err)
	}
}

// CEL 调试由 SDK 按扫描的方式构造请求与响应：响应头的键转为小写、多值以 ", " 连接，raw_header 按给出的顺序；
// set 变量按类型传入；二进制内容以 Base64 传入；布尔结果带匹配证据。
func TestCELEvaluatesWithSDK(t *testing.T) {
	evaluate := func(in *model.EvaluateCELInput) *model.EvaluateCELOutput {
		t.Helper()
		out, err := NewCELService().Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("%s: %v", in.Expression, err)
		}
		return out
	}
	out := evaluate(&model.EvaluateCELInput{
		Expression: `response.status == 200 && response.headers["set-cookie"] == "a=1, b=2" && response.body.ibcontains(b"HELLO") && ` +
			`response.raw_header.bcontains(b"HTTP/1.1 200 OK\nX-B: 2\nSet-Cookie: a=1\nSet-Cookie: b=2\n") && response.latency == 35 && ` +
			`request.method == "POST" && request.body == b"q=1" && domain == "example.com" && n == 5 && "x" in names && flags["a"] == "1"`,
		Response: &model.CELResponse{URL: "http://example.com/", Status: 200, Headers: map[string][]string{"x-b": {"2"}, "set-cookie": {"a=1", "b=2"}, "content-type": {"text/html"}},
			HeaderOrder: []string{"X-B", "Set-Cookie", "Set-Cookie", "Content-Type"}, Body: "hello", Latency: 35},
		Request:   &model.CELRequest{URL: "http://example.com/", Method: "POST", Body: "q=1"},
		Variables: map[string]any{"domain": "example.com", "n": float64(5), "names": []any{"x"}, "flags": map[string]any{"a": "1"}},
	})
	if out.Result != "true" || out.Type != "bool" || len(out.Evidence) == 0 || !out.Evidence[0].Matched {
		t.Fatalf("%+v", out)
	}
	tcp := evaluate(&model.EvaluateCELInput{Expression: `response.raw.bcontains(b"\x00\x01\xff") && response.status == 0`,
		Response: &model.CELResponse{Raw: base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0xff}), Encoding: "base64"}})
	if tcp.Result != "true" {
		t.Fatalf("二进制 TCP 响应: %+v", tcp)
	}
	if url := evaluate(&model.EvaluateCELInput{Expression: `response.url`, Response: &model.CELResponse{URL: "https://example.com:8443/a?b=1", Status: 200}}); !strings.Contains(url.Result, `"port": "8443"`) || url.Type != "proto.UrlType" {
		t.Fatalf("对象结果应为 JSON: %+v", url)
	}
	for _, in := range []*model.EvaluateCELInput{
		{Expression: "response.status =="},
		{Expression: "true", Variables: map[string]any{"bad": []any{1}}},
		{Expression: "true", Response: &model.CELResponse{Body: "!", Encoding: "base64"}},
		{Expression: "true", Variables: map[string]any{"response": "x"}},
	} {
		if _, err := NewCELService().Evaluate(context.Background(), in); err == nil {
			t.Fatalf("%+v 应报错", in)
		}
	}
}

func TestFingerprintOutputsRequireSuccessfulRuleAndExtraction(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "version/1.2.3")
	}))
	defer server.Close()
	for _, extract := range []string{`"version/(?<version>[0-9.]+)".bsubmatch(response.body)["version"]`, `"[".bsubmatch(response.body)["version"]`} {
		yaml := "id: output\ninfo:\n  name: 输出测试\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: false\n    output:\n      unmatch_output: '\"incorrect\"'\n  r1:\n    request:\n      method: GET\n      path: /\n    expression: true\n    output:\n      product_version: '" + extract + "'\nexpression: r1()\n"
		result, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: server.URL, TimeoutSeconds: 2})
		if err != nil || !result.Matched || len(result.SubRules) != 2 {
			t.Fatalf("%+v %v", result, err)
		}
		if _, exists := result.SubRules[0].Outputs["unmatch_output"]; exists {
			t.Fatal("未命中子规则的输出出现在结果中")
		}
		failed := strings.Contains(extract, `"["`)
		if version := result.SubRules[1].Outputs["product_version"]; failed != (version == "") || !failed && (version != "1.2.3" || result.ProductVersion != "1.2.3") {
			t.Fatalf("提取失败仍返回版本或成功版本缺失: %+v", result)
		}
		if failed && (result.SubRules[1].Failure == nil || result.SubRules[1].Failure.Stage != "extract") {
			t.Fatalf("提取失败应报告 extract 阶段: %+v", result.SubRules[1])
		}
	}
}

// TestEnsurePortAndHostOnlyHandleIPv6 锁定 raw 请求的地址拆分对 IPv6 正确。
// 回归点：ensurePort 用 strings.Contains(":") 判断端口，裸 IPv6（含括号）
// 必然含冒号，导致不补端口直接拨号；hostOnly 用 LastIndex(":") 切分，
// 把 "[::1]" 截成 "[:" 当作 TLS ServerName。
// Raw 报文的目标取 Host 头，没有时取 target；不带方括号的 IPv6 地址补上方括号。
func TestRawTargetHandlesIPv6(t *testing.T) {
	for _, tc := range []struct {
		raw, target string
		tls         bool
		want        string
	}{
		{raw: "GET / HTTP/1.1\nHost: [::1]\n\n", want: "http://[::1]"},
		{raw: "GET / HTTP/1.1\r\nhost: ::1\r\n\r\n", tls: true, want: "https://[::1]"},
		{raw: "GET / HTTP/1.1\nHost: [::1]:8080\n\n", want: "http://[::1]:8080"},
		{raw: "GET / HTTP/1.1\nHost: [fe80::1%25eth0]\n\n", want: "http://[fe80::1%25eth0]"},
		{raw: "GET / HTTP/1.1\nHost: example.com:8443\n\n", tls: true, want: "https://example.com:8443"},
		{raw: "GET / HTTP/1.1\nX-A: 1\n\nHost: body", target: "https://127.0.0.1:9000/path", want: "http://127.0.0.1:9000"},
		{raw: "GET / HTTP/1.1\n\n", target: "example.com", tls: true, want: "https://example.com"},
	} {
		got, err := rawTarget(tc.raw, tc.target, tc.tls)
		if err != nil || got != tc.want {
			t.Errorf("rawTarget(%q, %q, %v) = %q, %v，期望 %q", tc.raw, tc.target, tc.tls, got, err, tc.want)
		}
	}
	if _, err := rawTarget("GET / HTTP/1.1\n\n", "", false); err == nil {
		t.Error("没有 Host 头与目标时应报错")
	}
}

// set 块在请求发出前求值：文档推荐的 TCP 写法依赖 request.url.domain，调试时必须可用。
func TestRunResolvesTargetVariablesInSet(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 16)
				if _, err := conn.Read(buffer); err == nil {
					_, _ = conn.Write([]byte("SSH-2.0-test"))
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	yaml := "id: tcp\ninfo:\n  name: tcp\nset:\n  domain: request.url.domain\nrules:\n  r0:\n    request:\n      type: tcp\n      host: \"[{{domain}}]:" + port + "\"\n      data: \"\\n\"\n    expression: response.raw.bcontains(b\"SSH-\")\nexpression: r0()\n"
	out, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: "http://127.0.0.1:1/x", TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Matched {
		t.Fatalf("TCP 规则未命中: %+v", out.SubRules)
	}
}

// 调试结果与扫描一致：匹配入口页的规则依次在入口跳转链的每一页上评估。
func TestRunEvaluatesEveryEntryPage(t *testing.T) {
	var rootHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			rootHits.Add(1)
			w.Header().Set("Server", "Microsoft-IIS/10.0")
			http.Redirect(w, r, "/owa/", http.StatusFound)
			return
		}
		fmt.Fprint(w, "<html><head><title>Outlook</title></head></html>")
	}))
	defer server.Close()
	rule := func(expression string) string {
		return "id: demo\ninfo:\n  name: demo\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: '" + expression + "'\nexpression: r0()\n"
	}
	run := func(yaml string) (*model.RunFingerprintOutput, model.Exchange) {
		t.Helper()
		out, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: server.URL, TimeoutSeconds: 3})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.SubRules) != 1 || len(out.SubRules[0].Exchanges) == 0 {
			t.Fatalf("子规则缺少交换记录: %+v", out)
		}
		sequence := out.SubRules[0].Exchanges[len(out.SubRules[0].Exchanges)-1]
		index := slices.IndexFunc(out.Exchanges, func(ex model.Exchange) bool { return ex.Sequence == sequence })
		if index < 0 {
			t.Fatalf("交换记录 %d 不在结果中: %+v", sequence, out.Exchanges)
		}
		return out, out.Exchanges[index]
	}

	// 入口的 302 响应本身命中，交换记录指向 302 那一页。
	out, ex := run(rule(`response.status == 302 && response.raw_header.ibcontains(b"Location: /owa/")`))
	if !out.Matched || ex.StatusCode != 302 || strings.TrimSuffix(ex.URL, "/") != server.URL {
		t.Fatalf("入口 302 未参与匹配: %+v %+v", out.SubRules[0], ex)
	}
	if !strings.HasPrefix(ex.ResponseRaw, "HTTP/1.1 302 Found\r\n") || !strings.Contains(ex.ResponseRaw, "Location: /owa/") {
		t.Fatalf("响应报文不完整: %q", ex.ResponseRaw)
	}
	// 最后一页同样可以命中，且优先于更早的页面。
	out, ex = run(rule(`response.body.bcontains(b"Outlook")`))
	if !out.Matched || ex.StatusCode != 200 || !strings.HasSuffix(ex.URL, "/owa/") || len(out.SubRules[0].Evidence) == 0 {
		t.Fatalf("最后一页未命中: %+v %+v", out.SubRules[0], ex)
	}
	// 都不满足时展示最后一页的结果。
	out, ex = run(rule(`response.status == 500`))
	if out.Matched || ex.StatusCode != 200 {
		t.Fatalf("未命中时应展示最后一页: %+v %+v", out.SubRules[0], ex)
	}
	// 入口页规则复用跳转链上的响应，不再另发请求。
	rootHits.Store(0)
	run(rule(`response.status == 302`))
	if n := rootHits.Load(); n != 1 {
		t.Fatalf("入口被请求了 %d 次", n)
	}
	// 规则声明不跟随时只看第一个响应。
	out, ex = run(strings.Replace(rule(`response.status == 302`), "      path: /\n", "      path: /\n      follow_redirects: false\n", 1))
	if !out.Matched || ex.StatusCode != 302 {
		t.Fatalf("关闭跟随后应匹配 302: %+v %+v", out.SubRules[0], ex)
	}
}

// 无法加载的规则返回 400，原因与校验一致；不支持的 ssl 类型不会退回 HTTP。
func TestRunRejectsUnloadableRule(t *testing.T) {
	yaml := "id: legacy\ninfo:\n  name: legacy\nrules:\n  r0:\n    request:\n      type: ssl\n      host: 127.0.0.1:1\n    expression: response.raw.bcontains(b\"x\")\nexpression: r0()\n"
	_, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: "http://127.0.0.1:1", TimeoutSeconds: 1})
	if _, isBadRequest := err.(response.BadRequestError); !isBadRequest || !strings.Contains(err.Error(), "ssl") {
		t.Fatalf("应返回说明请求类型的 400 错误: %v", err)
	}
}

// 校验不仅检查 YAML 结构，也编译每条表达式并指出字段与所在行。
func TestValidateReportsExpressionErrors(t *testing.T) {
	yaml := "id: demo\ninfo:\n  name: demo\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: 'response.status == '\n  r1:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 200\nexpression: r0() || r2()\n"
	out := NewYAMLService().Validate(yaml)
	if out.Valid || out.Standard || len(out.Errors) != 2 {
		t.Fatalf("应报告 r0 与总表达式: %+v", out.Errors)
	}
	if out.Errors[0].Field != "rules.r0.expression" || out.Errors[0].Line != 9 || out.Errors[0].Code != "expression-compile" {
		t.Fatalf("r0 的错误位置不对: %+v", out.Errors[0])
	}
	if out.Errors[1].Field != "expression" || out.Errors[1].Line != 15 || !strings.Contains(out.Errors[1].Message, "r2") {
		t.Fatalf("总表达式的错误位置或说明不对: %+v", out.Errors[1])
	}
	if out = NewYAMLService().Validate(strings.Replace(strings.Replace(yaml, "'response.status == '", "response.status == 302", 1), "r2()", "r1()", 1)); !out.Valid {
		t.Fatalf("合法的指纹被报错: %+v", out.Errors)
	}
}

// TLS 指纹变量与其他响应字段一样可以通过校验；拼错的字段仍然报错。
func TestValidateAcceptsTLSVariables(t *testing.T) {
	yaml := "id: demo\ninfo:\n  name: demo\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.tls_version == \"TLS 1.3\" && response.cipher_suite != \"\" && response.ja3s != \"\" && response.jarm == \"\"\nexpression: r0()\n"
	if out := NewYAMLService().Validate(yaml); !out.Valid {
		t.Fatalf("TLS 变量被报错: %+v", out.Errors)
	}
	if out := NewYAMLService().Validate(strings.Replace(yaml, "response.ja3s", "response.ja3", 1)); out.Valid {
		t.Fatal("不存在的字段应报错")
	}
}

// 校验认识指纹标准格式：产品声明与服务声明的问题作为格式提示返回，不影响 Valid。
func TestValidateReportsStandardFormatWarnings(t *testing.T) {
	standard := "id: acme-portal\ninfo:\n  name: portal\n  product:\n    id: acme.portal\n    name: Acme Portal\n    category: application\n    identity: product\n    assurance: inferred\n  metadata:\n    owner: {team: a}\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.status == 200\nexpression: r0()\n"
	if out := NewYAMLService().Validate(standard); !out.Valid || !out.Standard || len(out.Errors) != 0 || len(out.Warnings) != 0 {
		t.Fatalf("标准格式不应有错误或提示: %+v", out)
	}
	find := func(out *model.ValidateYAMLOutput, field string) *model.Diagnostic {
		for index := range out.Warnings {
			if out.Warnings[index].Field == field {
				return &out.Warnings[index]
			}
		}
		return nil
	}
	out := NewYAMLService().Validate(strings.Replace(standard, "category: application", "category: portal", 1))
	if warning := find(out, "info.product.category"); !out.Valid || out.Standard || warning == nil || warning.Line != 7 || !strings.Contains(warning.Message, "portal") {
		t.Fatalf("产品分类不合规应提示并定位: %+v", out)
	}
	out = NewYAMLService().Validate(strings.Replace(strings.Replace(standard, "id: acme-portal", "id: Acme_Portal", 1), "    assurance: inferred\n", "    assurance: verified\n", 1))
	if find(out, "id") == nil || find(out, "info.product.references") == nil {
		t.Fatalf("规则标识与 verified 缺少参考链接应提示: %+v", out.Warnings)
	}
	missing := "id: tcp-rule\ninfo:\n  name: tcp\nrules:\n  r0:\n    request:\n      type: tcp\n      host: 127.0.0.1:22\n    expression: response.raw.bcontains(b\"SSH-\")\nexpression: r0()\n"
	out = NewYAMLService().Validate(missing)
	if !out.Valid || find(out, "info.product") == nil || find(out, "info.services") == nil {
		t.Fatalf("缺少产品与服务声明应提示: %+v", out.Warnings)
	}
	// 规则格式已不再包含 severity 等漏洞模板字段，出现时作为未知键提示。
	legacy := NewYAMLService().Validate(strings.Replace(standard, "  name: portal\n", "  name: portal\n  severity: high\n", 1))
	if warning := find(legacy, "info.severity"); !legacy.Valid || warning == nil || warning.Code != "unknown-key" {
		t.Fatalf("severity 应作为未知键提示: %+v", legacy.Warnings)
	}
}

const standardRule = `id: %s
info:
  name: %s
  author: tester
  description: demo
  created: 2026/01/01
  product:
    id: %s
    name: %s
    vendor: Acme
    category: %s
    identity: product
    assurance: inferred
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200
expression: r0()
`

// 指纹目录逐个文件用 SDK 读取元数据与诊断，并报告跨文件的标识重复与产品冲突。
func TestLibraryCatalogClassifiesRules(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("application/acme-portal.yaml", fmt.Sprintf(standardRule, "acme-portal", "Acme Portal", "acme.portal", "Acme Portal", "application"))
	write("application/acme-portal-login.yaml", fmt.Sprintf(standardRule, "acme-portal-login", "Acme Portal 登录页", "acme.portal", "Acme 门户", "application"))
	write("cms/copy.yml", fmt.Sprintf(standardRule, "acme-portal", "副本", "acme.cms", "Acme CMS", "cms"))
	write("broken.yaml", "id: broken\nrules: [\n")
	write("legacy.yaml", "id: legacy\ninfo:\n  name: legacy\nrules:\n  r0:\n    request:\n      type: ssl\n    expression: \"true\"\nexpression: r0()\n")
	write(".git/hooks.yaml", "id: hidden\n")
	write("application/.gxx-temp.yaml", "id: temp\n")
	write("notes.txt", "not a rule")

	catalog, err := NewLibraryService().Catalog(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(catalog.Files))
	for _, file := range catalog.Files {
		paths = append(paths, file.RelPath)
	}
	if want := []string{"application/acme-portal-login.yaml", "application/acme-portal.yaml", "broken.yaml", "cms/copy.yml", "legacy.yaml"}; !slices.Equal(paths, want) {
		t.Fatalf("列出的文件 = %v，期望 %v", paths, want)
	}
	portal := catalog.Files[1]
	if portal.Rule == nil || portal.Rule.Product == nil || portal.Rule.Product.Vendor != "Acme" || portal.Rule.Product.Category != "application" ||
		portal.Rule.Transport != "http" || !slices.Equal(portal.Rule.SubRules, []string{"r0"}) || len(portal.Errors) != 0 || len(portal.Warnings) != 0 {
		t.Fatalf("标准规则的元数据不对: %+v", portal)
	}
	if broken := catalog.Files[2]; broken.Rule != nil || len(broken.Errors) == 0 || broken.Errors[0].Code != "yaml" {
		t.Fatalf("无法解析的文件应只有错误: %+v", broken)
	}
	if legacy := catalog.Files[4]; legacy.Rule != nil || len(legacy.Errors) == 0 || !strings.Contains(legacy.Errors[0].Message, "ssl") {
		t.Fatalf("不支持的请求类型应报告错误: %+v", legacy)
	}
	codes := map[string]int{}
	for _, issue := range catalog.Issues {
		codes[issue.Code]++
	}
	if codes["duplicate-id"] != 1 || codes["product-conflict"] != 1 {
		t.Fatalf("应报告一处标识重复与一处产品冲突: %+v", catalog.Issues)
	}
}

// 系统对话框选择的文件登记其目录后可以读写；未登记的目录仍然拒绝。
func TestAllowFileRegistersDirectory(t *testing.T) {
	s := NewLibraryService()
	dir := t.TempDir()
	path := filepath.Join(dir, "picked.yaml")
	if err := os.WriteFile(path, []byte("id: picked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(path); err == nil {
		t.Fatal("未登记的目录被读取")
	}
	if err := s.AllowFile(filepath.Join(dir, "picked.txt")); err == nil {
		t.Fatal("非 YAML 文件被登记")
	}
	if err := s.AllowFile(path); err != nil {
		t.Fatal(err)
	}
	if loaded, err := s.Load(path); err != nil || loaded.Content != "id: picked\n" {
		t.Fatalf("%+v %v", loaded, err)
	}
	if err := s.Save(&model.SaveYAMLInput{Path: filepath.Join(dir, "sub", "new.yaml"), Content: "id: new\n"}); err != nil {
		t.Fatal(err)
	}
	// 引擎无法加载的规则不写入。
	if err := s.Save(&model.SaveYAMLInput{Path: path, Content: "rules:\n  r0:\n    request:\n      type: tls\n    expression: \"true\"\n"}); err == nil {
		t.Fatal("不支持的请求类型被保存")
	}
}

// 前端启动时恢复上次的目录：登记后可以读写，不存在的目录报错，空值使用默认目录。
func TestOpenRootRestoresDirectory(t *testing.T) {
	s := NewLibraryService()
	dir := t.TempDir()
	path := filepath.Join(dir, "a.yaml")
	if err := s.Save(&model.SaveYAMLInput{Path: path, Content: "id: a\n"}); err == nil {
		t.Fatal("未登记的目录被写入")
	}
	if got, err := s.OpenRoot(dir); err != nil || got != dir {
		t.Fatalf("%q %v", got, err)
	}
	if err := s.Save(&model.SaveYAMLInput{Path: path, Content: "id: a\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenRoot(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("不存在的目录被登记")
	}
	if _, err := s.OpenRoot(path); err == nil {
		t.Fatal("文件被当作目录登记")
	}
}

// 二进制响应以十六进制转储展示，文本原样展示。
func TestDisplayBody(t *testing.T) {
	if got := displayBody([]byte("SSH-2.0-OpenSSH_9.6\r\n")); got != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Fatalf("文本被转换: %q", got)
	}
	if got := displayBody([]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01}); !strings.HasPrefix(got, "00000000  12 34 81 80 00 01") {
		t.Fatalf("二进制应显示为十六进制: %q", got)
	}
}

// 请求报文包含请求正文；TCP 规则的请求是写入连接的数据（二进制以十六进制转储展示）。
func TestRunShowsRequestBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer server.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 64)
				if _, err := conn.Read(buffer); err == nil {
					_, _ = conn.Write([]byte("PONG"))
				}
			}()
		}
	}()
	run := func(request, expression string) model.Exchange {
		t.Helper()
		yaml := "id: demo\ninfo:\n  name: demo\nrules:\n  r0:\n    request:\n" + request + "    expression: " + expression + "\nexpression: r0()\n"
		out, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: server.URL, TimeoutSeconds: 3})
		if err != nil {
			t.Fatal(err)
		}
		if !out.Matched || len(out.SubRules) != 1 || len(out.SubRules[0].Exchanges) != 1 {
			t.Fatalf("运行结果: %+v", out)
		}
		sequence := out.SubRules[0].Exchanges[0]
		index := slices.IndexFunc(out.Exchanges, func(ex model.Exchange) bool { return ex.Sequence == sequence })
		return out.Exchanges[index]
	}
	ex := run("      method: POST\n      path: /login\n      body: \"user=admin&pass=x\"\n", "response.status == 200")
	if !strings.HasPrefix(ex.RequestRaw, "POST /login HTTP/1.1\r\n") || !strings.HasSuffix(ex.RequestRaw, "\r\n\r\nuser=admin&pass=x") || ex.RequestBodyTruncated {
		t.Fatalf("HTTP 请求报文: %q", ex.RequestRaw)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	ex = run(fmt.Sprintf("      type: tcp\n      host: \"127.0.0.1:%d\"\n      data: \"0001ff\"\n      data-type: hex\n", port), `response.raw.bcontains(b"PONG")`)
	if !strings.HasPrefix(ex.RequestRaw, "00000000  00 01 ff") || ex.ResponseRaw != "PONG" {
		t.Fatalf("TCP 请求与响应: %q %q", ex.RequestRaw, ex.ResponseRaw)
	}
}

// 请求测试经 SDK 发送：返回标题、Server、按服务器顺序的响应头与实际发出的请求报文（含请求体）。
func TestRequestSendsThroughSDK(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		body := make([]byte, r.ContentLength)
		_, _ = io.ReadFull(r.Body, body)
		fmt.Fprintf(w, "<title>%s %s</title>", r.Method, body)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	out, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeURL, Target: host + "/login", Method: "POST", Body: "user=admin", Headers: map[string]string{"X-Test": "1"}, TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != 200 || out.StatusText != "200 OK" || out.Title != "POST user=admin" || out.Server != "nginx" || !strings.HasPrefix(out.RawHeader, "HTTP/1.1 200 OK\r\n") || out.FinalURL != server.URL+"/login" {
		t.Fatalf("%+v", out)
	}
	if !strings.HasPrefix(out.RequestRaw, "POST /login HTTP/1.1\r\n") || !strings.Contains(out.RequestRaw, "X-Test: 1\r\n") || !strings.HasSuffix(out.RequestRaw, "\r\n\r\nuser=admin") {
		t.Fatalf("请求报文: %q", out.RequestRaw)
	}
	raw, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeRaw, Raw: "PUT /raw HTTP/1.1\nHost: " + host + "\n\npayload", TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if raw.Title != "PUT payload" || !strings.HasPrefix(raw.RequestRaw, "PUT /raw HTTP/1.1\r\n") {
		t.Fatalf("Raw: %+v", raw)
	}
	if _, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeURL, Target: "ftp://example.com"}); err == nil {
		t.Fatal("非 http(s) 地址应报错")
	}
}

// 没有记录响应头原文时按协议版本、状态与响应头写出，请求测试与规则运行相同；有原文时原样使用。
func TestResponseHeadFallback(t *testing.T) {
	header := http.Header{"Server": {"demo"}, "Set-Cookie": {"a=1", "b=2"}}
	order := []string{"Set-Cookie", "Server", "Set-Cookie"}
	const rebuilt = "HTTP/1.0 413 Too Large\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nServer: demo\r\n"
	out := convertHTTPResponse(&sdk.HTTPResponse{StatusCode: 413, Status: "413 Too Large", Proto: "HTTP/1.0", Header: header, HeaderOrder: order})
	if out.RawHeader != rebuilt {
		t.Fatalf("请求测试: %q", out.RawHeader)
	}
	ex := sdk.Exchange{Kind: sdk.RequestHTTP, StatusCode: 413, Status: "413 Too Large", Proto: "HTTP/1.0", ResponseHeader: header, ResponseHeaderOrder: order, ResponseBody: []byte("ok")}
	if got := convertExchange(ex).ResponseRaw; got != rebuilt+"\r\nok" {
		t.Fatalf("规则运行: %q", got)
	}
	ex.Status, ex.Proto = "", ""
	if got := convertExchange(ex).ResponseRaw; !strings.HasPrefix(got, "HTTP/1.1 413 Request Entity Too Large\r\nSet-Cookie: a=1\r\n") {
		t.Fatalf("没有状态行的记录: %q", got)
	}
	const head = "HTTP/1.1 413 Too Large\r\nserver:demo"
	if out := convertHTTPResponse(&sdk.HTTPResponse{StatusCode: 413, Head: head, Header: header}); out.RawHeader != head+"\r\n" {
		t.Fatalf("有原文时: %q", out.RawHeader)
	}
}

// 报文头按给出的顺序写出并保留名称的大小写；没有列出的头按名称顺序写在最后。
func TestWriteHeadersKeepsOrderAndCase(t *testing.T) {
	var b strings.Builder
	header := http.Header{"x-b": {"2"}, "X-A": {"1"}, "Set-Cookie": {"a=1", "b=2"}, "Zed": {"z"}}
	writeHeaders(&b, header, []string{"x-b", "x-a", "Set-Cookie", "Set-Cookie"})
	want := "x-b: 2\r\nx-a: 1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nZed: z\r\n"
	if b.String() != want {
		t.Fatalf("%q", b.String())
	}
}

// 只创建新文件：同名文件已存在时返回冲突且不覆盖（大小写不敏感的文件系统上包括大小写不同的同名文件）；
// 新文件可以连同目录一起创建。
func TestSaveCreateOnlyDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	s := NewLibraryService()
	if _, err := s.OpenRoot(dir); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "web", "nginx.yaml")
	if err := s.Save(&model.SaveYAMLInput{Path: existing, Content: "id: nginx", CreateOnly: true}); err != nil {
		t.Fatal(err)
	}
	conflict := func(path string) {
		t.Helper()
		err := s.Save(&model.SaveYAMLInput{Path: path, Content: "id: replaced", CreateOnly: true})
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		response.FromError(ctx, err)
		if recorder.Code != http.StatusConflict {
			t.Fatalf("%s: 应返回 409，实际 %d %v", path, recorder.Code, err)
		}
	}
	conflict(existing)
	if _, err := os.Stat(filepath.Join(dir, "WEB", "NGINX.yaml")); err == nil {
		conflict(filepath.Join(dir, "web", "NGINX.yaml")) // 大小写不敏感的文件系统
	}
	if data, _ := os.ReadFile(existing); string(data) != "id: nginx" {
		t.Fatalf("已有文件被覆盖: %q", data)
	}
	// 不带 CreateOnly 的保存仍然覆盖（编辑已打开的文件）。
	if err := s.Save(&model.SaveYAMLInput{Path: existing, Content: "id: nginx2"}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(existing); string(data) != "id: nginx2" {
		t.Fatalf("覆盖保存失败: %q", data)
	}
}

// 页面声明在其他主机上的图标（华为云企业邮箱的写法）：返回图标哈希与计算它的图标地址。
func TestRequestReportsIconURL(t *testing.T) {
	icons := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte{0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	}))
	defer icons.Close()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>mail</title><link rel="icon" href="%s/webmail/favicon.ico"/></head><body></body></html>`, icons.URL)
	}))
	defer page.Close()
	out, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeURL, Target: page.URL, Method: "GET", TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if out.IconHash == "" || out.IconURL != icons.URL+"/webmail/favicon.ico" {
		t.Fatalf("iconHash=%q iconUrl=%q", out.IconHash, out.IconURL)
	}
	// 图标详情：MMH3 与 iconHash 相同，原始字节以 Base64 给出，供预览与复制；图标在其他主机上。
	want := base64.StdEncoding.EncodeToString([]byte{0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	if icon := out.Icon; icon == nil || icon.MMH3 != out.IconHash || icon.DataBase64 != want || icon.Bytes != 22 || icon.ContentType != "image/x-icon" || !icon.CrossOrigin {
		t.Fatalf("图标详情: %+v", out.Icon)
	}
}

// 规则不成立时，证据给出字段的实际值：icon_hash 不匹配时可以看到页面实际的图标哈希。
func TestRunEvidenceShowsActualValue(t *testing.T) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte{0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 9})
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>x</title></head></html>`))
	}))
	defer page.Close()
	req, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeURL, Target: page.URL, Method: "GET", TimeoutSeconds: 3})
	if err != nil || req.IconHash == "" {
		t.Fatalf("%v %+v", err, req)
	}
	yaml := "id: actual\ninfo:\n  name: actual\n  author: t\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.icon_hash == \"-1765442030\" || response.status == 404\nexpression: r0()\n"
	run, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: page.URL, TimeoutSeconds: 3})
	if err != nil || run.Matched || len(run.SubRules) != 1 {
		t.Fatalf("%v %+v", err, run)
	}
	actual := map[string]string{}
	for _, evidence := range run.SubRules[0].Evidence {
		if evidence.Value != nil {
			actual[evidence.Field] = *evidence.Value
		}
	}
	if actual["response.icon_hash"] != req.IconHash || actual["response.status"] != "200" {
		t.Fatalf("实际值: %v，请求测试的图标哈希 %s", actual, req.IconHash)
	}
}

// 请求测试与运行看到同一个页面：脚本跳转在同一资产内跟随，跳转链与最终页面的图标与运行一致；
// 运行结果中入口页的原始记录也带有规则看到的 response 字段，CEL 调试选中它与选中子规则的记录结果相同。
func TestRequestAndRunSeeSamePage(t *testing.T) {
	icons := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte("icon:" + r.URL.Path))
	}))
	defer icons.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/login" {
			fmt.Fprintf(w, `<html><head><title>登录</title><link rel="icon" href="%s/login.ico"></head><body>login</body></html>`, icons.URL)
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>跳转中</title></head><body><script>window.location.href = '/login'</script></body></html>`))
	}))
	defer site.Close()
	req, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeURL, Target: site.URL, Method: "GET", FollowRedirects: true, TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if req.FinalURL != site.URL+"/login" || req.Title != "登录" || req.IconHash == "" || len(req.Redirects) != 1 || req.Redirects[0].Type != "javascript" || !req.Redirects[0].Followed {
		t.Fatalf("请求测试: %+v", req)
	}
	yaml := "id: same\ninfo:\n  name: same\n  author: t\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.icon_hash == \"" + req.IconHash + "\"\nexpression: r0()\n"
	run, err := NewFingerService().Run(context.Background(), &model.RunFingerprintInput{YAML: yaml, Target: site.URL, TimeoutSeconds: 3})
	if err != nil || !run.Matched {
		t.Fatalf("运行应命中请求测试显示的图标: %v %+v", err, run)
	}
	var entry, cached *model.Exchange
	for i := range run.Exchanges {
		ex := &run.Exchanges[i]
		if ex.URL == site.URL+"/login" && ex.Kind == "http" {
			if ex.Cached {
				cached = ex
			} else {
				entry = ex
			}
		}
	}
	if entry == nil || cached == nil || entry.ResponseFields == nil || cached.ResponseFields == nil || entry.ResponseFields.IconHash != req.IconHash || *entry.ResponseFields != *cached.ResponseFields {
		t.Fatalf("记录的 response 字段: entry=%+v cached=%+v", entry, cached)
	}
}

// 请求测试显示 SDK 提取的 ICP 与公安联网备案号，证书带证书指纹（DER 编码的 SHA256）。
func TestRequestReportsRecordsAndCertFingerprint(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>备案</title></head><body><footer>京ICP备12345678号 <a href="http://www.beian.gov.cn/portal/registerSystemInfo">京公网安备 11010502012345号</a></footer></body></html>`))
	}))
	defer site.Close()
	out, err := NewRequestService().Send(context.Background(), &model.SendRequestInput{Mode: model.RequestModeURL, Target: site.URL, Method: "GET", TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if out.ICP != "京ICP备12345678号" || out.Gongan != "京公网安备11010502012345号" {
		t.Fatalf("备案号: icp=%q gongan=%q", out.ICP, out.Gongan)
	}
	der := sha256.Sum256(site.Certificate().Raw)
	if len(out.Certs) == 0 || out.Certs[0].SHA256 != hex.EncodeToString(der[:]) {
		t.Fatalf("证书指纹: %+v", out.Certs)
	}
}
