package sdk_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/cyberspacesec/gxx/sdk"
)

// 在交换记录上求值与扫描得到的结论一致：response 的 headers、raw_header、raw、body 与 url 的构造方式相同。
func TestEvaluateExpressionMatchesScan(t *testing.T) {
	target := orderedHeaderServer(t)
	expressions := []string{
		`response.status == 200`,
		`response.headers["set-cookie"] == "a=1, b=2"`,
		`response.raw_header.bcontains(b"HTTP/1.1 200 OK\nX-B: 2\nSet-Cookie: a=1\nX-A: 1\nSet-Cookie: b=2\n")`,
		`response.raw.bcontains(b"\n\nbody")`,
		`response.raw.bcontains(b"\r")`,
		`response.body == b"body"`,
		`response.content_type == ""`,
		`response.url.path == "/page" && response.url.query == "x=1"`,
		`response.status == 404`,
	}
	rules := map[string]string{}
	for index, expression := range expressions {
		id := "expr-" + string(rune('a'+index))
		rules[id] = "id: " + id + "\ninfo:\n  name: " + id + "\nrules:\n  r0:\n    request:\n      method: GET\n      path: /page?x=1\n    expression: '" + expression + "'\nexpression: r0()\n"
	}
	e := newRuleEngine(t, rules)
	var log exchangeLog
	result, err := e.ScanWith(context.Background(), target, sdk.ScanObserver(log.observe, sdk.ExchangeLimits{}))
	if err != nil {
		t.Fatal(err)
	}
	matched := map[string]bool{}
	for _, id := range resultIDs(result) {
		matched[id] = true
	}
	for index, expression := range expressions {
		id := "expr-" + string(rune('a'+index))
		// 请求相同的规则复用同一个响应，除第一条外都是 Cached 记录，内容与原始记录相同。
		found := log.find(func(ex sdk.Exchange) bool { return ex.RuleID == id })
		if len(found) != 1 {
			t.Fatalf("%s: 交换记录 %d 条", id, len(found))
		}
		ex := found[0]
		out, err := sdk.EvaluateExpression(context.Background(), sdk.ExpressionInput{Expression: expression, Response: &sdk.ExpressionResponse{
			URL: ex.URL, Status: ex.StatusCode, Header: ex.ResponseHeader, HeaderOrder: ex.ResponseHeaderOrder, Body: ex.ResponseBody, Latency: ex.Latency,
		}})
		if err != nil {
			t.Fatalf("%s: %v", expression, err)
		}
		if out.Type != "bool" || out.Value != matched[id] {
			t.Fatalf("%s: 求值 %v（%s），扫描 %v", expression, out.Value, out.Type, matched[id])
		}
	}
	if len(matched) != len(expressions)-2 {
		t.Fatalf("扫描命中 %v", resultIDs(result))
	}
}

// 正文按声明的字符集转为 UTF-8；没有状态码的响应是 TCP / UDP 响应，只有 raw 与 TLS 字段。
func TestEvaluateExpressionResponseKinds(t *testing.T) {
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("<title>中文标题</title>"))
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func(expression string, response *sdk.ExpressionResponse) sdk.ExpressionResult {
		t.Helper()
		out, err := sdk.EvaluateExpression(context.Background(), sdk.ExpressionInput{Expression: expression, Response: response})
		if err != nil {
			t.Fatalf("%s: %v", expression, err)
		}
		return out
	}
	html := &sdk.ExpressionResponse{URL: "http://example.com", Status: 200, Header: http.Header{"Content-Type": {"text/html; charset=gbk"}}, Body: gbk}
	if out := evaluate(`response.body.bcontains(b"中文标题") && response.content_type.contains("gbk") && response.url.path == "/"`, html); out.Value != true {
		t.Fatalf("GBK 正文应转为 UTF-8: %+v", out)
	}
	tcp := &sdk.ExpressionResponse{Raw: []byte("SSH-2.0-OpenSSH_9.6\r\n"), TLSVersion: "TLS 1.3"}
	if out := evaluate(`response.raw.bcontains(b"SSH-2.0") && response.status == 0 && size(response.headers) == 0 && response.tls_version == "TLS 1.3"`, tcp); out.Value != true {
		t.Fatalf("TCP 响应: %+v", out)
	}
	// 没有给出响应时字段取零值，不报错。
	if out := evaluate(`response.status == 0 && response.body == b""`, nil); out.Value != true {
		t.Fatalf("空响应: %+v", out)
	}
}

// request 的构造与扫描相同：headers 的键为小写，raw 含请求行、Host、请求头与正文。
func TestEvaluateExpressionRequest(t *testing.T) {
	out, err := sdk.EvaluateExpression(context.Background(), sdk.ExpressionInput{
		Expression: `request.method == "POST" && request.headers["x-token"] == "a, b" && request.content_type == "text/plain" && ` +
			`request.raw.bcontains(b"POST /login?next=1 HTTP/1.1\nHost: example.com:8080\nContent-Type: text/plain\nX-Token: a\nX-Token: b\n\nuser=admin") && ` +
			`request.url.port == "8080"`,
		Request: &sdk.ExpressionRequest{URL: "http://example.com:8080/login?next=1", Method: "post", Header: http.Header{"X-Token": {"a", "b"}, "Content-Type": {"text/plain"}}, Body: []byte("user=admin")},
	})
	if err != nil || out.Value != true {
		t.Fatalf("request: %+v %v", out, err)
	}
}

// set 中定义的变量按类型声明；值转为 Go 值，对象转为字段名到值的映射；布尔结果带匹配证据。
func TestEvaluateExpressionVariablesAndValues(t *testing.T) {
	response := &sdk.ExpressionResponse{URL: "https://example.com/a?b=1", Status: 200, Header: http.Header{"Server": {"nginx"}}, Body: []byte("<html>welcome admin</html>")}
	evaluate := func(expression string, variables map[string]any) (sdk.ExpressionResult, error) {
		return sdk.EvaluateExpression(context.Background(), sdk.ExpressionInput{Expression: expression, Response: response, Variables: variables})
	}
	out, err := evaluate(`domain == "example.com" && n == 5 && ratio > 0.5 && flags["a"] == "1" && "x" in names && enabled && token == b"t"`, map[string]any{
		"domain": "example.com", "n": 5, "ratio": 0.75, "flags": map[string]string{"a": "1"}, "names": []string{"x"}, "enabled": true, "token": []byte("t"),
	})
	if err != nil || out.Value != true {
		t.Fatalf("变量: %+v %v", out, err)
	}
	values := map[string]any{
		`response.url`:     map[string]any{"scheme": "https", "domain": "example.com", "host": "example.com", "port": "", "path": "/a", "query": "b=1", "fragment": ""},
		`response.headers`: map[string]any{"server": "nginx"},
		`[1, 2]`:           []any{int64(1), int64(2)},
		`"(?P<word>w\\w+)".bsubmatch(response.body)`: map[string]any{"word": "welcome"},
		`b"ab"`:                      []byte("ab"),
		`null`:                       nil,
		`response.headers["server"]`: "nginx",
	}
	for expression, want := range values {
		out, err := evaluate(expression, nil)
		if err != nil {
			t.Fatalf("%s: %v", expression, err)
		}
		if !reflect.DeepEqual(out.Value, want) {
			t.Fatalf("%s: %#v，应为 %#v", expression, out.Value, want)
		}
	}
	out, err = evaluate(`response.body.bcontains(b"admin") && response.status == 200`, nil)
	start := strings.Index(string(response.Body), "admin")
	if err != nil || len(out.Evidence) != 2 || !out.Evidence[0].Matched || out.Evidence[0].Field != "response.body" || out.Evidence[0].Start != start || out.Evidence[0].End != start+5 {
		t.Fatalf("证据: %+v %v", out.Evidence, err)
	}
}

func TestEvaluateExpressionErrors(t *testing.T) {
	for name, in := range map[string]sdk.ExpressionInput{
		"空表达式":    {Expression: " "},
		"保留变量名":   {Expression: "true", Variables: map[string]any{"response": "x"}},
		"非法变量名":   {Expression: "true", Variables: map[string]any{"a-b": "x"}},
		"不支持的类型":  {Expression: "true", Variables: map[string]any{"x": struct{}{}}},
		"无法解析的地址": {Expression: "true", Response: &sdk.ExpressionResponse{URL: "http://[::1", Status: 200}},
	} {
		if _, err := sdk.EvaluateExpression(context.Background(), in); !errors.Is(err, sdk.ErrInvalidExpressionInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := sdk.EvaluateExpression(context.Background(), sdk.ExpressionInput{Expression: "response.nope"}); err == nil || errors.Is(err, sdk.ErrInvalidExpressionInput) || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("编译错误: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sdk.EvaluateExpression(ctx, sdk.ExpressionInput{Expression: "true"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消: %v", err)
	}
}
