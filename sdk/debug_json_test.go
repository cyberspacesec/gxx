package sdk_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/cyberspacesec/gxx/sdk"
)

// debugServer 的入口 302 到登录页，/api 返回 JSON。
func debugServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>login</title>admin</html>"))
		case "/api":
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

const debugJSONRule = "id: probe\ninfo:\n  name: probe\nrules:\n" +
	"  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.body.bcontains(b\"admin\")\n" +
	"  r1:\n    request:\n      method: GET\n      path: /api\n    expression: response.status == 200\n" +
	"expression: r0() && r1()\n"

// RuleDebug 及其中的交换记录、求值记录可以直接序列化：字段名为 snake_case，与其他 SDK 类型一致。
func TestDebugRuleJSON(t *testing.T) {
	server := debugServer(t)
	e := newRuleEngine(t, map[string]string{"probe": debugJSONRule})
	debug, err := e.DebugRule(context.Background(), server.URL, "probe")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(debug)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SubRules []struct {
			Key       string                       `json:"key"`
			Exchanges []map[string]json.RawMessage `json:"exchanges"`
		} `json:"sub_rules"`
		Evaluation map[string]json.RawMessage `json:"evaluation"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"rule_id", "source_sha256", "completed", "matched"} {
		if _, ok := decoded.Evaluation[key]; !ok {
			t.Fatalf("evaluation 缺少 %s: %s", key, raw)
		}
	}
	if len(decoded.SubRules) != 2 || len(decoded.SubRules[0].Exchanges) != 1 || len(decoded.SubRules[1].Exchanges) != 1 {
		t.Fatalf("子规则与交换记录: %s", raw)
	}
	page := decoded.SubRules[0].Exchanges[0]
	for _, key := range []string{"sequence", "kind", "rule_id", "sub_rule", "method", "url", "status_code", "request_header", "response_header", "response_body", "body_bytes", "body_sha256", "latency", "cached", "response_fields"} {
		if _, ok := page[key]; !ok {
			t.Fatalf("交换记录缺少 %s: %s", key, raw)
		}
	}
	if bytes.Contains(raw, []byte(`"RuleID"`)) || bytes.Contains(raw, []byte(`"StatusCode"`)) {
		t.Fatalf("仍有未加标签的字段: %s", raw)
	}

	// 交换记录可以从 JSON 还原。
	want := debug.SubRules[1].Exchanges[0]
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got sdk.Exchange
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("还原的交换记录不同:\n got=%+v\nwant=%+v", got, want)
	}

	// 求值报告与失败原因同样使用 snake_case。
	failure, err := json.Marshal(sdk.EvaluationReport{Rules: []sdk.RuleEvaluation{{RuleID: "x", Failures: []sdk.EvaluationFailure{{RuleID: "x", SubRule: "r0", Stage: sdk.StageRequest, Message: "refused"}}}}})
	if err != nil || string(failure) != `{"complete":false,"rules":[{"rule_id":"x","source_sha256":"","completed":false,"matched":false,"failures":[{"rule_id":"x","sub_rule":"r0","stage":"request","message":"refused"}]}]}` {
		t.Fatalf("求值报告: %s %v", failure, err)
	}
}

// 交换记录的证书写作 DER（base64），错误写作文本，都能还原。
func TestExchangeJSONCertificatesAndError(t *testing.T) {
	server, cert := tlsFixture(t)
	var log exchangeLog
	e := newRuleEngine(t, map[string]string{"probe": debugJSONRule}, sdk.WithInsecureSkipVerify(true))
	if _, err := e.ScanWith(context.Background(), server.URL, sdk.ScanObserver(log.observe, sdk.ExchangeLimits{})); err != nil {
		t.Fatal(err)
	}
	pages := log.find(func(ex sdk.Exchange) bool { return len(ex.Certificates) > 0 })
	if len(pages) == 0 {
		t.Fatal("没有带证书的交换记录")
	}
	data, err := json.Marshal(pages[0])
	if err != nil {
		t.Fatal(err)
	}
	var restored sdk.Exchange
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if len(restored.Certificates) != 1 || !bytes.Equal(restored.Certificates[0].Raw, cert.Raw) {
		t.Fatalf("证书没有还原: %s", data)
	}

	failed := sdk.Exchange{Kind: sdk.RequestHTTP, URL: "http://127.0.0.1:1/", Err: errors.New("connect: connection refused")}
	data, err = json.Marshal(failed)
	if err != nil || !strings.Contains(string(data), `"error":"connect: connection refused"`) {
		t.Fatalf("错误文本: %s %v", data, err)
	}
	if err := json.Unmarshal(data, &restored); err != nil || restored.Err == nil || restored.Err.Error() != failed.Err.Error() {
		t.Fatalf("错误没有还原: %v %+v", err, restored)
	}
}

// 交换记录达到 MaxExchanges 后不再记录：受影响的子规则标记 ExchangesTruncated，没有受影响时为 false。
func TestDebugRuleExchangesTruncated(t *testing.T) {
	server := debugServer(t)
	e := newRuleEngine(t, map[string]string{"probe": debugJSONRule})
	full, err := e.DebugRule(context.Background(), server.URL, "probe")
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range full.SubRules {
		if sub.ExchangesTruncated || len(sub.Exchanges) != 1 {
			t.Fatalf("没有达到上限: %+v", sub)
		}
	}
	// 入口与跳转占满 2 条记录，子规则的记录都没有保留。
	var log exchangeLog
	limited, err := e.DebugRule(context.Background(), server.URL, "probe", sdk.ScanObserver(log.observe, sdk.ExchangeLimits{MaxExchanges: 2}))
	if err != nil {
		t.Fatal(err)
	}
	if limited.Match == nil || len(log.list) != 2 {
		t.Fatalf("结论与观察记录: match=%v exchanges=%d", limited.Match != nil, len(log.list))
	}
	for _, sub := range limited.SubRules {
		if !sub.ExchangesTruncated || len(sub.Exchanges) != 0 {
			t.Fatalf("达到上限: %+v", sub)
		}
	}
	raw, err := json.Marshal(limited.SubRules[0])
	if err != nil || !strings.Contains(string(raw), `"exchanges_truncated":true`) {
		t.Fatalf("JSON: %s %v", raw, err)
	}
}
