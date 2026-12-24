package service

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing/fstest"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cyberspacesec/gxx/sdk"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/response"
)

// FingerService 用 SDK 按扫描的方式运行单条指纹规则，返回每条子规则的中间结果。
type FingerService struct{}

// NewFingerService 返回 FingerService。
func NewFingerService() *FingerService { return &FingerService{} }

const (
	defaultRunTimeout = 10 * time.Second
	// maxRunDuration 是一次运行的总时长上限，小于 HTTP server 的 60 秒写超时，
	// 使超时的运行仍能返回结果而不是断开连接。
	maxRunDuration = 55 * time.Second
	// maxRunExchanges 是运行面板保留的交换记录数。
	maxRunExchanges = 500
	// ruleFileName 是运行时内存文件系统中的规则文件名。
	ruleFileName = "rule.yaml"
)

// Run 用 sdk.Engine.DebugRule 对目标只执行这一条规则：入口跳转链、请求缓存、求值与产品
// 版本提取都与扫描相同。规则无法加载时返回 400，原因与 YAML 校验的错误一致。
func (s *FingerService) Run(ctx context.Context, in *model.RunFingerprintInput) (*model.RunFingerprintOutput, error) {
	if in == nil {
		return nil, response.NewBadRequest("缺少请求参数")
	}
	if strings.TrimSpace(in.YAML) == "" {
		return nil, response.NewBadRequest("YAML 内容为空")
	}
	target := strings.TrimSpace(in.Target)
	if target == "" {
		return nil, response.NewBadRequest("目标地址不能为空")
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = defaultRunTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, maxRunDuration)
	defer cancel()

	options := []sdk.Option{
		sdk.WithRuleFS(fstest.MapFS{ruleFileName: {Data: []byte(in.YAML)}}, "."),
		sdk.WithTimeout(timeout),
		sdk.WithInsecureSkipVerify(!in.VerifyTLS),
	}
	if proxy := strings.TrimSpace(in.Proxy); proxy != "" {
		options = append(options, sdk.WithProxy(proxy))
	}
	engine, err := sdk.NewEngine(ctx, options...)
	if err != nil {
		return nil, response.NewBadRequest("规则无法加载：" + strings.TrimPrefix(err.Error(), sdk.ErrEngineNotReady.Error()+": "))
	}
	defer engine.Close()

	catalog, err := engine.RuleCatalog(ctx)
	if err != nil {
		return nil, err
	}
	if len(catalog) != 1 {
		return nil, fmt.Errorf("运行需要恰好一条规则，实际加载了 %d 条", len(catalog))
	}
	rule := catalog[0]

	// 回调在发出请求的协程中串行执行，无需加锁。
	var exchanges []model.Exchange
	digests := make(map[int]string)
	observer := sdk.ScanObserver(func(ex sdk.Exchange) {
		exchanges = append(exchanges, convertExchange(ex))
		digests[ex.Sequence] = ex.BodySHA256
	}, sdk.ExchangeLimits{MaxExchanges: maxRunExchanges})

	debug, err := engine.DebugRule(ctx, target, rule.Info.ID, observer)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("运行中断：%w", ctxErr)
		}
		return nil, response.NewBadRequest(err.Error())
	}

	out := &model.RunFingerprintOutput{
		RuleID:             rule.Info.ID,
		Expression:         rule.Expression,
		Matched:            debug.Match != nil,
		Completed:          debug.Evaluation.Completed,
		Product:            convertProduct(rule.Info.Product),
		SubRules:           make([]model.SubRuleRun, 0, len(debug.SubRules)),
		Exchanges:          exchanges,
		ExchangesTruncated: len(exchanges) >= maxRunExchanges,
	}
	if out.Exchanges == nil {
		out.Exchanges = []model.Exchange{}
	}
	if match := debug.Match; match != nil {
		out.ProductVersion = match.ProductVersion
		out.ProductVersions = match.ProductVersions
		out.VersionConflict = match.VersionConflict
		if product := convertProduct(match.Info.Product); product != nil {
			out.Product = product
		}
	}
	for _, failure := range debug.Evaluation.Failures {
		out.Failures = append(out.Failures, convertFailure(failure))
	}
	for _, sub := range debug.SubRules {
		item := model.SubRuleRun{Key: sub.Key, Expression: sub.Expression, Result: sub.Result, Outputs: sub.Outputs, Exchanges: []int{}}
		for _, evidence := range sub.Evidence {
			item.Evidence = append(item.Evidence, convertEvidence(evidence))
		}
		if sub.Failure != nil {
			failure := convertFailure(*sub.Failure)
			item.Failure = &failure
		}
		for _, ex := range sub.Exchanges {
			item.Exchanges = append(item.Exchanges, ex.Sequence)
			// 记录数达到上限后观察者不再收到新记录，子规则自己的记录仍然保留。
			if !slices.ContainsFunc(out.Exchanges, func(known model.Exchange) bool { return known.Sequence == ex.Sequence }) {
				out.Exchanges = append(out.Exchanges, convertExchange(ex))
				digests[ex.Sequence] = ex.BodySHA256
			}
		}
		out.SubRules = append(out.SubRules, item)
	}
	slices.SortFunc(out.Exchanges, func(a, b model.Exchange) int { return a.Sequence - b.Sequence })
	fillEntryResponseFields(out.Exchanges, digests)
	return out, nil
}

// fillEntryResponseFields 为入口跳转链各页的原始记录补上规则看到的 response 字段：这些记录在构造
// 规则响应之前生成，没有 ResponseFields；规则复用同一页面时的 Cached 记录有。按地址、状态码与正文
// 摘要找到同一页面的记录，取值一致时补上，使 CEL 调试选中任一记录都与规则看到的相同。
func fillEntryResponseFields(exchanges []model.Exchange, digests map[int]string) {
	type page struct {
		url    string
		status int
		digest string
	}
	known := make(map[page]*model.ResponseFields)
	conflict := make(map[page]bool)
	for _, ex := range exchanges {
		if ex.ResponseFields == nil || digests[ex.Sequence] == "" {
			continue
		}
		key := page{ex.URL, ex.StatusCode, digests[ex.Sequence]}
		if prev, ok := known[key]; ok && *prev != *ex.ResponseFields {
			conflict[key] = true
		}
		known[key] = ex.ResponseFields
	}
	for i := range exchanges {
		ex := &exchanges[i]
		if ex.ResponseFields != nil || ex.Kind != string(sdk.RequestHTTP) || digests[ex.Sequence] == "" {
			continue
		}
		key := page{ex.URL, ex.StatusCode, digests[ex.Sequence]}
		if fields, ok := known[key]; ok && !conflict[key] {
			copied := *fields
			ex.ResponseFields = &copied
		}
	}
}

func convertFailure(failure sdk.EvaluationFailure) model.Failure {
	return model.Failure{SubRule: failure.SubRule, Stage: string(failure.Stage), Message: failure.Message}
}

// convertProduct 把 SDK 的产品信息转为 API 模型；未声明产品时返回 nil。
func convertProduct(product *sdk.ProductInfo) *model.Product {
	if product == nil {
		return nil
	}
	return &model.Product{ID: product.ID, Name: product.Name, Vendor: product.Vendor, Category: product.Category,
		Identity: product.Identity, Assurance: product.Assurance, Tags: product.Tags, Aliases: product.Aliases,
		CPE: product.CPE, References: product.References, Description: product.Description}
}

// convertExchange 把交换记录转为可直接展示的请求与响应报文。
func convertExchange(ex sdk.Exchange) model.Exchange {
	out := model.Exchange{Sequence: ex.Sequence, Kind: string(ex.Kind), SubRule: ex.SubRule, Method: ex.Method, URL: ex.URL,
		Redirect: ex.Redirect, StatusCode: ex.StatusCode, LatencyMs: ex.Latency.Milliseconds(), Cached: ex.Cached,
		BodyBytes: ex.BodyBytes, BodyTruncated: ex.BodyTruncated, RequestBodyTruncated: ex.RequestBodyTruncated}
	if ex.Err != nil {
		out.Error = ex.Err.Error()
	}
	if len(ex.ResponseBody) > 0 && !isText(ex.ResponseBody) {
		out.ResponseBodyBase64 = base64.StdEncoding.EncodeToString(ex.ResponseBody)
	}
	if fields := ex.ResponseFields; fields != nil {
		out.ResponseFields = &model.ResponseFields{IconHash: fields.IconHash, TLSVersion: fields.TLSVersion, CipherSuite: fields.CipherSuite, JA3S: fields.JA3S, JARM: fields.JARM}
	}
	switch ex.Kind {
	case sdk.RequestTCP, sdk.RequestUDP, sdk.RequestTLS:
		out.RequestRaw = displayBody(ex.RequestBody)
		out.ResponseRaw = displayBody(ex.ResponseBody)
	default:
		out.RequestRaw = httpRequestRaw(ex)
		if ex.StatusCode != 0 || len(ex.ResponseHeader) > 0 {
			out.ResponseRaw = httpResponseRaw(ex)
		}
	}
	return out
}

// httpRequestRaw 按 HTTP/1.1 报文格式写出请求行、请求头与请求正文。
func httpRequestRaw(ex sdk.Exchange) string {
	method := ex.Method
	if method == "" {
		method = http.MethodGet
	}
	target, host := ex.URL, ""
	if parsed, err := url.Parse(ex.URL); err == nil {
		target, host = parsed.RequestURI(), parsed.Host
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, target)
	if host != "" && ex.RequestHeader.Get("Host") == "" {
		fmt.Fprintf(&b, "Host: %s\r\n", host)
	}
	writeHeaders(&b, ex.RequestHeader, ex.RequestHeaderOrder)
	b.WriteString("\r\n")
	b.WriteString(displayBody(ex.RequestBody))
	return b.String()
}

// httpResponseRaw 写出状态行与响应头（见 responseHead）、空行与正文。
func httpResponseRaw(ex sdk.Exchange) string {
	return responseHead(ex.ResponseHead, ex.Proto, cmp.Or(ex.Status, fmt.Sprintf("%d %s", ex.StatusCode, http.StatusText(ex.StatusCode))), ex.ResponseHeader, ex.ResponseHeaderOrder) +
		"\r\n" + displayBody(ex.ResponseBody)
}

// responseHead 返回服务器发送的状态行与响应头原文，以换行结束；没有记录原文时（如由规则响应构造的
// 复用记录）按协议版本、状态与响应头写出。
func responseHead(head, proto, status string, header http.Header, order []string) string {
	if head != "" {
		return strings.ToValidUTF8(head, "\uFFFD") + "\r\n"
	}
	var b strings.Builder
	b.WriteString(cmp.Or(proto, "HTTP/1.1") + " " + status + "\r\n")
	writeHeaders(&b, header, order)
	return b.String()
}

// writeHeaders 先按 order 写出（保留发送顺序与名称的大小写），再按字母序写出其余的头。
// 名称先按原样查找（Raw 请求的头保留书写形式），找不到时按规范形式查找。
func writeHeaders(b *strings.Builder, header http.Header, order []string) {
	written := make(map[string]bool, len(header))
	write := func(name string) {
		key := name
		if _, ok := header[key]; !ok {
			key = http.CanonicalHeaderKey(name)
		}
		if written[key] {
			return
		}
		written[key] = true
		for _, value := range header[key] {
			fmt.Fprintf(b, "%s: %s\r\n", name, value)
		}
	}
	for _, name := range order {
		write(name)
	}
	keys := make([]string, 0, len(header))
	for name := range header {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	for _, name := range keys {
		write(name)
	}
}

// displayBody 返回可显示的正文：文本原样返回，二进制内容返回十六进制转储。
func displayBody(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if isText(body) {
		return string(body)
	}
	return hex.Dump(body)
}

// isText 判断内容是否为 UTF-8 文本：控制字符（制表、换行、回车除外）不超过 1%。
func isText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	control := 0
	for _, r := range string(data) {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			control++
		}
	}
	return control*100 <= len(data)
}
