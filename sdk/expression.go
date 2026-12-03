package sdk

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	celgo "cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/cyberspacesec/gxx/pkg/cel"
	"github.com/cyberspacesec/gxx/pkg/finger"
	"github.com/cyberspacesec/gxx/utils/proto"
)

// ExpressionRequest 是 CEL 中 request 变量的来源。headers（键为小写，同名的多个值以 ", " 连接）、
// content_type、raw_header 与 raw 按扫描的方式生成。
type ExpressionRequest struct {
	URL    string
	Method string // 默认 GET
	Header http.Header
	Body   []byte
}

// ExpressionResponse 是 CEL 中 response 变量的来源。
//
// Status 不为 0 时是 HTTP 响应：headers（键为小写，同名的多个值以 ", " 连接）、content_type、
// raw_header（状态行与按 HeaderOrder 顺序写出的响应头）与 raw 按扫描的方式生成，正文按声明的字符集
// 转为 UTF-8，Raw 不使用。HeaderOrder 与 Exchange.ResponseHeaderOrder 相同：每行响应头一项，同名的
// 多行重复出现；没有列出的值按名称排序写在最后。Status 为 0 时是 TCP / UDP 响应：response 只有 Raw
// 与 TLS、JARM 字段，与扫描一致。
type ExpressionResponse struct {
	URL         string
	Status      int
	Header      http.Header
	HeaderOrder []string
	Body        []byte
	Raw         []byte
	Latency     time.Duration
	IconHash    string
	TLSVersion  string
	CipherSuite string
	JA3S        string
	JARM        string
}

// ExpressionInput 是 EvaluateExpression 的输入。Request、Response 为 nil 时对应变量的字段取零值。
//
// Variables 是 set 与 output 中定义的其他变量，取值为 string、bool、int、int64、float64、[]byte、
// []string 或 map[string]string；名称须是 CEL 标识符，不能是 request 或 response。
type ExpressionInput struct {
	Expression string
	Request    *ExpressionRequest
	Response   *ExpressionResponse
	Variables  map[string]any
}

// ExpressionResult 是表达式的值。
//
// Value 是 Go 值：bool、int64、uint64、float64、string、[]byte、[]any、map[string]any，null 为 nil；
// 对象（如 response.url）转为字段名到值的映射。Type 是 CEL 类型名，如 bool、string、map。
// Evidence 是实际求值分支中各谓词的匹配证据，与扫描的 MatchDetails 相同。
type ExpressionResult struct {
	Value             any             `json:"value"`
	Type              string          `json:"type"`
	Evidence          []MatchEvidence `json:"evidence,omitempty"`
	EvidenceTruncated bool            `json:"evidence_truncated,omitempty"`
}

var expressionIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// EvaluateExpression 在给定的请求、响应与变量上求值一个 CEL 表达式，使用与扫描相同的 CEL 环境与
// 自定义函数，不发出请求。ctx 取消时中止求值。
func EvaluateExpression(ctx context.Context, in ExpressionInput) (ExpressionResult, error) {
	if strings.TrimSpace(in.Expression) == "" {
		return ExpressionResult{}, fmt.Errorf("%w: expression is empty", ErrInvalidExpressionInput)
	}
	lib := cel.NewCustomLib()
	variables := make(map[string]any, len(in.Variables)+2)
	for name, value := range in.Variables {
		if name == "request" || name == "response" || !expressionIdentifier.MatchString(name) {
			return ExpressionResult{}, fmt.Errorf("%w: variable name %q is not allowed", ErrInvalidExpressionInput, name)
		}
		declared, converted, ok := expressionVariable(value)
		if !ok {
			return ExpressionResult{}, fmt.Errorf("%w: variable %s has unsupported type %T", ErrInvalidExpressionInput, name, value)
		}
		lib.UpdateCompileOption(name, declared)
		variables[name] = converted
	}
	request, err := expressionRequest(in.Request)
	if err != nil {
		return ExpressionResult{}, err
	}
	response, err := expressionResponse(in.Response)
	if err != nil {
		return ExpressionResult{}, err
	}
	variables["request"], variables["response"] = request, response

	lib.SetEvidenceEnabled(true)
	value, err := lib.EvaluateContext(ctx, in.Expression, variables)
	if err != nil {
		return ExpressionResult{}, err
	}
	result := ExpressionResult{Value: nativeValue(value), Type: value.Type().TypeName()}
	evidence, truncated := lib.Evidence(variables)
	for _, item := range evidence {
		result.Evidence = append(result.Evidence, MatchEvidence(item))
	}
	result.EvidenceTruncated = truncated
	return result, nil
}

// expressionVariable 返回变量在 CEL 中声明的类型与传入的值。
func expressionVariable(value any) (*celgo.Type, any, bool) {
	switch value := value.(type) {
	case string:
		return celgo.StringType, value, true
	case bool:
		return celgo.BoolType, value, true
	case int:
		return celgo.IntType, int64(value), true
	case int64:
		return celgo.IntType, value, true
	case float64:
		return celgo.DoubleType, value, true
	case []byte:
		return celgo.BytesType, value, true
	case []string:
		return celgo.ListType(celgo.StringType), value, true
	case map[string]string:
		return celgo.MapType(celgo.StringType, celgo.StringType), value, true
	}
	return nil, nil, false
}

func parseExpressionURL(field, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidExpressionInput, field, err)
	}
	return u, nil
}

func expressionRequest(in *ExpressionRequest) (*proto.Request, error) {
	if in == nil {
		return &proto.Request{}, nil
	}
	u, err := parseExpressionURL("request.url", in.URL)
	if err != nil {
		return nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	return finger.NewRequestVariable(method, u, in.Header, in.Body), nil
}

func expressionResponse(in *ExpressionResponse) (*proto.Response, error) {
	if in == nil {
		return &proto.Response{}, nil
	}
	var out *proto.Response
	if in.Status == 0 {
		out = &proto.Response{Raw: in.Raw}
	} else {
		u, err := parseExpressionURL("response.url", in.URL)
		if err != nil {
			return nil, err
		}
		header := in.Header
		if header == nil {
			header = http.Header{}
		}
		resp := &http.Response{
			StatusCode: in.Status,
			Status:     strings.TrimSpace(fmt.Sprintf("%d %s", in.Status, http.StatusText(in.Status))),
			Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header:  header,
			Request: &http.Request{Method: http.MethodGet, URL: u},
		}
		out = finger.NewResponseVariable(resp, in.HeaderOrder, in.Body, in.Latency.Milliseconds())
		out.IconHash = in.IconHash
	}
	out.TlsVersion, out.CipherSuite, out.Ja3S, out.Jarm = in.TLSVersion, in.CipherSuite, in.JA3S, in.JARM
	return out, nil
}

// nativeValue 把 CEL 的值转为 Go 值，对象转为字段名到值的映射。
func nativeValue(value ref.Val) any {
	switch value := value.(type) {
	case types.Bool:
		return bool(value)
	case types.Int:
		return int64(value)
	case types.Uint:
		return uint64(value)
	case types.Double:
		return float64(value)
	case types.String:
		return string(value)
	case types.Bytes:
		return []byte(value)
	case types.Null:
		return nil
	case traits.Lister:
		out := []any{}
		for it := value.Iterator(); it.HasNext() == types.True; {
			out = append(out, nativeValue(it.Next()))
		}
		return out
	case traits.Mapper:
		out := map[string]any{}
		for it := value.Iterator(); it.HasNext() == types.True; {
			key := it.Next()
			out[fmt.Sprint(nativeValue(key))] = nativeValue(value.Get(key))
		}
		return out
	}
	if message, ok := value.Value().(protoreflect.ProtoMessage); ok {
		if indexer, ok := value.(traits.Indexer); ok {
			out := map[string]any{}
			fields := message.ProtoReflect().Descriptor().Fields()
			for index := range fields.Len() {
				name := string(fields.Get(index).Name())
				out[name] = nativeValue(indexer.Get(types.String(name)))
			}
			return out
		}
	}
	return value.Value()
}
