package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/cyberspacesec/gxx/sdk"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/response"
)

// CELService 用 sdk.EvaluateExpression 在给定的请求、响应与变量上求值单个 CEL 表达式，
// 环境、自定义函数与 request / response 的构造方式与扫描相同。
type CELService struct{}

// NewCELService 返回 CELService。
func NewCELService() *CELService { return &CELService{} }

// celEvaluateTimeout 限制一次求值的时长，sleep 等阻塞函数随之取消。
const celEvaluateTimeout = 10 * time.Second

// Evaluate 求值 in.Expression。输入无效、表达式无法编译或运行出错时返回 400。
func (s *CELService) Evaluate(ctx context.Context, in *model.EvaluateCELInput) (*model.EvaluateCELOutput, error) {
	if in == nil || strings.TrimSpace(in.Expression) == "" {
		return nil, response.NewBadRequest("表达式不能为空")
	}
	input, err := expressionInput(in)
	if err != nil {
		return nil, response.NewBadRequest(err.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, celEvaluateTimeout)
	defer cancel()
	result, err := sdk.EvaluateExpression(ctx, input)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, response.NewBadRequest(fmt.Sprintf("求值超过 %s，已中止", celEvaluateTimeout))
		}
		return nil, response.NewBadRequest(err.Error())
	}
	out := &model.EvaluateCELOutput{Result: celText(result.Value), Type: result.Type}
	for _, evidence := range result.Evidence {
		out.Evidence = append(out.Evidence, convertEvidence(evidence))
	}
	return out, nil
}

// expressionInput 把 API 的请求、响应与变量转为 SDK 的输入。
func expressionInput(in *model.EvaluateCELInput) (sdk.ExpressionInput, error) {
	input := sdk.ExpressionInput{Expression: in.Expression}
	if len(in.Variables) > 0 {
		input.Variables = make(map[string]any, len(in.Variables))
		for name, value := range in.Variables {
			converted, err := celVariable(value)
			if err != nil {
				return input, fmt.Errorf("变量 %s：%w", name, err)
			}
			input.Variables[name] = converted
		}
	}
	if req := in.Request; req != nil {
		input.Request = &sdk.ExpressionRequest{URL: req.URL, Method: req.Method, Header: canonicalHeader(req.Headers), Body: []byte(req.Body)}
	}
	if resp := in.Response; resp != nil {
		body, raw := []byte(resp.Body), []byte(resp.Raw)
		switch resp.Encoding {
		case "":
		case "base64":
			var err error
			if body, err = base64.StdEncoding.DecodeString(resp.Body); err != nil {
				return input, fmt.Errorf("response.body 不是有效的 Base64：%w", err)
			}
			if raw, err = base64.StdEncoding.DecodeString(resp.Raw); err != nil {
				return input, fmt.Errorf("response.raw 不是有效的 Base64：%w", err)
			}
		default:
			return input, fmt.Errorf("不支持的编码 %q，只支持 base64", resp.Encoding)
		}
		input.Response = &sdk.ExpressionResponse{URL: resp.URL, Status: resp.Status, Header: canonicalHeader(resp.Headers), HeaderOrder: resp.HeaderOrder,
			Body: body, Raw: raw, Latency: time.Duration(resp.Latency) * time.Millisecond, IconHash: resp.IconHash,
			TLSVersion: resp.TLSVersion, CipherSuite: resp.CipherSuite, JA3S: resp.JA3S, JARM: resp.JARM}
	}
	return input, nil
}

// celVariable 把 JSON 值转为 set 变量的取值：整数按 int 声明（与 set 中的数字一致），数组须全为字符串，
// 对象的值须全为字符串。
func celVariable(value any) (any, error) {
	switch value := value.(type) {
	case string, bool:
		return value, nil
	case float64:
		if value == math.Trunc(value) && math.Abs(value) < 1<<53 {
			return int64(value), nil
		}
		return value, nil
	case []any:
		out := make([]string, len(value))
		for index, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil, errors.New("数组的元素须为字符串")
			}
			out[index] = text
		}
		return out, nil
	case map[string]any:
		out := make(map[string]string, len(value))
		for key, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil, errors.New("对象的值须为字符串")
			}
			out[key] = text
		}
		return out, nil
	}
	return nil, fmt.Errorf("不支持的类型 %T", value)
}

// canonicalHeader 把头部名称转为规范形式，与扫描时 net/http 的响应头一致。
func canonicalHeader(headers map[string][]string) http.Header {
	out := make(http.Header, len(headers))
	for name, values := range headers {
		for _, value := range values {
			out.Add(name, value)
		}
	}
	return out
}

// celText 返回结果的文本形式：字符串与文本字节原样，二进制字节为十六进制转储，其他值为 JSON。
func celText(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case []byte:
		return displayBody(value)
	case nil:
		return "null"
	case bool, int64, uint64, float64:
		return fmt.Sprint(value)
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(data)
}

// convertEvidence 把 SDK 的匹配证据转为 API 模型。
func convertEvidence(evidence sdk.MatchEvidence) model.Evidence {
	return model.Evidence{Expression: evidence.Expression, Field: evidence.Field, Matched: evidence.Matched,
		Snippet: evidence.Snippet, Encoding: evidence.Encoding, Truncated: evidence.Truncated, Value: evidence.Value}
}
