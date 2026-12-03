package service

import (
	"strings"

	"github.com/cyberspacesec/gxx/sdk"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
)

// YAMLService 用 sdk.ValidateRule 校验指纹 YAML，不发请求。
type YAMLService struct{}

// NewYAMLService 返回 YAMLService。
func NewYAMLService() *YAMLService { return &YAMLService{} }

// Validate 以严格模式校验 content，再按是否影响运行把诊断分为错误与标准格式提示。
func (s *YAMLService) Validate(content string) *model.ValidateYAMLOutput {
	errs, warnings := splitDiagnostics(sdk.ValidateRule([]byte(content), sdk.ValidateOptions{Strict: true}))
	return &model.ValidateYAMLOutput{Valid: len(errs) == 0, Standard: len(errs)+len(warnings) == 0, Errors: errs, Warnings: warnings}
}

// blocking 判断诊断是否使规则无法加载或无法正确求值：YAML 无法解析（含不支持的请求类型）、
// 没有子规则、缺少或无法编译表达式、违反规则策略。其余诊断（规则标识、名称、产品与服务声明、
// 未知键）不影响运行，只是不符合指纹标准格式。
func blocking(code string) bool {
	switch code {
	case "yaml", "missing-rules", "missing-expression", "expression-compile":
		return true
	}
	return strings.HasPrefix(code, "policy-")
}

// splitDiagnostics 把 SDK 诊断分为错误与提示；两者都不为 nil，便于前端直接遍历。
func splitDiagnostics(found []sdk.Diagnostic) (errs, warnings []model.Diagnostic) {
	errs, warnings = []model.Diagnostic{}, []model.Diagnostic{}
	for _, d := range found {
		item := model.Diagnostic{Code: d.Code, Field: d.Field, Message: d.Message, Line: d.Line, Column: d.Column}
		if blocking(d.Code) {
			errs = append(errs, item)
		} else {
			warnings = append(warnings, item)
		}
	}
	return errs, warnings
}
