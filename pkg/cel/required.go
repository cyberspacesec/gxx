package cel

import (
	"slices"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
)

// RequiredRules 返回总表达式成立时必须成立的子规则（keys 中的名称，按 keys 的顺序）。
// 这些子规则中任一条不成立，总表达式就不可能成立。
//
// “&&” 取两侧的并集，“||” 取两侧的交集；取反、条件表达式等其他写法不作推断。表达式无法解析时返回 nil。
func RequiredRules(expression string, keys []string) []string {
	tree, issues := getBaseEnv().Parse(expression)
	if issues != nil && issues.Err() != nil {
		return nil
	}
	found := requiredRules(tree.NativeRep().Expr())
	var required []string
	for _, key := range keys {
		if slices.Contains(found, key) && !slices.Contains(required, key) {
			required = append(required, key)
		}
	}
	return required
}

func requiredRules(expr ast.Expr) []string {
	if expr.Kind() != ast.CallKind {
		return nil
	}
	call := expr.AsCall()
	switch {
	case call.FunctionName() == operators.LogicalAnd:
		return append(requiredRules(call.Args()[0]), requiredRules(call.Args()[1])...)
	case call.FunctionName() == operators.LogicalOr:
		right := requiredRules(call.Args()[1])
		return slices.DeleteFunc(requiredRules(call.Args()[0]), func(key string) bool { return !slices.Contains(right, key) })
	case !call.IsMemberFunction() && len(call.Args()) == 0:
		return []string{call.FunctionName()}
	}
	return nil
}
