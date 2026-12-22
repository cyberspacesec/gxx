package utils

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	finger2 "github.com/cyberspacesec/gxx/pkg/finger"
)

// 内置规则库里每条表达式都必须能编译：加载时编译失败的指纹会退回逐条动态求值，
// 表达式写错不会报错，只会永远不命中。
func TestBuiltinExpressionsCompile(t *testing.T) {
	rules, err := GetEmbeddedFingerYaml()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		for _, failed := range finger2.CheckExpressions(rule) {
			t.Errorf("%s 规则 %q 的表达式 %q 编译失败: %v", rule.Id, failed.Rule, failed.Expression, failed.Err)
		}
	}
}

// 内置库几乎都匹配入口页，入口响应由全部规则共用。匹配其他路径、方法或请求头的规则会让每个
// 目标多发请求，只有下列规则允许这样做；新增时先确认入口页确实没有可用的特征。
func TestBuiltinRulesRequestOnlyEntryPage(t *testing.T) {
	allowed := map[string][]string{
		"alibaba-nacos": {"GET /nacos/"},                       // 应用部署在 /nacos/，根路径返回 404
		"etcd":          {"GET /version"},                      // 根路径返回 404
		"apache-shiro":  {"POST / +headers", "GET / +headers"}, // 携带 rememberMe Cookie 才返回特征
		"hfish-console": {"GET /web/"},                         // 根路径为 404 page not found 时才请求
	}
	found := map[string][]string{}
	for id, rule := range builtinRules(t) {
		for _, sub := range rule.Rules {
			request := sub.Value.Request
			if request.Type != "" && request.Type != "http" {
				continue // TCP 规则由 services 声明，见 sdk/honeypot_tcp_test.go
			}
			description := request.Method + " " + request.Path
			if len(request.Headers) > 0 || request.Raw != "" || request.Body != "" {
				description += " +headers"
			}
			if description != "GET /" {
				found[id] = append(found[id], description)
			}
		}
	}
	if !maps.EqualFunc(found, allowed, slices.Equal[[]string]) {
		t.Fatalf("向入口页之外发送请求的规则变化:\n实际 %v\n允许 %v", found, allowed)
	}
}

// foldText 去掉空白与标点并统一大小写，用于比较只差空格、大小写或标点的写法。
func foldText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, text)
}

var singleContains = regexp.MustCompile(`^response\.(body|raw_header)\.ibcontains\(b"((?:[^"\\]|\\.)*)"\)$`)

// 同一条规则内以“或”连接的单一包含条件，一条的特征包含另一条的特征时，前者永远不会带来新的命中。
func TestBuiltinRulesHaveNoCoveredConditions(t *testing.T) {
	for id, rule := range builtinRules(t) {
		var keys []string
		for _, sub := range rule.Rules {
			keys = append(keys, sub.Key+"()")
		}
		if strings.Join(strings.Fields(rule.Expression), "") != strings.Join(keys, "||") {
			continue
		}
		type condition struct{ key, field, text string }
		var conditions []condition
		for _, sub := range rule.Rules {
			request := sub.Value.Request
			match := singleContains.FindStringSubmatch(strings.TrimSpace(sub.Value.Expression))
			if match == nil || request.Path != "/" || request.Method != "GET" || len(request.Headers) > 0 || len(sub.Value.Output) > 0 {
				continue
			}
			conditions = append(conditions, condition{sub.Key, match[1], strings.ToLower(match[2])})
		}
		for i, narrow := range conditions {
			for j, wide := range conditions {
				if i != j && narrow.field == wide.field && strings.Contains(narrow.text, wide.text) {
					t.Errorf("%s 的 %s 已被 %s 覆盖: %q ⊇ %q", id, narrow.key, wide.key, narrow.text, wide.text)
				}
			}
		}
	}
}

var containsLiteral = regexp.MustCompile(`\.i?b?contains\(b?"((?:[^"\\]|\\.)*)"\)`)

// 特征首尾的空格只有在分隔单词（如 "WordPress "）或运算符（如 " = "）时才有意义，其余多半是
// 收录时带进来的：原文没有这个空格时规则永远不会命中。
func TestBuiltinLiteralsHaveNoStrayEdgeSpaces(t *testing.T) {
	separates := func(char byte) bool {
		return char < 0x80 && (unicode.IsLetter(rune(char)) || unicode.IsDigit(rune(char)) || strings.IndexByte("=+-:,'.(\\", char) >= 0)
	}
	for id, rule := range builtinRules(t) {
		for _, sub := range rule.Rules {
			for _, match := range containsLiteral.FindAllStringSubmatch(sub.Value.Expression, -1) {
				text := match[1]
				trimmed := strings.TrimSpace(text)
				if trimmed == "" || trimmed == text {
					continue
				}
				left, right := !strings.HasPrefix(text, trimmed), !strings.HasSuffix(text, trimmed)
				if left && !separates(trimmed[0]) || right && !separates(trimmed[len(trimmed)-1]) {
					t.Errorf("%s 的 %s 首尾有多余的空格: %q", id, sub.Key, text)
				}
			}
		}
	}
}

// 只差空格、大小写或标点的写法不应成为两条规则：规则名称、产品名称（含别名）与单一条件都按归一后的
// 文本比较。同一特征确实属于不同产品时在 shared 中说明原因。
func TestBuiltinLibraryHasNoNearDuplicateRules(t *testing.T) {
	shared := map[string]string{
		"xunruicms": "Dayrui CMS 的通用特征无法区分同一内核的 FineCMS、POSCMS 与迅睿CMS，别名列出三者",
		"迅睿cms":     "同上",
		"finecms":   "同上",
		"poscms":    "同上",
	}
	rules := builtinRules(t)
	names, products, conditions := map[string]string{}, map[string]string{}, map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		rule := rules[id]
		if key := foldText(rule.Info.Name); names[key] != "" {
			t.Errorf("规则 %s 与 %s 的名称只差空格、大小写或标点: %q", id, names[key], rule.Info.Name)
		} else {
			names[key] = id
		}
		product := rule.Info.Product
		for _, name := range append([]string{product.Name}, product.Aliases...) {
			key := foldText(name)
			if owner := products[key]; owner != "" && owner != product.ID && shared[key] == "" {
				t.Errorf("产品 %s 与 %s 使用同一名称 %q", product.ID, owner, name)
			}
			products[key] = product.ID
		}
		if product.Identity == "signal" {
			continue
		}
		for _, sub := range rule.Rules {
			match := singleContains.FindStringSubmatch(strings.TrimSpace(sub.Value.Expression))
			if match == nil || len(foldText(match[2])) < 6 {
				continue
			}
			key := fmt.Sprintf("%s %s %s:%s", sub.Value.Request.Method, sub.Value.Request.Path, match[1], foldText(match[2]))
			if owner := conditions[key]; owner != "" && owner != id {
				t.Errorf("规则 %s 与 %s 的条件只差空格、大小写或标点: %s", id, owner, match[2])
			}
			conditions[key] = id
		}
	}
}
