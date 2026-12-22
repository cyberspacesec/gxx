package cel

import (
	"slices"
	"testing"
)

func TestRequiredRules(t *testing.T) {
	keys := []string{"r0", "r1", "r2"}
	for expression, want := range map[string][]string{
		"r0()":                           {"r0"},
		"r0() && r1()":                   {"r0", "r1"},
		"r0() || r1()":                   nil,
		"r0() && (r1() || r2())":         {"r0"},
		"r0() && r1() || r0() && r2()":   {"r0"},
		"(r2() && r0()) && r1()":         {"r0", "r1", "r2"},
		"r0() && !r1()":                  {"r0"},
		"!(r0() && r1())":                nil,
		"r0() ? r1() : r2()":             nil,
		"true || r0()":                   nil,
		`r0() && response.status == 200`: {"r0"},
		"r0() && unknown()":              {"r0"},
		"r0() && r0()":                   {"r0"},
		"r0( &&":                         nil,
	} {
		if got := RequiredRules(expression, keys); !slices.Equal(got, want) {
			t.Errorf("%s: 得到 %v，期望 %v", expression, got, want)
		}
	}
}
