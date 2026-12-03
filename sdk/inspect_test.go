package sdk_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cyberspacesec/gxx/sdk"
)

// InspectRule 不创建 Engine，元数据与 Engine.RuleCatalog 一致（来源路径与版本由加载方式决定，除外）。
func TestInspectRuleMatchesRuleCatalog(t *testing.T) {
	engine, err := sdk.NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	catalog, err := engine.RuleCatalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]sdk.RuleMetadata, len(catalog))
	for _, metadata := range catalog {
		byID[metadata.Info.ID] = metadata
	}
	inspected := 0
	err = filepath.WalkDir("../fingerYaml", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		got := sdk.InspectRule(content, sdk.ValidateOptions{Strict: true})
		if got.Metadata == nil || len(got.Diagnostics) != 0 {
			t.Fatalf("%s: 内置规则应能加载且没有诊断: %+v", path, got.Diagnostics)
		}
		want, exists := byID[got.Metadata.Info.ID]
		if !exists {
			t.Fatalf("%s: 规则目录中没有 %s", path, got.Metadata.Info.ID)
		}
		rel, _ := filepath.Rel("../fingerYaml", path)
		got.Metadata.Info.Source.Path, got.Metadata.Info.Source.Version = filepath.ToSlash(rel), want.Info.Source.Version
		if !reflect.DeepEqual(*got.Metadata, want) {
			t.Fatalf("%s: InspectRule 与 RuleCatalog 不一致:\n got %+v\nwant %+v", path, *got.Metadata, want)
		}
		inspected++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if inspected != len(catalog) {
		t.Fatalf("检查了 %d 个文件，规则目录有 %d 条", inspected, len(catalog))
	}
}

// 无法加载的规则没有元数据；只有规范性问题的规则仍返回元数据与待补充项。
func TestInspectRuleLoadability(t *testing.T) {
	tcp := "id: ssh-banner\ninfo:\n  name: ssh\nrules:\n  r0:\n    request:\n      type: tcp\n      host: \"[{{domain}}]:22\"\n    expression: response.raw.bcontains(b\"SSH-\")\nexpression: r0()\n"
	for name, tc := range map[string]struct {
		content string
		opts    sdk.ValidateOptions
		code    string
	}{
		"YAML 无法解析": {"rules: [", sdk.ValidateOptions{}, "yaml"},
		"不支持的请求类型":  {strings.Replace(tcp, "type: tcp", "type: ssl", 1), sdk.ValidateOptions{}, "yaml"},
		"违反规则策略":    {tcp, sdk.ValidateOptions{Policy: sdk.RulePolicy{AllowTypes: []string{"http"}}}, "policy-type"},
	} {
		t.Run(name, func(t *testing.T) {
			got := sdk.InspectRule([]byte(tc.content), tc.opts)
			if got.Metadata != nil || !slices.ContainsFunc(got.Diagnostics, func(d sdk.Diagnostic) bool { return d.Code == tc.code && d.Severity == "error" }) {
				t.Fatalf("应无元数据并报告 %s: %+v", tc.code, got)
			}
		})
	}
	got := sdk.InspectRule([]byte(tcp), sdk.ValidateOptions{Strict: true})
	if got.Metadata == nil || got.Metadata.Info.ID != "ssh-banner" || got.Metadata.Transport != "tcp" {
		t.Fatalf("可加载的规则应有元数据: %+v", got)
	}
	if !slices.Contains(got.Metadata.MissingMetadata, sdk.MissingProduct) || !slices.Contains(got.Metadata.MissingMetadata, sdk.MissingServices) {
		t.Fatalf("应列出待补充的产品与服务声明: %v", got.Metadata.MissingMetadata)
	}
	if !slices.ContainsFunc(got.Diagnostics, func(d sdk.Diagnostic) bool { return d.Code == "missing-product" }) {
		t.Fatalf("严格模式应报告缺少产品声明: %+v", got.Diagnostics)
	}
	if got.Metadata.Info.Source.SHA256 == "" || got.Metadata.Info.Source.Path != "" {
		t.Fatalf("来源应只有内容摘要: %+v", got.Metadata.Info.Source)
	}
}
