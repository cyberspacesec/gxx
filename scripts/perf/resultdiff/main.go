// Command resultdiff 比较两次扫描的 JSON Lines 结果（gxx -json -o），按目标列出命中的规则与版本是否一致。
//
//	go run ./scripts/perf/resultdiff base.json head.json
//
// 两份结果一致时退出码为 0，否则列出前 20 处差异并以 1 退出。
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

type record struct {
	URL     string `json:"url"`
	Error   string `json:"error"`
	Matches []struct {
		Info struct {
			ID string `json:"id"`
		} `json:"info"`
		ProductVersion string `json:"product_version"`
	} `json:"matches"`
}

// load 返回 目标 → 命中摘要（规则@版本，排序后拼接），以及请求失败的目标数。
func load(path string) (map[string]string, int, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	out := map[string]string{}
	failed := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1<<20), 64<<20)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		var r record
		if err := json.Unmarshal(scanner.Bytes(), &r); err != nil {
			return nil, 0, fmt.Errorf("%s: %w", path, err)
		}
		if r.Error != "" {
			failed++
		}
		ids := make([]string, 0, len(r.Matches))
		for _, m := range r.Matches {
			ids = append(ids, m.Info.ID+"@"+m.ProductVersion)
		}
		slices.Sort(ids)
		out[r.URL] = strings.Join(ids, ",")
	}
	return out, failed, scanner.Err()
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "用法: resultdiff <基线结果.json> <对比结果.json>")
		os.Exit(2)
	}
	base, baseFailed, err := load(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	head, headFailed, err := load(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	urls := make([]string, 0, len(base)+len(head))
	for u := range base {
		urls = append(urls, u)
	}
	for u := range head {
		if _, ok := base[u]; !ok {
			urls = append(urls, u)
		}
	}
	slices.Sort(urls)
	matched := 0
	var diffs []string
	for _, u := range urls {
		b, inBase := base[u]
		h, inHead := head[u]
		if h != "" {
			matched++
		}
		if !inBase || !inHead || b != h {
			diffs = append(diffs, fmt.Sprintf("  %s\n    基线: %s\n    对比: %s", u, describe(b, inBase), describe(h, inHead)))
		}
	}
	fmt.Printf("目标 %d 个（基线 %d、对比 %d），对比结果中有命中的 %d 个，请求失败 基线 %d / 对比 %d，差异 %d 处\n",
		len(urls), len(base), len(head), matched, baseFailed, headFailed, len(diffs))
	if len(diffs) == 0 {
		return
	}
	for _, d := range diffs[:min(len(diffs), 20)] {
		fmt.Println(d)
	}
	os.Exit(1)
}

func describe(summary string, present bool) string {
	switch {
	case !present:
		return "（缺少该目标）"
	case summary == "":
		return "（无命中）"
	default:
		return summary
	}
}
