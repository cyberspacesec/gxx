// Command ideapi 核对 GXX IDE 后端接口的功能并统计耗时，供发版前检查使用。
//
// 需要先启动 headless 后端与本地站点（scripts/perf/fixture，默认端口 18100 起）：
//
//	GXX_IDE_TOKEN=<令牌> gxx-ide -headless -port 19527
//	go run ./scripts/perf/ideapi -api http://127.0.0.1:19527 -token <令牌> -lib fingerYaml
//
// 只访问 127.0.0.1；保存、删除只在临时目录中进行。全部通过时退出码为 0。
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var (
	api   string
	token string
	fails []string
)

type envelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// call 发送请求，返回状态码、响应信封与耗时。
func call(method, path string, body any, query url.Values, auth string) (int, envelope, time.Duration) {
	target := api + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return 0, envelope{Message: err.Error()}, elapsed
	}
	defer resp.Body.Close()
	var out envelope
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, elapsed
}

func authed(method, path string, body any, query url.Values) (int, envelope, time.Duration) {
	return call(method, path, body, query, token)
}

func check(name string, ok bool, detail ...any) {
	if ok {
		fmt.Println("PASS", name)
		return
	}
	fmt.Println("FAIL", name, fmt.Sprint(detail...))
	fails = append(fails, name)
}

// timed 重复执行 n 次并输出中位数、p95 与最大耗时。
func timed(name string, n int, fn func() time.Duration) {
	samples := make([]time.Duration, n)
	for i := range samples {
		samples[i] = fn()
	}
	slices.Sort(samples)
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	fmt.Printf("TIME %s: n=%d p50=%.1fms p95=%.1fms max=%.1fms\n", name, n, ms(samples[n/2]), ms(samples[min(n-1, n*95/100)]), ms(samples[n-1]))
}

func decode[T any](raw json.RawMessage) T {
	var v T
	_ = json.Unmarshal(raw, &v)
	return v
}

type diagnostic struct {
	Line int `json:"line"`
}

type validation struct {
	Valid    bool         `json:"valid"`
	Standard bool         `json:"standard"`
	Errors   []diagnostic `json:"errors"`
}

type ruleFile struct {
	RelPath  string       `json:"relPath"`
	Errors   []diagnostic `json:"errors"`
	Warnings []diagnostic `json:"warnings"`
}

type catalog struct {
	Files  []ruleFile `json:"files"`
	Issues []any      `json:"issues"`
}

type runOutput struct {
	Matched        bool   `json:"matched"`
	ProductVersion string `json:"productVersion"`
	Exchanges      []any  `json:"exchanges"`
}

type sendOutput struct {
	Status   int    `json:"status"`
	Title    string `json:"title"`
	FinalURL string `json:"finalUrl"`
}

func main() {
	flag.StringVar(&api, "api", "http://127.0.0.1:19527", "IDE 后端地址")
	flag.StringVar(&token, "token", os.Getenv("GXX_IDE_TOKEN"), "访问令牌，默认取 GXX_IDE_TOKEN")
	lib := flag.String("lib", "fingerYaml", "内置指纹目录")
	siteBase := flag.Int("site-base", 18100, "本地站点的第一个端口（scripts/perf/fixture 的 -base）")
	flag.Parse()
	root, err := filepath.Abs(*lib)
	if err != nil {
		panic(err)
	}
	nginx := fmt.Sprintf("http://127.0.0.1:%d", *siteBase)
	tomcatHost := fmt.Sprintf("127.0.0.1:%d", *siteBase+3)

	// 基础与鉴权
	status, _, _ := call("GET", "/healthz", nil, nil, "")
	check("healthz", status == 200, status)
	status, _, _ = call("GET", "/api/v1/library/default", nil, nil, "")
	check("无令牌返回 401", status == 401, status)
	status, _, _ = call("GET", "/api/v1/library/default", nil, nil, "wrong")
	check("错误令牌返回 401", status == 401, status)

	// 指纹库：打开、列表、读取
	status, env, _ := authed("POST", "/api/v1/library/open", map[string]string{"rootDir": root}, nil)
	check("打开指纹目录", status == 200 && decode[map[string]string](env.Data)["path"] == root, status, env.Message)
	list := url.Values{"rootDir": {root}}
	status, env, first := authed("GET", "/api/v1/library/list", nil, list)
	cat := decode[catalog](env.Data)
	var errored, warned []string
	for _, f := range cat.Files {
		if len(f.Errors) > 0 {
			errored = append(errored, f.RelPath)
		}
		if len(f.Warnings) > 0 {
			warned = append(warned, f.RelPath)
		}
	}
	check("列出全部规则", status == 200 && len(cat.Files) > 0, status, len(cat.Files))
	check("指纹库无错误", len(errored) == 0, errored)
	check("指纹库无格式提示", len(warned) == 0, warned)
	check("指纹库无跨文件问题", len(cat.Issues) == 0, cat.Issues)
	fmt.Printf("INFO 规则文件 %d 个，首次列表 %dms\n", len(cat.Files), first.Milliseconds())
	timed("library/list 全量", 5, func() time.Duration { _, _, d := authed("GET", "/api/v1/library/list", nil, list); return d })

	rulePath := filepath.Join(root, "web-server", "nginx.yaml")
	status, env, _ = authed("GET", "/api/v1/library/load", nil, url.Values{"path": {rulePath}})
	nginxYAML := decode[map[string]string](env.Data)["content"]
	check("读取规则文件", status == 200 && strings.Contains(nginxYAML, "nginx.nginx"), status, env.Message)

	// 校验
	status, env, _ = authed("POST", "/api/v1/yaml/validate", map[string]string{"content": nginxYAML}, nil)
	v := decode[validation](env.Data)
	check("校验内置规则：有效且符合标准", status == 200 && v.Valid && v.Standard, status, env.Message)
	status, env, _ = authed("POST", "/api/v1/yaml/validate", map[string]string{"content": "id: x\nrules: [\n"}, nil)
	v = decode[validation](env.Data)
	check("校验坏 YAML：返回错误与行号", status == 200 && !v.Valid && len(v.Errors) > 0 && v.Errors[0].Line > 0, status, env.Message)
	timed("yaml/validate", 50, func() time.Duration {
		_, _, d := authed("POST", "/api/v1/yaml/validate", map[string]string{"content": nginxYAML}, nil)
		return d
	})

	// 运行
	run := func(target string) (int, runOutput, time.Duration) {
		s, e, d := authed("POST", "/api/v1/finger/run", map[string]any{"yaml": nginxYAML, "target": target, "timeoutSeconds": 5}, nil)
		return s, decode[runOutput](e.Data), d
	}
	status, out, _ := run(nginx)
	check("运行 nginx 规则命中本地 nginx", status == 200 && out.Matched && out.ProductVersion == "1.24.0", status, out.ProductVersion)
	check("运行结果含请求记录", len(out.Exchanges) > 0)
	status, out, _ = run("http://" + tomcatHost)
	check("运行 nginx 规则不命中 Tomcat 站点", status == 200 && !out.Matched, status)
	timed("finger/run", 30, func() time.Duration { _, _, d := run(nginx); return d })

	// CEL 调试
	celBody := map[string]any{
		"expression": `response.status == 200 && response.headers["server"].contains("nginx")`,
		"response":   map[string]any{"status": 200, "headers": map[string][]string{"Server": {"nginx/1.24.0"}}, "body": "hi"},
	}
	status, env, _ = authed("POST", "/api/v1/cel/evaluate", celBody, nil)
	check("CEL 求值", status == 200 && decode[map[string]any](env.Data)["result"] == "true", status, env.Message)
	status, _, _ = authed("POST", "/api/v1/cel/evaluate", map[string]any{"expression": "response.status ==", "response": map[string]int{"status": 200}}, nil)
	check("CEL 语法错误返回 400", status == 400, status)
	timed("cel/evaluate", 100, func() time.Duration { _, _, d := authed("POST", "/api/v1/cel/evaluate", celBody, nil); return d })

	// 请求测试
	send := func(body map[string]any) (int, sendOutput, envelope, time.Duration) {
		body["timeoutSeconds"] = 5
		s, e, d := authed("POST", "/api/v1/request/send", body, nil)
		return s, decode[sendOutput](e.Data), e, d
	}
	status, so, env, _ := send(map[string]any{"mode": "url", "target": nginx + "/", "method": "GET", "followRedirects": true})
	check("发送 URL 请求", status == 200 && so.Status == 200 && so.Title == "Welcome to nginx!", status, so.Title, env.Message)
	nginxHost := strings.TrimPrefix(nginx, "http://")
	status, so, env, _ = send(map[string]any{"mode": "raw", "target": nginx + "/", "raw": "\n\nGET /index.html HTTP/1.1\nHost: " + nginxHost + "\n\n"})
	check("Raw 请求（开头有空行）", status == 200 && so.Status == 200, status, env.Message)
	status, so, env, _ = send(map[string]any{"mode": "raw", "target": "http://" + tomcatHost + "/app", "raw": "GET /login HTTP/1.1\nHost: " + nginxHost + "\n\n"})
	check("Raw 请求发往 Host 头的主机", status == 200 && so.FinalURL == nginx+"/login", status, so.FinalURL, env.Message)
	status, so, env, _ = send(map[string]any{"mode": "raw", "target": tomcatHost, "raw": "GET / HTTP/1.1\nUser-Agent: t\n\n"})
	check("Raw 报文无 Host 头时发往目标", status == 200 && so.Title == "Apache Tomcat/9.0.80", status, so.Title, env.Message)
	status, _, _, _ = send(map[string]any{"mode": "raw", "target": nginx, "raw": "   "})
	check("空 Raw 请求返回 400", status == 400, status)
	status, _, _, _ = send(map[string]any{"mode": "url", "target": "http://127.0.0.1:1/"})
	check("连接失败返回错误", status != 200, status)
	timed("request/send", 50, func() time.Duration {
		_, _, _, d := send(map[string]any{"mode": "url", "target": nginx + "/"})
		return d
	})

	// 保存：只在临时目录里写
	work, err := os.MkdirTemp("", "gxx-ideapi-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(work)
	_ = os.MkdirAll(filepath.Join(work, "web-server"), 0o755)
	status, env, _ = authed("POST", "/api/v1/library/open", map[string]string{"rootDir": work}, nil)
	check("打开临时目录", status == 200, status, env.Message)
	target := filepath.Join(work, "web-server", "nginx-copy.yaml")
	save := func(path, content string, createOnly bool) int {
		s, _, _ := authed("POST", "/api/v1/library/save", map[string]any{"path": path, "content": content, "createOnly": createOnly}, nil)
		return s
	}
	content := func() string { data, _ := os.ReadFile(target); return string(data) }
	check("新建文件", save(target, nginxYAML, true) == 200 && content() == nginxYAML)
	check("同名文件 createOnly 返回 409 且不覆盖", save(target, nginxYAML+"\n# changed\n", true) == 409 && content() == nginxYAML)
	check("大小写不同的同名文件返回 409", save(strings.Replace(target, "nginx-copy", "NGINX-COPY", 1), nginxYAML, true) == 409)
	check("无法解析的内容不写入", save(target, "id: [\n", false) == 400 && content() == nginxYAML)
	escape := filepath.Join(work, "..", "gxx-ideapi-escape.yaml")
	status = save(escape, nginxYAML, false)
	_, statErr := os.Stat(escape)
	check("目录外路径被拒绝", (status == 400 || status == 403) && os.IsNotExist(statErr), status)
	status, env, _ = authed("GET", "/api/v1/library/list", nil, url.Values{"rootDir": {work}})
	check("临时目录列表只有新建的 1 个文件", status == 200 && len(decode[catalog](env.Data).Files) == 1, status)
	status, _, _ = authed("DELETE", "/api/v1/library/delete", nil, url.Values{"path": {target}})
	_, statErr = os.Stat(target)
	check("删除文件", status == 200 && os.IsNotExist(statErr), status)

	if len(fails) > 0 {
		fmt.Printf("RESULT %d 项未通过: %v\n", len(fails), fails)
		os.Exit(1)
	}
	fmt.Println("RESULT 全部通过")
}
