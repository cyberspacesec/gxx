package sdk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cyberspacesec/gxx/pkg/finger"
	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/pkg/runner"
)

// HTTPRequest 是 SendRequest 发送的一次请求。SendRequest 与扫描使用同一套请求与提取逻辑，
// 得到的页面、标题、Server、证书与图标哈希与规则看到的相同：
//
//   - GET 且没有请求体：与扫描入口相同（见 Engine.Scan）。FollowRedirects 为 true 时逐跳跟随，
//     30x 总是跟随，Refresh、meta 与脚本跳转只在同一资产内跟随，结果是跳转链的最后一页，
//     即 path 为 / 的 GET 规则首先匹配的页面；为 false 时只取第一个响应，即
//     follow_redirects: false 的根路径规则看到的页面。
//   - 其他方法或带请求体：与 HTTP 规则请求相同，FollowRedirects 为 true 时只跟随 30x。
//   - Raw 不为空：与 raw 规则相同，把原始报文发往 URL 的主机，请求头按报文中的顺序发送，
//     Header 覆盖同名的头，Host 与 Content-Length 由客户端按 URL 与请求体生成。
//
// 请求带随机选定的桌面浏览器 User-Agent 等默认请求头（跳转与图标请求用同一个），Header
// 覆盖同名的默认值；GET 请求的 Header 相当于扫描的 WithCustomHeaders。
type HTTPRequest struct {
	URL             string
	Method          string // 默认 GET；Raw 不为空时取报文中的方法
	Header          map[string]string
	Body            string
	Raw             string
	FollowRedirects bool
}

// RequestOptions 是 SendRequest 的网络选项，零值字段取默认值。
type RequestOptions struct {
	Proxy              string
	Timeout            time.Duration // 每次连接与请求的超时，默认 10 秒
	InsecureSkipVerify bool
	BodyLimit          int64 // 响应正文的读取上限，默认 512 KiB
	NetworkPolicy      NetworkPolicy
	// IconEvidenceData 是 HTTPResponse.Icon.Data 保留图标原始字节的上限，0 表示不保留，
	// 与 WithIconEvidence 的 maxData 相同；图标更大时 Data 为空并置 TooLarge。
	IconEvidenceData int
}

// HTTPResponse 是 SendRequest 的结果，描述最终的页面。Title、Server、Certs、TLS 与 IconHash 的
// 提取方式与扫描相同。IconHash 与规则在该页面上看到的 response.icon_hash 相同，只是没有图标时为空
// （CEL 中 HTML 页面为 "0"）：GET 页面只为入口跳转链的最后一页计算，不跟随跳转而扫描会从这一页
// 继续跳转时不计算；其他方法只为根路径 GET 的 HTML 响应计算（与规则请求相同），Raw 请求不计算。IconURL 是计算 IconHash 的图标地址，可能在其他主机上；
// data URL 只保留媒体类型部分。Redirects 与 RedirectTo 是 GET 页面的跳转链，与扫描结果的同名字段
// 相同。Exchanges 是本次的全部交换（请求、跳转、图标与标题脚本），按完成顺序编号，第一条是发出的请求。
type HTTPResponse struct {
	URL           string        `json:"url"` // 最终地址，跟随跳转时为最后一跳
	StatusCode    int           `json:"status_code"`
	Status        string        `json:"status"` // 状态码与原因，如 "200 OK"
	Proto         string        `json:"proto"`
	Header        http.Header   `json:"header"`
	HeaderOrder   []string      `json:"header_order,omitempty"` // 每行响应头一项，按服务器发送的顺序
	Head          string        `json:"head,omitempty"`         // 服务器发送的状态行与响应头原文，见 Exchange.ResponseHead
	Body          []byte        `json:"body"`                   // 解码分块与压缩后的正文，前 BodyLimit 字节
	BodyTruncated bool          `json:"body_truncated,omitempty"`
	Title         string        `json:"title"`
	Server        *ServerInfo   `json:"server,omitempty"`
	Certs         []CertInfo    `json:"certs,omitempty"`
	TLS           *TLSInfo      `json:"tls,omitempty"`
	IconHash      string        `json:"icon_hash,omitempty"`
	IconURL       string        `json:"icon_url,omitempty"`
	Icon          *IconEvidence `json:"icon,omitempty"`        // 计算 IconHash 的图标的证据（地址、类型、大小、摘要与原始字节）
	TechStack     *TechStack    `json:"tech_stack,omitempty"`  // GET 页面：与扫描结果相同的技术栈
	ICP           string        `json:"icp,omitempty"`         // GET 页面：与扫描结果相同的备案号
	Gongan        string        `json:"gongan,omitempty"`      // GET 页面：与扫描结果相同的公安联网备案号
	RedirectTo    string        `json:"redirect_to,omitempty"` // 页面里识别出的、指向其他资产而没有跟随的跳转地址
	Redirects     []Redirect    `json:"redirects,omitempty"`
	Latency       time.Duration `json:"latency"` // 从发出请求到读完正文；GET 页面为跳转链各页请求的耗时之和
	Exchanges     []Exchange    `json:"-"`
}

const defaultRequestTimeout = 10 * time.Second

// normalizeRaw 去掉报文前的空行与缩进，补上单行报文缺少的换行，并检查报文能否解析；
// 无法解析时返回 ErrInvalidRequest。Raw 为空时返回空串。
func normalizeRaw(raw, target string) (string, error) {
	if raw == "" {
		return "", nil
	}
	raw = strings.TrimLeft(raw, " \t\r\n")
	if raw == "" {
		return "", fmt.Errorf("%w: raw request is empty", ErrInvalidRequest)
	}
	if !strings.Contains(raw, "\n") {
		raw += "\r\n"
	}
	if _, err := network.Parse(raw, target); err != nil {
		return "", fmt.Errorf("%w: raw request: %w", ErrInvalidRequest, err)
	}
	return raw, nil
}

// SendRequest 发送一次 HTTP 请求并提取标题、Server、证书、TLS 与图标哈希，不需要 Engine 与规则。
// 请求与提取使用扫描的同一套逻辑（见 HTTPRequest），结果与规则在同一页面上看到的相同。
// URL 须为 http 或 https 地址；输入无效时返回 ErrInvalidRequest，被 NetworkPolicy 拒绝时可用
// errors.As 取 *DeniedError。
func SendRequest(ctx context.Context, req HTTPRequest, opts RequestOptions) (*HTTPResponse, error) {
	target := strings.TrimSpace(req.URL)
	if target == "" {
		return nil, ErrEmptyTarget
	}
	if u, err := url.Parse(target); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: URL must be an absolute http or https URL: %q", ErrInvalidRequest, target)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultRequestTimeout
	}
	if opts.BodyLimit < 0 {
		return nil, fmt.Errorf("%w: body limit must not be negative", ErrInvalidRequest)
	}
	if opts.IconEvidenceData < 0 {
		return nil, fmt.Errorf("%w: icon evidence data limit must not be negative", ErrInvalidRequest)
	}
	raw, err := normalizeRaw(req.Raw, target)
	if err != nil {
		return nil, err
	}
	client := network.NewHTTPClient()
	defer client.Close()
	client.SetInsecureSkipVerify(opts.InsecureSkipVerify)
	client.SetPolicy(opts.NetworkPolicy)
	options := network.OptionsRequest{
		Proxy:              strings.TrimSpace(opts.Proxy),
		Timeout:            opts.Timeout,
		FollowRedirects:    req.FollowRedirects,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		CustomHeaders:      req.Header,
		BodyLimit:          opts.BodyLimit,
		// 证据来自计算哈希的同一次请求；原始字节按 IconEvidenceData 保留。
		IconEvidence:     true,
		IconEvidenceData: opts.IconEvidenceData,
	}

	// 请求、跳转与图标共用一个会话：同一个 Cookie 会话与 User-Agent（自定义请求头中的优先）。
	ctx = network.WithSession(ctx)
	var mu sync.Mutex
	var exchanges []Exchange
	recorder := network.NewRecorder(func(ex Exchange) {
		mu.Lock()
		exchanges = append(exchanges, ex)
		mu.Unlock()
	}, ExchangeLimits{})
	ctx = network.WithRecorder(ctx, recorder)

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var out *HTTPResponse
	switch {
	case raw != "":
		out, err = sendRaw(ctx, client, raw, target, options)
	case method == http.MethodGet && req.Body == "":
		out, err = sendPage(ctx, client, target, options, req.FollowRedirects)
	default:
		out, err = sendRuleRequest(ctx, client, method, target, req.Body, options)
	}
	if err != nil {
		// net/http 的错误已带方法与地址，不再重复。
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, urlErr
		}
		return nil, fmt.Errorf("send request %q: %w", target, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mu.Lock()
	out.Exchanges = slices.Clone(exchanges)
	mu.Unlock()
	slices.SortFunc(out.Exchanges, func(a, b Exchange) int { return a.Sequence - b.Sequence })
	if out.Latency == 0 {
		// GET 页面：跳转链各页依次请求，耗时为各页记录之和。
		for _, ex := range out.Exchanges {
			if ex.Kind == RequestHTTP && !ex.Cached {
				out.Latency += ex.Latency
			}
		}
	}
	return out, nil
}

// sendPage 按扫描入口的方式请求 GET 页面（runner.FetchEntry），结果是规则看到的同一页面。
func sendPage(ctx context.Context, client *network.HTTPClient, target string, options network.OptionsRequest, follow bool) (*HTTPResponse, error) {
	base, err := runner.FetchEntry(ctx, client, target, options, follow)
	if err != nil {
		return nil, err
	}
	resp := base.Response
	out := &HTTPResponse{
		URL:           base.FinalURL,
		StatusCode:    int(base.StatusCode),
		Status:        resp.Status,
		Proto:         resp.Proto,
		Header:        resp.Header,
		HeaderOrder:   base.HeaderOrder,
		Head:          network.ResponseHead(resp),
		Body:          base.BodyBytes,
		BodyTruncated: base.BodyTruncated(),
		Title:         base.Title,
		Server:        convertServerInfo(base.Server),
		Certs:         convertCerts(base.Certs),
		RedirectTo:    base.RedirectTo,
		Redirects:     convertRedirects(base.Redirects),
		ICP:           base.ICP,
		Gongan:        base.Gongan,
	}
	if base.TLS != nil {
		out.TLS = convertTLS(base.TLS)
	}
	if base.Wappalyzer != nil {
		out.TechStack = convertTechStack(base.Wappalyzer)
	}
	if hash := base.IconHash(); hash != "" && hash != "0" {
		out.IconHash = hash
		if base.Icon != nil {
			out.IconURL, out.Icon = base.Icon.URL, convertIcon(base.Icon)
		}
	}
	return out, nil
}

// sendRuleRequest 按 HTTP 规则请求的方式发送（只跟随 30x），图标与规则响应的 response.icon_hash 相同：
// 规则响应的地址是发出请求的地址，只有根路径 GET 的 HTML 响应计算图标。
func sendRuleRequest(ctx context.Context, client *network.HTTPClient, method, target, body string, options network.OptionsRequest) (*HTTPResponse, error) {
	start := time.Now()
	resp, err := client.SendRequestHttp(ctx, method, target, body, options)
	if err != nil {
		return nil, err
	}
	out, data, err := readResponse(ctx, client, resp, target, start, options)
	if err != nil {
		return nil, err
	}
	ruleResp := *resp
	if resp.Request != nil {
		request := *resp.Request
		request.URL, _ = url.Parse(target)
		ruleResp.Request = &request
	}
	iconCtx, iconEvidence := finger.WithIconEvidenceSlot(ctx)
	if hash := finger.BuildProtoResponseOwned(iconCtx, &ruleResp, data, out.Latency.Milliseconds(), client, options).IconHash; hash != "" && hash != "0" {
		out.IconHash = hash
		if evidence := iconEvidence(); evidence != nil {
			out.IconURL, out.Icon = evidence.URL, convertIcon(evidence)
		}
	}
	return out, nil
}

// sendRaw 按 raw 规则的方式发送原始报文；raw 规则的响应不计算图标。
func sendRaw(ctx context.Context, client *network.HTTPClient, raw, target string, options network.OptionsRequest) (*HTTPResponse, error) {
	start := time.Now()
	resp, err := client.SendRawRequest(ctx, raw, target, options)
	if err != nil {
		return nil, err
	}
	out, _, err := readResponse(ctx, client, resp, target, start, options)
	return out, err
}

// readResponse 读取正文并提取标题、Server、证书与 TLS 信息。
func readResponse(ctx context.Context, client *network.HTTPClient, resp *http.Response, target string, start time.Time, options network.OptionsRequest) (*HTTPResponse, []byte, error) {
	body, truncated, err := network.ReadResponseBodyLimit(resp, options.ReadLimit())
	_ = resp.Body.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("read response %q: %w", target, err)
	}
	out := &HTTPResponse{
		URL:           target,
		StatusCode:    resp.StatusCode,
		Status:        resp.Status,
		Proto:         resp.Proto,
		Header:        resp.Header,
		HeaderOrder:   network.ResponseHeaderOrder(resp),
		Head:          network.ResponseHead(resp),
		Body:          body,
		BodyTruncated: truncated,
		Latency:       time.Since(start),
		Certs:         convertCerts(finger.GetCertInfos(resp)),
		Server:        convertServerInfo(finger.GetServerInfoFromResponse(resp)),
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.URL = resp.Request.URL.String()
	}
	if info, ok := network.ResponseTLS(resp); ok {
		out.TLS = convertTLS(&info)
	}
	out.Title = finger.GetTitleFromBody(ctx, out.URL, resp, body, client, options)
	return out, body, nil
}
