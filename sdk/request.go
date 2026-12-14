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
)

// HTTPRequest 是 SendRequest 发送的一次请求。
//
// Raw 为空时按 Method、URL、Header 与 Body 发送，与规则的 HTTP 请求相同：带随机选定的桌面浏览器
// User-Agent 等默认请求头（跳转与图标请求用同一个），Header 覆盖同名的默认值。Raw 不为空时把原始
// 报文发往 URL 的主机，与 raw 规则相同：请求头按报文中的顺序发送，Header 覆盖同名的头，Host 与
// Content-Length 由客户端按 URL 与请求体生成。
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
}

// HTTPResponse 是 SendRequest 的结果。Title、Server、Certs、TLS 与 IconHash 的提取方式与扫描相同；
// IconHash 只为 HTML 页面计算，与 CEL 中的 response.icon_hash 相同，没有可用的图标时为空（CEL 中为 "0"）；
// IconURL 是计算 IconHash 的图标地址，可能在其他主机上；data URL 只保留媒体类型部分。
// Exchanges 是本次的全部交换（请求本身、跳转、图标与标题脚本），按完成顺序编号，第一条是发出的请求。
type HTTPResponse struct {
	URL           string        `json:"url"` // 最终地址，跟随跳转时为最后一跳
	StatusCode    int           `json:"status_code"`
	Status        string        `json:"status"` // 状态码与原因，如 "200 OK"
	Proto         string        `json:"proto"`
	Header        http.Header   `json:"header"`
	HeaderOrder   []string      `json:"header_order,omitempty"` // 每行响应头一项，按服务器发送的顺序
	Body          []byte        `json:"body"`                   // 解码分块与压缩后的正文，前 BodyLimit 字节
	BodyTruncated bool          `json:"body_truncated,omitempty"`
	Title         string        `json:"title"`
	Server        *ServerInfo   `json:"server,omitempty"`
	Certs         []CertInfo    `json:"certs,omitempty"`
	TLS           *TLSInfo      `json:"tls,omitempty"`
	IconHash      string        `json:"icon_hash,omitempty"`
	IconURL       string        `json:"icon_url,omitempty"`
	Latency       time.Duration `json:"latency"` // 从发出请求到读完正文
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
		// 只记录图标地址与摘要，不保留图标字节；证据来自计算哈希的同一次请求。
		IconEvidence: true,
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

	start := time.Now()
	var resp *http.Response
	if raw != "" {
		resp, err = client.SendRawRequest(ctx, raw, target, options)
	} else {
		method := strings.ToUpper(strings.TrimSpace(req.Method))
		if method == "" {
			method = http.MethodGet
		}
		resp, err = client.SendRequestHttp(ctx, method, target, req.Body, options)
	}
	if err != nil {
		// net/http 的错误已带方法与地址，不再重复。
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, err
		}
		return nil, fmt.Errorf("send request %q: %w", target, err)
	}
	body, truncated, err := network.ReadResponseBodyLimit(resp, options.ReadLimit())
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read response %q: %w", target, err)
	}
	out := &HTTPResponse{
		URL:           target,
		StatusCode:    resp.StatusCode,
		Status:        resp.Status,
		Proto:         resp.Proto,
		Header:        resp.Header,
		HeaderOrder:   network.ResponseHeaderOrder(resp),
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
	if finger.IsHTMLResponse(resp, body) {
		iconCtx, iconEvidence := finger.WithIconEvidenceSlot(ctx)
		if hash := finger.GetPageIconHash(iconCtx, client, out.URL, body, options); hash != "0" {
			out.IconHash = hash
			if evidence := iconEvidence(); evidence != nil {
				out.IconURL = evidence.URL
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mu.Lock()
	out.Exchanges = slices.Clone(exchanges)
	mu.Unlock()
	slices.SortFunc(out.Exchanges, func(a, b Exchange) int { return a.Sequence - b.Sequence })
	return out, nil
}
