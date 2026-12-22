/*
  - Package fingerYaml
    @Author: zhizhuo
    @IDE：GoLand
    @File: req.go
    @Date: 2025/2/21 下午3:06*
*/
package finger

import (
	"context"

	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/utils/common"
	"github.com/cyberspacesec/gxx/utils/logger"
	"github.com/cyberspacesec/gxx/utils/proto"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// formatPath 格式化路径
func formatPath(path string) string {
	newPath := strings.TrimSpace(path)
	if strings.HasPrefix(newPath, "^") {
		newPath = "/" + newPath[1:]
	}
	if !strings.HasPrefix(newPath, "/") {
		newPath = "/" + newPath
	}
	newPath = strings.ReplaceAll(newPath, " ", "%20")
	newPath = strings.ReplaceAll(newPath, "#", "%23")
	return newPath
}

// formatBody 格式化请求体
func formatBody(body, contentType string, variableMap map[string]any) string {
	body = SetVariableMap(strings.TrimSpace(body), variableMap)
	if strings.HasPrefix(strings.ToLower(contentType), "multipart/form-data") && strings.Contains(body, "\n\n") {
		multipartBody, err := common.DealMultipart(contentType, body)
		if err != nil {
			logger.Debug("处理 multipart/form-data 出错: %v", err)
			return body
		}
		body = SetVariableMap(strings.TrimSpace(multipartBody), variableMap)
	}
	return body
}

// buildProtoRequest 由规则请求与得到的响应构造 CEL 的 request 对象。
func buildProtoRequest(resp *http.Response, req RuleRequest) *proto.Request {
	return newProtoRequest(req.Method, resp.Request.URL, resp.Request.Header, []byte(req.Body), resp.Proto)
}

// requestRaw 写出请求报文：请求行、Host、请求头（没有时省略）、空行与正文。按最终长度一次分配。
func requestRaw(method string, u *url.URL, protocol, head string, body []byte) []byte {
	uri := u.RequestURI()
	size := len(method) + len(uri) + len(protocol) + len(u.Host) + len(head) + len(body) + len("  \nHost: \n\n\n")
	b := make([]byte, 0, size)
	b = append(b, method...)
	b = append(b, ' ')
	b = append(b, uri...)
	b = append(b, ' ')
	b = append(b, protocol...)
	b = append(b, "\nHost: "...)
	b = append(b, u.Host...)
	b = append(b, '\n')
	if head != "" {
		b = append(b, head...)
		b = append(b, '\n')
	}
	b = append(b, '\n')
	return append(b, body...)
}

// newProtoRequest 构造 CEL 的 request 对象：headers 的键为小写、同名的多个值以 ", " 连接；
// raw_header 按名称排序逐行写出请求头（多值头各占一行），raw 是请求行、Host、raw_header、空行与正文。
func newProtoRequest(method string, u *url.URL, header http.Header, body []byte, protocol string) *proto.Request {
	if protocol == "" {
		protocol = "HTTP/1.1"
	}
	headers := make(map[string]string, len(header))
	for key, values := range header {
		if len(values) > 0 {
			headers[lowerHeaderKey(key)] = strings.Join(values, ", ")
		}
	}
	var rawHeader strings.Builder
	rawHeader.Grow(headerLinesSize(header))
	writeHeaderLines(&rawHeader, header, nil)
	head := strings.TrimSuffix(rawHeader.String(), "\n")
	return &proto.Request{
		Method:      method,
		Url:         urlVariable(u),
		Headers:     headers,
		ContentType: header.Get("Content-Type"),
		Body:        body,
		Raw:         requestRaw(method, u, protocol, head, body),
		RawHeader:   []byte(head),
	}
}

func buildProtoResponseBody(ctx context.Context, resp *http.Response, body []byte, latency int64, client *network.HTTPClient, options network.OptionsRequest) *proto.Response {
	return buildProtoResponsePage(ctx, resp, body, latency, client, options, "", true)
}

func buildProtoResponsePage(ctx context.Context, resp *http.Response, body []byte, latency int64, client *network.HTTPClient, options network.OptionsRequest, pageURL string, icon bool) *proto.Response {
	out := newProtoResponse(resp, network.ResponseHeaderOrder(resp), body, latency)
	// 入口页使用最终重定向地址解析资源；规则响应仅在根路径提取。
	if icon && !options.SkipIcon && resp.Request != nil && resp.Request.URL != nil && resp.Request.Method == http.MethodGet {
		path := resp.Request.URL.Path
		// 30x 响应不是浏览器会渲染的页面，不为它下载图标。
		if (pageURL != "" || path == "" || path == "/") && (resp.StatusCode < 300 || resp.StatusCode >= 400) && IsHTMLResponse(resp, body) {
			if pageURL == "" {
				pageURL = resp.Request.URL.String()
			}
			out.IconHash = GetPageIconHash(ctx, client, pageURL, body, options)
		}
	}
	setTransportInfo(ctx, resp, out)
	return out
}

// setTransportInfo 填写响应所在连接的 TLS 信息与目标的 JARM 指纹。
func setTransportInfo(ctx context.Context, resp *http.Response, out *proto.Response) {
	out.Jarm = network.JARMFrom(ctx)
	if info, ok := network.ResponseTLS(resp); ok {
		out.TlsVersion, out.CipherSuite, out.Ja3S = info.Version, info.CipherSuite, info.JA3S
	}
}

// NewResponseVariable 按扫描的方式由 HTTP 响应构造 CEL 的 response 对象：正文按声明的字符集转为 UTF-8，
// order 是响应头名称按服务器发送的顺序（为空时按名称排序）。不下载图标，不填写 TLS 与 JARM 信息。
func NewResponseVariable(resp *http.Response, order []string, body []byte, latency int64) *proto.Response {
	return newProtoResponse(resp, order, decodeHTMLBody(body, responseContentType(resp)), latency)
}

// NewRequestVariable 按扫描的方式构造 CEL 的 request 对象，见 newProtoRequest。
func NewRequestVariable(method string, u *url.URL, header http.Header, body []byte) *proto.Request {
	return newProtoRequest(method, u, header, body, "")
}

// newProtoResponse 构造 CEL 的 response 对象（不含图标、TLS 与 JARM）：headers 的键为小写、同名的多个值
// 以 ", " 连接；raw_header 是状态行与按 order 顺序写出的响应头（多值头各占一行），raw 是 raw_header、
// 空行与正文。
func newProtoResponse(resp *http.Response, order []string, body []byte, latency int64) *proto.Response {
	headers := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			headers[lowerHeaderKey(k)] = strings.Join(vals, ", ")
		}
	}
	rawHeaderBuilder := strings.Builder{}
	rawHeaderBuilder.Grow(len(resp.Proto) + len(resp.Status) + 2 + headerLinesSize(resp.Header))
	rawHeaderBuilder.WriteString(resp.Proto)
	rawHeaderBuilder.WriteString(" ")
	rawHeaderBuilder.WriteString(resp.Status)
	rawHeaderBuilder.WriteString("\n")
	// 原始响应头按服务器发送的顺序逐行写入，多值头（如 Set-Cookie）各占一行。
	writeHeaderLines(&rawHeaderBuilder, resp.Header, order)
	rawHeader := strings.Trim(rawHeaderBuilder.String(), "\n")
	// 直接写入最终字节数组，避免格式化缓冲、整段字符串及 []byte 的多次正文复制。
	raw := make([]byte, len(rawHeader)+2+len(body))
	n := copy(raw, rawHeader)
	raw[n], raw[n+1] = '\n', '\n'
	copy(raw[n+2:], body)
	out := &proto.Response{
		Status:      int32(resp.StatusCode),
		Headers:     headers,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
		Raw:         raw,
		RawHeader:   []byte(rawHeader),
		Latency:     latency,
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.Url = urlVariable(resp.Request.URL)
	}
	return out
}

// urlVariable 构造 CEL 的 url 对象；没有路径的地址（如 http://example.com）路径记为 "/"。
func urlVariable(u *url.URL) *proto.UrlType {
	out := network.Url2ProtoUrl(u)
	if out.Path == "" {
		out.Path = "/"
	}
	return out
}

// headerLinesSize 返回 writeHeaderLines 写出的字节数，用于预先分配缓冲区。
func headerLinesSize(header http.Header) int {
	size := 0
	for key, values := range header {
		for _, value := range values {
			size += len(key) + len(value) + len(": \n")
		}
	}
	return size
}

// commonHeaderKeys 是常见请求头与响应头的规范写法到小写写法的映射。构造 CEL 变量时每个响应都要把
// 请求头与响应头的名称转为小写，常见名称直接取表中的字符串，不再为每次请求分配新字符串。
var commonHeaderKeys = func() map[string]string {
	names := []string{
		"Accept", "Accept-Encoding", "Accept-Language", "Accept-Ranges", "Access-Control-Allow-Credentials",
		"Access-Control-Allow-Headers", "Access-Control-Allow-Methods", "Access-Control-Allow-Origin", "Age",
		"Alt-Svc", "Authorization", "Cache-Control", "Connection", "Content-Disposition", "Content-Encoding",
		"Content-Language", "Content-Length", "Content-Security-Policy", "Content-Type", "Cookie", "Date", "Etag",
		"Expires", "Host", "Keep-Alive", "Last-Modified", "Link", "Location", "Origin", "P3p", "Pragma", "Referer",
		"Referrer-Policy", "Retry-After", "Server", "Set-Cookie", "Strict-Transport-Security", "Transfer-Encoding",
		"Upgrade-Insecure-Requests", "User-Agent", "Vary", "Via", "Www-Authenticate", "X-Aspnet-Version",
		"X-Content-Type-Options", "X-Forwarded-For", "X-Frame-Options", "X-Powered-By", "X-Request-Id",
		"X-Requested-With", "X-Xss-Protection",
	}
	keys := make(map[string]string, len(names))
	for _, name := range names {
		keys[http.CanonicalHeaderKey(name)] = strings.ToLower(name)
	}
	return keys
}()

// lowerHeaderKey 返回请求头或响应头名称的小写写法，与 strings.ToLower 相同。
func lowerHeaderKey(key string) string {
	if lower, ok := commonHeaderKeys[key]; ok {
		return lower
	}
	return strings.ToLower(key)
}

// writeHeaderLines 按 order 给出的名称顺序写入响应头；order 中没有的值按名称排序写在最后。
// order 为空时（无法记录顺序的响应）整体按名称排序，结果与读取次序无关。
func writeHeaderLines(b *strings.Builder, header http.Header, order []string) {
	used := make(map[string]int, len(order))
	write := func(key, value string) {
		b.WriteString(key)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteString("\n")
	}
	for _, name := range order {
		key := http.CanonicalHeaderKey(name)
		values := header[key]
		if index := used[key]; index < len(values) {
			write(key, values[index])
			used[key] = index + 1
		}
	}
	if len(used) == len(header) {
		complete := true
		for key, values := range header {
			if used[key] < len(values) {
				complete = false
				break
			}
		}
		if complete {
			return
		}
	}
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range header[key][used[key]:] {
			write(key, value)
		}
	}
}

// IsHTMLResponse 报告响应是否为 HTML 页面：按 Content-Type 判断，未声明或为 octet-stream 时按正文嗅探。
func IsHTMLResponse(resp *http.Response, body []byte) bool {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml") {
		return true
	}
	if ct == "" || strings.HasPrefix(ct, "application/octet-stream") {
		return strings.HasPrefix(http.DetectContentType(body[:min(len(body), 512)]), "text/html")
	}
	return false
}

// BuildProtoRequest 构造proto.Request结构体 (公开版本)
func BuildProtoRequest(resp *http.Response, method, body, path string) *proto.Request {
	var req RuleRequest
	req.Method = method
	req.Body = body
	req.Path = path
	return buildProtoRequest(resp, req)
}

// BuildProtoResponseOwned 接管独占正文，UTF-8 输入直接作为只读消息正文。
// 调用后不得修改输入；GB18030 回退与字符串入口一致。Raw 与 Body 仍使用
// 各自的数组，消息发布后可由同次扫描中的规则共享读取。
func BuildProtoResponseOwned(ctx context.Context, resp *http.Response, body []byte, latency int64, client *network.HTTPClient, options network.OptionsRequest) *proto.Response {
	body = decodeHTMLBody(body, responseContentType(resp))
	return buildProtoResponseBody(ctx, resp, body, latency, client, options)
}

// responseContentType 安全读取响应的 Content-Type（resp/Header 可能为 nil）。
func responseContentType(resp *http.Response) string {
	if resp == nil || resp.Header == nil {
		return ""
	}
	return resp.Header.Get("Content-Type")
}

// BuildPageResponseOwned 构造入口跳转链上一页的响应，接管独占正文。
// pageURL 是该页的实际地址，用于解析页面资源；icon 为 false 时不下载图标。
func BuildPageResponseOwned(ctx context.Context, resp *http.Response, body []byte, client *network.HTTPClient, options network.OptionsRequest, pageURL string, icon bool) *proto.Response {
	body = decodeHTMLBody(body, responseContentType(resp))
	return buildProtoResponsePage(ctx, resp, body, 0, client, options, pageURL, icon)
}

// TargetRequest 用目标地址合成只含 Url 的请求，使 set 块在发出任何请求之前
// 就能求值 request.url.host、request.url.domain 等变量。未带协议时按 https 解析。
func TargetRequest(target string) *proto.Request {
	raw := strings.TrimSpace(target)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return &proto.Request{Url: &proto.UrlType{}}
	}
	return &proto.Request{Method: http.MethodGet, Url: network.Url2ProtoUrl(u)}
}
