package network

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	rawclient "github.com/projectdiscovery/rawhttp/client"
)

type rawResponseBody struct {
	io.Reader
	ctx  context.Context
	conn net.Conn
	stop func() bool
	once sync.Once
}

// Read 不把取消后仍留在协议缓冲中的数据作为成功响应交给规则。
func (b *rawResponseBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.Reader.Read(p)
	if contextErr := b.ctx.Err(); contextErr != nil {
		return n, contextErr
	}
	return n, err
}

func (b *rawResponseBody) Close() error {
	var err error
	b.once.Do(func() { b.stop(); err = b.conn.Close() })
	return err
}

// rawConn 在 Raw 编解码器读取响应的同时记录状态行与响应头原文：编解码器去掉了名称与值两侧的空白。
// 编解码器把收到的第一个响应作为结果，因此 1xx 也记录。
type rawConn struct {
	net.Conn
	sniffer headerSniffer
}

func newRawConn(conn net.Conn) *rawConn {
	raw := &rawConn{Conn: conn, sniffer: headerSniffer{interim: true}}
	raw.sniffer.begin()
	return raw
}

func (c *rawConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.sniffer.feed(p[:n])
	return n, err
}

// SendRawRequest 使用原始 HTTP 编解码器，同时保持请求取消、代理和逐次限流。
func (c *HTTPClient) SendRawRequest(ctx context.Context, rawText, baseURL string, options OptionsRequest) (*http.Response, error) {
	setDefaults(&options)
	parsed, err := Parse(rawText, baseURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("无效的 Raw HTTP 目标: %s", baseURL)
	}
	headers := rawRequestHeaders(parsed.UnsafeHeaders, options.CustomHeaders)
	policy := c.PolicyFor(ctx)
	info := RequestInfoFrom(ctx)
	for redirects := 0; ; redirects++ {
		if u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("无效的 Raw HTTP 重定向: %s", u)
		}
		rec := RecorderFrom(ctx)
		if rec != nil && rec.Skip(ctx) {
			rec = nil
		}
		start := time.Now()
		// 第一跳的路径来自报文，跳转之后是跳转地址的路径。
		path := parsed.Path
		if redirects > 0 {
			path = u.RequestURI()
		}
		if path == "" {
			path = "/"
		}
		requested := *u
		if ref, err := url.ParseRequestURI(path); err == nil && ref.Host == "" {
			requested.Path, requested.RawPath, requested.RawQuery = ref.Path, ref.RawPath, ref.RawQuery
		}
		ex := Exchange{Kind: RequestRaw, RuleID: info.RuleID, SubRule: info.SubRule, Method: parsed.Method, URL: requested.String(), Redirect: redirects > 0 || info.Redirect}
		if rec != nil && parsed.Data != "" {
			ex.RequestBody, ex.RequestBodyTruncated = rec.clip([]byte(parsed.Data))
		}
		fail := func(err error) error {
			if rec != nil {
				rec.failed(ex, start, err)
			}
			return err
		}
		// 先检查目标再计入限速：被策略拒绝的请求不占用名额。
		if err = checkTarget(ctx, policy, urlTarget(RequestRaw, u, info, redirects > 0)); err != nil {
			return nil, fail(err)
		}
		if err = c.WaitRequest(ctx, u.String()); err != nil {
			return nil, fail(err)
		}
		port := u.Port()
		if port == "" {
			port = "80"
			if u.Scheme == "https" {
				port = "443"
			}
		}
		conn, err := dialTarget(ctx, policy, nil, "tcp", net.JoinHostPort(u.Hostname(), port), options.Proxy, options.Timeout, u.Scheme == "https", u.Hostname(), options.InsecureSkipVerify)
		if err != nil {
			return nil, fail(err)
		}
		deadline := time.Now().Add(options.Timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		tapped := newRawConn(conn)
		wire := rawclient.NewClient(tapped)
		hs := make([]rawclient.Header, 0, len(headers)+1)
		for _, header := range headers {
			if !strings.EqualFold(header.Key, "Host") && !strings.EqualFold(header.Key, "Content-Length") {
				hs = append(hs, header)
			}
		}
		hs = append(hs, rawclient.Header{Key: "Host", Value: u.Host})
		if rec != nil {
			sent := make(http.Header, len(hs))
			order := make([]string, 0, len(hs))
			for _, header := range hs {
				sent[header.Key] = append(sent[header.Key], header.Value)
				order = append(order, header.Key)
			}
			ex.RequestHeader, ex.RequestHeaderOrder = rec.copyHeader(sent), order
		}
		req := &rawclient.Request{Method: parsed.Method, Path: path, Version: rawclient.HTTP_1_1, Headers: hs, Body: strings.NewReader(parsed.Data), AutomaticContentLength: true}
		if err = wire.WriteRequest(req); err != nil {
			stop()
			_ = conn.Close()
			return nil, fail(err)
		}
		response, err := wire.ReadResponse(false)
		// TLS 关闭通知可能使服务端结束请求并返回已缓冲的响应；取消优先。
		if contextErr := ctx.Err(); contextErr != nil {
			err = contextErr
		}
		if err != nil {
			stop()
			_ = conn.Close()
			return nil, fail(err)
		}
		h := make(http.Header, len(response.Headers))
		status := strconv.Itoa(response.Status.Code) + " " + response.Status.Reason
		details := &responseDetails{head: tapped.sniffer.take(), headerOrder: make([]string, 0, len(response.Headers))}
		for _, v := range response.Headers {
			h.Add(v.Key, v.Value)
			details.headerOrder = append(details.headerOrder, v.Key)
		}
		var state *tls.ConnectionState
		details.tls, state, details.secure = ConnTLSInfo(conn)
		var body io.Reader = response.Body
		if parsed.Method == http.MethodHead {
			body = http.NoBody
		}
		resp := &http.Response{StatusCode: response.Status.Code, Status: status, Proto: response.Version.String(), ProtoMajor: response.Version.Major, ProtoMinor: response.Version.Minor, Header: h, ContentLength: response.ContentLength(), Body: &rawResponseBody{Reader: body, ctx: ctx, conn: conn, stop: stop}, TLS: state, Request: (&http.Request{Method: parsed.Method, URL: &requested, Header: make(http.Header)}).WithContext(context.WithValue(ctx, responseDetailsKey{}, details))}
		if rec != nil {
			rec.observeResponse(ex, resp, details, start)
		}
		if options.FollowRedirects && response.Status.IsRedirect() && h.Get("Location") != "" && redirects < maxRedirects {
			// 相对的 Location 按本次请求的地址解析；无法解析时返回 30x 响应本身。
			next, err := requested.Parse(h.Get("Location"))
			if err == nil && next.Host != "" && (next.Scheme == "http" || next.Scheme == "https") && redirectAllowed(ctx, policy, &requested, next) {
				_ = resp.Body.Close()
				// 离开原来的源之后只带通用请求头，规则里手写的请求头不发给其他主机。
				if !SameOrigin(u, next) {
					headers = slices.DeleteFunc(headers, func(header rawclient.Header) bool {
						switch http.CanonicalHeaderKey(header.Key) {
						case "User-Agent", "Accept", "Accept-Language":
							return false
						}
						return true
					})
				}
				// 与浏览器一致：301/302/303 之后改用不带请求体的 GET，307/308 保持原请求。
				if code := response.Status.Code; code != http.StatusTemporaryRedirect && code != http.StatusPermanentRedirect && parsed.Method != http.MethodGet && parsed.Method != http.MethodHead {
					parsed.Method, parsed.Data = http.MethodGet, ""
					headers = slices.DeleteFunc(headers, func(header rawclient.Header) bool { return strings.EqualFold(header.Key, "Content-Type") })
				}
				u = next
				continue
			}
		}
		return resp, nil
	}
}

// rawRequestHeaders 返回原始报文的请求头，按报文中的顺序（同名的多行都保留）；自定义请求头覆盖
// 报文中同名的头（不区分大小写），其余按名称顺序追加。无法拆分的行原样发送。
func rawRequestHeaders(lines rawclient.Headers, custom map[string]string) []rawclient.Header {
	out := make([]rawclient.Header, 0, len(lines)+len(custom))
	for _, line := range lines {
		name, value, ok := strings.Cut(line.Key, ":")
		if name = strings.TrimSpace(name); !ok || name == "" {
			out = append(out, rawclient.Header{Key: line.Key})
			continue
		}
		out = append(out, rawclient.Header{Key: name, Value: strings.TrimSpace(value)})
	}
	names := make([]string, 0, len(custom))
	for name := range custom {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		index := slices.IndexFunc(out, func(header rawclient.Header) bool { return strings.EqualFold(header.Key, name) })
		if index < 0 {
			out = append(out, rawclient.Header{Key: name, Value: custom[name]})
			continue
		}
		out[index].Value = custom[name]
		kept := out[:index+1]
		for _, header := range out[index+1:] {
			if !strings.EqualFold(header.Key, name) {
				kept = append(kept, header)
			}
		}
		out = kept
	}
	return out
}
