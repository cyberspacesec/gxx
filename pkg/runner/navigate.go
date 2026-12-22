package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cyberspacesec/gxx/pkg/finger"
	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/pkg/wappalyzer"
	"github.com/cyberspacesec/gxx/types"
	"github.com/cyberspacesec/gxx/utils/common"
	"github.com/cyberspacesec/gxx/utils/logger"
)

// maxNavigationHops 是入口最多跟随的跳数（HTTP 30x 与客户端跳转合计）。
const maxNavigationHops = 5

// getBaseInfo 请求扫描入口并跟随跳转，返回链上各页与基础信息。
//
// 入口的每一跳都单独请求并保留响应。30x 的 Location 默认跟随，可以指向其他主机；
// 网络策略的 Redirect 可以阻止跟随任意一跳；
// Refresh、meta refresh 与跳转壳里的脚本跳转是静态识别出来的，只在当前页所在的
// 资产（协议、主机、端口）内跟随，指向其他资产时停止并记为 RedirectTo。
// 标题、技术栈、备案与图标取自链上最后一页；较早的各页只参与规则匹配，不计算图标。
func (r *Runner) getBaseInfo(ctx context.Context, target string, timeout time.Duration) (*BaseInfoResponse, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	// 每一跳是一次独立请求，各自受 timeout 约束；整条链另设总预算。
	navCtx, cancel := context.WithTimeout(ctx, 2*timeout)
	defer cancel()
	resourceOptions := r.buildHTTPOptions(timeout, true)
	base, err := walkEntry(ctx, navCtx, r.httpClient, r.log, target, resourceOptions, entryOptions{jarm: r.cfg.JARM})
	if err != nil || base.pages == nil {
		return base, err
	}
	if err := describeLastPage(ctx, navCtx, r.httpClient, base, resourceOptions); err != nil {
		return nil, err
	}
	last := base.pages[len(base.pages)-1]
	lastURL, _ := url.Parse(last.url)
	base.Resources = r.fetchResources(ctx, last.url, optionsFor(base.origin, lastURL, resourceOptions))
	return base, nil
}

// describeLastPage 填写最后一页（识别结果所描述的页面）的地址、状态码、正文、标题、证书、Server、
// ICP 与公安联网备案号、技术栈。扫描入口与 FetchEntry 共用，两者对同一页面提取的信息相同。
func describeLastPage(ctx, navCtx context.Context, client *network.HTTPClient, base *BaseInfoResponse, options network.OptionsRequest) error {
	last := base.pages[len(base.pages)-1]
	final := pageResponse(last)
	base.FinalURL = last.url
	base.StatusCode = last.status
	base.BodyBytes = last.body
	base.Title = finger.GetTitleFromBody(navCtx, last.url, final, last.body, client, optionsFor(base.origin, final.Request.URL, options))
	if err := ctx.Err(); err != nil {
		return err
	}
	base.Certs = finger.GetCertInfos(base.Response)
	base.Server = finger.GetServerInfoFromResponse(final)
	base.ICP = finger.ExtractICPRecordFromBody(last.body)
	base.Gongan = finger.ExtractGonganRecordFromBody(last.body)
	if wapp, err := wappalyzer.NewWappalyzer(); err == nil {
		if data, err := wapp.GetWappalyzer(last.header, last.body); err == nil {
			base.Wappalyzer = data
		}
	}
	return nil
}

// FetchEntry 按扫描入口的方式请求 target，返回的页面与扫描时规则看到的相同：
// follow 为 true 时逐跳跟随（30x 总是跟随，Refresh、meta 与脚本跳转只在同一资产内跟随），
// 结果描述跳转链的最后一页，即 path 为 / 的 GET 规则首先匹配的页面；follow 为 false 时
// 只取第一个响应，即 follow_redirects: false 的根路径规则看到的页面；扫描会从这一页继续跳转时，
// 它不是入口链的最后一页，与规则看到的一样没有图标。
// 标题、Server、证书、备案号、技术栈与图标的提取方式与扫描相同（不读取附属资源，不计算 JARM）；options.Timeout 是每一跳的超时，整条链
// 另以两倍超时为总预算。
func FetchEntry(ctx context.Context, client *network.HTTPClient, target string, options network.OptionsRequest, follow bool) (*BaseInfoResponse, error) {
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
		options.Timeout = timeout
	}
	// 与扫描入口的资源选项相同：标题脚本等页面资源跟随 30x；各跳由 walkEntry 单独请求。
	options.FollowRedirects = true
	navCtx, cancel := context.WithTimeout(ctx, 2*timeout)
	defer cancel()
	base, err := walkEntry(ctx, navCtx, client, logger.FromContext(ctx), target, options, entryOptions{single: !follow})
	if err != nil {
		return nil, err
	}
	if err := describeLastPage(ctx, navCtx, client, base, options); err != nil {
		return nil, err
	}
	return base, nil
}

// IconHash 返回最后一页的 response.icon_hash：HTML 页面没有可用的图标时为 "0"，
// 不是 HTML 页面、是 30x 响应，或只取了第一页而扫描会从这一页继续跳转时为空。
func (b *BaseInfoResponse) IconHash() string {
	if b == nil || len(b.pages) == 0 || b.pages[len(b.pages)-1].response == nil {
		return ""
	}
	return b.pages[len(b.pages)-1].response.IconHash
}

// BodyTruncated 报告最后一页的正文是否超过读取上限被截断。
func (b *BaseInfoResponse) BodyTruncated() bool {
	return b != nil && len(b.pages) > 0 && b.pages[len(b.pages)-1].truncated
}

// entryOptions 是入口跳转链的附加采集。
type entryOptions struct {
	// jarm 为 true 时，最后一页是 HTTPS 页面则计算其所在主机端口的 JARM 指纹。
	jarm bool
	// single 为 true 时只取第一个响应，不跟随任何跳转。
	single bool
}

// walkEntry 请求入口并逐跳跟随，返回链上各页及其规则可见的响应。
// navCtx 约束整条链的耗时，ctx 是调用方的生命周期。options 是资源请求（图标）
// 使用的选项，各跳请求在此基础上关闭自动跟随。
func walkEntry(ctx, navCtx context.Context, client *network.HTTPClient, log logger.Sink, target string, options network.OptionsRequest, extra entryOptions) (*BaseInfoResponse, error) {
	hopOptions := options
	hopOptions.FollowRedirects = false
	hopOptions.Probe = true

	entry, first, err := requestEntry(navCtx, client, target, hopOptions)
	if err != nil {
		return &BaseInfoResponse{Url: target, Server: types.EmptyServerInfo()}, fmt.Errorf("发送请求失败: %w", err)
	}
	origin, err := url.Parse(entry)
	if err != nil {
		return nil, err
	}

	base := &BaseInfoResponse{Url: entry, origin: origin}
	visited := map[string]struct{}{navigationKey(origin): {}}
	current, resp := entry, first
	for {
		data, truncated, err := network.ReadResponseBodyLimit(resp, options.ReadLimit())
		_ = resp.Body.Close()
		if err != nil {
			if len(base.pages) == 0 {
				return nil, err
			}
			break
		}
		pageURL := resp.Request.URL
		base.pages = append(base.pages, &scanPage{url: current, status: int32(resp.StatusCode), header: resp.Header, body: data, request: finger.BuildProtoRequest(resp, http.MethodGet, "", "/"), source: resp, truncated: truncated})
		base.Response = resp

		next, kind := nextHop(pageURL, resp, data)
		if extra.single {
			// 不跟随，但要知道扫描是否会从这一页继续跳转（与下面的判断相同，不发请求）：
			// 会继续时这一页不是入口链的最后一页，不计算图标。下一跳请求失败时扫描会停在
			// 这一页，这种情况无法预先知道。
			base.cut = next != nil && (kind == finger.RedirectHTTP || network.SameOrigin(pageURL, next)) &&
				navigationKey(next) != navigationKey(origin) && client.RedirectAllowed(navCtx, pageURL, next)
			break
		}
		if next == nil {
			break
		}
		hop := Redirect{Type: kind, Status: int32(resp.StatusCode), From: current, To: next.String()}
		// 页面里识别出的跳转（Refresh、meta、脚本）只在当前页所在的资产内跟随：
		// 静态识别可能认错地址，不能据此访问其他主机。HTTP 30x 是服务端明确给出的，
		// 指向其他主机、协议或端口时同样跟随。
		if kind != finger.RedirectHTTP && !network.SameOrigin(pageURL, next) {
			base.RedirectTo = hop.To
			base.Redirects = append(base.Redirects, hop)
			break
		}
		key := navigationKey(next)
		if _, seen := visited[key]; seen || len(base.pages) > maxNavigationHops {
			break
		}
		// 网络策略不允许跟随时不访问下一跳，地址记入 RedirectTo，不作为错误。
		if !client.RedirectAllowed(navCtx, pageURL, next) {
			base.RedirectTo = hop.To
			base.Redirects = append(base.Redirects, hop)
			break
		}
		visited[key] = struct{}{}
		following, err := client.SendRequestHttp(network.WithRedirectHop(navCtx), http.MethodGet, hop.To, "", optionsFor(origin, next, hopOptions))
		if err != nil {
			// 后续页面不可达时保留已取得的页面，仍可识别入口。
			log.Debug("目标 %s 跟随跳转 %s 失败: %v", entry, hop.To, err)
			break
		}
		hop.Followed = true
		base.Redirects = append(base.Redirects, hop)
		current, resp = hop.To, following
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 链上每一页都参与根路径规则的匹配；图标只为最后一页计算（30x 与非 HTML 响应不计算），
	// 较早各页的 response.icon_hash 为空。只取第一页而扫描会继续跳转时，这一页也不计算。
	last := base.pages[len(base.pages)-1]
	base.HeaderOrder = network.ResponseHeaderOrder(last.source)
	if info, ok := network.ResponseTLS(last.source); ok {
		base.TLS = &info
		// JARM 在构造页面响应之前计算，使入口页与之后的规则都能读取 response.jarm。
		if lastURL, err := url.Parse(last.url); extra.jarm && err == nil && lastURL.Scheme == "https" {
			port := lastURL.Port()
			if port == "" {
				port = "443"
			}
			jarm, err := client.JARM(ctx, lastURL.Hostname(), port, options)
			if err != nil {
				log.Debug("目标 %s 计算 JARM 失败: %v", last.url, err)
			}
			base.TLS.JARM = jarm
			ctx = network.WithJARM(ctx, jarm)
		}
	}
	for _, page := range base.pages {
		pageURL, _ := url.Parse(page.url)
		pageCtx := ctx
		var iconEvidence func() *finger.IconEvidence
		icon := page == last && !base.cut
		if icon && options.IconEvidence {
			pageCtx, iconEvidence = finger.WithIconEvidenceSlot(ctx)
		}
		page.response = finger.BuildPageResponseOwned(pageCtx, pageResponse(page), page.body, client, optionsFor(origin, pageURL, options), page.url, icon)
		if iconEvidence != nil {
			base.Icon = iconEvidence()
		}
		network.RecorderFrom(ctx).Bind(page.source, page.response)
		if page.truncated {
			network.MarkTruncated(ctx, page.response)
		}
	}
	return base, nil
}

// optionsFor 返回请求 page 时使用的选项：page 不属于入口所在的资产时去掉自定义
// 请求头，令牌等信息只发给扫描目标自身。
func optionsFor(origin, page *url.URL, options network.OptionsRequest) network.OptionsRequest {
	if page == nil || !network.SameOrigin(origin, page) {
		options.CustomHeaders = nil
	}
	return options
}

// IsEntryPageRule 判断规则匹配的是否就是入口页：对根路径的、跟随跳转的普通 GET。
// 这类规则依次在入口跳转链的每一页上评估。
func IsEntryPageRule(req finger.RuleRequest) bool {
	path := strings.TrimSpace(req.Path)
	return (path == "" || path == "/") && isPageRule(req)
}

// entryError 是入口请求失败的原因，文本与原错误相同。unreachable 表示每次尝试都没有连上目标；
// opening 是目标在连接上最先发来的数据，不是 HTTP 服务时可据此判断服务协议。
type entryError struct {
	err         error
	unreachable bool
	opening     []byte
}

func (e *entryError) Error() string { return e.err.Error() }
func (e *entryError) Unwrap() error { return e.err }

// requestEntry 请求入口地址。目标未带协议时先 https 后 http；两者连接同一端口且
// TCP 连接失败时不再换协议，不可达的目标只等待一次超时。
//
// 发出过请求而失败时返回 entryError。经代理时连上的是代理；自定义 Dial 不一定触发连接探针，
// 网络策略拒绝的请求没有尝试连接，这几种情况都不能判定目标不可达。
func requestEntry(ctx context.Context, client *network.HTTPClient, target string, options network.OptionsRequest) (string, *http.Response, error) {
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target = target[:i]
	}
	candidates, samePort := network.TargetCandidates(target)
	var lastErr error
	var opening []byte
	reached := client.PolicyFor(ctx).Dial != nil
	for _, candidate := range candidates {
		if u, err := url.Parse(candidate); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return candidate, nil, fmt.Errorf("无效的目标地址 %q（只支持 http 与 https）", target)
		}
		probeCtx, probe := network.TrackConnection(ctx)
		resp, err := client.SendRequestHttp(probeCtx, http.MethodGet, candidate, "", options)
		if err == nil {
			return candidate, resp, nil
		}
		lastErr = err
		if data := probe.Opening(err); len(data) > 0 {
			opening = data
		}
		var denied *network.DeniedError
		reached = reached || probe.Connected() || errors.As(err, &denied)
		if ctx.Err() != nil || samePort && !probe.Connected() {
			break
		}
	}
	if lastErr != nil {
		lastErr = &entryError{err: lastErr, unreachable: !reached, opening: opening}
	}
	return target, nil, lastErr
}

// nextHop 返回页面指向的下一跳：30x 的 Location，或页面声明的客户端跳转。
func nextHop(page *url.URL, resp *http.Response, body []byte) (*url.URL, string) {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if location == "" {
			return nil, ""
		}
		next, err := page.Parse(location)
		if err != nil || next.Host == "" || next.Scheme != "http" && next.Scheme != "https" {
			return nil, ""
		}
		next.Fragment, next.RawFragment = "", ""
		return next, finger.RedirectHTTP
	}
	return finger.ClientRedirect(page, resp.Header, body)
}

// navigationKey 用于识别跳转回环：忽略片段，空路径等同于根路径。
func navigationKey(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return network.Origin(u) + path + "?" + u.RawQuery
}

// pageResponse 还原一页的响应头信息，供标题、Server 与资源提取使用。
// 连接信息（响应头顺序、TLS 握手）沿用该页实际读取的响应。
func pageResponse(page *scanPage) *http.Response {
	u, _ := url.Parse(page.url)
	resp := &http.Response{StatusCode: int(page.status), Status: fmt.Sprintf("%d %s", page.status, http.StatusText(int(page.status))), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: page.header, Body: http.NoBody, Request: &http.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)}}
	network.AttachResponseDetails(resp, page.source)
	return resp
}

// warmUpRequestCache 把入口跳转链写入本次扫描的请求缓存，并返回链上较早的各页。
//
// 根路径 GET 规则默认匹配最后一页；较早的各页由 evaluateFingerprint 依次补评。
// 不跟随重定向的根路径规则只看第一页，直接复用入口响应，不再另发请求。
func (r *Runner) warmUpRequestCache(result *TargetResult, base *BaseInfoResponse, cache *CacheManager) []*scanPage {
	last, first := base.pages[len(base.pages)-1], base.pages[0]
	result.LastRequest, result.LastResponse = last.request, last.response
	root := common.ParseTarget(result.URL, "/")
	cache.updateOwnedTargetCache(map[string]any{"request": last.request, "response": last.response}, root, true)
	cache.updateOwnedTargetCache(map[string]any{"request": first.request, "response": first.response}, root, false)
	earlier := make([]*scanPage, 0, len(base.pages)-1)
	for i := len(base.pages) - 2; i >= 0; i-- {
		earlier = append(earlier, base.pages[i])
	}
	return earlier
}

// ResolveTarget 确定目标所属的资产地址：已带协议时原样返回，否则请求一次入口
// 以确定 https 还是 http。
func (r *Runner) ResolveTarget(ctx context.Context, target string) (string, error) {
	target = strings.TrimSpace(target)
	if strings.HasPrefix(target, network.HttpPrefix) || strings.HasPrefix(target, network.HttpsPrefix) {
		return target, nil
	}
	ctx, done, err := r.life.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	options := r.buildHTTPOptions(r.requestTimeout(), false)
	options.Probe = true
	entry, resp, err := requestEntry(network.WithSession(ctx), r.httpClient, target, options)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	return entry, nil
}
