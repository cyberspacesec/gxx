package finger

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/cyberspacesec/gxx/pkg/network"
)

const maxIconCandidates = 64
const maxIconAttempts = 8

type iconCandidate struct {
	path     string
	priority int
}

func defaultFaviconURL(pageURL string) string {
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return ""
	}
	u.Path = "/favicon.ico"
	u.RawPath = ""
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func collectIconURLs[S metadataSource](pageURL string, body S) ([]string, int) {
	page, err := url.Parse(pageURL)
	if err != nil || page.Host == "" {
		return nil, 0
	}
	base := page
	baseSeen := false
	var candidates [maxIconCandidates]iconCandidate
	n := 0
	add := func(raw string, priority int) {
		if raw == "" {
			return
		}
		if isICOPath(raw) {
			priority *= 2
		} else {
			priority = priority*2 + 1
		}
		for i := 0; i < n; i++ {
			if candidates[i].path == raw {
				if priority < candidates[i].priority {
					for i > 0 && candidates[i-1].priority > priority {
						candidates[i] = candidates[i-1]
						i--
					}
					candidates[i] = iconCandidate{raw, priority}
				}
				return
			}
		}
		at := n
		if n == len(candidates) {
			at = n - 1
			if priority >= candidates[at].priority {
				return
			}
		} else {
			n++
		}
		for at > 0 && candidates[at-1].priority > priority {
			candidates[at] = candidates[at-1]
			at--
		}
		candidates[at] = iconCandidate{raw, priority}
	}
	lexer := metadataLexer[S]{body: body}
	templateDepth := 0
	for {
		tok, ok := lexer.next()
		if !ok {
			break
		}
		if metadataEqualFold(tok.name, "template") {
			if tok.end {
				if templateDepth > 0 {
					templateDepth--
				}
			} else {
				templateDepth++
			}
			continue
		}
		if tok.end || templateDepth > 0 || len(tok.name) == 0 {
			continue
		}
		switch {
		case metadataEqualFold(tok.name, "base"):
			if !baseSeen {
				href := metadataAttribute(tok.attrs, "href")
				if href != "" {
					baseSeen = true
					if u, err := url.Parse(strings.TrimSpace(href)); err == nil {
						resolved := page.ResolveReference(u)
						if resolved.Scheme == "http" || resolved.Scheme == "https" {
							base = resolved
						}
					}
				}
			}
		case metadataEqualFold(tok.name, "link"):
			rel := metadataAttribute(tok.attrs, "rel")
			priority := -1
			for _, value := range strings.Fields(rel) {
				switch strings.ToLower(value) {
				case "icon":
					priority = 0
				case "apple-touch-icon", "apple-touch-icon-precomposed", "fluid-icon", "mask-icon", "apple-touch-startup-image", "apple-touch-icon-image", "shortcut":
					if priority < 0 {
						priority = 1
					}
				}
			}
			if priority < 0 {
				typ := metadataAttribute(tok.attrs, "type")
				if strings.EqualFold(metadataAttribute(tok.attrs, "id"), "favicon") || rel == "" && (strings.EqualFold(typ, "image/x-icon") || strings.EqualFold(typ, "image/vnd.microsoft.icon")) {
					priority = 0
				}
			}
			href := metadataAttribute(tok.attrs, "href")
			if priority >= 0 {
				add(href, priority)
			} else if isImagePath(href) {
				add(href, 4)
			}
		case metadataEqualFold(tok.name, "meta"):
			name := strings.ToLower(metadataAttribute(tok.attrs, "name"))
			if name == "msapplication-tileimage" || name == "msapplication-square70x70logo" || name == "msapplication-square150x150logo" || name == "msapplication-wide310x150logo" || name == "msapplication-square310x310logo" {
				add(metadataAttribute(tok.attrs, "content"), 1)
			} else if strings.EqualFold(metadataAttribute(tok.attrs, "property"), "og:image") || strings.EqualFold(metadataAttribute(tok.attrs, "itemprop"), "image") {
				add(metadataAttribute(tok.attrs, "content"), 2)
			}
		case metadataEqualFold(tok.name, "img"):
			src := metadataAttribute(tok.attrs, "src")
			lower := strings.ToLower(src)
			if strings.Contains(lower, "favicon") || strings.Contains(lower, "icon") {
				add(src, 3)
			}
		case metadataEqualFold(tok.name, "a"):
			href := metadataAttribute(tok.attrs, "href")
			if isImagePath(href) {
				add(href, 4)
			}
		}
	}
	var result []string
	declared := 0
	for _, candidate := range candidates[:n] {
		raw := resolveIconURL(base, candidate.path)
		if raw == "" {
			continue
		}
		duplicate := false
		for _, old := range result {
			if old == raw {
				duplicate = true
				break
			}
		}
		if !duplicate {
			result = append(result, raw)
			if candidate.priority <= 3 {
				declared++
			}
		}
	}
	return result, declared
}

func resolveIconURL(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 5 && strings.EqualFold(raw[:5], "data:") {
		return raw
	}
	raw = iconURLControlStripper.Replace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u = base.ResolveReference(u)
	if u.Host == "" || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return ""
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.RawQuery = iconQueryEscaper.Replace(u.RawQuery)
	return u.String()
}

var iconQueryEscaper = strings.NewReplacer(" ", "%20", "\"", "%22", "'", "%27", "<", "%3C", ">", "%3E")
var iconURLControlStripper = strings.NewReplacer("\t", "", "\r", "", "\n", "")

func isICOPath(raw string) bool {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	return len(raw) >= 4 && strings.EqualFold(raw[len(raw)-4:], ".ico")
}

func isImagePath(raw string) bool {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	for _, ext := range [...]string{".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"} {
		if len(raw) >= len(ext) && strings.EqualFold(raw[len(raw)-len(ext):], ext) {
			return true
		}
	}
	return false
}

// GetPageIconHash 依次验证页面候选，最后回退根路径。所有请求共享一个
// 时间预算；失败不写长期缓存，签名参数不同的地址保持独立。
func GetPageIconHash(ctx context.Context, client *network.HTTPClient, pageURL string, body []byte, options network.OptionsRequest) string {
	hash, evidence := pageIcon(ctx, client, pageURL, body, options)
	keepIconEvidence(ctx, pageURL, evidence)
	return hash
}

// pageIcon 返回页面图标的哈希；请求选项开启 IconEvidence 时同时返回选中图标的证据，
// 证据来自计算哈希的同一次读取。
func pageIcon(ctx context.Context, client *network.HTTPClient, pageURL string, body []byte, options network.OptionsRequest) (string, *IconEvidence) {
	evidence := -1
	if options.IconEvidence {
		evidence = max(options.IconEvidenceData, 0)
	}
	proxy, timeout := options.Proxy, options.Timeout
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fetch := func(raw string, headers map[string]string) (string, *IconEvidence, bool) {
		hash, captured := getIconHashExactCached(ctx, client, raw, proxy, timeout, headers, evidence)
		return hash, captured, hash != "" && hash != "0"
	}
	urls, declared := collectIconURLs(pageURL, body)
	attempted := min(declared, maxIconAttempts)
	// 失败的抓取不进入缓存；记录已请求过的地址，页面声明的图标就是默认地址时不再重复请求。
	tried := make(map[string]bool, attempted+1)
	for _, raw := range urls[:attempted] {
		if iconContextExpired(ctx) {
			return "0", nil
		}
		tried[normalizeIconURL(raw)] = true
		if hash, captured, ok := fetch(raw, pageIconHeaders(pageURL, raw, options.CustomHeaders)); ok {
			return hash, captured
		}
	}
	if iconContextExpired(ctx) {
		return "0", nil
	}
	if raw := defaultFaviconURL(pageURL); raw != "" && !tried[normalizeIconURL(raw)] {
		headers := pageIconHeaders(pageURL, raw, options.CustomHeaders)
		if hash, captured, ok := fetch(raw, headers); ok {
			return hash, captured
		}
		// 无声明图标时给默认地址第二次机会，容忍 /favicon.ico 的瞬时 404/5xx。
		// 失败不写长期缓存，因此这是有意的少量重试；社交图片后备依赖此次确认默认图标确实缺失。
		if declared == 0 && !iconContextExpired(ctx) {
			if hash, captured, ok := fetch(raw, headers); ok {
				return hash, captured
			}
		}
	}
	// 社交图片、<img> 与图片链接只是猜测的图标线索，可能指向任意主机；
	// 只请求与页面同一资产的地址。明确声明的图标（rel=icon 等）不受此限制。
	page, _ := url.Parse(pageURL)
	for _, raw := range urls[declared:] {
		if attempted == maxIconAttempts || iconContextExpired(ctx) {
			break
		}
		if guess, err := url.Parse(raw); err != nil || !network.SameOrigin(page, guess) {
			continue
		}
		attempted++
		if hash, captured, ok := fetch(raw, pageIconHeaders(pageURL, raw, options.CustomHeaders)); ok {
			return hash, captured
		}
	}
	return "0", nil
}

// pageIconHeaders 返回请求图标时带的请求头。图标与页面同源时带上页面的全部自定义请求头；
// 跨源时只带浏览器对任何主机都会发送的 User-Agent 与 Accept-Language，认证信息等其余
// 请求头不离开页面所在的源。
func pageIconHeaders(pageURL, iconURL string, custom map[string]string) map[string]string {
	page, pageErr := url.Parse(pageURL)
	icon, iconErr := url.Parse(iconURL)
	same := pageErr == nil && iconErr == nil && strings.EqualFold(page.Scheme, icon.Scheme) && strings.EqualFold(page.Host, icon.Host)
	headers := make(map[string]string)
	for key, value := range custom {
		key = http.CanonicalHeaderKey(key)
		if same || key == "User-Agent" || key == "Accept-Language" {
			headers[key] = value
		}
	}
	if pageErr == nil && headers["Referer"] == "" && (iconErr != nil || page.Scheme != "https" || icon.Scheme == "https") {
		if same {
			page.User = nil
			page.Fragment = ""
			page.RawFragment = ""
			headers["Referer"] = page.String()
		} else {
			headers["Referer"] = page.Scheme + "://" + page.Host + "/"
		}
	}
	return headers
}
