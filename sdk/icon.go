package sdk

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/cyberspacesec/gxx/pkg/finger"
	"github.com/cyberspacesec/gxx/pkg/network"
)

// IconRequest 是 FetchIcon 读取的一个图标。
type IconRequest struct {
	URL string // http / https 地址或 data URL
	// Header 覆盖同名的默认请求头（随机选定的桌面浏览器 User-Agent、Accept 等），与 SendRequest 的
	// HTTPRequest.Header 相同。跟随跳转离开图标所在的源（协议、主机、端口）后只保留 User-Agent、
	// Accept 与 Accept-Language，其余自定义请求头不发往其他主机。
	Header map[string]string
}

// FetchIcon 读取一个给定的图标地址并返回图标证据，不需要 Engine 与页面，适合调用方已经知道图标地址
// 的场景（如浏览器渲染后从页面取得的图标地址）。req.URL 是 http / https 地址或 data URL。
//
// 读取方式与扫描读取页面图标相同：按浏览器的方式跟随跳转（最多 5 跳），只接受状态码 200 且内容是
// 图片的响应（PNG、ICO、JPEG、GIF、WebP 的文件签名，首个元素为 svg 的 SVG，或 Content-Type 为 image/*
// 且不是 HTML），流式读取到 EOF 计算哈希；data URL 解码后计算。证据的 MMH3 与规则中 response.icon_hash
// 的算法相同，SHA256 与 Bytes 描述完整的图标，Data 按 opts.IconEvidenceData 保留原始字节；没有页面
// 可比较，CrossOrigin 总为 false。
//
// 地址没有返回可用的图标（状态码不是 200、内容不是图片、data URL 不是图片或没有内容）时返回 nil 与
// nil。req.URL 为空时返回 ErrEmptyTarget，不是 http / https 地址或 data URL、选项非法时返回
// ErrInvalidRequest；被 NetworkPolicy 拒绝时可用 errors.As 取 *DeniedError；请求失败、读取中断与超时
// 返回对应的错误。opts 中 Proxy、Timeout、InsecureSkipVerify、NetworkPolicy 与 IconEvidenceData 生效，
// BodyLimit 不适用：图标与扫描一样读取到 EOF，内存占用不随图标大小增长。跟随的每一跳都经过
// NetworkPolicy（CheckTarget 的 Kind 为 icon），没有限速。
func FetchIcon(ctx context.Context, req IconRequest, opts RequestOptions) (*IconEvidence, error) {
	iconURL := strings.TrimSpace(req.URL)
	if iconURL == "" {
		return nil, ErrEmptyTarget
	}
	if !strings.HasPrefix(strings.ToLower(iconURL), "data:") {
		if u, err := url.Parse(iconURL); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("%w: icon URL must be an absolute http or https URL or a data URL: %q", ErrInvalidRequest, iconURL)
		}
	}
	if opts.IconEvidenceData < 0 {
		return nil, fmt.Errorf("%w: icon evidence data limit must not be negative", ErrInvalidRequest)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultRequestTimeout
	}
	client := network.NewHTTPClient()
	defer client.Close()
	client.SetInsecureSkipVerify(opts.InsecureSkipVerify)
	client.SetPolicy(opts.NetworkPolicy)
	evidence, err := finger.FetchIcon(network.WithSession(ctx), client, iconURL, network.OptionsRequest{
		Proxy:              strings.TrimSpace(opts.Proxy),
		Timeout:            opts.Timeout,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		CustomHeaders:      req.Header,
		IconEvidence:       true,
		IconEvidenceData:   opts.IconEvidenceData,
	})
	if err != nil {
		return nil, err
	}
	return convertIcon(evidence), nil
}
