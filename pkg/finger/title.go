/*
  - Package fingerYaml
    @Author: zhizhuo
    @IDE：GoLand
    @File: title.go
    @Date: 2025/4/3 上午9:47*
*/
package finger

import (
	"bytes"
	"context"
	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/utils/common"
	"github.com/cyberspacesec/gxx/utils/logger"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// GetTitleFromBody 消费已限长的正文，附加资源继承同一次扫描的请求策略。
func GetTitleFromBody(ctx context.Context, urlStr string, resp *http.Response, bodyBytes []byte, client *network.HTTPClient, options network.OptionsRequest) string {
	// 按响应声明的字符集解码为 UTF-8（Content-Type 或正文内 <meta charset>），
	// 未声明时合法 UTF-8 原样保留、其余按 GB18030 兜底。统一走 decodeHTMLBody，
	// 修复 Big5 / Shift_JIS / ISO-8859-1 等页面标题乱码。
	body := decodeHTMLBody(bodyBytes, resp.Header.Get("Content-Type"))

	// 解析URL
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		logger.FromContext(ctx).Debug("解析URL出错: %v", err)
		return ""
	}

	title := documentTitle(logger.FromContext(ctx), body)
	var titleURL string

	// 查找i18n JavaScript文件
	i18nRegex := titlePattern5
	// 可用脚本的原始地址必须同时包含这两个区分大小写的片段。
	hasI18nSource := bytes.Contains(body, []byte("i18n")) && bytes.Contains(body, []byte(".js"))
	// 只消费到第一个适用的脚本，不保留页面内全部脚本的匹配切片。
	for start := 0; hasI18nSource && start < len(body); {
		match := i18nRegex.FindSubmatchIndex(body[start:])
		if match == nil {
			break
		}
		source := string(body[start+match[2] : start+match[3]])
		start += match[1]
		if strings.HasSuffix(source, ".js") && strings.Contains(source, "i18n") {
			// 按页面地址解析相对路径；只读取同一资产上的脚本。
			if ref, err := url.Parse(strings.TrimSpace(source)); err == nil {
				if resolved := parsedURL.ResolveReference(ref); network.SameOrigin(parsedURL, resolved) {
					titleURL = resolved.String()
				}
			}
			break
		}
	}

	// 尝试从i18n JavaScript文件获取标题
	if titleURL != "" {
		logger.FromContext(ctx).Debug("识别到国际化，从i18n JS文件获取标题数据")

		if respTitle, err := client.SendRequestHttp(network.WithRequestKind(ctx, network.RequestResource), http.MethodGet, titleURL, "", options); err != nil {
			logger.FromContext(ctx).Debug("获取i18n JS文件出错: %v", err)
		} else {
			var script []byte
			if respTitle.StatusCode == http.StatusOK {
				script, err = network.ReadResponseBody(respTitle, options.ReadLimit())
			}
			_ = respTitle.Body.Close()
			if err != nil {
				logger.FromContext(ctx).Debug("读取i18n JS响应出错: %v", err)
			} else if matches := titlePattern6.FindSubmatch(decodeHTMLBody(script, respTitle.Header.Get("Content-Type"))); len(matches) > 1 {
				title = string(matches[1])
				logger.FromContext(ctx).Debug("从i18n JS文件获取标题: %s", title)
			}
		}
	}

	// 返回值可能来自整页 HTML 或脚本的子串，结果只持有标题本身。
	return strings.Clone(title)
}

// PageTitle 从已经取得的页面正文提取标题，不发出请求：正文按 contentType 与 <meta charset> 声明的字符集
// 解码为 UTF-8，取 <title> 与脚本中 document.title 给出的标题，与 GetTitleFromBody 相同；页面通过同一
// 资产上的 i18n 脚本设置标题时，GetTitleFromBody 会读取该脚本，PageTitle 不读取。
func PageTitle(body []byte, contentType string) string {
	return strings.Clone(documentTitle(logger.Discard(), decodeHTMLBody(body, contentType)))
}

// documentTitle 从已解码为 UTF-8 的正文取 <title> 与脚本中 document.title 给出的标题，不读取外部脚本。
// 返回值可能引用正文。
func documentTitle(log logger.Sink, body []byte) string {
	var title string

	// 使用正则表达式查找标题，使用(?s)模式修饰符支持跨行匹配
	titleRegex := titlePattern3
	titleMatches := titleRegex.FindSubmatch(body)
	if len(titleMatches) > 1 {
		title = cleanTitle(string(titleMatches[1]))
		log.Debug("通过正则表达式识别到标题: %s", title)
	}

	// 在JavaScript中查找document.title
	domTitleRegex := titlePattern4
	var domTitleMatches [][]byte
	// 该模式必须含左括号；缺失时无需运行整页正则。
	if bytes.Contains(body, []byte("(")) {
		domTitleMatches = domTitleRegex.FindSubmatch(body)
	}
	if len(domTitleMatches) > 1 {
		domSource := string(domTitleMatches[1])
		log.Debug("识别到DOM渲染的标题: %s", domSource)
		domTitle := strings.ReplaceAll(domSource, "\"", "")

		invalidTitles := []string{"title", ".title", "top.", ".login", "=", "||", "''", "null"}
		isInvalid := false
		for _, invalid := range invalidTitles {
			if strings.Contains(domTitle, invalid) {
				isInvalid = true
				break
			}
		}
		if !isInvalid && len(domTitle) > 0 {
			lowerDomTitle := strings.ToLower(domTitle)
			if !strings.Contains(lowerDomTitle, "null") && !strings.Contains(lowerDomTitle, "--") && !strings.Contains(title, ".title") && !strings.Contains(title, "document") && len(title)-len(domTitle) > 30 {
				log.Debug("DOM标题符合要求，更新标题")
				title = domTitle
			} else {
				log.Debug("DOM标题不符合要求，跳过")
			}
		} else {
			log.Debug("DOM标题不符合要求，跳过")
		}

	}
	return title
}

// cleanTitle 移除空白字符并清理标题字符串
func cleanTitle(title string) string {
	// 先确保标题是UTF-8编码，再把 &amp; 这类 HTML 实体还原成浏览器显示的字符
	title = html.UnescapeString(common.Str2UTF8(title))

	// 移除制表符、换行符和回车符
	title = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' ' // 将这些字符替换为空格，而不是删除它们
		}
		return r
	}, title)

	// 将多个空格替换为单个空格
	space := false
	title = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			if space {
				return -1
			}
			space = true
			return ' '
		}
		space = false
		return r
	}, title)

	return strings.TrimSpace(title)
}

var (
	titlePattern3 = regexp.MustCompile(`(?is)<title>(.*?)</title>`)
	titlePattern4 = regexp.MustCompile(`(?i)document\.title.*?=.*?\((.*?)\)`)
	titlePattern5 = regexp.MustCompile(`(?i)type="text/javascript".*?src="(.*?)"`)
	titlePattern6 = regexp.MustCompile(`"top\.login\.title": "(.*?)",`)
)
