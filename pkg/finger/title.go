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
	"slices"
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

	// 查找 i18n 脚本：可用脚本的原始地址必须同时包含这两个区分大小写的片段。
	if bytes.Contains(body, []byte("i18n")) && bytes.Contains(body, []byte(".js")) {
		// 只看真正的 <script> 标签：注释或脚本字符串中的写法不会被浏览器加载。取第一个适用的脚本。
		for lexer := (metadataLexer[[]byte]{body: body}); ; {
			tok, ok := lexer.next()
			if !ok {
				break
			}
			if tok.end || !metadataEqualFold(tok.name, "script") {
				continue
			}
			match := titlePattern5.FindSubmatch(tok.attrs)
			if match == nil {
				continue
			}
			source := string(match[1])
			if !strings.HasSuffix(source, ".js") || !strings.Contains(source, "i18n") {
				continue
			}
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
	text, ok := titleElement(body)
	if !ok {
		return ""
	}
	title := cleanTitle(string(text))
	log.Debug("识别到标题: %s", title)

	// <title> 明显更长时多为占位或宣传文字，采用脚本给出的标题。
	if len(title) > titleScriptMargin {
		if scripted := scriptTitle(body); scripted != "" && len(title)-len(scripted) > titleScriptMargin {
			log.Debug("采用脚本中的标题: %s", scripted)
			title = scripted
		}
	}
	return title
}

// titleScriptMargin 是采用脚本中的标题时，<title> 至少要多出的字节数。
const titleScriptMargin = 30

// scriptTitle 返回页面自带的脚本以 document.title = ("标题") 给出的标题，没有时返回空串。
// 外链脚本、非脚本类型以及 <noscript> 与 <template> 中的脚本不会由浏览器在页面中执行，不参与识别。
func scriptTitle(body []byte) string {
	property := []byte("document.title")
	if !bytes.Contains(body, property) {
		return ""
	}
	template := 0
	for lexer := (metadataLexer[[]byte]{body: body}); ; {
		tok, ok := lexer.next()
		if !ok {
			return ""
		}
		switch {
		case metadataEqualFold(tok.name, "template"):
			template = nest(template, tok.end)
		case tok.end:
		case metadataEqualFold(tok.name, "noscript"):
			lexer.rawTag = "noscript"
		case metadataEqualFold(tok.name, "script") && template == 0 && inlineScript(tok.attrs):
			if tok, ok = lexer.next(); ok && tok.raw && bytes.Contains(tok.text, property) {
				if title := assignedTitle(string(tok.text)); title != "" {
					return title
				}
			}
		}
	}
}

// assignedTitle 返回脚本中第一个 document.title = ("标题") 的标题。括号内必须只有一个字符串字面量，
// 语句到右括号为止：比较语句、函数参数、变量与拼接的结果要执行脚本才能确定，不采用；条件分支中的赋值
// 不一定执行，与脚本跳转相同，也不采用。
func assignedTitle(source string) string {
	s := scriptScanner{src: source}
	punct := func(text string) bool {
		tok := s.next()
		return tok.kind == scriptPunct && tok.text == text
	}
	var flow redirectContext
	var owner, previous scriptToken
	for {
		tok := s.next()
		if tok.kind == scriptEOF {
			return ""
		}
		flow.observe(tok)
		// 前面有 . 时，只有当前窗口的 document 才是本页面；单独扫描的页面没有外层窗口，top 与 parent 就是它自己。
		here := previous.kind != scriptPunct || previous.text != "."
		if !here && owner.kind == scriptIdent {
			switch owner.text {
			case "window", "self", "top", "parent", "globalThis":
				here = true
			}
		}
		owner, previous = previous, tok
		if tok.kind != scriptIdent || tok.text != "document" || !here || flow.conditional() {
			continue
		}
		mark := s.mark()
		if punct(".") {
			if name := s.next(); name.kind == scriptIdent && name.text == "title" && punct("=") && punct("(") {
				if literal := s.next(); literal.kind == scriptString && !literal.dynamic && punct(")") && statementEnds(s.next()) {
					if title := strings.Join(strings.Fields(literal.text), " "); title != "" {
						return title
					}
				}
			}
		}
		s.reset(mark)
	}
}

// statementEnds 判断右括号之后的记号是否说明赋值到此为止；换行后以标点开头时表达式仍在继续。
func statementEnds(tok scriptToken) bool {
	if tok.kind == scriptPunct {
		return tok.text == ";" || tok.text == "}" || tok.text == ","
	}
	return tok.kind == scriptEOF || tok.newline
}

// titleElement 返回第一个 HTML <title> 元素的原文，取法与浏览器的 document.title 相同：脚本、样式、
// 注释、文本区、<noscript> 与 <template> 中的内容不是页面元素，SVG 与 MathML 中的 <title> 是图形的说明；
// 标签可以带属性。没有读到完整的结束标签（正文被截断）时不返回。返回值引用正文。
func titleElement(body []byte) ([]byte, bool) {
	if !containsFold(body, "<title") {
		return nil, false
	}
	lexer := metadataLexer[[]byte]{body: body}
	var outer titleScopes
	for {
		lexer.cdata = outer.foreign()
		tok, ok := lexer.next()
		if !ok {
			return nil, false
		}
		if len(tok.name) == 0 {
			continue
		}
		if outer.foreign() {
			// SVG 与 MathML 中的同名标签不是原始文本元素，其后仍按标签解析。
			lexer.rawTag = ""
			outer.foreignTag(tok)
			continue
		}
		switch {
		case tok.end:
			outer.close(tok.name)
		case metadataEqualFold(tok.name, "svg"):
			if !tok.selfClosing {
				outer.open(tok.name, svgContent)
			}
		case metadataEqualFold(tok.name, "math"):
			if !tok.selfClosing {
				outer.open(tok.name, mathContent)
			}
		case metadataEqualFold(tok.name, "template"):
			outer.open(tok.name, htmlContent)
		case metadataEqualFold(tok.name, "noscript"):
			// 浏览器启用脚本，<noscript> 的内容是原始文本。
			lexer.rawTag = "noscript"
		case metadataEqualFold(tok.name, "title") && !outer.contains("template"):
			var text []byte
			if tok, ok = lexer.next(); ok && tok.raw {
				text = tok.text
				tok, ok = lexer.next()
			}
			return text, ok && tok.end
		}
	}
}

// titleScopes 是决定 <title> 归属的外层元素，由外到内：SVG、MathML、<template>，以及 SVG 与 MathML 中
// 内容按 HTML 解析的元素（如 <foreignObject>）。其他元素不影响取舍，不记录。
type titleScopes []titleScope

type titleScope struct {
	name    []byte
	content titleContent
}

// titleContent 是一层元素中的标签所属的语言。
type titleContent uint8

const (
	htmlContent titleContent = iota
	svgContent
	mathContent
)

// maxTitleScopes 与浏览器的最大嵌套深度相同，更深的层不记录。
const maxTitleScopes = 512

func (s titleScopes) foreign() bool {
	return len(s) > 0 && s[len(s)-1].content != htmlContent
}

func (s *titleScopes) open(name []byte, content titleContent) {
	if len(*s) < maxTitleScopes {
		*s = append(*s, titleScope{name: name, content: content})
	}
}

// close 结束最近的同名元素及其中没有结束的各层；没有同名元素时忽略。
func (s *titleScopes) close(name []byte) {
	for i := len(*s) - 1; i >= 0; i-- {
		if bytes.EqualFold((*s)[i].name, name) {
			*s = (*s)[:i]
			return
		}
	}
}

func (s titleScopes) contains(name string) bool {
	return slices.ContainsFunc(s, func(scope titleScope) bool { return metadataEqualFold(scope.name, name) })
}

// foreignTag 处理 SVG 与 MathML 中的一个标签，规则取自 HTML 标准的 "parsing tokens in foreign content"：
// 段落、区块等 HTML 标签表示图形没有正常结束，浏览器从这里回到 HTML。
func (s *titleScopes) foreignTag(tok metadataToken[[]byte]) {
	name, content := strings.ToLower(string(tok.name)), (*s)[len(*s)-1].content
	switch {
	case foreignBreakout[name], name == "font" && !tok.end &&
		(metadataAttribute(tok.attrs, "color") != "" || metadataAttribute(tok.attrs, "face") != "" || metadataAttribute(tok.attrs, "size") != ""):
		for s.foreign() {
			*s = (*s)[:len(*s)-1]
		}
	case tok.end:
		s.close(tok.name)
	case tok.selfClosing:
	case name == "svg", name == "math", name == "template":
		s.open(tok.name, content)
	case content == svgContent:
		if name == "foreignobject" || name == "desc" || name == "title" {
			s.open(tok.name, htmlContent)
		}
	case name == "mi", name == "mo", name == "mn", name == "ms", name == "mtext":
		s.open(tok.name, htmlContent)
	case name == "annotation-xml":
		encoding := metadataAttribute(tok.attrs, "encoding")
		if strings.EqualFold(encoding, "text/html") || strings.EqualFold(encoding, "application/xhtml+xml") {
			s.open(tok.name, htmlContent)
		}
	}
}

// foreignBreakout 是 HTML 标准列出的、出现在 SVG 与 MathML 中时结束它们的 HTML 标签；它们的结束标签
// 对应图形之外的元素，同样结束图形。
var foreignBreakout = func() map[string]bool {
	set := make(map[string]bool)
	for name := range strings.FieldsSeq("b big blockquote body br center code dd div dl dt em embed h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var") {
		set[name] = true
	}
	return set
}()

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
	// titlePattern5 匹配 <script> 标签的属性部分。
	titlePattern5 = regexp.MustCompile(`(?i)type="text/javascript".*?src="(.*?)"`)
	titlePattern6 = regexp.MustCompile(`"top\.login\.title": "(.*?)",`)
)
