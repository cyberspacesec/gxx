package finger

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/cyberspacesec/gxx/utils/common"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/unicode"
)

var (
	// 从 Content-Type 头及 <meta http-equiv="Content-Type"> 的 content 中提取 charset。
	contentTypeCharsetRe = regexp.MustCompile(`(?i)charset\s*=\s*["']?([\w.:+-]+)`)
	// 从 XML 声明中提取 encoding。
	xmlEncodingRe = regexp.MustCompile(`^<\?xml[^>]*?encoding[\x00-\x20]*=[\x00-\x20]*(?:"([^"\x00-\x20>]+)"|'([^'\x00-\x20>]+)')`)
)

// maxCharsetScan 是正文中查找字符集声明的范围，与 HTML 标准相同。
const maxCharsetScan = 1024

// decodeHTMLBody 将响应正文解码为 UTF-8。
//
// 仅在存在明确字符集声明（见 declaredEncoding）且该字符集非 UTF-8 时，用对应解码器
// 转换，避免把 Big5 / Shift_JIS / ISO-8859-1 等页面按 GB18030 解码造成乱码与关键字漏匹配。
//
// 无明确声明时不做字符集猜测（避免把中文 GBK 页面误判为 windows-1252）：
// 合法（含末尾被截断的多字节序列）UTF-8 原样保留，其余按 GB18030 兜底——
// 面向大量省略或错误标注字符集的中文站点。
//
// 返回值可能与入参共享底层数组（当无需转换时），调用方不得假设其独占。
func decodeHTMLBody(body []byte, contentType string) []byte {
	if len(body) == 0 {
		return body
	}
	if enc := declaredEncoding(contentType, body); enc != nil && enc != unicode.UTF8 {
		if decoded, err := enc.NewDecoder().Bytes(body); err == nil && len(decoded) > 0 {
			return decoded
		}
	}
	if common.ValidUTF8Truncated(body) {
		return body
	}
	return []byte(common.Str2UTF8(string(body)))
}

// declaredEncoding 返回响应明确声明的字符集，没有可识别的声明时返回 nil。先后与 HTML 标准相同：
// 字节顺序标记、Content-Type 头、正文前部的 <meta> 声明、XML 声明。
func declaredEncoding(contentType string, body []byte) encoding.Encoding {
	switch {
	case bytes.HasPrefix(body, []byte("\xef\xbb\xbf")):
		return unicode.UTF8
	case bytes.HasPrefix(body, []byte("\xff\xfe")), bytes.HasPrefix(body, []byte("\xfe\xff")):
		return unicode.UTF16(unicode.LittleEndian, unicode.UseBOM)
	}
	if m := contentTypeCharsetRe.FindStringSubmatch(contentType); m != nil {
		if enc, err := htmlindex.Get(m[1]); err == nil {
			return enc
		}
	}
	head := body[:min(len(body), maxCharsetScan)]
	if enc := metaEncoding(head); enc != nil {
		return enc
	}
	if m := xmlEncodingRe.FindSubmatch(head); m != nil {
		return embeddedEncoding(string(m[1]) + string(m[2]))
	}
	return nil
}

// metaEncoding 返回第一个有效的 <meta charset> 或 <meta http-equiv="Content-Type"> 声明；注释、脚本与其他
// <meta>（如页面描述）中的写法不是声明。
func metaEncoding(head []byte) encoding.Encoding {
	for lexer := (metadataLexer[[]byte]{body: head}); ; {
		tok, ok := lexer.next()
		if !ok {
			return nil
		}
		if tok.end || !metadataEqualFold(tok.name, "meta") {
			continue
		}
		// 无引号的 <meta charset=big5/> 中斜杠属于属性值，这里仍按 big5 识别。
		name := strings.TrimSuffix(metadataAttribute(tok.attrs, "charset"), "/")
		if name == "" && strings.EqualFold(strings.TrimSpace(metadataAttribute(tok.attrs, "http-equiv")), "content-type") {
			if m := contentTypeCharsetRe.FindStringSubmatch(metadataAttribute(tok.attrs, "content")); m != nil {
				name = m[1]
			}
		}
		if enc := embeddedEncoding(name); enc != nil {
			return enc
		}
	}
}

// embeddedEncoding 返回写在正文中的字符集名称对应的编码，无法识别时返回 nil。能按 ASCII 读到声明的正文
// 不会是 UTF-16，这样的声明按 UTF-8 处理。
func embeddedEncoding(name string) encoding.Encoding {
	enc, err := htmlindex.Get(name)
	if err != nil {
		return nil
	}
	if canonical, err := htmlindex.Name(enc); err == nil && strings.HasPrefix(canonical, "utf-16") {
		return unicode.UTF8
	}
	return enc
}
