package finger

import (
	"html"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cyberspacesec/gxx/utils/common"
)

// gonganDigits 是公安联网备案号的数字位数。
const gonganDigits = 14

// ExtractGonganRecordFromBody 从只读正文提取公安联网备案号，如「京公网安备11010502012345号」，不保留整页引用。
//
// 识别方式与 ICP 备案号相同：只识别可见文本，注释、脚本、样式、模板与属性中的样例不算；号码可以被
// 行内标签、空白或实体分隔，全角数字与繁体字归一化，块级元素打断未完成的号码；优先返回公安备案官网
// 链接内的号码，其次返回首个可见文本中的号码。号码由省份简称、“公网安备”、14 位数字与“号”组成，
// 返回值去掉其中的空白。
func ExtractGonganRecordFromBody(body []byte) string {
	if !metadataMayContainGongan(body) {
		return ""
	}
	if !common.ValidUTF8Truncated(body) {
		return extractGonganText(common.Str2UTF8(string(body)))
	}
	return extractGonganText(body)
}

// metadataMayContainGongan 检查 UTF-8 与 GB18030 的“安备”“安備”以及数字字符引用；
// 没有这些线索的正文不可能识别出公安联网备案号，无需校验编码与解析。
func metadataMayContainGongan(body []byte) bool {
	for _, needle := range [...]string{"安备", "安備", "\xb0\xb2\xb1\xb8", "\xb0\xb2\x82\xe4", "&#"} {
		if metadataIndex(body, needle) >= 0 {
			return true
		}
	}
	return false
}

func extractGonganText[S metadataSource](body S) string {
	var match gonganMatcher
	walker := visibleTextWalker[S]{lexer: metadataLexer[S]{body: body}, authority: isGonganAuthority}
	for {
		event, ok := walker.next()
		if !ok {
			break
		}
		if event.boundary {
			match.boundary()
		} else {
			feedGonganText(&match, event.text, event.official)
		}
		if match.authoritative != "" {
			return match.authoritative
		}
	}
	return match.first
}

// isGonganAuthority 按完整主机名判断链接是否指向全国互联网安全管理服务平台。
func isGonganAuthority(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "" && !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "beian.mps.gov.cn", "www.beian.gov.cn", "beian.gov.cn":
		return true
	}
	return false
}

// feedGonganText 把一段可见文本交给识别状态。没有未完成的号码时跳到下一个“公”或字符引用，
// 只记住其前面紧挨着的字（省份简称）。
func feedGonganText[S metadataSource](m *gonganMatcher, text S, official bool) {
	for i := 0; i < len(text); {
		if m.state == 0 && text[i] != '&' {
			at := nextGonganStart(text[i:])
			if at < 0 {
				skipGonganText(m, text[i:])
				return
			}
			if at > 0 {
				skipGonganText(m, text[i:i+at])
				i += at
				continue
			}
		}
		if text[i] == '&' {
			end := metadataEntityEnd(text, i)
			raw := string(text[i:end])
			if decoded := html.UnescapeString(raw); decoded != raw {
				for _, r := range decoded {
					m.feed(r, official)
				}
				i = end
				continue
			}
		}
		r, size := metadataRune(text[i:])
		m.feed(r, official)
		i += size
	}
}

func nextGonganStart[S metadataSource](text S) int {
	next := metadataIndex(text, "公")
	if at := metadataIndex(text, "&"); at >= 0 && (next < 0 || at < next) {
		next = at
	}
	return next
}

// skipGonganText 跳过不含号码开头的文本，记住最后一个非空白的字。
func skipGonganText[S metadataSource](m *gonganMatcher, text S) {
	for len(text) > 0 {
		r, size := lastMetadataRune(text)
		if !gonganSpace(r) {
			m.prev = r
			return
		}
		text = text[:len(text)-size]
	}
}

func gonganSpace(r rune) bool { return unicode.IsSpace(r) || r == 0x200b || r == 0xfeff }

// gonganMatcher 只保存一个短候选：省份简称、“公网安备”、14 位数字与“号”，共 32 字节。
type gonganMatcher struct {
	buf                  [32]byte
	n, state, digits     int
	prev                 rune
	official             bool
	first, authoritative string
}

func (m *gonganMatcher) append(r rune) { m.n += utf8.EncodeRune(m.buf[m.n:], r) }

func (m *gonganMatcher) boundary() { m.state = 0; m.n = 0; m.prev = 0 }

func (m *gonganMatcher) commit() {
	if m.official {
		m.authoritative = string(m.buf[:m.n])
	} else if m.first == "" {
		m.first = string(m.buf[:m.n])
	}
}

func (m *gonganMatcher) feed(r rune, official bool) {
	if r >= 0xff01 && r <= 0xff5e {
		r -= 0xfee0
	}
	switch r {
	case '網':
		r = '网'
	case '備':
		r = '备'
	case '號':
		r = '号'
	}
	// 空白与零宽字符不打断号码，也不作为省份简称。
	if gonganSpace(r) {
		return
	}
	previous := m.prev
	m.prev = r
	if m.state > 0 && !m.advance(r) {
		m.state = 0
	}
	if m.state == 0 && r == '公' && icpProvince(previous) {
		m.n, m.digits, m.official, m.state = 0, 0, official, 1
		m.append(previous)
		m.append(r)
	}
}

// advance 把 r 接到未完成的号码上；接不上时返回 false。
func (m *gonganMatcher) advance(r rune) bool {
	switch m.state {
	case 1:
		if r != '网' {
			return false
		}
	case 2:
		if r != '安' {
			return false
		}
	case 3:
		if r != '备' {
			return false
		}
	case 4:
		if r >= '0' && r <= '9' && m.digits < gonganDigits {
			m.append(r)
			m.digits++
			return true
		}
		if r == '号' && m.digits == gonganDigits {
			m.append(r)
			m.commit()
			m.state = 0
			return true
		}
		return false
	}
	m.append(r)
	m.state++
	return true
}
