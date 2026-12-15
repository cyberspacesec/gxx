package finger

import (
	"context"
	"encoding/base64"
	"strconv"

	"github.com/spaolacci/murmur3"
)

// 测试辅助：把常见的调用形式包装到生产函数上，测试覆盖的是扫描实际执行的代码。

// GetIconURL 返回优先级最高的图标地址，没有候选时为默认的 /favicon.ico。
func GetIconURL(pageURL, body string) string { return GetIconURLFromBody(pageURL, []byte(body)) }

func GetIconURLFromBody(pageURL string, body []byte) string {
	if urls := extractIconURLs(pageURL, body); len(urls) > 0 {
		return urls[0]
	}
	return defaultFaviconURL(pageURL)
}

func extractIconURLs[S metadataSource](pageURL string, body S) []string {
	urls, _ := collectIconURLs(pageURL, body)
	return urls
}

func ExtractICPRecord(body string) string { return ExtractICPRecordFromBody([]byte(body)) }

// StandBase64 是图标哈希编码的参考实现，照搬 Python base64.encodebytes 的做法：每 57 个
// 字节一块，每块编码后加一个换行（FOFA、Shodan 用 mmh3.hash(base64.encodebytes(data))）。
func StandBase64(raw []byte) []byte {
	out := make([]byte, 0, base64.StdEncoding.EncodedLen(len(raw))+(len(raw)+56)/57)
	for len(raw) > 0 {
		chunk := raw[:min(len(raw), 57)]
		out = base64.StdEncoding.AppendEncode(out, chunk)
		out = append(out, '\n')
		raw = raw[len(chunk):]
	}
	return out
}

// hashIconBytes 用参考实现计算整段图片的哈希，与流式实现对照。
func hashIconBytes(raw []byte) int32 {
	if len(raw) == 0 {
		return 0
	}
	h := murmur3.New32()
	_, _ = h.Write(StandBase64(raw))
	return int32(h.Sum32())
}

// iconHashOf 下载并计算单个图标地址的哈希。
func iconHashOf(g *GetIconHash) string {
	return strconv.FormatInt(int64(g.getIconHash(context.Background(), g.iconURL)), 10)
}
