package sdk

import (
	"strconv"

	"github.com/cyberspacesec/gxx/utils/common"
)

// IconHash 返回调用方已有的图标原始字节的哈希（32 位 MurmurHash3 的有符号十进制），不发请求，不需要 Engine。
// 算法与规则中的 response.icon_hash、CEL 的 faviconHash、FOFA 的 icon_hash 与 Shodan 的 http.favicon.hash
// 相同：mmh3.hash(base64.encodebytes(data))。不校验内容是不是图片；data 为空时返回 "0"，与 HTML 页面
// 没有可用图标时的 response.icon_hash 相同。
func IconHash(data []byte) string {
	return strconv.FormatInt(int64(common.Mmh3Hash32(common.Base64Encode(data))), 10)
}
