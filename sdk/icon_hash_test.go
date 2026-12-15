package sdk_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/cyberspacesec/gxx/sdk"
)

// IconHash 与 FOFA 相同：期望值由 Python 对同样的字节计算，data[i] = byte(i*31+7)、前 8 字节换成
// PNG 签名，mmh3.hash(base64.encodebytes(data))。1,880 字节除以 57 余 56，Base64 最后一行恰好 76 个字符。
func TestIconHashMatchesFOFA(t *testing.T) {
	icon := make([]byte, 1880)
	for i := range icon {
		icon[i] = byte(i*31 + 7)
	}
	copy(icon, "\x89PNG\r\n\x1a\n")
	if got := sdk.IconHash(icon); got != "-287647055" {
		t.Fatalf("IconHash = %s, want -287647055", got)
	}
	if got := sdk.IconHash(nil); got != "0" {
		t.Fatalf("空输入 = %q, want \"0\"", got)
	}
}

// IconHash 与规则中 faviconHash 的结果相同，覆盖 Base64 最后一行恰好占满与未占满的各种长度。
func TestIconHashMatchesFaviconHashFunction(t *testing.T) {
	for _, size := range []int{1, 2, 3, 55, 56, 57, 58, 112, 113, 114, 1824, 1880, 4096} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i*131 + size)
		}
		out, err := sdk.EvaluateExpression(context.Background(), sdk.ExpressionInput{Expression: "faviconHash(icon)", Variables: map[string]any{"icon": data}})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := sdk.IconHash(data), strconv.FormatInt(out.Value.(int64), 10); got != want {
			t.Fatalf("%d 字节: IconHash = %s, faviconHash = %s", size, got, want)
		}
	}
}
