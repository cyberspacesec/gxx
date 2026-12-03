package cel

import "testing"

// 证据中的字节字面量写成易读形式：可打印字符原样，换行等写成转义，其余字节写成 \xNN。
func TestReadableBytesLiterals(t *testing.T) {
	for octal, want := range map[string]string{
		`response.body.bcontains(b"\156\147\151\156\170")`:                       `response.body.bcontains(b"nginx")`,
		`response.raw_header.bcontains(b"\101\072\040\061\012\102\072\040\062")`: `response.raw_header.bcontains(b"A: 1\nB: 2")`,
		`response.raw.bcontains(b"\000\001\377")`:                                `response.raw.bcontains(b"\x00\x01\xff")`,
		`response.body.bcontains(b"\344\270\255\042\134")`:                       `response.body.bcontains(b"中\"\\")`,
		`response.body.bcontains(b"\015\011")`:                                   `response.body.bcontains(b"\r\t")`,
	} {
		if got := readableBytesLiterals(octal); got != want {
			t.Errorf("%s\n得到 %s\n应为 %s", octal, got, want)
		}
	}
}
