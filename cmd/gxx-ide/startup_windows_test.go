//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestIntegrityLevel(t *testing.T) {
	// 测试进程以普通方式或管理员身份运行，完整性级别至少为中。
	if rid := integrityRID(); rid < mediumIntegrityRID {
		t.Fatalf("integrityRID() = %#x, want >= %#x", rid, mediumIntegrityRID)
	}
	for rid, want := range map[uint32]string{0: "未知", 0x1000: "低", 0x2000: "中", 0x3000: "高", 0x4000: "系统"} {
		if got := integrityName(rid); got != want {
			t.Errorf("integrityName(%#x) = %q, want %q", rid, got, want)
		}
	}
	if msg := lowIntegrityMessage(); !strings.Contains(msg, "低完整性") || !strings.Contains(msg, "icacls") {
		t.Errorf("lowIntegrityMessage() lacks the remedy:\n%s", msg)
	}
	if msg := unwritableMessage([]string{"mkdir X: Access is denied."}); !strings.Contains(msg, "受控文件夹访问") || !strings.Contains(msg, "Access is denied") {
		t.Errorf("unwritableMessage() lacks causes or errors:\n%s", msg)
	}
}
