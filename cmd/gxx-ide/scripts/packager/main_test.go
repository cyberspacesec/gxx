package main

import (
	"os"
	"strings"
	"testing"
)

// macOS 目标按 macOSMinimum 链接，已有的 CGO 参数保留；用户显式指定的最低版本不被覆盖；其他平台不受影响。
func TestBuildEnvSetsMacOSMinimum(t *testing.T) {
	t.Setenv("CGO_CFLAGS", "-O2")
	t.Setenv("CGO_LDFLAGS", "-mmacosx-version-min=14.0")
	env := buildEnv("darwin", "arm64")
	if got := envValue(env, "CGO_CFLAGS"); got != "-O2 -mmacosx-version-min="+macOSMinimum {
		t.Fatalf("CGO_CFLAGS = %q", got)
	}
	if got := envValue(env, "CGO_LDFLAGS"); got != "-mmacosx-version-min=14.0" {
		t.Fatalf("CGO_LDFLAGS 被覆盖: %q", got)
	}
	if got := envValue(buildEnv("windows", "amd64"), "CGO_CFLAGS"); strings.Contains(got, "mmacosx") {
		t.Fatalf("Windows 不应带 macOS 参数: %q", got)
	}
}

// 未设置 CGO_CFLAGS 时保留 Go 默认的优化参数，再追加最低版本。
func TestBuildEnvKeepsDefaultCgoFlags(t *testing.T) {
	t.Setenv("CGO_CFLAGS", "")
	os.Unsetenv("CGO_CFLAGS")
	got := envValue(buildEnv("darwin", "arm64"), "CGO_CFLAGS")
	if want := strings.TrimSpace(goEnv("CGO_CFLAGS") + " -mmacosx-version-min=" + macOSMinimum); got != want || !strings.Contains(got, "-O2") {
		t.Fatalf("CGO_CFLAGS = %q，应为 %q", got, want)
	}
}
