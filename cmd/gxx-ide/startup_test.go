package main

import (
	"strings"
	"testing"
)

// 以下日志行按 go-webview2 v1.0.23 的格式构造（pkg/edge/chromium.go）。
const (
	envFailedLine = "2026/12/04 16:00:00 [WebView2] Environment creation failed with error code 2147942405: Access is denied.\n"
	envOKLine     = "2026/12/04 16:00:00 [WebView2] Environment created successfully\n"
	frameLine     = "2026/12/04 16:00:00 1: github.com/wailsapp/go-webview2/pkg/edge.(*Chromium).errorCallback\n\tC:/go/pkg/mod/github.com/wailsapp/go-webview2@v1.0.23/pkg/edge/chromium.go:151\n"
)

func TestIsWebViewFailure(t *testing.T) {
	for line, want := range map[string]bool{
		envFailedLine: true,
		frameLine:     true,
		envOKLine:     false,
		"2026/12/04 16:00:00 [gxx-ide] 界面已加载\n": false,
	} {
		if got := isWebViewFailure([]byte(line)); got != want {
			t.Errorf("isWebViewFailure(%q) = %v, want %v", line, got, want)
		}
	}
}

func TestWebViewFailureDetail(t *testing.T) {
	webviewDataDir = `C:\Users\u\AppData\Local\GXX\WebView2`
	defer func() { webviewDataDir = "" }()

	got := webviewFailureDetail(envFailedLine, "")
	for _, want := range []string{"Access is denied", "错误码 0x80070005", "没有权限访问 WebView2 数据目录", webviewDataDir} {
		if !strings.Contains(got, want) {
			t.Errorf("detail for environment failure lacks %q:\n%s", want, got)
		}
	}

	// 创建控制器失败时，错误信息打印在标准输出上，由日志文件末尾取得。
	stdout := "[WebView2 Error] error creating controller with 8007139f: The group or resource is not in the correct state to perform the requested operation."
	got = webviewFailureDetail(frameLine, stdout)
	for _, want := range []string{"error creating controller", "错误码 0x8007139F", "权限级别不同"} {
		if !strings.Contains(got, want) {
			t.Errorf("detail for controller failure lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "errorCallback") {
		t.Errorf("detail should not quote the stack frame:\n%s", got)
	}
}
