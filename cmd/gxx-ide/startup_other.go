//go:build !windows

package main

import winopts "github.com/wailsapp/wails/v2/pkg/options/windows"

// prepareWebView 只在 Windows 上选择 WebView2 数据目录。
func prepareWebView() {}

// windowsOptions 只在 Windows 上生效。
func windowsOptions() *winopts.Options { return nil }

// showStartupError 在 Windows 以外不弹窗：错误已写入日志文件与标准错误。
func showStartupError(string, bool) bool { return false }

// relaunchElevated 只在 Windows 上通过 UAC 重新启动。
func relaunchElevated() {}
