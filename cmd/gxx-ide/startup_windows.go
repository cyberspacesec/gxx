//go:build windows

package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/wailsapp/go-webview2/webviewloader"
	winopts "github.com/wailsapp/wails/v2/pkg/options/windows"
	"golang.org/x/sys/windows"
)

// elevated 表示本进程是否以管理员身份（提权令牌）运行。
var elevated = windows.GetCurrentProcessToken().IsElevated()

// prepareWebView 记录 WebView2 运行环境并选择数据目录。
//
// Wails 默认把 WebView2 数据放在 %APPDATA%\<程序文件名>。WebView2 的同一个数据目录不能同时
// 被提权和未提权的进程使用，微软也建议把数据放在 %LOCALAPPDATA%。这里改用
// %LOCALAPPDATA%\GXX\WebView2，以管理员身份运行时用单独的 WebView2-admin，两种启动方式
// 互不影响；目录不可写时依次退到 %APPDATA%\GXX 与临时目录。
func prepareWebView() {
	log.Printf("[gxx-ide] 以管理员身份运行: %v", elevated)
	if v, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString(""); err == nil {
		log.Printf("[gxx-ide] WebView2 运行时: %s", v)
	} else {
		log.Printf("[gxx-ide] 未找到 WebView2 运行时: %v", err)
	}
	name := "WebView2"
	if elevated {
		name = "WebView2-admin"
	}
	var bases []string
	if dir, err := os.UserCacheDir(); err == nil {
		bases = append(bases, dir)
	}
	if dir, err := os.UserConfigDir(); err == nil {
		bases = append(bases, dir)
	}
	bases = append(bases, os.TempDir())
	for _, base := range bases {
		dir := filepath.Join(base, "GXX", name)
		if err := writableDir(dir); err != nil {
			log.Printf("[gxx-ide] WebView2 数据目录不可用 %s: %v", dir, err)
			continue
		}
		webviewDataDir = dir
		log.Printf("[gxx-ide] WebView2 数据目录: %s", dir)
		return
	}
}

// writableDir 创建目录，并确认当前进程能在其中创建文件。
func writableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".gxx-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// windowsOptions 返回 Wails 的 Windows 选项：WebView2 数据目录与中文提示。
func windowsOptions() *winopts.Options {
	return &winopts.Options{WebviewUserDataPath: webviewDataDir, Messages: webviewMessages}
}

// webviewMessages 是 Wails 在缺少或无法使用 WebView2 运行时时显示的提示。
var webviewMessages = &winopts.Messages{
	InstallationRequired: "运行 GXX IDE 需要 Microsoft Edge WebView2 运行时。点击“确定”下载并安装，安装在后台进行，请稍候。",
	UpdateRequired:       "Microsoft Edge WebView2 运行时版本过低。点击“确定”下载并安装更新，安装在后台进行，请稍候。",
	MissingRequirements:  "缺少运行环境",
	Webview2NotInstalled: "未安装 WebView2 运行时",
	Error:                "错误",
	FailedToInstall:      "WebView2 运行时没有安装成功，请重试。",
	DownloadPage:         "运行 GXX IDE 需要 WebView2 运行时。点击“确定”打开下载页面。最低版本：",
	PressOKToInstall:     "点击“确定”安装。",
	ContactAdmin:         "运行 GXX IDE 需要 WebView2 运行时，请联系系统管理员安装。",
	InvalidFixedWebview2: "指定的 WebView2 运行时无效，请检查最低版本要求与路径。",
	WebView2ProcessCrash: "WebView2 进程崩溃，需要重新启动 GXX IDE。",
}

// idYes 是 MessageBox 中“是”按钮的返回值。
const idYes = 6

// showStartupError 弹窗说明错误。启动阶段且未以管理员身份运行时询问是否以管理员身份重新启动，
// 用户选择“是”时返回 true。
func showStartupError(msg string) bool {
	starting := !uiReady.Load()
	text := "GXX IDE 出错，需要退出。\n\n" + msg
	if starting {
		text = "GXX IDE 无法启动。\n\n" + msg
	}
	if desktopLogPath != "" {
		text += "\n\n日志文件：" + desktopLogPath
	}
	flags := uint32(windows.MB_ICONERROR | windows.MB_SETFOREGROUND | windows.MB_TOPMOST)
	offerElevation := starting && !elevated
	if offerElevation {
		text += "\n\n如果是权限问题，可以以管理员身份重新启动。现在以管理员身份重新启动吗？"
		flags |= windows.MB_YESNO
	}
	textPtr, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return false
	}
	title, _ := windows.UTF16PtrFromString("GXX 指纹规则编辑器 v" + version)
	ret, _ := windows.MessageBox(0, textPtr, title, flags)
	return offerElevation && ret == idYes
}

// relaunchElevated 通过 UAC 以管理员身份重新启动本程序，参数与工作目录不变。
func relaunchElevated() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cwd, _ := os.Getwd()
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(os.Args[1:]))
	dir, _ := windows.UTF16PtrFromString(cwd)
	if err := windows.ShellExecute(0, verb, file, args, dir, windows.SW_SHOWNORMAL); err != nil {
		writeLogLine("以管理员身份重新启动失败: " + err.Error())
	}
}
