//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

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
	rid := integrityRID()
	log.Printf("[gxx-ide] 以管理员身份运行: %v，完整性级别: %s", elevated, integrityName(rid))
	if rid != 0 && rid < mediumIntegrityRID {
		failStartupNoElevation(lowIntegrityMessage())
	}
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
	var problems []string
	for _, base := range bases {
		dir := filepath.Join(base, "GXX", name)
		if err := writableDir(dir); err != nil {
			log.Printf("[gxx-ide] WebView2 数据目录不可用 %s: %v", dir, err)
			problems = append(problems, err.Error())
			continue
		}
		webviewDataDir = dir
		log.Printf("[gxx-ide] WebView2 数据目录: %s", dir)
		return
	}
	// 用户目录都不可写时 WebView2 必然失败，并且失败时只打印到标准输出就退出；在这里说明原因。
	failStartupNoElevation(unwritableMessage(problems))
}

// failStartupNoElevation 与 failStartup 相同，但不提供以管理员身份重新启动：用于提权解决不了的错误。
func failStartupNoElevation(msg string) { fail(msg, false) }

// mediumIntegrityRID 是中完整性级别：普通方式打开程序时的级别。
const mediumIntegrityRID = 0x2000

// integrityRID 返回本进程令牌的完整性级别（低 0x1000、中 0x2000、高 0x3000）；读取失败时返回 0。
func integrityRID() uint32 {
	token := windows.GetCurrentProcessToken()
	var size uint32
	_ = windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &size)
	if size == 0 {
		return 0
	}
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], size, &size); err != nil {
		return 0
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])).Label.Sid
	if sid == nil || sid.SubAuthorityCount() == 0 {
		return 0
	}
	return sid.SubAuthority(uint32(sid.SubAuthorityCount()) - 1)
}

func integrityName(rid uint32) string {
	switch {
	case rid == 0:
		return "未知"
	case rid < 0x1000:
		return "不受信任"
	case rid < mediumIntegrityRID:
		return "低"
	case rid < 0x3000:
		return "中"
	case rid < 0x4000:
		return "高"
	default:
		return "系统"
	}
}

// lowIntegrityMessage 说明程序以低完整性级别运行：这时不能写入用户目录，WebView2 无法启动。
func lowIntegrityMessage() string {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	return fmt.Sprintf(`程序正以“低完整性”级别运行，不能写入用户目录，界面无法启动。

通常是程序所在的文件夹或它的上级文件夹带有 Windows 的低完整性标记，例如由沙盒中的程序创建或解压的文件夹。任选一种方法解决：
1. 把 gxx-ide.exe 复制到其他文件夹后再打开，例如 D:\GXX；
2. 在命令提示符中执行下面的命令，去掉这个文件夹的低完整性标记，然后重新打开：
   icacls "%s" /setintegritylevel (OI)(CI)M /T

程序位置：%s`, dir, exe)
}

// unwritableMessage 说明当前用户的目录都不可写。
func unwritableMessage(problems []string) string {
	exe, _ := os.Executable()
	return fmt.Sprintf(`不能写入当前用户的目录，界面无法启动：
%s

常见原因：
- Windows 安全中心的“受控文件夹访问”保护了用户目录，而本程序不在允许的应用中：在“病毒和威胁防护 → 勒索软件防护 → 允许应用通过受控文件夹访问”中添加本程序；
- 安全软件拦截了本程序写文件；
- 程序所在的文件夹带有低完整性标记：把程序复制到其他文件夹后再打开。

程序位置：%s`, "- "+strings.Join(problems, "\n- "), exe)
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

// showStartupError 弹窗说明错误。allowElevation 为 true、处于启动阶段且未以管理员身份运行时，
// 询问是否以管理员身份重新启动，用户选择“是”时返回 true。
func showStartupError(msg string, allowElevation bool) bool {
	starting := !uiReady.Load()
	text := "GXX IDE 出错，需要退出。\n\n" + msg
	if starting {
		text = "GXX IDE 无法启动。\n\n" + msg
	}
	if desktopLogPath != "" {
		text += "\n\n日志文件：" + desktopLogPath
	}
	flags := uint32(windows.MB_ICONERROR | windows.MB_SETFOREGROUND | windows.MB_TOPMOST)
	offerElevation := allowElevation && starting && !elevated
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
