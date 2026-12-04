package main

// 桌面模式的运行日志与启动失败提示。
//
// Windows 发布版是 GUI 程序，没有控制台；从访达启动的 macOS 应用也看不到标准输出。Wails 与
// go-webview2 出错时只往标准输出或标准 log 打印，随后退出，或停在没有窗口的状态，用户看到的
// 只是“双击没有反应”。这里把标准 log、不可用的标准输出与崩溃信息写入日志文件，并在启动失败时
// 说明原因（Windows 上弹窗，见 showStartupError）。

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	// desktopLogPath 是本次运行的日志文件；打开失败时为空。
	desktopLogPath string
	// logOut 是标准 log 底层的输出。启动失败的记录直接写这里：webviewFailureWatch 在标准 log
	// 持有锁时调用 failStartup，再经标准 log 写会死锁。
	logOut io.Writer = os.Stderr
	// webviewDataDir 是 WebView2 数据目录（仅 Windows，见 prepareWebView）。
	webviewDataDir string
	// uiReady 在前端页面加载完成后为 true，此后的错误不再是“启动失败”。
	uiReady atomic.Bool
	// noDialog 为 true 时启动失败不弹窗，只写日志与标准错误（-no-dialog，供自动化测试使用）。
	noDialog bool
)

// startDesktopLog 打开日志文件 <用户缓存目录>/GXX/logs/gxx-ide.log（Windows 为
// %LOCALAPPDATA%\GXX\logs，macOS 为 ~/Library/Caches/GXX/logs），上一次运行的日志保留为
// gxx-ide.prev.log。日志文件打不开时（用户目录不可写）仍写标准错误，并照常识别启动失败、弹窗说明。
func startDesktopLog() {
	defer func() { log.SetOutput(&webviewFailureWatch{out: logOut}) }()
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "GXX", "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	path := filepath.Join(dir, "gxx-ide.log")
	if err := os.Rename(path, filepath.Join(dir, "gxx-ide.prev.log")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// 另一个实例正在写这个文件（Windows 不允许改名打开中的文件），本次单独写一份。
		path = filepath.Join(dir, fmt.Sprintf("gxx-ide-%d.log", os.Getpid()))
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return
	}
	desktopLogPath = path
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	logOut = f
	if usable(os.Stderr) {
		logOut = io.MultiWriter(os.Stderr, f)
	} else {
		os.Stderr = f
	}
	// Windows GUI 程序的标准输出不可用；go-webview2 把错误详情打印在标准输出上。
	if !usable(os.Stdout) {
		os.Stdout = f
	}
}

// usable 判断标准流是否可写：Windows GUI 程序的标准流句柄为空，Stat 会失败。
func usable(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := f.Stat()
	return err == nil
}

// webviewFailureWatch 把标准 log 写到 out，并识别 go-webview2 的致命错误：创建 WebView2 环境
// 失败（之后程序停在没有窗口的状态），或其错误处理函数打印调用栈（打印完直接退出）。识别到时
// 先说明原因再退出。只匹配 go-webview2 固定的日志格式；格式变了只是不再弹窗，日志照常写入。
type webviewFailureWatch struct {
	out   io.Writer
	fired atomic.Bool
}

func (w *webviewFailureWatch) Write(p []byte) (int, error) {
	n, err := w.out.Write(p)
	if isWebViewFailure(p) && w.fired.CompareAndSwap(false, true) {
		failStartup("WebView2 初始化失败。" + webviewFailureDetail(string(p), lastLogLine("[WebView2 Error]")))
	}
	return n, err
}

// isWebViewFailure 判断一行标准 log 是否表示 go-webview2 的致命错误。
func isWebViewFailure(line []byte) bool {
	return bytes.Contains(line, []byte("[WebView2] Environment creation failed")) ||
		bytes.Contains(line, []byte("1: github.com/wailsapp/go-webview2/"))
}

var hresultPattern = regexp.MustCompile(`error code (\d+)|with ([0-9a-fA-F]{8})\b`)

// webviewHints 是常见 WebView2 错误码的说明。
var webviewHints = map[uint64]string{
	0x80070005: "没有权限访问 WebView2 数据目录。",
	0x8007139F: "WebView2 数据目录正被另一个权限级别不同的进程使用，例如以管理员身份运行的 GXX IDE 仍未退出。",
	0x80070002: "找不到 WebView2 运行时，请安装 Microsoft Edge WebView2 运行时。",
	0x800700AA: "WebView2 数据目录被占用或无法访问，常见于程序不能写入用户目录时。",
}

// webviewFailureDetail 由触发的日志行与标准输出上最后一条 go-webview2 错误组成说明：
// 错误信息、错误码与常见错误码的含义，以及 WebView2 数据目录。
func webviewFailureDetail(line, lastError string) string {
	msg := ""
	if i := strings.Index(line, "[WebView2]"); i >= 0 {
		msg = strings.TrimSpace(line[i:])
	} else if lastError != "" {
		msg = lastError
	}
	var parts []string
	if msg != "" {
		parts = append(parts, msg)
	}
	if m := hresultPattern.FindStringSubmatch(msg); m != nil {
		var code uint64
		if m[1] != "" {
			code, _ = strconv.ParseUint(m[1], 10, 32)
		} else {
			code, _ = strconv.ParseUint(m[2], 16, 32)
		}
		parts = append(parts, fmt.Sprintf("错误码 0x%08X。%s", code, webviewHints[code]))
	}
	if webviewDataDir != "" {
		parts = append(parts, "WebView2 数据目录："+webviewDataDir)
	}
	return strings.Join(parts, "\n")
}

// lastLogLine 返回日志文件末尾最后一条包含 marker 的行；go-webview2 把错误信息打印在标准输出，
// Windows GUI 程序的标准输出已指向日志文件。
func lastLogLine(marker string) string {
	if desktopLogPath == "" {
		return ""
	}
	f, err := os.Open(desktopLogPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	const tail = 16 << 10
	if info, err := f.Stat(); err == nil && info.Size() > tail {
		_, _ = f.Seek(info.Size()-tail, io.SeekStart)
	}
	data, _ := io.ReadAll(f)
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if j := strings.Index(lines[i], marker); j >= 0 {
			return strings.TrimSpace(lines[i][j:])
		}
	}
	return ""
}

// failStartup 记录错误并退出；Windows 上先弹窗说明原因，启动阶段且未以管理员身份运行时，
// 可选择以管理员身份重新启动。
func failStartup(msg string) { fail(msg, true) }

// failStartupNoElevation 与 failStartup 相同，但不提供以管理员身份重新启动：用于提权解决不了的错误。
func failStartupNoElevation(msg string) { fail(msg, false) }

func fail(msg string, offerElevation bool) {
	if uiReady.Load() {
		writeLogLine("运行出错: " + msg)
	} else {
		writeLogLine("启动失败: " + msg)
	}
	if !noDialog && showStartupError(msg, offerElevation) {
		relaunchElevated()
	}
	os.Exit(1)
}

// recoverPanic 记录主 goroutine 的 panic 与调用栈，说明错误后退出；在 main 中 defer 调用。
func recoverPanic() {
	if r := recover(); r != nil {
		writeLogLine(fmt.Sprintf("panic: %v\n%s", r, debug.Stack()))
		failStartup(fmt.Sprintf("程序异常：%v", r))
	}
}

// writeLogLine 不经标准 log 直接写一行日志（标准 log 的锁可能正被当前调用方持有）。
func writeLogLine(msg string) {
	fmt.Fprintf(logOut, "%s [gxx-ide] %s\n", time.Now().Format("2006/01/02 15:04:05"), msg)
}
