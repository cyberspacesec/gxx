//go:build windows

// winsmoke 在 Windows 上启动构建好的 GXX IDE，确认窗口和界面能正常加载。
//
// 以当前身份和临时创建的普通（非管理员）本地账户各启动两次：一次放在英文路径，一次放在含中文、
// 空格和括号的路径，普通账户第二次使用中文用户名（用户配置与 WebView2 数据目录也在中文路径下）。
// 普通账户通过 CreateProcessWithLogonW 登录并加载其用户配置，与普通用户双击打开程序相同。每次启动都要求：
// 日志出现“界面已加载”、没有启动失败记录、WebView2 数据目录与权限对应、/healthz 返回期望的版本，
// 并且关闭窗口后进程正常退出。需要管理员权限（创建账户）。发布流水线在打包 Windows 版前运行：
//
//	go run ./scripts/winsmoke -exe build/bin/gxx-ide.exe -version 1.8.11
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procCreateProcessWithLogonW = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithLogonW")
	procPostMessage             = windows.NewLazySystemDLL("user32.dll").NewProc("PostMessageW")
	procGetWindowText           = windows.NewLazySystemDLL("user32.dll").NewProc("GetWindowTextW")
	procGetWindowRect           = windows.NewLazySystemDLL("user32.dll").NewProc("GetWindowRect")
	portPattern                 = regexp.MustCompile(`HTTP server 启动: http://127\.0\.0\.1:(\d+)`)
	dataDirPattern              = regexp.MustCompile(`WebView2 数据目录: (.+)`)
)

const (
	logonWithProfile = 0x1
	wmClose          = 0x0010
	// chineseDir 是放置程序的中文路径，含空格与括号。
	chineseDir = `GXX 中文路径 测试\子目录 (1)`
	// reportedDir 是用户反馈无法启动的目录结构：多级中文目录与含点号的日期目录。
	reportedDir = `搬\整理工作\2026.11.23\人工审核\gxx-ide_win_x64_1.8.2`
)

func main() {
	exe := flag.String("exe", filepath.Join("build", "bin", "gxx-ide.exe"), "要启动的 gxx-ide.exe")
	version := flag.String("version", "", "期望 /healthz 返回的版本；为空时不核对")
	timeout := flag.Duration("timeout", 2*time.Minute, "每次启动等待界面加载的时间")
	flag.Parse()

	path, err := filepath.Abs(*exe)
	if err != nil {
		fatal(err)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		fatal(errors.New("需要以管理员身份运行：要创建临时的普通用户账户"))
	}

	failed := false
	report := func(name string, err error) {
		if err != nil {
			fmt.Printf("FAIL %s: %v\n", name, err)
			failed = true
			return
		}
		fmt.Printf("ok   %s\n", name)
	}

	adminLog := func() string { return filepath.Join(os.Getenv("LOCALAPPDATA"), "GXX", "logs", "gxx-ide.log") }
	fmt.Println("== 管理员身份")
	report("管理员身份", smoke(func() (process, error) { return start(path, filepath.Dir(path)) },
		adminLog, "WebView2-admin", *version, *timeout))

	fmt.Println("== 管理员身份，中文路径")
	report("管理员身份，中文路径", func() error {
		copied, cleanup, err := copyToPublic(path, chineseDir)
		if err != nil {
			return err
		}
		defer cleanup()
		return smoke(func() (process, error) { return start(copied, filepath.Dir(copied)) }, adminLog, "WebView2-admin", *version, *timeout)
	}())

	fmt.Println("== 管理员身份，D 盘多级中文目录（用户反馈的路径）")
	report("管理员身份，D 盘多级中文目录", func() error {
		base := `D:\`
		if _, err := os.Stat(base); err != nil {
			base = os.Getenv("PUBLIC")
		}
		copied, cleanup, err := copyUnder(base, path, reportedDir)
		if err != nil {
			return err
		}
		defer cleanup()
		return smoke(func() (process, error) { return start(copied, filepath.Dir(copied)) }, adminLog, "WebView2-admin", *version, *timeout)
	}())

	fmt.Println("== 普通用户账户")
	report("普通用户账户", smokeAsStandardUser(path, "gxxsmoke", "gxx-smoke", *version, *timeout))

	fmt.Println("== 中文用户名的普通用户账户，中文路径")
	report("中文用户名的普通用户账户，中文路径", smokeAsStandardUser(path, "测试用户", chineseDir, *version, *timeout))

	fmt.Println("== 普通用户账户，带低完整性标记的目录")
	report("普通用户账户，带低完整性标记的目录", smokeLowIntegrity(path, *timeout))

	fmt.Println("== 中文用户名的普通用户账户，多级中文目录")
	report("中文用户名的普通用户账户，多级中文目录", smokeAsStandardUser(path, "王测试", reportedDir, *version, *timeout))

	if failed {
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// smokeAsStandardUser 创建临时的普通本地账户 user，把程序复制到所有用户可读的 dir 后以该账户启动。
func smokeAsStandardUser(exe, user, dir, wantVersion string, timeout time.Duration) error {
	password, err := randomPassword()
	if err != nil {
		return err
	}
	_ = exec.Command("net", "user", user, "/delete").Run()
	add := exec.Command("net", "user", user, password, "/add")
	add.Stdin = strings.NewReader("Y\n") // 回答 net user 可能出现的确认提示
	if out, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("创建普通用户账户: %v %s", err, out)
	}
	defer exec.Command("net", "user", user, "/delete").Run()
	// CreateProcessWithLogonW 依赖“辅助登录”服务。
	_ = exec.Command("sc", "config", "seclogon", "start=", "demand").Run()
	_ = exec.Command("sc", "start", "seclogon").Run()

	copied, cleanup, err := copyToPublic(exe, dir)
	if err != nil {
		return err
	}
	defer cleanup()
	return smoke(func() (process, error) { return startAsUser(user, password, copied, filepath.Dir(copied)) },
		func() string { return userLogPath(user) }, "WebView2", wantVersion, timeout)
}

// copyToPublic 把程序复制到所有用户可读的 %PUBLIC%\<dir>\gxx-ide.exe，返回路径与清理函数。
func copyToPublic(exe, dir string) (string, func(), error) {
	return copyUnder(os.Getenv("PUBLIC"), exe, dir)
}

// copyUnder 把程序复制到 <base>\<dir>\gxx-ide.exe，返回路径与清理函数（删除 dir 的第一级目录）。
func copyUnder(base, exe, dir string) (string, func(), error) {
	root := filepath.Join(base, strings.SplitN(dir, `\`, 2)[0])
	target := filepath.Join(base, dir)
	if err := os.MkdirAll(target, 0o755); err != nil {
		return "", nil, err
	}
	copied := filepath.Join(target, "gxx-ide.exe")
	if err := copyFile(exe, copied); err != nil {
		os.RemoveAll(root)
		return "", nil, err
	}
	return copied, func() { os.RemoveAll(root) }, nil
}

// userLogPath 返回临时账户的日志文件；账户的用户配置目录在首次登录时创建。
func userLogPath(user string) string {
	matches, _ := filepath.Glob(filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", user+"*", "AppData", "Local", "GXX", "logs", "gxx-ide.log"))
	sort.Slice(matches, func(i, j int) bool { return modTime(matches[i]).After(modTime(matches[j])) })
	if len(matches) == 0 {
		return ""
	}
	return matches[0]
}

func modTime(path string) time.Time {
	if info, err := os.Stat(path); err == nil {
		return info.ModTime()
	}
	return time.Time{}
}

// process 是启动的程序进程。
type process struct {
	handle windows.Handle
	pid    uint32
	output string // 标准输出与标准错误的文件；以其他账户启动时为空
}

// capturedOutput 返回进程的标准输出与标准错误。
func (p process) capturedOutput() string {
	if p.output == "" {
		return ""
	}
	data, err := os.ReadFile(p.output)
	if err != nil || len(data) == 0 {
		return ""
	}
	return "--- 标准输出与标准错误\n" + string(data)
}

// exited 返回进程是否已退出及其退出码。
func (p process) exited() (bool, uint32) {
	if event, _ := windows.WaitForSingleObject(p.handle, 0); event != windows.WAIT_OBJECT_0 {
		return false, 0
	}
	var code uint32
	_ = windows.GetExitCodeProcess(p.handle, &code)
	return true, code
}

func (p process) kill() {
	_ = windows.TerminateProcess(p.handle, 1)
	_, _ = windows.WaitForSingleObject(p.handle, 10000)
}

// start 以当前身份启动程序，标准输出与标准错误写入临时文件。
func start(exe, dir string, args ...string) (process, error) {
	app, cmdLine, cwd, err := processArgs(exe, dir, args)
	if err != nil {
		return process{}, err
	}
	outputPath, handle, err := captureFile()
	if err != nil {
		return process{}, err
	}
	defer windows.CloseHandle(handle)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Flags: windows.STARTF_USESTDHANDLES, StdOutput: handle, StdErr: handle}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, cmdLine, nil, nil, true, windows.CREATE_UNICODE_ENVIRONMENT, nil, cwd, &si, &pi); err != nil {
		return process{}, fmt.Errorf("启动: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	return process{handle: pi.Process, pid: pi.ProcessId, output: outputPath}, nil
}

// startAsUser 以指定本地账户登录并启动程序，环境变量取自该账户的用户配置；辅助登录服务把
// STARTUPINFO 中的标准句柄复制给新进程，标准输出与标准错误同样写入临时文件。
func startAsUser(user, password, exe, dir string, args ...string) (process, error) {
	app, cmdLine, cwd, err := processArgs(exe, dir, args)
	if err != nil {
		return process{}, err
	}
	outputPath, handle, err := captureFile()
	if err != nil {
		return process{}, err
	}
	defer windows.CloseHandle(handle)
	name, _ := windows.UTF16PtrFromString(user)
	domain, _ := windows.UTF16PtrFromString(".")
	secret, _ := windows.UTF16PtrFromString(password)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Flags: windows.STARTF_USESTDHANDLES, StdOutput: handle, StdErr: handle}
	var pi windows.ProcessInformation
	r, _, callErr := procCreateProcessWithLogonW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(domain)), uintptr(unsafe.Pointer(secret)),
		logonWithProfile, uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(cmdLine)), windows.CREATE_UNICODE_ENVIRONMENT, 0,
		uintptr(unsafe.Pointer(cwd)), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if r == 0 {
		return process{}, fmt.Errorf("以普通用户账户启动: %w", callErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	return process{handle: pi.Process, pid: pi.ProcessId, output: outputPath}, nil
}

// captureFile 创建可继承句柄的临时文件，接收被启动程序的标准输出与标准错误：main() 之前的
// 崩溃、写不了日志文件时的错误都只出现在标准错误上。
func captureFile() (string, windows.Handle, error) {
	f, err := os.CreateTemp("", "gxx-smoke-output-*.txt")
	if err != nil {
		return "", 0, err
	}
	path := f.Name()
	_ = f.Close()
	name, _ := windows.UTF16PtrFromString(path)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, &sa, windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", 0, fmt.Errorf("创建输出文件: %w", err)
	}
	return path, handle, nil
}

// processArgs 返回启动参数：随机端口加上 extra，工作目录为程序所在目录。
func processArgs(exe, dir string, extra []string) (app, cmdLine, cwd *uint16, err error) {
	if app, err = windows.UTF16PtrFromString(exe); err != nil {
		return
	}
	argv := append([]string{exe, "-port", "0"}, extra...)
	if cmdLine, err = windows.UTF16PtrFromString(windows.ComposeCommandLine(argv)); err != nil {
		return
	}
	cwd, err = windows.UTF16PtrFromString(dir)
	return
}

// smokeLowIntegrity 把程序放进带低完整性标记的目录，以临时普通账户启动（-no-dialog）：程序应识别出
// 低完整性级别，说明原因后以退出码 1 结束，而不是没有任何反应。
func smokeLowIntegrity(exe string, timeout time.Duration) error {
	const user = "gxxlow"
	password, err := randomPassword()
	if err != nil {
		return err
	}
	_ = exec.Command("net", "user", user, "/delete").Run()
	add := exec.Command("net", "user", user, password, "/add")
	add.Stdin = strings.NewReader("Y\n")
	if out, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("创建普通用户账户: %v %s", err, out)
	}
	defer exec.Command("net", "user", user, "/delete").Run()

	copied, cleanup, err := copyToPublic(exe, `GXX 低完整性 测试\子目录`)
	if err != nil {
		return err
	}
	defer cleanup()
	root := filepath.Dir(filepath.Dir(copied))
	if out, err := exec.Command("icacls", root, "/setintegritylevel", "(OI)(CI)L", "/T").CombinedOutput(); err != nil {
		return fmt.Errorf("设置低完整性标记: %v %s", err, out)
	}
	p, err := startAsUser(user, password, copied, filepath.Dir(copied), "-no-dialog")
	if err != nil {
		return err
	}
	defer windows.CloseHandle(p.handle)
	for deadline := time.Now().Add(timeout); ; time.Sleep(500 * time.Millisecond) {
		if done, code := p.exited(); done {
			out := p.capturedOutput()
			if code != 1 || !strings.Contains(out, "完整性级别: 低") || !strings.Contains(out, "低完整性") {
				return fmt.Errorf("应识别低完整性级别并以退出码 1 结束，实际退出码 %d\n%s", code, out)
			}
			fmt.Print(out)
			return nil
		}
		if time.Now().After(deadline) {
			p.kill()
			return fmt.Errorf("%s 内没有退出\n%s%s", timeout, readLog(userLogPath(user)), p.capturedOutput())
		}
	}
}

// smoke 启动一次程序并完成全部核对。
func smoke(launch func() (process, error), logPath func() string, wantDataDir, wantVersion string, timeout time.Duration) error {
	if path := logPath(); path != "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("删除旧日志: %w", err)
		}
	}
	p, err := launch()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(p.handle)

	deadline := time.Now().Add(timeout)
	for {
		time.Sleep(500 * time.Millisecond)
		text := readLog(logPath())
		if done, code := p.exited(); done {
			return fmt.Errorf("界面加载前进程退出，退出码 %d（0x%08X）\n%s%s", code, code, text, p.capturedOutput())
		}
		if strings.Contains(text, "启动失败") {
			p.kill()
			return fmt.Errorf("程序报告启动失败\n%s", text)
		}
		if strings.Contains(text, "界面已加载") {
			break
		}
		if time.Now().After(deadline) {
			p.kill()
			return fmt.Errorf("%s 内界面没有加载\n%s%s", timeout, text, p.capturedOutput())
		}
	}

	text := readLog(logPath())
	if err := check(text, wantDataDir, wantVersion); err != nil {
		p.kill()
		return fmt.Errorf("%w\n%s", err, text)
	}
	// Wails 先在 goroutine 中回调 OnDomReady（写“界面已加载”），再在界面线程显示窗口；等窗口可见。
	visibleAfter := time.Now()
	for !hasVisibleWindow(p.pid) {
		if time.Since(visibleAfter) > 30*time.Second {
			state := describeWindows(p.pid)
			p.kill()
			return fmt.Errorf("界面加载后 30 秒内程序窗口一直不可见（%s）\n%s%s", state, readLog(logPath()), p.capturedOutput())
		}
		if done, code := p.exited(); done {
			return fmt.Errorf("窗口显示前进程退出，退出码 %d\n%s%s", code, readLog(logPath()), p.capturedOutput())
		}
		time.Sleep(200 * time.Millisecond)
	}
	if wait := time.Since(visibleAfter); wait > time.Second {
		fmt.Printf("   界面加载后 %.1f 秒窗口才可见\n", wait.Seconds())
	}
	if n := closeWindows(p.pid); n == 0 {
		p.kill()
		return fmt.Errorf("没有找到可见的程序窗口\n%s", text)
	}
	for wait := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if done, code := p.exited(); done {
			if code != 0 {
				return fmt.Errorf("关闭窗口后进程退出码为 %d\n%s", code, readLog(logPath()))
			}
			break
		}
		if time.Now().After(wait) {
			p.kill()
			return fmt.Errorf("关闭窗口 30 秒后进程仍未退出\n%s", readLog(logPath()))
		}
	}
	fmt.Print(readLog(logPath()))
	return nil
}

// check 核对 WebView2 数据目录与 /healthz 返回的版本。
func check(text, wantDataDir, wantVersion string) error {
	m := dataDirPattern.FindStringSubmatch(text)
	if m == nil {
		return errors.New("日志中没有 WebView2 数据目录")
	}
	if got := filepath.Base(strings.TrimSpace(m[1])); got != wantDataDir {
		return fmt.Errorf("WebView2 数据目录为 %s，应为 %s", strings.TrimSpace(m[1]), wantDataDir)
	}
	p := portPattern.FindStringSubmatch(text)
	if p == nil {
		return errors.New("日志中没有 HTTP 端口")
	}
	resp, err := http.Get("http://127.0.0.1:" + p[1] + "/healthz")
	if err != nil {
		return fmt.Errorf("请求 /healthz: %w", err)
	}
	defer resp.Body.Close()
	var body struct {
		Data struct {
			Status  string `json:"status"`
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return fmt.Errorf("解析 /healthz: %w", err)
	}
	if body.Data.Status != "ok" || (wantVersion != "" && body.Data.Version != wantVersion) {
		return fmt.Errorf("/healthz 返回 status=%q version=%q，期望版本 %q", body.Data.Status, body.Data.Version, wantVersion)
	}
	return nil
}

func readLog(path string) string {
	if path == "" {
		return "（还没有日志文件）\n"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("（无法读取日志 %s: %v）\n", path, err)
	}
	return string(data)
}

// randomPassword 生成满足 Windows 复杂度要求的 13 位随机密码；超过 14 位时 net user 会要求确认。
func randomPassword() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "Gx!" + hex.EncodeToString(b) + "7Q", nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// topWindows 返回进程的顶层窗口；visibleOnly 为 true 时只返回可见窗口。
func topWindows(pid uint32, visibleOnly bool) []windows.HWND {
	var found []windows.HWND
	callback := syscall.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var owner uint32
		if _, err := windows.GetWindowThreadProcessId(hwnd, &owner); err == nil && owner == pid && (!visibleOnly || windows.IsWindowVisible(hwnd)) {
			found = append(found, hwnd)
		}
		return 1
	})
	_ = windows.EnumWindows(callback, nil)
	return found
}

func hasVisibleWindow(pid uint32) bool { return len(topWindows(pid, true)) > 0 }

// describeWindows 描述进程的全部顶层窗口：标题、是否可见与位置大小，用于诊断窗口没有显示。
func describeWindows(pid uint32) string {
	all := topWindows(pid, false)
	if len(all) == 0 {
		return "进程没有顶层窗口"
	}
	parts := make([]string, 0, len(all))
	for _, hwnd := range all {
		title := make([]uint16, 256)
		n, _, _ := procGetWindowText.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&title[0])), uintptr(len(title)))
		var rect windows.Rect
		_, _, _ = procGetWindowRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&rect)))
		parts = append(parts, fmt.Sprintf("%q 可见=%v 位置=(%d,%d)-(%d,%d)", windows.UTF16ToString(title[:n]), windows.IsWindowVisible(hwnd), rect.Left, rect.Top, rect.Right, rect.Bottom))
	}
	return strings.Join(parts, "；")
}

// closeWindows 向进程的全部可见顶层窗口发送 WM_CLOSE，返回窗口数。
func closeWindows(pid uint32) int {
	found := topWindows(pid, true)
	for _, hwnd := range found {
		_, _, _ = procPostMessage.Call(uintptr(hwnd), wmClose, 0, 0)
	}
	return len(found)
}
