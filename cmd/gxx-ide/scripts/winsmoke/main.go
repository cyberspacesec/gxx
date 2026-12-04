//go:build windows

// winsmoke 在 Windows 上启动构建好的 GXX IDE，确认窗口和界面能正常加载。
//
// 依次以当前身份和普通用户权限各启动一次。普通用户权限的令牌由当前令牌去掉全部特权、把
// Administrators 组设为仅用于拒绝并降到中完整性级别得到，与 UAC 下普通方式打开程序时相同。
// 每次启动都要求：日志出现“界面已加载”、没有启动失败记录、WebView2 数据目录与权限对应、
// /healthz 返回期望的版本，并且关闭窗口后进程正常退出。发布流水线在打包 Windows 版前运行：
//
//	go run ./scripts/winsmoke -exe build/bin/gxx-ide.exe -version 1.8.2
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	procPostMessage           = windows.NewLazySystemDLL("user32.dll").NewProc("PostMessageW")
	portPattern               = regexp.MustCompile(`HTTP server 启动: http://127\.0\.0\.1:(\d+)`)
	dataDirPattern            = regexp.MustCompile(`WebView2 数据目录: (.+)`)
)

const (
	disableMaxPrivilege = 0x1
	wmClose             = 0x0010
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
	elevated := windows.GetCurrentProcessToken().IsElevated()
	runs := []struct {
		name     string
		standard bool
		dataDir  string
	}{
		{"当前身份（未提权）", false, "WebView2"},
		{"普通用户权限", true, "WebView2"},
	}
	if elevated {
		runs[0].name, runs[0].dataDir = "管理员身份", "WebView2-admin"
	}
	failed := false
	for _, run := range runs {
		fmt.Printf("== %s\n", run.name)
		if err := smoke(path, run.standard, run.dataDir, *version, *timeout); err != nil {
			fmt.Printf("FAIL %s: %v\n", run.name, err)
			failed = true
			continue
		}
		fmt.Printf("ok   %s\n", run.name)
	}
	if failed {
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// smoke 启动一次程序并完成全部核对。
func smoke(exe string, standard bool, wantDataDir, wantVersion string, timeout time.Duration) error {
	logPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "GXX", "logs", "gxx-ide.log")
	if err := os.Remove(logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("删除旧日志: %w", err)
	}
	cmd := exec.Command(exe, "-port", "0")
	cmd.Dir = filepath.Dir(exe)
	if standard {
		token, err := standardUserToken()
		if err != nil {
			return fmt.Errorf("创建普通用户令牌: %w", err)
		}
		defer token.Close()
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token)}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	kill := func() {
		_ = cmd.Process.Kill()
		<-exited
	}

	deadline := time.Now().Add(timeout)
	for {
		select {
		case err := <-exited:
			return fmt.Errorf("界面加载前进程退出（%v）\n%s", err, readLog(logPath))
		case <-time.After(500 * time.Millisecond):
		}
		text := readLog(logPath)
		if strings.Contains(text, "启动失败") {
			kill()
			return fmt.Errorf("程序报告启动失败\n%s", text)
		}
		if strings.Contains(text, "界面已加载") {
			break
		}
		if time.Now().After(deadline) {
			kill()
			return fmt.Errorf("%s 内界面没有加载\n%s", timeout, text)
		}
	}

	text := readLog(logPath)
	if err := check(text, wantDataDir, wantVersion); err != nil {
		kill()
		return fmt.Errorf("%w\n%s", err, text)
	}
	if n := closeWindows(uint32(cmd.Process.Pid)); n == 0 {
		kill()
		return fmt.Errorf("没有找到可见的程序窗口\n%s", text)
	}
	select {
	case err := <-exited:
		if err != nil {
			return fmt.Errorf("关闭窗口后进程异常退出（%v）\n%s", err, readLog(logPath))
		}
	case <-time.After(30 * time.Second):
		kill()
		return fmt.Errorf("关闭窗口 30 秒后进程仍未退出\n%s", readLog(logPath))
	}
	fmt.Print(readLog(logPath))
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
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("（无法读取日志 %s: %v）\n", path, err)
	}
	return string(data)
}

// standardUserToken 由当前令牌得到普通用户权限的主令牌：去掉全部特权（只保留 SeChangeNotify），
// Administrators 组仅用于拒绝，完整性级别为中。
func standardUserToken() (windows.Token, error) {
	var current windows.Token
	access := uint32(windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_ADJUST_DEFAULT)
	if err := windows.OpenProcessToken(windows.CurrentProcess(), access, &current); err != nil {
		return 0, err
	}
	defer current.Close()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, err
	}
	disable := windows.SIDAndAttributes{Sid: admins}
	var restricted windows.Token
	r, _, callErr := procCreateRestrictedToken.Call(uintptr(current), disableMaxPrivilege,
		1, uintptr(unsafe.Pointer(&disable)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", callErr)
	}
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		restricted.Close()
		return 0, err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(restricted, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		restricted.Close()
		return 0, fmt.Errorf("设置完整性级别: %w", err)
	}
	return restricted, nil
}

// closeWindows 向进程的全部可见顶层窗口发送 WM_CLOSE，返回窗口数。
func closeWindows(pid uint32) int {
	var windowsFound []windows.HWND
	callback := syscall.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var owner uint32
		if _, err := windows.GetWindowThreadProcessId(hwnd, &owner); err == nil && owner == pid && windows.IsWindowVisible(hwnd) {
			windowsFound = append(windowsFound, hwnd)
		}
		return 1
	})
	_ = windows.EnumWindows(callback, nil)
	for _, hwnd := range windowsFound {
		_, _, _ = procPostMessage.Call(uintptr(hwnd), wmClose, 0, 0)
	}
	return len(windowsFound)
}
