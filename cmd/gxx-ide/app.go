package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/server"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/service"
)

// App 是绑定到桌面窗口的原生能力：访问令牌、系统文件对话框、确认对话框与打开 API 文档。
// 前端通过 window.go.main.App 调用；浏览器开发模式下这些方法不存在，前端改用浏览器能力。
type App struct {
	ctx     context.Context
	server  *server.Server
	library *service.LibraryService
}

// NewApp 创建 App。library 与 HTTP API 共用，对话框中选择的文件和目录随后可以通过 API 读写。
func NewApp(srv *server.Server, library *service.LibraryService) *App {
	return &App{server: srv, library: library}
}

// startup 保存 Wails 运行时上下文，系统对话框需要它。
func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// yamlFilters 是规则文件对话框的文件类型过滤。
var yamlFilters = []runtime.FileFilter{{DisplayName: "YAML 指纹规则 (*.yaml, *.yml)", Pattern: "*.yaml;*.yml"}}

// Token 返回本进程 HTTP API 的访问令牌。
func (a *App) Token() string { return a.server.Token() }

// OpenRuleFile 弹出系统文件对话框选择一个规则文件，登记其所在目录后返回路径；取消时返回空串。
func (a *App) OpenRuleFile(defaultDir string) (string, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "打开指纹规则", DefaultDirectory: defaultDir, Filters: yamlFilters})
	if err != nil || path == "" {
		return "", err
	}
	if err := a.library.AllowFile(path); err != nil {
		return "", err
	}
	return path, nil
}

// OpenRuleDirectory 弹出系统目录对话框选择指纹目录，登记后返回路径；取消时返回空串。
func (a *App) OpenRuleDirectory(defaultDir string) (string, error) {
	dir, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "选择指纹目录", DefaultDirectory: defaultDir, CanCreateDirectories: true})
	if err != nil || dir == "" {
		return "", err
	}
	if err := a.library.AllowDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// SaveRuleFile 弹出系统保存对话框选择规则文件的保存位置，登记其所在目录后返回路径；取消时返回空串。
// 未写扩展名时补 .yaml。
func (a *App) SaveRuleFile(defaultDir, defaultName string) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "保存指纹规则", DefaultDirectory: defaultDir,
		DefaultFilename: defaultName, Filters: yamlFilters, CanCreateDirectories: true})
	if err != nil || path == "" {
		return "", err
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext != ".yaml" && ext != ".yml" {
		path += ".yaml"
		// 对话框只确认了用户输入的名称是否覆盖；补上扩展名后的文件已存在时再确认一次。
		if _, statErr := os.Stat(path); statErr == nil {
			ok, err := a.Confirm("替换已有文件？", filepath.Base(path)+" 已存在，保存会替换它的内容。")
			if err != nil || !ok {
				return "", err
			}
		}
	}
	if err := a.library.AllowFile(path); err != nil {
		return "", err
	}
	return path, nil
}

// Confirm 弹出系统确认对话框，用户选择确定时返回 true。macOS 的 WebView 不显示
// window.confirm，需要确认的操作统一走这里。
func (a *App) Confirm(title, message string) (bool, error) {
	const ok, cancel = "确定", "取消"
	result, err := runtime.MessageDialog(a.ctx, runtime.MessageDialogOptions{Type: runtime.QuestionDialog, Title: title, Message: message,
		Buttons: []string{ok, cancel}, DefaultButton: cancel, CancelButton: cancel})
	if err != nil {
		return false, err
	}
	// Windows 的问题对话框固定为“是 / 否”按钮，返回 Yes 或 No。
	return result == ok || result == "Yes", nil
}

// OpenAPIDocs 在系统浏览器中打开本进程 HTTP API 的 Swagger 文档。
func (a *App) OpenAPIDocs() {
	runtime.BrowserOpenURL(a.ctx, fmt.Sprintf("http://127.0.0.1:%d/swagger/index.html", a.server.Port()))
}
