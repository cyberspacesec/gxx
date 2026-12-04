/*
GXX IDE - 指纹规则可视化开发工具。

Gin 提供 RESTful API（含 Swagger UI），规则校验、运行与指纹库元数据均通过 gxx SDK 完成。
桌面模式下 Wails 窗口经 AssetServer 直接调用同一个 Gin handler，本机端口只供外部工具使用；
headless 模式只启动 HTTP API。

技术栈：Wails v2 + Gin + Swag + Vue 3 + Vite + TypeScript + Monaco Editor。

@title           GXX IDE API
@version         1.0
@description     GXX 指纹规则编辑器 HTTP API：提供请求测试、YAML 校验、指纹运行、CEL 调试、指纹库 CRUD 能力。
@termsOfService  https://github.com/

@contact.name    zhizhuo
@contact.url     https://github.com/

@license.name    MIT
@host            127.0.0.1
@BasePath        /
@schemes         http
@securityDefinitions.apikey ApiToken
@in header
@name Authorization
@description 输入 Bearer 和当前会话令牌。
*/
package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"github.com/cyberspacesec/gxx/sdk"

	docs "github.com/cyberspacesec/gxx/cmd/gxx-ide/docs"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/handler"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/server"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/service"
)

//go:embed all:frontend/dist
var assets embed.FS

// version 是界面与 /healthz 显示的运行版本，与主项目共用 sdk.Version；
// 测试构建可用 -ldflags "-X main.version=..." 标注。
var version = sdk.Version

func main() {
	port := flag.Int("port", 9527, "HTTP server 端口；默认 9527，可通过 GXX_IDE_PORT 环境变量覆盖")
	if v := os.Getenv("GXX_IDE_PORT"); v != "" {
		fmt.Sscanf(v, "%d", port)
	}
	debug := flag.Bool("debug", false, "启用 Gin debug 模式")
	headless := flag.Bool("headless", false, "仅启动后端 HTTP server（不打开 Wails 窗口），适合纯 API 调用 / docker 场景")
	flag.BoolVar(&noDialog, "no-dialog", false, "启动失败时不弹窗，只写日志与标准错误（自动化测试使用）")
	flag.Parse()

	if !*headless {
		// 桌面窗口没有控制台：日志写入文件，启动失败时说明原因（见 startup.go）。
		startDesktopLog()
		exe, _ := os.Executable()
		cwd, _ := os.Getwd()
		log.Printf("[gxx-ide] GXX IDE %s（%s/%s）程序: %s，工作目录: %s，日志: %s", version, runtime.GOOS, runtime.GOARCH, exe, cwd, desktopLogPath)
		prepareWebView()
		defer recoverPanic()
	}

	library := service.NewLibraryService()
	handlers := handler.NewHandlers(library)
	srv, err := server.New(*port, *debug, version, handlers)
	if err != nil && !*headless {
		// 桌面窗口不经过本机端口访问 API，端口被占用（如已有实例在运行）时改用随机端口。
		log.Printf("[gxx-ide] %v，改用随机端口", err)
		srv, err = server.New(0, *debug, version, handlers)
	}
	if err != nil {
		if *headless {
			log.Fatalf("启动 HTTP server 失败: %v", err)
		}
		failStartup(fmt.Sprintf("无法在本机监听端口：%v", err))
	}

	// 把动态分配到的端口写入 docs.SwaggerInfo，让 Swagger UI 中 try-it-out 指向正确地址
	docs.SwaggerInfo.Host = fmt.Sprintf("127.0.0.1:%d", srv.Port())

	// 同步真实端口到环境变量，便于第三方进程探测
	_ = os.Setenv("GXX_IDE_API_PORT", fmt.Sprintf("%d", srv.Port()))

	var (
		wg   sync.WaitGroup
		stop = make(chan struct{})
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[gxx-ide] HTTP server 启动: http://127.0.0.1:%d  Swagger: http://127.0.0.1:%d/swagger/index.html", srv.Port(), srv.Port())
		if err := srv.Start(); err != nil {
			log.Printf("[gxx-ide] HTTP server 异常退出: %v", err)
		}
		close(stop)
	}()

	if *headless {
		signalCtx, cancelSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancelSignal()
		if os.Getenv("GXX_IDE_TOKEN") == "" {
			f, e := os.CreateTemp("", "gxx-ide-token-*")
			if e != nil {
				log.Fatalf("保存访问令牌失败: %v", e)
			}
			_ = f.Chmod(0o600)
			_, e = f.WriteString(srv.Token())
			_ = f.Close()
			if e != nil {
				log.Fatal(e)
			}
			defer os.Remove(f.Name())
			log.Printf("API 访问令牌文件: %s", f.Name())
		}
		select {
		case <-stop:
		case <-signalCtx.Done():
			_ = srv.Shutdown(5 * time.Second)
			wg.Wait()
		}
		return
	}

	// 启动 Wails app（前台）；当 Wails 退出时关闭 HTTP server。
	// AssetServer.Handler 注入 Gin engine：
	//   - 静态资源（HTML/JS/CSS/图片）由 wails 从 embed.FS 提供
	//   - /api/v1/* /swagger/* /healthz 在 embed.FS 中不存在 → fallback 到 Gin
	// 这样 webview 内的 fetch 全部走相对路径，不依赖本机端口。
	app := NewApp(srv, library)
	runErr := wails.Run(&options.App{
		Title:     "GXX 指纹规则编辑器",
		Bind:      []any{app},
		Width:     1440,
		Height:    900,
		MinWidth:  1024,
		MinHeight: 640,
		AssetServer: &assetserver.Options{
			Assets:  assets,
			Handler: srv.Handler(),
		},
		BackgroundColour: &options.RGBA{R: 27, G: 38, B: 54, A: 1},
		Windows:          windowsOptions(),
		OnStartup: func(ctx context.Context) {
			app.startup(ctx)
			log.Printf("[gxx-ide] Wails GUI 已启动，后端 API: http://127.0.0.1:%d", srv.Port())
		},
		OnDomReady: func(context.Context) {
			uiReady.Store(true)
			log.Printf("[gxx-ide] 界面已加载")
		},
		OnShutdown: func(_ context.Context) {
			_ = srv.Shutdown(5 * time.Second)
		},
	})
	if runErr != nil {
		_ = srv.Shutdown(5 * time.Second)
		failStartup(fmt.Sprintf("无法创建桌面窗口：%v", runErr))
	}
	wg.Wait()
}
