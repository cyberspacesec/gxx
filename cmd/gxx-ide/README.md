# GXX IDE — 指纹规则可视化开发工具

指纹编辑、指纹管理与请求测试的桌面 IDE，规则校验、运行与元数据通过 gxx SDK 完成。
功能、目录结构与设计见根目录 [GXX-IDE.md](../../GXX-IDE.md)。

## 快速命令

```bash
# 一次性安装依赖（需 Node 20.19+、22.13+ 或 24+；wails 与 swag CLI 由 make 自动安装）
make gui-deps      # 在主仓库根目录运行

make swagger       # 生成 Swagger 文档
make dev-gui       # 桌面 GUI 热重载
make build-gui     # 当前平台打包 → build/gxx-ide_<平台>_<架构>_<版本>.zip
make package-gui   # macOS + Windows 批量打包

# 浏览器开发（API + Vite，访问 http://127.0.0.1:5173）
./ide-dev.sh all
```

## 仅启动后端 API

不打开 GUI 窗口，仅暴露 Gin HTTP server，适合集成 / CI 场景：

```bash
cd cmd/gxx-ide
go run . -headless -port 9527
# 浏览器访问 http://127.0.0.1:9527/swagger/index.html
```

## 测试

```bash
# 先构建前端：Go 端以 go:embed 嵌入 frontend/dist，全新检出时该目录不存在
cd cmd/gxx-ide/frontend && npm ci && npm test && npm run type-check && npm run lint && npm run build
cd cmd/gxx-ide && go vet ./... && go test -race ./...
```

## API 会话认证

`/api/v1/*` 需要 `Authorization: Bearer <令牌>`。桌面窗口通过 Wails 绑定 `App.Token()` 获取当前会话令牌；`./ide-dev.sh all` 自动为 API 和 Vite 配置同一会话。Swagger 的 Authorize 中填写完整的 `Bearer <令牌>`。

独立启动 API 时可设置 `GXX_IDE_TOKEN`；未设置时生成随机令牌并写入权限为 `0600` 的临时文件，启动日志只显示文件路径。正常退出时删除该文件。分别启动 Vite 与 API 时，将 `VITE_GXX_IDE_TOKEN` 设为相同令牌；该变量仅用于本机开发环境。

## 访问范围

- 接口仅监听本机地址；请求 Host 与浏览器 Origin 只接受本机回环地址与 Wails 内置页面（macOS / Linux 为 `wails://wails`，Windows 为 `http://wails.localhost`），其他网站与 DNS rebinding 请求返回 403。
- 指纹文件须位于已登记的目录内：默认指纹库、列出或打开（`/api/v1/library/open`）的目录、系统对话框中选择的文件与目录。目录登记只保存在进程内存中，前端启动时恢复上次使用的目录。
- 仅允许 `.yaml` / `.yml` 普通文件，单文件上限 4 MiB；通过 `os.Root` 访问，符号链接不能逃出目录。
- 默认指纹库依次查找当前工作目录与程序所在目录（含上三级，覆盖在仓库内运行与 macOS `.app` 包外的同级目录）下含有规则的 `fingerYaml/`；都没有时使用用户文稿目录下的 `GXX/fingerYaml`（Windows 按“文档”已知文件夹，随 OneDrive 重定向），文稿目录不可写时使用用户配置目录下的 `GXX/fingerYaml`。不在工作目录或程序目录下创建目录：从访达启动的 `.app` 工作目录为 `/`，Windows 以管理员身份运行时工作目录为 `C:\Windows\System32`。只有界面请求默认目录时才创建它，读写文件不会创建目录。
