# GXX IDE — 指纹规则可视化开发工具

> Wails v2 桌面应用 + Gin HTTP API 双形态工具，为 GXX 指纹规则的编写、调试与管理
> 提供一站式 IDE。规则校验、运行与指纹库元数据全部通过 gxx SDK 完成，结论与扫描一致。

---

## 一、定位

GXX IDE 是 **GXX 指纹引擎的伴随工具**：

- 在可视化表单中编写规则，实时得到 SDK 严格校验的诊断，对目标运行并查看每条子规则的结论、证据与请求；
- 读取本地任意指纹目录，按厂商、产品、分类、标签等维度分类管理规则；
- 第三方系统可以直接调用其 HTTP API（含 Swagger 文档）；
- 独立的 Go module，**主项目构建与二进制体积不受影响**。

---

## 二、功能

三个页面切换时各自保留状态（未保存的规则、运行结果、请求表单、选中的文件）；对话框按 `Esc` 关闭。

### 2.1 指纹编辑（`/finger`）

| 能力 | 说明 |
|------|------|
| 可视化表单 | 基本信息、info、产品声明 product、服务声明 services、set、子规则（HTTP / TCP / UDP，可视化匹配器或高级 CEL） |
| YAML 预览 | 由表单实时生成；**一键复制**、**从剪贴板导入**；校验诊断以波浪线标在对应行 |
| 打开 | **打开文件**（桌面版为系统文件对话框，浏览器开发模式为文件选择框）、**从指纹库打开**（按名称、产品、厂商、标签、路径搜索） |
| 保存 | 保存 / 另存为（桌面版为系统保存对话框，`⌘/Ctrl+S`、`⌘/Ctrl+Shift+S`）；新规则默认保存为 `<指纹目录>/<产品分类>/<规则标识>.yaml`，该位置已有文件时先确认替换；有未保存修改时切换文件前确认，切换页面时保留未保存的规则 |
| 校验 | `sdk.ValidateRule` 严格模式：**错误**（无法加载或求值）与**标准格式提示**（规则标识、名称、产品与服务声明、未知键）分开显示，点击跳到 YAML 对应行，表单字段下方同步提示 |
| 运行 | `sdk.Engine.DebugRule`：入口跳转链、请求缓存与求值与扫描一致；展示命中结论、产品与版本、每条子规则的结论 / 匹配证据（每个条件所读字段的实际值，如不成立时页面实际的 `icon_hash`、状态码、响应头） / 输出 / 失败阶段，以及全部请求记录（入口、跳转、子规则、图标、附属资源；请求报文含请求正文，TCP / UDP 为发送的数据）。表达式用到 `response.icon_hash` 的子规则同时列出本次运行的图标请求与完整地址，并给出这次求值看到的 `icon_hash`（为空表示该响应不计算图标，`"0"` 表示没有取到可用的图标：页面没有图标，或图标请求失败、超时） |
| CEL 调试 | `sdk.EvaluateExpression`：在任一请求记录的响应上求值表达式，不重新发请求；变量 JSON 给出地址、状态码、响应头（按服务器顺序，多值为数组）与正文，以及规则求值时引擎计算的 `icon_hash`、`tls_version`、`cipher_suite`、`ja3s`、`jarm`（取自 `Exchange.ResponseFields`，与规则看到的相同），小写的 `headers`、`raw_header`、`raw` 与扫描一样由引擎生成，其他键作为 `set` 变量；显示结果、类型与各谓词的匹配证据 |
| 旧写法迁移 | 导入时删除规则格式已不包含的字段（`severity`、`affected`、`solutions`、`classification`、根级 `transport`、`payloads`）并逐项提示，`ssl` / `tls` 请求类型按 `tcp` 载入并提示改用 `ssl://` 前缀 |

可视化匹配器只在能**完整还原**原表达式时使用（仅空白与外层括号不同），否则保留原表达式并切换到高级 CEL 模式；匹配器未修改时写回原写法，**打开再保存不改变规则**。

### 2.2 指纹管理（`/library`）

| 能力 | 说明 |
|------|------|
| 目录 | 输入路径、**选择目录…**（桌面版系统对话框）或默认指纹库；最近使用的目录在下次启动时恢复 |
| 分类 | 厂商、产品、产品分类、标签、作者、请求类型、身份、可信度、校验状态、目录，共 10 个维度；关键字搜索与校验状态筛选。分组超过 12 个时默认折叠，搜索结果不超过 300 条时自动展开全部分组 |
| 统计 | 文件数、厂商数、产品数，符合标准 / 格式提示 / 错误数量 |
| 跨文件问题 | 规则标识重复、同一产品在多条规则中的声明不一致（与引擎整体加载目录时的检查相同） |
| 详情 | 产品、厂商、分类、身份与可信度、请求类型与子规则、服务、标签、作者、验证声明、参考链接、待补充数据项（`sdk.MissingMetadata`） |
| 编辑 | Monaco 源码编辑器，编辑时实时校验并标出问题；保存、还原、复制、从剪贴板粘贴、删除；**在可视化编辑器中打开** |
| 新建 | 按相对路径创建符合标准格式的规则骨架，放在产品分类目录下（如 `web-server/`）时按目录填写产品分类；同名文件（含大小写不同的同名文件）已存在时不创建 |

内置规则库（2,434 条）的目录在 Apple M2 上约 0.2 秒完成读取与分类（逐文件严格校验 + 读取元数据，多核并行），再次读取约 0.1 秒。

### 2.3 请求测试（`/request`）

用 `sdk.SendRequest` 发送单个请求，与“运行指纹”使用同一套引擎逻辑，看到的页面与数据和规则相同：

- **GET 且请求体为空**：与扫描入口相同，地址即扫描目标。勾选“重定向”时逐跳跟随：30x 总是跟随，Refresh、meta 与页面脚本跳转只在同一资产内跟随（条件分支里的跳转不跟随），显示跳转链与最后一页，即 `path: /` 的规则首先匹配的页面；不勾选时只取第一个响应，即 `follow_redirects: false` 的根路径规则看到的页面。
- **其他方法或带请求体**：与 HTTP 规则请求相同，“重定向”只跟随 30x。
- **Raw 模式**：与 `raw:` 规则相同，报文发往其 Host 头所在的主机，请求头按报文顺序发送，Host 与 Content-Length 由客户端生成。

请求带与规则请求相同的默认请求头（含随机选定的桌面浏览器 User-Agent，跳转与图标请求用同一个）；请求头一栏默认留空，填写的覆盖同名的值。查看状态、按服务器顺序的响应头、正文（UTF-8 / Hex / Base64）、实际发出的请求报文与证书（含证书指纹 SHA256、公钥指纹、OCSP、CRL），提取标题、Server 与 favicon 哈希，并显示计算哈希的图标地址（图标常在其他主机上）。“页面信息”页列出最终地址与跳转链、标题、Server（原始值与解析出的版本）、ICP 备案号、公安联网备案号、技术栈、TLS（版本、套件、ALPN、JA3S）与图标（预览、地址、类型、大小、MMH3、SHA256，原始字节的 Base64 可以复制，最多 1 MiB）；两种备案号与技术栈只对 GET 页面提取，与扫描结果相同。favicon 哈希与规则在同一页面上看到的 `response.icon_hash` 相同：GET 页面只为跳转链的最后一页计算（不勾选重定向而页面还会继续跳转时不计算），其他方法只为根路径 GET 的 HTML 响应计算，Raw 请求不计算。

---

## 三、技术栈

| 层 | 选型 | 说明 |
|----|------|------|
| 桌面外壳 | [Wails v2](https://wails.io/) | WebView GUI，macOS / Windows 客户端；系统对话框、剪贴板经 Wails 运行时 |
| 引擎接口 | [gxx SDK](sdk/sdk.md) | 规则校验、运行、元数据 |
| HTTP 后端 | [Gin](https://gin-gonic.com/) | handler / service / model 分层 |
| API 文档 | [swaggo/swag](https://github.com/swaggo/swag) + [gin-swagger](https://github.com/swaggo/gin-swagger) | 注释生成 OpenAPI 2.0 |
| 前端 | Vue 3 + Vite + TypeScript | Composition API + `<script setup>` |
| 编辑器 | Monaco Editor + [Shiki](https://shiki.style) | YAML / CEL / HTTP 高亮、自动补全、诊断标记 |
| 状态 / 路由 | Pinia / Vue Router | hash 路由适配 WebView |
| HTTP 客户端 | axios | 拦截器统一解构 `{code, message, data}` |

---

## 四、目录结构

```
cmd/gxx-ide/                            # 独立 Go module（go.mod 与主项目隔离）
├── go.mod                              # replace github.com/cyberspacesec/gxx => ../..
├── main.go                             # 入口：启动 Gin server；桌面模式运行 Wails 窗口
├── app.go                              # Wails 绑定（App）：令牌、系统文件/目录/保存/确认对话框、打开 API 文档
├── startup.go                          # 桌面模式的运行日志与启动失败提示（见 9.6）
├── startup_windows.go                  # Windows：WebView2 数据目录、错误弹窗、以管理员身份重新启动、中文 WebView2 提示
├── startup_other.go                    # 其他平台的空实现
├── wails.json                          # Wails 项目配置
├── build/                              # Wails 构建目录：跟踪 appicon.png（应用图标）、darwin/Info.plist（最低 macOS 13）与 windows/icon.ico，其余由 Wails 生成；build/bin/ 为编译输出
├── docs/                               # swag init 生成的 OpenAPI 文档（docs.go 入库，json/yaml 不入库）
├── internal/                           # 私有代码
│   ├── handler/handler.go              # HTTP handler + swagger 注释
│   ├── middleware/middleware.go        # Logger / Recovery / CORS / 访问令牌与本机 Host 校验
│   ├── model/model.go                  # API 数据模型
│   ├── response/response.go            # 统一 {code, message, data} 响应
│   ├── router/router.go                # 路由
│   ├── server/server.go                # HTTP server 生命周期，Handler() 交给 Wails AssetServer
│   └── service/
│       ├── yaml_service.go             # 校验（sdk.ValidateRule）
│       ├── finger_service.go           # 运行（sdk.Engine.DebugRule + ScanObserver）
│       ├── library_service.go          # 指纹目录：分类元数据（sdk.InspectRule）、读写、目录登记、默认目录
│       ├── documents_*.go              # 用户文稿目录（Windows 按已知文件夹查询）
│       ├── cel_service.go              # CEL 调试（sdk.EvaluateExpression）
│       └── request_service.go          # 请求测试（sdk.SendRequest）
├── scripts/
│   ├── packager/main.go                # 跨平台打包程序，产物写入仓库根 build/
│   ├── winsmoke/                       # Windows 冒烟测试：以管理员和临时普通用户账户启动并核对界面加载
│   └── wails-go                        # wails -compiler 包装（macOS 链接 UniformTypeIdentifiers）
└── frontend/                           # Vue 3 + Vite + TS（create-vue 目录约定）
    ├── index.html / vite.config.ts / eslint.config.js / tsconfig*.json / env.d.ts
    ├── tests/                          # node:test 单元测试（helpers/load-ts.mjs 转译 src 下的 TS 模块）
    └── src/
        ├── main.ts / App.vue           # 入口与外壳（导航、主题、API 文档、全局提示）
        ├── api/                        # axios 客户端与领域模块：request、yaml、finger、cel、library
        ├── assets/theme.css            # 主题变量与通用控件样式
        ├── components/                 # 组件（PascalCase 多词命名）
        │   ├── CodeEditor.vue          # Monaco 编辑器封装（v-model、语言切换、诊断标记、revealLine）
        │   ├── FingerFormEditor.vue    # 规则可视化表单（字段下方显示诊断）
        │   ├── RunResultPanel.vue      # 运行结果：子规则 / 请求记录 / CEL 调试
        │   ├── DiagnosticList.vue      # 校验诊断列表
        │   ├── ResponsePanel.vue       # 请求测试的响应详情
        │   ├── PacketDetailDialog.vue  # 请求 / 响应报文浮层（可复制）
        │   ├── TargetConfigBar.vue     # 目标 / TLS / 代理 / 超时
        │   ├── CollapsiblePanel.vue / HintChipList.vue / ToastHost.vue
        ├── composables/                # 组合式函数（useXxx 命名）
        │   ├── useTheme.ts / useToast.ts / useHorizontalSplit.ts
        ├── utils/                      # 纯逻辑模块（可单元测试）
        │   ├── fingerForm.ts           # 表单 ↔ YAML、匹配器还原、旧写法识别、保存路径
        │   ├── fingerHints.ts          # 取值提示与预设（分类、身份、可信度、set 变量、CEL 片段）
        │   ├── ruleCatalog.ts          # 指纹管理的分组、筛选、统计
        │   ├── diagnostics.ts          # 诊断文案与编辑器标记
        │   ├── exchange.ts             # 请求记录摘要、失败阶段说明、CEL 调试的变量与入参
        │   ├── desktop.ts              # 桌面能力入口：Wails 绑定 / 运行时，浏览器开发模式回退
        │   ├── monaco.ts               # Monaco 初始化、CEL / HTTP 语言、补全
        │   └── httpLanguage.ts         # HTTP 报文与正文语言嗅探
        ├── router/index.ts / stores/shared.ts
        ├── types/api.ts                # 与 internal/model 对齐的类型
        ├── types/editor.ts             # 编辑器标记类型
        ├── types/wails.d.ts            # window.go.main.App 与 window.runtime 的类型
        └── views/                      # RequestView / FingerView / LibraryView
```

> **完全隔离**：根目录的 `go build ./...` / `go vet ./...` 不会触碰 `cmd/gxx-ide/`，
> wails / gin / swag 等依赖只存在于子 module 的 `go.mod` 中。前端不依赖 `wails build` 生成的
> `wailsjs/`（不入库），通过 `window.go.main.App` 与 `window.runtime` 调用桌面能力，
> 因此 `npm run build` 不需要 Wails。

---

## 五、HTTP API

统一响应格式 `{"code": 200, "message": "success", "data": {...}}`：`code == 200` 成功，`400` 入参或规则错误，`500` 服务端异常。
`/api/v1/*` 需要 `Authorization: Bearer <令牌>`，见 [IDE 使用说明](cmd/gxx-ide/README.md#api-会话认证)。

| 方法 | 路径 | 说明 |
|------|------|------|
| GET  | `/healthz` | 健康检查，`version` 为当前运行的版本（标题下方显示） |
| GET  | `/swagger/*any` | Swagger UI |
| POST | `/api/v1/request/send` | `sdk.SendRequest` 发送请求：状态、响应头、正文、实际发出的请求报文、证书（含证书指纹）、标题、Server、图标哈希、ICP 与公安联网备案号、跳转链 |
| POST | `/api/v1/yaml/validate` | `sdk.ValidateRule` 严格校验：`errors`（无法加载或求值）与 `warnings`（不符合标准格式），均带 `code`、`field`、行列号；`valid` 只看错误，`standard` 表示两者都没有 |
| POST | `/api/v1/finger/run` | `sdk.Engine.DebugRule` 运行一条规则：`matched`、`completed`、产品与版本、子规则结论 / 证据 / 输出 / 失败、全部请求记录 |
| POST | `/api/v1/cel/evaluate` | `sdk.EvaluateExpression` 在给定的 `request`、`response` 与 `variables`（set 变量）上求值：返回结果文本、类型与匹配证据；`response.encoding` 为 `base64` 时正文是二进制内容 |
| GET  | `/api/v1/library/default` | 默认指纹库目录 |
| POST | `/api/v1/library/open` | 登记指纹目录并返回绝对路径（不读取规则），用于恢复上次使用的目录 |
| GET  | `/api/v1/library/list` | 目录下全部 `.yaml` / `.yml`：每个文件的规则元数据（`sdk.InspectRule`）、错误与提示，以及跨文件问题 |
| GET  | `/api/v1/library/load` | 读取文件 |
| POST | `/api/v1/library/save` | 原子保存；引擎无法加载的内容（YAML 无法解析、不支持的请求类型）不写入；`createOnly` 为 true 时只创建新文件，同名文件已存在时返回 409 |
| DELETE | `/api/v1/library/delete` | 删除文件 |

访问 `http://127.0.0.1:9527/swagger/index.html` 查看完整定义；桌面版点击右上角「API 文档」用系统浏览器打开。

---

## 六、桌面原生能力

Go 端 `App`（`app.go`）绑定到窗口，前端经 `src/utils/desktop.ts` 调用，浏览器开发模式下自动回退：

| 能力 | 桌面窗口 | 浏览器开发模式 |
|------|----------|----------------|
| 访问令牌 | `App.Token()` | `VITE_GXX_IDE_TOKEN` |
| 打开规则文件 | `App.OpenRuleFile()` 系统对话框，登记所在目录后按路径读写 | `<input type="file">` 读取内容（无路径，保存时选择位置） |
| 选择指纹目录 | `App.OpenRuleDirectory()` | 在目录输入框填写路径 |
| 另存为 | `App.SaveRuleFile()` | `window.prompt` 输入路径 |
| 确认对话框 | `App.Confirm()`（macOS WKWebView 不显示 `window.confirm`） | `window.confirm` |
| 剪贴板 | `window.runtime.ClipboardGetText/SetText` | `navigator.clipboard`，写入失败回退 `execCommand('copy')` |
| API 文档 | `App.OpenAPIDocs()` 用系统浏览器打开本机端口 | 新标签页打开 `/swagger/index.html` |

只能访问用户选择过的目录：默认目录、列出或登记的目录、系统对话框选择的文件与目录。

---

## 七、运行 / 构建

> 环境依赖：Go 1.27.0+、Node.js 20.19+、22.13+ 或 24+、npm 9+、Wails CLI v2.17+
>
> `go install` 安装的 `wails` / `swag` 位于 `$(go env GOPATH)/bin`；`make` 与 `ide-dev.sh` 会自动加入 PATH。

```bash
make gui-deps            # 安装 Go / npm 依赖与 wails、swag CLI（swag 与 go.mod 中的库同版本）
make swagger             # 生成 Swagger 文档

./ide-dev.sh all         # 浏览器开发：API + Vite，访问 http://127.0.0.1:5173
./ide-dev.sh wails       # 桌面 GUI 热重载（或 make dev-gui）

./build.sh --gui         # 当前平台打包 → build/gxx-ide_<平台>_<架构>_<版本>.zip（或 make build-gui）
./build.sh --gui-all     # macOS arm64 / amd64 + Windows amd64（或 make package-gui）
./build.sh --all         # 与 CLI 一并发布（无 wails / Node 时 GXX_SKIP_IDE=1）
./build.sh --gui-clean   # 清理 IDE 产物

cd cmd/gxx-ide && go run . -headless -port 9527   # 仅启动后端 API
```

前端检查：`npm test`（node:test）、`npm run type-check`、`npm run lint`、`npm run build`；后端：`go vet ./...`、`go test -race ./...`（在 `cmd/gxx-ide` 下）。Go 端以 `go:embed` 嵌入 `frontend/dist`，全新检出时须先执行 `npm run build`。

> **macOS 链接报 `tapi error: malformed file` / `unknown architecture arm64e.x1-macos`**：`xcode-select` 指向的 Xcode
> 链接器旧于命令行工具中的 macOS SDK。更新 Xcode，或让 cgo 统一使用命令行工具：
> `DEVELOPER_DIR=/Library/Developer/CommandLineTools ./build.sh --gui`。

macOS 包要求 macOS 13 及以上：Go 1.27 编译的程序不能在更早的系统上运行，`build/darwin/Info.plist` 声明的 `LSMinimumSystemVersion` 为 13.0，`scripts/packager` 与发布流水线按 13.0 链接（Wails 默认 10.13）。

`scripts/packager` 的行为：产物写入仓库根 `build/`，命名与 CLI 一致（`gxx-ide_mac_arm64_1.8.11.zip`、`gxx-ide_win_x64_1.8.11.zip`）；版本号默认读取 `wails.json`；`--clean` 只删除 `build/gxx-ide_*.zip`；每个平台构建前清空 `cmd/gxx-ide/build/bin/`。

---

## 八、与主仓库及 SDK 的关系

| 功能 | 实现 |
|------|------|
| 校验 | `sdk.ValidateRule`（严格模式） |
| 运行 | `sdk.NewEngine` + `sdk.WithRuleFS`（内存中的当前规则）+ `Engine.DebugRule` + `sdk.ScanObserver` |
| 指纹管理元数据 | 每个文件 `sdk.InspectRule`（严格模式，元数据与 `Engine.RuleCatalog` 相同），单个文件无法加载不影响其他文件 |
| 保存前检查 | `sdk.ValidateRule`（非严格模式，error 与引擎拒绝加载一一对应） |
| CEL 调试 | `sdk.EvaluateExpression`（CEL 环境、自定义函数与 request / response 的构造与扫描相同） |
| 请求测试 | `sdk.SendRequest`（GET 页面与扫描入口相同；请求方式、跳转、标题、Server、证书与图标哈希的提取与扫描相同） |

任何主项目发布流程都**不需要**修改：即使删除整个 `cmd/gxx-ide/` 目录，主二进制构建依旧正常。

---

## 九、关键设计

### 9.1 macOS 与 Windows 的访问来源

Wails 在 macOS / Linux 用 `wails://wails/` 加载前端（请求 Host 为 `wails`，Origin 为 `wails://wails`），
在 Windows 用 `http://wails.localhost/`。`internal/middleware` 只信任这两种来源与本机回环地址
（防止其他网站与 DNS rebinding），API 另需会话令牌。桌面窗口经 AssetServer 直接调用 Gin handler，
不依赖本机端口；端口被占用时桌面模式改用随机端口。

### 9.2 端口策略

```bash
gxx-ide -port 9527               # 默认端口
GXX_IDE_PORT=9999 gxx-ide        # 环境变量覆盖
gxx-ide -port 0                  # 系统随机端口
```

开发模式下 Vite（5173）把 `/api`、`/swagger`、`/healthz` 代理到 Gin（默认 9527）。

### 9.3 Monaco

`src/utils/monaco.ts` 一次性完成初始化：CEL Monarch 语言；HTTP 经 `@shikijs/monaco` 使用 TextMate grammar（失败时回退 Monarch）；
CEL 函数补全与引擎实际提供的函数一致（接收者写法在 `.` 后补全，全局写法带参数占位），并提供 `request.*` / `response.*` 字段、
`r0()`~`r9()` 与 info 片段。`CodeEditor.vue` 统一承载所有 Monaco 场景，经 `defineAsyncComponent` 懒加载，Monaco 单独成块；Vite 预加载函数与 oxc 语法辅助函数另成 `runtime-helpers` 块，启动与切换页面时不加载 Monaco，第一次显示编辑器时才加载。

### 9.4 请求取消

所有 API 调用接受 `AbortSignal`；视图在新请求开始前取消旧请求，过期响应不会覆盖新结果（校验、运行、文件切换）。

### 9.5 状态

`useSharedStore` 保存跨视图共享的目标 / TLS / 代理 / 超时，以及最近使用的指纹目录（localStorage 持久化）；
`TargetConfigBar` 为纯 v-model 受控组件。

### 9.6 运行日志与启动失败

桌面窗口没有控制台：Windows 发布版是 GUI 程序，从访达启动的 macOS 应用也看不到标准输出。桌面模式把标准 log、
不可用的标准输出与崩溃信息写入日志文件，上一次运行的日志保留为 `gxx-ide.prev.log`：

| 系统 | 日志文件 |
|------|----------|
| Windows | `%LOCALAPPDATA%\GXX\logs\gxx-ide.log` |
| macOS | `~/Library/Caches/GXX/logs/gxx-ide.log` |
| Linux | `~/.cache/GXX/logs/gxx-ide.log` |

日志开头记录版本、程序与工作目录，Windows 上还记录是否以管理员身份运行、WebView2 运行时版本与数据目录。
`-headless` 模式照旧输出到终端。

Windows 上 WebView2 的数据目录为 `%LOCALAPPDATA%\GXX\WebView2`，以管理员身份运行时为 `WebView2-admin`
（WebView2 的同一个数据目录不能同时被提权和未提权的进程使用）；不可写时依次改用 `%APPDATA%\GXX` 与临时目录。
1.8.1 及更早版本使用 Wails 默认的 `%APPDATA%\gxx-ide.exe`。

WebView2 初始化失败时，go-webview2 只在标准输出与标准 log 打印错误，随后退出或停在没有窗口的状态。`startup.go`
识别它的这两类日志，与无法监听端口、无法创建窗口、主 goroutine panic 一起弹窗说明原因、错误码含义与日志路径；
启动阶段且未以管理员身份运行时，可选择通过 UAC 以管理员身份重新启动。

Windows 上，WebView2 启动前还会检查两种以管理员身份重新启动也解决不了的情况，并直接说明原因与解决办法：

- **程序以低完整性级别运行。** 程序所在的文件夹或上级文件夹带有低完整性标记（例如由沙盒中的程序创建或解压）时，
  Windows 以低完整性级别启动程序，程序不能写入用户目录。解决办法：把程序复制到其他文件夹，或执行
  `icacls "<文件夹>" /setintegritylevel (OI)(CI)M /T` 去掉标记。
- **当前用户的目录都不可写。** 列出每个目录的错误，提示检查 Windows 安全中心的“受控文件夹访问”或安全软件。

日志文件打不开时，错误仍写入标准错误，并照常弹窗。`-no-dialog` 让启动失败时只写日志与标准错误、不弹窗，
供自动化测试使用。

---

## 十、相关链接

- 主项目 README: [README.md](README.md)
- GXX SDK 文档: [sdk/sdk.md](sdk/sdk.md)
- 指纹规则手册: [docs/指纹规则格式说明.md](docs/指纹规则格式说明.md)
- 指纹开发速查: [docs/指纹开发快速参考.md](docs/指纹开发快速参考.md)
