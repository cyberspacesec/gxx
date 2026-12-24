# GXX 开发者文档

> 基于 YAML 规则 + CEL 表达式的高性能指纹识别引擎，源码阅读与开发参考文档。

---

## 一、项目定位

GXX 是一款用 Go 编写的网络资产指纹识别引擎，核心目标是「大规模、高并发、低内存」地对 HTTP/HTTPS/TCP/UDP 目标进行存活探测与组件指纹匹配。

**核心能力**：

- **YAML 规则引擎**：以 YAML 为规则载体、以 Google CEL（Common Expression Language）为匹配语言，规则编写简洁、表达力强
- **两级并发调度**：URL 级 + 规则级独立线程池，ants 协程池底层支撑，支持 200~5000 并发规则
- **多协议支持**：HTTP/HTTPS、TCP、UDP、Raw HTTP（基于 projectdiscovery/rawhttp）
- **多维度信息提取**：标题、Server 头、证书、ICP 备案号、公安联网备案号、Favicon Hash、Wappalyzer 技术栈
- **多格式输出**：TXT / CSV / JSON 三种文件格式 + Unix Domain Socket 实时流式输出
- **双形态交付**：CLI 二进制（`cmd/main.go`）+ Go SDK 库（`sdk/`），SDK 所有对外类型自包含、支持 `context.Context`
- **指纹库可嵌入**：通过 `go:embed` 将 `fingerYaml/` 下 2,434 条规则编入二进制，单文件部署

---

## 二、技术栈

| 层级 | 关键依赖 | 用途 |
|------|---------|------|
| 语言 | Go 1.27 | 主体语言 |
| 表达式引擎 | `cel.dev/cel-go` | CEL 规则编译与求值 |
| 并发池 | `github.com/panjf2000/ants/v2` | URL/规则两级协程池 |
| HTTP 客户端 | 标准库 `net/http` | HTTP 请求；规则请求的有界重试与宽松回退由 `pkg/network` 自行实现 |
| Raw HTTP | `github.com/projectdiscovery/rawhttp` | 原始 HTTP 报文请求 |
| 技术识别 | `github.com/projectdiscovery/wappalyzergo` | Wappalyzer 技术栈匹配 |
| 命令行 | 标准库 `flag` | 命令行参数解析（`types` 包不再引入第三方命令行框架） |
| 代理 | `github.com/chainreactors/proxyclient` | HTTP/SOCKS5 代理拨号 |
| 日志 | `github.com/sirupsen/logrus` + `gopkg.in/natefinch/lumberjack.v2` | 终端 + 滚动文件日志 |
| 进度条 | `github.com/schollz/progressbar/v3` | 终端进度展示 |
| 正则 | `github.com/dlclark/regexp2` | 兼容 .NET 风格的正则 |
| 哈希 | `github.com/spaolacci/murmur3` | Favicon Mmh3 计算 |
| 协议 | `google.golang.org/protobuf` | proto.Request/Response 序列化 |
| 编码 | `golang.org/x/text/encoding/simplifiedchinese` | GB18030 → UTF-8 |
| YAML | `go.yaml.in/yaml/v2` | 指纹规则解析 |

---

## 三、目录结构（按调用方向）

```
gxx/
├── cmd/                              # ① 入口层
│   ├── main.go                       # 程序入口，负责 Banner / Options / Logger 初始化（输出由 Runner 打开与关闭）
│   └── cli/
│       ├── banner.go                 # 启动 Banner，版本/作者/构建时间通过 ldflags 注入
│       ├── cmd.go                    # Run()：创建 sdk.Engine 与 Writer，按目标并发扫描
│       ├── targets.go                # 目标加载：保序去重、注释、按资产入口判重
│       ├── console.go                # 终端结果行与进度条
│       └── options.go                # CLI 参数定义与校验（基于标准库 flag）
│   └── gxx-ide/                      # GXX IDE：Wails + Gin + Vue 的规则编辑器（独立 Go module，经 SDK 调用引擎，见 GXX-IDE.md）
│
├── sdk/                              # ② SDK 对外层（全实例化 API）
│   ├── sdk.go                        # 对外类型 + NewFingerOptions
│   ├── engine.go / options.go / errors.go
│   ├── metadata.go                   # 产品信息、规则目录、专项样本记录
│   ├── validate.go                   # ValidateRule / InspectRule：不创建 Engine 校验单条规则并读取元数据
│   ├── expression.go                 # EvaluateExpression：在给定请求与响应上求值 CEL 表达式
│   ├── request.go                    # SendRequest：用扫描的逻辑发送单个请求（GET 页面走 runner.FetchEntry，其余同规则请求）
│   ├── icon.go                       # FetchIcon：按扫描读取页面图标的方式读取给定的图标地址，返回图标证据
│   ├── icon_hash.go                  # IconHash：计算已有图标字节的哈希（与 FOFA、Shodan 相同）
│   ├── page.go                       # ExtractPageMetadata：不发请求，从已有正文提取标题、ICP 与公安联网备案号
│   ├── catalog.json                  # 内置产品目录（go generate ./sdk 由 fingerYaml/ 生成）
│   ├── validations.json              # 专项样本记录（样本测试 -update-validations 据实写入）
│   ├── writer.go / writer_test.go    # 实例化 Writer 抽象（File/Sock/Multi/Nop）
│   ├── testdata/release/             # 正式发布产物的页面（release_page_samples_test.go 的阳性样本）
│   └── sdk.md                        # SDK 使用文档
│
├── pkg/                              # ③ 引擎核心
│   ├── runner/
│   │   ├── runner.go                 # *Runner 实例
│   │   ├── navigate.go               # 扫描入口逐跳导航：资产边界、跳转链、协议确定
│   │   ├── scan.go                   # ScanTarget / 指纹匹配 / 结果收集
│   │   ├── fingerprint.go            # FingerStore：加载规则并生成执行清单
│   │   ├── probe.go                  # 同一次扫描内相同 TCP/UDP 探测的合并
│   │   ├── cache.go / pool.go / monitor.go / report.go
│   │   ├── internal_pool.go          # sync.Pool 对象复用
│   │   └── types.go
│   │
│   ├── finger/                       # 指纹规则解析与执行
│   │   ├── yaml.go                   # Finger / Rule / RuleMap 结构 + YAML 加载（保序）
│   │   ├── runner.go                 # SendRequest：HTTP/TCP/UDP/Raw 协议分发
│   │   ├── req.go                    # formatPath/formatBody + CEL request / response 对象的构造
│   │   ├── raw.go                    # raw 规则：发送原始报文并构造 request / response
│   │   ├── eval.go                   # IsFuzzSet（set 变量解析）+ SetVariableMap（{{var}} 替换）
│   │   ├── title.go                  # 网页标题提取（含字符集探测 / i18n JS 兜底）
│   │   ├── redirect.go               # meta refresh 与跳转壳脚本跳转的静态识别
│   │   ├── server.go                 # 从 Server 头提取服务器类型与版本
│   │   ├── cert.go                   # TLS 证书结构化提取
│   │   ├── icp.go                    # HTML 内 ICP 备案号提取（多重正则 + 锚文本兜底）
│   │   ├── gongan.go                 # HTML 内公安联网备案号提取（与 ICP 共用可见文本遍历）
│   │   └── icon.go                   # Favicon URL 解析 + Mmh3 Hash 计算
│   │
│   ├── cel/                          # CEL 表达式引擎封装
│   │   ├── cel.go                    # 全局 baseEnv 单例 + Program 缓存（LRU）
│   │   ├── celcompile.go             # CEL 环境基础选项（类型/变量声明）
│   │   ├── required.go               # RequiredRules：总表达式成立时必须成立的子规则
│   │   └── celprogram.go             # 自定义函数库（icontains/bcontains/base64/md5/regex...）
│   │
│   ├── network/                      # 网络请求层
│   │   ├── http.go                   # 请求选项、请求头与页面请求的重定向策略
│   │   ├── origin.go                 # 资产（协议+主机+端口）判定与目标协议候选
│   │   ├── cookies.go                # 按扫描隔离的 Cookie 会话
│   │   ├── conn.go                   # 连接记录：响应头顺序、是否连上、目标最先发来的数据
│   │   ├── endpoint.go               # ParseEndpoint：TCP/UDP 连接地址唯一解析入口（主机/端口/TLS）
│   │   ├── network.go                # TCP/UDP Client 实现（含 TLS / 代理 / 重试 / 分段接收）
│   │   ├── proxy.go                  # HTTP CONNECT、SOCKS5 UDP ASSOCIATE 与代理 TLS 策略
│   │   ├── raw_context.go            # 原始 HTTP 报文的发送（代理、TLS、限流、跳转与取消）
│   │   ├── raw.go                    # 原始报文解析（用于 raw 规则）
│   │   └── raw_parse.go              # TCP/UDP 响应封装为 proto.Request/Response
│   │
│   └── wappalyzer/
│       ├── wappalyzer.go             # Wappalyzer 全局单例 + 11 类技术分类格式化
│       ├── http_matcher.go           # 必要字面量倒排索引 + 窗口求值的 HTTP 匹配器
│       ├── pattern.go                # 上游模式展开、置信度与版本提取（与 wappalyzergo 对拍）
│       └── literals.go               # 正则必要字面量提取与最大匹配跨度
│
├── internal/                         # 内部工具包
│   ├── casefold/                     # 与 bytes.ToLower 逐字节一致的快速小写转换
│   ├── literal/                      # Aho-Corasick 多字面量索引
│   ├── lifecycle/                    # 实例生命周期辅助
│   └── catalog/                      # 由规则的产品声明生成 sdk/catalog.json（gen/ 为命令）
│
├── types/                            # 公共类型
│   ├── options.go                    # YamlFingerType
│   ├── server.go                     # ServerInfo
│   └── cert.go                       # CertInfo / CertName
│
├── utils/                            # 基础设施
│   ├── common/                       # 通用工具：桌面浏览器 UA、编码、哈希、URL 处理
│   ├── logger/                       # 双 logger 架构（终端彩色 + 文件 plain），延迟格式化
│   └── proto/                        # http.proto + 编译后的 http.pb.go（CEL 的 request/response 模型）
│
├── fingerYaml/                       # 内置指纹库（go:embed 嵌入）
│   ├── embed.go                      # -tags embed：go:embed 编入二进制
│   ├── loader.go                     # 默认构建（无 tag）：从磁盘 fingerYaml/ 加载
│   ├── builtin.go                    # 嵌入库加载，检查同一产品的声明一致
│   └── <分类>/<规则标识>.yaml         # 2,434 条规则，按 info.product.category 分为 14 个目录
│
├── scripts/perf/                     # 发版前的性能与功能对比（compare.sh、本地模拟站点、结果比较、IDE 接口核对）
│
└── example/                          # 6 个 SDK 调用示例
    ├── basic_scan/                   # 基础单目标
    ├── api_scan_baidu/               # API 集成
    ├── file_target_scan/             # 批量文件
    ├── proxy_scan/                   # 代理扫描
    ├── wappalyzer_scan/              # 技术栈识别
    ├── output_writer/                # Writer 输出（文件 + 自定义 Writer）
    ├── rules/                        # 规则示例：HTTP / TCP / UDP
    └── sock_reader.py                # Unix Socket 输出的读取示例
```

---

## 四、核心数据流

### 4.1 端到端调用链

```
main.go
  └─ cli.Run(ctx, options)                         // 命令行只是 SDK 的前端
       ├─ LoadTargets                              // 保序去重，按资产入口判断重复
       ├─ sdk.NewEngine(...) + sdk.NewFileWriter / NewSockWriter
       └─ 目标并发（默认 5）
            └─ (*Engine).Scan(ctx, target) → writer.Write → 终端结果行
                 └─ (*Runner).ScanTarget(ctx, target)
                      ├─ network.WithSession（一次扫描一个会话：Cookie 与 User-Agent）
                      ├─ getBaseInfo(ctx)          // 入口逐跳导航：30x 总是跟随，页面内跳转只在资产内跟随
                      │    ├─ walkEntry             // 与 runner.FetchEntry（sdk.SendRequest 的 GET 页面）共用
                      │    │    ├─ requestEntry     // 未带协议时 https → http
                      │    │    └─ nextHop          // 30x Location / Refresh / 跳转壳脚本
                      │    └─ describeLastPage      // 最后一页的标题、证书、Server；图标只为最后一页计算
                      │    └─ 失败时                // 只执行 TCP/UDP 规则；从未连上或协议已知时进一步省略
                      ├─ warmUpRequestCache()       // 跳转链各页写入缓存
                      └─ executeFingerprintMatching(ctx, ...)
                           └─ RulePool（入口响应可求值的规则 8 条一批）
                                └─ processRuleTask → evaluateFingerprint(ctx, ...)
                                     ├─ 根路径规则依次匹配跳转链各页
                                     ├─ CacheManager.ShouldUseCache
                                     ├─ finger.SendRequest(ctx, httpClient, ...)  // 继承 Scan 取消
                                     └─ CEL Evaluate

sdk.NewEngine → *runner.Runner（字段一一对应，无全局共享状态）
              → buildWriter(cfg)：装配 FileWriter / SockWriter / 自定义 Writer，合并为 MultiWriter
(*Engine).Scan / ScanCallback / ScanBatch
              → e.runner.ScanTarget → convertTargetResult
              → e.dispatchWriter(ctx, out)  // 写入失败仅 stderr 提示，不影响业务返回
(*Engine).Close → 先 flush Writer → 再释放 pool/cache/monitor/httpClient，恢复 debug 日志级别
```

### 4.2 执行阶段图

```
目标输入 ─┬─> ① 存活探测 ─┬─> 标题
          │   (GET /)      ├─> 证书
          │                ├─> Server
          │                ├─> ICP / 公安联网备案号
          │                └─> Wappalyzer
          │
          ├─> ② 缓存预热（GET / 的请求/响应写入 Runner 实例缓存）
          │
          ├─> ③ 规则匹配（2200+ 规则并发执行）
          │     ├─> 缓存命中 → 直接 CEL 求值
          │     └─> 缓存未命中 → 发新包 → CEL 求值
          │
          └─> ④ 结果输出（控制台 + 文件 + Socket）
```

---

## 五、核心模块详解

### 5.1 `cmd/` — 入口与命令行

**职责**：解析参数、初始化日志、加载目标、显示进度与结果行。识别与文件/Socket 输出全部由 SDK 完成。

- `main.go`：根据 `--debug` 决定日志级别（INFO=1 / DEBUG=4），根据扩展名或 `--json` 决定输出格式（txt/csv/json）
- `cli/options.go` 的 `verifyOptions`：对 target/output/threads/timeout 做防御性校验，无效值回退默认
- `cli/cmd.go` 的 `Run`：`sdk.NewEngine` + `sdk.NewFileWriter` / `NewSockWriter`，按目标并发调用 `Engine.Scan`
- `cli/targets.go` 的 `LoadTargets`：保持输入顺序去重，跳过空行与 `#` 注释
- `cli/console.go`：结果行格式化与进度条

**关键参数**：

| 参数 | 默认值 | 上限 | 说明 |
|------|--------|------|------|
| `-t / --threads` | 5 | ∞ | URL 级并发 |
| `-rt / --rulethreads` | 200 | 5000 | 规则级并发（Runner 实例 RulePool） |
| `--timeout` | 3 秒 | ∞ | 单次请求超时 |
| `--json` | false | - | JSON 格式输出（高于扩展名判断） |

### 5.2 `pkg/runner/` — 扫描调度器（核心）

**最关键的目录**，包含并发控制、规则执行清单、缓存与内存监控。

#### 5.2.1 两级并发

- **目标并发**：由调用方控制（`sdk.WithURLConcurrency`，命令行 `-t`，默认 5），每个目标在自己的协程里走完 `ScanTarget`
- **规则池**（`*RulePool` 实例）：一个 ants 协程池，默认 200 个 worker，由同一 Runner 的全部目标共用。能由入口响应求值的规则按 8 条一批提交（`ruleBatchSize`），需要自己发请求的规则单独提交；批内一条规则异常不影响其他规则
- **回压控制**：每个目标提交规则任务时通过 `limiter chan struct{}`（容量 = 当前 worker 数 × 2）限制在途任务数；池满时提交方排队等待，不丢弃任务

#### 5.2.2 缓存机制（`cache.go`）

- **底层**：`otter/v2` W-TinyLFU + `ExpiryWriting` TTL，按条目权重（请求与响应的字节数）限制总量
- **键**：结构体 `{scope, URL, method, followRedirects}`。`newScope` 为每次扫描分配作用域，同一目标的并发扫描互不可见；扫描结束时 `clearScope` 只删除本次写入的键
- **容量 / TTL**：默认总量 64 MiB、最多 2048 条、TTL 10 分钟（`ScanConfig.CacheMaxBytes` / `CacheMaxSize` / `CacheTTL`）。单条超过总量上限时不缓存，不截断已读取的内容
- **缓存条件**：HTTP/HTTPS + GET/POST + 空 headers + 空 body + 非 Raw
- **合并请求**：同一次扫描中多条规则同时请求同一地址时只发出一个（`BaseInfo.requests`，singleflight）；相同的 TCP/UDP 探测同样只发送一次（`probe.go`）

#### 5.2.3 对象池（`internal_pool.go`）

| 对象池 | 作用 |
|--------|------|
| `ruleTaskPool` | 复用 RuleTask |
| `batchPool` | 复用一批规则任务（`ruleBatch`） |
| `varMapPool` | 复用 `map[string]any`（每条规则一份变量表） |
| `libPool` | 复用 `cel.CustomLib` |
| `matchPool` | 复用 FingerMatch |

放回时清零，确保不泄漏旧引用。

#### 5.2.4 执行清单（`fingerprint.go`）

`FingerStore.Load` 解析并编译全部规则后，生成只读的执行清单（`fingerExecutionPlan`）与规则快照一起发布；加载失败时保留原来的规则。扫描期间直接引用清单，不复制。每一项除规则与编译好的程序外还记录：

- `cacheOnly`：全部子规则都能由入口响应求值。需要自己发请求的规则排在前面派发，扫描耗时不随规则文件的排列而变
- `required`：总表达式成立时必须成立的子规则（`cel.RequiredRules`）。任一条求值为假即结束这条规则，不再发送其余子规则的请求
- `service`：内置库中识别非 HTTP 服务的 TCP 规则。目标确认是 HTTP 服务时使用不含它们的清单；目标最先发来的数据已能确定协议时，只执行识别该协议的规则（`openingProtocols`）

各类目标执行哪些 TCP 规则见[指纹数据与验证](docs/指纹数据与验证.md#数据覆盖)。

#### 5.2.5 内存监控（`monitor.go`）

- 每 15 秒采样一次
- 堆超过高阈值（默认 2 GB）或占用率超过 85% 时，规则池 worker 数减半，最低 200；开启主动 GC（`ScanConfig.EnableProactive`）时再执行 `runtime.GC()`，超过临界阈值（默认 4 GB）时调用 `debug.FreeOSMemory()`
- 连续 4 次采样都处于低压（低于高阈值且占用率不超过 60%）时，worker 数按 1.5 倍逐步恢复，不超过初始配置
- 协程数超过 15,000 时记录日志

### 5.3 `pkg/finger/` — 指纹规则模型

#### 5.3.1 规则结构（`yaml.go`）

```go
Finger {
  Id         string         // 规则标识
  Set        yaml.MapSlice  // 全局变量（保序）
  Rules      RuleMapSlice   // 子规则集合（保序）；请求类型由每条子规则的 request.type 决定
  Expression string         // 最终判定表达式，如 "r0() && (r1() || r2())"
  Info       Info           // 元信息：name/author/verified/description/reference/tags/created/product/services/metadata
}
```

规则格式不包含 `severity`、`affected`、`solutions`、`classification`、根级 `transport` 与 `payloads`，出现时严格校验报告为未知键，见[指纹规则格式说明](docs/指纹规则格式说明.md#已不再支持的写法)。

**保序解析**：`RuleMapSlice.UnmarshalYAML` 在当前调用内读取 `yaml.MapSlice` 的顺序和类型化规则，保证 `r0/r1/r2` 按源文件顺序加载；重复名称采用最后一次定义及其位置。解析不依赖包级计数器或锁。

#### 5.3.2 协议分发（`runner.go` 的 `SendRequest`）

根据 `rule.Request.Type` 路由到不同实现：

| Type | 实现 | 关键点 |
|------|------|--------|
| `http`（默认） | `(*network.HTTPClient).SendRequestHttp` | 实例客户端，支持 307/308 重定向 |
| `tcp` | `network.NewClientContext` | 可选 TLS，支持 hex 数据及取消 |
| `udp` | `network.NewClientContext` | UDP 客户端，遵循超时和取消 |
| `raw` (HTTP) | `(*network.HTTPClient).SendRawRequest` | 原始报文编解码，遵循实例代理、TLS、限流和取消；`response` 的构造与 `http` 相同 |

#### 5.3.3 信息提取子模块

- **`charset.go`**：`decodeHTMLBody(body, contentType)` 统一字符集解码。按显式声明（字节顺序标记、Content-Type 头、正文前部的 `<meta>` 声明、XML 声明，先后与 HTML 标准相同）用 `golang.org/x/text/encoding/htmlindex` 解码，支持 UTF-8/GBK/GB18030/Big5/Shift_JIS/ISO-8859-1 等；无声明时合法（含末尾截断）UTF-8 原样保留，其余按 GB18030 兜底。基础响应（`req.go`）与标题提取（`title.go`）共用
- **`title.go`**：3 层兜底（HTML `<title>` → JS `document.title` → i18n JS 文件中的 `top.login.title`），正文经 `decodeHTMLBody` 解码后再提取
- **`icp.go`**：扫描可见文本中的短候选，处理实体、行内标签、全角和 GB18030；排除脚本、注释、模板与属性样例，备案官网锚文本优先
- **`icon_extract.go` / `icon.go` / `icon_stream.go`**：依次验证声明图标、根路径和图片线索，按固定块计算完整资源的 Mmh3 Hash；资源缓存属于当前 HTTP 客户端。入口页和根路径 GET 的 HTML 响应提取图标，其他规则路径不提取；带自定义请求头的规则只在表达式或输出用到 `icon_hash` 时提取
- **`cert.go`**：提取 Subject/Issuer 全字段、NotBefore/NotAfter、SAN（DNS/IP/URI/Email）、CRL/OCSP/CA 链 URL、SPKI 的 SHA1 公钥指纹

### 5.4 `pkg/cel/` — 表达式引擎（高性能关键）

#### 5.4.1 双层环境模型

```
全局唯一 baseEnv (sync.Once 初始化)
        │
        │ Extend(动态选项)
        ▼
每个规则的 CustomLib.env (按需派生)
```

- **`baseEnv`**：包含所有固定类型声明（`request`/`response` 等 proto 类型）和全部自定义函数（icontains/bcontains/base64/md5/regex...）
- **`CustomLib`**：保存动态添加的 `cel.Variable(name, type)`（如规则中 `set` 定义的变量），按需调用 `baseEnv.Extend()` 派生子环境

这一改造解决了「每条规则都 `cel.NewEnv()`」带来的重量级初始化开销。

#### 5.4.2 Program 缓存（`cel.go`）

CEL 编译结果 `cel.Program` 是 stateless / thread-safe / cacheable 的，所以：

- `programCache` 是有界 LRU（8,192 条），键为环境、表达式文本、是否精简环境与是否记录证据；派生环境缓存在 `environmentCache`（128 条）
- 相同环境下的相同表达式（如 `response.status == 200`）只编译一次

#### 5.4.3 自定义函数库（`celprogram.go`）

| 类别 | 函数 |
|------|------|
| 字符串 | `icontains`、`substr`、`replaceAll`、`printable`、`toUintString` |
| 字节流 | `bcontains`、`ibcontains`、`bstartsWith`、`bmatches`、`submatch`、`bsubmatch` |
| 编码 | `md5`、`base64`、`base64Decode`、`urlencode`、`urldecode`、`hexdecode`、`faviconHash` |
| 随机 | `randomInt`、`randomLowercase` |
| 反连 | `wait`（Ceye）、`jndi`（JNDI Ldap） |
| 时间 | `year`、`shortyear`、`month`、`day`、`timestamp_second`、`sleep` |

### 5.5 `pkg/network/` — 网络层

#### 5.5.1 客户端复用（`client.go`）

- **Transport 缓存**（`transportCache sync.Map`）：按（代理，是否扫描级 `Dial`）缓存 `*http.Transport`；Keep-Alive 连接池每个主机最多 30 条并发、10 条空闲，全部主机合计 100 条空闲，空闲 90 秒关闭（常量见 `http.go`）
- **Client 缓存**（`clientCache sync.Map`）：按 `(proxy, timeout, followRedirects, scoped)` 缓存 `*http.Client`，避免每次请求新建
- **关闭即复位**（`policy.go` 的 `systemDialer`）：引擎自己拨号的 TCP 连接设置 `SO_LINGER=0`，关闭时发送 RST，本机不留 TIME_WAIT。同一目标的规则请求是并发发出的，每个目标通常要用几条连接；正常关闭时这些连接在本机保留 30–120 秒，连续扫描上千个目标会占满临时端口。策略自定义 `Dial` 返回的连接不做修改
- **会话**（`cookies.go`）：会话属于请求的 ctx 而不是客户端。`WithSession` 为一次扫描建立独立会话：一个 Cookie 会话与一个随机选定的桌面浏览器 User-Agent。`requestTransport` 在每次往返时附加与回收 Cookie；入口、规则请求、跳转、图标与页面资源都用会话的 User-Agent（规则自定义的优先），站点按浏览器分流时各请求拿到同一版本的页面。User-Agent 只取桌面浏览器：规则按桌面页面编写，手机浏览器常被带到移动版页面。扫描结束即释放，引擎不随目标数量累积 Cookie
- **LoggingTransport**：DEBUG 模式下转储请求/响应头到日志（不含 body）
- **TLS 套件**：取标准库实现的全部套件（`tls.CipherSuites()` + `tls.InsecureCipherSuites()`），最低 TLS 1.0。扫描需要尽可能握手成功，包含老旧设备依赖的 RSA 密钥交换、CBC-SHA256 等；不能手写清单（曾漏掉 ECDSA+AES-GCM），也不能用 Go 默认值（1.22 起已移除 RSA 密钥交换）
- **宽松回退**（`retry.go`）：不跟随重定向的规则请求与非 GET 请求遇到畸形 HTTP 响应时，以原始报文重发一次并宽松解析，用于兼容返回非标准 HTTP 报文的设备。回退与 Transport 使用同一个拨号函数，同样计入限速；配置了代理时不回退
- **重试收敛**（`retry.go`）：传输层失败只重试 1 次、退避 200–600ms，不可达/拒绝连接的目标不会一直重试到整体超时；既容忍瞬时抖动又快速失败。重定向超限、协议不支持与证书不受信任不重试
- **网络策略**（`policy.go`）：`Policy` 的 `Dial`、`CheckTarget`、`Redirect`、`WrapTransport` 约束全部出站连接；客户端级策略由 `SetPolicy` 设置，请求级覆盖经 `WithPolicy` 放入 ctx 并逐字段合并。`requestTransport` 在每次往返前检查目标，`DialContext` 在每次拨号前检查；请求级 `Dial` 使用按代理缓存、不复用连接的 Transport。说明见 [docs/网络策略.md](docs/网络策略.md)
- **连接记录**（`conn.go`、`tlshello.go`）：Transport 的拨号返回 `trackedConn`，在明文层记录每个响应的响应头顺序；HTTPS 在拨号中完成握手，`helloRecorder` 在 TLS 之下旁路记录 ServerHello 计算 JA3S。`requestTransport` 经 `httptrace.GotConn` 取得实际使用的连接，填回 `resp.TLS`，摘要随 `resp.Request` 的 ctx 交给调用方（`ResponseHeaderOrder`、`ResponseTLS`）
- **交换观察**（`observe.go`）：`Recorder` 属于一次扫描，`observedBody` 边读边计算摘要，关闭时回调；`Bind` 关联响应对象，规则复用响应时生成 Cached 记录
- **JARM**（`jarm.go`）：按参考实现构造 10 个探测、解析响应并折算指纹，测试向量由参考实现生成
- **资产边界**（`origin.go`）：`SameOrigin` 按协议 + 主机 + 端口判断两个地址是否属于同一资产；30x 离开发起请求的源之后只保留通用请求头，自定义请求头不会发给其他主机；页面里识别出的跳转只在资产内跟随

#### 5.5.1b 代理与 TCP/UDP（`proxy.go`）

- **协议归一化**（`normalizeProxyURL`）：支持 `http/https/socks5/socks5h/socks4/socks4a`；`socks5h` 归一化为 `socks5`（SOCKS5 请求以 FQDN 发送目标，天然满足远程 DNS），底层 `proxyclient` 未注册 `socks5h` 方案
- **统一拨号**（`dialThroughProxy`）：直连用 `net.Dialer`；TCP 走 `proxyclient`（HTTP CONNECT / SOCKS5）；UDP 仅 SOCKS5，HTTP/SOCKS4 代理 + UDP 明确报错
- **SOCKS5 UDP ASSOCIATE**：`proxyclient` 的 UDP 实现会丢弃中继地址、仍返回 TCP 控制连接（数据报无法到达目标），因此 gxx 自行实现 RFC 1928：保持 TCP 控制连接存活，另建 UDP 套接字到中继地址，对每个数据报封装/剥离 SOCKS5 UDP 头（`socks5UDPConn` 实现 `net.Conn`）
- **TCP+TLS 统一策略**：`DialContext` 的 TLS 路径与 HTTP 使用同一 `scannerCipherSuites()`（最低 TLS 1.0 + 完整套件），不再使用 Go 默认（最低 TLS 1.2）
- **代理证书默认不校验**：扫描器对目标证书默认 `InsecureSkipVerify`，代理证书保持一致——`https` 与 `socks5+tls` 的 TLS 代理默认跳过证书校验，TCP（`proxyclient`）与 UDP（自实现）走同一判定 `proxySkipVerify`，行为一致。`applyProxyTLSDefaults` 在构造 `proxyclient` 前注入默认值，UDP 路径由 `proxyTLSConfig` 直接应用
- **代理校验可选开启**（查询参数，名称不区分大小写，与 `proxyclient` TCP 路径同名）：`tls-insecure-skip-verify=false` 显式开启校验；`tls-ca-file` 指定信任的 CA（显式提供即视为要求校验）；`tls-domain` 指定校验用的 ServerName。CA 文件无法读取或不含证书时直接报错

#### 5.5.2 协议确定（`TargetCandidates`）

- 已带协议的目标只有它自身；端口 80 只尝试 http，端口 443 只尝试 https，其余先 https 后 http
- 不单独发探测请求：入口 GET 本身就是探测。`WithConnectProbe` 记录 TCP 是否连上，`ip:端口` 形式连接失败时不再换协议

#### 5.5.3 重定向策略

- 页面请求（`(*HTTPClient).redirectPolicy`）：跟随 30x，最多 5 跳，可以指向其他主机；达到上限时返回 30x 响应本身。请求体由 net/http 处理：307/308 重放，301/302/303 改为不带请求体的 GET
- 扫描入口不使用自动跟随，由 `pkg/runner/navigate.go` 逐跳请求并保留每一页，详见 [资产与跳转](docs/资产与跳转.md)
- 图标请求（`GetResource`）：按浏览器的方式跟随，可以跨主机，最多 5 跳，离开原主机后不带自定义请求头
- Raw 请求（`raw_context.go`）：同样跟随 30x，离开原来的源后只带通用请求头

### 5.6 `pkg/wappalyzer/` — 技术栈识别

- **单例**：通过 `sync.Once` 全局只创建一个 `wappalyzer.Wappalyze` 实例（启动时一次性加载所有指纹库）
- **分类映射**：将 wappalyzergo 的原始分类映射到 11 个自定义维度（WebServers/JavaScriptFrameworks/Caching/Security 等）

### 5.7 输出

命令行与 SDK 使用同一套输出实现（`sdk/writer.go`，见 5.9）和同一种结果结构：TXT、CSV（带 UTF-8 BOM）、JSON Lines 与 Unix Socket。命令行只负责终端上的结果行与进度条（`cmd/cli/console.go`）。

### 5.8 `utils/logger/` — 双 Logger 架构

- **terminalLogger**：彩色输出到 stdout，含 ANSI 转义
- **fileLogger**：通过 `PlainFormatter` 用正则剥离 ANSI 后写入 lumberjack（按日切割、最多 5 份、单文件 50 MB、保留 10 天、自动 gzip）
- **延迟格式化优化**：所有日志方法先判断级别，未达到直接 return，避免无意义的 `fmt.Sprintf`（DEBUG 模式下 logger 已优化为零字符串分配）

### 5.9 `sdk/` — 对外 API 设计

**设计原则**：

1. 所有对外类型在 `sdk.go` 内重新定义（如 `TargetResult`/`FingerInfo`/`TechStack`），调用方零内部包依赖
2. 所有扫描 API 首参数为 `context.Context`，支持超时与取消
3. 通过 `convertTargetResult` / `convertServerInfo` / `convertTechStack` / `convertCerts` 在内部类型与 SDK 类型之间转换，保持内外解耦
4. `NewEngine` 在 `PocFile` / `PocYaml` 为空时自动加载嵌入式指纹库
5. **`sdk/writer.go`** 提供实例化 `Writer` 抽象：每个 Engine 持有独立 Writer，
   不依赖任何包级全局状态。内置 `NopWriter` / `FileWriter`（txt/csv/json，自带 1024 容量
   异步队列）/ `SockWriter`（Unix domain socket 广播）/ `MultiWriter`；
   通过 `WithOutputFile` / `WithWriter` 注入，
   Engine 在 `Scan` / `ScanCallback` 完成单目标后自动派发到 Writer，
   写入失败仅 stderr 提示不影响业务返回值，`Close` 时先 flush Writer 再释放 Runner。

---

## 六、性能优化清单

| 优化项 | 实现位置 | 收益 |
|--------|---------|------|
| 入口响应由全部规则共用 | `pkg/runner/scan.go`、`cache.go` | 2,200 多条规则只产生一次入口请求 |
| TCP 规则按目标类型取舍 | `pkg/runner/fingerprint.go`、`scan.go` | Web 目标不再为识别其他服务的规则建立连接；不可达目标不重复等待 |
| 必需子规则不成立时提前结束 | `pkg/cel/required.go`、`pkg/runner/scan.go` | `r0() && r1()` 的 `r1` 请求只发给入口页符合的目标 |
| 相同 TCP/UDP 探测合并 | `pkg/runner/probe.go` | 多条规则共用同一次应答 |
| CEL 基础环境单例 + `Extend()` 派生 | `pkg/cel/cel.go` | 消除每条规则 `cel.NewEnv()` 的重量级开销 |
| CEL Program 缓存（LRU） | `pkg/cel/cel.go` | 相同表达式只编译一次 |
| 执行清单随加载一次生成 | `pkg/runner/fingerprint.go` | 扫描期间不复制规则列表 |
| 延迟格式化日志 | `utils/logger/logger.go` | 非 Debug 模式下零字符串分配 |
| `SetVariableMap` 跳过 proto 对象 | `pkg/finger/eval.go` | 避免对请求与响应做文本序列化 |
| HTTP 客户端与 Transport 缓存 | `pkg/network/client.go`、`http.go` | 相同配置复用客户端与连接池 |
| Wappalyzer 全局单例 | `pkg/wappalyzer/wappalyzer.go` | 启动时加载一次，全程共享 |
| 内存监控低频采样（15 秒） | `pkg/runner/monitor.go` | 减少采样开销 |
| 按字节限制缓存总量（默认 64 MiB） | `pkg/runner/cache.go` | 大响应不会撑爆缓存 |
| 响应体读取上限 512 KiB | `pkg/network/http.go` | 限制超大响应 |
| 对象池（任务、批次、变量表、CEL 实例、结果） | `pkg/runner/internal_pool.go` | 减少高频小对象分配 |
| 规则任务分批提交 + limiter 回压 | `pkg/runner/scan.go` | 限制在途任务数，平滑调度 |
| 图标按需抓取 | `pkg/finger/req.go` | 只为入口最后一页与用到 `icon_hash` 的根路径响应下载 |
| 流式读取目标文件 | `cmd/cli/targets.go` | 1 MB 行缓存，保序去重 |

与上一版本的实测对比见 [scripts/perf/README.md](scripts/perf/README.md)。

---

## 七、指纹规则语法（CEL 表达式）

### 7.1 最小规则

```yaml
id: hello-world
info:
  name: Hello World
  author: zhizhuo
  created: 2025/04/01
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200 && response.body.ibcontains(b"hello")
expression: r0()
```

### 7.2 可用对象

| 对象 | 来源 | 主要字段 |
|------|------|---------|
| `request` | proto.Request | `method`、`url.{scheme,domain,host,port,path,query}`、`headers`、`body`、`raw`、`raw_header` |
| `response` | proto.Response | `status`、`headers`、`body`、`raw`、`raw_header`、`icon_hash`、`latency` |
| `reverse` | proto.Reverse（需 `newReverse()`） | `url`、`domain`、`ip` + `wait(timeout)` 方法 |

### 7.3 高频函数

```
# 字符串匹配
response.body.ibcontains(b"特征")        # 字节、忽略大小写（推荐）
response.body.bcontains(b"特征")         # 字节、区分大小写
response.headers["server"].contains("X") # 字符串、区分大小写；响应头的 key 一律小写

# 正则
response.raw_header.bmatches(b"Server:\\s*nginx/\\d+")

# 编码
md5("xxx") == "..."
base64("xxx")
faviconHash(response.body) == -1234567890

# 组合
r0() && (r1() || r2())
```

### 7.4 变量

```yaml
set:
  num: randomInt(800000000, 1000000000)
  payload: randomLowercase(20)

rules:
  r0:
    request:
      method: POST
      path: /{{num}}.php
      body: '{"data":"{{payload}}"}'
    expression: response.status == 404
expression: r0()
```

`{{var}}` 在 `formatPath` / `formatBody` 中被 `SetVariableMap` 替换；CEL 表达式内则可直接引用 `num` / `payload`。

### 7.5 反连平台

```yaml
set:
  r1: newReverse()          # 或 newJNDI()
rules:
  r0:
    request:
      path: /?url={{r1.url}}
    expression: r1.wait(5)   # 等待 5 秒，看反连平台是否记录到回连
```

SDK 使用 `sdk.WithReverseConfig(sdk.ReverseConfig{...})` 配置当前实例的 Ceye / JNDI 服务；Runner 对应 `ScanConfig.Reverse`。规则执行者按值持有配置，CEL 查询使用所属实例的客户端和扫描 context。

---

## 八、并发模型详解

```
                          ┌──────────────────────────────────────────┐
                          │ 目标并发（ScanTarget, 默认 5）           │
                          │  ┌────────────────┐  ┌────────────────┐ │
                          │  │ URL worker 1   │  │ URL worker N   │ │
                          │  │ ┌────────────┐ │  │ ┌────────────┐ │ │
                          │  │ │ GetBaseInfo│ │  │ │ GetBaseInfo│ │ │
                          │  │ └────────────┘ │  │ └────────────┘ │ │
                          │  │       │        │  │       │        │ │
                          │  │       ▼        │  │       ▼        │ │
                          │  │ 提交 N 条规则  │  │ 提交 N 条规则  │ │
                          │  │ (limiter 回压) │  │ (limiter 回压) │ │
                          │  └───────┬────────┘  └───────┬────────┘ │
                          └──────────┼───────────────────┼──────────┘
                                     │                   │
                                     └─────────┬─────────┘
                                               ▼
                          ┌──────────────────────────────────────────┐
                          │ *RulePool (Runner 实例, 默认 200 总容量) │
                          │  ┌─────────┐ ┌─────────┐    ┌─────────┐  │
                          │  │ worker  │ │ worker  │... │ worker  │  │
                          │  │ 处理 1  │ │ 处理 1  │    │ 处理 1  │  │
                          │  │ RuleTask│ │ RuleTask│    │ RuleTask│  │
                          │  └─────────┘ └─────────┘    └─────────┘  │
                          │                                          │
                          │  每个 worker: evaluateFingerprint         │
                          │  ├─ 缓存命中 → 直接 CEL 求值              │
                          │  └─ 未命中 → SendRequest → CEL 求值       │
                          └──────────────────────────────────────────┘
```

**关键设计**：

1. **规则池按 Runner 实例隔离**：同一 Runner 内所有目标共享一个 RulePool，避免「每个目标独占 200 协程」造成的线程爆炸
2. **信号量回压**：目标协程提交规则时通过 `limiter chan struct{}` 限制在途任务数（容量 = 当前 worker 数 × 2），保护内存
3. **结果通道收集**：使用 `chan *FingerMatch` 异步收集结果，由独立 collector goroutine 写入 slice，避免锁竞争
4. **WaitGroup 同步**：每个目标的规则任务完成后通过 `wg.Wait()` 同步，再返回结果

---

## 九、关键扩展点

### 9.1 添加新的 CEL 函数

修改 `pkg/cel/celprogram.go` 的 `functionEnvOptions` 切片：

```go
cel.Function("myFunc",
    cel.Overload("myFunc_string",
        []*cel.Type{cel.StringType}, cel.StringType,
        cel.UnaryBinding(func(v ref.Val) ref.Val {
            s := v.(types.String)
            return types.String(strings.ToUpper(string(s)))
        }),
    ),
),
```

### 9.2 添加新的协议类型

1. 在 `pkg/finger/runner.go` 的 `SendRequest` switch 中新增分支
2. 在 `pkg/network/` 实现客户端
3. 通过 `network.RawParse` 或类似函数封装为 `proto.Request` / `proto.Response`

### 9.3 添加新的输出格式

- 实现 `sdk.Writer` 接口（`Write` + `Close`），通过 `sdk.WithWriter(your)` 注入；
  也可直接基于 `sdk.NewFileWriter` 扩展新的序列化分支。

### 9.4 自定义指纹库目录

CLI: `gxx -u xxx -pf /path/to/yamls`

SDK:
```go
engine, _ := sdk.NewEngine(ctx, sdk.WithFingerOptions(sdk.FingerOptions{PocFile: "/path/to/yamls"}))
```

---

## 十、编译与发布

```bash
# 本地构建（loader.go，不传 build tag）：优先读取磁盘 fingerYaml/，找不到时使用编入程序的规则
make build

# 只使用内置指纹库（embed.go，-tags embed，不读取磁盘目录，单文件部署）
make build-embed

# 跨平台构建（依赖 build.sh，输出 build/*.zip）
make release           # 6 个平台 CLI（只使用内置指纹库）+ GXX IDE
make release-embed     # 同 make release
```

规则文件始终编入程序（`fingerYaml/builtin.go` 不带构建标签），两种构建的区别只在于运行时是否优先读取磁盘目录。正式发布由推送 `v*` 标签触发 GitHub Actions，流程见 [docs/构建与发布.md](docs/构建与发布.md)。

支持的平台：darwin/{amd64,arm64}、linux/{amd64,arm64}、windows/{amd64,arm64}。

通过 `ldflags -X` 注入版本号、作者、构建时间到 `cmd/cli/banner.go` 的全局变量。

---

## 十一、待改进 / 注意事项

1. `*runner.Runner` 管理当前实例的 RulePool、Cache、HTTPClient 和反连配置；SDK 日志使用实例 `slog.Logger` 与扫描 context，不修改 CLI 的日志级别
2. favicon hash 使用当前 HTTP 客户端的有界 LRU，键包含 URL、代理、请求头和 Cookie 摘要；有效图标读取到 EOF，失败不保存前缀哈希；响应体在请求结束时关闭
3. 基础响应保持只读所有权；缓存保留完整已读取字段，超过字节预算时不缓存。正文上限和缓存预算分别管理读取范围与复用容量
4. `DisableKeepAlives` 默认 **false**（`sdk.WithDisableKeepAlives`）；遇 "Unsolicited response" 等兼容性问题时再显式关闭 Keep-Alive
5. 命令行与 SDK 共用 `sdk.Writer`，没有包级输出状态。同一自定义 Writer 或输出路径被多个实例显式传入时，调用方负责共享资源的生命周期
6. CSV 输出未使用 `strings.Replace` 转义 quote 字符（依赖 `encoding/csv` 自动处理），但 Headers 字段做了 `\n → \\n` 的人工转义，建议统一策略
7. YAML 规则解析使用调用内状态；并发加载、直接解码 `Rule` 和重复规则名称均有回归用例
8. **Cookie 会话按扫描隔离**：每次扫描使用独立的会话，同一 Engine 对同一目标的多次扫描互不影响；图标哈希缓存按 Cookie 摘要隔离
9. **技术栈只用跳转链最后一页**：中间跳的响应头不参与 Wappalyzer 识别，但参与指纹规则匹配；`response.icon_hash` 只为最后一页计算，较早各页为空（见 [资产与跳转](docs/资产与跳转.md)）
10. **磁盘指纹库查找**：默认（非 embed）构建从工作目录逐级向上、以及二进制同级目录查找 `fingerYaml/`，但只接受"看起来像内置库"的目录（含产品分类子目录中的至少两个，如 `application`、`web-server`），避免无关同名目录被静默采用；找不到时使用编入程序的规则。自定义规则请用 `PocFile`/`PocYaml` 显式指定
11. **字符集解码**：`decodeHTMLBody` 按显式声明解码，无声明时 UTF-8 保留、否则 GB18030 兜底。页面谎报字符集（如标 utf-8 实为 GBK）时以标注为准，由 GB18030 兜底覆盖常见中文误标
12. **请求测试与扫描同源**：`sdk.SendRequest` 不另写请求逻辑，GET 页面调用 `runner.FetchEntry`（与扫描入口共用 `walkEntry` 与 `describeLastPage`），其他请求按规则请求构造响应；交换记录的 `ResponseFields` 是规则求值时引擎计算的 `response` 字段，IDE 的 CEL 调试据此与规则看到的值一致

---

## 十二、测试

| 命令 | 说明 |
|------|------|
| `go test ./test/...` | 默认回归（本地 `httptest`，不依赖外网） |
| `go test -tags=integration ./test/...` | 外网集成（`engine_integration_test.go`，需网络可达） |
| `go test -tags=bench ./test/...` | 性能压测（`ants_test.go`，耗时长） |
| `scripts/perf/compare.sh` | 发版前与上一个版本对比：Go 基准、本地站点扫描（耗时、CPU 时间、内存、连接数、识别结果一致性）、端口压力，`--ide` 另外核对 IDE 后端接口，见 [scripts/perf/README.md](scripts/perf/README.md) |

---

## 十三、快速上手 Checklist

**作为使用者**：

- [ ] 读 `README.md` 了解 CLI 用法
- [ ] 跑 `example/basic_scan/main.go` 验证 SDK 集成
- [ ] 读 `sdk/sdk.md` 学习 API 调用

**作为开发者**：

- [ ] 跑 `go test ./test/...` 确认本地回归通过
- [ ] 读 `cmd/main.go` → `cli/cmd.go` → `pkg/runner/runner.go` 串通主流程
- [ ] 读 `pkg/runner/scan.go` 理解单目标扫描的完整步骤
- [ ] 读 `pkg/runner/scan.go` 的 `evaluateFingerprint` 与 `pkg/runner/fingerprint.go` 的执行清单，理解指纹评估机制
- [ ] 读 `pkg/cel/cel.go` + `celprogram.go` 理解表达式引擎
- [ ] 读 `pkg/runner/cache.go` 理解缓存策略
- [ ] 读 `pkg/runner/pool.go` 理解规则池抽象
- [ ] 看 `fingerYaml/<分类>/` 下任意 YAML 文件理解规则编写，产品声明见 `docs/指纹规则格式说明.md`

**作为指纹规则编写者**：

- [ ] 读 `docs/指纹规则格式说明.md`
- [ ] 读 `docs/指纹开发快速参考.md`
- [ ] 用 `gxx -u <target> -p <your.yaml> --debug` 调试单个规则
