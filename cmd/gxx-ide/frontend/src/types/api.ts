// 与 Go 后端 internal/model 一一对应的 TypeScript 类型定义。

export type RequestMode = 'url' | 'raw'

export interface SendRequestInput {
  mode: RequestMode
  target: string
  method?: string
  headers?: Record<string, string>
  body?: string
  raw?: string
  useTls: boolean
  verifyTls: boolean
  followRedirects: boolean
  timeoutSeconds: number
  proxy?: string
}

export interface CertName {
  commonName?: string
  organization?: string[]
  organizationalUnit?: string[]
  country?: string[]
  province?: string[]
  locality?: string[]
}

export interface CertSummary {
  subject: CertName
  subjectDN: string
  issuer: CertName
  issuerDN: string
  notBefore: string
  notAfter: string
  valid: boolean
  serialNumber: string
  publicKeyAlgorithm: string
  publicKey?: string
  /** 证书指纹：DER 编码的 SHA256（小写十六进制）。 */
  sha256?: string
  signatureAlgorithm: string
  version: number
  dnsNames?: string[]
  ipAddresses?: string[]
  emailAddresses?: string[]
  ocspServer?: string[]
  crlDistributionPoints?: string[]
}

/** 跳转链上的一跳（sdk.Redirect）。followed 为 false：页面里识别出的跳转指向其他资产，没有访问。 */
export interface Redirect {
  type: 'http' | 'refresh' | 'javascript'
  status?: number
  from: string
  to: string
  followed: boolean
}

/** 请求测试的结果，描述最终的页面；GET 页面与扫描入口相同，redirects 是跳转链。 */
export interface SendRequestOutput {
  status: number
  statusText: string
  headers: Record<string, string>
  rawHeader: string
  body: string
  bodyIsBase64: boolean
  bodyBytes: number
  latency: number
  iconHash: string
  /** 计算 iconHash 的图标地址，可能在其他主机上。 */
  iconUrl?: string
  title: string
  server: string
  certs: CertSummary[] | null
  finalUrl: string
  redirects?: Redirect[]
  /** 页面里识别出的、指向其他资产而没有跟随的跳转地址。 */
  redirectTo?: string
  requestRaw: string
  /** 最终页面所在连接的 TLS 握手摘要；明文请求省略。 */
  tls?: TLSSummary
  /** 计算 iconHash 的图标：类型、大小、摘要与原始字节（Base64）。 */
  icon?: IconDetail
  /** GET 页面的技术栈（与扫描结果相同），按类别列出。 */
  techStack?: TechCategory[]
  /** GET 页面的备案号。 */
  icp?: string
  /** GET 页面的公安联网备案号。 */
  gongan?: string
  /** 规范化后的 Server 值（sdk.ServerInfo.ServerType）。 */
  serverType?: string
  /** 从 Server 中解析出的版本。 */
  serverVersion?: string
}

export interface TLSSummary {
  version: string
  cipherSuite: string
  alpn?: string
  ja3s?: string
}

export interface IconDetail {
  url: string
  contentType?: string
  bytes: number
  sha256: string
  /** 与 iconHash（response.icon_hash）相同。 */
  mmh3: string
  /** 图标原始字节的 Base64；超过 1 MiB 时为空并置 tooLarge。 */
  dataBase64?: string
  tooLarge?: boolean
  /** 图标与页面不属于同一资产。 */
  crossOrigin?: boolean
}

export interface TechCategory {
  /** sdk.TechStack 的字段名，如 web_servers。 */
  key: string
  names: string[]
}

export interface ValidateYAMLInput {
  content: string
}

/** 规则校验的一处问题（sdk.ValidateRule）。line、column 从 1 开始，无法定位时为 0。 */
export interface Diagnostic {
  code: string
  field?: string
  message: string
  line: number
  column: number
}

export interface ValidateYAMLOutput {
  /** 没有使规则无法加载或无法求值的错误。 */
  valid: boolean
  /** 同时没有标准格式提示，规则可以入库。 */
  standard: boolean
  errors: Diagnostic[]
  /** 不符合指纹标准格式的地方，不影响运行。 */
  warnings: Diagnostic[]
}

export interface RunFingerprintInput {
  yaml: string
  target: string
  proxy?: string
  timeoutSeconds: number
  verifyTls: boolean
}

export type ExchangeKind = 'http' | 'raw' | 'tcp' | 'udp' | 'icon' | 'resource' | 'tls'

/** 运行期间的一次请求与响应。requestRaw 含请求正文（TCP、UDP 与 TLS 探测为发送的数据）；请求正文与响应正文超过 64 KiB 时截断。 */
export interface Exchange {
  sequence: number
  kind: ExchangeKind
  subRule?: string
  method?: string
  url: string
  redirect?: boolean
  statusCode?: number
  latencyMs: number
  cached?: boolean
  error?: string
  requestRaw: string
  responseRaw: string
  bodyBytes: number
  bodyTruncated?: boolean
  requestBodyTruncated?: boolean
  /** 响应正文不是文本时的 Base64 编码（responseRaw 中是十六进制转储）。 */
  responseBodyBase64?: string
  /** 规则求值时 response 中由引擎计算的字段；响应没有用于规则求值时省略。 */
  responseFields?: ResponseFields
}

/** CEL 中 response 变量由引擎计算的字段，键名与 CEL 相同。icon_hash：HTML 页面没有可用的图标时为 "0"，不计算图标的响应为空。 */
export interface ResponseFields {
  icon_hash: string
  tls_version?: string
  cipher_suite?: string
  ja3s?: string
  jarm?: string
}

export interface Evidence {
  expression: string
  field?: string
  matched: boolean
  snippet?: string
  encoding?: string
  truncated?: boolean
  /** 谓词所读字段的实际值（状态码、图标哈希、TLS 信息、单个请求头 / 响应头等），不论是否成立；正文类字段与不存在的头省略。 */
  value?: string
}

export type FailureStage = 'request' | 'expression' | 'non_bool' | 'extract' | 'regex_timeout' | 'panic' | 'budget'

export interface Failure {
  subRule?: string
  stage: FailureStage
  message: string
}

export interface SubRuleRun {
  key: string
  expression: string
  /** null：没有得到布尔结论（请求失败、表达式出错或运行取消）。 */
  result: boolean | null
  evidence?: Evidence[]
  outputs?: Record<string, string>
  failure?: Failure
  /** 使用的交换记录编号。 */
  exchanges: number[]
}

export interface Product {
  id: string
  name: string
  vendor?: string
  category?: string
  identity?: string
  assurance?: string
  tags?: string[]
  aliases?: string[]
  cpe?: string[]
  references?: string[]
  description?: string
}

export interface RunFingerprintOutput {
  ruleId: string
  expression: string
  matched: boolean
  completed: boolean
  product?: Product
  productVersion?: string
  productVersions?: string[]
  versionConflict?: boolean
  subRules: SubRuleRun[]
  failures?: Failure[]
  exchanges: Exchange[]
  exchangesTruncated?: boolean
}

/** CEL 中 request 变量的来源；小写的 headers、content_type、raw_header 与 raw 由 SDK 按扫描的方式生成。 */
export interface CELRequest {
  url: string
  method?: string
  headers?: Record<string, string[]>
  body?: string
}

/**
 * CEL 中 response 变量的来源。status 为 0 表示 TCP / UDP 响应，只使用 raw；header_order 每行响应头一项；
 * encoding 为 base64 时 body 与 raw 是 Base64 编码的二进制内容；latency 单位为毫秒。
 */
export interface CELResponse {
  url?: string
  status?: number
  headers?: Record<string, string[]>
  header_order?: string[]
  body?: string
  raw?: string
  encoding?: 'base64'
  latency?: number
  icon_hash?: string
  tls_version?: string
  cipher_suite?: string
  ja3s?: string
  jarm?: string
}

export interface EvaluateCELInput {
  expression: string
  request?: CELRequest
  response?: CELResponse
  /** set 中定义的变量：字符串、数字、布尔、字符串数组或字符串映射。 */
  variables?: Record<string, unknown>
}

export interface EvaluateCELOutput {
  result: string
  type: string
  evidence?: Evidence[]
}

export interface Service {
  protocol: string
  transport: string
  ports?: number[]
}

/** 规则元数据（sdk.InspectRule，与 sdk.Engine.RuleCatalog 相同）。transport 为 http、tcp、udp 或 mixed。 */
export interface RuleSummary {
  id: string
  name: string
  author?: string
  description?: string
  tags?: string[]
  references?: string[]
  created?: string
  verified: boolean | null
  product?: Product
  services?: Service[]
  metadata?: Record<string, unknown>
  transport: string
  subRules: string[]
  expression: string
  /** 尚需补充或核实的数据项（sdk.MissingMetadata）。 */
  missing?: string[]
}

export interface RuleFile {
  path: string
  relPath: string
  name: string
  sizeBytes: number
  modifiedAt: string
  /** null：规则无法加载，原因见 errors。 */
  rule?: RuleSummary | null
  errors: Diagnostic[]
  warnings: Diagnostic[]
}

export interface LibraryIssue {
  code: 'duplicate-id' | 'product-conflict'
  message: string
  paths: string[]
}

export interface LibraryCatalog {
  root: string
  files: RuleFile[]
  issues: LibraryIssue[]
}

export interface OpenLibraryInput {
  rootDir: string
}

export interface SaveYAMLInput {
  path: string
  content: string
  /** 只创建新文件：同名文件已存在时返回 409，不覆盖。 */
  createOnly?: boolean
}

export interface PathOutput {
  path: string
}

/** GET /healthz：后端状态与当前运行的版本（与主项目共版本）。 */
export interface HealthOutput {
  status: string
  version?: string
}

export interface LoadYAMLOutput {
  path: string
  content: string
}

export interface APIResponse<T = unknown> {
  code: number
  message: string
  data?: T
}
