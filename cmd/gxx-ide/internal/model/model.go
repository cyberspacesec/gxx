// Package model 定义 GXX IDE HTTP API 的请求与响应数据模型。
//
// 所有字段都带 json 与 swag 标签，便于 swag init 生成准确的 OpenAPI 描述，
// 同时也作为 Vue 前端 TS 类型生成的源头。
package model

// ---- 请求测试 -----------------------------------------------------------

// RequestMode 指定请求构造模式。
type RequestMode string

const (
	// RequestModeURL 使用 URL + 方法 + 头 + body 构造请求。
	RequestModeURL RequestMode = "url"
	// RequestModeRaw 直接发送原始 HTTP 报文。
	RequestModeRaw RequestMode = "raw"
)

// SendRequestInput 是 /api/v1/request/send 的入参。
type SendRequestInput struct {
	Mode            RequestMode       `json:"mode" example:"url" enums:"url,raw"`
	Target          string            `json:"target" example:"https://example.com"`
	Method          string            `json:"method,omitempty" example:"GET"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	Raw             string            `json:"raw,omitempty"`
	UseTLS          bool              `json:"useTls" example:"true"`
	VerifyTLS       bool              `json:"verifyTls" example:"false"`
	FollowRedirects bool              `json:"followRedirects" example:"true"`
	TimeoutSeconds  int               `json:"timeoutSeconds" example:"10"`
	Proxy           string            `json:"proxy,omitempty"`
}

// CertName 证书主体/颁发者详细信息，与 types.CertName 对齐。
type CertName struct {
	CommonName         string   `json:"commonName,omitempty"`
	Organization       []string `json:"organization,omitempty"`
	OrganizationalUnit []string `json:"organizationalUnit,omitempty"`
	Country            []string `json:"country,omitempty"`
	Province           []string `json:"province,omitempty"`
	Locality           []string `json:"locality,omitempty"`
}

// CertSummary TLS 证书信息，基于 GXX 内部 types.CertInfo 提供完整字段。
type CertSummary struct {
	Subject               CertName `json:"subject"`
	SubjectDN             string   `json:"subjectDN"`
	Issuer                CertName `json:"issuer"`
	IssuerDN              string   `json:"issuerDN"`
	NotBefore             string   `json:"notBefore"`
	NotAfter              string   `json:"notAfter"`
	Valid                 bool     `json:"valid"`
	SerialNumber          string   `json:"serialNumber"`
	PublicKeyAlgorithm    string   `json:"publicKeyAlgorithm"`
	PublicKey             string   `json:"publicKey,omitempty"`
	SHA256                string   `json:"sha256,omitempty"` // 证书指纹：DER 编码的 SHA256（sdk.CertInfo.SHA256）
	SignatureAlgorithm    string   `json:"signatureAlgorithm"`
	Version               int      `json:"version"`
	DNSNames              []string `json:"dnsNames,omitempty"`
	IPAddresses           []string `json:"ipAddresses,omitempty"`
	EmailAddresses        []string `json:"emailAddresses,omitempty"`
	OCSPServer            []string `json:"ocspServer,omitempty"`
	CRLDistributionPoints []string `json:"crlDistributionPoints,omitempty"`
}

// Redirect 是跳转链上的一跳（sdk.Redirect）：Type 为 http（30x）、refresh（Refresh 头或 meta）或
// javascript；Followed 为 false 表示页面里识别出的跳转指向其他资产，没有访问。
type Redirect struct {
	Type     string `json:"type" example:"http" enums:"http,refresh,javascript"`
	Status   int32  `json:"status,omitempty"`
	From     string `json:"from"`
	To       string `json:"to"`
	Followed bool   `json:"followed"`
}

// SendRequestOutput 是 SendRequest 的响应，描述最终的页面。GET 页面与扫描入口相同：Redirects 是
// 跳转链，RedirectTo 是指向其他资产而没有跟随的跳转地址。
type SendRequestOutput struct {
	Status       int               `json:"status" example:"200"`
	StatusText   string            `json:"statusText" example:"200 OK"`
	Headers      map[string]string `json:"headers"`
	RawHeader    string            `json:"rawHeader"`
	Body         string            `json:"body"`
	BodyIsBase64 bool              `json:"bodyIsBase64"`
	BodyBytes    int               `json:"bodyBytes"`
	Latency      int64             `json:"latency"`
	IconHash     string            `json:"iconHash"`
	IconURL      string            `json:"iconUrl,omitempty"` // 计算 IconHash 的图标地址，可能在其他主机上
	Title        string            `json:"title"`
	Server       string            `json:"server"`
	Certs        []CertSummary     `json:"certs"`
	FinalURL     string            `json:"finalUrl"`
	Redirects    []Redirect        `json:"redirects,omitempty"`
	RedirectTo   string            `json:"redirectTo,omitempty"`
	RequestRaw   string            `json:"requestRaw"`
	TLS          *TLSSummary       `json:"tls,omitempty"`
	Icon         *IconDetail       `json:"icon,omitempty"`
	TechStack    []TechCategory    `json:"techStack,omitempty"`
	ICP          string            `json:"icp,omitempty"`
	Gongan       string            `json:"gongan,omitempty"`        // GET 页面的公安联网备案号（sdk.HTTPResponse.Gongan）
	ServerType   string            `json:"serverType,omitempty"`    // 规范化后的 Server 值（sdk.ServerInfo.ServerType）
	ServerVer    string            `json:"serverVersion,omitempty"` // 从 Server 中解析出的版本
}

// TLSSummary 是最终页面所在连接的 TLS 握手摘要（sdk.TLSInfo）；明文请求省略。
type TLSSummary struct {
	Version     string `json:"version"`
	CipherSuite string `json:"cipherSuite"`
	ALPN        string `json:"alpn,omitempty"`
	JA3S        string `json:"ja3s,omitempty"`
}

// IconDetail 是计算 iconHash 的图标（sdk.IconEvidence）：MMH3 与 iconHash 相同；DataBase64 是图标原始字节，
// 超过 1 MiB 时为空并置 TooLarge；CrossOrigin 表示图标与页面不属于同一资产。
type IconDetail struct {
	URL         string `json:"url"`
	ContentType string `json:"contentType,omitempty"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	MMH3        string `json:"mmh3"`
	DataBase64  string `json:"dataBase64,omitempty"`
	TooLarge    bool   `json:"tooLarge,omitempty"`
	CrossOrigin bool   `json:"crossOrigin,omitempty"`
}

// TechCategory 是技术栈的一类（sdk.TechStack 的一个字段），Key 为该字段的 JSON 名称。
type TechCategory struct {
	Key   string   `json:"key" example:"web_servers"`
	Names []string `json:"names"`
}

// ---- YAML 校验 ---------------------------------------------------------

// ValidateYAMLInput 是 /api/v1/yaml/validate 的入参。
type ValidateYAMLInput struct {
	Content string `json:"content"`
}

// Diagnostic 是规则校验发现的一处问题，来自 sdk.ValidateRule。Code 的取值见 sdk.Diagnostic；
// Field 是字段路径（如 info.product.category、rules.r0.expression），无法对应到字段时为空；
// Line、Column 从 1 开始，无法定位时为 0。
type Diagnostic struct {
	Code    string `json:"code" example:"invalid-product"`
	Field   string `json:"field,omitempty" example:"info.product.category"`
	Message string `json:"message"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
}

// ValidateYAMLOutput 是 ValidateYAML 的响应。Errors 使规则无法加载或无法正确求值（YAML 结构、
// 缺少子规则或表达式、表达式无法编译）；Warnings 是不符合指纹标准格式的地方（规则标识、名称、
// 产品与服务声明、未知键等），引擎仍可加载，但不能进入内置库。Valid 只看 Errors；Standard
// 表示两者都没有，规则可以入库。
type ValidateYAMLOutput struct {
	Valid    bool         `json:"valid"`
	Standard bool         `json:"standard"`
	Errors   []Diagnostic `json:"errors"`
	Warnings []Diagnostic `json:"warnings"`
}

// ---- 运行指纹 ----------------------------------------------------------

// RunFingerprintInput 是 /api/v1/finger/run 的入参。
type RunFingerprintInput struct {
	YAML           string `json:"yaml"`
	Target         string `json:"target" example:"https://example.com"`
	Proxy          string `json:"proxy,omitempty"`
	TimeoutSeconds int    `json:"timeoutSeconds" example:"10"`
	VerifyTLS      bool   `json:"verifyTls"`
}

// Exchange 是运行期间的一次请求与响应（sdk.Exchange），按完成顺序编号。RequestRaw 含请求正文，
// TCP、UDP 与 TLS 探测为发送的数据；请求正文与响应正文超过 64 KiB 时截断（RequestBodyTruncated、
// BodyTruncated），BodyBytes 是响应正文的完整长度。响应正文不是文本时 ResponseRaw 中是十六进制转储，
// ResponseBodyBase64 是正文的 Base64 编码，供 CEL 调试使用。ResponseFields 是规则求值时 response 中由引擎
// 计算的字段（sdk.ResponseFields），与规则看到的值相同；响应没有用于规则求值时省略。
type Exchange struct {
	Sequence             int             `json:"sequence"`
	Kind                 string          `json:"kind" example:"http" enums:"http,raw,tcp,udp,icon,resource,tls"`
	SubRule              string          `json:"subRule,omitempty"`
	Method               string          `json:"method,omitempty"`
	URL                  string          `json:"url"`
	Redirect             bool            `json:"redirect,omitempty"`
	StatusCode           int             `json:"statusCode,omitempty"`
	LatencyMs            int64           `json:"latencyMs"`
	Cached               bool            `json:"cached,omitempty"`
	Error                string          `json:"error,omitempty"`
	RequestRaw           string          `json:"requestRaw"`
	ResponseRaw          string          `json:"responseRaw"`
	BodyBytes            int64           `json:"bodyBytes"`
	BodyTruncated        bool            `json:"bodyTruncated,omitempty"`
	RequestBodyTruncated bool            `json:"requestBodyTruncated,omitempty"`
	ResponseBodyBase64   string          `json:"responseBodyBase64,omitempty"`
	ResponseFields       *ResponseFields `json:"responseFields,omitempty"`
}

// ResponseFields 是 CEL 中 response 变量由引擎计算的字段，键名与 CEL 相同：icon_hash 在 HTML 页面
// 没有可用的图标时为 "0"，不计算图标的响应为空。
type ResponseFields struct {
	IconHash    string `json:"icon_hash"`
	TLSVersion  string `json:"tls_version,omitempty"`
	CipherSuite string `json:"cipher_suite,omitempty"`
	JA3S        string `json:"ja3s,omitempty"`
	JARM        string `json:"jarm,omitempty"`
}

// Evidence 是表达式中一个谓词的匹配证据（sdk.MatchEvidence），Snippet 是命中位置附近的片段；Value 是谓词所读
// 字段的实际值（状态码、图标哈希、TLS 信息、单个请求头 / 响应头等），不论是否成立，正文类字段与不存在的头省略。
type Evidence struct {
	Expression string  `json:"expression"`
	Field      string  `json:"field,omitempty"`
	Matched    bool    `json:"matched"`
	Snippet    string  `json:"snippet,omitempty"`
	Encoding   string  `json:"encoding,omitempty"`
	Truncated  bool    `json:"truncated,omitempty"`
	Value      *string `json:"value,omitempty"`
}

// Failure 是一处使结论不完整的原因（sdk.EvaluationFailure）。Stage 取值：request、expression、
// non_bool、extract、regex_timeout、panic、budget。
type Failure struct {
	SubRule string `json:"subRule,omitempty"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// SubRuleRun 是单条子规则在决定结果的那次评估中的中间结果（sdk.SubRuleDebug）。Result 为
// null 表示没有得到布尔结论；Exchanges 是它使用的交换记录编号。
type SubRuleRun struct {
	Key        string            `json:"key"`
	Expression string            `json:"expression"`
	Result     *bool             `json:"result"`
	Evidence   []Evidence        `json:"evidence,omitempty"`
	Outputs    map[string]string `json:"outputs,omitempty"`
	Failure    *Failure          `json:"failure,omitempty"`
	Exchanges  []int             `json:"exchanges"`
}

// Product 是规则声明的产品（sdk.ProductInfo）。
type Product struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Vendor      string   `json:"vendor,omitempty"`
	Category    string   `json:"category,omitempty"`
	Identity    string   `json:"identity,omitempty"`
	Assurance   string   `json:"assurance,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	CPE         []string `json:"cpe,omitempty"`
	References  []string `json:"references,omitempty"`
	Description string   `json:"description,omitempty"`
}

// RunFingerprintOutput 是 RunFingerprint 的响应，由 sdk.Engine.DebugRule 得出，与扫描的结论一致。
// Completed 表示每条子规则都取得了响应并正常求值；ProductVersion 来自命中子规则的
// output.product_version，不同子规则提取出不同版本时 VersionConflict 为 true、版本列在 ProductVersions。
// Exchanges 是本次运行的全部交换记录（入口跳转链、子规则请求、图标与附属资源等）。
type RunFingerprintOutput struct {
	RuleID             string       `json:"ruleId"`
	Expression         string       `json:"expression"`
	Matched            bool         `json:"matched"`
	Completed          bool         `json:"completed"`
	Product            *Product     `json:"product,omitempty"`
	ProductVersion     string       `json:"productVersion,omitempty"`
	ProductVersions    []string     `json:"productVersions,omitempty"`
	VersionConflict    bool         `json:"versionConflict,omitempty"`
	SubRules           []SubRuleRun `json:"subRules"`
	Failures           []Failure    `json:"failures,omitempty"`
	Exchanges          []Exchange   `json:"exchanges"`
	ExchangesTruncated bool         `json:"exchangesTruncated,omitempty"`
}

// ---- CEL 调试 ----------------------------------------------------------

// EvaluateCELInput 是 /api/v1/cel/evaluate 的入参：在给定的请求、响应与变量上求值表达式（sdk.EvaluateExpression）。
// request、response 的派生字段（键为小写的 headers、content_type、raw_header、raw）由 SDK 按扫描的方式生成。
// Variables 是 set 中定义的变量，取值为字符串、数字、布尔、字符串数组或字符串映射。
type EvaluateCELInput struct {
	Expression string         `json:"expression" example:"response.status == 200"`
	Request    *CELRequest    `json:"request,omitempty"`
	Response   *CELResponse   `json:"response,omitempty"`
	Variables  map[string]any `json:"variables,omitempty"`
}

// CELRequest 是 CEL 中 request 变量的来源。
type CELRequest struct {
	URL     string              `json:"url"`
	Method  string              `json:"method,omitempty" example:"GET"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    string              `json:"body,omitempty"`
}

// CELResponse 是 CEL 中 response 变量的来源。Status 为 0 表示 TCP / UDP 响应，只使用 Raw 与 TLS 字段；
// HeaderOrder 是响应头按服务器发送的顺序，每行一项（同名的多行重复出现），决定 raw_header 的行序；
// Encoding 为 base64 时 Body 与 Raw 是 Base64 编码的二进制内容；Latency 单位为毫秒。
type CELResponse struct {
	URL         string              `json:"url,omitempty"`
	Status      int                 `json:"status,omitempty" example:"200"`
	Headers     map[string][]string `json:"headers,omitempty"`
	HeaderOrder []string            `json:"header_order,omitempty"`
	Body        string              `json:"body,omitempty"`
	Raw         string              `json:"raw,omitempty"`
	Encoding    string              `json:"encoding,omitempty" enums:"base64"`
	Latency     int64               `json:"latency,omitempty"`
	IconHash    string              `json:"icon_hash,omitempty"`
	TLSVersion  string              `json:"tls_version,omitempty"`
	CipherSuite string              `json:"cipher_suite,omitempty"`
	JA3S        string              `json:"ja3s,omitempty"`
	JARM        string              `json:"jarm,omitempty"`
}

// EvaluateCELOutput 是 EvaluateCEL 的响应。Result 是值的文本形式：字符串与文本字节原样，二进制字节为
// 十六进制转储，其他值为 JSON；Evidence 是实际求值分支中各谓词的匹配证据。
type EvaluateCELOutput struct {
	Result   string     `json:"result"`
	Type     string     `json:"type"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// ---- 指纹库 -----------------------------------------------------------

// Service 是 TCP/UDP 规则声明识别的服务（sdk.Service）。
type Service struct {
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Ports     []int  `json:"ports,omitempty"`
}

// RuleSummary 是一条规则的元数据，来自 sdk.InspectRule（与 sdk.Engine.RuleCatalog 相同）。Transport 为 http、tcp、udp，
// 子规则类型不同时为 mixed；Missing 是尚需补充或核实的数据项（sdk.MissingMetadata 的取值）。
type RuleSummary struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Author      string         `json:"author,omitempty"`
	Description string         `json:"description,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	References  []string       `json:"references,omitempty"`
	Created     string         `json:"created,omitempty"`
	Verified    *bool          `json:"verified"`
	Product     *Product       `json:"product,omitempty"`
	Services    []Service      `json:"services,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	Transport   string         `json:"transport"`
	SubRules    []string       `json:"subRules"`
	Expression  string         `json:"expression"`
	Missing     []string       `json:"missing,omitempty"`
}

// RuleFile 是指纹库中的一个 YAML 文件。Rule 为 null 表示规则无法加载，原因见 Errors。
// Errors 与 Warnings 的含义同 ValidateYAMLOutput。
type RuleFile struct {
	Path       string       `json:"path"`
	RelPath    string       `json:"relPath"`
	Name       string       `json:"name"`
	SizeBytes  int64        `json:"sizeBytes"`
	ModifiedAt string       `json:"modifiedAt"`
	Rule       *RuleSummary `json:"rule,omitempty"`
	Errors     []Diagnostic `json:"errors"`
	Warnings   []Diagnostic `json:"warnings"`
}

// LibraryIssue 是跨文件的问题：duplicate-id 表示多个文件使用同一规则标识；product-conflict
// 表示同一产品标识在多条规则中的声明不一致，引擎整体加载该目录时会拒绝。
type LibraryIssue struct {
	Code    string   `json:"code" enums:"duplicate-id,product-conflict"`
	Message string   `json:"message"`
	Paths   []string `json:"paths"`
}

// LibraryCatalog 是 /api/v1/library/list 的响应：目录下全部 .yaml / .yml 文件及其规则元数据。
type LibraryCatalog struct {
	Root   string         `json:"root"`
	Files  []RuleFile     `json:"files"`
	Issues []LibraryIssue `json:"issues"`
}

// ListLibraryInput 是 /api/v1/library/list 的入参。
type ListLibraryInput struct {
	RootDir string `form:"rootDir"`
}

// OpenLibraryInput 是 /api/v1/library/open 的入参。
type OpenLibraryInput struct {
	RootDir string `json:"rootDir"`
}

// SaveYAMLInput 是 /api/v1/library/save 的入参。
type SaveYAMLInput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	// CreateOnly 为 true 时只创建新文件：同名文件已存在（含大小写不同的同名文件）时返回 409，不覆盖。
	CreateOnly bool `json:"createOnly,omitempty"`
}

// PathOutput 是只返回文件或目录路径的响应。
type PathOutput struct {
	Path string `json:"path"`
}

// LoadYAMLOutput 是 /api/v1/library/load 的响应。
type LoadYAMLOutput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}
