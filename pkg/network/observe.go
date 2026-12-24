package network

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cyberspacesec/gxx/utils/proto"
)

// Exchange 是一次请求与响应的记录。Cached 为 true 表示规则复用了本次扫描中已取得的
// 响应，没有发出新请求；此时请求与响应的内容与原始记录相同。
//
// Proto 与 Status 是响应状态行中的协议版本（如 HTTP/1.1）与状态码、原因短语（如 200 OK），与
// http.Response 的同名字段相同；没有得到 HTTP 响应时为空。
//
// ResponseHead 是服务器发送的状态行与响应头原文：行间为 CRLF，不含结尾空行，不转换编码，保留顺序、
// 大小写与重复的行。ResponseHeader 与 http.Response.Header 相同，不含 net/http 处理后移走的行（如
// Transfer-Encoding，以及自动解压时的 Content-Encoding 与 Content-Length），需要完整原文时用
// ResponseHead。超过 MaxHeader 时只保留前面完整的行；无法记录时为空。
//
// RequestHeaderOrder 是 Raw 请求实际发送请求头的顺序，每行一项；其他请求为空（net/http 按名称排序发送）。
//
// RequestBody 是请求正文的前 MaxBody 字节：HTTP 请求取自 http.Request.GetBody，原始报文
// 是规则中的请求体，TCP、UDP 与 TLS 探测是写入连接的数据。RequestBodyTruncated 为 true
// 表示请求正文长于 RequestBody，或请求没有 GetBody、无法在不消耗正文的情况下复制。
//
// BodyBytes 与 BodySHA256 覆盖引擎实际读取的全部响应正文（经 net/http 的分块与压缩解码），
// ResponseBody 是其中前 MaxBody 字节；BodyTruncated 为 true 表示 ResponseBody 短于
// BodyBytes，或正文达到引擎的读取上限、没有读到结尾。
//
// Latency 是从发出请求到正文关闭（或出错）的耗时，Cached 记录为 0。
//
// ResponseFields 是规则求值时 response 中由引擎计算、报文里没有的字段（图标哈希、TLS 信息与
// JARM），与规则看到的值相同。规则请求的记录与 Cached 记录都带有它；入口跳转链各页的原始记录
// 在构造规则响应之前生成，为 nil，规则使用这些页面时另有 Cached 记录。
//
// 记录中的切片与映射只读，多个记录可能共用同一份数据；回调需要保留时自行复制。
//
// JSON 中 Certificates 写作各证书 DER 编码的 base64 数组（certificates），Err 写作错误文本
// （error），Latency 是纳秒数；从 JSON 还原时 Err 是带同样文本的普通错误。
type Exchange struct {
	Sequence             int                 `json:"sequence"`
	Kind                 RequestKind         `json:"kind"`
	RuleID               string              `json:"rule_id,omitempty"`
	SubRule              string              `json:"sub_rule,omitempty"`
	Method               string              `json:"method,omitempty"`
	URL                  string              `json:"url"`
	Redirect             bool                `json:"redirect,omitempty"`
	StatusCode           int                 `json:"status_code"`
	Proto                string              `json:"proto,omitempty"`
	Status               string              `json:"status,omitempty"`
	RequestHeader        http.Header         `json:"request_header,omitempty"`
	RequestHeaderOrder   []string            `json:"request_header_order,omitempty"`
	RequestBody          []byte              `json:"request_body,omitempty"`
	RequestBodyTruncated bool                `json:"request_body_truncated,omitempty"`
	ResponseHeader       http.Header         `json:"response_header,omitempty"`
	ResponseHeaderOrder  []string            `json:"response_header_order,omitempty"`
	ResponseHead         string              `json:"response_head,omitempty"`
	ResponseBody         []byte              `json:"response_body,omitempty"`
	BodyTruncated        bool                `json:"body_truncated,omitempty"`
	BodyBytes            int64               `json:"body_bytes"`
	BodySHA256           string              `json:"body_sha256,omitempty"`
	Certificates         []*x509.Certificate `json:"-"`
	Latency              time.Duration       `json:"latency"`
	Cached               bool                `json:"cached,omitempty"`
	Err                  error               `json:"-"`
	ResponseFields       *ResponseFields     `json:"response_fields,omitempty"`
}

// exchangeJSON 是 Exchange 中没有直接 JSON 形式的字段。
type exchangeJSON struct {
	CertificatesDER [][]byte `json:"certificates,omitempty"`
	ErrorText       string   `json:"error,omitempty"`
}

// MarshalJSON 把 Certificates 写作 DER 编码，Err 写作错误文本。
func (ex Exchange) MarshalJSON() ([]byte, error) {
	type plain Exchange
	out := struct {
		plain
		exchangeJSON
	}{plain: plain(ex)}
	for _, cert := range ex.Certificates {
		if cert != nil {
			out.CertificatesDER = append(out.CertificatesDER, cert.Raw)
		}
	}
	if ex.Err != nil {
		out.ErrorText = ex.Err.Error()
	}
	return json.Marshal(out)
}

// UnmarshalJSON 还原 MarshalJSON 的结果：证书按 DER 解析，错误文本还原为普通错误。
func (ex *Exchange) UnmarshalJSON(data []byte) error {
	type plain Exchange
	var in struct {
		plain
		exchangeJSON
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	*ex = Exchange(in.plain)
	for i, der := range in.CertificatesDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("exchange certificate %d: %w", i, err)
		}
		ex.Certificates = append(ex.Certificates, cert)
	}
	if in.ErrorText != "" {
		ex.Err = errors.New(in.ErrorText)
	}
	return nil
}

// ResponseFields 是 CEL 中 response 变量由引擎计算的字段，含义见规则格式说明：IconHash 是
// response.icon_hash（HTML 页面没有可用的图标时为 "0"，不计算图标的响应为空），其余是
// response.tls_version、response.cipher_suite、response.ja3s 与 response.jarm。
type ResponseFields struct {
	IconHash    string `json:"icon_hash"`
	TLSVersion  string `json:"tls_version,omitempty"`
	CipherSuite string `json:"cipher_suite,omitempty"`
	JA3S        string `json:"ja3s,omitempty"`
	JARM        string `json:"jarm,omitempty"`
}

// responseFields 取规则响应对象 value 中由引擎计算的字段；value 不是规则响应时为 nil。
func responseFields(value any) *ResponseFields {
	resp, ok := value.(*proto.Response)
	if !ok || resp == nil {
		return nil
	}
	return &ResponseFields{IconHash: resp.IconHash, TLSVersion: resp.TlsVersion, CipherSuite: resp.CipherSuite, JA3S: resp.Ja3S, JARM: resp.Jarm}
}

// ExchangeLimits 限制交换记录的大小与数量。零值字段取默认值；MaxBody、MaxHeader
// 为负数时不复制正文或请求头与响应头（BodyBytes 与 BodySHA256 照常计算）。
type ExchangeLimits struct {
	MaxBody      int // 每条记录复制的请求正文与响应正文各自的字节上限，默认 64 KiB
	MaxHeader    int // 每条记录复制的请求头与响应头各自的字节上限，默认 64 KiB
	MaxExchanges int // 一次扫描最多回调的记录数，默认 10000
}

const (
	defaultExchangeBody  = 64 << 10
	defaultExchangeHead  = 64 << 10
	defaultExchangeCount = 10000
	maxExchangeError     = 512
)

// Recorder 收集一次扫描的交换记录，按完成顺序编号并串行回调。
type Recorder struct {
	observe func(Exchange)
	limits  ExchangeLimits

	mu      sync.Mutex
	seq     int
	pending map[*http.Response]*observedBody
	bound   map[any]*observedBody
	// dropped 是达到上限后没有记录的交换所属的规则与子规则。
	dropped map[[2]string]bool
}

// NewRecorder 创建一次扫描的记录器；observe 在发出请求的协程中串行调用，应尽快返回。
func NewRecorder(observe func(Exchange), limits ExchangeLimits) *Recorder {
	if limits.MaxBody == 0 {
		limits.MaxBody = defaultExchangeBody
	}
	if limits.MaxHeader == 0 {
		limits.MaxHeader = defaultExchangeHead
	}
	if limits.MaxExchanges <= 0 {
		limits.MaxExchanges = defaultExchangeCount
	}
	return &Recorder{observe: observe, limits: limits}
}

type recorderKey struct{}

// WithRecorder 让 ctx 下的请求向 rec 报告交换记录。
func WithRecorder(ctx context.Context, rec *Recorder) context.Context {
	if rec == nil {
		return ctx
	}
	return context.WithValue(ctx, recorderKey{}, rec)
}

// RecorderFrom 返回 ctx 中的记录器；没有时为 nil。
func RecorderFrom(ctx context.Context) *Recorder {
	if ctx == nil {
		return nil
	}
	rec, _ := ctx.Value(recorderKey{}).(*Recorder)
	return rec
}

// full 报告是否已达到记录上限；调用方持有 mu。
func (r *Recorder) full() bool { return r.seq >= r.limits.MaxExchanges }

// Skip 报告是否已达到记录上限，达到后不再采集新的记录；返回 true 时记下 ctx 中请求所属的
// 规则与子规则（见 Dropped）。
func (r *Recorder) Skip(ctx context.Context) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full() {
		return false
	}
	info := RequestInfoFrom(ctx)
	r.drop(info.RuleID, info.SubRule)
	return true
}

// drop 记下一条因达到上限而没有记录的交换；调用方持有 mu。
func (r *Recorder) drop(ruleID, subRule string) {
	if r.dropped == nil {
		r.dropped = make(map[[2]string]bool)
	}
	r.dropped[[2]string{ruleID, subRule}] = true
}

// Dropped 报告规则 ruleID 的子规则 subRule 是否有交换因达到上限没有记录。
func (r *Recorder) Dropped(ruleID, subRule string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped[[2]string{ruleID, subRule}]
}

// emit 编号并回调；达到上限后丢弃，记下所属的规则与子规则。
func (r *Recorder) emit(ex Exchange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.full() {
		r.drop(ex.RuleID, ex.SubRule)
		return
	}
	r.seq++
	ex.Sequence = r.seq
	if r.observe != nil {
		r.observe(ex)
	}
}

// copyHeader 复制请求头或响应头，总字节数不超过 MaxHeader。
func (r *Recorder) copyHeader(header http.Header) http.Header {
	if r.limits.MaxHeader < 0 || header == nil {
		return nil
	}
	out := make(http.Header, len(header))
	budget := r.limits.MaxHeader
	for key, values := range header {
		for _, value := range values {
			size := len(key) + len(value)
			if size > budget {
				return out
			}
			budget -= size
			out[key] = append(out[key], value)
		}
	}
	return out
}

// clipHead 把响应头原文限制在 MaxHeader 字节内，只保留完整的行：结尾恰好在上限处的行也保留。
// 截断后的原文与名称不再引用整块原文，后者最长 1 MiB，而记录可能长期保留。
func (r *Recorder) clipHead(head string, names []string) (string, []string) {
	if len(head) <= r.limits.MaxHeader {
		return head, names
	}
	owned := slices.Clone(names)
	for i, name := range owned {
		owned[i] = strings.Clone(name)
	}
	if r.limits.MaxHeader < 0 {
		return "", owned
	}
	limit := min(r.limits.MaxHeader+len("\r\n"), len(head))
	return strings.Clone(head[:max(strings.LastIndex(head[:limit], "\r\n"), 0)]), owned
}

// boundedError 截断错误文本，不把任意长度的远端内容写进记录。
func boundedError(err error) error {
	if err == nil {
		return nil
	}
	if text := err.Error(); len(text) > maxExchangeError {
		return &truncatedError{text: truncateText(text, maxExchangeError), err: err}
	}
	return err
}

type truncatedError struct {
	text string
	err  error
}

func (e *truncatedError) Error() string { return e.text }
func (e *truncatedError) Unwrap() error { return e.err }

// truncateText 在 UTF-8 字符边界处截断。
func truncateText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	end := limit
	for end > 0 && text[end]&0xC0 == 0x80 {
		end--
	}
	return text[:end] + "…"
}

// requestExchange 由请求生成记录的公共字段。
func (r *Recorder) requestExchange(ctx context.Context, kind RequestKind, req *http.Request, redirect bool) Exchange {
	info := RequestInfoFrom(ctx)
	ex := Exchange{Kind: kind, RuleID: info.RuleID, SubRule: info.SubRule, Method: req.Method, URL: req.URL.String(), Redirect: redirect || info.Redirect, RequestHeader: r.copyHeader(req.Header)}
	ex.RequestBody, ex.RequestBodyTruncated = r.requestBody(req)
	return ex
}

// requestBody 复制请求正文的前 MaxBody 字节。GetBody 返回独立的读取器，不消耗发送用的正文；
// 没有 GetBody 的请求不复制，记为截断。
func (r *Recorder) requestBody(req *http.Request) ([]byte, bool) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, false
	}
	if r.limits.MaxBody < 0 || req.GetBody == nil {
		return nil, true
	}
	reader, err := req.GetBody()
	if err != nil {
		return nil, true
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(r.limits.MaxBody)+1))
	if len(data) > r.limits.MaxBody {
		return data[:r.limits.MaxBody:r.limits.MaxBody], true
	}
	if len(data) == 0 {
		data = nil
	}
	return data, err != nil
}

// failed 记录没有得到响应的请求。
func (r *Recorder) failed(ex Exchange, start time.Time, err error) {
	ex.Latency, ex.Err = time.Since(start), boundedError(err)
	r.emit(ex)
}

// observe 包装响应正文：边读边计算摘要并保留前 MaxBody 字节，关闭时回调。
func (r *Recorder) observeResponse(ex Exchange, resp *http.Response, details *responseDetails, start time.Time) {
	ex.StatusCode = resp.StatusCode
	ex.Proto, ex.Status = resp.Proto, truncateText(resp.Status, maxExchangeError)
	ex.ResponseHeader = r.copyHeader(resp.Header)
	ex.ResponseHead, ex.ResponseHeaderOrder = r.clipHead(details.head, details.headerOrder)
	if resp.TLS != nil {
		ex.Certificates = resp.TLS.PeerCertificates
	}
	body := &observedBody{ReadCloser: resp.Body, owner: r, exchange: ex, start: start, hash: sha256.New()}
	resp.Body = body
	r.mu.Lock()
	if r.pending == nil {
		r.pending = make(map[*http.Response]*observedBody)
	}
	r.pending[resp] = body
	r.mu.Unlock()
}

// Bind 把由 resp 构造的响应对象 value 与其记录关联，规则复用该对象时据此生成缓存记录。
func (r *Recorder) Bind(resp *http.Response, value any) {
	if r == nil || resp == nil || value == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	body, ok := r.pending[resp]
	if !ok {
		return
	}
	if r.bound == nil {
		r.bound = make(map[any]*observedBody)
	}
	r.bound[value] = body
	body.value = value
}

// Cached 报告规则复用了响应对象 value。kind、规则与子规则取自 ctx 的请求标注。
func (r *Recorder) Cached(ctx context.Context, value any, fallback Exchange) {
	if r == nil {
		return
	}
	info := RequestInfoFrom(ctx)
	r.mu.Lock()
	body := r.bound[value]
	var ex Exchange
	if body != nil && body.final != nil {
		ex = *body.final
	} else {
		ex = fallback
	}
	r.mu.Unlock()
	ex.Kind, ex.RuleID, ex.SubRule = info.Kind, info.RuleID, info.SubRule
	if ex.Kind == "" {
		ex.Kind = RequestHTTP
	}
	ex.Cached, ex.Redirect, ex.Latency, ex.Err = true, false, 0, nil
	ex.ResponseFields = responseFields(value)
	r.emit(ex)
}

// Data 记录 TCP、UDP 与 TLS 探测这类没有 HTTP 语义的交换：request 是要写入连接的数据，
// response 是读到的数据（没有读到时为 nil）。
func (r *Recorder) Data(ex Exchange, request, response []byte, start time.Time, err error) {
	if r == nil {
		return
	}
	ex.Latency, ex.Err = time.Since(start), boundedError(err)
	if len(request) > 0 {
		ex.RequestBody, ex.RequestBodyTruncated = r.clip(request)
	}
	if response != nil {
		sum := sha256.Sum256(response)
		ex.BodyBytes, ex.BodySHA256 = int64(len(response)), hex.EncodeToString(sum[:])
		ex.ResponseBody, ex.BodyTruncated = r.clip(response)
	}
	r.emit(ex)
}

func (r *Recorder) clip(data []byte) ([]byte, bool) {
	if r.limits.MaxBody < 0 {
		return nil, len(data) > 0
	}
	if len(data) > r.limits.MaxBody {
		return append([]byte(nil), data[:r.limits.MaxBody]...), true
	}
	return append([]byte(nil), data...), false
}

// observedBody 在调用方读取正文时计算摘要，关闭时生成最终记录。
type observedBody struct {
	io.ReadCloser
	owner    *Recorder
	exchange Exchange
	start    time.Time
	hash     hash.Hash
	read     int64
	kept     []byte
	eof      bool
	once     sync.Once
	final    *Exchange // 由 owner.mu 保护
	value    any       // 由本响应构造的规则响应对象（Bind），由 owner.mu 保护
}

func (b *observedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.hash.Write(p[:n])
		b.read += int64(n)
		if limit := b.owner.limits.MaxBody; limit > 0 && len(b.kept) < limit {
			b.kept = append(b.kept, p[:min(n, limit-len(b.kept))]...)
		}
	}
	if err == io.EOF {
		b.eof = true
	}
	return n, err
}

func (b *observedBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() {
		ex := b.exchange
		ex.Latency = time.Since(b.start)
		ex.BodyBytes = b.read
		ex.BodySHA256 = hex.EncodeToString(b.hash.Sum(nil))
		ex.ResponseBody = b.kept
		ex.BodyTruncated = !b.eof || int64(len(b.kept)) < b.read
		b.kept = nil
		b.owner.mu.Lock()
		ex.ResponseFields = responseFields(b.value)
		b.final = &ex
		b.owner.mu.Unlock()
		b.owner.emit(ex)
	})
	return err
}
