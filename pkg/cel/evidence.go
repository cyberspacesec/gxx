package cel

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
	"cel.dev/cel-go/parser"
	"github.com/cyberspacesec/gxx/internal/casefold"
	"github.com/cyberspacesec/gxx/utils/proto"
)

const (
	maxTracePredicates = 128
	maxEvidence        = 16
	maxEvidenceSnippet = 256
)

// Evidence 的位置是原始字段的字节区间 [Start, End)。-1 表示没有可定位内容。
// 二进制片段以 base64 保存；SnippetStart 始终使用解码前的字节位置。
type Evidence struct {
	Expression   string `json:"expression"`
	Field        string `json:"field,omitempty"`
	Matched      bool   `json:"matched"`
	Start        int    `json:"start"`
	End          int    `json:"end"`
	SnippetStart int    `json:"snippet_start"`
	Snippet      string `json:"snippet,omitempty"`
	Encoding     string `json:"encoding,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
	// Value 是谓词读取的字段在本次求值时的实际值，不论谓词是否成立：状态码、图标哈希、
	// Content-Type、TLS 信息、延迟、地址各部分、方法与单个请求头 / 响应头。正文类字段
	// （body、raw、raw_header）与响应中没有的头为 nil；超过 256 字节时截断。
	Value *string `json:"value,omitempty"`
}

// 只追踪布尔值，不保存 ref.Val 或响应体。每次求值独占固定大小的追踪区。
type evaluationTrace struct{ values [maxTracePredicates]uint8 }
type evidenceOperation uint8

const (
	evidencePredicate evidenceOperation = iota
	evidenceLiteral
	evidenceAnd
	evidenceOr
	evidenceNot
)

type evidenceNode struct {
	text      string
	field     string
	operation string
	literal   []byte
	regex     *regexp.Regexp
	children  []int
	kind      evidenceOperation
	value     uint8
}
type evidencePlan struct {
	indices   map[int64]int
	nodes     []evidenceNode
	truncated bool
}

func newEvidencePlan(tree *cel.Ast) *evidencePlan {
	p := &evidencePlan{indices: make(map[int64]int)}
	root := tree.NativeRep().Expr()
	ast.PreOrderVisit(root, ast.NewExprVisitor(func(expression ast.Expr) {
		if tree.NativeRep().GetType(expression.ID()) != types.BoolType {
			return
		}
		if len(p.nodes) == maxTracePredicates {
			p.truncated = true
			return
		}
		text, _ := parser.Unparse(expression, tree.NativeRep().SourceInfo())
		p.indices[expression.ID()] = len(p.nodes)
		node := evidenceNode{text: clipEvidenceText(readableBytesLiterals(text), 512)}
		node.field, node.operation, node.literal = predicateParts(expression)
		if expression.Kind() == ast.LiteralKind {
			node.kind, node.value = evidenceLiteral, 1
			if value, ok := expression.AsLiteral().(types.Bool); ok && bool(value) {
				node.value = 2
			}
		}
		if expression.Kind() == ast.CallKind {
			switch expression.AsCall().FunctionName() {
			case operators.LogicalAnd:
				node.kind = evidenceAnd
			case operators.LogicalOr:
				node.kind = evidenceOr
			case operators.LogicalNot:
				node.kind = evidenceNot
			}
		}
		if node.operation == "matches" && node.literal != nil {
			node.regex, _ = regexp.Compile(string(node.literal))
		}
		p.nodes = append(p.nodes, node)
	}))
	// 程序执行只需字段、字面量和逻辑关系，完整 AST 不随证据计划保留。
	ast.PreOrderVisit(root, ast.NewExprVisitor(func(expression ast.Expr) {
		index, found := p.indices[expression.ID()]
		if !found || p.nodes[index].kind < evidenceAnd {
			return
		}
		for _, argument := range expression.AsCall().Args() {
			child, found := p.indices[argument.ID()]
			if !found {
				child = -1
			}
			p.nodes[index].children = append(p.nodes[index].children, child)
		}
	}))
	return p
}

type evidenceStep struct {
	interpreter.InterpretableV2
	index int
}

func (s *evidenceStep) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	value := s.InterpretableV2.Exec(frame)
	if result, ok := value.(types.Bool); ok {
		if state, found := frame.ResolveName(contextVariable); found {
			if current, ok := state.(*evaluationContext); ok && current.trace != nil {
				current.trace.values[s.index] = 1
				if bool(result) {
					current.trace.values[s.index] = 2
				}
			}
		}
	}
	return value
}
func (s *evidenceStep) Eval(activation interpreter.Activation) ref.Val {
	frame, err := interpreter.NewExecutionFrame(activation)
	if err != nil {
		return types.NewErr("%v", err)
	}
	defer frame.Pop()
	return s.Exec(frame)
}
func (p *evidencePlan) decorate(step interpreter.InterpretableV2) (interpreter.InterpretableV2, error) {
	index, tracked := -1, false
	if p != nil {
		index, tracked = p.indices[step.ID()]
	}
	if call, ok := step.(interpreter.InterpretableCall); ok {
		name := call.Function()
		if (name == "__gxx_bcontains" || name == "__gxx_ibcontains") && len(call.Args()) == 3 {
			if !tracked {
				index = -1
			}
			return &responseContainsStep{InterpretableCall: call, index: index, fold: name == "__gxx_ibcontains", field: responseBytesField(call.Args()[1])}, nil
		}
		if name == operators.LogicalAnd || name == operators.LogicalOr || name == operators.LogicalNot {
			return step, nil
		}
	}
	if tracked && p.nodes[index].kind != evidenceLiteral {
		return &evidenceStep{step, index}, nil
	}
	return step, nil
}

// 三参数的响应查找直接执行已完成类型检查的调用，避免每次构造 []ref.Val。
// 参数按原顺序各求值一次，错误与 unknown 的传播遵循 CEL 严格函数语义。
//
// field 非空时第二个参数是 response.body / response.raw / response.raw_header：
// 直接从激活中的 *proto.Response 读取字段，跳过 protobuf 反射与两次装箱。
// 变量不是 *proto.Response（如被推导变量遮蔽）时按原路径求值，结论不变。
type responseContainsStep struct {
	interpreter.InterpretableCall
	index int
	fold  bool
	field responseField
}

type responseField uint8

const (
	responseFieldNone responseField = iota
	responseFieldBody
	responseFieldRaw
	responseFieldRawHeader
)

// responseBytesField 识别形如 response.body 的属性访问；其余表达式返回 responseFieldNone。
func responseBytesField(argument interpreter.InterpretableV2) responseField {
	attribute, ok := argument.(interpreter.InterpretableAttribute)
	if !ok {
		return responseFieldNone
	}
	namespaced, ok := attribute.Attr().(interpreter.NamespacedAttribute)
	if !ok {
		return responseFieldNone
	}
	names, qualifiers := namespaced.CandidateVariableNames(), namespaced.Qualifiers()
	if len(names) != 1 || names[0] != "response" || len(qualifiers) != 1 {
		return responseFieldNone
	}
	constant, ok := qualifiers[0].(interpreter.ConstantQualifier)
	if !ok {
		return responseFieldNone
	}
	switch constant.Value() {
	case types.String("body"):
		return responseFieldBody
	case types.String("raw"):
		return responseFieldRaw
	case types.String("raw_header"):
		return responseFieldRawHeader
	}
	return responseFieldNone
}

func (s *responseContainsStep) responseBytes(frame *interpreter.ExecutionFrame) ([]byte, bool) {
	if s.field == responseFieldNone {
		return nil, false
	}
	value, found := frame.ResolveName("response")
	response, ok := value.(*proto.Response)
	if !found || !ok || response == nil {
		return nil, false
	}
	switch s.field {
	case responseFieldBody:
		return response.Body, true
	case responseFieldRaw:
		return response.Raw, true
	default:
		return response.RawHeader, true
	}
}

func (s *responseContainsStep) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	var values [3]ref.Val
	var unknown *types.Unknown
	data, direct := s.responseBytes(frame)
	for index, argument := range s.Args() {
		if index == 1 && direct {
			continue
		}
		values[index] = argument.Exec(frame)
		if types.IsError(values[index]) {
			return values[index]
		}
		unknown, _ = types.MaybeMergeUnknowns(values[index], unknown)
	}
	if unknown != nil {
		return unknown
	}
	state, ok := values[0].Value().(*evaluationContext)
	if !ok {
		return types.NewErrWithNodeID(s.ID(), "缺少执行上下文")
	}
	value, valueOK := types.Bytes(data), true
	if !direct {
		value, valueOK = values[1].(types.Bytes)
	}
	needle, needleOK := values[2].(types.Bytes)
	if !valueOK || !needleOK {
		return types.NewErrWithNodeID(s.ID(), "响应查找参数必须为 bytes")
	}
	matched := containsResponse(state.ctx, value, needle, s.fold)
	if s.index >= 0 && state.trace != nil {
		state.trace.values[s.index] = 1
		if matched {
			state.trace.values[s.index] = 2
		}
	}
	return types.Bool(matched)
}
func (s *responseContainsStep) Eval(activation interpreter.Activation) ref.Val {
	frame, err := interpreter.NewExecutionFrame(activation)
	if err != nil {
		return types.NewErr("%v", err)
	}
	defer frame.Pop()
	return s.Exec(frame)
}

func (p *evidencePlan) value(index int, trace *evaluationTrace) uint8 {
	if index < 0 || index >= len(p.nodes) {
		return 0
	}
	node := &p.nodes[index]
	switch node.kind {
	case evidenceLiteral:
		return node.value
	case evidenceNot:
		if len(node.children) == 1 {
			if value := p.value(node.children[0], trace); value != 0 {
				return 3 - value
			}
		}
		return 0
	case evidenceAnd, evidenceOr:
		and := node.kind == evidenceAnd
		complete := true
		for _, argument := range node.children {
			value := p.value(argument, trace)
			if and && value == 1 {
				return 1
			}
			if !and && value == 2 {
				return 2
			}
			complete = complete && value != 0
		}
		if complete {
			if and {
				return 2
			}
			return 1
		}
		return 0
	}
	return trace.values[index]
}

func (c *CustomLib) SetEvidenceEnabled(enabled bool) { c.evidenceEnabled = enabled }

// Evidence 必须在相应表达式求值之后、下一次求值之前读取。
// 仅沿实际执行且符合逻辑结果的分支取证，不重新执行 CEL 或其 I/O、随机函数。
func (c *CustomLib) Evidence(variables map[string]any) ([]Evidence, bool) {
	p := c.lastTrace
	if p == nil || !c.evidenceEnabled {
		return nil, false
	}
	var result []Evidence
	truncated := p.truncated
	var visit func(int)
	visit = func(index int) {
		value := p.value(index, &c.trace)
		if value == 0 {
			return
		}
		if len(result) == maxEvidence {
			truncated = true
			return
		}
		matched := value == 2
		node := &p.nodes[index]
		switch node.kind {
		case evidenceAnd, evidenceOr:
			for _, argument := range node.children {
				childValue := p.value(argument, &c.trace)
				if childValue != 0 && (childValue == 2) == matched {
					visit(argument)
				}
			}
			return
		case evidenceNot:
			for _, argument := range node.children {
				visit(argument)
			}
			return
		}
		evidence := Evidence{Expression: node.text, Matched: matched, Start: -1, End: -1, SnippetStart: -1}
		field, operation, literal := node.field, node.operation, node.literal
		evidence.Field = field
		if value, ok := evidenceValue(variables, field); ok {
			value = clipEvidenceText(value, maxEvidenceSnippet)
			evidence.Value = &value
		}
		if data, ok := evidenceField(variables, field); ok {
			start, end := -1, -1
			if matched && literal != nil {
				switch operation {
				case "contains", "bcontains", "__gxx_bcontains", "startsWith", "bstartsWith", operators.Equals:
					start = bytes.Index(data, literal)
					if start >= 0 {
						end = start + len(literal)
					}
				case "icontains", "ibcontains", "__gxx_ibcontains":
					lowered := casefold.Lower(literal)
					start = bytes.Index(lowerResponse(c.requests.ctx, data), lowered)
					if start >= 0 {
						start, end = originalFoldRange(data, start, start+len(lowered))
					}
				case "matches":
					if node.regex != nil {
						if offsets := node.regex.FindIndex(data); offsets != nil {
							start, end = offsets[0], offsets[1]
						}
					}
				case "bmatches", "__gxx_bmatches":
					if re, err := getCachedRegexp2(string(literal), 0); err == nil {
						if match, err := retryTimeout(re.FindRunesMatch, regexResponseRunes(c.requests.ctx, data)); err == nil && match != nil {
							start, end = runeByteOffset(data, match.Index), runeByteOffset(data, match.Index+match.Length)
						}
					}
				}
			}
			if start >= 0 && end >= start {
				setEvidenceSnippet(&evidence, data, start, end)
			}
		}
		result = append(result, evidence)
	}
	visit(0)
	return result, truncated
}

func predicateParts(expression ast.Expr) (string, string, []byte) {
	if expression.Kind() != ast.CallKind {
		return evidencePath(expression), "", nil
	}
	call := expression.AsCall()
	arguments := call.Args()
	if call.IsMemberFunction() {
		arguments = append([]ast.Expr{call.Target()}, arguments...)
	}
	var field string
	var literal []byte
	for _, argument := range arguments {
		if path := evidencePath(argument); strings.HasPrefix(path, "response.") || strings.HasPrefix(path, "request.") {
			field = path
		}
		if argument.Kind() == ast.LiteralKind {
			switch value := argument.AsLiteral().(type) {
			case types.Bytes:
				literal = []byte(value)
			case types.String:
				literal = []byte(value)
			case types.Int:
				literal = []byte(fmt.Sprint(int64(value)))
			}
		}
	}
	return field, call.FunctionName(), literal
}
func evidencePath(expression ast.Expr) string {
	switch expression.Kind() {
	case ast.IdentKind:
		return expression.AsIdent()
	case ast.SelectKind:
		selection := expression.AsSelect()
		if path := evidencePath(selection.Operand()); path != "" {
			return path + "." + selection.FieldName()
		}
	case ast.CallKind:
		call := expression.AsCall()
		if call.FunctionName() == operators.Index && len(call.Args()) == 2 && call.Args()[1].Kind() == ast.LiteralKind {
			if value, ok := call.Args()[1].AsLiteral().(types.String); ok {
				return evidencePath(call.Args()[0]) + "." + string(value)
			}
		}
		if (call.FunctionName() == "string" || call.FunctionName() == "bytes") && len(call.Args()) == 1 {
			return evidencePath(call.Args()[0])
		}
	}
	return ""
}

func evidenceField(variables map[string]any, field string) ([]byte, bool) {
	if response, ok := variables["response"].(*proto.Response); ok && strings.HasPrefix(field, "response.") {
		switch field {
		case "response.body":
			return response.Body, true
		case "response.raw":
			return response.Raw, true
		case "response.raw_header":
			return response.RawHeader, true
		case "response.icon_hash":
			return []byte(response.IconHash), true
		case "response.content_type":
			return []byte(response.ContentType), true
		case "response.status":
			return []byte(fmt.Sprint(response.Status)), true
		}
		if key, ok := strings.CutPrefix(field, "response.headers."); ok {
			value, found := response.Headers[key]
			return []byte(value), found
		}
	}
	if request, ok := variables["request"].(*proto.Request); ok {
		switch field {
		case "request.body":
			return request.Body, true
		case "request.raw":
			return request.Raw, true
		case "request.raw_header":
			return request.RawHeader, true
		case "request.method":
			return []byte(request.Method), true
		}
		if key, ok := strings.CutPrefix(field, "request.headers."); ok {
			value, found := request.Headers[key]
			return []byte(value), found
		}
	}
	return nil, false
}

// evidenceValue 返回标量字段的实际值；正文类字段、未知字段与不存在的头返回 false。
func evidenceValue(variables map[string]any, field string) (string, bool) {
	if response, ok := variables["response"].(*proto.Response); ok && response != nil {
		switch field {
		case "response.status":
			return strconv.Itoa(int(response.Status)), true
		case "response.icon_hash":
			return response.IconHash, true
		case "response.content_type":
			return response.ContentType, true
		case "response.latency":
			return strconv.FormatInt(response.Latency, 10), true
		case "response.tls_version":
			return response.TlsVersion, true
		case "response.cipher_suite":
			return response.CipherSuite, true
		case "response.ja3s":
			return response.Ja3S, true
		case "response.jarm":
			return response.Jarm, true
		}
		if key, ok := strings.CutPrefix(field, "response.headers."); ok {
			value, found := response.Headers[key]
			return value, found
		}
		if part, ok := strings.CutPrefix(field, "response.url."); ok {
			return urlPart(response.Url, part)
		}
	}
	if request, ok := variables["request"].(*proto.Request); ok && request != nil {
		if field == "request.method" {
			return request.Method, true
		}
		if key, ok := strings.CutPrefix(field, "request.headers."); ok {
			value, found := request.Headers[key]
			return value, found
		}
		if part, ok := strings.CutPrefix(field, "request.url."); ok {
			return urlPart(request.Url, part)
		}
	}
	return "", false
}

func urlPart(u *proto.UrlType, part string) (string, bool) {
	if u == nil {
		return "", false
	}
	switch part {
	case "scheme":
		return u.Scheme, true
	case "domain":
		return u.Domain, true
	case "host":
		return u.Host, true
	case "port":
		return u.Port, true
	case "path":
		return u.Path, true
	case "query":
		return u.Query, true
	case "fragment":
		return u.Fragment, true
	}
	return "", false
}

func setEvidenceSnippet(evidence *Evidence, data []byte, start, end int) {
	from := max(0, start-48)
	to := min(len(data), from+maxEvidenceSnippet)
	textFrom, textTo := from, to
	for textFrom < start && !utf8.RuneStart(data[textFrom]) {
		textFrom++
	}
	for textTo > textFrom && textTo < len(data) && !utf8.RuneStart(data[textTo]) {
		textTo--
	}
	if utf8.Valid(data[textFrom:textTo]) {
		from, to = textFrom, textTo
		evidence.Snippet = string(data[from:to])
		evidence.Encoding = "utf-8"
	} else {
		evidence.Snippet = base64.StdEncoding.EncodeToString(data[from:to])
		evidence.Encoding = "base64"
	}
	evidence.Start, evidence.End, evidence.SnippetStart = start, end, from
	evidence.Truncated = end > to
}

// octalBytesLiteral 匹配 CEL 反解析器写出的字节字面量：每个字节都写成三位八进制转义。
var octalBytesLiteral = regexp.MustCompile(`b"((?:\\[0-7]{3})+)"`)

// readableBytesLiterals 把字节字面量还原为易读的写法（b"\156\147" 写成 b"ng"），只改变证据的显示，
// 不改变语义：可打印的 UTF-8 字符原样写出，换行、回车与制表写成 \n、\r、\t，其余字节写成 \xNN。
func readableBytesLiterals(text string) string {
	return octalBytesLiteral.ReplaceAllStringFunc(text, func(literal string) string {
		escaped := literal[2 : len(literal)-1]
		decoded := make([]byte, 0, len(escaped)/4)
		for i := 0; i+4 <= len(escaped); i += 4 {
			value := (escaped[i+1]-'0')<<6 | (escaped[i+2]-'0')<<3 | (escaped[i+3] - '0')
			decoded = append(decoded, value)
		}
		var b strings.Builder
		b.WriteString(`b"`)
		for len(decoded) > 0 {
			r, size := utf8.DecodeRune(decoded)
			switch {
			case r == utf8.RuneError && size <= 1:
				fmt.Fprintf(&b, `\x%02x`, decoded[0])
			case r == '"' || r == '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case r == '\n':
				b.WriteString(`\n`)
			case r == '\r':
				b.WriteString(`\r`)
			case r == '\t':
				b.WriteString(`\t`)
			case unicode.IsPrint(r):
				b.WriteRune(r)
			default:
				for _, c := range decoded[:size] {
					fmt.Fprintf(&b, `\x%02x`, c)
				}
			}
			decoded = decoded[size:]
		}
		b.WriteByte('"')
		return b.String()
	})
}

func clipEvidenceText(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	for limit > 0 && !utf8.RuneStart(value[limit]) {
		limit--
	}
	return strings.Clone(value[:limit])
}
func runeByteOffset(data []byte, runes int) int {
	index := 0
	for runes > 0 && index < len(data) {
		_, size := utf8.DecodeRune(data[index:])
		index += size
		runes--
	}
	return index
}
func originalFoldRange(data []byte, start, end int) (int, int) {
	if bytes.IndexFunc(data[:min(end, len(data))], func(value rune) bool { return value >= utf8.RuneSelf }) < 0 {
		return start, end
	}
	original, folded, from, to := 0, 0, -1, -1
	for original < len(data) {
		value, size := utf8.DecodeRune(data[original:])
		if folded == start {
			from = original
		}
		folded += utf8.RuneLen(unicode.ToLower(value))
		original += size
		if folded == end {
			to = original
			break
		}
	}
	return from, to
}
