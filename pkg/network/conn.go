package network

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"sync"
)

// 响应头块的记录上限，超出部分不再记录。net/http 的 Transport 默认允许 10 MiB 的响应头，超过
// maxHeaderBlockBytes 的响应仍能读取，只是原文只留前面完整的行。
const (
	maxHeaderNames      = 256
	maxHeaderNameBytes  = 256
	maxHeaderBlockBytes = 1 << 20
	maxIdleHeadBytes    = 16 << 10
)

// maxOpeningBytes 是每个连接保留的首段数据长度，足够区分服务横幅与 HTTP 状态行。
const maxOpeningBytes = 32

// trackedConn 包装 Transport 使用的连接（HTTPS 时位于 TLS 之上），记录每个响应的
// 状态行与响应头原文，TLS 连接另外保存握手摘要。只观察 Transport 本来就会读写的字节。
type trackedConn struct {
	net.Conn
	tls *connTLS

	mu      sync.Mutex
	sniffer headerSniffer
	opening [maxOpeningBytes]byte
	opened  int
}

type connTLS struct {
	state tls.ConnectionState
	info  TLSInfo
}

func newTrackedConn(conn net.Conn, secure *tls.Conn, recorder *helloRecorder) *trackedConn {
	tracked := &trackedConn{Conn: conn}
	if secure != nil {
		state := secure.ConnectionState()
		var hello ServerHello
		var found bool
		if recorder != nil {
			hello, found = recorder.serverHello()
		}
		tracked.tls = &connTLS{state: state, info: tlsSummary(&state, hello, found)}
	}
	return tracked
}

// expectResponse 标记一个新请求，在 Transport 把连接交给请求时调用：其后读到的首个最终响应头块属于
// 该请求。不以写入为准：服务器可能在请求正文发完之前就回应，之后的写入仍属于同一个请求。
func (c *trackedConn) expectResponse() {
	c.mu.Lock()
	c.sniffer.begin()
	c.mu.Unlock()
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.opened < maxOpeningBytes {
			c.opened += copy(c.opening[c.opened:], p[:n])
		}
		c.sniffer.feed(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

// openingBytes 返回对方在该连接上最先发来的数据，最多 maxOpeningBytes 字节。
func (c *trackedConn) openingBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.opening[:c.opened])
}

// takeHead 返回最近一个已读完的最终响应头块（状态行与各响应头，行间为 CRLF，不含结尾空行）与其中
// 响应头的名称顺序，并清除记录；没有记录时返回空串与 nil。
// HTTP/1.x 同一连接上一次只有一个请求在途，RoundTrip 返回时该块属于本次请求。
func (c *trackedConn) takeHead() (string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	head := c.sniffer.take()
	if head == "" {
		return "", nil
	}
	return head, headerNames(head)
}

// headerSniffer 从连接读到的字节中取出 HTTP/1.x 响应头块，原样保留状态行与响应头。1xx 中间响应跳过，
// interim 为 true 时不跳过。
type headerSniffer struct {
	interim bool
	active  bool
	done    bool
	head    []byte // 已读完的行以 CRLF 分隔，末尾是未读完的一行
	line    int    // 未读完的一行在 head 中的起点
	bytes   int
}

// begin 清除已有的记录，从下一个字节开始记录新的响应头块。
func (s *headerSniffer) begin() {
	*s = headerSniffer{interim: s.interim, active: true, head: s.head[:0]}
}

// take 返回已读完的响应头块并清除记录；没有读完时返回空串。
func (s *headerSniffer) take() string {
	if !s.done {
		return ""
	}
	head := string(s.head)
	s.done, s.head = false, s.head[:0]
	// 空闲连接不长期占用异常大的缓冲区。
	if cap(s.head) > maxIdleHeadBytes {
		s.head = nil
	}
	return head
}

func (s *headerSniffer) feed(data []byte) {
	for s.active && len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		chunk := data
		if end >= 0 {
			chunk, data = data[:end], data[end+1:]
			s.bytes++
		} else {
			data = nil
		}
		s.bytes += len(chunk)
		s.head = append(s.head, chunk...)
		// 状态行：不是 HTTP 报文时不再解析，也不继续保留数据。
		if s.line == 0 && !statusLinePrefix(s.head) {
			s.active, s.head = false, s.head[:0]
			return
		}
		if end >= 0 {
			s.endLine()
		}
		if s.active && s.bytes > maxHeaderBlockBytes {
			s.finish()
		}
	}
}

// statusLinePrefix 判断已读到的开头部分是否仍可能是 HTTP 状态行。
func statusLinePrefix(line []byte) bool {
	const prefix = "HTTP/"
	n := min(len(line), len(prefix))
	return string(line[:n]) == prefix[:n]
}

func (s *headerSniffer) endLine() {
	s.head = bytes.TrimSuffix(s.head, []byte("\r"))
	if s.line == 0 && len(s.head) < len("HTTP/") {
		s.active, s.head = false, s.head[:0]
		return
	}
	if len(s.head) > s.line {
		s.head = append(s.head, '\r', '\n')
		s.line = len(s.head)
		return
	}
	// 空行：1xx 是中间响应，其后才是最终响应。
	if space := bytes.IndexByte(s.head, ' '); !s.interim && space >= 0 && len(s.head) > space+1 && s.head[space+1] == '1' {
		s.head, s.line = s.head[:0], 0
		return
	}
	s.finish()
}

// finish 结束当前块，去掉未读完的一行与末尾的换行。
func (s *headerSniffer) finish() {
	s.head = bytes.TrimSuffix(s.head[:s.line], []byte("\r\n"))
	s.active, s.done, s.line = false, true, 0
}

// headerNames 返回响应头块中各行的名称，保留重复与原始大小写；折行与没有名称的行不计入。
func headerNames(head string) []string {
	_, lines, _ := strings.Cut(head, "\r\n")
	names := make([]string, 0, strings.Count(lines, "\r\n")+1)
	for line := range strings.SplitSeq(lines, "\r\n") {
		if len(names) >= maxHeaderNames {
			break
		}
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if colon := strings.IndexByte(line[:min(len(line), maxHeaderNameBytes)], ':'); colon > 0 {
			names = append(names, strings.TrimRight(line[:colon], " \t"))
		}
	}
	return names
}
