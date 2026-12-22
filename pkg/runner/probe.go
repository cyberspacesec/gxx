package runner

import (
	"context"
	"strconv"
	"strings"
	"sync"

	"github.com/cyberspacesec/gxx/pkg/finger"
	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/utils/common"
)

// probeCache 保存一次扫描已发送的 TCP 与 UDP 探测。规则并发执行，相同的探测由最先到达的
// 规则发送，其余规则等待并共用应答；失败同样共用，不重复等待超时。
type probeCache struct {
	mu      sync.Mutex
	entries map[string]*probeEntry
}

type probeEntry struct {
	done   chan struct{}
	result *CacheRequest
	err    error
}

// probeCounts 记录一条指纹内每种探测已经用过几次：同一条指纹重复相同的探测时，每次都单独发送。
type probeCounts map[string]int

// do 返回 key 对应的探测结果；sent 表示本次调用实际发送了探测。
func (c *probeCache) do(ctx context.Context, key string, send func() (*CacheRequest, error)) (result *CacheRequest, sent bool, err error) {
	c.mu.Lock()
	entry, exists := c.entries[key]
	if !exists {
		entry = &probeEntry{done: make(chan struct{}), err: context.Canceled}
		if c.entries == nil {
			c.entries = make(map[string]*probeEntry)
		}
		c.entries[key] = entry
	}
	c.mu.Unlock()
	if !exists {
		// send 发生 panic 时 err 保持为 Canceled，等待的规则按请求失败处理。
		defer close(entry.done)
		entry.result, entry.err = send()
		return entry.result, true, entry.err
	}
	select {
	case <-entry.done:
		return entry.result, false, entry.err
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

// transportKind 返回 TCP、UDP 规则的请求用途，其他类型返回空串。
func transportKind(requestType string) network.RequestKind {
	switch strings.ToLower(strings.TrimSpace(requestType)) {
	case common.TcpType:
		return network.RequestTCP
	case common.UdpType:
		return network.RequestUDP
	}
	return ""
}

// probeKey 由连接地址、发送的数据与读取参数组成；变量已替换为本次评估的取值。
func probeKey(kind network.RequestKind, request finger.RuleRequest, variables map[string]any) string {
	return strings.Join([]string{
		string(kind),
		finger.SetVariableMap(request.Host, variables),
		strings.ToLower(request.DataType),
		finger.SetVariableMap(request.Data, variables),
		strconv.Itoa(request.ReadSize),
		strconv.Itoa(request.ReadTimeout),
		strconv.Itoa(request.ReadIdle),
	}, "\x00")
}

// probeURL 返回共用探测的地址，写法与实际发送时的交换记录相同。
func probeURL(kind network.RequestKind, request finger.RuleRequest, target string, variables map[string]any) string {
	host := finger.SetVariableMap(request.Host, variables)
	if host == "" {
		host = target
	}
	if endpoint, err := network.ParseEndpoint(host, string(kind)); err == nil {
		host = endpoint.Address()
	}
	return string(kind) + "://" + host
}
