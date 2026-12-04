package finger

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/cyberspacesec/gxx/pkg/network"
	"github.com/cyberspacesec/gxx/utils/proto"
)

// sendRawRequest 发送规则中的原始 HTTP 报文。response 的构造方式与普通 HTTP 请求相同；
// request 取自报文本身，url 是目标地址。
func sendRawRequest(ctx context.Context, client *network.HTTPClient, request, baseURL string, variableMap map[string]any, options network.OptionsRequest) error {
	variableMap["request"] = nil
	variableMap["response"] = nil
	request = SetVariableMap(request, variableMap)
	parsed, err := network.Parse(request, baseURL)
	if err != nil {
		return fmt.Errorf("解析 Raw HTTP 请求失败: %w", err)
	}
	start := time.Now()
	resp, err := client.SendRawRequest(ctx, request, baseURL, options)
	if err != nil {
		return fmt.Errorf("发送 Raw HTTP 请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, truncated, err := network.ReadResponseBodyLimit(resp, options.ReadLimit())
	if err != nil {
		return fmt.Errorf("读取 Raw HTTP 响应失败: %w", err)
	}
	response := NewResponseVariable(resp, network.ResponseHeaderOrder(resp), body, time.Since(start).Milliseconds())
	setTransportInfo(ctx, resp, response)
	variableMap["response"] = response
	network.RecorderFrom(ctx).Bind(resp, response)
	if truncated {
		network.MarkTruncated(ctx, response)
	}
	target, err := url.Parse(baseURL)
	if err != nil {
		target = &url.URL{}
	}
	variableMap["request"] = rawRequestVariable(parsed, target)
	return nil
}

// headerPart 返回报文中第一个空行之前的部分；报文可以用 CRLF 或 LF 换行，没有空行时返回整个报文。
func headerPart(raw []byte) []byte {
	end := len(raw)
	for _, separator := range [][]byte{[]byte("\r\n\r\n"), []byte("\n\n")} {
		if index := bytes.Index(raw, separator); index >= 0 && index < end {
			end = index
		}
	}
	return raw[:end]
}

// rawRequestVariable 构造原始报文的 CEL request 对象：headers 取自报文（键为小写、同名的多个值以 ", "
// 连接），raw 是报文原文，raw_header 是报文中空行之前的部分。
func rawRequestVariable(parsed *network.Request, target *url.URL) *proto.Request {
	headers := make(map[string]string, len(parsed.UnsafeHeaders))
	for _, header := range parsed.UnsafeHeaders {
		name, value, ok := strings.Cut(strings.Trim(header.Key, ":"), ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if !ok || name == "" {
			continue
		}
		value = strings.TrimLeft(value, " ")
		if previous, exists := headers[name]; exists {
			value = previous + ", " + value
		}
		headers[name] = value
	}
	rawHeader := headerPart(parsed.UnsafeRawBytes)
	return &proto.Request{
		Method:      parsed.Method,
		Url:         urlVariable(target),
		Headers:     headers,
		ContentType: headers["content-type"],
		Body:        []byte(parsed.Data),
		Raw:         parsed.UnsafeRawBytes,
		RawHeader:   rawHeader,
	}
}
