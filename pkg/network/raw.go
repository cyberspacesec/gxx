/*
  - Package request
    @Author: zhizhuo
    @IDE：GoLand
    @File: raw.go
    @Date: 2025/2/8 下午4:02*
*/
package network

import (
	"bufio"
	"bytes"
	"fmt"
	"github.com/projectdiscovery/rawhttp/client"
	"io"
	"net/url"
	"strings"
)

// Request 是解析后的原始 HTTP 报文。Path 是要发送的路径（扫描目标带路径时接在其后），UnsafeHeaders
// 是报文中的请求头行（按顺序，原样保留），UnsafeRawBytes 是报文原文（请求行中的路径与 Path 相同）。
type Request struct {
	Method         string
	Path           string
	Data           string
	UnsafeHeaders  client.Headers
	UnsafeRawBytes []byte
}

// Parse 解析规则中的原始 HTTP 报文：请求行、请求头（接受任意畸形的行）与请求体。
func Parse(request, baseURL string) (*Request, error) {
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("could not parse request URL: %w", err)
	}
	rawRequest := &Request{UnsafeRawBytes: []byte(request)}
	reader := bufio.NewReader(strings.NewReader(request))
	s, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("could not read request: %w", err)
	}
	parts := strings.Split(s, " ")
	if len(parts) < 3 {
		return nil, fmt.Errorf("malformed request supplied")
	}
	// 扫描目标带路径时，发送的路径与报文原文都接在目标路径之后。
	rawRequest.Method = parts[0]
	rawRequest.Path = joinRequestPath(parsedURL.Path, parts[1])
	if rawRequest.Path != parts[1] {
		rawRequest.UnsafeRawBytes = bytes.Replace(rawRequest.UnsafeRawBytes, []byte(parts[1]), []byte(rawRequest.Path), 1)
	}

	var multiPartRequest bool
	for {
		line, readErr := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if readErr != nil && readErr != io.EOF {
			return nil, readErr
		}
		if key, value, _ := strings.Cut(line, ":"); strings.Contains(key, "Content-Type") && strings.Contains(value, "multipart/") {
			multiPartRequest = true
		}
		rawRequest.UnsafeHeaders = append(rawRequest.UnsafeHeaders, client.Header{Key: line})
		if readErr == io.EOF {
			break
		}
	}

	b, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("could not read request body: %w", err)
	}
	rawRequest.Data = string(b)
	if !multiPartRequest {
		rawRequest.Data = strings.TrimSuffix(rawRequest.Data, "\r\n")
	}
	return rawRequest, nil
}

// joinRequestPath 与 HTTP 规则拼接路径的方式一致（common.ParseTarget）：扫描目标带路径时，报文中以 /
// 开头的路径接在目标路径之后。
func joinRequestPath(basePath, requestPath string) string {
	base := strings.TrimRight(basePath, "/")
	if base == "" || !strings.HasPrefix(requestPath, "/") {
		return requestPath
	}
	return base + requestPath
}
