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
	"path"
	"strings"
)

// Request 是解析后的原始 HTTP 报文。UnsafeHeaders 是报文中的请求头行（按顺序，原样保留），
// UnsafeRawBytes 是报文原文（目标地址带路径时，请求行中的路径拼上该路径）。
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
	// 目标地址带路径时，报文原文中的路径拼上该路径。
	if parsedURL.Path != "" && strings.HasPrefix(parts[1], "/") && parts[1] != parsedURL.Path {
		rawRequest.UnsafeRawBytes = fixUnsafeRequestPath(parsedURL, parts[1], rawRequest.UnsafeRawBytes)
	}
	rawRequest.Method = parts[0]
	rawRequest.Path = parts[1]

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

func fixUnsafeRequestPath(baseURL *url.URL, requestPath string, request []byte) []byte {
	fixedPath := path.Join(baseURL.Path, requestPath)
	fixed := bytes.Replace(request, []byte(requestPath), []byte(fixedPath), 1)
	return fixed
}
