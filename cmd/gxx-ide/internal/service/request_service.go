// Package service 提供 GXX IDE 的业务逻辑实现。
// 每个 service 负责一类领域（请求测试 / YAML 校验 / 指纹运行 / CEL 调试 / 指纹库），
// 通过主项目的 sdk 包完成，仅依赖 internal/model 与 internal/response。
package service

import (
	"bufio"
	"context"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cyberspacesec/gxx/sdk"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/response"
)

// RequestService 用 sdk.SendRequest 发送请求测试，请求方式与规则请求相同。
type RequestService struct{}

// NewRequestService 返回 RequestService。
func NewRequestService() *RequestService { return &RequestService{} }

// Send 发送一次请求并返回响应、标题、Server、证书与图标哈希。URL 模式与 HTTP 规则相同；
// Raw 模式与 raw 规则相同，报文发往其 Host 头（没有时为 target）所在的主机。
func (s *RequestService) Send(ctx context.Context, in *model.SendRequestInput) (*model.SendRequestOutput, error) {
	if in == nil {
		return nil, response.NewBadRequest("缺少请求参数")
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	req := sdk.HTTPRequest{Method: in.Method, Header: in.Headers, Body: in.Body, FollowRedirects: in.FollowRedirects}
	if in.Mode == model.RequestModeRaw {
		if strings.TrimSpace(in.Raw) == "" {
			return nil, response.NewBadRequest("Raw 报文不能为空")
		}
		target, err := rawTarget(in.Raw, in.Target, in.UseTLS)
		if err != nil {
			return nil, response.NewBadRequest(err.Error())
		}
		req = sdk.HTTPRequest{URL: target, Raw: in.Raw, FollowRedirects: in.FollowRedirects}
	} else {
		target := strings.TrimSpace(in.Target)
		if target == "" {
			return nil, response.NewBadRequest("目标 URL 不能为空")
		}
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			target = schemeFor(in.UseTLS) + "://" + target
		}
		req.URL = target
	}
	// 整体时限覆盖请求、跳转、标题脚本与图标。
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := sdk.SendRequest(ctx, req, sdk.RequestOptions{Proxy: in.Proxy, Timeout: timeout, InsecureSkipVerify: !in.VerifyTLS, IconEvidenceData: maxIconData})
	if err != nil {
		if errors.Is(err, sdk.ErrInvalidRequest) {
			return nil, response.NewBadRequest(err.Error())
		}
		return nil, fmt.Errorf("发送请求失败: %w", err)
	}
	return convertHTTPResponse(out), nil
}

// convertHTTPResponse 把 SDK 的结果转为请求测试的响应；请求报文取自第一条交换记录（发出的请求）。
func convertHTTPResponse(out *sdk.HTTPResponse) *model.SendRequestOutput {
	headers := make(map[string]string, len(out.Header))
	for name, values := range out.Header {
		headers[name] = strings.Join(values, ", ")
	}
	var rawHeader strings.Builder
	fmt.Fprintf(&rawHeader, "%s %s\r\n", out.Proto, out.Status)
	writeHeaders(&rawHeader, out.Header, out.HeaderOrder)
	body, isBase64 := encodeBody(out.Body)
	result := &model.SendRequestOutput{
		Status:       out.StatusCode,
		StatusText:   out.Status,
		Headers:      headers,
		RawHeader:    rawHeader.String(),
		Body:         body,
		BodyIsBase64: isBase64,
		BodyBytes:    len(out.Body),
		Latency:      out.Latency.Milliseconds(),
		IconHash:     out.IconHash,
		IconURL:      out.IconURL,
		Title:        out.Title,
		Certs:        make([]model.CertSummary, 0, len(out.Certs)),
		FinalURL:     out.URL,
		RedirectTo:   out.RedirectTo,
		ICP:          out.ICP,
		Gongan:       out.Gongan,
		TechStack:    techCategories(out.TechStack),
	}
	if out.TLS != nil {
		result.TLS = &model.TLSSummary{Version: out.TLS.Version, CipherSuite: out.TLS.CipherSuite, ALPN: out.TLS.ALPN, JA3S: out.TLS.JA3S}
	}
	if icon := out.Icon; icon != nil {
		result.Icon = &model.IconDetail{URL: icon.URL, ContentType: icon.ContentType, Bytes: icon.Bytes, SHA256: icon.SHA256, MMH3: icon.MMH3, TooLarge: icon.TooLarge, CrossOrigin: icon.CrossOrigin}
		if len(icon.Data) > 0 {
			result.Icon.DataBase64 = base64.StdEncoding.EncodeToString(icon.Data)
		}
	}
	for _, hop := range out.Redirects {
		result.Redirects = append(result.Redirects, model.Redirect{Type: hop.Type, Status: hop.Status, From: hop.From, To: hop.To, Followed: hop.Followed})
	}
	if out.Server != nil {
		result.Server = strings.TrimSpace(out.Server.OriginalServer)
		result.ServerType, result.ServerVer = out.Server.ServerType, out.Server.Version
	}
	if len(out.Exchanges) > 0 {
		result.RequestRaw = httpRequestRaw(out.Exchanges[0])
	}
	for _, cert := range out.Certs {
		result.Certs = append(result.Certs, convertCert(cert))
	}
	return result
}

// maxIconData 是请求测试保留图标原始字节的上限，用于预览与复制 Base64。
const maxIconData = 1 << 20

// techCategories 按 sdk.TechStack 的字段顺序列出非空的类别。
func techCategories(stack *sdk.TechStack) []model.TechCategory {
	if stack == nil {
		return nil
	}
	var out []model.TechCategory
	for _, category := range []struct {
		key   string
		names []string
	}{
		{"web_servers", stack.WebServers}, {"reverse_proxies", stack.ReverseProxies},
		{"java_script_frameworks", stack.JavaScriptFrameworks}, {"java_script_libraries", stack.JavaScriptLibraries},
		{"web_frameworks", stack.WebFrameworks}, {"static_site_generator", stack.StaticSiteGenerator},
		{"programming_languages", stack.ProgrammingLanguages}, {"caching", stack.Caching}, {"security", stack.Security},
		{"hosting_panels", stack.HostingPanels}, {"cms", stack.CMS}, {"databases", stack.Databases},
		{"ecommerce", stack.Ecommerce}, {"cdn", stack.CDN}, {"analytics", stack.Analytics},
		{"operating_systems", stack.OperatingSystems}, {"other", stack.Other},
	} {
		if len(category.names) > 0 {
			out = append(out, model.TechCategory{Key: category.key, Names: category.names})
		}
	}
	return out
}

func convertCert(cert sdk.CertInfo) model.CertSummary {
	return model.CertSummary{
		Subject: convertCertName(cert.Subject), SubjectDN: distinguishedName(cert.Subject),
		Issuer: convertCertName(cert.Issuer), IssuerDN: distinguishedName(cert.Issuer),
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Valid: cert.Valid, SerialNumber: cert.SerialNumber,
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm, PublicKey: cert.PublicKey, SHA256: cert.SHA256, SignatureAlgorithm: cert.SignatureAlgorithm,
		Version: cert.Version, DNSNames: cert.DNSNames, IPAddresses: cert.IPAddresses, EmailAddresses: cert.EmailAddresses,
		OCSPServer: cert.OCSPServer, CRLDistributionPoints: cert.CRLDistributionPoints,
	}
}

func convertCertName(name sdk.CertName) model.CertName {
	return model.CertName{CommonName: name.CommonName, Organization: name.Organization, OrganizationalUnit: name.OrganizationalUnit,
		Country: name.Country, Province: name.Province, Locality: name.Locality}
}

// distinguishedName 按 RFC 2253 写出证书名称。
func distinguishedName(name sdk.CertName) string {
	return pkix.Name{CommonName: name.CommonName, Organization: name.Organization, OrganizationalUnit: name.OrganizationalUnit,
		Country: name.Country, Province: name.Province, Locality: name.Locality, StreetAddress: name.StreetAddress,
		PostalCode: name.PostalCode, SerialNumber: name.SerialNumber}.String()
}

func schemeFor(useTLS bool) string {
	if useTLS {
		return "https"
	}
	return "http"
}

// rawTarget 返回 Raw 报文的目标地址：主机取报文的 Host 头，没有时取 target；协议按 useTLS。
// 不带方括号的 IPv6 地址补上方括号。
func rawTarget(raw, target string, useTLS bool) (string, error) {
	host := rawHostHeader(raw)
	if host == "" {
		target = strings.TrimSpace(target)
		if parsed, err := url.Parse(target); err == nil && parsed.Host != "" {
			host = parsed.Host
		} else {
			host = strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
		}
	}
	if host == "" {
		return "", errors.New("报文缺少 Host 头且目标为空，无法确定 Raw 请求发往哪里")
	}
	if !strings.HasPrefix(host, "[") && strings.Count(host, ":") > 1 {
		host = "[" + host + "]"
	}
	return schemeFor(useTLS) + "://" + host, nil
}

// rawHostHeader 返回报文请求头中的 Host（请求行之后、空行之前），没有时返回空串。
func rawHostHeader(raw string) string {
	scanner := bufio.NewScanner(strings.NewReader(strings.TrimLeft(raw, "\r\n")))
	scanner.Scan() // 请求行
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Host") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// encodeBody 返回可显示的正文：UTF-8 文本原样返回，二进制内容（或控制字符过多）返回 Base64。
func encodeBody(body []byte) (string, bool) {
	if !utf8.Valid(body) {
		return base64.StdEncoding.EncodeToString(body), true
	}
	control := 0
	for _, b := range body {
		if b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f {
			if control++; control > 16 {
				return base64.StdEncoding.EncodeToString(body), true
			}
		}
	}
	return string(body), false
}
