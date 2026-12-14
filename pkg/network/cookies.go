package network

import (
	"context"
	"net/http"
	"net/http/cookiejar"

	"github.com/cyberspacesec/gxx/utils/common"
	"golang.org/x/net/publicsuffix"
)

type cookieJarKey struct{}

type userAgentKey struct{}

// WithSession 为 ctx 下的全部请求建立一个独立的会话：一个 Cookie 会话与一个固定的 User-Agent。
//
// 一次扫描的入口请求、规则请求、跳转、图标与页面资源共用同一会话，扫描结束后随 ctx 释放；
// 同一目标的请求用同一个浏览器标识，站点按浏览器分流时（如手机浏览器被带到移动版页面）
// 各请求拿到的是同一版本的页面。会话不属于 HTTPClient：不同扫描互不可见，引擎也不会随扫描
// 目标数量累积 Cookie。ctx 已有会话时原样返回。
func WithSession(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if cookieJarFrom(ctx) != nil {
		return ctx
	}
	if userAgentFrom(ctx) == "" {
		ctx = context.WithValue(ctx, userAgentKey{}, common.RandomUA())
	}
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return ctx
	}
	return context.WithValue(ctx, cookieJarKey{}, http.CookieJar(jar))
}

// userAgentFrom 返回会话的 User-Agent；不在会话中时为空。
func userAgentFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ua, _ := ctx.Value(userAgentKey{}).(string)
	return ua
}

func cookieJarFrom(ctx context.Context) http.CookieJar {
	jar, _ := ctx.Value(cookieJarKey{}).(http.CookieJar)
	return jar
}
