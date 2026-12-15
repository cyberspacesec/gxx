package sdk_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspacesec/gxx/sdk"
)

// 图标证据复用计算 icon_hash 的那次请求：图标只请求一次，MMH3 与 response.icon_hash 相同，
// SHA256 与字节数描述完整的图标，原始字节受上限约束；跨源图标标记 CrossOrigin。
func TestIconEvidenceReusesMatchingRequest(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 200)...)
	var iconHits, foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreignHits.Add(1)
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	defer foreign.Close()
	var page atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fav.png" {
			iconHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(png)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page.Load().(string)))
	}))
	defer server.Close()
	rule := subRuleRule("icon", "/", `response.icon_hash != "0"`, `response.icon_hash`)
	scan := func(t *testing.T, opts ...sdk.Option) *sdk.TargetResult {
		t.Helper()
		e := newRuleEngine(t, map[string]string{"icon": rule}, opts...)
		result, err := e.Scan(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Matches) != 1 {
			t.Fatalf("matches=%v", resultIDs(result))
		}
		return result
	}

	page.Store(`<html><head><link rel="icon" href="/fav.png"></head></html>`)
	plain := scan(t)
	if plain.Icon != nil || iconHits.Load() != 1 {
		t.Fatalf("默认不记录证据: icon=%+v hits=%d", plain.Icon, iconHits.Load())
	}
	result := scan(t, sdk.WithIconEvidence(1024))
	icon := result.Icon
	if iconHits.Load() != 2 || icon == nil || icon.URL != server.URL+"/fav.png" || icon.ContentType != "image/png" || icon.Bytes != int64(len(png)) || icon.SHA256 != digest(png) || !bytes.Equal(icon.Data, png) || icon.TooLarge || icon.CrossOrigin {
		t.Fatalf("hits=%d icon=%+v", iconHits.Load(), icon)
	}
	if icon.MMH3 != result.Matches[0].ProductVersion || icon.MMH3 != plain.Matches[0].ProductVersion {
		t.Fatalf("MMH3=%s icon_hash=%s/%s", icon.MMH3, result.Matches[0].ProductVersion, plain.Matches[0].ProductVersion)
	}
	if small := scan(t, sdk.WithIconEvidence(16)).Icon; small == nil || !small.TooLarge || small.Data != nil || small.Bytes != int64(len(png)) || small.SHA256 != digest(png) {
		t.Fatalf("超过上限: %+v", small)
	}

	page.Store(`<html><head><link rel="icon" href="` + foreign.URL + `/logo.png"></head></html>`)
	if cross := scan(t, sdk.WithIconEvidence(1024)).Icon; cross == nil || !cross.CrossOrigin || foreignHits.Load() != 1 || cross.SHA256 != digest(png) {
		t.Fatalf("跨源图标: %+v hits=%d", cross, foreignHits.Load())
	}

	page.Store(`<html><head><link rel="icon" href="data:image/png;base64,` + base64.StdEncoding.EncodeToString(png) + `"></head></html>`)
	if inline := scan(t, sdk.WithIconEvidence(1024)).Icon; inline == nil || inline.URL != "data:image/png;base64," || inline.ContentType != "image/png" || !bytes.Equal(inline.Data, png) || inline.CrossOrigin {
		t.Fatalf("内联图标: %+v", inline)
	}
}

// FetchIcon 按扫描读取页面图标的方式读取给定的图标地址：跟随跳转，只接受状态码 200 且内容是图片的响应，
// MMH3 与扫描中同一图标的 response.icon_hash 相同，原始字节按 IconEvidenceData 保留。
func TestFetchIcon(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{9}, 300)...)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fav.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(png)
		case "/moved":
			http.Redirect(w, r, "/fav.png", http.StatusFound)
		case "/soft404.ico":
			// 软 404：状态码 200，内容是 HTML 页面。
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>not found</body></html>"))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><link rel="icon" href="/fav.png"></head></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	ctx := context.Background()

	scan, err := sdk.SendRequest(ctx, sdk.HTTPRequest{URL: server.URL}, sdk.RequestOptions{Timeout: 3 * time.Second})
	if err != nil || scan.IconHash == "" {
		t.Fatalf("页面图标: %v %+v", err, scan)
	}
	icon, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + "/fav.png"}, sdk.RequestOptions{Timeout: 3 * time.Second, IconEvidenceData: 1024})
	if err != nil || icon == nil || icon.URL != server.URL+"/fav.png" || icon.ContentType != "image/png" || icon.Bytes != int64(len(png)) ||
		icon.SHA256 != digest(png) || icon.MMH3 != scan.IconHash || !bytes.Equal(icon.Data, png) || icon.TooLarge || icon.CrossOrigin {
		t.Fatalf("图标证据: %v %+v", err, icon)
	}
	if moved, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + "/moved"}, sdk.RequestOptions{}); err != nil || moved == nil || moved.MMH3 != scan.IconHash || moved.Data != nil {
		t.Fatalf("跟随跳转、默认不保留原始字节: %v %+v", err, moved)
	}
	if small, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + "/fav.png"}, sdk.RequestOptions{IconEvidenceData: 16}); err != nil || small == nil || !small.TooLarge || small.Data != nil || small.SHA256 != digest(png) {
		t.Fatalf("超过上限: %v %+v", err, small)
	}
	for _, path := range []string{"/soft404.ico", "/missing.ico"} {
		if none, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + path}, sdk.RequestOptions{}); err != nil || none != nil {
			t.Fatalf("%s 不是可用的图标: %v %+v", path, err, none)
		}
	}

	inline, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)}, sdk.RequestOptions{IconEvidenceData: 1024})
	if err != nil || inline == nil || inline.URL != "data:image/png;base64," || inline.ContentType != "image/png" || inline.MMH3 != scan.IconHash || !bytes.Equal(inline.Data, png) {
		t.Fatalf("内联图标: %v %+v", err, inline)
	}
	if none, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: "data:text/plain;base64,aGk="}, sdk.RequestOptions{}); err != nil || none != nil {
		t.Fatalf("不是图片的 data URL: %v %+v", err, none)
	}
}

func TestFetchIconErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: " "}, sdk.RequestOptions{}); !errors.Is(err, sdk.ErrEmptyTarget) {
		t.Fatalf("空地址: %v", err)
	}
	for _, target := range []string{"ftp://example.com/a.ico", "favicon.ico", "http://"} {
		if _, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: target}, sdk.RequestOptions{}); !errors.Is(err, sdk.ErrInvalidRequest) {
			t.Fatalf("%s: %v", target, err)
		}
	}
	if _, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: "http://127.0.0.1/a.ico"}, sdk.RequestOptions{IconEvidenceData: -1}); !errors.Is(err, sdk.ErrInvalidRequest) {
		t.Fatalf("负数上限: %v", err)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte{0, 0, 1, 0, 1, 0, 16, 16})
	}))
	defer server.Close()
	var kinds []sdk.RequestKind
	deny := sdk.NetworkPolicy{CheckTarget: func(_ context.Context, r sdk.TargetRequest) error {
		kinds = append(kinds, r.Kind)
		return errors.New("blocked")
	}}
	var denied *sdk.DeniedError
	if _, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + "/favicon.ico"}, sdk.RequestOptions{InsecureSkipVerify: true, NetworkPolicy: deny}); !errors.As(err, &denied) || len(kinds) == 0 || kinds[0] != sdk.RequestIcon {
		t.Fatalf("应被网络策略拒绝: %v kinds=%v", err, kinds)
	}
	if _, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + "/favicon.ico"}, sdk.RequestOptions{}); err == nil {
		t.Fatal("默认校验证书，自签名证书应失败")
	}
	if icon, err := sdk.FetchIcon(ctx, sdk.IconRequest{URL: server.URL + "/favicon.ico"}, sdk.RequestOptions{InsecureSkipVerify: true}); err != nil || icon == nil {
		t.Fatalf("跳过证书校验: %v %+v", err, icon)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sdk.FetchIcon(cancelled, sdk.IconRequest{URL: server.URL + "/favicon.ico"}, sdk.RequestOptions{InsecureSkipVerify: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消: %v", err)
	}
}

// IconRequest.Header 与 SendRequest 的 HTTPRequest.Header 相同：覆盖默认的随机 User-Agent 等请求头；
// 跳转离开图标所在的源后只保留 User-Agent、Accept 与 Accept-Language。
func TestFetchIconHeaders(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{5}, 64)...)
	type seen struct{ userAgent, token, accept string }
	var mu sync.Mutex
	var requests []seen
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, seen{r.Header.Get("User-Agent"), r.Header.Get("X-Token"), r.Header.Get("Accept")})
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if r.URL.Path == "/away" {
			http.Redirect(w, r, other.URL+"/logo.png", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	defer server.Close()
	header := map[string]string{"user-agent": "IconProbe/1.0", "X-Token": "secret", "Accept": "image/*"}

	if icon, err := sdk.FetchIcon(context.Background(), sdk.IconRequest{URL: server.URL + "/fav.png", Header: header}, sdk.RequestOptions{}); err != nil || icon == nil {
		t.Fatalf("同源图标: %v %+v", err, icon)
	}
	if icon, err := sdk.FetchIcon(context.Background(), sdk.IconRequest{URL: server.URL + "/away", Header: header}, sdk.RequestOptions{}); err != nil || icon == nil {
		t.Fatalf("跨源跳转: %v %+v", err, icon)
	}
	if icon, err := sdk.FetchIcon(context.Background(), sdk.IconRequest{URL: server.URL + "/fav.png"}, sdk.RequestOptions{}); err != nil || icon == nil {
		t.Fatalf("默认请求头: %v %+v", err, icon)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []seen{
		{"IconProbe/1.0", "secret", "image/*"},
		{"IconProbe/1.0", "secret", "image/*"},
		{"IconProbe/1.0", "", "image/*"},
	}
	if len(requests) != 4 || !slices.Equal(requests[:3], want) {
		t.Fatalf("请求头: %+v", requests)
	}
	if last := requests[3]; last.userAgent == "" || last.userAgent == "IconProbe/1.0" || last.token != "" {
		t.Fatalf("没有自定义请求头时使用默认的 User-Agent: %+v", last)
	}
}
