package router_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/handler"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/router"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/service"
)

func newRouter() http.Handler {
	return router.Setup(handler.NewHandlers(service.NewLibraryService()), false, "test-token", "9.9.9-test")
}

func TestAPIAccess(t *testing.T) {
	// 默认指纹目录取工作目录下含规则的 fingerYaml/，测试不读写用户目录。
	dir := t.TempDir()
	rules := filepath.Join(dir, "fingerYaml")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "demo.yaml"), []byte("id: demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	r := newRouter()
	const validate = "/api/v1/yaml/validate"
	const defaultDir = "/api/v1/library/default"
	for _, tt := range []struct {
		name, method, path, host, origin, token string
		want                                    int
	}{
		{"missing token", http.MethodGet, defaultDir, "127.0.0.1", "", "", http.StatusUnauthorized},
		{"untrusted site", http.MethodGet, defaultDir, "127.0.0.1", "https://untrusted.example.com", "test-token", http.StatusForbidden},
		{"untrusted custom scheme", http.MethodPost, validate, "wails", "wails://evil", "test-token", http.StatusForbidden},
		{"DNS rebinding", http.MethodGet, defaultDir, "evil.example.com", "", "test-token", http.StatusForbidden},
		// macOS / Linux：Wails 以 wails://wails/ 加载前端，请求 Host 为 wails。
		{"macOS GUI GET", http.MethodGet, defaultDir, "wails", "", "test-token", http.StatusOK},
		{"macOS GUI POST", http.MethodPost, validate, "wails", "wails://wails", "test-token", http.StatusOK},
		// Windows：Wails 以 http://wails.localhost/ 加载前端。
		{"Windows GUI GET", http.MethodGet, defaultDir, "wails.localhost", "", "test-token", http.StatusOK},
		{"Windows GUI POST", http.MethodPost, validate, "wails.localhost", "http://wails.localhost", "test-token", http.StatusOK},
		{"localhost dev", http.MethodGet, defaultDir, "127.0.0.1:9527", "http://localhost:5173", "test-token", http.StatusOK},
		{"localhost dev POST", http.MethodPost, validate, "127.0.0.1:9527", "http://127.0.0.1:5173", "test-token", http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var body *strings.Reader
			if tt.method == http.MethodPost {
				body = strings.NewReader(`{"content":"id: demo-rule\n"}`)
			} else {
				body = strings.NewReader("")
			}
			req := httptest.NewRequest(tt.method, "http://"+tt.host+tt.path, body)
			req.Host = tt.host
			if tt.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.token != "" {
				req.Header.Set("Authorization", "Bearer "+tt.token)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.want, w.Body.String())
			}
		})
	}
}

func TestPreflightFromWailsOrigin(t *testing.T) {
	r := newRouter()
	for _, origin := range []string{"wails://wails", "http://wails.localhost", "http://127.0.0.1:5173"} {
		req := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:9527/api/v1/yaml/validate", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("%s preflight status = %d", origin, w.Code)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("%s preflight allow-origin = %q", origin, got)
		}
	}
}

func TestHealthzReportsVersion(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://wails.localhost/healthz", nil)
	w := httptest.NewRecorder()
	newRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"version":"9.9.9-test"`) {
		t.Fatalf("healthz = %d %s", w.Code, w.Body.String())
	}
}
