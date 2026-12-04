// Command fixture 启动一批本地 HTTP 站点，供 scripts/perf 的扫描对比使用。
//
// 第 i 个站点监听 127.0.0.1:(base+i)，按顺序轮流模拟 nginx、Apache、WordPress、Tomcat、IIS
// 与一个无明显特征的后台页面；其余路径返回 404。控制端口 base-1 提供：
//
//	/count  收到的 HTTP 请求数
//	/conns  建立的 TCP 连接数
//	/reset  清零以上两个计数（返回清零前的请求数）
//
// 只监听 127.0.0.1，不访问外部网络。
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

type site struct {
	server, title, body string
	headers             map[string]string
}

var sites = []site{
	{"nginx/1.24.0", "Welcome to nginx!", "<h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed</p>", nil},
	{"Apache/2.4.57 (Debian)", "Apache2 Debian Default Page: It works", `<div class="page_header">It works!</div>`, nil},
	{"nginx", "Hello WordPress", `<meta name="generator" content="WordPress 6.4.2"><link rel='stylesheet' href='/wp-content/themes/a/style.css'><script src="/wp-includes/js/jquery.js"></script>`, map[string]string{"Link": `</wp-json/>; rel="https://api.w.org/"`}},
	{"", "Apache Tomcat/9.0.80", "<h1>Apache Tomcat/9.0.80</h1><p>If you're seeing this, you've successfully installed Tomcat. Congratulations!</p>", nil},
	{"Microsoft-IIS/10.0", "IIS Windows Server", `<img src="iisstart.png" alt="IIS">`, map[string]string{"X-Powered-By": "ASP.NET"}},
	{"openresty", "管理后台", `<div id="app"></div><script src="/static/js/app.js"></script>`, map[string]string{"Set-Cookie": "JSESSIONID=abc; Path=/"}},
}

var requests, conns atomic.Int64

func handler(s site, delay time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if delay > 0 {
			time.Sleep(delay)
		}
		if s.server != "" {
			w.Header().Set("Server", s.server)
		}
		for k, v := range s.headers {
			w.Header().Set(k, v)
		}
		switch r.URL.Path {
		case "/", "/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<html><head><title>%s</title><link rel="icon" href="/favicon.ico"></head><body>%s</body></html>`, s.title, s.body)
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte{0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 0, 0})
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<html><head><title>404 Not Found</title></head><body>not found</body></html>")
		}
	}
}

func main() {
	base := flag.Int("base", 18100, "第一个站点的端口；控制端口为 base-1")
	n := flag.Int("n", 60, "站点数量")
	delay := flag.Duration("delay", 0, "每个响应的延迟，模拟网络往返（如 30ms）")
	flag.Parse()

	countConns := func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	for i := 0; i < *n; i++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *base+i))
		if err != nil {
			log.Fatal(err)
		}
		server := &http.Server{Handler: handler(sites[i%len(sites)], *delay), ConnState: countConns, ReadHeaderTimeout: 10 * time.Second}
		go func() { log.Fatal(server.Serve(ln)) }()
	}

	control := http.NewServeMux()
	control.HandleFunc("/count", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, requests.Load()) })
	control.HandleFunc("/conns", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, conns.Load()) })
	control.HandleFunc("/reset", func(w http.ResponseWriter, _ *http.Request) {
		conns.Store(0)
		fmt.Fprint(w, requests.Swap(0))
	})
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *base-1))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("ready")
	log.Fatal((&http.Server{Handler: control, ReadHeaderTimeout: 10 * time.Second}).Serve(ln))
}
