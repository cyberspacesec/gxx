/*
  - Package main
    @Author: zhizhuo
    @IDE：GoLand
    @File: wappalyzer_test.go.go
    @Date: 2025/4/16 下午2:54*
*/
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	wappalyzers "github.com/cyberspacesec/gxx/pkg/wappalyzer"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

type WappalyzerType struct {
	WebServers           []string `json:"web_servers"`            //WEB服务器
	ReverseProxies       []string `json:"reverse_proxies"`        //代理服务器
	JavaScriptFrameworks []string `json:"java_script_frameworks"` //JS框架
	JavaScriptLibraries  []string `json:"java_script_libraries"`  //JavaScript库
	WebFrameworks        []string `json:"web_frameworks"`         //WEB框架
	StaticSiteGenerator  []string `json:"static_site_generator"`  //静态站点生成器
	ProgrammingLanguages []string `json:"programming_languages"`  //开发语言
	Caching              []string `json:"caching"`                //站点缓存
	Security             []string `json:"security"`               //站点安全
	HostingPanels        []string `json:"hosting_panels"`         //主机面板
	Other                []string `json:"other"`                  //其他杂项
}

func FormatData(data map[string]wappalyzer.AppInfo) WappalyzerType {
	var wappalyzerData WappalyzerType
	for fin, d := range data {
		for _, c := range d.Categories {
			if c == "Web servers" {
				wappalyzerData.WebServers = append(wappalyzerData.WebServers, fin)
			}
			if c == "Web frameworks" {
				wappalyzerData.WebFrameworks = append(wappalyzerData.WebFrameworks, fin)
			}
			if c == "JavaScript frameworks" {
				wappalyzerData.JavaScriptFrameworks = append(wappalyzerData.JavaScriptFrameworks, fin)
			}
			if c == "JavaScript libraries" {
				wappalyzerData.JavaScriptLibraries = append(wappalyzerData.JavaScriptLibraries, fin)
			}
			if c == "Miscellaneous" {
				wappalyzerData.Other = append(wappalyzerData.Other, fin)
			}
			if c == "Programming languages" {
				wappalyzerData.ProgrammingLanguages = append(wappalyzerData.ProgrammingLanguages, fin)
			}
			if c == "Security" {
				wappalyzerData.Security = append(wappalyzerData.Security, fin)
			}
			if c == "Hosting panels" {
				wappalyzerData.HostingPanels = append(wappalyzerData.HostingPanels, fin)
			}
			if c == "Caching" {
				wappalyzerData.Caching = append(wappalyzerData.Caching, fin)
			}
			if c == "Reverse proxies" {
				wappalyzerData.ReverseProxies = append(wappalyzerData.ReverseProxies, fin)
			}
		}
	}
	return wappalyzerData
}

func TestGetWappalyserInfo(t *testing.T) {
	if os.Getenv("GXX_INTEGRATION") == "" {
		t.Skip("跳过外网 wappalyzer 测试；设置 GXX_INTEGRATION=1 启用")
	}
	url := "https://www.baidu.com/"
	resp, err := http.DefaultClient.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wapp, err := wappalyzers.NewWappalyzer()
	if err != nil {
		t.Fatalf("wappalyzer初始化错误，错误信息：%v", err)
	}
	res, err := wapp.GetWappalyzer(resp.Header, data)
	if err != nil {
		t.Fatalf("获取站点使用技术信息出错，错误信息：%v", err)
	}
	t.Log(res)
	t.Log(strings.Repeat("=", 50))

	jsonData, err := json.MarshalIndent(res, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(jsonData))
	t.Log(strings.Repeat("=", 50))

	t.Logf("测试站点：%s", url)
	t.Logf("开发语言：%s", res.ProgrammingLanguages)
	t.Logf("WEB服务器：%s", res.WebServers)
	t.Logf("代理服务器：%s", res.ReverseProxies)
	t.Logf("JavaScript框架：%s", res.JavaScriptFrameworks)
	t.Logf("JavaScript库：%s", res.JavaScriptLibraries)
	t.Logf("WEB框架：%s", res.WebFrameworks)
	t.Logf("静态站点生成器：%s", res.StaticSiteGenerator)
	t.Logf("站点缓存：%s", res.Caching)
	t.Logf("站点安全：%s", res.Security)
	t.Logf("主机面板：%s", res.HostingPanels)
	t.Logf("其他杂项：%s", res.Other)

}
func TestWappalyzerGet(t *testing.T) {
	if os.Getenv("GXX_INTEGRATION") == "" {
		t.Skip("跳过外网 wappalyzer 测试；设置 GXX_INTEGRATION=1 启用")
	}
	url := "https://www.baidu.com/"
	resp, err := http.DefaultClient.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	wappalyzerClient, err := wappalyzer.New()
	if err != nil {
		t.Fatal(err)
	}
	fingerprintsWithCats := wappalyzerClient.FingerprintWithInfo(resp.Header, data)
	jsonDataS, err := json.MarshalIndent(fingerprintsWithCats, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(jsonDataS))
	t.Log(strings.Repeat("=", 50))
	a := FormatData(fingerprintsWithCats)

	jsonData, err := json.MarshalIndent(a, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(jsonData))
	t.Log(strings.Repeat("=", 50))

	t.Logf("测试站点：%s", url)
	t.Logf("开发语言：%s", a.ProgrammingLanguages)
	t.Logf("WEB服务器：%s", a.WebServers)
	t.Logf("代理服务器：%s", a.ReverseProxies)
	t.Logf("JavaScript框架：%s", a.JavaScriptFrameworks)
	t.Logf("JavaScript库：%s", a.JavaScriptLibraries)
	t.Logf("WEB框架：%s", a.WebFrameworks)
	t.Logf("静态站点生成器：%s", a.StaticSiteGenerator)
	t.Logf("站点缓存：%s", a.Caching)
	t.Logf("站点安全：%s", a.Security)
	t.Logf("主机面板：%s", a.HostingPanels)
	t.Logf("其他杂项：%s", a.Other)
}
