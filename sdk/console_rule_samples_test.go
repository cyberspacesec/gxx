package sdk_test

func init() { productSamples = append(productSamples, consoleRuleSamples...) }

// 管理后台与登录入口的规则：阳性样本取自产品官方仓库中的页面模板，阴性样本是只含同名标题、只提到
// 产品名或同类产品的页面。
var consoleRuleSamples = []productSample{
	// 已有规则的修正与补充。
	{"nacos-console-next", "alibaba-nacos", nil, `<link rel="shortcut icon" href="/img/nacos-icon.png"><title>Nacos Console</title><div id="root"></div>`, 200, true, ""},
	{"nacos-console-ui", "alibaba-nacos", nil, `<title>Nacos</title><link rel="shortcut icon" href="console-ui/public/img/nacos-logo.png">`, 200, true, ""},
	{"nacos-article", "alibaba-nacos", nil, `<title>Nacos 配置中心入门</title><p>Nacos Console 的使用</p>`, 200, false, ""},
	{"xxl-job-2-login", "xxl-job", nil, `<title>任务调度中心</title><div class="login-logo"><a><b>XXL</b>JOB</a></div><form id="loginForm">`, 200, true, ""},
	{"xxl-job-3-login", "xxl-job", nil, `<title>任务调度中心</title><div class="login-logo"><a><b>XXL-JOB</b></a></div><form id="loginForm">`, 200, true, ""},
	{"xxl-job-article", "xxl-job", nil, `<title>分布式调度选型</title><p>分布式任务调度平台XXL-JOB 与 <b>XXL-JOB</b> 的部署</p>`, 200, false, ""},
	{"job-center-title", "xxl-job", nil, `<title>任务调度中心</title><div class="login-logo"><a><b>示例</b></a></div>`, 200, false, ""},
	{"solr-admin", "apache-solr", nil, `<title>Solr Admin</title><body ng-controller="MainController"><div id="wrapper">`, 200, true, ""},
	{"solr-admin-ui", "apache-solr", nil, `<title>Solr Admin UI</title><script src="webApp.js"></script>`, 200, true, ""},
	{"solr-redirect", "apache-solr", map[string]string{"Location": `/solr/`}, "", 302, true, ""},
	{"solr-article", "apache-solr", nil, `<title>Solr Admin 使用教程</title><p>Solr Admin UI</p>`, 200, false, ""},
	{"spring-boot-admin-index", "codecentric-spring-boot-admin", nil, `<title>Spring Boot Admin</title><script lang="javascript" src="sba-settings.js"></script><div id="app"></div>`, 200, true, ""},
	{"spring-boot-admin-custom-title", "codecentric-spring-boot-admin", nil, `<title>服务监控</title><script lang="javascript" src="sba-settings.js"></script><div id="app"></div>`, 200, true, ""},
	{"spring-boot-admin-article", "codecentric-spring-boot-admin", nil, `<title>Spring Boot Admin 入门</title><p>用 Spring Boot Admin 监控应用</p>`, 200, false, ""},
	{"frps-new", "frp", nil, `<title>frp server</title><div id="app"></div>`, 200, true, ""},
	{"frpc-new", "frp", nil, `<title>frp client</title><div id="app"></div>`, 200, true, ""},
	{"frps-old", "frp", nil, `<title>frps dashboard</title><div id="app"></div>`, 200, true, ""},
	{"frpc-old", "frp", nil, `<title>frp client admin UI</title><div id="app"></div>`, 200, true, ""},
	{"frp-article", "frp", nil, `<title>frp server 配置教程</title><p>frps dashboard</p>`, 200, false, ""},
	{"zabbix-login", "zabbix", nil, `<title>Zabbix</title><footer role="contentinfo">&copy; 2001&ndash;2026, <a class="grey link-alt" target="_blank" href="https://www.zabbix.com/">Zabbix SIA</a></footer>`, 200, true, ""},
	{"zabbix-vendor-page", "zabbix", nil, `<title>监控软件</title><p>&copy; 2001-2026 by Zabbix SIA. All rights reserved.</p>`, 200, false, ""},
	{"sonarqube-index", "sonarsource-sonarqube", nil, `<meta name="application-name" content="SonarQube" /><title>SonarQube</title><div id="content"></div>`, 200, true, ""},
	{"sonarqube-article", "sonarsource-sonarqube", nil, `<meta name="description" content="SonarQube 代码扫描入门"><title>代码质量</title>`, 200, false, ""},
	{"jumpserver-lina", "fit2cloud-jumpserver", nil, `<title>JumpServer</title><div id="app"></div>`, 200, true, ""},
	{"jumpserver-login-title", "fit2cloud-jumpserver", nil, `<title> JumpServer 开源堡垒机 </title><input type="hidden" name="csrfmiddlewaretoken" value="x">`, 200, true, ""},
	{"jumpserver-news", "fit2cloud-jumpserver", nil, `<title>JumpServer 发布新版本</title><p>JumpServer 开源堡垒机</p>`, 200, false, ""},
	{"anyshare-eisoo-title", "aishu-anyshare", nil, `<title>Eisoo AnyShare</title><div id="root"></div>`, 200, true, ""},
	{"anyshare-manual", "aishu-anyshare", nil, `<title>Eisoo AnyShare 用户手册</title><p>AnyShare 客户端下载</p>`, 200, false, ""},
}
