package finger

import (
	"strings"
	"testing"
)

func TestIconURLHTMLVariants(t *testing.T) {
	page := "https://example.com/app/login.html"
	for _, tc := range []struct{ name, body, want string }{
		{"属性顺序", `<link href='/assets/favicon.png' rel='icon'>`, "https://example.com/assets/favicon.png"},
		{"大小写与空白", "<LINK\n HREF = \"icon.ico\" REL = 'SHORTCUT ICON'>", "https://example.com/app/icon.ico"},
		{"多值关系", `<link rel='alternate icon shortcut' href='/icon.png'>`, "https://example.com/icon.png"},
		{"文档基址", `<base href='../assets/'><link href='icon.ico' rel='icon'>`, "https://example.com/assets/icon.ico"},
		{"基址位于图标之后", `<link rel='icon' href='icon.ico'><base href='/assets/'>`, "https://example.com/assets/icon.ico"},
		{"首个基址", `<base href='/a/'><base href='/b/'><link rel='icon' href='icon.ico'>`, "https://example.com/a/icon.ico"},
		{"实体与签名参数", `<link rel='icon' href='/icon%2Fblue.ico?token=a%2Bb+z&amp;next=https://cdn.example.com//x#part'>`, "https://example.com/icon%2Fblue.ico?token=a%2Bb+z&next=https://cdn.example.com//x"},
		{"路径连续斜线", `<link rel='icon' href='/assets//icon.ico'>`, "https://example.com/assets//icon.ico"},
		{"协议相对", `<link href='//cdn.example.com/icon.ico' rel='icon'>`, "https://cdn.example.com/icon.ico"},
		{"优先明确图标", `<meta property='og:image' content='/photo.ico'><link rel='icon' href='/favicon.png'>`, "https://example.com/favicon.png"},
		{"ICO优先", `<link rel='icon' href='/first.png'><link rel='icon' href='/second.ico?v=1'>`, "https://example.com/second.ico?v=1"},
		{"同级顺序稳定", `<link rel='icon' href='/first.png'><link rel='icon' href='/second.png'>`, "https://example.com/first.png"},
		{"微软图标", `<meta content='/tile.png' NAME='msapplication-TileImage'>`, "https://example.com/tile.png"},
		{"触屏图标", `<link sizes='180x180' href='/touch.png' rel='apple-touch-icon'>`, "https://example.com/touch.png"},
		{"社交图片后备", `<meta content='/social.png' property='og:image'>`, "https://example.com/social.png"},
		{"长签名地址", `<link rel='icon' href='/icon.ico?token=` + strings.Repeat("a", 16384) + `'>`, "https://example.com/icon.ico?token=" + strings.Repeat("a", 16384)},
		{"截断的内联声明", `<link rel='icon' href='data:image/png;base64,` + strings.Repeat("YWJj", 65536), "https://example.com/favicon.ico"},
		{"忽略清单", `<link rel='manifest' href='/site.webmanifest'>`, "https://example.com/favicon.ico"},
		{"忽略注释脚本", `<!-- <link rel="icon" href="/comment.ico"> --><script>const s='<link rel="icon" href="/script.ico">';</script><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"忽略无效协议", `<link rel='icon' href='javascript:alert(1)'><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"Unicode索引", strings.Repeat("İ", 100) + `<link rel="icon" href="/real.png">`, "https://example.com/real.png"},
		{"带引号的结束符", `<link title='a>b' rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"无引号属性", `<link href=/real.ico rel=icon>`, "https://example.com/real.ico"},
		{"重复属性", `<link href='/real.ico' href='/later.ico' rel='icon'>`, "https://example.com/real.ico"},
		{"实体歧义", `<link rel='icon' href='/real.ico?x=1&notit=2'>`, "https://example.com/real.ico?x=1&notit=2"},
		{"候选优先级提升", `<meta property='og:image' content='/same.png'><link rel='icon' href='/other.png'><link rel='icon' href='/same.png'>`, "https://example.com/other.png"},
		{"非标准注释结束", `<!-- example --!><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"模板内伪图标", `<template><link rel='icon' href='/template.ico'></template><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"文本区伪图标", `<textarea><link rel='icon' href='/text.ico'></textarea><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"脚本双重转义", `<script><!--<script></script><link rel='icon' href='/fake.ico'>--></script><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"纯文本元素", `<plaintext><link rel='icon' href='/text.ico'></plaintext><link rel='icon' href='/later.ico'>`, "https://example.com/favicon.ico"},
		{"相似标签名", `<linké rel='icon' href='/fake.ico'><link rel='icon' href='/real.png'>`, "https://example.com/real.png"},
		{"无图标", `<title>页面</title>`, "https://example.com/favicon.ico"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 20; i++ {
				if got := GetIconURL(page, tc.body); got != tc.want {
					t.Fatalf("图标地址: got=%q want=%q", got, tc.want)
				}
			}
		})
	}
}

// 标题取第一个 HTML <title> 元素，与浏览器的 document.title 相同。
func TestPageTitleHTMLRules(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"普通标题", `<html><head><title>控制台</title></head></html>`, "控制台"},
		{"脚本写入的标题", `<script>document.write("<title>" + ID_VC_Welcome + "</title>");</script>`, ""},
		{"脚本之后的标题", `<script>document.write("<title>" + name + "</title>");</script><title>控制台</title>`, "控制台"},
		{"带属性", `<title lang="en">Sign in</title>`, "Sign in"},
		{"带引号的结束符", `<title data-text="a>b">控制台</title>`, "控制台"},
		{"大小写与空白", "<TITLE\n ID='t' >控制台</Title\n>", "控制台"},
		{"相似标签名", `<titlebar>窗口</titlebar><title>控制台</title>`, "控制台"},
		{"脚本字符串中的标题", `<script>var page = '<title>示例</title>';</script><title>控制台</title>`, "控制台"},
		{"脚本模板字符串中的标题", "<script>const page = `<head><title>${name}</title></head>`</script><title>控制台</title>", "控制台"},
		{"模板脚本中的标题", `<script type="text/template"><title>{{name}}</title></script><title>控制台</title>`, "控制台"},
		{"注释中的标题", `<!-- <title>旧标题</title> --><title>新标题</title>`, "新标题"},
		{"只有注释中的标题", `<!-- <title>旧标题</title> -->`, ""},
		{"条件注释", `<!--[if lt IE 9]><title>浏览器过旧</title><![endif]--><title>控制台</title>`, "控制台"},
		{"样式中的标题", `<style>/* <title>样式</title> */</style><title>控制台</title>`, "控制台"},
		{"文本区中的标题", `<textarea><title>示例</title></textarea><title>控制台</title>`, "控制台"},
		{"属性中的标题", `<div data-tpl="<title>属性</title>"></div><title>控制台</title>`, "控制台"},
		{"模板中的标题", `<template><title>模板</title></template><title>控制台</title>`, "控制台"},
		{"禁用脚本时的标题", `<noscript><title>请启用 JavaScript</title></noscript><title>控制台</title>`, "控制台"},
		{"SVG 说明", `<svg viewBox="0 0 8 8"><title>徽标</title><path d=""/></svg><title>控制台</title>`, "控制台"},
		{"只有 SVG 说明", `<body><svg><g><title>徽标</title></g></svg></body>`, ""},
		{"SVG 自闭合元素", `<svg><title/><script/><style/></svg><title>控制台</title>`, "控制台"},
		{"自闭合 SVG", `<svg/><title>控制台</title>`, "控制台"},
		{"嵌套 SVG", `<svg><svg></svg><title>徽标</title></svg><title>控制台</title>`, "控制台"},
		{"SVG 未闭合", `<body><svg viewBox="0 0 8 8"><path d="M0"></path><p>提示</p><title>控制台</title>`, "控制台"},
		{"SVG 未闭合于外层元素", `<div><svg><path d="M0"></div><title>控制台</title>`, "控制台"},
		{"SVG 未闭合时的字体标签", `<svg><font color="red">提示</font><title>控制台</title>`, "控制台"},
		{"SVG 自带的字体元素", `<svg><font><title>徽标</title></font></svg><title>控制台</title>`, "控制台"},
		{"SVG 样式中的标签写法", `<svg><style><![CDATA[ /* <p> */ a > b {} ]]></style><title>徽标</title></svg><title>控制台</title>`, "控制台"},
		{"SVG 内嵌 HTML 中的段落", `<svg><foreignObject><p>提示</p></foreignObject><title>徽标</title></svg><title>控制台</title>`, "控制台"},
		{"SVG 内嵌 HTML 中的标题", `<svg><foreignObject><title>控制台</title></foreignObject></svg>`, "控制台"},
		{"SVG 属性值末尾的斜杠", `<svg class=a/><title>徽标</title></svg><title>控制台</title>`, "控制台"},
		{"SVG 无值属性后自闭合", `<svg hidden/><title>控制台</title>`, "控制台"},
		{"模板中的 SVG 未闭合", `<template><svg></template><title>控制台</title>`, "控制台"},
		{"SVG 中的模板", `<svg><template><title>徽标</title></template></svg><title>控制台</title>`, "控制台"},
		{"MathML 中的 HTML 说明", `<math><mtext><p>x</p></mtext><title>公式</title></math><title>控制台</title>`, "控制台"},
		{"MathML 说明", `<math><title>公式</title></math><title>控制台</title>`, "控制台"},
		{"标题内的标签是文本", `<title>a <b>粗体</b> <!-- c --></title>`, "a <b>粗体</b> <!-- c -->"},
		{"空标题", `<title></title><title>后一个</title>`, ""},
		{"多个标题取第一个", `<title>前一个</title><title>后一个</title>`, "前一个"},
		{"未闭合", `<title>被截断的标题`, ""},
		{"结束标签被截断", `<title>被截断的标题</titl`, ""},
		{"结束标签缺少尖括号", `<title>被截断的标题</title`, ""},
		{"开始标签被截断", `<title lang="en`, ""},
		{"实体", `<title class="t">A &amp; B&nbsp;C</title>`, "A & B C"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PageTitle([]byte(tc.body), "text/html; charset=utf-8"); got != tc.want {
				t.Fatalf("标题: got=%q want=%q", got, tc.want)
			}
		})
	}
}

// 脚本中 document.title 的取舍：只有把括号内的字符串字面量直接赋给它时才是标题，比较语句、函数参数、变量名、
// 拼接与正文、注释、字符串里的写法都不是。<title> 比脚本给出的文字长 30 字节以上时才会用到脚本。
func TestPageTitleScriptAssignment(t *testing.T) {
	const static = "综合业务管理平台登录入口 - 统一身份认证"
	for _, tc := range []struct{ name, body, want string }{
		{"括号内的字面量", `<script>document.title = ("控制台")</script>`, "控制台"},
		{"单引号、分号与空白", "<script>\n  window.document.title=( '控制台  首页' ) ; init()</script>", "控制台 首页"},
		{"模板字符串", "<script>document.title = (`控制台`)\nrun()</script>", "控制台"},
		{"转义字符", `<script>document.title = ("\u63a7\u5236\u53f0")</script>`, "控制台"},
		{"函数中的赋值", `<script>window.onload = function () { document.title = ("控制台") }</script>`, "控制台"},
		{"比较语句之后的赋值", `<script>if (document.title == "x") { alert(1) } document.title = ("控制台");</script>`, "控制台"},
		{"注释之后的赋值", "<script>// document.title = (\"旧标题\")\ndocument.title = (\"控制台\")</script>", "控制台"},
		{"比较语句", `<script>if(document.title=="x"){alert(1)}</script>`, static},
		{"比较后调用函数", `<script>if (document.title === '') { setTitle(name) }</script>`, static},
		{"函数参数", `<script>document.title = getText("登录")</script>`, static},
		{"函数的变量参数", `<script>document.title = decodeURIComponent(name);</script>`, static},
		{"选择器", `<script>document.title = $("#name").text();</script>`, static},
		{"括号内的变量", `<script>document.title = (siteName)</script>`, static},
		{"括号内的表达式", `<script>document.title = ("控制台" + version)</script>`, static},
		{"括号之后拼接", `<script>document.title = ("控制台") + version</script>`, static},
		{"条件表达式", `<script>document.title = ("控制台") ? a : b</script>`, static},
		{"带插值的模板字符串", "<script>document.title = (`${name} 控制台`)</script>", static},
		{"字面量文字里的括号", `<script>document.title = "控制台(测试)";</script>`, static},
		{"条件分支", `<script>if (expired) { document.title = ("会话已过期") }</script>`, static},
		{"不带花括号的条件分支", `<script>if (expired) document.title = ("会话已过期");</script>`, static},
		{"短路求值", `<script>expired && (document.title = ("会话已过期"))</script>`, static},
		{"读取标题", `<script>var old = document.title; if (old == "") { track("空标题") }</script>`, static},
		{"追加文字", `<script>document.title += (" 未读")</script>`, static},
		{"其他窗口的标题", `<script>opener.document.title = ("控制台")</script>`, static},
		{"标题的属性", `<script>document.title.text = ("控制台")</script>`, static},
		{"空字面量", `<script>document.title = ("")</script>`, static},
		{"脚本注释", `<script>/* document.title = ("旧标题") */</script>`, static},
		{"脚本字符串", `<script>var tip = 'document.title = ("示例")';</script>`, static},
		{"页面注释", `<!-- <script>document.title = ("旧标题")</script> -->`, static},
		{"正文中的代码示例", `<pre>document.title = ("示例")</pre>`, static},
		{"文本区中的代码示例", `<textarea><script>document.title = ("示例")</script></textarea>`, static},
		{"模板中的脚本", `<template><script>document.title = ("示例")</script></template>`, static},
		{"禁用脚本时的内容", `<noscript><script>document.title = ("示例")</script></noscript>`, static},
		{"不执行的脚本类型", `<script type="text/template">document.title = ("示例")</script>`, static},
		{"外链脚本中的内容", `<script src="/app.js">document.title = ("示例")</script>`, static},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, body := range []string{
				"<html><head><title>" + static + "</title></head><body>" + tc.body + "</body></html>",
				"<title>" + static + "</title>" + tc.body,
			} {
				if got := PageTitle([]byte(body), "text/html; charset=utf-8"); got != tc.want {
					t.Fatalf("标题: got=%q want=%q", got, tc.want)
				}
			}
		})
	}
	// <title> 不比脚本给出的文字长 30 字节以上、为空或不存在时，不取脚本中的文字。
	for body, want := range map[string]string{
		`<title>控制台首页</title><script>document.title = ("控制台")</script>`: "控制台首页",
		`<title></title><script>document.title = ("控制台")</script>`:      "",
		`<script>document.title = ("控制台")</script>`:                     "",
	} {
		if got := PageTitle([]byte(body), "text/html; charset=utf-8"); got != want {
			t.Fatalf("标题: body=%q got=%q want=%q", body, got, want)
		}
	}
}

func TestICPVisibleTextVariants(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"普通文本", "京ICP备12345678号", "京ICP备12345678号"},
		{"嵌套标签", `<a href='https://beian.miit.gov.cn/'><b>京ICP</b><span>备12345678</span>号-2</a>`, "京ICP备12345678号-2"},
		{"数字实体", `<p>&#20140;ICP&#22791;12345678&#21495;</p>`, "京ICP备12345678号"},
		{"十六进制实体", `<p>&#x4eac;&#x49;&#x43;&#x50;&#x5907;12345678&#x53f7;</p>`, "京ICP备12345678号"},
		{"空白分隔", "<p>京 I C P 备&nbsp; 1234 5678 号 - 2</p>", "京ICP备12345678号-2"},
		{"全角字符", "<p>京ＩＣＰ备１２３４５６７８号－２</p>", "京ICP备12345678号-2"},
		{"混合宽度字母", "<p>京IＣP备12345678号</p>", "京ICP备12345678号"},
		{"GB18030全角字母", "<p>\xbe\xa9\xa3\xc9\xa3\xc3\xa3\xd0\xb1\xb8" + "12345678" + "\xba\xc5</p>", "京ICP备12345678号"},
		{"保留大小写", "<p>备案号：京iCp备12345678号</p>", "京iCp备12345678号"},
		{"经营许可证", "<p>沪ICP证123456号</p>", "沪ICP证123456号"},
		{"传统字号", "<p>京ICP備12345678號</p>", "京ICP备12345678号"},
		{"前置网站序号", "<p>粤ICP备12345678-2号</p>", "粤ICP备12345678-2号"},
		{"多重序号", "<p>粤ICP备12345678-2号-3</p>", "粤ICP备12345678-2号-3"},
		{"零宽分隔", "<p>京I\u200bC\ufeffP备12345678号</p>", "京ICP备12345678号"},
		{"字母分隔标签", "<p>京I<b>C</b><span>P</span>备12345678号</p>", "京ICP备12345678号"},
		{"模板中的样例", "<template><p>京ICP备12345678号</p></template>", ""},
		{"脚本双重转义", "<script><!--<script></script>京ICP备00000000号--></script><p>京ICP备12345678号</p>", "京ICP备12345678号"},
		{"官网链接优先", `<p>京ICP备11111111号</p><a HREF = '//BEIAN.MIIT.GOV.CN/'>沪ICP备22222222号</a>`, "沪ICP备22222222号"},
		{"无效候选之后", `<p>ICP号，京ICP备12345678号</p>`, "京ICP备12345678号"},
		{"其他登记号", `<a href='https://beian.miit.gov.cn/'>其他登记号</a>`, ""},
		{"脚本样例", `<script>const example="京ICP备12345678号";</script><p>普通页面</p>`, ""},
		{"注释样例", `<!-- 京ICP备12345678号 -->`, ""},
		{"样式样例", `<style>body:after{content:'京ICP备12345678号'}</style>`, ""},
		{"属性样例", `<div data-example='京ICP备12345678号'>普通页面</div>`, ""},
		{"禁止跨段拼接", `<p>京ICP</p><p>备12345678号</p>`, ""},
		{"非法文件后缀", `<a href='https://beian.miit.gov.cn/'>京ICP备12345678号.js</a>`, ""},
		{"超长号码", "<p>京ICP备" + strings.Repeat("1", 1000) + "号</p>", ""},
		{"虚假官网域名", `<p>沪ICP备22222222号</p><a href='https://beian.miit.gov.cn.evil.example.com/'>京ICP备11111111号</a>`, "沪ICP备22222222号"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, got := range []string{ExtractICPRecord(tc.body), ExtractICPRecordFromBody([]byte(tc.body))} {
				if got != tc.want {
					t.Fatalf("备案号: got=%q want=%q", got, tc.want)
				}
			}
		})
	}
}

func TestGonganVisibleTextVariants(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"普通文本", "京公网安备 11010502012345号", "京公网安备11010502012345号"},
		{"紧挨数字", "<p>沪公网安备31010402001234号</p>", "沪公网安备31010402001234号"},
		{"嵌套标签", `<a href="https://beian.mps.gov.cn/#/query/webSearch?code=11010502012345"><img src="/ga.png"><b>京</b>公网安备 <span>1101050201</span>2345号</a>`, "京公网安备11010502012345号"},
		{"数字实体", "<p>&#31908;&#20844;&#32593;&#23433;&#22791;44030502000001&#21495;</p>", "粤公网安备44030502000001号"},
		{"空白分隔", "<p>京 公网安备&nbsp; 1101 0502 0123 45 号</p>", "京公网安备11010502012345号"},
		{"全角数字", "<p>京公网安备１１０１０５０２０１２３４５号</p>", "京公网安备11010502012345号"},
		{"繁体字", "<p>京公網安備11010502012345號</p>", "京公网安备11010502012345号"},
		{"零宽分隔", "<p>京公网\u200b安备1101050201\ufeff2345号</p>", "京公网安备11010502012345号"},
		{"GB18030", "<p>\xbe\xa9\xb9\xab\xcd\xf8\xb0\xb2\xb1\xb8" + "11010502012345" + "\xba\xc5</p>", "京公网安备11010502012345号"},
		{"官网链接优先", `<p>浙公网安备33010602011111号</p><a href='//WWW.BEIAN.GOV.CN/portal/registerSystemInfo'>浙公网安备33010602022222号</a>`, "浙公网安备33010602022222号"},
		{"虚假官网域名", `<p>浙公网安备33010602011111号</p><a href='https://beian.mps.gov.cn.evil.example.com/'>浙公网安备33010602022222号</a>`, "浙公网安备33010602011111号"},
		{"无效候选之后", "<p>公网安备号：待审核，京公网安备11010502012345号</p>", "京公网安备11010502012345号"},
		{"与 ICP 并列", "<footer>京ICP备12345678号-1 京公网安备11010502012345号</footer>", "京公网安备11010502012345号"},
		{"缺少省份", "<p>公网安备11010502012345号</p>", ""},
		{"缺少字号", "<p>京公网安备11010502012345</p>", ""},
		{"位数不足", "<p>京公网安备1101050201234号</p>", ""},
		{"位数过多", "<p>京公网安备110105020123450号</p>", ""},
		{"禁止跨段拼接", "<p>京公网安备</p><p>11010502012345号</p>", ""},
		{"模板中的样例", "<template><p>京公网安备11010502012345号</p></template>", ""},
		{"脚本样例", `<script>const example="京公网安备11010502012345号";</script><p>普通页面</p>`, ""},
		{"注释样例", "<!-- 京公网安备11010502012345号 -->", ""},
		{"样式样例", "<style>body:after{content:'京公网安备11010502012345号'}</style>", ""},
		{"属性样例", "<div title='京公网安备11010502012345号'>普通页面</div>", ""},
		{"无记录", "<p>京ICP备12345678号</p>", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractGonganRecordFromBody([]byte(tc.body)); got != tc.want {
				t.Fatalf("公安联网备案号: got=%q want=%q", got, tc.want)
			}
		})
	}
}

// 标题位于不同位置与没有标题的大正文；取标题的耗时不随其后的正文增长。
func BenchmarkPageTitle(b *testing.B) {
	rich := strings.Repeat(`<div class="row"><a href="/item?id=1">普通内容</a></div>`, 2<<20/68)
	script := strings.Repeat("function f(a,b){return a<b?a:b}\n", 2<<20/32)
	for name, body := range map[string]string{
		"Head":           `<!DOCTYPE html><html><head><meta charset="utf-8"><title>控制台</title></head><body>` + rich,
		"HeadAttributes": `<!DOCTYPE html><html><head><meta charset="utf-8"><title lang="zh">控制台</title></head><body>` + rich,
		"AfterScript":    `<html><head><script>` + script + `</script><title>控制台</title></head></html>`,
		"AfterBody":      `<html><body>` + rich + `<title>控制台</title></body></html>`,
		"ScriptOnly":     `<html><body>` + rich + `<script>document.write("<title>" + name + "</title>")</script>`,
		"NoTitle":        `<html><body>` + rich,
		"Unclosed":       `<html><head><title>` + rich,
	} {
		b.Run(name, func(b *testing.B) {
			data := []byte(body)
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				PageTitle(data, "text/html; charset=utf-8")
			}
		})
	}
}

func BenchmarkMetadataExtraction(b *testing.B) {
	padding := strings.Repeat("x", 256<<10)
	for name, body := range map[string]string{
		"IconSmall":        `<html><head><link rel="icon" href="/favicon.ico"></head></html>`,
		"IconLarge":        `<html><head><link rel="icon" href="/favicon.ico"></head><body>` + padding + `</body></html>`,
		"IconRich":         `<html><head><link rel="icon" href="/favicon.ico"></head><body>` + strings.Repeat(`<div><span>普通内容</span></div>`, 8000) + `</body></html>`,
		"ICPPlain":         `<p>京ICP备12345678号</p>`,
		"ICPLarge":         `<html><body>` + padding + `<p>京ICP备12345678号</p></body></html>`,
		"ICPEntity":        `<a href="https://beian.miit.gov.cn/">&#20140;ICP&#22791;12345678&#21495;</a>`,
		"ICPWithoutRecord": strings.Repeat(`<div><span>普通正文</span></div>`, 8000),
		"GonganPlain":      `<p>京公网安备 11010502012345号</p>`,
		"GonganLarge":      `<html><body>` + padding + `<p>京公网安备 11010502012345号</p></body></html>`,
		"GonganNoRecord":   strings.Repeat(`<div><span>普通正文</span></div>`, 8000),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for i := 0; i < b.N; i++ {
				switch {
				case strings.HasPrefix(name, "Icon"):
					GetIconURL("https://example.com/app/login.html", body)
				case strings.HasPrefix(name, "Gongan"):
					ExtractGonganRecordFromBody([]byte(body))
				default:
					ExtractICPRecord(body)
				}
			}
		})
	}
}
