package sdk

import "github.com/cyberspacesec/gxx/pkg/finger"

// PageMetadata 是从页面正文提取的元数据，提取方式与扫描相同。
type PageMetadata struct {
	Title  string `json:"title"`            // 与 TargetResult.Title 相同，见 ExtractPageMetadata
	ICP    string `json:"icp,omitempty"`    // 与 TargetResult.ICP 相同的备案号
	Gongan string `json:"gongan,omitempty"` // 与 TargetResult.Gongan 相同的公安联网备案号
}

// ExtractPageMetadata 从调用方已经取得的页面正文提取标题、ICP 备案号与公安联网备案号，不发出请求，
// 不需要 Engine。body 是解码分块与压缩后的响应正文（如 HTTPResponse.Body、Exchange.ResponseBody，
// 或浏览器渲染后的 HTML），contentType 是 Content-Type 响应头，可以为空。
//
// 规则与扫描相同：正文按 contentType 与 <meta charset> 声明的字符集解码为 UTF-8，未声明时合法 UTF-8
// 原样使用、其余按 GB18030 解码；标题取 <title> 与脚本中 document.title 给出的标题，两种备案号的识别
// 范围见网站元数据识别文档。与扫描唯一的不同：页面通过同一资产上的 i18n 脚本设置标题时，扫描会读取
// 该脚本取标题，ExtractPageMetadata 不发请求，返回正文本身给出的标题。不判断正文是不是 HTML；返回的
// 字符串不引用 body。
func ExtractPageMetadata(body []byte, contentType string) PageMetadata {
	return PageMetadata{
		Title:  finger.PageTitle(body, contentType),
		ICP:    finger.ExtractICPRecordFromBody(body),
		Gongan: finger.ExtractGonganRecordFromBody(body),
	}
}
