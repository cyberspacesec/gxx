// Package handler 提供 GXX IDE HTTP API 的 Gin handler。
//
// 每个 handler 仅做参数解析与统一响应转换，业务逻辑全部委托给 internal/service。
// swagger 注释紧邻函数声明，便于 swag init 一次生成完整 OpenAPI 文档。
package handler

import (
	"github.com/gin-gonic/gin"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/response"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/service"
)

// Handlers 聚合全部 handler，便于在 router 中按需绑定。
type Handlers struct {
	Request *RequestHandler
	YAML    *YAMLHandler
	Finger  *FingerHandler
	CEL     *CELHandler
	Library *LibraryHandler
}

// NewHandlers 创建 Handlers。library 与桌面窗口共用，使系统对话框中选择的文件和目录可以通过 API 访问。
func NewHandlers(library *service.LibraryService) *Handlers {
	return &Handlers{
		Request: &RequestHandler{Svc: service.NewRequestService()},
		YAML:    &YAMLHandler{Svc: service.NewYAMLService()},
		Finger:  &FingerHandler{Svc: service.NewFingerService()},
		CEL:     &CELHandler{Svc: service.NewCELService()},
		Library: &LibraryHandler{Svc: library},
	}
}

// RequestHandler 处理请求测试 API。
type RequestHandler struct {
	Svc *service.RequestService
}

// Send godoc
//
//	@Summary		发送 HTTP 请求获取响应
//	@Description	用 sdk.SendRequest 按规则请求的方式发送：URL 模式与 HTTP 规则相同，Raw 模式与 raw 规则相同；提取标题、Server、证书与图标哈希
//	@Tags			request
//	@Accept			json
//	@Produce		json
//	@Param			payload	body		model.SendRequestInput			true	"请求选项"
//	@Success		200		{object}	response.APIResponse{data=model.SendRequestOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Failure		500		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/request/send [post]
func (h *RequestHandler) Send(c *gin.Context) {
	var in model.SendRequestInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	out, err := h.Svc.Send(c.Request.Context(), &in)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, out)
}

// YAMLHandler 处理 YAML 校验 API。
type YAMLHandler struct {
	Svc *service.YAMLService
}

// Validate godoc
//
//	@Summary		校验指纹 YAML
//	@Description	用 SDK 严格校验规则：errors 使规则无法加载或求值，warnings 是不符合指纹标准格式的地方，均带字段路径与行列号
//	@Tags			yaml
//	@Accept			json
//	@Produce		json
//	@Param			payload	body		model.ValidateYAMLInput			true	"YAML 内容"
//	@Success		200		{object}	response.APIResponse{data=model.ValidateYAMLOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/yaml/validate [post]
func (h *YAMLHandler) Validate(c *gin.Context) {
	var in model.ValidateYAMLInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	response.OK(c, h.Svc.Validate(in.Content))
}

// FingerHandler 处理指纹运行 API。
type FingerHandler struct {
	Svc *service.FingerService
}

// Run godoc
//
//	@Summary		对目标运行一条指纹规则
//	@Description	用 SDK 按扫描的方式只执行这条规则，返回每条子规则的结果、证据、输出、失败原因与全部交换记录
//	@Tags			finger
//	@Accept			json
//	@Produce		json
//	@Param			payload	body		model.RunFingerprintInput		true	"运行参数"
//	@Success		200		{object}	response.APIResponse{data=model.RunFingerprintOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Failure		500		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/finger/run [post]
func (h *FingerHandler) Run(c *gin.Context) {
	var in model.RunFingerprintInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	out, err := h.Svc.Run(c.Request.Context(), &in)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, out)
}

// CELHandler 处理 CEL 调试 API。
type CELHandler struct {
	Svc *service.CELService
}

// Evaluate godoc
//
//	@Summary		CEL 表达式调试求值
//	@Description	用 sdk.EvaluateExpression 在给定的 request、response 与 set 变量上求值表达式：CEL 环境、自定义函数与派生字段的构造与扫描相同，返回结果、类型与匹配证据
//	@Tags			cel
//	@Accept			json
//	@Produce		json
//	@Param			payload	body		model.EvaluateCELInput			true	"表达式 + 变量"
//	@Success		200		{object}	response.APIResponse{data=model.EvaluateCELOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/cel/evaluate [post]
func (h *CELHandler) Evaluate(c *gin.Context) {
	var in model.EvaluateCELInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	out, err := h.Svc.Evaluate(c.Request.Context(), &in)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, out)
}

// LibraryHandler 处理指纹库 API。
type LibraryHandler struct {
	Svc *service.LibraryService
}

// DefaultDir godoc
//
//	@Summary		查询默认指纹库目录
//	@Tags			library
//	@Produce		json
//	@Success		200		{object}	response.APIResponse{data=model.PathOutput}
//	@Security		ApiToken
//	@Router			/api/v1/library/default [get]
func (h *LibraryHandler) DefaultDir(c *gin.Context) {
	response.OK(c, model.PathOutput{Path: h.Svc.DefaultDir()})
}

// Open godoc
//
//	@Summary		打开指纹目录
//	@Description	登记目录为可读写的指纹目录并返回绝对路径，rootDir 为空时使用默认目录；不读取规则
//	@Tags			library
//	@Accept			json
//	@Produce		json
//	@Param			payload	body		model.OpenLibraryInput			true	"目录"
//	@Success		200		{object}	response.APIResponse{data=model.PathOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/library/open [post]
func (h *LibraryHandler) Open(c *gin.Context) {
	var in model.OpenLibraryInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	path, err := h.Svc.OpenRoot(in.RootDir)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, model.PathOutput{Path: path})
}

// List godoc
//
//	@Summary		列出指纹目录下的全部规则
//	@Description	逐个文件用 SDK 校验并读取规则元数据（产品、厂商、分类、服务、标签等），并检查跨文件的规则标识重复与产品声明冲突
//	@Tags			library
//	@Produce		json
//	@Param			rootDir	query		string	false	"指纹目录，默认 fingerYaml/"
//	@Success		200		{object}	response.APIResponse{data=model.LibraryCatalog}
//	@Failure		400		{object}	response.APIResponse
//	@Failure		500		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/library/list [get]
func (h *LibraryHandler) List(c *gin.Context) {
	var in model.ListLibraryInput
	if err := c.ShouldBindQuery(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	out, err := h.Svc.Catalog(c.Request.Context(), in.RootDir)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, out)
}

// Load godoc
//
//	@Summary		读取 YAML 文件
//	@Tags			library
//	@Produce		json
//	@Param			path	query		string	true	"文件路径，须位于已选择的指纹目录内"
//	@Success		200		{object}	response.APIResponse{data=model.LoadYAMLOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Failure		500		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/library/load [get]
func (h *LibraryHandler) Load(c *gin.Context) {
	out, err := h.Svc.Load(c.Query("path"))
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, out)
}

// Save godoc
//
//	@Summary		保存 YAML 文件
//	@Description	原子写入；引擎无法加载的内容（YAML 无法解析、不支持的请求类型）不会写入
//	@Tags			library
//	@Accept			json
//	@Produce		json
//	@Param			payload	body		model.SaveYAMLInput				true	"保存参数"
//	@Success		200		{object}	response.APIResponse{data=model.PathOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Failure		500		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/library/save [post]
func (h *LibraryHandler) Save(c *gin.Context) {
	var in model.SaveYAMLInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	if err := h.Svc.Save(&in); err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, model.PathOutput{Path: in.Path})
}

// Delete godoc
//
//	@Summary		删除 YAML 文件
//	@Tags			library
//	@Produce		json
//	@Param			path	query		string	true	"要删除的文件路径"
//	@Success		200		{object}	response.APIResponse{data=model.PathOutput}
//	@Failure		400		{object}	response.APIResponse
//	@Failure		500		{object}	response.APIResponse
//	@Security		ApiToken
//	@Router			/api/v1/library/delete [delete]
func (h *LibraryHandler) Delete(c *gin.Context) {
	path := c.Query("path")
	if err := h.Svc.Delete(path); err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, model.PathOutput{Path: path})
}
