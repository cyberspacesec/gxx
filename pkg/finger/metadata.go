package finger

// Metadata 展示规则来源和检测依据，不暴露表达式树及执行状态。
type Metadata struct {
	ID         string
	Info       Info
	Source     Source
	Expression string
	Detection  []DetectionRule
}

// DetectionRule 是一条子规则的检测依据；Transport 为子规则的请求类型，空串表示 http。
type DetectionRule struct {
	Key        string
	Transport  string
	Method     string
	Path       string
	Expression string
	Output     map[string]string
}

// NewMetadata 返回规则的元数据副本：引用列表与输出映射不与规则共享，检测依据按子规则顺序。
func NewMetadata(fg *Finger) Metadata {
	result := Metadata{ID: fg.Id, Info: fg.Info, Source: fg.Source, Expression: fg.Expression}
	result.Info.Reference = append([]string(nil), fg.Info.Reference...)
	result.Detection = make([]DetectionRule, len(fg.Rules))
	for position, subrule := range fg.Rules {
		value := DetectionRule{Key: subrule.Key, Transport: subrule.Value.Request.Type, Method: subrule.Value.Request.Method,
			Path: subrule.Value.Request.Path, Expression: subrule.Value.Expression}
		for _, output := range subrule.Value.Output {
			key, keyOK := output.Key.(string)
			expression, expressionOK := output.Value.(string)
			if keyOK && expressionOK {
				if value.Output == nil {
					value.Output = make(map[string]string)
				}
				value.Output[key] = expression
			}
		}
		result.Detection[position] = value
	}
	return result
}
