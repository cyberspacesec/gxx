/*
Package runner 指纹规则集（实例化）。

每个 Runner 持有独立的 *FingerStore；加载成功后整体发布只读规则快照。
*/
package runner

import (
	"bytes"
	"fmt"
	fingerYaml "github.com/cyberspacesec/gxx/fingerYaml"
	"github.com/cyberspacesec/gxx/pkg/cel"
	"github.com/cyberspacesec/gxx/pkg/finger"
	"github.com/cyberspacesec/gxx/types"
	"github.com/cyberspacesec/gxx/utils/common"
	"github.com/cyberspacesec/gxx/utils/logger"
	iofs "io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// FingerStore 指纹规则集合实例。
type FingerStore struct {
	mu              sync.RWMutex
	fingers         []*finger.Finger
	plans           []fingerExecutionPlan
	webPlans        []fingerExecutionPlan // 目标已确认是 HTTP 服务时执行的规则
	log             logger.Sink
	captureEvidence bool
	// policy 与 check 在每次加载时检查；失败时保留原规则集。
	policy finger.RulePolicy
	check  func([]*finger.Finger) error
}

// 执行清单与只读规则快照同时发布，按连续索引取得程序及调度条件。
type fingerExecutionPlan struct {
	finger    *finger.Finger
	prepared  *cel.PreparedLibrary
	cacheOnly bool
	// required 是总表达式成立时必须成立的子规则，任一条不成立即可结束这条指纹的评估。
	required []string
	// service 为 true 表示内置库中只连接扫描目标本身、识别非 HTTP 服务的 TCP 规则：目标是
	// HTTP 服务，或首段数据表明是其他协议时，不需要再连接。
	service bool
}

// NewFingerStore 创建空 store。
func NewFingerStore(logs ...logger.Sink) *FingerStore {
	log := logger.Current()
	if len(logs) > 0 && logs[0] != nil {
		log = logs[0]
	}
	return &FingerStore{log: log}
}

// Load 加载指纹规则。解析失败时保留原规则集，成功后整体替换。
func (fs *FingerStore) Load(options types.YamlFingerType) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	var next []*finger.Finger

	if options.FS != nil {
		if options.PocFile != "" || options.PocYaml != "" {
			return fmt.Errorf("规则文件系统不能与规则目录或文件同时指定")
		}
		root := options.Root
		if root == "" {
			root = "."
		}
		if !iofs.ValidPath(root) {
			return fmt.Errorf("规则目录 %q 不是有效的文件系统路径", options.Root)
		}
		err := iofs.WalkDir(options.FS, root, func(path string, d iofs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !common.IsYamlFile(path) {
				return nil
			}
			content, err := iofs.ReadFile(options.FS, path)
			if err != nil {
				return fmt.Errorf("读取 %s: %w", path, err)
			}
			relative := strings.TrimPrefix(strings.TrimPrefix(path, root), "/")
			if root == "." {
				relative = path
			}
			poc, err := finger.Parse(content, relative)
			if err != nil {
				return fmt.Errorf("读取 %s: %w", path, err)
			}
			next = append(next, poc)
			return nil
		})
		if err != nil {
			return err
		}
		if len(next) == 0 {
			return fmt.Errorf("规则文件系统的 %s 中未找到有效的 yaml 规则", root)
		}
		return fs.commit(next)
	}

	if options.PocFile == "" && options.PocYaml == "" {
		fs.log.Info("使用默认指纹库")
		fin, err := fingerYaml.GetFingerYaml()
		if err != nil {
			return fmt.Errorf("加载嵌入指纹库失败: %w", err)
		}
		next = fin
		return fs.commit(next)
	}

	if options.PocFile != "" {
		fs.log.Info("加载yaml文件目录：%s", options.PocFile)
		err := filepath.WalkDir(options.PocFile, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && common.IsYamlFile(path) {
				poc, err := finger.Read(path)
				if err != nil {
					return fmt.Errorf("读取 %s: %w", path, err)
				}
				if poc != nil {
					relative, err := filepath.Rel(options.PocFile, path)
					if err != nil {
						return err
					}
					poc.Source.Path = filepath.ToSlash(relative)
					next = append(next, poc)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		// 显式指定目录却未解析出任何规则时报错，避免静默加载 0 条规则（旧行为会让扫描永不命中）。
		if len(next) == 0 {
			return fmt.Errorf("指纹目录 %s 中未找到有效的 yaml 规则", options.PocFile)
		}
		return fs.commit(next)
	}

	if options.PocYaml != "" {
		fs.log.Info("加载yaml文件：%s", options.PocYaml)
		if !common.IsYamlFile(options.PocYaml) {
			return fmt.Errorf("%s 不是有效的yaml文件", options.PocYaml)
		}
		poc, err := finger.Read(options.PocYaml)
		if err != nil {
			return fmt.Errorf("读取yaml文件出错: %w", err)
		}
		if poc != nil {
			next = append(next, poc)
		}
	}
	if len(next) == 0 {
		return fmt.Errorf("指纹文件 %s 未解析出有效规则", options.PocYaml)
	}
	return fs.commit(next)
}

// commit 检查规则策略与规则集后整体替换规则集；调用方持有写锁。
func (fs *FingerStore) commit(next []*finger.Finger) error {
	if err := finger.CheckLibraryPolicy(next, fs.policy); err != nil {
		return err
	}
	if fs.check != nil {
		if err := fs.check(next); err != nil {
			return err
		}
	}
	fs.fingers = next
	fs.prepare()
	return nil
}

func (fs *FingerStore) executionSnapshot() []fingerExecutionPlan {
	all, _ := fs.executionSnapshots()
	return all
}

// executionSnapshots 返回同一次加载的两份清单：全部规则，以及目标是 HTTP 服务时执行的规则。
func (fs *FingerStore) executionSnapshots() (all, web []fingerExecutionPlan) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.plans, fs.webPlans
}

// prepare 只编译无动态声明的规则，动态 set/output 保持执行时的类型推导行为。
//
// 执行清单把不能只靠已缓存首页批量求值的规则排在前面（同类规则之间保持规则库顺序）：
// 它们要发自己的请求，先派发能让网络等待与可批量规则的求值重叠，扫描耗时不随规则文件
// 在库中的排列而变。规则元数据仍按规则库顺序返回；命中结果在汇总时排序，与派发顺序无关。
func (fs *FingerStore) prepare() {
	plans := make([]fingerExecutionPlan, len(fs.fingers))
	for i, fg := range fs.fingers {
		plans[i].finger = fg
		plans[i].service = fg.Source.Builtin && connectsTargetOnly(fg) && !declaresHTTPService(fg)
		if len(fg.Rules) > 1 {
			plans[i].required = requiredRules(fg)
		}
		if len(fg.Set) > 0 {
			continue
		}
		keys := make([]string, 0, len(fg.Rules))
		expressions := make([]string, 0, len(fg.Rules)+1)
		dynamic := false
		for _, rule := range fg.Rules {
			keys = append(keys, rule.Key)
			expressions = append(expressions, rule.Value.Expression)
			if len(rule.Value.Output) > 0 {
				dynamic = true
			}
		}
		if dynamic {
			continue
		}
		expressions = append(expressions, fg.Expression)
		if plan, err := cel.PrepareLibrary(keys, expressions, fs.captureEvidence); err == nil {
			plans[i].prepared = plan
			plans[i].cacheOnly = plan.BatchSafe() && hasOnlyRootRequests(fg)
		}
	}
	slices.SortStableFunc(plans, func(a, b fingerExecutionPlan) int {
		switch {
		case !a.cacheOnly && b.cacheOnly:
			return -1
		case a.cacheOnly && !b.cacheOnly:
			return 1
		}
		return 0
	})
	fs.plans = plans
	fs.webPlans = slices.DeleteFunc(slices.Clone(plans), func(plan fingerExecutionPlan) bool { return plan.service })
}

// requiredRules 返回总表达式成立时必须成立的子规则。
func requiredRules(fg *finger.Finger) []string {
	keys := make([]string, 0, len(fg.Rules))
	for _, rule := range fg.Rules {
		keys = append(keys, rule.Key)
	}
	return cel.RequiredRules(fg.Expression, keys)
}

// connectsTargetOnly 报告指纹是否只含连接扫描目标本身的 TCP 子规则（没有写 host）。
func connectsTargetOnly(fg *finger.Finger) bool {
	for _, rule := range fg.Rules {
		request := rule.Value.Request
		if !strings.EqualFold(strings.TrimSpace(request.Type), common.TcpType) || strings.TrimSpace(request.Host) != "" {
			return false
		}
	}
	return len(fg.Rules) > 0
}

// declaresHTTPService 报告规则声明的服务是否可能就是 HTTP；没有声明服务时无法判断，按可能处理。
func declaresHTTPService(fg *finger.Finger) bool {
	return len(fg.Info.Services) == 0 || slices.ContainsFunc(fg.Info.Services, func(service finger.Service) bool {
		return strings.Contains(strings.ToLower(service.Protocol), "http")
	})
}

// serviceOpenings 是能够确定服务协议的首段数据。
var serviceOpenings = []struct {
	prefix    string
	protocols []string
}{
	{"SSH-", []string{"ssh"}},
	{"220 ", []string{"ftp", "smtp"}},
	{"220-", []string{"ftp", "smtp"}},
	{"-ERR", []string{"redis", "pop3"}},
	{"-NOAUTH", []string{"redis"}},
	{"-DENIED", []string{"redis"}},
	{"+OK", []string{"pop3"}},
	{"* OK", []string{"imap"}},
	{"RFB ", []string{"vnc"}},
	{"HTTP/", []string{"http"}},
	{"\x15\x03", []string{"tls"}}, // TLS 告警：端口只接受 TLS
}

// openingProtocols 按目标最先发来的数据判断服务协议，无法确定时返回 nil。
func openingProtocols(opening []byte) []string {
	for _, known := range serviceOpenings {
		if bytes.HasPrefix(opening, []byte(known.prefix)) {
			return known.protocols
		}
	}
	return nil
}

// identifies 报告规则声明的服务是否属于 protocols；protocols 为 nil 表示协议未知，任何规则都可能适用。
func (p fingerExecutionPlan) identifies(protocols []string) bool {
	return protocols == nil || !p.service || slices.ContainsFunc(p.finger.Info.Services, func(service finger.Service) bool {
		return slices.Contains(protocols, strings.ToLower(strings.TrimSpace(service.Protocol)))
	})
}

func hasOnlyRootRequests(fg *finger.Finger) bool {
	for _, rule := range fg.Rules {
		req := rule.Value.Request
		path := strings.TrimSpace(req.Path)
		if !strings.EqualFold(req.Method, "GET") || req.Type != "" && !strings.EqualFold(req.Type, common.HttpType) || path != "" && path != "/" || !req.ShouldFollowRedirects() || len(req.Headers) != 0 || req.Body != "" || req.Raw != "" {
			return false
		}
	}
	return true
}

// Count 返回当前指纹数量。
func (fs *FingerStore) Count() int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return len(fs.fingers)
}

// Metadata 返回独立的元数据副本，不暴露可修改的执行规则。
func (fs *FingerStore) Metadata() []finger.Metadata {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	result := make([]finger.Metadata, len(fs.fingers))
	for index, rule := range fs.fingers {
		result[index] = finger.NewMetadata(rule)
	}
	return result
}
