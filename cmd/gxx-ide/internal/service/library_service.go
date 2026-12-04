package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cyberspacesec/gxx/sdk"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/response"
)

const (
	// libraryDirName 是指纹库目录名，与引擎内置库 fingerYaml/ 相同。
	libraryDirName = "fingerYaml"
	// maxYAMLSize 是单个规则文件的大小上限。
	maxYAMLSize = 4 << 20
	// maxLibraryFiles 是一次列出的文件数上限，避免误选很大的目录时长时间无响应。
	maxLibraryFiles = 20000
	// tempPrefix 是保存时写入的临时文件前缀，列出目录时跳过。
	tempPrefix = ".gxx-"
)

// LibraryService 管理本地指纹目录：列出并分类规则、读取、保存与删除。只能访问用户
// 显式选择过的目录（列出的目录、默认目录、系统对话框中选择的文件或目录）。
type LibraryService struct {
	mu    sync.RWMutex
	roots map[string]struct{}
}

// NewLibraryService 返回 LibraryService。
func NewLibraryService() *LibraryService { return &LibraryService{roots: make(map[string]struct{})} }

// DefaultDir 返回默认指纹库目录，不存在时创建。
//
// 依次查找当前工作目录与可执行文件所在目录（含上三级，覆盖在仓库内运行与 macOS .app
// 包外的同级目录）下含有规则的 fingerYaml/。都没有时使用用户文稿目录下的 GXX/fingerYaml，
// 文稿目录不可写时（如 Windows 的受控文件夹访问）使用用户配置目录下的 GXX/fingerYaml。
// 不在工作目录或程序目录下创建：从访达启动的 .app 工作目录是 /，Windows 上以管理员身份
// 运行时工作目录是 C:\Windows\System32，程序目录也常常不可写。
func (s *LibraryService) DefaultDir() string {
	dir := defaultLibraryDir(true)
	_ = s.allowRoot(dir)
	return dir
}

// defaultLibraryDir 按 DefaultDir 的顺序查找默认指纹库目录；create 为 false 时只返回已存在的
// 目录，找不到时返回空串。
func defaultLibraryDir(create bool) string {
	if dir := findRuleDir(); dir != "" {
		return dir
	}
	candidates := userLibraryDirs()
	for _, dir := range candidates {
		if isDir(dir) {
			return dir
		}
	}
	if !create {
		return ""
	}
	for _, dir := range candidates {
		if os.MkdirAll(dir, 0o755) == nil {
			return dir
		}
	}
	return candidates[0]
}

// findRuleDir 返回当前工作目录或可执行文件所在目录附近第一个含有规则的 fingerYaml/。
func findRuleDir() string {
	cwd, _ := os.Getwd()
	exeDir := ""
	if exePath, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exePath)
	}
	for _, base := range []string{cwd, exeDir} {
		if base == "" {
			continue
		}
		for _, up := range []string{".", "..", "../..", "../../.."} {
			candidate := filepath.Join(base, up, libraryDirName)
			if isDir(candidate) && containsYAML(candidate) {
				if abs, err := filepath.Abs(candidate); err == nil {
					return abs
				}
				return candidate
			}
		}
	}
	return ""
}

// userDocumentsDir 返回用户文稿目录（见 documents_*.go）；测试替换为临时目录。
var userDocumentsDir = documentsDir

// userLibraryDirs 返回用户目录下可作默认指纹库的位置：文稿目录优先，其次用户配置目录。
func userLibraryDirs() []string {
	dirs := []string{filepath.Join(userDocumentsDir(), "GXX", libraryDirName)}
	if config, err := os.UserConfigDir(); err == nil {
		dirs = append(dirs, filepath.Join(config, "GXX", libraryDirName))
	}
	return dirs
}

// homeDocumentsDir 返回 ~/Documents，不存在时返回用户主目录。
func homeDocumentsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return os.TempDir()
	}
	if docs := filepath.Join(home, "Documents"); isDir(docs) {
		return docs
	}
	return home
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func containsYAML(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return filepath.SkipAll
		}
		if !d.IsDir() && isYAMLPath(path) {
			found = true
		}
		return nil
	})
	return found
}

// isYAMLPath 判断路径是否为 .yaml / .yml 文件。
func isYAMLPath(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// AllowFile 登记用户在系统对话框中选择的规则文件所在的目录，之后可以读取、保存该目录内的规则。
func (s *LibraryService) AllowFile(path string) error {
	if !isYAMLPath(path) {
		return response.NewBadRequest("仅支持 YAML 指纹文件")
	}
	return s.allowRoot(filepath.Dir(path))
}

// AllowDir 登记用户在系统对话框中选择的目录。
func (s *LibraryService) AllowDir(dir string) error { return s.allowRoot(dir) }

// OpenRoot 登记 dir 为指纹目录并返回其绝对路径；dir 为空时使用默认目录。前端启动时用它
// 恢复上次使用的目录（目录登记只保存在进程内存中）。
func (s *LibraryService) OpenRoot(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return s.DefaultDir(), nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", response.NewBadRequest(fmt.Sprintf("解析目录失败: %v", err))
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", response.NewBadRequest(fmt.Sprintf("%s 不是可访问的目录", abs))
	}
	if err := s.allowRoot(abs); err != nil {
		return "", err
	}
	return abs, nil
}

// allowRoot 登记用户显式选定的目录；目录必须存在。
func (s *LibraryService) allowRoot(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return err
	}
	_ = root.Close()
	s.mu.Lock()
	s.roots[abs] = struct{}{}
	s.mu.Unlock()
	return nil
}

// openPath 返回包含 path 的已登记目录及 path 在其中的相对路径。通过 os.Root 访问，
// 符号链接等不能逃出该目录。
func (s *LibraryService) openPath(path string) (*os.Root, string, string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, "", "", response.NewBadRequest("路径不能为空")
	}
	if !isYAMLPath(path) {
		return nil, "", "", response.NewBadRequest("仅支持 YAML 指纹文件")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", "", err
	}
	s.mu.RLock()
	empty := len(s.roots) == 0
	s.mu.RUnlock()
	if empty {
		// 还没有选择过目录时允许访问已存在的默认目录；读写文件不创建目录。
		if dir := defaultLibraryDir(false); dir != "" {
			_ = s.allowRoot(dir)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for dir := range s.roots {
		rel, err := filepath.Rel(dir, abs)
		if err != nil || !filepath.IsLocal(rel) {
			continue
		}
		root, err := os.OpenRoot(dir)
		return root, rel, abs, err
	}
	return nil, "", "", response.NewBadRequest("文件不在已选择的指纹目录内")
}

// readFile 读取目录内的普通 YAML 文件，超过 maxYAMLSize 时报错。
func readFile(root *os.Root, rel string) ([]byte, error) {
	file, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, response.NewBadRequest("只能读取普通 YAML 文件")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxYAMLSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxYAMLSize {
		return nil, response.NewBadRequest("YAML 文件超过 4 MiB 上限")
	}
	return data, nil
}

// Load 读取 path 指定的 YAML 文件。
func (s *LibraryService) Load(path string) (*model.LoadYAMLOutput, error) {
	root, rel, abs, err := s.openPath(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := readFile(root, rel)
	if err != nil {
		return nil, err
	}
	return &model.LoadYAMLOutput{Path: abs, Content: string(data)}, nil
}

// Save 在已选择的目录内原子替换文件，写入失败不会破坏原有内容。引擎无法加载的内容
// （YAML 无法解析、不支持的请求类型）不会写入，以免整个目录无法加载。
func (s *LibraryService) Save(in *model.SaveYAMLInput) error {
	if in == nil {
		return response.NewBadRequest("缺少保存参数")
	}
	root, rel, _, err := s.openPath(in.Path)
	if err != nil {
		return err
	}
	defer root.Close()
	if len(in.Content) > maxYAMLSize {
		return response.NewBadRequest("YAML 文件超过 4 MiB 上限")
	}
	for _, d := range sdk.ValidateRule([]byte(in.Content), sdk.ValidateOptions{}) {
		if d.Severity == "error" {
			return response.NewBadRequest("规则无法加载，未保存：" + d.Message)
		}
	}
	mode := os.FileMode(0o644)
	if info, err := root.Lstat(rel); err == nil {
		if in.CreateOnly {
			return response.NewConflict("同名文件已存在：" + filepath.Base(rel))
		}
		if !info.Mode().IsRegular() {
			return response.NewBadRequest("只能写入普通 YAML 文件")
		}
		mode = info.Mode().Perm()
	}
	dir := filepath.Dir(rel)
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if in.CreateOnly {
		return createFile(root, rel, in.Content)
	}
	temp := filepath.Join(dir, tempPrefix+rand.Text())
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer root.Remove(temp)
	_, writeErr := io.WriteString(f, in.Content)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return root.Rename(temp, rel)
}

// createFile 以独占方式创建新文件并写入内容：文件已存在时（大小写不敏感的文件系统上包括大小写
// 不同的同名文件）返回 409，不会覆盖。写入失败时删除未写完的文件。
func createFile(root *os.Root, rel, content string) error {
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return response.NewConflict("同名文件已存在：" + filepath.Base(rel))
	}
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(f, content)
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = root.Remove(rel)
	}
	return writeErr
}

// Delete 删除已选择目录内的 YAML 文件。
func (s *LibraryService) Delete(path string) error {
	root, rel, _, err := s.openPath(path)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return response.NewBadRequest("只能删除普通 YAML 文件")
	}
	return root.Remove(rel)
}

// Catalog 列出 rootDir（为空时为默认目录）下全部 .yaml / .yml 文件，逐个用 sdk.InspectRule
// 校验并读取规则元数据，再检查跨文件的规则标识重复与产品声明冲突。隐藏目录（如 .git）不列出。
func (s *LibraryService) Catalog(ctx context.Context, rootDir string) (*model.LibraryCatalog, error) {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = s.DefaultDir()
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, response.NewBadRequest(fmt.Sprintf("解析目录失败: %v", err))
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, response.NewBadRequest(fmt.Sprintf("访问 %s 失败: %v", absRoot, err))
	}
	if !info.IsDir() {
		return nil, response.NewBadRequest(fmt.Sprintf("%s 不是目录", absRoot))
	}
	if err := s.allowRoot(absRoot); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var files []model.RuleFile
	walkErr := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !isYAMLPath(rel) || strings.HasPrefix(d.Name(), tempPrefix) {
			return nil
		}
		if len(files) >= maxLibraryFiles {
			return fmt.Errorf("目录中的 YAML 文件超过 %d 个，请选择更具体的指纹目录", maxLibraryFiles)
		}
		file := model.RuleFile{Path: filepath.Join(absRoot, filepath.FromSlash(rel)), RelPath: rel, Name: d.Name()}
		if stat, err := d.Info(); err == nil {
			file.SizeBytes = stat.Size()
			file.ModifiedAt = stat.ModTime().Format(time.RFC3339)
		}
		files = append(files, file)
		return nil
	})
	if walkErr != nil {
		return nil, response.NewBadRequest(fmt.Sprintf("遍历 %s 失败: %v", absRoot, walkErr))
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), max(len(files), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				describeFile(root, &files[index])
			}
		}()
	}
feed:
	for index := range files {
		select {
		case jobs <- index:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return &model.LibraryCatalog{Root: absRoot, Files: files, Issues: libraryIssues(files)}, nil
}

// describeFile 读取单个文件并用 sdk.InspectRule 严格校验、读取规则元数据；无法加载的规则只有诊断。
func describeFile(root *os.Root, file *model.RuleFile) {
	file.Errors, file.Warnings = []model.Diagnostic{}, []model.Diagnostic{}
	data, err := readFile(root, filepath.FromSlash(file.RelPath))
	if err != nil {
		file.Errors = append(file.Errors, model.Diagnostic{Code: "read", Message: err.Error()})
		return
	}
	inspection := sdk.InspectRule(data, sdk.ValidateOptions{Strict: true})
	file.Errors, file.Warnings = splitDiagnostics(inspection.Diagnostics)
	if inspection.Metadata != nil {
		file.Rule = ruleSummary(*inspection.Metadata)
	}
}

// ruleSummary 把 SDK 的规则元数据转为 API 模型。
func ruleSummary(rule sdk.RuleMetadata) *model.RuleSummary {
	info := rule.Info
	summary := &model.RuleSummary{ID: info.ID, Name: info.Name, Author: info.Author, Description: info.Description,
		Tags: info.Tags, References: info.References, Created: info.Created, Verified: info.Verified,
		Product: convertProduct(info.Product), Metadata: info.Metadata, Transport: rule.Transport,
		Expression: rule.Expression, Missing: rule.MissingMetadata, SubRules: make([]string, 0, len(rule.Detection))}
	for _, service := range info.Services {
		summary.Services = append(summary.Services, model.Service{Protocol: service.Protocol, Transport: service.Transport, Ports: service.Ports})
	}
	for _, detection := range rule.Detection {
		summary.SubRules = append(summary.SubRules, detection.Key)
	}
	if summary.Transport == "" {
		summary.Transport = "http"
	}
	return summary
}

// libraryIssues 检查跨文件的问题：多个文件使用同一规则标识；同一产品标识在多条规则中的
// 声明不一致（与引擎整体加载目录时的检查相同，比较规范化后的产品声明）。
func libraryIssues(files []model.RuleFile) []model.LibraryIssue {
	issues := []model.LibraryIssue{}
	byID := map[string][]string{}
	type declaration struct {
		path    string
		product *model.Product
	}
	byProduct := map[string][]declaration{}
	for _, file := range files {
		if file.Rule == nil {
			continue
		}
		if file.Rule.ID != "" {
			byID[file.Rule.ID] = append(byID[file.Rule.ID], file.Path)
		}
		if product := file.Rule.Product; product != nil && product.ID != "" {
			byProduct[product.ID] = append(byProduct[product.ID], declaration{file.Path, product})
		}
	}
	for _, id := range sortedKeys(byID) {
		if paths := byID[id]; len(paths) > 1 {
			issues = append(issues, model.LibraryIssue{Code: "duplicate-id", Message: fmt.Sprintf("规则标识 %q 被 %d 个文件使用", id, len(paths)), Paths: paths})
		}
	}
	for _, id := range sortedKeys(byProduct) {
		declarations := byProduct[id]
		first := declarations[0]
		for _, other := range declarations[1:] {
			if field := differentProductField(first.product, other.product); field != "" {
				issues = append(issues, model.LibraryIssue{Code: "product-conflict",
					Message: fmt.Sprintf("产品 %q 的 %s 在两条规则中不一致，同一产品的声明须完全相同", id, field),
					Paths:   []string{first.path, other.path}})
			}
		}
	}
	return issues
}

// differentProductField 返回两个产品声明第一个不同的字段，相同时返回空串；
// 比较的字段与引擎的产品冲突检查一致。
func differentProductField(a, b *model.Product) string {
	switch {
	case a.Name != b.Name:
		return "name"
	case a.Vendor != b.Vendor:
		return "vendor"
	case a.Category != b.Category:
		return "category"
	case a.Identity != b.Identity:
		return "identity"
	case a.Assurance != b.Assurance:
		return "assurance"
	case !slices.Equal(a.Tags, b.Tags):
		return "tags"
	case !slices.Equal(a.Aliases, b.Aliases):
		return "aliases"
	case !slices.Equal(a.CPE, b.CPE):
		return "cpe"
	case !slices.Equal(a.References, b.References):
		return "references"
	case a.Description != b.Description:
		return "description"
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
