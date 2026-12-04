package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cyberspacesec/gxx/cmd/gxx-ide/internal/model"
)

// isolateUserDirs 把工作目录与用户主目录换成临时目录，返回二者。Windows 的文稿目录按已知文件夹
// 查询，不随环境变量变化，测试中改为 <主目录>/Documents。
func isolateUserDirs(t *testing.T) (cwd, home string) {
	t.Helper()
	cwd, home = t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	saved := userDocumentsDir
	userDocumentsDir = homeDocumentsDir
	t.Cleanup(func() { userDocumentsDir = saved })
	return cwd, home
}

func TestDefaultDirPrefersRulesNearWorkingDirectory(t *testing.T) {
	cwd, _ := isolateUserDirs(t)
	rules := filepath.Join(cwd, "fingerYaml")
	if err := os.MkdirAll(filepath.Join(rules, "web-server"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "web-server", "nginx.yaml"), []byte("id: nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := NewLibraryService().DefaultDir(); !sameDir(got, rules) {
		t.Fatalf("DefaultDir() = %s, want %s", got, rules)
	}
}

// 工作目录下没有规则时不在工作目录创建目录：以管理员身份运行的 Windows 程序工作目录是
// C:\Windows\System32，旧版本会在那里建 fingerYaml。
func TestDefaultDirDoesNotCreateInWorkingDirectory(t *testing.T) {
	cwd, home := isolateUserDirs(t)
	if err := os.Mkdir(filepath.Join(cwd, "fingerYaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "Documents"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := NewLibraryService().DefaultDir()
	want := filepath.Join(home, "Documents", "GXX", "fingerYaml")
	if !sameDir(got, want) {
		t.Fatalf("DefaultDir() = %s, want %s", got, want)
	}
	if !isDir(want) {
		t.Fatalf("DefaultDir() did not create %s", want)
	}
	entries, err := os.ReadDir(cwd)
	if err != nil || len(entries) != 1 {
		t.Fatalf("working directory changed: %v %v", entries, err)
	}
}

// 读写文件前还没有选择过目录时，只登记已存在的默认目录，不创建目录。
func TestLoadWithoutRootDoesNotCreateDefaultDir(t *testing.T) {
	_, home := isolateUserDirs(t)
	outside := filepath.Join(t.TempDir(), "a.yaml")
	if err := os.WriteFile(outside, []byte("id: a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewLibraryService()
	if _, err := s.Load(outside); err == nil {
		t.Fatal("Load outside every chosen directory succeeded")
	}
	if err := s.Save(&model.SaveYAMLInput{Path: outside, Content: "id: b\n"}); err == nil {
		t.Fatal("Save outside every chosen directory succeeded")
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("home directory changed: %v", entries)
	}
}

func sameDir(a, b string) bool {
	ai, errA := os.Stat(a)
	bi, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ai, bi)
}
