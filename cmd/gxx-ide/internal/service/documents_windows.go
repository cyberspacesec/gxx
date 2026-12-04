//go:build windows

package service

import "golang.org/x/sys/windows"

// documentsDir 返回用户的“文档”文件夹。文档文件夹可能被 OneDrive 或组策略重定向，
// 因此按已知文件夹 ID 查询，不拼接 %USERPROFILE%\Documents。
func documentsDir() string {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_Documents, 0); err == nil && dir != "" {
		return dir
	}
	return homeDocumentsDir()
}
