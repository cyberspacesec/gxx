//go:build !windows

package service

// documentsDir 返回用户的文稿目录 ~/Documents，不存在时返回用户主目录。
func documentsDir() string { return homeDocumentsDir() }
