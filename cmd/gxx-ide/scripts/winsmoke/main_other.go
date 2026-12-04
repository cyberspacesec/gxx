//go:build !windows

// winsmoke 只在 Windows 上运行，见 main.go。
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "winsmoke 只能在 Windows 上运行")
	os.Exit(2)
}
