//go:build windows

package cli

import (
	"syscall"
	"unsafe"
)

var (
	kernel32Cli        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32Cli.NewProc("GetConsoleMode")
)

// isInteractive reports whether the process has a terminal attached, which is
// what makes the no-argument one-shot spoof safe to run interactively.
// Double-clicking the exe from Explorer gets a console; redirecting output
// does not.
func isInteractive() bool {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(
		uintptr(syscall.Stdout),
		uintptr(unsafe.Pointer(&mode)),
	)
	return r != 0
}
