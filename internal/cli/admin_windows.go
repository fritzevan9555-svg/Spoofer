//go:build windows

package cli

import "syscall"

var (
	shell32Cli        = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin = shell32Cli.NewProc("IsUserAnAdmin")
)

// isAdmin reports whether the process is elevated. Applying a spoof writes to
// HKLM and patches boot sectors, both of which require an elevated token.
func isAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}
