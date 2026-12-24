//go:build !windows

package cli

// isAdmin reports whether the process may write to HKLM. On non-Windows
// platforms there is no elevation concept, so everything is allowed.
func isAdmin() bool { return true }
