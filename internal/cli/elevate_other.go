//go:build !windows

package cli

import "io"

// relaunchElevated is a no-op on non-Windows platforms: there is no elevation
// concept there (isAdmin always reports true), so no caller ever gets here.
// It exists so the shared call sites compile everywhere.
func relaunchElevated(args []string, stdout io.Writer) bool { return false }
