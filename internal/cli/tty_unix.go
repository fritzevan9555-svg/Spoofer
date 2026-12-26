//go:build !windows

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// isInteractive reports whether the process has a terminal attached, which is
// what makes the no-argument one-shot spoof safe to run interactively.
func isInteractive() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), ttyGetRequest)
	return err == nil
}
