//go:build !windows

package spoof

import "fmt"

// RebootNow is a no-op off Windows.
func RebootNow() error {
	return fmt.Errorf("reboot is only supported on Windows")
}
