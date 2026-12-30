//go:build !windows

package spoof

// DriverStatusLine is a no-op off Windows (no kernel driver there).
func DriverStatusLine() string { return "" }
