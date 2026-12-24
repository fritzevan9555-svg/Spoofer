//go:build linux

package cli

import "golang.org/x/sys/unix"

// ttyGetRequest is the termios "get" ioctl request for this platform.
const ttyGetRequest = unix.TCGETS
