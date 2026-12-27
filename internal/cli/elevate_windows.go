//go:build windows

package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const (
	swShowNormal = 1
	// ShellExecuteW returns an HINSTANCE > 32 on success; values <= 32 are
	// error codes (SE_ERR_ACCESSDENIED = 5 is what a declined UAC prompt
	// yields for the "runas" verb).
	shellExecErrMax = 32
	// envElevatedTried marks the process (and its ShellExecute children,
	// which inherit the environment) as "already relaunched once", so a
	// broken elevation path can never loop.
	envElevatedTried = "MSFIRMWARE_ELEVATION_TRIED"
)

var (
	shell32Elevate   = syscall.NewLazyDLL("shell32.dll")
	procShellExecute = shell32Elevate.NewProc("ShellExecuteW")
)

// relaunchElevated re-executes this exact command line with the "runas"
// verb: Windows shows a UAC prompt and starts the child elevated in its own
// console window. The child inherits our environment (including the
// no-loop guard) and the same arguments, so it redoes this invocation from
// the top — now with an elevated token.
//
// The child runs asynchronously: ShellExecuteW gives us no process handle to
// wait on, so the parent reports success and exits while the elevated window
// does the work. Returns false when no relaunch happened (guard tripped,
// UAC declined, or spawn failed) so the caller can fall back to guidance.
func relaunchElevated(args []string, stdout io.Writer) bool {
	if os.Getenv(envElevatedTried) == "1" {
		return false // already relaunched once; do not loop
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return false
	}
	exePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return false
	}
	var paramsPtr *uint16
	if len(args) > 0 {
		quoted := make([]string, len(args))
		for i, a := range args {
			quoted[i] = quoteArg(a)
		}
		paramsPtr, err = syscall.UTF16PtrFromString(strings.Join(quoted, " "))
		if err != nil {
			return false
		}
	}

	// Set BEFORE the call, not after: ShellExecuteW hands the child the
	// caller's current environment block, so the guard has to already be in
	// it when the child starts. Setting it after success would leave the
	// child unguarded (loop risk) and setting it on failure is harmless —
	// the parent falls through to guidance and exits without retrying.
	os.Setenv(envElevatedTried, "1")
	r, _, _ := procShellExecute.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(paramsPtr)),
		0,
		swShowNormal,
	)
	if r <= shellExecErrMax {
		// r == 5 (SE_ERR_ACCESSDENIED) means the user declined the UAC
		// prompt; anything else is a spawn failure. Either way, fall
		// through to the guidance path rather than looping.
		return false
	}
	fmt.Fprintln(stdout, "Administrator access needed — a UAC prompt will appear.")
	fmt.Fprintln(stdout, "The spoof continues in the new window that opens.")
	return true
}
