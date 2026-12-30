//go:build windows && !amd64

package spoof

// cpuidLeaf has no arm64 implementation yet; verify falls back to the plan
// presence checks without executing CPUID.
func cpuidLeaf(leaf, sub uint32) (eax, ebx, ecx, edx uint32) { return 0, 0, 0, 0 }

func cpuidSupported() bool { return false }

func init() { cpuIDNativeLeaf = cpuidLeaf }
