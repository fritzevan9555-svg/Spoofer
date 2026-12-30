//go:build windows && amd64

package spoof

// cpuidLeaf executes the CPUID instruction with the given leaf/subleaf. The
// implementation is in cpuid_amd64_windows.s (internal ABI0 wrapper).
func cpuidLeaf(leaf, sub uint32) (eax, ebx, ecx, edx uint32)

// cpuidSupported reports whether runtime CPUID read-back is available.
func cpuidSupported() bool { return true }

func init() { cpuIDNativeLeaf = cpuidLeaf }
