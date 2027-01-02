package spoof

import (
	"os"
	"strings"
	"testing"
)

// TestEPTDriverInvariants pins the C-side EPT/shim constants that the Go
// planner cannot exercise on a macOS test host: the VMX setup in
// driver/hypervisor.c is only compiled by scripts/builddrv.sh (CI). This
// golden-source test fails if a future edit drifts the EPTP mask, the
// MMCONFIG leaf permissions, the degrade fail-safe, or the Wave-5 MSR/CR
// traps.
func TestEPTDriverInvariants(t *testing.T) {
	b, err := os.ReadFile("../../driver/hypervisor.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		// EPTP: MT_WB | PWL_4 | AD (0x5E) — identity map, 4-level paging.
		"0x5E",
		// Identity leaves: RWX|MT_WB|A|D.
		"0x307",
		// MMCONFIG windows punched to 4KB PTs, read-only-ish MMIO leaves.
		"0x300",
		// Unknown fault degrades EPT instead of crashing the guest.
		"HvEptDegrade",
		"g_HvEptDegrades",
		// Wave 4 secondary ATA channel.
		"0x170u",
		"0x376u",
		// Wave 5: MSR bitmaps (4 pages) + CR-access exits + VMXON exit.
		"CPU_BASED_USE_MSR_BITMAPS",
		"CPU_BASED_CR_ACCESS",
		"EXIT_VMXON",
		"EXIT_MSR_READ",
		// Wave 5: TPM DID_VID and GPU expansion-ROM EPT windows.
		"HvEptFindTpmBar",
		"HvEptFindGpuRom",
		"IsRom",
		"IsTpm",
		// Wave 6: raw-controller EPT windows + RDTSC timing jitter.
		"HvEptFindMmio",
		"IsNvme",
		"IsDead",
		"EXIT_RDTSC",
		"CPU_BASED_RDTSC_EXIT",
		"IsAhci",
		"HvEptFindMmio(1u, 6u, 0x24u, 4u)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("driver/hypervisor.c missing invariant %q", want)
		}
	}
}

func TestEPTStateHeaderInvariants(t *testing.T) {
	b, err := os.ReadFile("../../driver/hypervisor.h")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{"EptEnabled", "EptDegrades", "MsrTrapped", "CrTrapped", "SPOOF_CPUID_MAX_ENTRIES 64"} {
		if !strings.Contains(src, want) {
			t.Errorf("driver/hypervisor.h missing %q", want)
		}
	}
}
