package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// ---- SCPD (CPUID leaf overrides) ----

func TestCPUIDSpoofRoundTrip(t *testing.T) {
	leaves := []CpuIdLeafOverride{
		{Leaf: 0x80000002, RegMask: cpuIdRegEax | cpuIdRegEbx | cpuIdRegEcx | cpuIdRegEdx, Eax: 0x65746E49, Ebx: 0x6C65746E, Ecx: 0x65726F6E, Edx: 0x69656E69},
		{Leaf: 0x1, RegMask: cpuIdRegEax, Eax: 0x00060671},
	}
	data := CPUIDSpoofFor(leaves)
	if data == nil {
		t.Fatal("CPUIDSpoofFor returned nil")
	}
	if string(data[0:4]) != "SCPD" {
		t.Errorf("magic = %q", data[0:4])
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != cpuIdPlanVersion {
		t.Errorf("version = %d", v)
	}
	got, err := ParseCPUIDSpoof(data)
	if err != nil {
		t.Fatalf("ParseCPUIDSpoof: %v", err)
	}
	if len(got) != len(leaves) {
		t.Fatalf("entry count = %d, want %d", len(got), len(leaves))
	}
	for i := range leaves {
		if got[i] != leaves[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], leaves[i])
		}
	}
	// Reserved bytes stay zero.
	if binary.LittleEndian.Uint32(data[12+12:12+16]) != 0 {
		t.Error("reserved bytes not zero")
	}
	// Empty plan -> nil section.
	if CPUIDSpoofFor(nil) != nil {
		t.Error("empty plan should build nil")
	}
	// Truncated input errors.
	if _, err := ParseCPUIDSpoof(data[:6]); err == nil {
		t.Error("truncated header should error")
	}
	if _, err := ParseCPUIDSpoof(append(data, data[12:20]...)); err != nil {
		t.Errorf("over-long input should still parse: %v", err)
	}
}

func TestPlanCPUIDSpoofBrandAndSignature(t *testing.T) {
	real := &model.Report{CPU: model.CPU{
		Model:     "13th Gen Intel Core i7-13700K",
		Processor: "Intel64 Family 6 Model 151 Stepping 2",
	}}
	spoofed := &model.Report{CPU: model.CPU{
		Model:     "14th Gen Intel Core i9-14900K",
		Processor: "Intel64 Family 6 Model 183 Stepping 1",
	}}
	leaves := planCPUIDSpoof(real, spoofed)
	if len(leaves) != 5 { // 3 brand leaves + 1 signature leaf + 1 hypervisor leaf
		t.Fatalf("leaf count = %d, want 5", len(leaves))
	}
	// Brand leaves carry the spoofed model, NUL-padded to 48 bytes.
	brand := padCPUIDBrand(spoofed.CPU.Model)
	for i := 0; i < 3; i++ {
		l := leaves[i]
		if l.Leaf != 0x80000002+uint32(i) {
			t.Errorf("leaf = %#x", l.Leaf)
		}
		if l.RegMask != cpuIdRegEax|cpuIdRegEbx|cpuIdRegEcx|cpuIdRegEdx {
			t.Errorf("regmask = %#x", l.RegMask)
		}
		off := i * 16
		if l.Eax != binary.LittleEndian.Uint32(brand[off:off+4]) ||
			l.Edx != binary.LittleEndian.Uint32(brand[off+12:off+16]) {
			t.Errorf("brand leaf %d mismatch", i)
		}
	}
	// Signature leaf: display Family 6 Model 183 Stepping 1 reconstructs to
	// base model 3 + extended model 0xB -> EAX 0x000606B1... wait: model 183 =
	// 0xB7 -> base 7, ext 0xB. stepping 1. family 6 -> base 6.
	// EAX = stepping(1) | baseModel(7)<<4 | baseFamily(6)<<8 | extModel(0xB)<<16 | extFamily(0)<<20
	//     = 0x000B0671
	sig := leaves[4]
	if sig.Leaf != 0x1 || sig.RegMask != cpuIdRegEax {
		t.Fatalf("signature leaf = %+v", sig)
	}
	if sig.Eax != 0x000B0671 {
		t.Errorf("signature EAX = %#08x, want 0x000B0671", sig.Eax)
	}
}

func TestPlanCPUIDSpoofAutoKeepsReal(t *testing.T) {
	// Identical reports (auto profile keeps the real CPU): only the
	// hypervisor-signature leaf is patched (the shim hides itself).
	r := &model.Report{CPU: model.CPU{
		Model:     "13th Gen Intel Core i7-13700K",
		Processor: "Intel64 Family 6 Model 151 Stepping 2",
	}}
	leaves := planCPUIDSpoof(r, r)
	if len(leaves) != 1 {
		t.Fatalf("auto profile should produce only the hypervisor leaf, got %d", len(leaves))
	}
	if leaves[0].Leaf != 0x40000000 {
		t.Errorf("leaf = %#x, want 0x40000000", leaves[0].Leaf)
	}
	if leaves[0].RegMask != cpuIdRegEax|cpuIdRegEbx|cpuIdRegEcx|cpuIdRegEdx ||
		leaves[0].Eax != 0 || leaves[0].Ebx != 0 || leaves[0].Ecx != 0 || leaves[0].Edx != 0 {
		t.Errorf("hypervisor leaf should zero all registers: %+v", leaves[0])
	}
	if leaves := planCPUIDSpoof(nil, r); len(leaves) != 0 {
		t.Error("nil report should produce no leaves")
	}
}

// withNativeLeaf swaps cpuIDNativeLeaf for the test and restores it.
func withNativeLeaf(t *testing.T, fake func(uint32, uint32) (uint32, uint32, uint32, uint32)) {
	t.Helper()
	prev := cpuIDNativeLeaf
	cpuIDNativeLeaf = fake
	t.Cleanup(func() { cpuIDNativeLeaf = prev })
}

func TestPlanCPUIDSpoofTopologyAndClocks(t *testing.T) {
	// Fake native: leaf 1 EBX low16 = 0x0800 (CLFLUSH line 64 + brand index 0).
	withNativeLeaf(t, func(leaf, sub uint32) (uint32, uint32, uint32, uint32) {
		if leaf == 1 {
			return 0, 0x00000800, 0, 0xFF
		}
		return 0, 0, 0, 0
	})
	real := &model.Report{CPU: model.CPU{
		Model: "13th Gen Intel Core i7-13700K", Processor: "Intel64 Family 6 Model 151 Stepping 2",
		LogicalProcessors: 16, BaseClockMHz: 3400, BoostClockMHz: 5300,
	}}
	spoofed := &model.Report{CPU: model.CPU{
		Model: "14th Gen Intel Core i9-14900K", Processor: "Intel64 Family 6 Model 183 Stepping 1",
		LogicalProcessors: 24, BaseClockMHz: 3200, BoostClockMHz: 6000,
	}}
	leaves := planCPUIDSpoof(real, spoofed)
	byLeaf := map[uint32]CpuIdLeafOverride{}
	for _, l := range leaves {
		byLeaf[l.Leaf] = l
	}
	if l, ok := byLeaf[0x80000008]; !ok || l.RegMask != cpuIdRegEcx || l.Ecx != 23 {
		t.Errorf("0x80000008 NC: %+v", l)
	}
	// Max addressable IDs moved to leaf 1 EBX[23:16]; leaf 7 carries no
	// topology entry when Features is empty.
	if l, ok := byLeaf[0x7]; ok {
		t.Errorf("leaf 7 topology entry should be gone: %+v", l)
	}
	if l, ok := byLeaf[0x1]; !ok || l.Ebx != 0x00170800 {
		t.Errorf("leaf 1 EBX max-addressable-IDs: %+v", l)
	}
	if l, ok := byLeaf[0x16]; !ok || l.RegMask != cpuIdRegEax|cpuIdRegEbx || l.Eax != 3200 || l.Ebx != 6000 {
		t.Errorf("leaf 0x16 clocks: %+v", l)
	}
	// Same thread/clock counts must produce no topology/clock leaves.
	same := planCPUIDSpoof(real, real)
	for _, l := range same {
		if l.Leaf == 0x80000008 || l.Leaf == 0x7 || l.Leaf == 0x16 {
			t.Errorf("unchanged topology/clock leaf %x", l.Leaf)
		}
	}
}

func TestPlanCPUIDFeaturesSuperset(t *testing.T) {
	// Native: SSE4.2 (1:ECX.20) + AVX2 (7:0 EBX.5) present; AES-NI (1:ECX.25)
	// absent; native-only HYPERVISOR (1:ECX.31) and AVX512F (7:0 EBX.16)
	// set but not desired.
	fake := func(leaf, sub uint32) (uint32, uint32, uint32, uint32) {
		switch leaf {
		case 1:
			return 0, 0, (1 << 20) | (1 << 31), 0
		case 7:
			return 0, (1 << 5) | (1 << 16), 0, 0
		}
		return 0, 0, 0, 0
	}
	out := planCPUIDFeatures([]string{"SSE4.2", "AES-NI", "AVX2", "BOGUS"}, "GenuineIntel", fake)
	if l := out[1][0]; l.RegMask != cpuIdRegEcx || l.Ecx != 1<<20 {
		t.Errorf("leaf 1 feature: %+v (AES absent -> cleared)", l)
	}
	if l := out[7][0]; l.RegMask != cpuIdRegEbx || l.Ebx != 1<<5 {
		t.Errorf("leaf 7 feature: %+v (native-only AVX512F -> zeroed)", l)
	}
	if len(planCPUIDFeatures(nil, "", fake)) != 0 {
		t.Error("empty features must produce no entries")
	}
}

func TestPlanCPUIDFeaturesExtendedBits(t *testing.T) {
	fake := func(leaf, sub uint32) (uint32, uint32, uint32, uint32) {
		switch leaf {
		case 1:
			return 0, 0, 0, (1 << 6) | (1 << 9) | (1 << 23) | (1 << 30) // 30 native-only
		case 0x80000001:
			return 0, 0, 0, (1 << 11) | (1 << 20) | (1 << 24) | (1 << 29)
		case 0x80000007:
			return 0, 0, 0, (1 << 8) | (1 << 31) | (1 << 0)
		case 0x80000008:
			return 0, 0, 0, (1 << 3) | (1 << 12) | (1 << 15) | (1 << 9)
		}
		return 0, 0, 0, 0
	}
	out := planCPUIDFeatures([]string{"PAE", "APIC", "DS-CPL", "SYSCALL", "NX", "FXSR", "INVARIANT-TSC", "3DNOW", "RDPRU", "IBPB", "STIBP"}, "AuthenticAMD", fake)
	if l := out[1][0]; l.RegMask != cpuIdRegEdx || l.Edx != (1<<6)|(1<<9)|(1<<23) {
		t.Errorf("leaf 1 EDX = %+v", l)
	}
	if l := out[0x80000001][0]; l.RegMask != cpuIdRegEdx || l.Edx != (1<<11)|(1<<20)|(1<<24) {
		t.Errorf("leaf 0x80000001 EDX = %+v", l)
	}
	if l := out[0x80000007][0]; l.RegMask != cpuIdRegEdx || l.Edx != (1<<8)|(1<<31) {
		t.Errorf("leaf 0x80000007 EDX = %+v", l)
	}
	if l := out[0x80000008][0]; l.RegMask != cpuIdRegEdx || l.Edx != (1<<3)|(1<<12)|(1<<15) {
		t.Errorf("leaf 0x80000008 EDX = %+v", l)
	}
}

func TestPlanCPUIDFeaturesAMDBMI(t *testing.T) {
	withNativeLeaf(t, func(leaf, sub uint32) (uint32, uint32, uint32, uint32) {
		if leaf == 0x80000001 {
			return 0, 0, 0xFFFFFFFF, 0
		}
		return 0, 0, 0, 0
	})
	out := planCPUIDFeatures([]string{"BMI1", "BMI2"}, "AuthenticAMD", cpuIDNativeLeaf)
	e := out[0x80000001][0]
	if e.RegMask != cpuIdRegEcx || e.Ecx != (1<<29)|(1<<22) {
		t.Errorf("AMD BMI = %+v, want ECX bits 29+22", e)
	}
	if _, ok := out[7]; ok {
		t.Errorf("AMD BMI must not emit leaf 7, got %+v", out[7])
	}
}

func TestPlanCPUIDSpoofFeatureMerge(t *testing.T) {
	// Native has every feature bit the profile wants (superset -> emit).
	withNativeLeaf(t, func(leaf, sub uint32) (uint32, uint32, uint32, uint32) {
		switch leaf {
		case 1:
			return 0, 0x00000800, 0xFFFFFFFF, 0xFF
		case 7:
			return 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
		case 0x80000001:
			return 0, 0, 0xFFFFFFFF, 0
		case 0x8000001F:
			return 0, 0, 0xFFFFFFFF, 0
		}
		return 0, 0, 0, 0
	})
	real := &model.Report{CPU: model.CPU{
		Vendor: "GenuineIntel", Model: "13th Gen Intel Core i7-13700K",
		Processor:         "Intel64 Family 6 Model 151 Stepping 2",
		LogicalProcessors: 16, Serial: "0000000000000001",
	}}
	spoofed := &model.Report{CPU: model.CPU{
		Vendor: "GenuineIntel", Model: "14th Gen Intel Core i9-14900K",
		Processor:         "Intel64 Family 6 Model 183 Stepping 1",
		LogicalProcessors: 24, Serial: "0000000000000020",
		Features: []string{"SSE4.2", "AVX2", "AES-NI", "MPX", "SVM"},
	}}
	leaves := planCPUIDSpoof(real, spoofed)
	var leaf1, leaf7, leafExt *CpuIdLeafOverride
	for i := range leaves {
		switch leaves[i].Leaf {
		case 0x1:
			if leaf1 != nil {
				t.Fatal("duplicate leaf 1 entries (first-match-wins bug)")
			}
			leaf1 = &leaves[i]
		case 0x7:
			leaf7 = &leaves[i]
		case 0x80000001:
			leafExt = &leaves[i]
		}
	}
	if leaf1 == nil {
		t.Fatal("merged leaf 1 missing")
	}
	if leaf1.Eax != 0x000B0671 {
		t.Errorf("leaf 1 EAX signature = %#x", leaf1.Eax)
	}
	if leaf1.Ebx != 0x00170800 {
		t.Errorf("leaf 1 EBX topology = %#x", leaf1.Ebx)
	}
	if leaf1.Ecx != (1<<20)|(1<<25) {
		t.Errorf("leaf 1 ECX features = %#x", leaf1.Ecx)
	}
	if leaf7 == nil || leaf7.Ebx != (1<<5)|(1<<14) {
		t.Errorf("leaf 7 EBX features = %+v", leaf7)
	}
	if leafExt == nil || leafExt.RegMask != cpuIdRegEcx {
		t.Errorf("0x80000001 entry = %+v", leafExt)
	}
	// AMD 0x8000001F: SME/SEV/SEV-ES.
	amd := &model.Report{CPU: model.CPU{Features: []string{"SME", "SEV", "SEV-ES"}}}
	for _, l := range planCPUIDSpoof(real, amd) {
		if l.Leaf == 0x8000001F && l.Ecx != 0b1011 {
			t.Errorf("0x8000001F ECX = %#b, want 0b1011", l.Ecx)
		}
	}
}

func TestPlanCPUIDSpoofMaxLeafVendorConsistency(t *testing.T) {
	withNativeLeaf(t, func(uint32, uint32) (uint32, uint32, uint32, uint32) { return 0, 0, 0, 0 })
	intel := &model.Report{CPU: model.CPU{Vendor: "GenuineIntel", Model: "Intel Core"}}
	amd := &model.Report{CPU: model.CPU{Vendor: "AuthenticAMD", Model: "Ryzen 9"}}
	for _, tc := range []struct {
		real, spoof *model.Report
		basic, ext  uint32
	}{
		{intel, amd, 0x10, 0x80000028},
		{amd, intel, 0x0D, 0x80000008},
	} {
		leaves := planCPUIDSpoof(tc.real, tc.spoof)
		var l0, l8 *CpuIdLeafOverride
		for i := range leaves {
			if leaves[i].Leaf == 0 {
				l0 = &leaves[i]
			}
			if leaves[i].Leaf == 0x80000000 {
				l8 = &leaves[i]
			}
		}
		if l0 == nil || l0.RegMask&cpuIdRegEax == 0 || l0.Eax != tc.basic {
			t.Errorf("leaf 0 max basic: %+v want %#x", l0, tc.basic)
		}
		if l8 == nil || l8.Eax != tc.ext {
			t.Errorf("0x80000000 max extended: %+v want %#x", l8, tc.ext)
		}
	}
	for _, l := range planCPUIDSpoof(intel, intel) {
		if l.Leaf == 0 || l.Leaf == 0x80000000 {
			t.Errorf("same vendor emitted max-leaf leaf %#x", l.Leaf)
		}
	}
}

func TestCPUIDSpoofCap64RoundTrip(t *testing.T) {
	var leaves []CpuIdLeafOverride
	for i := 0; i < 65; i++ {
		leaves = append(leaves, CpuIdLeafOverride{Leaf: uint32(i), RegMask: cpuIdRegEax, Eax: uint32(i)})
	}
	got, err := ParseCPUIDSpoof(CPUIDSpoofFor(leaves))
	if err != nil || len(got) != 64 {
		t.Fatalf("round-trip = %d leaves, err %v; want 64", len(got), err)
	}
}

func TestPlanNameForDriverName(t *testing.T) {
	a := planNameForDriverName("drvabcdefgh")
	if a != planNameForDriverName("drvabcdefgh") {
		t.Errorf("plan name must be deterministic: %q", a)
	}
	if a == planNameForDriverName("drv12345678") || a == "DriverData" || len(a) != 8 {
		t.Errorf("plan name %q should be an 8-char non-DriverData name", a)
	}
	if displayNameForDriver("drvabcdefgh") == "" {
		t.Error("display name must be non-empty")
	}
}

func TestDriverNameForSeed(t *testing.T) {
	a := driverNameForSeed("9F1B2C44-1111-2222-3333-444455556666")
	b := driverNameForSeed("9F1B2C44-1111-2222-3333-444455556666")
	c := driverNameForSeed("AAAAAAAA-1111-2222-3333-444455556666")
	if a != b {
		t.Errorf("same seed must give same name: %q vs %q", a, b)
	}
	if a == c {
		t.Errorf("different seeds must give different names: %q", a)
	}
	if len(a) != 11 || a[:3] != "drv" {
		t.Errorf("name %q should be 'drv' + 8 chars", a)
	}
	if driverNameForSeed("") != "msfirmware" {
		t.Error("empty seed should fall back to msfirmware")
	}
}

func TestCPUSignatureFromReportBounds(t *testing.T) {
	// Nonsense values are refused (fail-safe: never poison the signature).
	if _, ok := cpuSignatureFromReport(model.CPU{Processor: "Intel64 Family 999 Model 1 Stepping 0"}); ok {
		t.Error("family 999 should not parse")
	}
	if _, ok := cpuSignatureFromReport(model.CPU{Processor: "Intel64 Family 6 Model 400 Stepping 0"}); ok {
		t.Error("model 400 should not parse")
	}
	if _, ok := cpuSignatureFromReport(model.CPU{Processor: "nonsense"}); ok {
		t.Error("missing Family anchor should not parse")
	}
	// Family 15+ uses extended family: display 15+3=18 -> ext family 3.
	eax, ok := cpuSignatureFromReport(model.CPU{Processor: "Intel64 Family 18 Model 4 Stepping 1"})
	if !ok {
		t.Fatal("family 18 should parse")
	}
	// baseFamily 0xF, extFamily 3, baseModel 4, stepping 1
	// -> EAX = 1 | 4<<4 | 0xF<<8 | 0<<16 | 3<<20 = 0x00300F41
	if eax != 0x00300F41 {
		t.Errorf("EAX = %#08x, want 0x00300F41", eax)
	}
}

// ---- SCFG (PCI config overrides) ----

func TestPCIConfigSpoofRoundTrip(t *testing.T) {
	ov := []PciCfgOverride{
		{Addr: PciConfigAddr(0, 1, 0, 0x00), Mask: 0xFFFFFFFF, Value: 0x10DE2204},
		{Addr: PciConfigAddr(0, 1, 0, 0x08), Mask: 0x000000FF, Value: 0xA1},
	}
	data := PCIConfigSpoofFor(ov)
	if data == nil {
		t.Fatal("PCIConfigSpoofFor returned nil")
	}
	if string(data[0:4]) != "SCFG" {
		t.Errorf("magic = %q", data[0:4])
	}
	got, err := ParsePCIConfigSpoof(data)
	if err != nil {
		t.Fatalf("ParsePCIConfigSpoof: %v", err)
	}
	if len(got) != len(ov) {
		t.Fatalf("entry count = %d, want %d", len(got), len(ov))
	}
	for i := range ov {
		if got[i] != ov[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], ov[i])
		}
	}
	if PCIConfigSpoofFor(nil) != nil {
		t.Error("empty plan should build nil")
	}
	if _, err := ParsePCIConfigSpoof(data[:6]); err == nil {
		t.Error("truncated header should error")
	}
}

func TestPlanPCIConfigSpoofGPUHeader(t *testing.T) {
	real := &model.Report{GPU: model.GPU{
		VendorID: "10DE", DeviceID: "2204", Revision: "0xA1",
	}}
	spoofed := &model.Report{GPU: model.GPU{
		VendorID: "10DE", DeviceID: "2684", Revision: "0xA2",
	}}
	ov := planPCIConfigSpoof(real, spoofed)
	if len(ov) != 2 {
		t.Fatalf("override count = %d, want 2", len(ov))
	}
	// Vendor/device: wildcard bus/dev/fn, full 32-bit mask, DID<<16|VID.
	if ov[0].Addr != PciConfigAddr(0xFFFF, 0x1F, 0x07, 0x00) || ov[0].Mask != 0xFFFFFFFF ||
		ov[0].Value != (0x2684<<16)|0x10DE {
		t.Errorf("vid/did override = %+v", ov[0])
	}
	// Revision: low byte of config 0x08.
	if ov[1].Addr != PciConfigAddr(0xFFFF, 0x1F, 0x07, 0x08) || ov[1].Mask != 0x000000FF ||
		ov[1].Value != 0xA2 {
		t.Errorf("revision override = %+v", ov[1])
	}
	// Same IDs -> nothing.
	if got := planPCIConfigSpoof(real, real); len(got) != 0 {
		t.Errorf("identical reports should produce nothing, got %d", len(got))
	}
	// Unparseable real ID -> nothing (driver could not resolve the device).
	// Revision matches the spoofed side so only VID/DID is unparseable here.
	bad := &model.Report{GPU: model.GPU{VendorID: "", DeviceID: "", Revision: "0xA2"}}
	if got := planPCIConfigSpoof(bad, spoofed); len(got) != 0 {
		t.Errorf("unparseable real IDs should produce nothing, got %d", len(got))
	}
}

// ---- SUSB (USB serial descriptors) ----

func TestUSBSpoofRoundTrip(t *testing.T) {
	ov := []UsbSerialOverride{
		{Vid: 0x046D, Pid: 0xC534, Orig: "OLD-SERIAL", New: "NEW-SERIAL"},
	}
	data := USBSerialSpoofFor(ov)
	if data == nil {
		t.Fatal("USBSerialSpoofFor returned nil")
	}
	if string(data[0:4]) != "SUSB" {
		t.Errorf("magic = %q", data[0:4])
	}
	got, err := ParseUSBSpoof(data)
	if err != nil {
		t.Fatalf("ParseUSBSpoof: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("entry count = %d", len(got))
	}
	if got[0].Vid != 0x046D || got[0].Pid != 0xC534 || got[0].Orig != "OLD-SERIAL" || got[0].New != "NEW-SERIAL" {
		t.Errorf("entry = %+v", got[0])
	}
	// Wire bytes are UTF-16LE without NUL.
	if got[0].OrigHex != hex.EncodeToString(utf16Wire("OLD-SERIAL")) {
		t.Errorf("origHex = %q", got[0].OrigHex)
	}
	if USBSerialSpoofFor(nil) != nil {
		t.Error("empty plan should build nil")
	}
	if _, err := ParseUSBSpoof(data[:6]); err == nil {
		t.Error("truncated header should error")
	}
	// UTF-16 wire round-trips non-ASCII too.
	w := utf16Wire("sérial-é")
	if s := utf16FromWire(w); s != "sérial-é" {
		t.Errorf("utf16 round-trip = %q", s)
	}
}

func TestPlanUSBSerialSpoofJoinsByVIDPID(t *testing.T) {
	real := &model.Report{USB: []model.USBDevice{
		{VendorID: "046D", ProductID: "C534", Serial: "REAL123"},
		{VendorID: "046D", ProductID: "C535", Serial: "5&26A2E0B&0&4"}, // generated tail: skip
		{VendorID: "ZZZZ", ProductID: "1234", Serial: "BADID"},         // unparseable: skip
	}}
	spoofed := &model.Report{USB: []model.USBDevice{
		{VendorID: "046D", ProductID: "C534", Serial: "SPOOFED123"},
		{VendorID: "046D", ProductID: "C535", Serial: "TAIL"},
	}}
	ov := planUSBSerialSpoof(real, spoofed)
	if len(ov) != 1 {
		t.Fatalf("override count = %d, want 1", len(ov))
	}
	if ov[0].Vid != 0x046D || ov[0].Pid != 0xC534 || ov[0].Orig != "REAL123" || ov[0].New != "SPOOFED123" {
		t.Errorf("entry = %+v", ov[0])
	}
	// Empty real list -> nil.
	if planUSBSerialSpoof(&model.Report{}, spoofed) != nil {
		t.Error("empty real USB list should produce nil")
	}
}

// TestPlanUSBSerialSpoofPositionalFallback covers the gap a strict VID/PID
// join leaves open: the profile replaces the USB list wholesale (profile.go)
// and the registry rewrites DriverDesc per instance position, so a real
// device the join cannot pair must still get a spoofed serial — the first
// profile entry no earlier join claimed.
func TestPlanUSBSerialSpoofPositionalFallback(t *testing.T) {
	real := &model.Report{USB: []model.USBDevice{
		{VendorID: "046D", ProductID: "C534", Serial: "REAL123"}, // joins below
		{VendorID: "1A2B", ProductID: "3C4D", Serial: "ORPHAN1"}, // unmatched
		{VendorID: "5E6F", ProductID: "7A8B", Serial: "ORPHAN2"}, // unmatched
	}}
	spoofed := &model.Report{USB: []model.USBDevice{
		{VendorID: "046D", ProductID: "C534", Serial: "SPOOFED123"},
		{VendorID: "AAAA", ProductID: "BBBB", Serial: "FALLBACK-A"},
		{VendorID: "CCCC", ProductID: "DDDD", Serial: "FALLBACK-B"},
	}}
	ov := planUSBSerialSpoof(real, spoofed)
	if len(ov) != 3 {
		t.Fatalf("override count = %d, want 3 (join + two fallbacks)", len(ov))
	}
	if ov[0].New != "SPOOFED123" {
		t.Errorf("join entry = %+v", ov[0])
	}
	// ORPHAN1 joins nothing, so it takes the first entry the join did not
	// claim (FALLBACK-A); ORPHAN2 takes the next (FALLBACK-B). Entries are
	// never claimed twice.
	if ov[1].Orig != "ORPHAN1" || ov[1].New != "FALLBACK-A" || ov[1].Vid != 0x1A2B || ov[1].Pid != 0x3C4D {
		t.Errorf("first fallback = %+v", ov[1])
	}
	if ov[2].Orig != "ORPHAN2" || ov[2].New != "FALLBACK-B" || ov[2].Vid != 0x5E6F || ov[2].Pid != 0x7A8B {
		t.Errorf("second fallback = %+v", ov[2])
	}

	// Profile exhausted: extra real devices keep their real serials.
	real2 := &model.Report{USB: []model.USBDevice{
		{VendorID: "046D", ProductID: "C534", Serial: "REAL123"},
		{VendorID: "1A2B", ProductID: "3C4D", Serial: "ORPHAN1"},
	}}
	spoofed2 := &model.Report{USB: []model.USBDevice{
		{VendorID: "046D", ProductID: "C534", Serial: "SPOOFED123"},
	}}
	ov2 := planUSBSerialSpoof(real2, spoofed2)
	if len(ov2) != 1 || ov2[0].New != "SPOOFED123" {
		t.Fatalf("exhausted profile = %+v", ov2)
	}
}

// ---- SGPU (GPU identity + EDID) ----

func TestGPUSpoofRoundTrip(t *testing.T) {
	old := testEDID("DEL", 0xA0C3, 0x11223344, "OLD12345", "OLD MONITOR")
	newB := testEDID("SAM", 0x1234, 0x55667788, "NEW12345", "NEW MONITOR")
	rec := &GpuIdentitySpoofRecord{
		RealVid:         0x10DE,
		RealDid:         0x2204,
		SubSysVid:       0x1462,
		SubSysDid:       0x878C,
		AdapterLuidLow:  0x1,
		AdapterLuidHigh: 0x2,
		EdidBlocks:      []GpuEdidBlock{{AdapterIndex: 0, OldHex: hex.EncodeToString(old), NewHex: hex.EncodeToString(newB)}},
	}
	data := GPUIdentitySpoofFor(rec)
	if data == nil {
		t.Fatal("GPUIdentitySpoofFor returned nil")
	}
	if string(data[0:4]) != "SGPU" {
		t.Errorf("magic = %q", data[0:4])
	}
	got, err := ParseGPUSpoof(data)
	if err != nil {
		t.Fatalf("ParseGPUSpoof: %v", err)
	}
	if got.SubSysVid != rec.SubSysVid || got.SubSysDid != rec.SubSysDid ||
		got.RealVid != rec.RealVid || got.RealDid != rec.RealDid ||
		got.AdapterLuidLow != rec.AdapterLuidLow || got.AdapterLuidHigh != rec.AdapterLuidHigh {
		t.Errorf("tail = %+v", got)
	}
	if len(got.EdidBlocks) != 1 || got.EdidBlocks[0].OldHex != rec.EdidBlocks[0].OldHex ||
		got.EdidBlocks[0].NewHex != rec.EdidBlocks[0].NewHex {
		t.Errorf("edid blocks = %+v", got.EdidBlocks)
	}
	// Empty record -> nil section.
	if GPUIdentitySpoofFor(&GpuIdentitySpoofRecord{}) != nil {
		t.Error("empty record should build nil")
	}
	if GPUIdentitySpoofFor(nil) != nil {
		t.Error("nil record should build nil")
	}
	if _, err := ParseGPUSpoof(data[:6]); err == nil {
		t.Error("truncated header should error")
	}
}

func TestPlanGPUIdentitySpoofSubsystemAndEDID(t *testing.T) {
	real := &model.Report{
		GPU: model.GPU{SubSysVendorID: "10DE", SubSysDeviceID: "1234"},
		Displays: []model.Display{
			{Name: "NEW MONITOR", Manufacturer: "SAM", ProductCode: "1234", Serial: "NEWSER"},
		},
	}
	spoofed := &model.Report{
		GPU: model.GPU{SubSysVendorID: "1462", SubSysDeviceID: "878C"},
		Displays: []model.Display{
			{Name: "NEW MONITOR", Manufacturer: "SAM", ProductCode: "1234", Serial: "NEWSER"},
		},
	}
	old := testEDID("DEL", 0xA0C3, 0x11223344, "OLD12345", "OLD MONITOR")
	inputs := []EDIDInput{{KeyPath: `HKLM\SYSTEM\...\0\EDID`, EDID: old}}
	rec := planGPUIdentitySpoof(real, spoofed, inputs)
	if rec == nil {
		t.Fatal("planGPUIdentitySpoof returned nil")
	}
	if rec.SubSysVid != 0x1462 || rec.SubSysDid != 0x878C {
		t.Errorf("subsys = %04X:%04X", rec.SubSysVid, rec.SubSysDid)
	}
	if len(rec.EdidBlocks) != 1 {
		t.Fatalf("edid blocks = %d, want 1", len(rec.EdidBlocks))
	}
	if rec.EdidBlocks[0].OldHex != hex.EncodeToString(old) {
		t.Error("old hex mismatch")
	}
	patched, _ := hex.DecodeString(rec.EdidBlocks[0].NewHex)
	info := ParseEDID(patched)
	if info.Manufacturer != "SAM" || info.TextSerial != "NEWSER" {
		t.Errorf("patched EDID = %+v", info)
	}
	// Identical reports + no EDID change -> nil.
	if planGPUIdentitySpoof(real, real, nil) != nil {
		t.Error("identical reports should produce nil")
	}
}

func TestPlanCPUIDSpoofSMTWidth(t *testing.T) {
	real := &model.Report{CPU: model.CPU{ThreadsPerCore: 1, CoresPerSocket: 8, LogicalProcessors: 8}}
	spoofed := &model.Report{CPU: model.CPU{ThreadsPerCore: 2, CoresPerSocket: 16, LogicalProcessors: 32}}
	leaves := planCPUIDSpoof(real, spoofed)
	var sub0, sub1 *CpuIdLeafOverride
	for i := range leaves {
		if leaves[i].Leaf != 0xB {
			continue
		}
		switch leaves[i].Subleaf {
		case 0:
			sub0 = &leaves[i]
		case 1:
			sub1 = &leaves[i]
		}
	}
	if sub0 == nil || sub0.RegMask != cpuIdRegEbx || sub0.Ebx != 2 {
		t.Errorf("0xB subleaf 0 (threads per core) = %+v", sub0)
	}
	if sub1 == nil || sub1.RegMask != cpuIdRegEbx || sub1.Ebx != 16 {
		t.Errorf("0xB subleaf 1 (cores per socket) = %+v", sub1)
	}
	// Same SMT width -> no 0xB leaves.
	for _, l := range planCPUIDSpoof(real, real) {
		if l.Leaf == 0xB {
			t.Errorf("unchanged 0xB subleaf %d", l.Subleaf)
		}
	}
}

// cacheSubleafSize applies the guest's leaf-4 size formula to an override.
func cacheSubleafSize(l CpuIdLeafOverride) uint64 {
	line := uint64((l.Ebx & 0xFFF) + 1)
	part := uint64(((l.Ebx >> 12) & 0x3FF) + 1)
	ways := uint64(((l.Ebx >> 22) & 0x3FF) + 1)
	return line * part * ways * (uint64(l.Ecx) + 1)
}

func TestPlanCPUIDSpoofCacheLeaves(t *testing.T) {
	real := &model.Report{CPU: model.CPU{
		LogicalProcessors: 16, CoresPerSocket: 8, ThreadsPerCore: 2,
		L2CacheKB: 512, L3CacheKB: 32768, // Windows reports carry no L1/line
	}}
	spoofed := &model.Report{CPU: model.CPU{
		LogicalProcessors: 32, CoresPerSocket: 16, ThreadsPerCore: 2,
		L1CacheKB: 1024, L2CacheKB: 2048, L3CacheKB: 256000, CacheLineBytes: 64,
	}}
	leaves := planCPUIDSpoof(real, spoofed)
	byKey := map[string]CpuIdLeafOverride{}
	for _, l := range leaves {
		if l.Leaf == 0x4 || l.Leaf == 0x8000001D {
			byKey[fmt.Sprintf("%X/%d", l.Leaf, l.Subleaf)] = l
		}
	}
	for _, leaf := range []uint32{0x4, 0x8000001D} {
		p := fmt.Sprintf("%X/", leaf)
		l1d, ok := byKey[p+"0"]
		if !ok || l1d.Eax&0x1F != 1 || (l1d.Eax>>5)&0x7 != 1 {
			t.Fatalf("leaf %#x L1 data subleaf = %+v", leaf, l1d)
		}
		l1i, ok := byKey[p+"1"]
		if !ok || l1i.Eax&0x1F != 2 || (l1i.Eax>>5)&0x7 != 1 {
			t.Fatalf("leaf %#x L1 instruction subleaf = %+v", leaf, l1i)
		}
		l2, ok := byKey[p+"2"]
		if !ok || (l2.Eax>>5)&0x7 != 2 {
			t.Fatalf("leaf %#x L2 subleaf = %+v", leaf, l2)
		}
		l3, ok := byKey[p+"3"]
		if !ok || l3.Eax&0x1F != 3 || (l3.Eax>>5)&0x7 != 3 {
			t.Fatalf("leaf %#x L3 subleaf = %+v", leaf, l3)
		}
		// Sizes reproduce the profile figures exactly: L1 = per-core
		// (1024KB / 16 cores = 64KB), L2/L3 = level totals.
		if got := cacheSubleafSize(l1d); got != 64*1024 {
			t.Errorf("leaf %#x L1 size %d", leaf, got)
		}
		if got := cacheSubleafSize(l1i); got != 64*1024 {
			t.Errorf("leaf %#x L1i size %d", leaf, got)
		}
		if got := cacheSubleafSize(l2); got != 2048*1024 {
			t.Errorf("leaf %#x L2 size %d", leaf, got)
		}
		if got := cacheSubleafSize(l3); got != 256000*1024 {
			t.Errorf("leaf %#x L3 size %d", leaf, got)
		}
		// Sharing fields: L1 per-core (0/0), L2/L3 whole socket.
		if l1d.Eax&(0xFFF<<14) != 0 || l1d.Eax&(0x3F<<26) != 0 {
			t.Errorf("leaf %#x L1 sharing fields = %#08x", leaf, l1d.Eax)
		}
		if l3.Eax&(0xFFF<<14) != 31<<14 || l3.Eax&(0x3F<<26) != 15<<26 {
			t.Errorf("leaf %#x L3 sharing fields = %#08x", leaf, l3.Eax)
		}
		// 0x8000001D mirrors 0x4 subleaf-for-subleaf.
		if byKey[p+"0"].Eax != byKey["4/0"].Eax || byKey[p+"3"].Ecx != byKey["4/3"].Ecx {
			t.Errorf("leaf %#x does not mirror leaf 4", leaf)
		}
	}
	// Identical reports -> no cache leaves (auto profile).
	for _, l := range planCPUIDSpoof(real, real) {
		if l.Leaf == 0x4 || l.Leaf == 0x8000001D {
			t.Errorf("unchanged cache leaf %X/%d", l.Leaf, l.Subleaf)
		}
	}
}
