package spoof

import (
	"encoding/binary"
	"encoding/hex"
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

func TestPlanCPUIDSpoofTopologyAndClocks(t *testing.T) {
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
	if l, ok := byLeaf[0x7]; !ok || l.RegMask != cpuIdRegEbx || l.Ebx != 23 {
		t.Errorf("leaf 7 max IDs: %+v", l)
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
	// No match on the spoofed side -> nothing.
	ov = planUSBSerialSpoof(real, &model.Report{USB: []model.USBDevice{
		{VendorID: "1111", ProductID: "2222", Serial: "X"},
	}})
	if len(ov) != 0 {
		t.Errorf("unmatched VID/PID should produce nothing, got %d", len(ov))
	}
	// Empty real list -> nil.
	if planUSBSerialSpoof(&model.Report{}, spoofed) != nil {
		t.Error("empty real USB list should produce nil")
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
