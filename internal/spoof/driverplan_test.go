package spoof

import (
	"encoding/binary"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestEncodeSCPUCountMatchesWrittenEntries(t *testing.T) {
	entries := []CPUPlanEntry{
		{Name: "Good", Type: cpuRegSZ, Data: []byte{1, 0}},
		{Name: "", Type: cpuRegSZ, Data: []byte{2, 0}},              // skipped: empty name
		{Name: "Huge", Type: cpuRegSZ, Data: make([]byte, 0x10000)}, // skipped: >0xFFFF
		{Name: "AlsoGood", Type: cpuRegDword, Data: []byte{3, 0, 0, 0}},
	}
	got, err := ParseCPUPlan(encodeSCPU(entries))
	if err != nil {
		t.Fatalf("ParseCPUPlan: %v", err)
	}
	if len(got) != 2 || got[0].Name != "Good" || got[1].Name != "AlsoGood" {
		t.Fatalf("entries = %+v, want [Good AlsoGood]", got)
	}
}

func TestDriverDataEnvelopeRoundTrip(t *testing.T) {
	smbiosPlan := []byte("SPPT-fake-plan")
	storagePlan := []byte("SPST-fake-storage")
	cpuPlan := []byte("SCPU-fake-cpu")
	cpuIDPlan := []byte("SCPD-fake-cpuid")
	pciPlan := []byte("SCFG-fake-pci")
	usbPlan := []byte("SUSB-fake-usb")
	gpuPlan := []byte("SGPU-fake-gpu")
	blob := BuildDriverData(smbiosPlan, storagePlan, cpuPlan, cpuIDPlan, pciPlan, usbPlan, gpuPlan, nil, nil, nil, nil, nil)
	if len(blob) < driverDataHeaderSize {
		t.Fatalf("blob too short: %d", len(blob))
	}
	if string(blob[:4]) != "SPD2" {
		t.Errorf("magic = %q", blob[:4])
	}
	secs, err := ParseDriverData(blob)
	if err != nil {
		t.Fatalf("ParseDriverData: %v", err)
	}
	if string(secs.Smbios) != string(smbiosPlan) || string(secs.Storage) != string(storagePlan) || string(secs.CPU) != string(cpuPlan) ||
		string(secs.CPUID) != string(cpuIDPlan) || string(secs.PCI) != string(pciPlan) || string(secs.USB) != string(usbPlan) || string(secs.GPU) != string(gpuPlan) {
		t.Errorf("sections = %+v", secs)
	}

	// Empty sections are skipped (count matches the non-empty ones).
	blob = BuildDriverData(nil, storagePlan, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	if c := binary.LittleEndian.Uint32(blob[8:12]); c != 1 {
		t.Errorf("section count = %d, want 1", c)
	}
	secs, err = ParseDriverData(blob)
	if err != nil {
		t.Fatalf("parse sparse: %v", err)
	}
	if len(secs.Smbios) != 0 || len(secs.CPU) != 0 || len(secs.CPUID) != 0 || len(secs.PCI) != 0 || len(secs.USB) != 0 || len(secs.GPU) != 0 || len(secs.ACPI) != 0 || len(secs.MSDM) != 0 || string(secs.Storage) != string(storagePlan) {
		t.Errorf("sparse sections = %+v", secs)
	}

	// Obfuscation round-trips and actually changes the bytes (not the magic).
	obf := ObfuscateDriverData(blob)
	if string(obf) == string(blob) {
		t.Error("obfuscation was a no-op")
	}
	if string(obf[:4]) == "SPD2" {
		t.Error("obfuscation left the magic plaintext")
	}
	if got := ObfuscateDriverData(obf); string(got) != string(blob) {
		t.Error("obfuscate is not an involution")
	}

	if _, err := ParseDriverData([]byte("SPD2")); err == nil {
		t.Error("truncated envelope should error")
	}
}

func TestCPUPlanRoundTrip(t *testing.T) {
	cpu := model.CPU{
		Model:        "14th Gen Intel Core i9-14900K",
		Vendor:       "GenuineIntel",
		Processor:    "Intel64 Family 6 Model 183 Stepping 1",
		BaseClockMHz: 3200,
	}
	data := CPUPlanFor(cpu)
	entries, err := ParseCPUPlan(data)
	if err != nil {
		t.Fatalf("ParseCPUPlan: %v", err)
	}
	byName := map[string]CPUPlanEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	wantNames := []string{"ProcessorNameString", "VendorIdentifier", "Identifier", "UpdateProcessorNameString", "~MHz"}
	for _, n := range wantNames {
		if _, ok := byName[n]; !ok {
			t.Errorf("missing CPU plan entry %q", n)
		}
	}
	// ProcessorNameString is REG_SZ UTF-16LE with a trailing NUL.
	e := byName["ProcessorNameString"]
	if e.Type != cpuRegSZ {
		t.Errorf("type = %d, want SZ", e.Type)
	}
	var got []rune
	for i := 0; i+1 < len(e.Data); i += 2 {
		u := binary.LittleEndian.Uint16(e.Data[i:])
		if u == 0 {
			break
		}
		got = append(got, rune(u))
	}
	if string(got) != cpu.Model {
		t.Errorf("decoded name = %q, want %q", string(got), cpu.Model)
	}
	if len(e.Data)%2 != 0 || binary.LittleEndian.Uint16(e.Data[len(e.Data)-2:]) != 0 {
		t.Errorf("REG_SZ data missing UTF-16 NUL terminator: %x", e.Data)
	}
	mhz := byName["~MHz"]
	if mhz.Type != cpuRegDword || len(mhz.Data) != 4 || binary.LittleEndian.Uint32(mhz.Data) != 3200 {
		t.Errorf("~MHz entry = %+v", mhz)
	}
}

func TestBootRegPlanCarriesClassKeys(t *testing.T) {
	r := &model.Report{
		Identifiers: model.Identifiers{MachineGUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
		Network: model.Network{Adapters: []model.Adapter{
			{Name: "Intel(R) Wi-Fi 6 AX201", MAC: "00:11:22:33:44:55"},
		}},
		GPU: model.GPU{Name: "NVIDIA GeForce RTX 4060"},
	}
	blob := BootRegPlanFor(r, []VideoInstanceInput{{GUID: "{11111111-2222-3333-4444-555555555555}", Instances: []string{"0000"}}})
	if len(blob) < 12 {
		t.Fatalf("plan too short: %d", len(blob))
	}
	if string(blob[:4]) != "SGPZ" {
		t.Errorf("magic = %q", blob[:4])
	}
	if c := binary.LittleEndian.Uint32(blob[8:12]); c != 7 {
		t.Errorf("entry count = %d, want 7 (AdapterUUID + DriverDesc + FriendlyName + NetworkAddress + display DriverDesc + display FriendlyName + MachineGuid)", c)
	}
	// Envelope round-trip through section 12.
	secs, err := ParseDriverData(BuildDriverData(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, blob))
	if err != nil || string(secs.GPUUUID) != string(blob) {
		t.Errorf("GPUUUID round-trip: err=%v equal=%v", err, string(secs.GPUUUID) == string(blob))
	}
}

func TestBIOSPlanRoundTrip(t *testing.T) {
	bios := model.BIOS{ Vendor: "American Megatrends Inc.", Name: "A.1.2", Version: "5.27", Date: "01/02/2026", Serial: "MB-12345" }
	data := BIOSPlanFor(bios)
	entries, err := ParseCPUPlan(data)
	if err != nil {
		t.Fatalf("ParseCPUPlan(BIOS): %v", err)
	}
	byName := map[string]CPUPlanEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	for _, n := range []string{"Manufacturer", "Name", "Version", "ReleaseDate", "SerialNumber"} {
		if _, ok := byName[n]; !ok {
			t.Errorf("missing BIOS plan entry %q", n)
		}
	}
	// Section 11 survives the envelope.
	blob := BuildDriverData(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, data, nil)
	secs, err := ParseDriverData(blob)
	if err != nil {
		t.Fatalf("ParseDriverData: %v", err)
	}
	if string(secs.BIOS) != string(data) {
		t.Errorf("BIOS section = %x, want %x", secs.BIOS, data)
	}
}
