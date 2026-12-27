package spoof

import (
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestReplaceSubstrFold(t *testing.T) {
	got, ok := replaceSubstrFold(`5&abcd&0&123456`, `ABCD`, `NEWSER`)
	if !ok || got != `5&NEWSER&0&123456` {
		t.Errorf("replaceSubstrFold = (%q, %v)", got, ok)
	}
	got, ok = replaceSubstrFold(`USBSTOR\Disk&Ven_X&Prod_Y\SER123&0`, `ser123`, `SER999`)
	if !ok || got != `USBSTOR\Disk&Ven_X&Prod_Y\SER999&0` {
		t.Errorf("replaceSubstrFold = (%q, %v)", got, ok)
	}
	if got, ok := replaceSubstrFold(`no match`, `ZZZ`, `X`); ok || got != `no match` {
		t.Errorf("non-match = (%q, %v)", got, ok)
	}
	if _, ok := replaceSubstrFold(`abc`, ``, `x`); ok {
		t.Error("empty old should not match")
	}
}

func TestSmbiosValuesExtendedMapping(t *testing.T) {
	r := &model.Report{
		CPU: model.CPU{
			Model: "AMD Ryzen 7 7800X3D", Vendor: "AuthenticAMD",
			CoresPerSocket: 8, ThreadsPerCore: 2,
			BaseClockMHz: 4200, BoostClockMHz: 5000,
			Serial: "CPUSER1234",
		},
		Motherboard: model.Motherboard{Manufacturer: "ASUS", Model: "X670E", Version: "1.0", Serial: "MBSER", AssetTag: "AT-123"},
		BIOS:        model.BIOS{Serial: "SYSSER", Vendor: "AMI", Version: "1.2"},
		RAM: model.RAM{Modules: []model.MemoryModule{
			{Manufacturer: "Corsair", PartNumber: "CMK32GX5M2B6000C30", SerialNumber: "RAM1", AssetTag: ""},
			{Manufacturer: "Corsair", PartNumber: "CMK32GX5M2B6000C30", SerialNumber: "RAM2", AssetTag: "AT-RAM"},
		}},
		Identifiers: model.Identifiers{MachineGUID: "12345678-9abc-def0-1234-56789abcdef0", ComputerSystemUUID: "4c4c4544-0050-3712-8034-b6c04f445a31"},
	}
	v := smbiosValues(r)
	if v.ChassisManufacturer != "ASUS" || v.ChassisSerial != "SYSSER" || v.ChassisAssetTag != "AT-123" {
		t.Errorf("chassis = %+v", v)
	}
	if v.ProcessorManufacturer != "AMD" || v.ProcessorVersion != r.CPU.Model || v.ProcessorSerial != "CPUSER1234" {
		t.Errorf("processor strings = %+v", v)
	}
	if v.ProcessorMaxSpeedMHz != 5000 || v.ProcessorSpeedMHz != 4200 || v.ProcessorCoreCount != 8 || v.ProcessorThreadCount != 16 {
		t.Errorf("processor numerics = %+v", v)
	}
	if !strings.HasPrefix(v.ProcessorPartNumber, "100-") {
		t.Errorf("AMD part number = %q, want 100- prefix", v.ProcessorPartNumber)
	}
	if len(v.ProcessorAssetTag) != 10 {
		t.Errorf("cpu asset tag = %q, want 10 chars", v.ProcessorAssetTag)
	}
	if len(v.MemoryDevices) != 2 {
		t.Fatalf("memory devices = %d", len(v.MemoryDevices))
	}
	if v.MemoryDevices[0].Serial != "RAM1" || v.MemoryDevices[0].PartNumber != "CMK32GX5M2B6000C30" {
		t.Errorf("memory[0] = %+v", v.MemoryDevices[0])
	}
	if v.MemoryDevices[0].AssetTag == "" || len(v.MemoryDevices[0].AssetTag) != 8 {
		t.Errorf("memory[0] asset tag = %q, want deterministic 8 chars", v.MemoryDevices[0].AssetTag)
	}
	if v.MemoryDevices[1].AssetTag != "AT-RAM" {
		t.Errorf("memory[1] asset tag = %q, want profile value", v.MemoryDevices[1].AssetTag)
	}
	// Determinism: same report -> same derived tags/parts.
	v2 := smbiosValues(r)
	if v.ProcessorAssetTag != v2.ProcessorAssetTag || v.ProcessorPartNumber != v2.ProcessorPartNumber ||
		v.MemoryDevices[0].AssetTag != v2.MemoryDevices[0].AssetTag {
		t.Error("derived SMBIOS values are not deterministic")
	}
	// Intel part number shape.
	r.CPU.Vendor = "GenuineIntel"
	vi := smbiosValues(r)
	if vi.ProcessorManufacturer != "Intel" || !strings.HasPrefix(vi.ProcessorPartNumber, "BX") {
		t.Errorf("intel mapping = %q / %q", vi.ProcessorManufacturer, vi.ProcessorPartNumber)
	}
	if v.IsZero() {
		t.Error("IsZero = true for populated values")
	}
}
