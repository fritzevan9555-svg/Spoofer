package smbios

import (
	"encoding/binary"
	"testing"
)

func TestPlanPatchesNewIdentityFields(t *testing.T) {
	uuid := make([]byte, 16)
	t0 := buildStruct(t, TypeBIOS, 0, func() []byte {
		f := make([]byte, 0x1A)
		f[biosVendor], f[biosVersion], f[biosReleaseDate] = 1, 2, 3
		return f
	}(), []string{"OldBIOS", "1.0", "01/01/2020"})

	t3 := buildStruct(t, TypeChassis, 3, func() []byte {
		f := make([]byte, 0x15)
		f[chassisManufacturer], f[chassisType] = 1, 3
		f[chassisVersion], f[chassisSerial], f[chassisAssetTag] = 2, 3, 4
		return f
	}(), []string{"OldChassis", "1.0", "OLDSER", "OLDASSET"})

	t4 := buildStruct(t, TypeProcessor, 4, func() []byte {
		f := make([]byte, 0x32)
		f[procFamily] = 0x06
		f[procManufacturer], f[procVersion] = 1, 2
		f[procVoltage] = 0x80 | 10
		binary.LittleEndian.PutUint16(f[procMaxSpeed:], 3000)
		binary.LittleEndian.PutUint16(f[procCurrentSpeed:], 2500)
		return f
	}(), []string{"GenuineIntel", "Old CPU"})

	t7 := buildStruct(t, TypeCache, 7, func() []byte {
		f := make([]byte, 0x1B)
		cfg := uint16(2 << 5) // L2 cache
		binary.LittleEndian.PutUint16(f[cacheConfig:], cfg)
		binary.LittleEndian.PutUint16(f[cacheMaxSize:], 256)
		binary.LittleEndian.PutUint16(f[cacheInstalled:], 256)
		binary.LittleEndian.PutUint32(f[cacheMaxSize2:], 256)
		binary.LittleEndian.PutUint32(f[cacheInstalled2:], 256)
		return f
	}(), nil)

	t17 := buildStruct(t, TypeMemoryDevice, 17, func() []byte {
		f := make([]byte, 0x28)
		binary.LittleEndian.PutUint16(f[memSize:], 0x8000|8192)
		binary.LittleEndian.PutUint16(f[memSpeed:], 3200)
		binary.LittleEndian.PutUint16(f[memConfigSpeed:], 3000)
		binary.LittleEndian.PutUint16(f[memVoltage:], 1200)
		f[memManufacturer], f[memSerial], f[memAssetTag], f[memPartNumber] = 1, 2, 3, 4
		return f
	}(), []string{"OldRAM", "OLDRAMSER", "OLDASSET", "OLDPART"})

	t43 := buildStruct(t, TypeTPMDevice, 43, func() []byte {
		f := make([]byte, 0x1F)
		copy(f[tpmVendorID:tpmVendorID+4], "OLD\x00")
		f[tpmMajorSpec], f[tpmMinorSpec] = 1, 2
		binary.LittleEndian.PutUint32(f[tpmFirmware1:], 0x00010002)
		binary.LittleEndian.PutUint32(f[tpmFirmware2:], 0x00030004)
		f[tpmDescription] = 1
		return f
	}(), []string{"Old TPM"})

	table := make([]byte, 0)
	t1 := buildStruct(t, TypeSystem, 1, type1Formatted(1, 2, 3, 4, 5, 6, uuid),
		[]string{"Acme", "Model", "1.0", "SER", "SKU", "Fam"})
	table = append(table, t0...)
	table = append(table, t1...)
	table = append(table, t3...)
	table = append(table, t4...)
	table = append(table, t7...)
	table = append(table, t17...)
	table = append(table, t43...)
	table = append(table, buildStruct(t, TypeEndOfTable, 0, nil, nil)...)

	want := Values{
		BIOSReleaseDate:        "03/15/2024",
		ChassisType:            23,
		ProcessorID:            "BFEBFBFF000B0671",
		ProcessorFamily:        0xCF,
		ProcessorVoltage:       1.25,
		CacheL2KB:              32768,
		SystemManufacturer:     "Acme",
		SystemProduct:          "Model",
		SystemVersion:          "1.0",
		SystemSerial:           "SER",
		SystemSKU:              "SKU",
		SystemFamily:           "Fam",
		BIOSVendor:             "OldBIOS",
		BIOSVersion:            "1.0",
		ChassisManufacturer:    "OldChassis",
		ChassisVersion:         "1.0",
		ChassisSerial:          "OLDSER",
		ChassisAssetTag:        "OLDASSET",
		ProcessorManufacturer:  "GenuineIntel",
		ProcessorVersion:       "Old CPU",
		ProcessorMaxSpeedMHz:   3000,
		ProcessorSpeedMHz:      2500,
		TPMVendorID:            "IFX",
		TPMSpecMajor:           2,
		TPMSpecMinor:           0,
		TPMFirmwareVersion:     "7.85.4352.0",
		TPMDescription:         "TPM 2.0",
		MemoryDevices: []MemoryDevice{{
			Manufacturer: "NewRAM", Serial: "NEWRAMSER", AssetTag: "NEWASSET", PartNumber: "NEWPART",
			SizeMB: 32768, SpeedMHz: 5600, ConfiguredMHz: 5600, ConfiguredVoltageMilliV: 1350,
		}},
	}
	plan, err := PlanPatches(table, want)
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Skipped) != 0 {
		t.Fatalf("unexpected skips: %+v", plan.Skipped)
	}
	work := append([]byte(nil), table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	got, err := CurrentValues(work)
	if err != nil {
		t.Fatalf("CurrentValues: %v", err)
	}
	if got.BIOSReleaseDate != "03/15/2024" || got.ChassisType != 23 {
		t.Errorf("bios/chassis = %q/%d", got.BIOSReleaseDate, got.ChassisType)
	}
	if got.ProcessorID != "BFEBFBFF000B0671" || got.ProcessorFamily != 0xCF {
		t.Errorf("processor id/family = %q/%#x", got.ProcessorID, got.ProcessorFamily)
	}
	if got.ProcessorVoltage < 1.29 || got.ProcessorVoltage > 1.31 {
		t.Errorf("processor voltage = %v", got.ProcessorVoltage)
	}
	if got.CacheL2KB != 32768 {
		t.Errorf("cache L2 = %d", got.CacheL2KB)
	}
	if len(got.MemoryDevices) != 1 {
		t.Fatalf("memory devices = %d", len(got.MemoryDevices))
	}
	m := got.MemoryDevices[0]
	if m.SizeMB != 32768 || m.SpeedMHz != 5600 || m.ConfiguredMHz != 5600 || m.ConfiguredVoltageMilliV != 1350 {
		t.Errorf("memory numeric = %+v", m)
	}
	if got.TPMVendorID != "IFX" || got.TPMSpecMajor != 2 || got.TPMFirmwareVersion != "7.85.4352.0" || got.TPMDescription != "TPM 2.0" {
		t.Errorf("tpm = %+v", got)
	}
}

func TestStringAreaCompactionAllowsLongerReplacement(t *testing.T) {
	// Type 1 has six strings; shorten one field while lengthening another so
	// the combined replacements fit the existing string area.
	table := validTable(t)
	plan, err := PlanPatches(table, Values{
		SystemManufacturer: "A",     // frees 3 bytes ("Acme" -> "A")
		SystemVersion:      "2.0.0", // needs 2 more than "1.0"
	})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Skipped) != 0 {
		t.Fatalf("compaction should fit, skipped: %+v", plan.Skipped)
	}
	work := append([]byte(nil), table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	t1 := findStruct(t, work, TypeSystem)
	if got, _ := t1.String(1); got != "A" {
		t.Errorf("manufacturer = %q", got)
	}
	if got, _ := t1.String(3); got != "2.0.0" {
		t.Errorf("version = %q", got)
	}
	if got, _ := t1.String(4); got != "SN-SYS-0001" {
		t.Errorf("serial after compaction = %q", got)
	}
}
