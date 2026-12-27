package smbios

import (
	"encoding/binary"
	"testing"
)

// extTable builds a table covering Types 0/1/2/3/4/17 plus one empty DIMM slot.
func extTable(t *testing.T) []byte {
	t.Helper()
	uuid := make([]byte, 16)
	for i := range uuid {
		uuid[i] = byte(0x10 + i)
	}

	t0 := buildStruct(t, TypeBIOS, 0, func() []byte {
		f := make([]byte, 12)
		f[4], f[5] = 1, 2
		return f
	}(), []string{"AcmeBIOS", "1.0"})

	t1 := buildStruct(t, TypeSystem, 1,
		type1Formatted(1, 2, 3, 4, 5, 6, uuid),
		[]string{"Acme", "Model X", "1.0", "SN-SYS-0001", "SKU-77", "Family"})

	t2 := buildStruct(t, TypeBaseboard, 2, func() []byte {
		f := make([]byte, 0x12)
		f[4], f[5], f[6], f[7], f[8] = 1, 2, 3, 4, 5
		return f
	}(), []string{"Acme", "Board Y", "2.0", "SN-BRD-0002", "AT-9"})

	t3 := buildStruct(t, TypeChassis, 3, func() []byte {
		f := make([]byte, 0x15)
		f[4], f[6], f[7], f[8] = 1, 2, 3, 4
		return f
	}(), []string{"OldChassisMfr", "1.0", "OLDCHASSIS", "OLD-ASSET"})

	t4 := buildStruct(t, TypeProcessor, 4, func() []byte {
		f := make([]byte, 0x32)
		f[0x04] = 1
		f[0x07] = 2
		f[0x10] = 3
		f[0x20] = 4
		f[0x21] = 5
		f[0x22] = 6
		binary.LittleEndian.PutUint16(f[0x12:0x14], 100)
		binary.LittleEndian.PutUint16(f[0x14:0x16], 2000)
		binary.LittleEndian.PutUint16(f[0x16:0x18], 1500)
		f[0x23] = 2
		f[0x24] = 2
		f[0x25] = 4
		return f
	}(), []string{"CPU 0", "Intel", "Old CPU", "OLDCPUSER1", "OLD-CPU-ASSET", "OLD-CPU-PART"})

	mem1 := buildStruct(t, TypeMemoryDevice, 17, func() []byte {
		f := make([]byte, 0x28)
		binary.LittleEndian.PutUint16(f[memSize:memSize+2], 0x8000|8192) // 8192 MB populated (bit15=1)
		f[memManufacturer] = 1
		f[memSerial] = 2
		f[memAssetTag] = 3
		f[memPartNumber] = 4
		return f
	}(), []string{"OldRAM", "OLDRAMSER", "OLD-RAM-ASSET", "OLD-RAM-PART"})

	// Empty slot with size 0: planner must not touch it even when it has
	// stale strings.
	mem2 := buildStruct(t, TypeMemoryDevice, 18, func() []byte {
		f := make([]byte, 0x28)
		f[memManufacturer] = 1
		f[memSerial] = 2
		f[memAssetTag] = 3
		f[memPartNumber] = 4
		return f
	}(), []string{"EmptyRAM", "EMPTY-SER", "EMPTY-ASSET", "EMPTY-PART"})

	eot := buildStruct(t, TypeEndOfTable, 0, nil, nil)

	out := append([]byte{}, t0...)
	out = append(out, t1...)
	out = append(out, t2...)
	out = append(out, t3...)
	out = append(out, t4...)
	out = append(out, mem1...)
	out = append(out, mem2...)
	out = append(out, eot...)
	return out
}

func TestPlanPatchesExtendedTypes(t *testing.T) {
	table := extTable(t)
	// Marker in the last formatted byte of Type 17 (offset 0x27): the old
	// checksum regeneration corrupted it; it must survive untouched.
	before, err := CurrentValues(table)
	if err != nil {
		t.Fatalf("CurrentValues: %v", err)
	}
	if before.SystemFamily != "Family" {
		t.Fatalf("CurrentValues SystemFamily = %q, want Family", before.SystemFamily)
	}
	if before.ChassisSerial != "OLDCHASSIS" || before.ProcessorVersion != "Old CPU" {
		t.Fatalf("CurrentValues extended fields: %+v", before)
	}
	if len(before.MemoryDevices) != 1 || before.MemoryDevices[0].Serial != "OLDRAMSER" {
		t.Fatalf("CurrentValues memory devices = %+v", before.MemoryDevices)
	}
	if before.ProcessorCoreCount != 2 || before.ProcessorThreadCount != 4 ||
		before.ProcessorMaxSpeedMHz != 2000 || before.ProcessorSpeedMHz != 1500 {
		t.Fatalf("CurrentValues processor numeric = %+v", before)
	}

	want := Values{
		ChassisManufacturer:   "NewChassis",
		ChassisVersion:        "2.0",
		ChassisSerial:         "NEWCHASSIS",
		ChassisAssetTag:       "NEW-ASSET",
		ProcessorManufacturer: "AMD",
		ProcessorVersion:      "New CPU",
		ProcessorSerial:       "NEWCPUSER1",
		ProcessorAssetTag:     "NEW-CPU-AS",
		ProcessorPartNumber:   "NEW-CPU-PART",
		ProcessorMaxSpeedMHz:  5000,
		ProcessorSpeedMHz:     4200,
		ProcessorCoreCount:    16,
		ProcessorThreadCount:  32,
		MemoryDevices: []MemoryDevice{{
			Manufacturer: "NewRAM",
			Serial:       "NEWRAMSER",
			AssetTag:     "NEW-RAM-AS",
			PartNumber:   "NEW-RAM-PART",
		}},
	}
	plan, err := PlanPatches(table, want)
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Skipped) != 0 {
		t.Fatalf("unexpected skips: %+v", plan.Skipped)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	got, err := CurrentValues(work)
	if err != nil {
		t.Fatalf("CurrentValues after patch: %v", err)
	}
	if got.ChassisManufacturer != "NewChassis" || got.ChassisSerial != "NEWCHASSIS" ||
		got.ChassisAssetTag != "NEW-ASSET" || got.ChassisVersion != "2.0" {
		t.Errorf("chassis values = %+v", got)
	}
	if got.ProcessorManufacturer != "AMD" || got.ProcessorVersion != "New CPU" ||
		got.ProcessorSerial != "NEWCPUSER1" || got.ProcessorAssetTag != "NEW-CPU-AS" ||
		got.ProcessorPartNumber != "NEW-CPU-PART" {
		t.Errorf("processor strings = %+v", got)
	}
	if got.ProcessorMaxSpeedMHz != 5000 || got.ProcessorSpeedMHz != 4200 ||
		got.ProcessorCoreCount != 16 || got.ProcessorThreadCount != 32 {
		t.Errorf("processor numerics = %+v", got)
	}
	if len(got.MemoryDevices) != 1 {
		t.Fatalf("populated memory devices = %d, want 1", len(got.MemoryDevices))
	}
	if got.MemoryDevices[0] != (MemoryDevice{
		Manufacturer: "NewRAM", Serial: "NEWRAMSER", AssetTag: "NEW-RAM-AS", PartNumber: "NEW-RAM-PART",
		SizeMB: 8192,
	}) {
		t.Errorf("memory device = %+v", got.MemoryDevices[0])
	}
	// The unpopulated slot must keep its stale strings untouched.
	t17b := findStructNth(t, work, TypeMemoryDevice, 1)
	if s, _ := t17b.String(2); s != "EMPTY-SER" {
		t.Errorf("empty slot serial changed to %q", s)
	}
}

func TestProcessorExtendedCoreCount(t *testing.T) {
	// Legacy byte fields cannot hold 300: planner must write 0xFF and mirror
	// the count into the SMBIOS 3.0 extended word at 0x2A.
	t4 := buildStruct(t, TypeProcessor, 4, func() []byte {
		f := make([]byte, 0x32)
		f[0x23] = 2
		f[0x24] = 2
		f[0x25] = 4
		return f
	}(), nil)
	plan, err := PlanPatches(t4, Values{ProcessorCoreCount: 300, ProcessorThreadCount: 600})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	work := append([]byte{}, t4...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	st := findStruct(t, work, TypeProcessor)
	if st.Formatted[procCoreCount] != 0xFF {
		t.Errorf("CoreCount byte = %#x, want 0xFF", st.Formatted[procCoreCount])
	}
	if got := binary.LittleEndian.Uint16(st.Formatted[procCoreCount2 : procCoreCount2+2]); got != 300 {
		t.Errorf("CoreCount2 = %d, want 300", got)
	}
	if got := binary.LittleEndian.Uint16(st.Formatted[procThreadCount2 : procThreadCount2+2]); got != 600 {
		t.Errorf("ThreadCount2 = %d, want 600", got)
	}
	cur, _ := CurrentValues(work)
	if cur.ProcessorCoreCount != 300 || cur.ProcessorThreadCount != 600 {
		t.Errorf("CurrentValues counts = %d/%d", cur.ProcessorCoreCount, cur.ProcessorThreadCount)
	}
}

func TestProcessorShortStructureSkipsNumericFields(t *testing.T) {
	// Old SMBIOS structure without the count fields: strings still patch, no
	// out-of-bounds panic.
	t4 := buildStruct(t, TypeProcessor, 4, func() []byte {
		f := make([]byte, 0x1A)
		f[0x07] = 1
		f[0x10] = 2
		return f
	}(), []string{"Intel", "Old CPU"})
	plan, err := PlanPatches(t4, Values{
		ProcessorManufacturer: "AMD", ProcessorVersion: "New CPU",
		ProcessorCoreCount: 16, ProcessorThreadCount: 32,
	})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	work := append([]byte{}, t4...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	cur, _ := CurrentValues(work)
	if cur.ProcessorManufacturer != "AMD" || cur.ProcessorVersion != "New CPU" {
		t.Errorf("strings not patched: %+v", cur)
	}
}

func TestValuesIsZero(t *testing.T) {
	if !(Values{}).IsZero() {
		t.Error("zero Values reported non-zero")
	}
	if (Values{MemoryDevices: []MemoryDevice{{}}}).IsZero() {
		// A non-empty slice is data the caller asked to place (even if the
		// individual strings are empty it is not the empty struct literally).
		t.Error("MemoryDevices slice ignored by IsZero")
	}
	if (Values{ChassisSerial: "x"}).IsZero() {
		t.Error("ChassisSerial ignored by IsZero")
	}
}

func findStructNth(t *testing.T, table []byte, typ uint8, n int) *Structure {
	t.Helper()
	structs, err := ParseTable(table)
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	seen := 0
	for _, st := range structs {
		if st.Type == typ {
			if seen == n {
				return st
			}
			seen++
		}
	}
	t.Fatalf("no %d-th Type %d structure found", n, typ)
	return nil
}
