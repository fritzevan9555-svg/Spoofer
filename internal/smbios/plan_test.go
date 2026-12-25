package smbios

import (
	"testing"
)

func TestPlanPatchesSerialAndChecksum(t *testing.T) {
	table := validTable(t)
	orig := append([]byte{}, table...)

	plan, err := PlanPatches(table, Values{
		SystemSerial: "SN-XYZ-9999", // same length as SN-SYS-0001 (11 chars)
		BoardSerial:  "SN-BRD-0003", // same length as SN-BRD-0002
	})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Skipped) != 0 {
		t.Fatalf("unexpected skips: %+v", plan.Skipped)
	}

	// Apply to a copy and verify the structures still parse and checksum.
	work := append([]byte{}, table...)
	n, err := ApplyPatches(work, plan.Patches)
	if err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	if n != len(plan.Patches) {
		t.Fatalf("applied %d of %d patches", n, len(plan.Patches))
	}

	t1 := findStruct(t, work, TypeSystem)
	if got, ok := t1.String(4); !ok || got != "SN-XYZ-9999" {
		t.Errorf("Type1 serial = (%q, %v), want SN-XYZ-9999", got, ok)
	}
	if !t1.ChecksumOK {
		t.Errorf("Type1 checksum invalid after patch")
	}
	t2 := findStruct(t, work, TypeBaseboard)
	if got, ok := t2.String(4); !ok || got != "SN-BRD-0003" {
		t.Errorf("Type2 serial = (%q, %v), want SN-BRD-0003", got, ok)
	}
	if !t2.ChecksumOK {
		t.Errorf("Type2 checksum invalid after patch")
	}

	// The original table must be untouched (patches are pure descriptions).
	if string(table) != string(orig) {
		t.Errorf("PlanPatches mutated the input table")
	}
}

func TestPlanPatchesShorterStringSpacePadded(t *testing.T) {
	table := validTable(t)
	plan, err := PlanPatches(table, Values{SystemProduct: "MX"})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	t1 := findStruct(t, work, TypeSystem)
	got, ok := t1.String(2)
	if !ok || got != "MX" {
		t.Errorf("Type1 product = (%q, %v), want MX", got, ok)
	}
	// The slot must be space-padded, never NUL-padded (a stray NUL would
	// renumber every later string).
	strOff, _ := t1.StringOffset(2)
	slot := work[strOff : strOff+7] // "Model X" slot = 7 bytes + NUL = 8
	if slot[2] != 0 {
		t.Errorf("slot NUL at wrong position: %v", slot)
	}
	for _, b := range slot[3:7] {
		if b != ' ' {
			t.Errorf("slot padding byte = %#02x, want space", b)
		}
	}
	if !t1.ChecksumOK {
		t.Errorf("Type1 checksum invalid after space-padded patch")
	}
}

func TestPlanPatchesLongerStringSkipped(t *testing.T) {
	table := validTable(t)
	plan, err := PlanPatches(table, Values{SystemSerial: "A-MUCH-LONGER-SERIAL-NUMBER-THAN-BEFORE"})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Skipped) != 1 {
		t.Fatalf("expected 1 skip, got %+v", plan.Skipped)
	}
	sk := plan.Skipped[0]
	if sk.Description != "Type1 Serial" || sk.OldValue != "SN-SYS-0001" || sk.NewValue != "A-MUCH-LONGER-SERIAL-NUMBER-THAN-BEFORE" {
		t.Errorf("skip record wrong: %+v", sk)
	}
	// Nothing about Type1 may have changed except... nothing at all: the UUID
	// was not in Values, so the Type 1 structure must be byte-identical.
	t1 := findStruct(t, table, TypeSystem)
	for _, p := range plan.Patches {
		if p.Offset >= t1.Offset && p.Offset < t1.StringsEnd {
			t.Errorf("patch %q at %d falls inside Type1 [%d,%d) despite the skip",
				p.Description, p.Offset, t1.Offset, t1.StringsEnd)
		}
	}
}

func TestPlanPatchesUUID(t *testing.T) {
	table := validTable(t)
	const canonical = "11223344-5566-7788-99aa-bbccddeeff00"
	plan, err := PlanPatches(table, Values{SystemUUID: canonical})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	t1 := findStruct(t, work, TypeSystem)
	got := FormatUUID(t1.Formatted[sysUUID : sysUUID+16])
	if got != canonical {
		t.Errorf("UUID round-trip = %q, want %q", got, canonical)
	}
	// %pUl layout: first three fields little-endian on disk.
	u := t1.Formatted[sysUUID : sysUUID+16]
	if u[0] != 0x44 || u[3] != 0x11 {
		t.Errorf("UUID first group not LE: % x", u[:4])
	}
	if u[8] != 0x99 || u[9] != 0xaa {
		t.Errorf("UUID last groups not BE: % x", u[8:])
	}
	if !t1.ChecksumOK {
		t.Errorf("Type1 checksum invalid after UUID patch")
	}

	// Invalid UUID strings must be reported, not panic.
	plan, err = PlanPatches(table, Values{SystemUUID: "nope"})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Skipped) != 1 || plan.Skipped[0].Description != "Type1 UUID" {
		t.Errorf("expected Type1 UUID skip, got %+v", plan.Skipped)
	}
}

func TestPlanPatchesEmptyValuesNoop(t *testing.T) {
	table := validTable(t)
	plan, err := PlanPatches(table, Values{})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Patches) != 0 {
		t.Errorf("empty Values produced %d patches", len(plan.Patches))
	}
}

func TestApplyPatchesMismatchAndOverrun(t *testing.T) {
	table := validTable(t)
	plan, _ := PlanPatches(table, Values{SystemSerial: "SN-XYZ-9999"})

	// Corrupt one byte the patch expects; ApplyPatches must refuse.
	bad := append([]byte{}, table...)
	// Find the serial patch offset and flip a byte inside it.
	var serialOff = -1
	for _, p := range plan.Patches {
		if p.Description == "Type1 Serial" {
			serialOff = p.Offset
			break
		}
	}
	if serialOff < 0 {
		t.Fatalf("no Type1 Serial patch found")
	}
	bad[serialOff] ^= 0xFF
	if _, err := ApplyPatches(bad, plan.Patches); err == nil {
		t.Errorf("expected old-byte mismatch error")
	}

	// A patch whose old-bytes run past the table end must error, not panic.
	over := []Patch{{Offset: len(table) - 1, OldBytes: []byte{0, 0}, NewBytes: []byte{1, 2}, Description: "overrun"}}
	if _, err := ApplyPatches(table, over); err == nil {
		t.Errorf("expected overrun error")
	}
	neg := []Patch{{Offset: -1, OldBytes: []byte{0}, NewBytes: []byte{1}, Description: "negative"}}
	if _, err := ApplyPatches(table, neg); err == nil {
		t.Errorf("expected negative-offset error")
	}
}

func TestPlanChecksumRegenMath(t *testing.T) {
	// A patch that changes many bytes in one structure must still leave the
	// structure checksum at 0 mod 256 — the planner regenerates it exactly.
	table := validTable(t)
	plan, err := PlanPatches(table, Values{
		SystemManufacturer: "Z",
		SystemProduct:      "Z",
		SystemVersion:      "Z",
		SystemSerial:       "Z",
		SystemSKU:          "Z",
		SystemFamily:       "Z",
		SystemUUID:         "00000000-0000-0000-0000-000000000000",
		BoardManufacturer:  "Z",
		BoardProduct:       "Z",
		BoardVersion:       "Z",
		BoardSerial:        "Z",
		BoardAssetTag:      "Z",
		BIOSVendor:         "Z",
		BIOSVersion:        "Z",
	})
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
	structs, err := ParseTable(work)
	if err != nil {
		t.Fatalf("ParseTable after patch: %v", err)
	}
	for _, st := range structs {
		if !st.ChecksumOK {
			t.Errorf("Type %d checksum invalid after full rewrite", st.Type)
		}
	}
	t1 := findStruct(t, work, TypeSystem)
	if got, ok := t1.String(1); !ok || got != "Z" {
		t.Errorf("Type1 manufacturer = (%q, %v), want Z", got, ok)
	}
	if got := FormatUUID(t1.Formatted[sysUUID : sysUUID+16]); got != "00000000-0000-0000-0000-000000000000" {
		t.Errorf("UUID = %q", got)
	}
}

func TestUUIDHelpers(t *testing.T) {
	raw, err := ParseUUID("01020304-0506-0708-090a-0b0c0d0e0f10")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	// %pUl: first 4 bytes reversed, next 4 reversed, rest as-is.
	want := []byte{0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	if string(raw) != string(want) {
		t.Errorf("ParseUUID = % x, want % x", raw, want)
	}
	if got := FormatUUID(raw); got != "01020304-0506-0708-090a-0b0c0d0e0f10" {
		t.Errorf("FormatUUID = %q", got)
	}
	if _, err := ParseUUID("zz"); err == nil {
		t.Errorf("ParseUUID garbage: expected error")
	}
	if FormatUUID(make([]byte, 3)) != "" {
		t.Errorf("FormatUUID short slice: expected empty string")
	}
}
