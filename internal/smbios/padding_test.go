package smbios

import "testing"

// The planner shortens a string by writing the new text, a NUL, then padding the
// rest of the slot with spaces, so the string area's total length (and every
// later structure's offset) is preserved. That space padding is invisible to a
// naive NUL-counting walk: the spaces look like the start of another string, so
// an unbounded walk steps over the area's real terminator and swallows the next
// structure header, and string indices pick up stray leading spaces. These
// tests pin the padding-aware behavior of stringAreaEnd, stringRaw and
// StringOffset across the positions where it matters.

// TestShortenedEarlyStringKeepsLaterStringsIntact shortens the FIRST Type 1
// string. Every later string must still read back exactly — no padding from the
// shortened slot may bleed into the next string's value.
func TestShortenedEarlyStringKeepsLaterStringsIntact(t *testing.T) {
	table := validTable(t)
	plan, err := PlanPatches(table, Values{SystemManufacturer: "Z"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("apply: %v", err)
	}
	t1 := findStruct(t, work, TypeSystem)
	want := []string{"Z", "Model X", "1.0", "SN-SYS-0001", "SKU-77", "Family"}
	for i, w := range want {
		got, ok := t1.String(i + 1)
		if !ok || got != w {
			t.Errorf("Type1 string %d = (%q, %v), want (%q, true)", i+1, got, ok, w)
		}
	}
	if !t1.ChecksumOK {
		t.Errorf("Type1 checksum invalid after shortening first string")
	}
}

// TestShortenedLastStringPadsBeforeTerminator shortens the LAST string of an
// area, so the space padding sits immediately before the area terminator — the
// position most likely to desync the structure walk. All following structures
// must still parse, in order, with valid checksums, and an index past the last
// real string must report not-present rather than an empty string.
func TestShortenedLastStringPadsBeforeTerminator(t *testing.T) {
	table := validTable(t)
	plan, err := PlanPatches(table, Values{BIOSVersion: "Z"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("apply: %v", err)
	}
	structs, err := ParseTable(work)
	if err != nil {
		t.Fatalf("parse after trailing-pad patch: %v", err)
	}
	if len(structs) != 4 {
		t.Fatalf("expected 4 structures, got %d", len(structs))
	}
	types := []uint8{TypeBIOS, TypeSystem, TypeBaseboard, TypeEndOfTable}
	for i, st := range structs {
		if st.Type != types[i] {
			t.Errorf("struct %d type = %d, want %d", i, st.Type, types[i])
		}
		if !st.ChecksumOK {
			t.Errorf("struct %d (Type %d) checksum invalid", i, st.Type)
		}
	}
	t0 := structs[0]
	if got, ok := t0.String(1); !ok || got != "AcmeBIOS" {
		t.Errorf("Type0 vendor = (%q,%v), want AcmeBIOS", got, ok)
	}
	if got, ok := t0.String(2); !ok || got != "Z" {
		t.Errorf("Type0 version = (%q,%v), want Z", got, ok)
	}
	if got, ok := t0.String(3); ok {
		t.Errorf("Type0 string 3 = %q, want not-present", got)
	}
}

// TestMultipleShortenedStringsInOneArea shortens several strings within a single
// area. Every string — shortened or not — must keep its exact value, and the
// structure's checksum must stay valid.
func TestMultipleShortenedStringsInOneArea(t *testing.T) {
	table := validTable(t)
	plan, err := PlanPatches(table, Values{
		SystemManufacturer: "AB", // "Acme"(4) -> "AB"(2)
		SystemProduct:      "C",  // "Model X"(7) -> "C"
		SystemVersion:      "DE", // "1.0"(3) -> "DE"
	})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("apply: %v", err)
	}
	t1 := findStruct(t, work, TypeSystem)
	want := []string{"AB", "C", "DE", "SN-SYS-0001", "SKU-77", "Family"}
	for i, w := range want {
		got, ok := t1.String(i + 1)
		if !ok || got != w {
			t.Errorf("Type1 string %d = (%q,%v), want (%q,true)", i+1, got, ok, w)
		}
	}
	if !t1.ChecksumOK {
		t.Errorf("Type1 checksum invalid after multi-shorten")
	}
}
