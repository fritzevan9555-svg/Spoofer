package smbios

import (
	"encoding/binary"
	"testing"
)

// ---- synthetic table builder ------------------------------------------------
//
// The tests construct SMBIOS structure tables byte-by-byte so every parser and
// planner decision is checked against known-good input. buildStruct mirrors
// what firmware does: formatted area (with a computed checksum byte as its
// last byte) followed by the string text area ("s1\0s2\0...\0\0", or a single
// NUL when there are no strings).

func buildStruct(t *testing.T, typ uint8, handle uint16, formattedPayload []byte, strs []string) []byte {
	t.Helper()
	// formattedPayload carries the structure's bytes 00..NN *including* the
	// type/length/handle slots (callers leave those zeroed); buildStruct
	// overwrites them. The checksum byte is the LAST byte of the formatted
	// area, so append a zero placeholder here and fill it after computing the
	// sum over formatted area + string area.
	body := append(append([]byte{}, formattedPayload...), 0)
	if len(body) < 5 {
		// Every structure has at least a 4-byte header plus the checksum byte.
		body = append(body, make([]byte, 5-len(body))...)
	}
	body[0] = typ
	binary.LittleEndian.PutUint16(body[2:4], handle)
	body[1] = byte(len(body)) // length includes the checksum byte

	area := make([]byte, 0, 64)
	for _, s := range strs {
		area = append(area, s...)
		area = append(area, 0)
	}
	area = append(area, 0) // area-terminating NUL

	out := make([]byte, 0, len(body)+len(area))
	out = append(out, body...)
	out = append(out, area...)
	out[len(body)-1] = byte(-int(checksum(out)))
	return out
}

// type1Formatted builds a Type 1 formatted area (SMBIOS >= 2.4, length 0x1C)
// with the given string indices and UUID bytes.
func type1Formatted(mfr, product, version, serial uint8, sku, family uint8, uuid []byte) []byte {
	f := make([]byte, 24) // offsets 0..23 (checksum appended by buildStruct)
	f[4] = mfr
	f[5] = product
	f[6] = version
	f[7] = serial
	copy(f[8:24], uuid)
	f = append(f, 0xFF) // wakeup type: unknown
	f = append(f, sku, family)
	return f
}

// validTable returns a synthetic but fully valid SMBIOS table: Type 0, Type 1,
// Type 2, End-of-Table. Strings are referenced by 1-based index.
func validTable(t *testing.T) []byte {
	t.Helper()
	uuid := make([]byte, 16)
	for i := range uuid {
		uuid[i] = byte(i + 1)
	}

	// Type 0 (BIOS): vendor@4=1, version@5=2.
	f0 := make([]byte, 12)
	f0[4], f0[5] = 1, 2
	t0 := buildStruct(t, TypeBIOS, 0, f0, []string{"AcmeBIOS", "1.23"})

	// Type 1 (System): full 0x1C formatted area.
	t1 := buildStruct(t, TypeSystem, 1,
		type1Formatted(1, 2, 3, 4, 5, 6, uuid),
		[]string{"Acme", "Model X", "1.0", "SN-SYS-0001", "SKU-77", "Family"})

	// Type 2 (Baseboard): 0x11-byte formatted area + checksum = 0x12 length.
	f2 := make([]byte, 0x11)
	f2[4], f2[5], f2[6], f2[7], f2[8] = 1, 2, 3, 4, 5
	t2 := buildStruct(t, TypeBaseboard, 2, f2,
		[]string{"Acme", "Board Y", "2.0", "SN-BRD-0002", "AT-9"})

	eot := buildStruct(t, TypeEndOfTable, 0, nil, nil)

	table := append([]byte{}, t0...)
	table = append(table, t1...)
	table = append(table, t2...)
	table = append(table, eot...)
	return table
}

func findStruct(t *testing.T, table []byte, typ uint8) *Structure {
	t.Helper()
	structs, err := ParseTable(table)
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	for _, st := range structs {
		if st.Type == typ {
			return st
		}
	}
	t.Fatalf("no Type %d structure found", typ)
	return nil
}

func TestParseTableValid(t *testing.T) {
	table := validTable(t)
	structs, err := ParseTable(table)
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	if len(structs) != 4 {
		t.Fatalf("expected 4 structures, got %d", len(structs))
	}
	types := []uint8{TypeBIOS, TypeSystem, TypeBaseboard, TypeEndOfTable}
	for i, st := range structs {
		if st.Type != types[i] {
			t.Errorf("structure %d: type = %d, want %d", i, st.Type, types[i])
		}
		if !st.ChecksumOK {
			t.Errorf("structure %d (Type %d): checksum invalid", i, st.Type)
		}
	}

	t1 := structs[1]
	if t1.Handle != 1 {
		t.Errorf("Type1 handle = %d, want 1", t1.Handle)
	}
	if t1.Length != 0x1C {
		t.Errorf("Type1 length = %#x, want 0x1C", t1.Length)
	}
	for i, want := range []string{"Acme", "Model X", "1.0", "SN-SYS-0001", "SKU-77", "Family"} {
		got, ok := t1.String(i + 1)
		if !ok || got != want {
			t.Errorf("Type1 string %d = (%q, %v), want (%q, true)", i+1, got, ok, want)
		}
	}
	if got, ok := t1.String(7); ok {
		t.Errorf("Type1 string 7 = %q, want not-present", got)
	}
	if got, ok := t1.String(0); ok || got != "" {
		t.Errorf("Type1 string 0 = (%q, %v), want (\"\", false)", got, ok)
	}

	uuid := t1.Formatted[sysUUID : sysUUID+16]
	for i, b := range uuid {
		if b != byte(i+1) {
			t.Errorf("Type1 UUID byte %d = %#02x, want %#02x", i, b, byte(i+1))
		}
	}
}

// TestParseEmptyStringAreaThenType0 is the desync regression: a structure with
// an EMPTY string area (a single NUL) immediately followed by a Type 0
// structure (whose type byte is also 0x00) must not swallow the next header.
// The old "00 00 = area end + padding" reading desynchronized the walk here.
func TestParseEmptyStringAreaThenType0(t *testing.T) {
	// Structure A: Type 3 (Chassis), no strings at all -> area = single NUL.
	a := buildStruct(t, 3, 0xA, []byte{0, 0, 0, 0, 0}, nil)
	// Structure B: Type 0 with strings.
	b := buildStruct(t, TypeBIOS, 0, []byte{0, 1, 2}, []string{"AcmeBIOS", "1.0"})
	table := append(append([]byte{}, a...), b...)

	structs, err := ParseTable(table)
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	if len(structs) != 2 {
		t.Fatalf("expected 2 structures, got %d", len(structs))
	}
	if structs[0].Type != 3 {
		t.Errorf("structure 0 type = %d, want 3", structs[0].Type)
	}
	if structs[1].Type != TypeBIOS {
		t.Errorf("structure 1 type = %d, want %d (desynced walk?)", structs[1].Type, TypeBIOS)
	}
	if !structs[1].ChecksumOK {
		t.Errorf("structure 1 checksum invalid — walk desynced")
	}
	got, ok := structs[1].String(1)
	if !ok || got != "AcmeBIOS" {
		t.Errorf("structure 1 string 1 = (%q, %v), want (AcmeBIOS, true)", got, ok)
	}
}

func TestStringSpacesOnlyIsEmpty(t *testing.T) {
	// DSP0134 / Linux dmi_string_nosave: a string of only spaces is empty.
	st := buildStruct(t, TypeSystem, 1,
		type1Formatted(1, 2, 3, 4, 0, 0, make([]byte, 16)),
		[]string{"   ", "Real"})
	structs, err := ParseTable(append([]byte{}, st...))
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	s := structs[0]
	got, ok := s.String(1)
	if !ok || got != "" {
		t.Errorf("spaces-only string = (%q, %v), want (\"\", true)", got, ok)
	}
	raw, _ := s.stringRaw(1)
	if raw != "   " {
		t.Errorf("stringRaw = %q, want the verbatim spaces", raw)
	}
	got, ok = s.String(2)
	if !ok || got != "Real" {
		t.Errorf("string 2 = (%q, %v), want (Real, true)", got, ok)
	}
}

func TestStringOffsetsMatchStrings(t *testing.T) {
	table := validTable(t)
	t1 := findStruct(t, table, TypeSystem)
	for i := 1; i <= 6; i++ {
		off, ok := t1.StringOffset(i)
		if !ok {
			t.Fatalf("StringOffset(%d): not found", i)
		}
		// The byte at the offset must be the first character of the string.
		want, _ := t1.String(i)
		if got := string(table[off]); got != want[:1] {
			t.Errorf("StringOffset(%d): table byte = %q, want %q", i, got, want[:1])
		}
	}
	if _, ok := t1.StringOffset(0); ok {
		t.Errorf("StringOffset(0) should report not-found")
	}
	if _, ok := t1.StringOffset(99); ok {
		t.Errorf("StringOffset(99) should report not-found")
	}
}

func TestParseStopsAtEndOfTable(t *testing.T) {
	table := validTable(t)
	// Append garbage that would parse as another structure if the walk did not
	// stop at the Type 127 marker.
	garbage := buildStruct(t, TypeSystem, 99, type1Formatted(1, 1, 1, 1, 0, 0, make([]byte, 16)), []string{"X"})
	table = append(table, garbage...)
	structs, err := ParseTable(table)
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	if len(structs) != 4 {
		t.Fatalf("walk did not stop at end-of-table: %d structures", len(structs))
	}
}

func TestParseTruncatedAndMalformed(t *testing.T) {
	// Structure claiming a length beyond the blob must error, not panic.
	bad := []byte{1, 0x40, 1, 0}
	if _, err := ParseTable(bad); err == nil {
		t.Errorf("overrunning structure: expected error")
	}
	// Length below the 4-byte minimum must error.
	bad2 := []byte{1, 2, 1, 0, 0, 0}
	if _, err := ParseTable(bad2); err == nil {
		t.Errorf("short structure: expected error")
	}
}

func TestEntryPoint32(t *testing.T) {
	ep := make([]byte, 0x1E)
	copy(ep[0:4], "_SM_")
	ep[5] = 0x1E
	ep[6] = 2
	ep[7] = 8 // SMBIOS 2.8
	copy(ep[0x10:0x15], "_DMI_")
	binary.LittleEndian.PutUint16(ep[0x16:0x18], 0x1234)  // table length
	binary.LittleEndian.PutUint32(ep[0x18:0x1C], 0xF0000) // table address
	// Checksums: _DMI_ anchor block (0x10-0x17) to 0 first, then the whole
	// entry point to 0 — the anchor checksum byte at 0x15 lies INSIDE the
	// entry-point range, so its final value must be settled before the
	// entry-point checksum is computed.
	sum := checksum(ep[0x10:0x18])
	ep[0x15] = byte(-int(sum))
	sum = checksum(ep[:0x1E])
	ep[4] = byte(-int(sum))

	addr, length, major, minor, err := ParseEntryPoint32(ep)
	if err != nil {
		t.Fatalf("ParseEntryPoint32: %v", err)
	}
	if addr != 0xF0000 || length != 0x1234 || major != 2 || minor != 8 {
		t.Errorf("decoded (%#x, %#x, %d.%d), want (0xF0000, 0x1234, 2.8)", addr, length, major, minor)
	}

	// Bad checksum must be rejected.
	bad := append([]byte{}, ep...)
	bad[0x16] ^= 0xFF
	if _, _, _, _, err := ParseEntryPoint32(bad); err == nil {
		t.Errorf("bad checksum: expected error")
	}
	// Bad signature must be rejected.
	bad2 := append([]byte{}, ep...)
	bad2[0] = 'X'
	if _, _, _, _, err := ParseEntryPoint32(bad2); err == nil {
		t.Errorf("bad signature: expected error")
	}
}

func TestEntryPoint64(t *testing.T) {
	ep := make([]byte, 0x18)
	copy(ep[0:5], "_SM3_")                                  // 5-byte signature at 0x00-0x04
	ep[5] = 0                                               // checksum placeholder at 0x05
	ep[6] = 0x18                                            // entry point length
	ep[7] = 3                                               // major
	ep[8] = 3                                               // minor
	ep[9] = 0                                               // errata/patch
	binary.LittleEndian.PutUint32(ep[0x0C:0x10], 0xABCDEF)  // table length
	binary.LittleEndian.PutUint64(ep[0x10:0x18], 0x1234000) // table address
	// The checksum byte at 0x05 makes the whole entry point sum to zero.
	sum := checksum(ep[:0x18])
	ep[5] = byte(-int(sum))

	addr, length, major, minor, patch, err := ParseEntryPoint64(ep)
	if err != nil {
		t.Fatalf("ParseEntryPoint64: %v", err)
	}
	if addr != 0x1234000 || length != 0xABCDEF || major != 3 || minor != 3 || patch != 0 {
		t.Errorf("decoded (%#x, %#x, %d.%d.%d), want (0x1234000, 0xABCDEF, 3.3.0)", addr, length, major, minor, patch)
	}

	bad := append([]byte{}, ep...)
	bad[0x0C] ^= 0xFF // inside the checksummed range
	if _, _, _, _, _, err := ParseEntryPoint64(bad); err == nil {
		t.Errorf("bad checksum: expected error")
	}
}
