package spoof

import (
	"encoding/binary"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// testEDID builds a valid 128-byte base EDID with the given identity fields.
func testEDID(mfr string, product uint16, serial uint32, textSerial, name string) []byte {
	b := make([]byte, edidBaseLen)
	copy(b, []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00})
	code, _ := encodeEDIDMfr(mfr)
	binary.BigEndian.PutUint16(b[edidMfrOff:], code)
	binary.LittleEndian.PutUint16(b[edidProductOff:], product)
	binary.LittleEndian.PutUint32(b[edidSerialOff:], serial)
	// Descriptor 0: 0xFF serial string; descriptor 1: 0xFC monitor name.
	d0 := b[edidDescriptorOf : edidDescriptorOf+edidDescriptorLn]
	d0[3], d0[4] = 0xFF, 0
	copy(d0[5:18], textSerial)
	for i := 5 + len(textSerial); i < 18; i++ {
		if i == 5+len(textSerial) {
			d0[i] = 0x0A
		} else {
			d0[i] = ' '
		}
	}
	d1 := b[edidDescriptorOf+edidDescriptorLn : edidDescriptorOf+2*edidDescriptorLn]
	d1[3], d1[4] = 0xFC, 0
	copy(d1[5:18], name)
	for i := 5 + len(name); i < 18; i++ {
		if i == 5+len(name) {
			d1[i] = 0x0A
		} else {
			d1[i] = ' '
		}
	}
	// Dummy descriptor 0x10 in slot 2.
	d2 := b[edidDescriptorOf+2*edidDescriptorLn : edidDescriptorOf+3*edidDescriptorLn]
	d2[3] = 0x10
	var sum byte
	for i := 0; i < edidChecksumOff; i++ {
		sum += b[i]
	}
	b[edidChecksumOff] = byte(0 - sum)
	return b
}

func edidChecksumValid(b []byte) bool {
	var sum byte
	for i := 0; i < edidBaseLen; i++ {
		sum += b[i]
	}
	return sum == 0
}

func TestPatchEDIDRewritesIdentity(t *testing.T) {
	src := testEDID("DEL", 0xA0C3, 0x11223344, "OLD12345", "OLD MONITOR")
	if got := ParseEDID(src); got.Manufacturer != "DEL" || got.ProductCode != 0xA0C3 || got.Serial != 0x11223344 || got.TextSerial != "OLD12345" || got.Name != "OLD MONITOR" {
		t.Fatalf("test EDID decoded wrong: %+v", got)
	}
	d := model.Display{Name: "New Monitor", Manufacturer: "SAM", ProductCode: "1234", Serial: "NEWSER123"}
	out, changed := patchEDID(src, d)
	if !changed {
		t.Fatal("patchEDID reported no change")
	}
	if len(out) != edidBaseLen {
		t.Fatalf("patched len = %d", len(out))
	}
	if !edidChecksumValid(out) {
		t.Error("checksum invalid after patch")
	}
	// Original must be untouched.
	if string(src) == string(out) {
		t.Error("patchEDID mutated input in place")
	}
	got := ParseEDID(out)
	if got.Manufacturer != "SAM" {
		t.Errorf("manufacturer = %q, want SAM", got.Manufacturer)
	}
	if got.ProductCode != 0x1234 {
		t.Errorf("product code = %#x, want 0x1234", got.ProductCode)
	}
	if got.Serial == 0x11223344 || got.Serial == 0 {
		t.Errorf("serial = %#x, want a fresh non-zero value", got.Serial)
	}
	if got.TextSerial != "NEWSER123" {
		t.Errorf("text serial = %q", got.TextSerial)
	}
	if got.Name != "New Monitor" {
		t.Errorf("name = %q", got.Name)
	}

	// Idempotent: patching again with the same display is a no-op.
	if _, changed := patchEDID(out, d); changed {
		t.Error("second patch reported a change")
	}

	// Non-hex product code is derived deterministically; deterministic serial
	// hash is stable for the same display.
	d2 := model.Display{Name: "Other", Manufacturer: "AOC", Serial: "ZZZ"}
	o1, _ := patchEDID(src, d2)
	o2, _ := patchEDID(src, d2)
	if string(o1) != string(o2) {
		t.Error("patch not deterministic")
	}
	if !edidChecksumValid(o1) {
		t.Error("checksum invalid for derived product")
	}
}

func TestPatchEDIDRepurposesDummyDescriptor(t *testing.T) {
	src := testEDID("DEL", 1, 2, "SER", "MON")
	// Clear the 0xFF descriptor's tag so there is no serial descriptor; the
	// dummy 0x10 slot must be repurposed.
	d0 := src[edidDescriptorOf : edidDescriptorOf+edidDescriptorLn]
	d0[3] = 0x10
	var sum byte
	for i := 0; i < edidChecksumOff; i++ {
		sum += src[i]
	}
	src[edidChecksumOff] = byte(0 - sum)

	out, changed := patchEDID(src, model.Display{Name: "N", Manufacturer: "SAM", Serial: "NEWSER123"})
	if !changed {
		t.Fatal("no change")
	}
	got := ParseEDID(out)
	if got.TextSerial != "NEWSER123" {
		t.Errorf("text serial = %q, want NEWSER123", got.TextSerial)
	}
	if !edidChecksumValid(out) {
		t.Error("checksum invalid")
	}
}

func TestPatchEDIDExtensionBlock(t *testing.T) {
	src := testEDID("DEL", 1, 2, "OLD", "MON")
	ext := make([]byte, edidBaseLen)
	ext[0] = 0x02 // CEA-861 extension tag
	d := ext[4 : 4+edidDescriptorLn]
	d[3] = 0xFF
	copy(d[5:18], "EXTOLD")
	var sum byte
	for i := 0; i < edidChecksumOff; i++ {
		sum += ext[i]
	}
	ext[edidChecksumOff] = byte(0 - sum)
	full := append(append([]byte(nil), src...), ext...)
	out, changed := patchEDID(full, model.Display{Name: "N", Manufacturer: "SAM", Serial: "NEWSER123"})
	if !changed || len(out) != 256 {
		t.Fatalf("changed=%v len=%d", changed, len(out))
	}
	got := out[128:]
	if string(got[9:18]) != "NEWSER123" {
		t.Errorf("extension serial = %q", string(got[9:18]))
	}
	if !edidChecksumValid(got) {
		t.Error("extension checksum invalid after patch")
	}
}

func TestPatchEDIDCEADataBlocks(t *testing.T) {
	src := testEDID("DEL", 1, 2, "OLD", "MON")
	ext := make([]byte, edidBaseLen)
	ext[0] = 0x02 // CEA-861
	ext[2] = 4    // DTD offset 8 (data blocks 4..7)
	ext[4] = 0x03 // vendor-specific
	ext[5] = 4
	copy(ext[6:10], []byte{0x0C, 0x0F, 0x01, 0x99}) // OUI + payload
	ext[8] = 0x42                                   // DTD pixel clock (must be preserved)
	var sum byte
	for i := 0; i < edidChecksumOff; i++ {
		sum += ext[i]
	}
	ext[edidChecksumOff] = byte(0 - sum)
	full := append(append([]byte(nil), src...), ext...)
	out, changed := patchEDID(full, model.Display{Name: "N", Manufacturer: "SAM", Serial: "NEWSER123"})
	if !changed || len(out) != 256 {
		t.Fatalf("changed=%v len=%d", changed, len(out))
	}
	got := out[128:]
	if got[8] != 0x42 {
		t.Errorf("DTD byte clobbered: %q", got[8])
	}
	if got[6] == 0x0C && got[7] == 0x0F {
		t.Error("CEA vendor OUI not rewritten")
	}
	if !edidChecksumValid(got) {
		t.Error("CEA checksum invalid after patch")
	}
}

func TestEDIDManufacturerPNPIDs(t *testing.T) {
	cases := map[string]string{
		"ASUS":    "AUS",
		"LG":      "GSM",
		"Samsung": "SAM",
		"BenQ":    "BNQ",
		"MSI":     "MSG",
		"Dell":    "DEL",
		"Apple":   "APP",
	}
	for name, want := range cases {
		code, ok := encodeEDIDMfr(name)
		if !ok {
			t.Errorf("encodeEDIDMfr(%q) failed", name)
			continue
		}
		if got := decodeEDIDMfr(code); got != want {
			t.Errorf("encodeEDIDMfr(%q) -> %q, want %q", name, got, want)
		}
	}
	if _, ok := encodeEDIDMfr("LG"); !ok {
		t.Error("two-letter LG must map to a valid ID")
	}
}

func TestPlanEDIDSpoofSortsInputs(t *testing.T) {
	a := testEDID("DEL", 1, 2, "SA", "A")
	b := testEDID("DEL", 3, 4, "SB", "B")
	inputs := []EDIDInput{
		{KeyPath: `HKLM\...\Enum\DISPLAY\DEL0002\2&b\Device Parameters\EDID`, EDID: b},
		{KeyPath: `HKLM\...\Enum\DISPLAY\DEL0001\1&a\Device Parameters\EDID`, EDID: a},
	}
	displays := []model.Display{
		{Name: "First", Manufacturer: "SAM", Serial: "F1"},
		{Name: "Second", Manufacturer: "AOC", Serial: "S2"},
	}
	recs := planEDIDSpoof(inputs, displays)
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2", len(recs))
	}
	if recs[0].KeyPath != inputs[1].KeyPath || recs[1].KeyPath != inputs[0].KeyPath {
		t.Errorf("records not sorted by key path: %+v", recs)
	}
	// More inputs than spoofed displays: surplus monitors stay untouched.
	if got := planEDIDSpoof(inputs, displays[:1]); len(got) != 1 {
		t.Errorf("surplus inputs produced %d records, want 1", len(got))
	}
	// Bogus EDID bytes are skipped, never panic.
	bad := []EDIDInput{{KeyPath: "x", EDID: []byte{1, 2, 3}}}
	if got := planEDIDSpoof(bad, displays); len(got) != 0 {
		t.Errorf("bad EDID produced %+v", got)
	}
}
