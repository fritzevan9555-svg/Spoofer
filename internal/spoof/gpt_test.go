package spoof

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Test helpers: synthetic GPT structures
// ---------------------------------------------------------------------------

func synthGPTHeader(diskGUID string, entriesLBA uint64, numEntries, entrySize uint32, lastUsable uint64) []byte {
	sec := make([]byte, 512)
	copy(sec[gptHdrSigOff:gptHdrSigOff+8], gptSigString)
	binary.LittleEndian.PutUint32(sec[0x08:], 0x00010000) // revision 1.0
	binary.LittleEndian.PutUint32(sec[gptHdrHeaderSizeOff:], gptHeaderSize)
	binary.LittleEndian.PutUint64(sec[gptHdrMyLBAAOff:], 1)
	binary.LittleEndian.PutUint64(sec[gptHdrAltLBAAOff:], 0)
	binary.LittleEndian.PutUint64(sec[gptHdrFirstUsable:], 22)
	binary.LittleEndian.PutUint64(sec[gptHdrLastUsable:], lastUsable)
	if g, ok := gptGUIDBytes(diskGUID); ok {
		copy(sec[gptHdrDiskGUIDOff:], g[:])
	}
	binary.LittleEndian.PutUint64(sec[gptHdrEntriesLBAOff:], entriesLBA)
	binary.LittleEndian.PutUint32(sec[gptHdrNumEntriesOff:], numEntries)
	binary.LittleEndian.PutUint32(sec[gptHdrEntrySizeOff:], entrySize)
	gptSetHeaderCRC(sec)
	return sec
}

func synthGPTEntry(partType, unique string, first, last uint64) []byte {
	e := make([]byte, 128)
	if g, ok := gptGUIDBytes(partType); ok {
		copy(e[gptEntTypeGUIDOff:], g[:])
	}
	if g, ok := gptGUIDBytes(unique); ok {
		copy(e[gptEntUniqueOff:], g[:])
	}
	binary.LittleEndian.PutUint64(e[gptEntFirstLBAOff:], first)
	binary.LittleEndian.PutUint64(e[gptEntLastLBAOff:], last)
	return e
}

func buildGPTTable(entries [][]byte, numEntries int, entrySize int) []byte {
	table := make([]byte, numEntries*entrySize)
	for i, e := range entries {
		copy(table[i*entrySize:], e)
	}
	return table
}

// refCRC32 is an independent bit-by-bit CRC-32 (reflected, poly 0xEDB88320,
// init/final 0xFFFFFFFF) — the algorithm the UEFI spec prescribes. Comparing
// it against hash/crc32.ChecksumIEEE proves the table-driven implementation
// matches the spec without trusting the library's own docs.
func refCRC32(data []byte) uint32 {
	crc := uint32(0xFFFFFFFF)
	for _, b := range data {
		crc ^= uint32(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xEDB88320
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// ---------------------------------------------------------------------------
// GUID encoding
// ---------------------------------------------------------------------------

func TestGPTGUIDMixedEndianEncoding(t *testing.T) {
	// Known vector: text order 01020304-0506-0708-090a-0b0c0d0e0f10 must
	// encode as Data1/2/3 little-endian + Data4 verbatim.
	g, ok := gptGUIDBytes("01020304-0506-0708-090a-0b0c0d0e0f10")
	if !ok {
		t.Fatal("gptGUIDBytes rejected a valid GUID")
	}
	want := []byte{0x04, 0x03, 0x02, 0x01, 0x06, 0x05, 0x08, 0x07, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	if !bytes.Equal(g[:], want) {
		t.Errorf("encoded = % x, want % x", g, want)
	}
	// Round trip back to text.
	if got := gptGUIDString(g[:]); got != "01020304-0506-0708-090a-0b0c0d0e0f10" {
		t.Errorf("decoded = %q, want 01020304-0506-0708-090a-0b0c0d0e0f10", got)
	}
	// Braces and uppercase must parse identically.
	g2, ok := gptGUIDBytes("{01020304-0506-0708-090A-0B0C0D0E0F10}")
	if !ok || g2 != g {
		t.Errorf("braced/uppercase parse mismatch: ok=%v", ok)
	}
}

func TestGPTGUIDBytesRejectsGarbage(t *testing.T) {
	for _, s := range []string{"", "01020304-0506-0708-090a-0b0c0d0e0f1", "gg020304-0506-0708-090a-0b0c0d0e0f10", "0102030405060708090a0b0c0d0e0f10"} {
		if _, ok := gptGUIDBytes(s); ok {
			t.Errorf("gptGUIDBytes(%q) accepted, want reject", s)
		}
	}
	if got := gptGUIDString([]byte{1, 2, 3}); got != "" {
		t.Errorf("gptGUIDString(wrong len) = %q, want \"\"", got)
	}
}

// ---------------------------------------------------------------------------
// CRC semantics
// ---------------------------------------------------------------------------

func TestGPTCRCMatchesSpecAlgorithm(t *testing.T) {
	// gptEntryCRC (hash/crc32.ChecksumIEEE) must equal the independent
	// bit-by-bit implementation on varied inputs; this is what proves the GPT
	// CRC choice matches the UEFI spec without trusting the library's docs.
	inputs := [][]byte{
		{},
		{0},
		[]byte("EFI PART"),
		make([]byte, 512),
		bytes.Repeat([]byte{0xA5}, 1024),
	}
	for i, in := range inputs {
		if got, want := gptEntryCRC(in), refCRC32(in); got != want {
			t.Errorf("input %d: ChecksumIEEE = %08X, ref = %08X", i, got, want)
		}
	}
}

func TestGPTHeaderCRCIgnoresCRCField(t *testing.T) {
	hdr := synthGPTHeader("11111111-2222-3333-4444-555555555555", 2, 4, 128, 1000)
	crc1, ok := gptHeaderCRC(hdr)
	if !ok {
		t.Fatal("gptHeaderCRC failed on a valid header")
	}
	// Zeroing the stored CRC must not change the computed value (the field is
	// excluded by the zeroing step inside gptHeaderCRC).
	binary.LittleEndian.PutUint32(hdr[gptHdrCRCOff:], 0xDEADBEEF)
	crc2, _ := gptHeaderCRC(hdr)
	if crc1 != crc2 {
		t.Errorf("computed CRC changed with the stored field: %08X vs %08X", crc1, crc2)
	}
	// And any other byte change must change it.
	hdr[0x38] ^= 0xFF
	crc3, _ := gptHeaderCRC(hdr)
	if crc1 == crc3 {
		t.Errorf("CRC unchanged after patching the disk GUID")
	}
	// gptSetHeaderCRC + gptHeaderCRCOK must round-trip.
	gptSetHeaderCRC(hdr)
	if !gptHeaderCRCOK(hdr) {
		t.Errorf("header CRC round trip failed")
	}
	// The entry-CRC field lives INSIDE the header, so writing it invalidates
	// the stored header CRC until gptSetHeaderCRC runs again — the writer must
	// order its writes accordingly.
	binary.LittleEndian.PutUint32(hdr[gptHdrEntryCRCOff:], 1)
	if gptHeaderCRCOK(hdr) {
		t.Errorf("stale header CRC after touching the entry-CRC field still checked OK")
	}
	gptSetHeaderCRC(hdr)
	if !gptHeaderCRCOK(hdr) {
		t.Errorf("recomputed header CRC did not recover")
	}
}

// ---------------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------------

func TestParseGPTHeader(t *testing.T) {
	hdr := synthGPTHeader("aabbccdd-eeff-0011-2233-445566778899", 2, 128, 128, 4095)
	info, ok := parseGPTHeader(hdr)
	if !ok {
		t.Fatal("parseGPTHeader rejected a synthetic header")
	}
	if info.EntriesLBA != 2 || info.NumEntries != 128 || info.EntrySize != 128 {
		t.Errorf("parsed fields wrong: %+v", info)
	}
	if info.DiskGUID != "aabbccdd-eeff-0011-2233-445566778899" {
		t.Errorf("DiskGUID = %q", info.DiskGUID)
	}
	if info.LastUsableLBA != 4095 {
		t.Errorf("LastUsableLBA = %d", info.LastUsableLBA)
	}
	if info.HeaderSize != gptHeaderSize {
		t.Errorf("HeaderSize = %d", info.HeaderSize)
	}
}

func TestParseGPTHeaderRejects(t *testing.T) {
	cases := map[string]func([]byte) []byte{
		"too short":     func(s []byte) []byte { return s[:50] },
		"bad signature": func(s []byte) []byte { s[0] = 'X'; return s },
		"header too small": func(s []byte) []byte {
			binary.LittleEndian.PutUint32(s[gptHdrHeaderSizeOff:], 64)
			return s
		},
		"zero entries": func(s []byte) []byte {
			binary.LittleEndian.PutUint32(s[gptHdrNumEntriesOff:], 0)
			return s
		},
		"tiny entry size": func(s []byte) []byte {
			binary.LittleEndian.PutUint32(s[gptHdrEntrySizeOff:], 16)
			return s
		},
		"absurd table": func(s []byte) []byte {
			binary.LittleEndian.PutUint32(s[gptHdrNumEntriesOff:], 1<<20)
			return s
		},
	}
	base := synthGPTHeader("aabbccdd-eeff-0011-2233-445566778899", 2, 128, 128, 4095)
	for name, mutate := range cases {
		sec := make([]byte, 512)
		copy(sec, base)
		if _, ok := parseGPTHeader(mutate(sec)); ok {
			t.Errorf("parseGPTHeader accepted %s", name)
		}
	}
}

// ---------------------------------------------------------------------------
// Entry table planning
// ---------------------------------------------------------------------------

func TestGPTPartitionGUIDsSkipsFreeSlots(t *testing.T) {
	entries := [][]byte{
		synthGPTEntry("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "aaaaaaaa-0000-0000-0000-000000000001", 34, 63),
		{}, // free slot
		synthGPTEntry("e3c9e316-0b5c-4db8-817d-f92df00215ae", "bbbbbbbb-0000-0000-0000-000000000002", 64, 100000),
	}
	table := buildGPTTable(entries, 4, 128) // 4th slot free
	guids := gptPartitionGUIDs(table, 4, 128)
	if len(guids) != 2 {
		t.Fatalf("got %d GUIDs, want 2 (free slots skipped)", len(guids))
	}
	if guids[0] != "aaaaaaaa-0000-0000-0000-000000000001" || guids[1] != "bbbbbbbb-0000-0000-0000-000000000002" {
		t.Errorf("GUIDs out of order or wrong: %v", guids)
	}
}

func TestGPTPatchEntryGUIDs(t *testing.T) {
	old1 := "aaaaaaaa-0000-0000-0000-000000000001"
	old2 := "bbbbbbbb-0000-0000-0000-000000000002"
	entries := [][]byte{
		synthGPTEntry("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", old1, 34, 63),
		{},
		synthGPTEntry("e3c9e316-0b5c-4db8-817d-f92df00215ae", old2, 64, 100000),
	}
	table := buildGPTTable(entries, 4, 128)
	orig := append([]byte(nil), table...)

	repl := map[string][16]byte{}
	for _, old := range []string{old1, old2} {
		g, ok := gptGUIDBytes(deriveGptPartGUID("seed", old))
		if !ok {
			t.Fatalf("derived GUID did not parse: %s", deriveGptPartGUID("seed", old))
		}
		repl[strings.ToLower(old)] = g
	}
	if n := gptPatchEntryGUIDs(table, 4, 128, repl); n != 2 {
		t.Errorf("patched = %d, want 2", n)
	}
	// Free slot still zero, entry boundaries intact.
	if !isAllZero(table[128:256]) {
		t.Errorf("free slot was written")
	}
	got := gptPartitionGUIDs(table, 4, 128)
	if got[0] != strings.ToLower(deriveGptPartGUID("seed", old1)) || got[1] != strings.ToLower(deriveGptPartGUID("seed", old2)) {
		t.Errorf("patched GUIDs wrong: %v", got)
	}
	// FirstLBA/LastLBA/Attributes/Name must be untouched.
	if binary.LittleEndian.Uint64(table[gptEntFirstLBAOff:]) != 34 || binary.LittleEndian.Uint64(table[gptEntLastLBAOff:]) != 63 {
		t.Errorf("entry LBA fields were modified")
	}
	// Empty repl must be a no-op.
	table2 := buildGPTTable(entries, 4, 128)
	if n := gptPatchEntryGUIDs(table2, 4, 128, map[string][16]byte{}); n != 0 {
		t.Errorf("empty repl patched %d entries", n)
	}
	if !bytes.Equal(table2, orig) {
		t.Errorf("empty repl mutated the table")
	}
}

func TestGPTSetEntryGUIDBounds(t *testing.T) {
	table := make([]byte, 256)
	g, _ := gptGUIDBytes("cccccccc-0000-0000-0000-000000000001")
	if !gptSetEntryGUID(table, 1, 128, g) {
		t.Errorf("in-bounds set failed")
	}
	if gptSetEntryGUID(table, 2, 128, g) {
		t.Errorf("out-of-bounds set succeeded")
	}
}

// ---------------------------------------------------------------------------
// Derivation
// ---------------------------------------------------------------------------

func TestGPTDerivationDeterministicAndSeparated(t *testing.T) {
	old := "01020304-0506-0708-090a-0b0c0d0e0f10"
	a := deriveGptPartGUID("seed", old)
	b := deriveGptPartGUID("seed", strings.ToUpper(old))
	if a != b {
		t.Errorf("derivation not case-insensitive on the old GUID")
	}
	if a != deriveGptPartGUID("seed", old) {
		t.Errorf("derivation not deterministic")
	}
	if a == deriveGptPartGUID("other", old) {
		t.Errorf("seed change did not change the derived GUID")
	}
	if a == strings.ToUpper(old) {
		t.Errorf("derived GUID equals the old one (collision?)")
	}
	// Domain separation: the disk-GUID derivation must differ from the
	// partition derivation for the same old GUID.
	if deriveGptDiskGUID("seed", old) == a {
		t.Errorf("disk and partition derivations collided")
	}
	if !isValidGUID(a) {
		t.Errorf("derived partition GUID malformed: %q", a)
	}
}

// ---------------------------------------------------------------------------
// MountedDevices blob helpers
// ---------------------------------------------------------------------------

func TestGPTMountBlobRoundTrip(t *testing.T) {
	partGUID := "0a0b0c0d-0e0f-4010-8020-304050607080"
	blob := gptBlob(partGUID)
	if got := gptMountGUID(blob); got != partGUID {
		t.Errorf("gptMountGUID = %q, want %q", got, partGUID)
	}
	newGUID := "11111111-2222-3333-4444-555555555555"
	patched := patchGPTMountBlob(blob, newGUID)
	if got := gptMountGUID(patched); got != newGUID {
		t.Errorf("patched blob GUID = %q, want %q", got, newGUID)
	}
	if string(patched[:8]) != "DMIO:ID:" {
		t.Errorf("prefix clobbered")
	}
	// Non-GPT input must be rejected, not corrupted.
	if patchGPTMountBlob([]byte{1, 2, 3}, newGUID) != nil {
		t.Errorf("short blob patched")
	}
	if patchGPTMountBlob(make([]byte, 24), newGUID) != nil {
		t.Errorf("non-DMIO blob patched")
	}
	if patchGPTMountBlob(blob, "not-a-guid") != nil {
		t.Errorf("bad GUID patched")
	}
	if got := gptMountGUID([]byte{1, 2, 3}); got != "" {
		t.Errorf("gptMountGUID(short) = %q", got)
	}
}

// ---------------------------------------------------------------------------
// End-to-end pure pipeline: plan -> patch -> re-CRC -> re-parse
// ---------------------------------------------------------------------------

func TestGPTPlanPatchVerifyPipeline(t *testing.T) {
	diskGUID := "d0d00000-0000-0000-0000-000000000001"
	part1 := "aaaaaaaa-0000-0000-0000-000000000001"
	part2 := "bbbbbbbb-0000-0000-0000-000000000002"
	hdr := synthGPTHeader(diskGUID, 2, 4, 128, 4095)
	table := buildGPTTable([][]byte{
		synthGPTEntry("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", part1, 34, 63),
		synthGPTEntry("e3c9e316-0b5c-4db8-817d-f92df00215ae", part2, 64, 2047),
	}, 4, 128)

	info, ok := parseGPTHeader(hdr)
	if !ok {
		t.Fatal("header parse failed")
	}

	// Plan: disk GUID + every used partition GUID, via the shared derivations.
	repl := map[string][16]byte{}
	newDisk, ok := gptGUIDBytes(deriveGptDiskGUID("seed", diskGUID))
	if !ok {
		t.Fatal("derived disk GUID did not parse")
	}
	for _, old := range gptPartitionGUIDs(table, int(info.NumEntries), int(info.EntrySize)) {
		g, ok := gptGUIDBytes(deriveGptPartGUID("seed", old))
		if !ok {
			t.Fatalf("derived partition GUID did not parse: %s", old)
		}
		repl[strings.ToLower(old)] = g
	}

	// Patch: disk GUID into the header, partition GUIDs into the table, then
	// recompute both CRCs — exactly what the Windows writer does. The entry-CRC
	// field lives inside the header, so it must be written BEFORE the header
	// CRC is computed.
	gptSetDiskGUID(hdr, newDisk)
	if n := gptPatchEntryGUIDs(table, int(info.NumEntries), int(info.EntrySize), repl); n != 2 {
		t.Fatalf("patched %d entries, want 2", n)
	}
	binary.LittleEndian.PutUint32(hdr[gptHdrEntryCRCOff:], gptEntryCRC(table))
	gptSetHeaderCRC(hdr)

	// Verify: re-parse from scratch; everything must check out.
	info2, ok := parseGPTHeader(hdr)
	if !ok {
		t.Fatal("re-parse failed")
	}
	if info2.DiskGUID != strings.ToLower(deriveGptDiskGUID("seed", diskGUID)) {
		t.Errorf("disk GUID = %q", info2.DiskGUID)
	}
	if !gptHeaderCRCOK(hdr) {
		t.Errorf("header CRC mismatch after patching")
	}
	stored := binary.LittleEndian.Uint32(hdr[gptHdrEntryCRCOff:])
	if stored != gptEntryCRC(table) {
		t.Errorf("stored entry CRC %08X != computed %08X", stored, gptEntryCRC(table))
	}
	want := []string{
		strings.ToLower(deriveGptPartGUID("seed", part1)),
		strings.ToLower(deriveGptPartGUID("seed", part2)),
	}
	got := gptPartitionGUIDs(table, int(info2.NumEntries), int(info2.EntrySize))
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("patched GUIDs = %v, want %v", got, want)
	}
	// The MountedDevices blob for part1 must agree with the table entry.
	newPart1 := mustGUIDBytes(deriveGptPartGUID("seed", part1))
	mountBlob := append([]byte("DMIO:ID:"), newPart1[:]...)
	if gptMountGUID(mountBlob) != strings.ToLower(deriveGptPartGUID("seed", part1)) {
		t.Errorf("mount blob disagrees with the table")
	}
	if hex.EncodeToString(mountBlob[8:]) != hex.EncodeToString(table[gptEntUniqueOff:gptEntUniqueOff+16]) {
		t.Errorf("mount blob and table entry bytes differ")
	}
}

func mustGUIDBytes(s string) [16]byte {
	g, ok := gptGUIDBytes(s)
	if !ok {
		panic("bad GUID " + s)
	}
	return g
}

func TestGPTSectorCount(t *testing.T) {
	cases := []struct{ n, want uint64 }{{0, 0}, {1, 1}, {512, 1}, {513, 2}, {1024, 2}}
	for _, c := range cases {
		if got := gptSectorCount(c.n); got != c.want {
			t.Errorf("gptSectorCount(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}
