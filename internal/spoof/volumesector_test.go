package spoof

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// newSector builds a 512-byte boot sector of the given kind with a known
// serial, mirroring the on-disk layout documented in volumesector.go.
func newSector(kind string, serial uint64) []byte {
	sec := make([]byte, bootSectorSize)
	switch kind {
	case "NTFS":
		copy(sec[ntfsSigOffset:], "NTFS")
		binary.LittleEndian.PutUint64(sec[ntfsSerialOff:], serial)
		binary.LittleEndian.PutUint32(sec[0x50:], 0x00000000) // checksum: informational, never verified at mount (see header)
	case "FAT32":
		copy(sec[fat32SigOffset:], "FAT32")
		sec[0x40] = 0x80 // drive number
		sec[0x41] = 0x00 // reserved head
		sec[0x42] = 0x29 // signature indicator
		binary.LittleEndian.PutUint32(sec[fat32SerialOff:], uint32(serial))
	case "FAT16":
		copy(sec[fat1216SigOffset:], "FAT16")
		binary.LittleEndian.PutUint32(sec[fat1216SerialOff:], uint32(serial))
	case "exFAT":
		sec[0x00] = 0xEB // jump
		sec[0x01] = 0x76
		sec[0x02] = 0x90
		copy(sec[exfatSigOffset:], exfatSig)
		binary.LittleEndian.PutUint32(sec[exfatSerialOff:], uint32(serial))
		sec[0x68] = 1             // fs revision major
		sec[0x69] = 0             // fs revision minor
		sec[exfatSectBitsOff] = 9 // 512-byte logical sectors
		sec[0x6D] = 0             // sectors per cluster (2^0)
		sec[0x6E] = 1             // number of FATs
		sec[0x6F] = 0x80          // drive selection
		binary.LittleEndian.PutUint16(sec[0x1FE:], 0xAA55)
	}
	return sec
}

// newExFatRegion builds a full 12-sector (6 KiB at 512-byte sectors) exFAT
// boot region: sector 0 from newSector, extended boot sectors 1-8 carrying
// the 0xAA550000 exboot signature in their last DWORD, sectors 9-10 zero.
// Sector 11 (the checksum replicas) is left for exfatWriteBootChecksum.
func newExFatRegion(serial uint32) []byte {
	region := make([]byte, exfatBootSectors*bootSectorSize)
	copy(region, newSector("exFAT", uint64(serial)))
	for s := 1; s <= 8; s++ {
		binary.LittleEndian.PutUint32(region[s*bootSectorSize+bootSectorSize-4:], 0xAA550000)
	}
	return region
}

func TestParseVolumeSerialNTFSLow32Bits(t *testing.T) {
	sec := newSector("NTFS", 0x0123456789ABCDEF)
	got, ok := parseVolumeSerial(sec)
	if !ok {
		t.Fatal("NTFS sector not recognized")
	}
	// The API value is the low 32 bits of the QWORD, reported verbatim.
	if got != "89ABCDEF" {
		t.Fatalf("got %q, want 89ABCDEF", got)
	}
}

func TestParseVolumeSerialFAT32(t *testing.T) {
	sec := newSector("FAT32", 0xDEADBEEF)
	got, ok := parseVolumeSerial(sec)
	if !ok {
		t.Fatal("FAT32 sector not recognized")
	}
	if got != "DEADBEEF" {
		t.Fatalf("got %q, want DEADBEEF", got)
	}
}

func TestParseVolumeSerialFAT16(t *testing.T) {
	sec := newSector("FAT16", 0x12345678)
	got, ok := parseVolumeSerial(sec)
	if !ok {
		t.Fatal("FAT16 sector not recognized")
	}
	if got != "12345678" {
		t.Fatalf("got %q, want 12345678", got)
	}
}

func TestParseVolumeSerialExFAT(t *testing.T) {
	// exFAT keeps its serial in the boot sector at 0x64 (verified against the
	// Linux kernel's fs/exfat and relan/exfat), not in a directory entry.
	sec := newSector("exFAT", 0xCAFEBABE)
	got, ok := parseVolumeSerial(sec)
	if !ok {
		t.Fatal("exFAT sector not recognized")
	}
	if got != "CAFEBABE" {
		t.Fatalf("got %q, want CAFEBABE", got)
	}
}

func TestParseVolumeSerialUnknownFS(t *testing.T) {
	// An all-zero sector carries no filesystem signature.
	sec := make([]byte, bootSectorSize)
	if _, ok := parseVolumeSerial(sec); ok {
		t.Fatal("blank sector should not be recognized")
	}
}

func TestParseVolumeSerialTruncatedSector(t *testing.T) {
	sec := newSector("NTFS", 1)
	if _, ok := parseVolumeSerial(sec[:ntfsSerialOff+4]); ok {
		t.Fatal("sector too short for the serial field should not parse")
	}
}

func TestWriteVolumeSerialRoundTrip(t *testing.T) {
	for _, kind := range []string{"NTFS", "FAT32", "FAT16", "exFAT"} {
		sec := newSector(kind, 0xAAAAAAAA)
		if err := writeVolumeSerial(sec, "A1B2C3D4"); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		got, ok := parseVolumeSerial(sec)
		if !ok {
			t.Fatalf("%s: sector lost recognition after write", kind)
		}
		if got != "A1B2C3D4" {
			t.Fatalf("%s: got %q, want A1B2C3D4", kind, got)
		}
	}
}

func TestWriteVolumeSerialNTFSKeepsHighBytes(t *testing.T) {
	// High 4 bytes of the QWORD must survive the write so that restore only
	// needs the 32-bit backup value, and the checksum at 0x50 stays intact.
	sec := newSector("NTFS", 0x0123456789ABCDEF)
	checksum := append([]byte(nil), sec[0x50:0x54]...)
	orig := append([]byte(nil), sec...)

	if err := writeVolumeSerial(sec, "A1B2C3D4"); err != nil {
		t.Fatal(err)
	}
	// Low 4 bytes replaced (little-endian of 0xA1B2C3D4).
	want := []byte{0xD4, 0xC3, 0xB2, 0xA1}
	if !bytes.Equal(sec[ntfsSerialOff:ntfsSerialOff+4], want) {
		t.Fatalf("low bytes = %x, want %x", sec[ntfsSerialOff:ntfsSerialOff+4], want)
	}
	// High 4 bytes untouched.
	if !bytes.Equal(sec[ntfsSerialOff+4:ntfsSerialOff+8], orig[ntfsSerialOff+4:ntfsSerialOff+8]) {
		t.Fatalf("high bytes were modified: %x", sec[ntfsSerialOff+4:ntfsSerialOff+8])
	}
	// Checksum DWORD at 0x50 untouched.
	if !bytes.Equal(sec[0x50:0x54], checksum) {
		t.Fatal("NTFS checksum was modified")
	}
	// Everything outside the 4 serial bytes untouched.
	for i := range sec {
		if i >= ntfsSerialOff && i < ntfsSerialOff+4 {
			continue
		}
		if sec[i] != orig[i] {
			t.Fatalf("byte 0x%02x changed: %02x -> %02x", i, orig[i], sec[i])
		}
	}
}

func TestWriteVolumeSerialFAT32KeepsSurroundingBytes(t *testing.T) {
	sec := newSector("FAT32", 0xAAAAAAAA)
	orig := append([]byte(nil), sec...)
	if err := writeVolumeSerial(sec, "00FF1234"); err != nil {
		t.Fatal(err)
	}
	for i := range sec {
		if i >= fat32SerialOff && i < fat32SerialOff+4 {
			continue
		}
		if sec[i] != orig[i] {
			t.Fatalf("byte 0x%02x changed: %02x -> %02x", i, orig[i], sec[i])
		}
	}
	got, _ := parseVolumeSerial(sec)
	if got != "00FF1234" {
		t.Fatalf("got %q, want 00FF1234", got)
	}
}

func TestWriteVolumeSerialRejectsBadInput(t *testing.T) {
	sec := newSector("NTFS", 1)
	if err := writeVolumeSerial(sec, "A1B2C3"); err == nil {
		t.Fatal("7-char serial should be rejected")
	}
	if err := writeVolumeSerial(sec, "A1B2C3DZ"); err == nil {
		t.Fatal("non-hex serial should be rejected")
	}
	blank := make([]byte, bootSectorSize)
	if err := writeVolumeSerial(blank, "A1B2C3D4"); err == nil {
		t.Fatal("sector without a signature should be rejected")
	}
}

// TestBootSectorReadWriteAtOffsetZero is a file-backed regression test for
// the CI windows-latest TestVerifyAfterApply failure: raw ReadFile/WriteFile
// with lpOverlapped=nil use and advance the handle's file pointer, so reading
// sector 0 left the pointer at 512 and the patched sector landed in sector 1
// instead of replacing sector 0. The verify read-back then saw the original
// serial and reported a mismatch.
func TestBootSectorReadWriteAtOffsetZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "volume.img")
	img := make([]byte, 4096)
	copy(img, newSector("NTFS", 0x0123456789ABCDEF))
	for i := bootSectorSize; i < len(img); i++ {
		img[i] = 0xEE // pattern: any misdirected write shows up here
	}
	if err := os.WriteFile(path, img, 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	sector, err := readBootSector(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := parseVolumeSerial(sector); !ok || got != "89ABCDEF" {
		t.Fatalf("initial serial = %q (ok=%v), want 89ABCDEF", got, ok)
	}
	if err := writeVolumeSerial(sector, "A1B2C3D4"); err != nil {
		t.Fatal(err)
	}
	if err := writeBootSector(f, sector); err != nil {
		t.Fatal(err)
	}
	f.Close()

	// Fresh handle: the serial at offset 0 must be the patched value.
	f2, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	sector2, err := readBootSector(f2)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := parseVolumeSerial(sector2)
	if !ok || got != "A1B2C3D4" {
		t.Fatalf("serial after write = %q (ok=%v), want A1B2C3D4 "+
			"(write landed outside sector 0?)", got, ok)
	}
	// High 4 bytes of the QWORD survive; low 4 replaced.
	if v := binary.LittleEndian.Uint64(sector2[ntfsSerialOff:]); v != 0x01234567A1B2C3D4 {
		t.Fatalf("QWORD = %016X, want 01234567A1B2C3D4", v)
	}
	// Everything past the boot sector untouched.
	rest := make([]byte, 4096-bootSectorSize)
	if _, err := f2.ReadAt(rest, bootSectorSize); err != nil {
		t.Fatal(err)
	}
	for i, b := range rest {
		if b != 0xEE {
			t.Fatalf("byte %d past boot sector = %02x, want EE "+
				"(write landed at the wrong offset?)", bootSectorSize+i, b)
		}
	}
}

func TestExFatBootChecksumSkipsVolatileBytes(t *testing.T) {
	// The checksum must ignore vol_flags (0x6A-0x6B) and percent_in_use
	// (0x70): Windows rewrites those at runtime without recomputing.
	region := newExFatRegion(0x11223344)
	base, ok := exfatBootChecksum(region, bootSectorSize)
	if !ok {
		t.Fatal("checksum of a full region failed")
	}
	region[0x6A] = 0x02 // VOLUME_DIRTY
	region[0x6B] = 0x00
	region[0x70] = 0x57 // percent in use
	got, ok := exfatBootChecksum(region, bootSectorSize)
	if !ok {
		t.Fatal("checksum of a full region failed")
	}
	if got != base {
		t.Fatalf("checksum changed when volatile bytes changed: %08X -> %08X", base, got)
	}
	// A non-exempt byte must change the checksum.
	region[exfatSerialOff] = 0x45
	got2, _ := exfatBootChecksum(region, bootSectorSize)
	if got2 == base {
		t.Fatal("checksum ignored the serial byte at 0x64")
	}
}

func TestExFatWriteBootChecksumReplicatesSector11(t *testing.T) {
	region := newExFatRegion(0xA1B2C3D4)
	if err := exfatWriteBootChecksum(region, bootSectorSize); err != nil {
		t.Fatal(err)
	}
	want, ok := exfatBootChecksum(region, bootSectorSize)
	if !ok {
		t.Fatal("checksum of a full region failed")
	}
	for i := (exfatBootSectors - 1) * bootSectorSize; i < len(region); i += 4 {
		if v := binary.LittleEndian.Uint32(region[i:]); v != want {
			t.Fatalf("sector-11 DWORD at +%d = %08X, want %08X", i, v, want)
		}
	}
	// Sectors 0-10 must not be touched by the write-back.
	untouched := newExFatRegion(0xA1B2C3D4)
	for i := 0; i < (exfatBootSectors-1)*bootSectorSize; i++ {
		if region[i] != untouched[i] {
			t.Fatalf("byte %d in sectors 0-10 changed: %02X -> %02X", i, untouched[i], region[i])
		}
	}
}

func TestExFatWriteBootChecksumRejectsShortRegion(t *testing.T) {
	short := make([]byte, bootSectorSize) // one sector, need twelve
	if err := exfatWriteBootChecksum(short, bootSectorSize); err == nil {
		t.Fatal("short region should be rejected")
	}
}

func TestExFatRegionFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exfat.img")
	region := newExFatRegion(0x12345678)
	if err := exfatWriteBootChecksum(region, bootSectorSize); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, region, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := readBootRegion(f, len(region))
	if err != nil {
		t.Fatal(err)
	}
	// Re-parsing the serial from the reloaded region must agree.
	sec, ok := parseVolumeSerial(got[:bootSectorSize])
	if !ok {
		t.Fatal("exFAT region not recognized after round-trip")
	}
	if sec != "12345678" {
		t.Fatalf("serial = %q, want 12345678", sec)
	}
	// The stored checksum must still verify after the round-trip.
	want, _ := exfatBootChecksum(region, bootSectorSize)
	stored := binary.LittleEndian.Uint32(got[(exfatBootSectors-1)*bootSectorSize:])
	if stored != want {
		t.Fatalf("stored checksum %08X != recomputed %08X", stored, want)
	}
}

func TestIsExFatSector(t *testing.T) {
	if !isExFatSector(newSector("exFAT", 1)) {
		t.Fatal("exFAT sector not detected by signature")
	}
	if isExFatSector(newSector("NTFS", 1)) {
		t.Fatal("NTFS sector misdetected as exFAT")
	}
	if isExFatSector(newSector("FAT32", 1)) {
		t.Fatal("FAT32 sector misdetected as exFAT")
	}
	// An NTFS sector whose 0x6C byte happens to be in 9-12 must NOT be
	// treated as exFAT: the region write path rewrites 12 sectors, which
	// would clobber fields past sector 0 of a non-exFAT volume.
	tricky := newSector("NTFS", 1)
	tricky[exfatSectBitsOff] = 11
	if isExFatSector(tricky) {
		t.Fatal("NTFS sector with 0x6C=11 misdetected as exFAT")
	}
}

func TestExFatSectorSizeRange(t *testing.T) {
	for _, bits := range []int{9, 10, 11, 12} {
		sec := make([]byte, bootSectorSize)
		sec[exfatSectBitsOff] = byte(bits)
		size, ok := exfatSectorSize(sec)
		if !ok || size != 1<<bits {
			t.Fatalf("sect bits %d: got size %d ok=%v, want %d", bits, size, ok, 1<<bits)
		}
	}
	for _, bits := range []int{0, 8, 13, 255} {
		sec := make([]byte, bootSectorSize)
		sec[exfatSectBitsOff] = byte(bits)
		if _, ok := exfatSectorSize(sec); ok {
			t.Fatalf("sect bits %d should be rejected", bits)
		}
	}
}

func TestExFatChecksumKnownVector(t *testing.T) {
	// Known-answer vector: a minimal exFAT boot region (512-byte sectors).
	// The expected checksum comes from an independent Python implementation
	// of the ECMA-167 algorithm (sum = ror32(sum,1) + byte over sectors
	// 0-10, skipping 0x6A/0x6B/0x70), cross-checked against the Linux
	// kernel's exfat_calc_chksum32 semantics.
	region := make([]byte, exfatBootSectors*bootSectorSize)
	copy(region[0x00:], []byte{0xEB, 0x76, 0x90})
	copy(region[0x03:], "EXFAT   ")
	binary.LittleEndian.PutUint32(region[0x64:], 0x0BADF00D)
	region[0x68] = 1 // fs revision
	region[exfatSectBitsOff] = 9
	region[0x6E] = 1 // number of FATs
	binary.LittleEndian.PutUint32(region[0x1FE:], 0xAA55)
	want := uint32(0x801B35C4)
	got, ok := exfatBootChecksum(region, bootSectorSize)
	if !ok {
		t.Fatal("checksum of a full region failed")
	}
	if got != want {
		t.Fatalf("checksum = %08X, want %08X (algorithm diverged from the reference)", got, want)
	}
}
