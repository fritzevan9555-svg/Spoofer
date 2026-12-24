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
		binary.LittleEndian.PutUint32(sec[0x50:], 0x00000000) // checksum, must stay untouched
	case "FAT32":
		copy(sec[fat32SigOffset:], "FAT32")
		sec[0x40] = 0x80 // drive number
		sec[0x41] = 0x00 // reserved head
		sec[0x42] = 0x29 // signature indicator
		binary.LittleEndian.PutUint32(sec[fat32SerialOff:], uint32(serial))
	case "FAT16":
		copy(sec[fat1216SigOffset:], "FAT16")
		binary.LittleEndian.PutUint32(sec[fat1216SerialOff:], uint32(serial))
	}
	return sec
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

func TestParseVolumeSerialUnknownFS(t *testing.T) {
	// exFAT keeps its serial in a directory entry: no NTFS/FAT signature.
	sec := make([]byte, bootSectorSize)
	copy(sec[ntfsSigOffset:], "EXFAT   ")
	if _, ok := parseVolumeSerial(sec); ok {
		t.Fatal("exFAT sector should not be recognized")
	}
}

func TestParseVolumeSerialTruncatedSector(t *testing.T) {
	sec := newSector("NTFS", 1)
	if _, ok := parseVolumeSerial(sec[:ntfsSerialOff+4]); ok {
		t.Fatal("sector too short for the serial field should not parse")
	}
}

func TestWriteVolumeSerialRoundTrip(t *testing.T) {
	for _, kind := range []string{"NTFS", "FAT32", "FAT16"} {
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
	exfat := make([]byte, bootSectorSize)
	copy(exfat[ntfsSigOffset:], "EXFAT   ")
	if err := writeVolumeSerial(exfat, "A1B2C3D4"); err == nil {
		t.Fatal("exFAT sector should be rejected")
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
