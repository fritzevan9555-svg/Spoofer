package spoof

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// decodeProductKeyPKeyMaster is an independent reimplementation of PKeyMaster's
// ConvertFrom-DigitalProductId (PowerShell), used to cross-validate
// DecodeProductKey against a second implementation of the same algorithm,
// including its "N" injection branch.
func decodeProductKeyPKeyMaster(raw []byte) string {
	if len(raw) < 15 {
		return ""
	}
	digits := make([]byte, 15)
	copy(digits, raw[:15])
	byte14 := digits[14]
	injectN := (byte14 / 8) & 1
	digits[14] = byte14 & 0xF7

	key := ""
	lastRemainder := 0
	for i := 24; i >= 0; i-- {
		remainder := 0
		for j := 14; j >= 0; j-- {
			remainder = remainder*256 ^ int(digits[j])
			digits[j] = byte(remainder / 24)
			remainder %= 24
		}
		key = string(keyAlphabet[remainder]) + key
		lastRemainder = remainder
	}
	if injectN == 1 {
		// PKeyMaster: $key.Substring(1).Insert($lastRemainder, 'N')
		sub := key[1:]
		if lastRemainder > len(sub) {
			lastRemainder = len(sub)
		}
		key = sub[:lastRemainder] + "N" + sub[lastRemainder:]
	}
	return key
}

func TestEncodeProductKeyFixedVectors(t *testing.T) {
	// All-zero key: every character is alphabet index 0.
	raw, err := EncodeProductKey(strings.Repeat("B", 25))
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range raw {
		if b != 0 {
			t.Fatalf("all-B key encoded to % x, want all zero (byte %d)", raw, i)
		}
	}

	// Least-significant digit 1: v = 1 -> first byte 0x01.
	raw, err = EncodeProductKey(strings.Repeat("B", 24) + "C")
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != 1 {
		t.Fatalf("B*24+C encoded first byte = %02x, want 01", raw[0])
	}
	for _, b := range raw[1:] {
		if b != 0 {
			t.Fatalf("B*24+C encoded to % x, want 01 then zeros", raw)
		}
	}

	// Most-significant digit 23 ('9'): v = 23*24^24. The top byte must equal
	// floor(v / 2^112) = 5, the highest value GenerateProductKey allows so no
	// decoder injects an "N".
	raw, err = EncodeProductKey("9" + strings.Repeat("B", 24))
	if err != nil {
		t.Fatal(err)
	}
	v := new(big.Int).Mul(big.NewInt(23), new(big.Int).Exp(big.NewInt(24), big.NewInt(24), nil))
	top := new(big.Int).Rsh(v, 112)
	if int64(raw[14]) != top.Int64() || top.Int64() != 5 {
		t.Fatalf("top byte = %d, want %d (v = %s)", raw[14], top, v)
	}
	// Decoding it back yields the same key.
	if got := DecodeProductKey(raw); got != "9"+strings.Repeat("B", 24) {
		t.Fatalf("round-trip = %q", got)
	}
}

func TestDecodeProductKeyRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 5000; i++ {
		key := make([]byte, 25)
		for j := range key {
			key[j] = keyAlphabet[rng.Intn(24)]
		}
		k := string(key)
		raw, err := EncodeProductKey(k)
		if err != nil {
			t.Fatalf("encode %q: %v", k, err)
		}
		if got := DecodeProductKey(raw); got != k {
			t.Fatalf("round-trip mismatch: %q -> %q", k, got)
		}
		// The independent PKeyMaster implementation must agree for keys whose
		// top byte is < 8 (always true for 25-digit values; the injection
		// branch only fires at bit 3, which such values never set).
		if raw[14] < 8 {
			if got := decodeProductKeyPKeyMaster(raw); got != k {
				t.Fatalf("pkeymaster mismatch for %q: got %q (top byte %d)", k, got, raw[14])
			}
		}
	}
}

func TestEncodeProductKeyValidation(t *testing.T) {
	if _, err := EncodeProductKey(strings.Repeat("B", 24)); err == nil {
		t.Fatal("24-char key should fail")
	}
	if _, err := EncodeProductKey(strings.Repeat("B", 26)); err == nil {
		t.Fatal("26-char key should fail")
	}
	if _, err := EncodeProductKey("BCDFGHJKMPQRTVWXY234678N"); err == nil {
		t.Fatal("key with 'N' (outside the alphabet) should fail")
	}
	if _, err := EncodeProductKey("bcdfghjkmpqrtvwxy2346789b"); err != nil {
		t.Fatalf("lowercase key should be accepted: %v", err)
	}
	if _, err := EncodeProductKey("BCDFG-HJKMP-QRTVW-XY234-6789B"); err != nil {
		t.Fatalf("dashed/spaced key should be accepted: %v", err)
	}
}

func TestFormatProductKey(t *testing.T) {
	// 25 characters: the 24-char alphabet plus a trailing 'B'.
	raw, err := EncodeProductKey("BCDFGHJKMPQRTVWXY2346789B")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatProductKey(raw); got != "BCDFG-HJKMP-QRTVW-XY234-6789B" {
		t.Fatalf("format = %q", got)
	}
}

func TestGenerateProductKeyProperties(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 500; i++ {
		r := testReport()
		r.Identifiers.MachineGUID = randomGUID(rng)
		r.Identifiers.ComputerSystemUUID = randomGUID(rng)

		key := GenerateProductKey(r)
		if len(key) != 25 {
			t.Fatalf("key %q has length %d", key, len(key))
		}
		if strings.ContainsRune(key, 'N') {
			t.Fatalf("generated key %q contains N", key)
		}
		for _, c := range key {
			if strings.IndexRune(keyAlphabet, c) < 0 {
				t.Fatalf("generated key %q has char %q outside the alphabet", key, c)
			}
		}
		raw, err := EncodeProductKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if raw[14] >= 6 {
			t.Fatalf("key %q encodes to top byte %d (>= 6); an N-inserting decoder would corrupt it", key, raw[14])
		}
		// Determinism: same identity -> same key.
		if again := GenerateProductKey(r); again != key {
			t.Fatal("GenerateProductKey is not deterministic")
		}
	}
}

func randomGUID(rng *rand.Rand) string {
	const hexDigits = "0123456789abcdef"
	b := make([]byte, 36)
	const template = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
	for i := 0; i < len(template); i++ {
		if template[i] == 'x' {
			b[i] = hexDigits[rng.Intn(16)]
		} else {
			b[i] = template[i]
		}
	}
	return string(b)
}

func syntheticDPIDBlob() []byte {
	blob := make([]byte, dpidSize)
	binary.LittleEndian.PutUint32(blob[0:4], dpidSize)
	blob[4] = 3 // MajorVersion
	copy(blob[dpidOffProductId:], "00345-OEM-89927-00003")
	copy(blob[dpidOffHwIDStatic:], "OLDSHWD")
	blob[dpidOffHwIDStatic+7] = 0
	copy(blob[dpidOffHwIDDynamic:], "OLDDYNM")
	blob[dpidOffHwIDDynamic+7] = 0
	binary.LittleEndian.PutUint32(blob[dpidOffVolSerS:dpidOffVolSerS+4], 0x11111111)
	binary.LittleEndian.PutUint32(blob[dpidOffRamS:dpidOffRamS+4], 4194304)
	binary.LittleEndian.PutUint32(blob[dpidOffBiosCksumS:dpidOffBiosCksumS+4], 0x22222222)
	binary.LittleEndian.PutUint32(blob[dpidOffVideoCksumS:dpidOffVideoCksumS+4], 0x33333333)
	return blob
}

func TestPatchDPIDBlobFields(t *testing.T) {
	blob := syntheticDPIDBlob()
	p := DPIDPatch{
		ProductID:        "12345-OEM-54321-67890",
		ProductKey:       bytes.Repeat([]byte{0xAB}, 15),
		VolumeSerial:     0xDEADBEEF,
		RAMKiB:           33554432,
		BIOSChecksum:     0x44444444,
		VideoBIOSCksum:   0x55555555,
		HardwareIDStatic: [8]byte{'N', 'E', 'W', 'S', 'T', 'A', 'T', 0},
		HardwareIDDyn:    [8]byte{'N', 'E', 'W', 'D', 'Y', 'N', 0, 0},
	}
	out, err := PatchDPIDBlob(blob, p)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out[dpidOffProductId : dpidOffProductId+23]); !strings.HasPrefix(got, "12345-OEM-54321-67890") {
		t.Fatalf("ProductId = %q", got)
	}
	if out[dpidOffProductId+23] != 0 {
		t.Fatal("ProductId not NUL-terminated")
	}
	if !bytes.Equal(out[dpidOffCDKey:dpidOffCDKey+15], p.ProductKey[:]) {
		t.Fatal("product key not written at 0x34")
	}
	if got := binary.LittleEndian.Uint32(out[dpidOffVolSerS:]); got != 0xDEADBEEF {
		t.Fatalf("VolSerStatic = %08x", got)
	}
	if got := binary.LittleEndian.Uint32(out[dpidOffVolSerD:]); got != 0xDEADBEEF {
		t.Fatalf("VolSerDynamic = %08x", got)
	}
	if got := binary.LittleEndian.Uint32(out[dpidOffRamS:]); got != 33554432 {
		t.Fatalf("RamStatic = %d", got)
	}
	if got := binary.LittleEndian.Uint32(out[dpidOffBiosCksumS:]); got != 0x44444444 {
		t.Fatalf("BiosCksumStatic = %08x", got)
	}
	if got := binary.LittleEndian.Uint32(out[dpidOffVideoCksumS:]); got != 0x55555555 {
		t.Fatalf("VideoCksumStatic = %08x", got)
	}
	if !bytes.HasPrefix(out[dpidOffHwIDStatic:], []byte("NEWSTAT")) {
		t.Fatalf("HardwareIdStatic = %q", out[dpidOffHwIDStatic:dpidOffHwIDStatic+8])
	}
	if !bytes.HasPrefix(out[dpidOffHwIDDynamic:], []byte("NEWDYN")) {
		t.Fatalf("HardwareIdDynamic = %q", out[dpidOffHwIDDynamic:dpidOffHwIDDynamic+8])
	}
	// The input blob must not be modified.
	if binary.LittleEndian.Uint32(blob[dpidOffVolSerS:]) != 0x11111111 {
		t.Fatal("PatchDPIDBlob modified the input blob")
	}
}

func TestPatchDPIDBlobEmptyPatchIsNoOp(t *testing.T) {
	blob := syntheticDPIDBlob()
	out, err := PatchDPIDBlob(blob, DPIDPatch{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, blob) {
		t.Fatal("empty patch modified the blob")
	}
}

func TestPatchDPIDBlobShortBlob(t *testing.T) {
	if _, err := PatchDPIDBlob(make([]byte, 0x42), DPIDPatch{}); err == nil {
		t.Fatal("0x42-byte blob should be rejected")
	}
	// A minimal 0x43-byte blob can still take a product key.
	blob := make([]byte, 0x43)
	binary.LittleEndian.PutUint32(blob[0:4], 0x43)
	if _, err := PatchDPIDBlob(blob, DPIDPatch{ProductKey: bytes.Repeat([]byte{1}, 15)}); err != nil {
		t.Fatalf("minimal blob should accept a key: %v", err)
	}
	if _, err := PatchDPIDBlob(syntheticDPIDBlob(), DPIDPatch{ProductKey: []byte{1, 2, 3}}); err == nil {
		t.Fatal("3-byte key should be rejected")
	}
}

func TestPatchDPIDBlob4(t *testing.T) {
	blob := make([]byte, 1272)
	binary.LittleEndian.PutUint32(blob[0:4], 1272)
	key := bytes.Repeat([]byte{0x5A}, 15)

	out := PatchDPIDBlob4(blob, key)
	if out == nil {
		t.Fatal("PatchDPIDBlob4 returned nil for a full-size blob")
	}
	if !bytes.Equal(out[808:823], key) {
		t.Fatal("key not written at offset 808")
	}
	// CDKey256Hash = SHA256 of the 16 raw CD-key bytes.
	h := sha256.Sum256(out[808:824])
	if !bytes.Equal(out[824:856], h[:]) {
		t.Fatal("CDKey256Hash not refreshed")
	}
	// Hash256 = SHA256 of the whole blob with the hash field zeroed.
	copyForHash := append([]byte{}, out...)
	for i := 856; i < 888; i++ {
		copyForHash[i] = 0
	}
	h = sha256.Sum256(copyForHash)
	if !bytes.Equal(out[856:888], h[:]) {
		t.Fatal("Hash256 not refreshed")
	}
	// Short blobs are rejected.
	if PatchDPIDBlob4(make([]byte, 800), key) != nil {
		t.Fatal("800-byte blob should return nil")
	}
}

func TestDPIDPatchFromReport(t *testing.T) {
	r := testReport()
	r.RAM.TotalGB = 32
	r.Storage.Volumes = []model.Volume{
		{Drive: "D:", Serial: "12345678"},
		{Drive: "C:", Serial: "CAFEBABE"},
	}
	p := DPIDPatchFromReport(r)

	if p.ProductID != productIDValue(r) {
		t.Fatalf("ProductID = %q, want %q", p.ProductID, productIDValue(r))
	}
	if p.RAMKiB != 32*1024*1024 {
		t.Fatalf("RAMKiB = %d, want %d", p.RAMKiB, 32*1024*1024)
	}
	if p.VolumeSerial != 0xCAFEBABE {
		t.Fatalf("VolumeSerial = %08X, want CAFEBABE (C: preferred over D:)", p.VolumeSerial)
	}
	if p.ProductKey == nil || len(p.ProductKey) != 15 {
		t.Fatalf("ProductKey = %v", p.ProductKey)
	}
	if p.HardwareIDStatic[7] != 0 {
		t.Fatal("HardwareIDStatic not NUL-terminated")
	}
	for i := 0; i < 7; i++ {
		if p.HardwareIDStatic[i] < 'A' || p.HardwareIDStatic[i] > 'Z' {
			if !(p.HardwareIDStatic[i] >= '2' && p.HardwareIDStatic[i] <= '9') {
				t.Fatalf("HardwareIDStatic char %d = %q not in A-Z2-9", i, p.HardwareIDStatic[i])
			}
		}
	}
	// Determinism.
	p2 := DPIDPatchFromReport(testReportWithRAMAndVolumes())
	if p2.ProductID != p.ProductID || p2.VolumeSerial != p.VolumeSerial || !bytes.Equal(p2.ProductKey, p.ProductKey) {
		t.Fatal("DPIDPatchFromReport is not deterministic")
	}
}

func testReportWithRAMAndVolumes() *model.Report {
	r := testReport()
	r.RAM.TotalGB = 32
	r.Storage.Volumes = []model.Volume{
		{Drive: "D:", Serial: "12345678"},
		{Drive: "C:", Serial: "CAFEBABE"},
	}
	return r
}

func TestBootVolumeSerial(t *testing.T) {
	r := testReport()
	r.Storage.Volumes = []model.Volume{{Drive: "C:", Serial: "A1B2C3D4"}}
	if got := bootVolumeSerial(r); got != 0xA1B2C3D4 {
		t.Fatalf("got %08X", got)
	}
	// No C: -> first volume with a serial.
	r.Storage.Volumes = []model.Volume{{Drive: "E:", Serial: ""}, {Drive: "D:", Serial: "11223344"}}
	if got := bootVolumeSerial(r); got != 0x11223344 {
		t.Fatalf("fallback got %08X", got)
	}
	// No serials anywhere -> 0.
	r.Storage.Volumes = []model.Volume{{Drive: "C:", Serial: ""}}
	if got := bootVolumeSerial(r); got != 0 {
		t.Fatalf("empty got %08X", got)
	}
	// Malformed serial -> 0.
	r.Storage.Volumes = []model.Volume{{Drive: "C:", Serial: "ZZ"}}
	if got := bootVolumeSerial(r); got != 0 {
		t.Fatalf("malformed got %08X", got)
	}
}

func TestParseHexUint32(t *testing.T) {
	n, err := parseHexUint32("CAFEBABE")
	if err != nil || n != 0xCAFEBABE {
		t.Fatalf("got %08X, %v", n, err)
	}
	if _, err := parseHexUint32("CAFE BABE"); err == nil {
		t.Fatal("space should be rejected")
	}
	if _, err := parseHexUint32("GGGGGGGG"); err == nil {
		t.Fatal("non-hex should be rejected")
	}
}

// TestDPIDBootSectorConsistency verifies the DPID volume-serial patch agrees
// with what the boot-sector patch writes: after writeVolumeSerial patches an
// NTFS sector, parseVolumeSerial must render the same 8-hex string the report
// carries, and bootVolumeSerial must parse it back to the same DWORD the DPID
// blob receives.
func TestDPIDBootSectorConsistency(t *testing.T) {
	sector := make([]byte, 512)
	copy(sector[3:], "NTFS")
	binary.LittleEndian.PutUint64(sector[0x48:], 0xFFFF8936CAFEBABE) // high bytes must survive

	serial, ok := parseVolumeSerial(sector)
	if !ok || serial != "CAFEBABE" {
		t.Fatalf("parse = %q, %v", serial, ok)
	}
	if err := writeVolumeSerial(sector, "DEADBEEF"); err != nil {
		t.Fatal(err)
	}
	// High 4 bytes untouched (restore only needs the 32-bit value).
	if got := binary.LittleEndian.Uint64(sector[0x48:]); got>>32 != 0xFFFF8936 {
		t.Fatalf("high bytes clobbered: %016x", got)
	}
	serial, _ = parseVolumeSerial(sector)
	if serial != "DEADBEEF" {
		t.Fatalf("round-trip = %q", serial)
	}

	r := testReport()
	r.Storage.Volumes = []model.Volume{{Drive: "C:", Serial: "DEADBEEF"}}
	if got := bootVolumeSerial(r); got != 0xDEADBEEF {
		t.Fatalf("bootVolumeSerial = %08X", got)
	}
}
