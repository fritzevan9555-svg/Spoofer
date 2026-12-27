package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// DigitalProductId is the 164-byte REG_BINARY blob at
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion that pidgen writes at
// install time. It bundles the encoded product key, the ProductId display
// string, and a hardware fingerprint (volume serials, RAM size, BIOS/video
// checksums) into one stable per-installation identifier — so it is both a
// fingerprint anti-cheat can correlate and a consistency surface: if the blob
// disagrees with the spoofed hardware, the machine looks synthetic.
//
// Field layout (reverse-engineered from pidgen.dll; cross-checked against
// dissect.target's DigitalProductId struct, PKeyMaster's DPID parser, and the
// Halo PC DPID reader, which validates size==0xA4, the ProductId string at
// 0x08 and the encoded key at 0x34):
//
//	0x00 DWORD uiSize                      = 0xA4 (164)
//	0x04 WORD  MajorVersion, MinorVersion
//	0x08 CHAR  szProductId[24]             "00345-OEM-89927-00003\0"
//	0x20 DWORD uiKeyIdx
//	0x24 CHAR  szEditionId[16]             "Business\0" / "Professional\0" ...
//	0x34 CHAR  bCDKey[16]                 15 bytes base-24 key; the top byte
//	                                    (offset 0x42) doubles as the Win8 flag
//	0x44 DWORD uiCloneStatus
//	0x48 DWORD uiTime
//	0x4C DWORD uiRandom
//	0x50 DWORD uiLt
//	0x54 CHAR  uiLicenseData[8]
//	0x5C CHAR  sOemId[8]
//	0x64 DWORD uiBundleId
//	0x68 CHAR  sHardwareIdStatic[8]      ASCII, e.g. "7Y2J4P2M\0"
//	0x70 DWORD uiHardwareIdTypeStatic
//	0x74 DWORD uiBiosChecksumStatic
//	0x78 DWORD uiVolSerStatic             low 32 bits of the boot volume serial
//	0x7C DWORD uiTotalRamStatic          total RAM in KiB
//	0x80 DWORD uiVideoBiosChecksumStatic
//	0x84 CHAR  sHardwareIdDynamic[8]
//	0x8C DWORD uiHardwareIdTypeDynamic
//	0x90 DWORD uiBiosChecksumDynamic
//	0x94 DWORD uiVolSerDynamic
//	0x98 DWORD uiTotalRamDynamic
//	0x9C DWORD uiVideoBiosChecksumDynamic
//	0xA0 DWORD uiCRC32                   CRC32 over bytes 0x00-0x9F; left
//	                                    untouched on purpose: activation only
//	                                    trusts it on fresh installs, and a wrong
//	                                    recompute is worse than a stale one.
const (
	dpidRegPath = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DigitalProductId`
	// DigitalProductId4 (1272 bytes, Win8+) sits next to the v3 blob; the
	// SoftwareProtectionPlatform and IE Registration keys keep their own copies
	// that tools cross-check against the CurrentVersion ones.
	dpid4RegPath    = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DigitalProductId4`
	ieDpidRegPath   = `HKLM\SOFTWARE\Microsoft\Internet Explorer\Registration\DigitalProductId`
	ieDpid4RegPath  = `HKLM\SOFTWARE\Microsoft\Internet Explorer\Registration\DigitalProductId4`
	ieProductIDPath = `HKLM\SOFTWARE\Microsoft\Internet Explorer\Registration\ProductId`

	dpidMinSize = 0x43 // through the end of bCDKey; below this the blob is unpatchable
	dpidSize    = 0xA4 // full structure

	dpidOffProductId   = 0x08
	dpidOffCDKey       = 0x34
	dpidOffWin8Flag    = 0x42 // bCDKey[14]; top byte of the key value, see GenerateProductKey
	dpidOffHwIDStatic  = 0x68
	dpidOffBiosCksumS  = 0x74
	dpidOffVolSerS     = 0x78
	dpidOffRamS        = 0x7C
	dpidOffVideoCksumS = 0x80
	dpidOffHwIDDynamic = 0x84
	dpidOffBiosCksumD  = 0x90
	dpidOffVolSerD     = 0x94
	dpidOffRamD        = 0x98
	dpidOffVideoCksumD = 0x9C
)

// keyAlphabet is the Windows product-key base-24 alphabet. It deliberately
// contains no "N": generated keys never need the Win8 "N" insertion, which
// keeps every decoder variant in agreement (see GenerateProductKey).
const keyAlphabet = "BCDFGHJKMPQRTVWXY2346789"

// EncodeProductKey converts a 25-character product key (dashes and spaces
// optional) into the 15 raw bytes stored at DPID offset 0x34. The key is a
// base-24 number, most-significant digit first, stored as a little-endian
// integer — the exact inverse of the division loop every "show me my Windows
// product key" decoder uses, validated against Microsoft-written blobs.
func EncodeProductKey(key string) ([]byte, error) {
	k := strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(key))
	if len(k) != 25 {
		return nil, fmt.Errorf("product key must be 25 characters, got %d", len(k))
	}
	n := new(big.Int)
	for _, c := range k {
		idx := strings.IndexRune(keyAlphabet, c)
		if idx < 0 {
			return nil, fmt.Errorf("character %q is outside the base-24 alphabet", c)
		}
		n.Mul(n, big.NewInt(24))
		n.Add(n, big.NewInt(int64(idx)))
	}
	be := n.Bytes() // big-endian, at most 15 bytes (24^25 < 2^115)
	if len(be) > 15 {
		return nil, errors.New("product key overflows 15 bytes")
	}
	out := make([]byte, 15)
	for i := range be {
		out[i] = be[len(be)-1-i]
	}
	return out, nil
}

// DecodeProductKey reverses EncodeProductKey: it divides the 15-byte buffer by
// 24 repeatedly (in place on a copy) and collects the remainders as key
// characters. Returns the bare 25 characters without dashes.
func DecodeProductKey(raw []byte) string {
	if len(raw) < 15 {
		return ""
	}
	digits := make([]byte, 15)
	copy(digits, raw[:15])
	out := make([]byte, 0, 25)
	for i := 0; i < 25; i++ {
		cur := 0
		for j := 14; j >= 0; j-- {
			cur = cur<<8 | int(digits[j])
			digits[j] = byte(cur / 24)
			cur %= 24
		}
		out = append([]byte{keyAlphabet[cur]}, out...)
	}
	return string(out)
}

// FormatProductKey renders raw key bytes in the classic 5x5 dash layout.
func FormatProductKey(raw []byte) string {
	k := DecodeProductKey(raw)
	if k == "" {
		return ""
	}
	parts := make([]string, 0, 5)
	for i := 0; i < 25; i += 5 {
		parts = append(parts, k[i:i+5])
	}
	return strings.Join(parts, "-")
}

// GenerateProductKey derives a deterministic 25-character product key from the
// machine identity, so repeated applies of the same profile reproduce the same
// key. Randomness comes from the hash, never from the clock.
//
// The key's most-significant byte (blob offset 0x42) doubles as the Win8 flag
// that decides whether decoders splice an "N" into the result: the classic
// decoder tests (b//6)&1, PKeyMaster tests (b>>3)&1, and a key value can only
// produce b in 0..7. Generated keys avoid "N" entirely, so we additionally
// reject any candidate whose top byte would be >= 6 — then every decoder,
// regardless of which flag test it uses, decodes the key back exactly.
func GenerateProductKey(r *model.Report) string {
	seed := []byte("cdkey:" + r.Identifiers.MachineGUID + "|" + r.Identifiers.ComputerSystemUUID)
	for attempt := 0; attempt < 64; attempt++ {
		h := sha256.Sum256(append(append([]byte{}, seed...), byte(attempt)))
		out := make([]byte, 0, 25)
		for i := 0; i < 25; i++ {
			out = append(out, keyAlphabet[int(h[i])%24])
		}
		raw, err := EncodeProductKey(string(out))
		if err != nil {
			continue
		}
		if raw[14] >= 6 {
			continue // would trip an "N" insertion in some decoder; redraw
		}
		return string(out)
	}
	// Practically unreachable (P(top byte >= 6) ~= 2.7%); fall back to the
	// first draw rather than failing the whole patch.
	h := sha256.Sum256(seed)
	out := make([]byte, 0, 25)
	for i := 0; i < 25; i++ {
		out = append(out, keyAlphabet[int(h[i])%24])
	}
	return string(out)
}

// DPIDPatch describes the fields to write into a DigitalProductId blob.
type DPIDPatch struct {
	ProductID        string  // szProductId[24]; empty = keep existing
	ProductKey       []byte  // 15 raw key bytes; nil = keep existing
	VolumeSerial     uint32  // low 32 bits of the boot volume serial; 0 = keep
	RAMKiB           uint32  // total RAM in KiB; 0 = keep
	BIOSChecksum     uint32  // 0 = keep
	VideoBIOSCksum   uint32  // 0 = keep
	HardwareIDStatic [8]byte // all-zero = keep existing
	HardwareIDDyn    [8]byte // all-zero = keep existing
}

// PatchDPIDBlob applies a patch to a DigitalProductId blob. Fields whose patch
// value is zero/empty are left untouched, so a partial patch only rewrites
// what it was asked to. The blob is copied; the input is not modified. Blobs
// shorter than the full structure are patched up to their length (modern
// Windows always writes 0xA4 bytes, but older/VM blobs can be smaller).
func PatchDPIDBlob(blob []byte, p DPIDPatch) ([]byte, error) {
	if len(blob) < dpidMinSize {
		return nil, fmt.Errorf("DigitalProductId blob too short to patch: %d bytes (need at least %d)", len(blob), dpidMinSize)
	}
	out := make([]byte, len(blob))
	copy(out, blob)

	setString := func(off, size int, s string) {
		if s == "" || off+size > len(out) {
			return
		}
		if len(s) >= size {
			s = s[:size-1]
		}
		copy(out[off:off+len(s)], s) // rest stays NUL from the zeroed tail
		for i := off + len(s); i < off+size; i++ {
			out[i] = 0
		}
	}
	setDWord := func(off int, v uint32) {
		if v == 0 || off+4 > len(out) {
			return
		}
		binary.LittleEndian.PutUint32(out[off:off+4], v)
	}
	setBytes := func(off int, b []byte) {
		if len(b) == 0 || off+len(b) > len(out) {
			return
		}
		copy(out[off:off+len(b)], b)
	}
	// setFixedID writes a fixed-size hardware-ID field. The all-zero value is
	// the "keep existing" sentinel (the DPIDPatch fields are [8]byte arrays,
	// so there is no nil/empty distinction like there is for ProductKey).
	setFixedID := func(off int, id [8]byte) {
		var zero [8]byte
		if id == zero || off+len(id) > len(out) {
			return
		}
		copy(out[off:off+len(id)], id[:])
	}

	if p.ProductKey != nil {
		if len(p.ProductKey) != 15 {
			return nil, fmt.Errorf("product key must be 15 bytes, got %d", len(p.ProductKey))
		}
		setBytes(dpidOffCDKey, p.ProductKey)
		// No flag-byte surgery: GenerateProductKey guarantees the key's top
		// byte is <= 5, which no decoder's Win8/N-insertion test fires on, so
		// the stored bytes decode back to the key verbatim on Windows 7 through
		// 11 regardless of which flag test a given decoder uses.
	}
	setString(dpidOffProductId, 24, p.ProductID)
	setDWord(dpidOffVolSerS, p.VolumeSerial)
	setDWord(dpidOffVolSerD, p.VolumeSerial)
	setDWord(dpidOffRamS, p.RAMKiB)
	setDWord(dpidOffRamD, p.RAMKiB)
	setDWord(dpidOffBiosCksumS, p.BIOSChecksum)
	setDWord(dpidOffBiosCksumD, p.BIOSChecksum)
	setDWord(dpidOffVideoCksumS, p.VideoBIOSCksum)
	setDWord(dpidOffVideoCksumD, p.VideoBIOSCksum)
	setFixedID(dpidOffHwIDStatic, p.HardwareIDStatic)
	setFixedID(dpidOffHwIDDynamic, p.HardwareIDDyn)
	return out, nil
}

// PatchDPIDBlob4 applies a product key to a 1272-byte DigitalProductId4 blob
// and refreshes its two SHA-256 integrity hashes (CDKey256Hash at 0x338 covers
// the 16 CD-key bytes; Hash256 at 0x358 covers the whole blob with the hash
// field itself zeroed). Layout per PKeyMaster's v4 parser. Returns nil when the
// blob is too short to contain the CD-key block.
func PatchDPIDBlob4(blob []byte, key []byte) []byte {
	const (
		offCDKey    = 808 // 0x328
		offCDKey256 = 824 // 0x338
		offHash256  = 856 // 0x358
	)
	if len(blob) < offCDKey+16 {
		return nil
	}
	out := make([]byte, len(blob))
	copy(out, blob)
	if len(key) >= 15 {
		copy(out[offCDKey:offCDKey+15], key[:15])
	}
	// CDKey256Hash = SHA256 of the 16 raw CD-key bytes (15 key + flag byte).
	h := sha256.Sum256(out[offCDKey : offCDKey+16])
	copy(out[offCDKey256:offCDKey256+32], h[:])
	// Hash256 = SHA256 of the whole blob with the hash field zeroed.
	if len(out) >= offHash256+32 {
		for i := offHash256; i < offHash256+32; i++ {
			out[i] = 0
		}
		h = sha256.Sum256(out)
		copy(out[offHash256:offHash256+32], h[:])
	}
	return out
}

// DPIDPatchFromReport derives every DPID field from the spoofed report. All
// values are deterministic functions of the profile, so the same profile always
// produces the same blob.
func DPIDPatchFromReport(r *model.Report) DPIDPatch {
	p := DPIDPatch{}

	// ProductId display string — keep it identical to the ProductId registry
	// value written alongside, or the two disagree.
	if pid := productIDValue(r); len(pid) <= 23 {
		p.ProductID = pid
	}

	// Encoded product key: deterministic per machine identity.
	if key := GenerateProductKey(r); key != "" {
		if raw, err := EncodeProductKey(key); err == nil {
			p.ProductKey = raw
		}
	}

	// Volume serial of the boot volume (C: preferred), matching the serial we
	// patch into the boot sector — the two must agree.
	if vs := bootVolumeSerial(r); vs != 0 {
		p.VolumeSerial = vs
	}

	// Total RAM in KiB (what the blob stores), rounded to avoid float drift.
	if r.RAM.TotalGB > 0 {
		p.RAMKiB = uint32(math.Round(r.RAM.TotalGB * 1024 * 1024))
	}

	// Checksums and hardware IDs: stable hashes of the spoofed identity.
	biosSeed := "bios:" + r.BIOS.Serial + "|" + r.BIOS.Version + "|" + r.Motherboard.Manufacturer
	h := sha256.Sum256([]byte(biosSeed))
	p.BIOSChecksum = binary.LittleEndian.Uint32(h[0:4])

	vbiosSeed := "vbios:" + r.GPU.Name + "|" + r.GPU.DriverVersion
	h = sha256.Sum256([]byte(vbiosSeed))
	p.VideoBIOSCksum = binary.LittleEndian.Uint32(h[0:4])

	copy(p.HardwareIDStatic[:], hwIDString("hwid-static:", r.Identifiers.ComputerSystemUUID))
	copy(p.HardwareIDDyn[:], hwIDString("hwid-dynamic:", r.Identifiers.MachineGUID))

	return p
}

// hwIDString renders a DPID hardware-ID field: 7 uppercase alphanumeric
// characters plus a NUL, matching the ASCII form real blobs store (e.g.
// "7Y2J4P2M\0") so string-reading tools see plausible data, not control chars.
func hwIDString(seed string, id string) []byte {
	h := sha256.Sum256([]byte(seed + id))
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no I/O/0/1 lookalikes
	out := make([]byte, 8)
	for i := 0; i < 7; i++ {
		out[i] = alphabet[int(h[i])%len(alphabet)]
	}
	out[7] = 0
	return out
}

// bootVolumeSerial returns the low 32 bits of the boot volume's serial (the
// C: drive when present, else the first volume with a serial), parsed from the
// 8-hex-digit form detect/volume code uses.
func bootVolumeSerial(r *model.Report) uint32 {
	pick := -1
	for i, v := range r.Storage.Volumes {
		if v.Serial == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSuffix(v.Drive, `\`), "C:") {
			pick = i
			break
		}
		if pick == -1 {
			pick = i
		}
	}
	if pick == -1 {
		return 0
	}
	serial := strings.ToUpper(r.Storage.Volumes[pick].Serial)
	if len(serial) > 8 {
		serial = serial[len(serial)-8:]
	}
	if len(serial) != 8 {
		return 0
	}
	n, err := parseHexUint32(serial)
	if err != nil {
		return 0
	}
	return n
}

// parseHexUint32 parses up to 8 hex digits as a big-endian value (volume
// serials are stored verbatim, matching the boot sector's on-disk byte order
// as rendered by %08X).
func parseHexUint32(s string) (uint32, error) {
	var n uint32
	for i := 0; i < len(s); i++ {
		c := s[i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		default:
			return 0, fmt.Errorf("invalid hex digit %q", c)
		}
		n = n<<4 | d
	}
	return n, nil
}
