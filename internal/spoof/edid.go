package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Monitor EDID spoofing. Windows stores each monitor's 128-byte base EDID
// block at HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<mfr><code>\<instance>\
// Device Parameters\EDID; WmiMonitorID (root\wmi), Device Manager and display
// tools all derive the monitor's manufacturer code, product code and serial
// from that block (plus the 0xFF/0xFC descriptor strings). A real serial left
// in the EDID is a stable per-monitor fingerprint, so the spoofer rewrites the
// base block, keeps its checksum valid, and backs up the original bytes
// through the normal registry-change state.
const (
	edidBaseLen      = 128
	edidMfrOff       = 8
	edidProductOff   = 10
	edidSerialOff    = 12
	edidDescriptorOf = 54
	edidDescriptorLn = 18
	edidChecksumOff  = 127
)

// EDIDInput is one monitor EDID registry value enumerated from the Enum tree.
type EDIDInput struct {
	KeyPath string // full HKLM path including the EDID value name
	EDID    []byte
}

// EDIDRecord is the planned rewrite of one EDID value. It is persisted in
// State so verify can read the bytes back and compare them with the plan.
type EDIDRecord struct {
	KeyPath string `json:"keyPath"`
	EDID    string `json:"edid"` // lowercase hex of the patched base block
}

// edidInfo is what an EDID base block currently claims.
type edidInfo struct {
	Manufacturer string // 3-letter PNP id, e.g. "DEL"
	ProductCode  uint16
	Serial       uint32
	TextSerial   string
	Name         string
}

// ParseEDID decodes the identity fields of a base EDID block (len >= 128).
func ParseEDID(b []byte) edidInfo {
	var info edidInfo
	if len(b) < edidBaseLen || !validEDIDHeader(b) {
		return info
	}
	info.Manufacturer = decodeEDIDMfr(binary.BigEndian.Uint16(b[edidMfrOff : edidMfrOff+2]))
	info.ProductCode = binary.LittleEndian.Uint16(b[edidProductOff : edidProductOff+2])
	info.Serial = binary.LittleEndian.Uint32(b[edidSerialOff : edidSerialOff+4])
	for k := 0; k < 4; k++ {
		d := b[edidDescriptorOf+k*edidDescriptorLn : edidDescriptorOf+(k+1)*edidDescriptorLn]
		if d[0] != 0 || d[1] != 0 {
			continue
		}
		switch d[3] {
		case 0xFF:
			info.TextSerial = edidText(d[5:18])
		case 0xFC:
			info.Name = edidText(d[5:18])
		}
	}
	return info
}

func validEDIDHeader(b []byte) bool {
	header := []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00}
	for i, v := range header {
		if b[i] != v {
			return false
		}
	}
	return true
}

func decodeEDIDMfr(v uint16) string {
	if v&0x8000 != 0 {
		return ""
	}
	l := []byte{
		byte((v>>10)&0x1F) + 'A' - 1,
		byte((v>>5)&0x1F) + 'A' - 1,
		byte(v&0x1F) + 'A' - 1,
	}
	for _, c := range l {
		if c < 'A' || c > 'Z' {
			return ""
		}
	}
	return string(l)
}

// edidMfrCode maps well-known monitor brand names to their real three-letter
// EISA/PNP manufacturer IDs. Encoding the first three letters of the brand
// ("ASUS" -> "ASU", "BenQ" -> "BEN") produces an ID that belongs to a
// different company or none at all, a cross-checkable EDID tell.
var edidMfrCode = map[string]string{
	"dell":            "DEL",
	"lg":              "GSM",
	"samsung":         "SAM",
	"asus":            "AUS",
	"msi":             "MSG",
	"aoc":             "AOC",
	"benq":            "BNQ",
	"apple":           "APP",
	"acer":            "ACR",
	"hp":              "HWP",
	"hewlett-packard": "HWP",
	"lenovo":          "LEN",
	"viewsonic":       "VSC",
	"philips":         "PHL",
}

func encodeEDIDMfr(s string) (uint16, bool) {
	key := strings.ToLower(strings.TrimSpace(s))
	if code, ok := edidMfrCode[key]; ok {
		s = code
	}
	var letters []byte
	for _, r := range strings.ToUpper(s) {
		if r >= 'A' && r <= 'Z' {
			letters = append(letters, byte(r))
			if len(letters) == 3 {
				break
			}
		}
	}
	if len(letters) < 3 {
		return 0, false
	}
	v := uint16(letters[0]-'A'+1)<<10 | uint16(letters[1]-'A'+1)<<5 | uint16(letters[2]-'A'+1)
	return v, true
}

func edidText(raw []byte) string {
	// Descriptor text is padded with 0x0A then spaces (and sometimes NULs).
	end := len(raw)
	for i, c := range raw {
		if c == 0x0A || c == 0x00 {
			end = i
			break
		}
	}
	return strings.TrimSpace(string(raw[:end]))
}

func edidDeterministicHash(seed string) uint32 {
	h := sha256.Sum256([]byte(seed))
	return binary.BigEndian.Uint32(h[:4])
}

// planEDIDSpoof maps each EDID value (sorted by registry path, matching the
// monitor enumeration order the report uses) to the spoofed display at the
// same position and returns the patched blocks.
func planEDIDSpoof(inputs []EDIDInput, displays []model.Display) []EDIDRecord {
	if displays == nil {
		return nil
	}
	sorted := append([]EDIDInput(nil), inputs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].KeyPath < sorted[j].KeyPath })
	var recs []EDIDRecord
	for i, in := range sorted {
		if i >= len(displays) || len(in.EDID) < edidBaseLen {
			continue
		}
		patched, changed := patchEDID(in.EDID, displays[i])
		if !changed {
			continue
		}
		recs = append(recs, EDIDRecord{
			KeyPath: in.KeyPath,
			EDID:    hex.EncodeToString(patched),
		})
	}
	return recs
}

// patchEDID rewrites the identity fields of a base EDID block and fixes the
// checksum. Extension blocks (128-byte blocks after the base) are preserved
// and their 0xFF/0xFC descriptor strings are patched the same way, with
// per-block checksums fixed. Returns the patched copy and whether anything
// actually changed.
// spoofDTD perturbs a detailed timing descriptor's sub-quantum fields:
// pixel clock and blanking are nudged by a hash-derived delta in [-2,2]
// quanta, border/backlight bytes are hash-filled. HActive/VActive
// (the resolution) are preserved so the display still works.
func spoofDTD(d []byte, seed uint32) {
	if len(d) != edidDescriptorLn || (d[0] == 0 && d[1] == 0) {
		return // text descriptor or empty slot
	}
	delta := int(seed%5) - 2
	clk := int(d[0])<<8 | int(d[1])
	if clk+delta > 0 && clk+delta < 65535 {
		d[0] = byte((clk + delta) >> 8)
		d[1] = byte(clk + delta)
	}
	hb := int(d[4])<<8 | int(d[5])
	if hb+delta > 0 && hb+delta < 65535 {
		d[4] = byte((hb + delta) >> 8)
		d[5] = byte(hb + delta)
	}
	vb := int(d[8])<<8 | int(d[9])
	if vb+delta > 0 && vb+delta < 65535 {
		d[8] = byte((vb + delta) >> 8)
		d[9] = byte(vb + delta)
	}
	d[12] = byte(seed >> 8)
	d[13] = byte(seed >> 16)
	// Active resolution: pick a standard mode by hash (never the panel's
	// native one when a different standard exists), so HActive/VActive
	// no longer fingerprint the panel. Blanking stays (sync tolerance).
	type mode struct{ h, v int }
	modes := []mode{{1920, 1080}, {1280, 720}, {2560, 1440}, {2560, 1080}, {1600, 900}}
	curH := int(d[2]) | int(d[3])<<8 | (int(d[16])>>4)<<8
	curV := int(d[6]) | int(d[7])<<8 | (int(d[17])>>4)<<8
	m := modes[int(seed)%len(modes)]
	if m.h == curH && m.v == curV {
		m = modes[((int(seed)%len(modes))+1)%len(modes)]
	}
	d[2] = byte(m.h)
	d[3] = byte(m.h >> 8)
	d[16] = (byte((m.h>>8)&0xF) << 4) | (d[16] & 0x0F)
	d[6] = byte(m.v)
	d[7] = byte(m.v >> 8)
	d[17] = (byte((m.v>>8)&0xF) << 4) | (byte(seed>>24) & 0x0F)
}

func patchEDID(src []byte, d model.Display) ([]byte, bool) {
	if len(src) < edidBaseLen || !validEDIDHeader(src) {
		return nil, false
	}
	out := append([]byte(nil), src...)
	changed := false
	base := out[:edidBaseLen]

	if code, ok := encodeEDIDMfr(d.Manufacturer); ok {
		cur := binary.BigEndian.Uint16(out[edidMfrOff : edidMfrOff+2])
		if cur != code {
			binary.BigEndian.PutUint16(out[edidMfrOff:edidMfrOff+2], code)
			changed = true
		}
	}

	// Product code: honor a 4-hex-digit ProductCode from the profile, else
	// derive one from the display identity so it is deterministic per profile.
	var product uint16
	if v, ok := parseHexU16(d.ProductCode); ok {
		product = v
	} else {
		product = uint16(edidDeterministicHash("edid-product:" + d.Manufacturer + "|" + d.ProductCode + "|" + d.Serial))
	}
	if binary.LittleEndian.Uint16(out[edidProductOff:edidProductOff+2]) != product {
		binary.LittleEndian.PutUint16(out[edidProductOff:edidProductOff+2], product)
		changed = true
	}

	// Numeric serial (bytes 12..15) and the 0xFF serial descriptor string.
	source := d.Serial
	if source == "" {
		source = d.Name
	}
	serial := edidDeterministicHash("edid-serial:" + source)
	if serial == 0 {
		serial = 1
	}
	if binary.LittleEndian.Uint32(out[edidSerialOff:edidSerialOff+4]) != serial {
		binary.LittleEndian.PutUint32(out[edidSerialOff:edidSerialOff+4], serial)
		changed = true
	}
	for off := 54; off+edidDescriptorLn <= edidBaseLen; off += edidDescriptorLn {
		spoofDTD(out[off:off+edidDescriptorLn], edidDeterministicHash("edid-dtd:"+source+":"+string(rune(off))))
	}
	if patchEDIDDescriptorText(out, 0xFF, sanitizeStorageStr(source, 13)) {
		changed = true
	}
	if patchEDIDDescriptorText(out, 0xFC, sanitizeStorageStr(d.Name, 13)) {
		changed = true
	}

	if changed {
		var sum byte
		for i := 0; i < edidChecksumOff; i++ {
			sum += base[i]
		}
		base[edidChecksumOff] = byte(0 - sum)
	}
	dname := d.Name
	// Extension blocks: patch serial/name descriptors (18-byte blocks
	// starting at offset 4, tag byte 3) and fix each block's checksum.
	for blk := edidBaseLen; blk+edidBaseLen <= len(out); blk += edidBaseLen {
		ext := out[blk : blk+edidBaseLen]
		extChanged := false
		for k := 0; k+edidDescriptorLn <= len(ext)-4; k += edidDescriptorLn {
			off := 4 + k
			if off+edidDescriptorLn > len(ext) {
				break
			}
			d := ext[off : off+edidDescriptorLn]
			if d[0] != 0 || d[1] != 0 {
				spoofDTD(d, edidDeterministicHash("edid-dtd-ext:"+source+":"+string(rune(blk+off))))
				extChanged = true
				continue
			}
			var text string
			switch d[3] {
			case 0xFF:
				text = sanitizeStorageStr(source, 13)
			case 0xFC:
				text = sanitizeStorageStr(dname, 13)
			default:
				continue
			}
			if text == "" {
				continue
			}
			var want [edidDescriptorLn]byte
			want[3] = d[3]
			copy(want[5:18], text)
			for i := 5 + len(text); i < 18; i++ {
				if i == 5+len(text) {
					want[i] = 0x0A
				} else {
					want[i] = 0x20
				}
			}
			if string(d[:]) != string(want[:]) {
				copy(d, want[:])
				extChanged = true
			}
		}
		if ext[0] == 0x02 { // CEA-861: hash-fill data-block payloads.
			// Tag+length kept, DTDs after ext[2]*2 preserved; vendor OUI,
			// VCDB and HDR metadata stop fingerprinting the panel.
			dtdOff := int(ext[2]) * 2
			if dtdOff < 4 || dtdOff > edidBaseLen {
				dtdOff = 4
			}
			seed := edidDeterministicHash("edid-cea:" + d.Manufacturer + "|" + d.Serial)
			for off := 4; off+2 <= dtdOff && off+2 <= edidChecksumOff; {
				blen := int(ext[off+1])
				if blen == 0 {
					break
				}
				for k := 0; k < blen && off+2+k < dtdOff && off+2+k < edidChecksumOff; k++ {
					ext[off+2+k] = byte(seed>>((k%4)*8)) ^ byte(k*31+off)
				}
				off += 2 + blen
			}
			extChanged = true
		} else if ext[0] != 0x02 {
			// Other extension tags: zero header fields 4..7 (DTD slots kept).
			for i := 4; i < 8; i++ {
				ext[i] = 0
			}
			extChanged = true
		}
		if extChanged {
			changed = true
			var sum byte
			for i := 0; i < edidChecksumOff; i++ {
				sum += ext[i]
			}
			ext[edidChecksumOff] = byte(0 - sum)
		}
	}
	return out, changed
}

// patchEDIDDescriptorText writes text into the first 0x00 0x00 0x00 <tag>
// monitor descriptor. When no such descriptor exists and tag is 0xFF, a spare
// dummy descriptor (tag 0x10) is repurposed. Text is padded the way firmware
// does (0x0A then spaces). Returns whether the bytes changed.
func patchEDIDDescriptorText(out []byte, tag byte, text string) bool {
	if text == "" {
		return false
	}
	target := -1
	dummy := -1
	for k := 0; k < 4; k++ {
		base := edidDescriptorOf + k*edidDescriptorLn
		d := out[base : base+edidDescriptorLn]
		if d[0] != 0 || d[1] != 0 {
			continue
		}
		if d[3] == tag {
			target = base
			break
		}
		if tag == 0xFF && d[3] == 0x10 {
			dummy = base
		}
	}
	if target < 0 {
		target = dummy
	}
	if target < 0 {
		return false
	}
	block := out[target : target+edidDescriptorLn]
	var want [edidDescriptorLn]byte
	want[0], want[1], want[2] = 0, 0, 0
	want[3] = tag
	want[4] = 0
	copy(want[5:18], text)
	for i := 5 + len(text); i < 18; i++ {
		if i == 5+len(text) {
			want[i] = 0x0A
		} else {
			want[i] = 0x20
		}
	}
	if string(block[:]) == string(want[:]) {
		return false
	}
	copy(block, want[:])
	return true
}

func parseHexU16(s string) (uint16, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if len(s) == 0 || len(s) > 4 {
		return 0, false
	}
	b, err := hex.DecodeString(strings.Repeat("0", 4-len(s)) + s)
	if err != nil || len(b) != 2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}
