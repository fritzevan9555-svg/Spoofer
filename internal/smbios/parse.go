// Package smbios parses SMBIOS structure tables and computes in-memory
// byte-range patches so a kernel driver can rewrite the firmware identity
// (Type 0 BIOS, Type 1 System, Type 2 Baseboard) directly in the tables that
// WMI, the Win32 API and kernel anti-cheat read.
//
// The package is deliberately pure: it operates on a []byte table blob with no
// syscalls, so it is fully unit-testable on any host. The Windows backend feeds
// it the blob returned by GetSystemFirmwareTable('RSMB') (or by the driver) and
// ships the resulting []Patch to the driver, which applies each range after
// verifying the expected old bytes.
//
// Layout reference: DMTF DSP0134 (SMBIOS reference spec). Field offsets below
// are cross-checked against the Linux kernel's drivers/firmware/dmi_scan.c.
package smbios

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// SMBIOS structure types we patch (DSP0134 §7.3).
const (
	TypeBIOS         = 0   // BIOS Runtime Services
	TypeSystem       = 1   // System
	TypeBaseboard    = 2   // Baseboard (motherboard)
	TypeChassis      = 3   // Chassis / enclosure
	TypeProcessor    = 4   // Processor Information
	TypeSystemSlot   = 9   // System Slot (designation strings)
	TypeBootInfo     = 32  // System Boot Information (boot status byte)
	TypePhysArray    = 16  // Physical Memory Array (max capacity)
	TypeIPMI         = 38  // IPMI Device Information (I2C addr / interface)
	TypeCache        = 7   // Cache Information
	TypeMemoryDevice = 17  // Memory Device (one structure per DIMM)
	TypeOEMStrings   = 11  // OEM Strings (free-form board strings)
	TypeMgmtDevice   = 35  // Management Device (strings)
	TypeOnboardExt   = 41  // Onboard Devices Extended (strings)
	TypeTPMDevice    = 43  // TPM Device
	TypeEndOfTable   = 127 // End-of-Table (SMBIOS 3.x)
)

// Structure-header field offsets (common to every structure).
const (
	hdrType    = 0 // uint8  structure type
	hdrLength  = 1 // uint8  formatted-area length (excludes string area)
	hdrHandle  = 2 // uint16 structure handle (LE)
	hdrMinSize = 4 // smallest legal header
)

// Type 1 (System) formatted-area offsets.
const (
	sysManufacturer = 4  // string index
	sysProduct      = 5  // string index
	sysVersion      = 6  // string index
	sysSerial       = 7  // string index
	sysUUID         = 8  // 16-byte UUID
	sysSKU          = 25 // string index (SMBIOS >= 2.4)
	sysFamily       = 26 // string index (SMBIOS >= 2.4)
)

// Type 2 (Baseboard) formatted-area offsets.
const (
	bbManufacturer = 4 // string index
	bbProduct      = 5 // string index
	bbVersion      = 6 // string index
	bbSerial       = 7 // string index
	bbAssetTag     = 8 // string index
)

// Type 0 (BIOS) formatted-area offsets we may touch.
const (
	biosVendor      = 4 // string index
	biosVersion     = 5 // string index
	biosReleaseDate = 8 // string index
)

// Type 3 (Chassis) formatted-area offsets.
const (
	chassisManufacturer = 4 // string index
	chassisType         = 5 // byte (MISC_CHASSIS_TYPE)
	chassisVersion      = 6 // string index
	chassisSerial       = 7 // string index
	chassisAssetTag     = 8 // string index
)

// Type 4 (Processor Information) formatted-area offsets (DSP0134 §7.5).
const (
	procFamily         = 0x06 // byte (PROCESSOR_FAMILY_DATA)
	procManufacturer   = 0x07 // string index
	procID             = 0x08 // 8 bytes: EAX signature LE then EDX flags LE
	procVersion        = 0x10 // string index
	procVoltage        = 0x11 // byte: bit7=1 -> (v&0x7F)/10 V
	procExternalClock  = 0x12 // u16 MHz
	procMaxSpeed       = 0x14 // u16 MHz
	procCurrentSpeed   = 0x16 // u16 MHz
	procSerial         = 0x20 // string index
	procAssetTag       = 0x21 // string index
	procPartNumber     = 0x22 // string index
	procCoreCount      = 0x23 // u8 (0xFF = see CoreCount2)
	procCoreEnabled    = 0x24 // u8
	procThreadCount    = 0x25 // u8
	procFamily2        = 0x28 // u16 (SMBIOS 2.6+)
	procCoreCount2     = 0x2A // u16
	procCoreEnabled2   = 0x2C // u16
	procThreadCount2   = 0x2E // u16
	procThreadEnabled2 = 0x30 // u16
)

// Type 7 (Cache Information) formatted-area offsets.
const (
	cacheSocket     = 0x04 // string index
	cacheConfig     = 0x05 // u16: bits 7:5 = cache level
	cacheMaxSize    = 0x07 // u16
	cacheInstalled  = 0x09 // u16
	cacheMaxSize2   = 0x13 // u32 (SMBIOS 3.1+)
	cacheInstalled2 = 0x17 // u32 (SMBIOS 3.1+)
)

// Type 17 (Memory Device) formatted-area offsets (DSP0134 §7.18).
const (
	memTotalWidth   = 0x08 // u16
	memDataWidth    = 0x0A // u16
	memSize         = 0x0C // u16 (0 = unpopulated slot)
	memSpeed        = 0x15 // u16
	memManufacturer = 0x17 // string index
	memSerial       = 0x18 // string index
	memAssetTag     = 0x19 // string index
	memPartNumber   = 0x1A // string index
	memExtSize      = 0x1C // u32 (SMBIOS 2.7+, when memSize == 0xFFFF)
	memConfigSpeed  = 0x20 // u16 (SMBIOS 2.7+)
	memVoltage      = 0x26 // u16 configured voltage in mV (SMBIOS 2.8+)
)

// Type 43 (TPM Device) formatted-area offsets.
const (
	tpmVendorID    = 0x04 // 4 ASCII bytes
	tpmMajorSpec   = 0x08 // byte
	tpmMinorSpec   = 0x09 // byte
	tpmFirmware1   = 0x0A // u32
	tpmFirmware2   = 0x0E // u32
	tpmDescription = 0x12 // string index
)

// Structure is one parsed SMBIOS structure. Offsets are relative to the start
// of the table blob the structure was parsed from.
type Structure struct {
	Type       uint8
	Length     uint8 // formatted-area length
	Handle     uint16
	Offset     int    // start of the structure within the table blob
	StringsOff int    // start of the string area (== Offset+Length, or past any padding)
	StringsEnd int    // one past the final NUL that terminates the string area
	Formatted  []byte // table[Offset : Offset+Length]
	StringArea []byte // table[StringsOff : StringsEnd]
	// ChecksumOK is informational only: SMBIOS defines no per-structure
	// checksum (only the entry point has one); this reports whether the
	// formatted + string area happens to sum to zero mod 256.
	ChecksumOK bool
}

// String returns the Nth string (1-based) from the structure's string area
// and whether it exists. Index 0 and out-of-range indices return ("", false),
// matching the spec's "not present" semantics. Per DSP0134 (and as the Linux
// kernel's dmi_string_nosave does), a string consisting only of space
// characters is considered empty and reports ("", true) — WMI presents such
// fields as empty too, and the spoofer must agree with what consumers see.
func (s *Structure) String(idx int) (string, bool) {
	raw, ok := s.stringRaw(idx)
	if !ok {
		return "", false
	}
	// Firmware commonly pads shortened strings with trailing spaces inside
	// their own slot (before the NUL); consumers such as WMI/dmidecode trim
	// them, so present the trimmed value too.
	raw = strings.TrimRight(raw, " ")
	if raw == "" {
		return "", true
	}
	return raw, true
}

// skipStrings advances pos past the first count strings of a string area and
// returns the offset of the next string's first byte. It reports false when the
// area is exhausted before count strings are consumed.
//
// Each string slot is "text NUL", where a shortened slot is space-padded
// before its NUL (inside the same string). Older tables emitted by this tool
// padded AFTER the NUL; swallow such spaces as well so previously patched
// tables keep parsing identically.
func skipStrings(area []byte, pos, count int) (int, bool) {
	for i := 0; i < count; i++ {
		for pos < len(area) && area[pos] != 0 {
			pos++
		}
		if pos >= len(area) {
			return pos, false
		}
		pos++ // step over this string's NUL
		for pos < len(area) && area[pos] == ' ' {
			pos++ // legacy post-NUL space padding
		}
	}
	return pos, true
}

// stringRaw returns the nth string verbatim (spaces included) and whether the
// slot exists at all.
func (s *Structure) stringRaw(idx int) (string, bool) {
	if idx <= 0 {
		return "", false
	}
	pos, ok := skipStrings(s.StringArea, 0, idx-1)
	if !ok || pos >= len(s.StringArea) || atAreaTerminator(s.StringArea, pos) {
		return "", false
	}
	start := pos
	for pos < len(s.StringArea) && s.StringArea[pos] != 0 {
		pos++
	}
	return string(s.StringArea[start:pos]), true
}

// atAreaTerminator reports whether pos sits on the string area's final
// terminator NUL rather than on a real (possibly empty or spaces-only) string.
//
// After skipStrings lands on a NUL there are two possibilities: either another
// string follows (so the NUL merely ends an empty/spaces-only string and the
// index is valid), or this is the area's closing NUL and the requested index is
// past the last string. The discriminator is whether any non-space byte remains
// after pos: the area's true end is a run of NULs with only spaces before it,
// while a genuine empty string is followed by more string content. Scanning the
// remainder for a non-space byte is cheap (string areas are tiny) and avoids the
// false "not present" that a bare pos==len-1 check would cause for a trailing
// spaces-only string.
func atAreaTerminator(area []byte, pos int) bool {
	if pos >= len(area) || area[pos] != 0 {
		return false
	}
	for i := pos; i < len(area); i++ {
		if area[i] != 0 && area[i] != ' ' {
			return false
		}
	}
	return true
}

// StringOffset returns the byte offset (relative to the table blob) of the
// nth string's first character, and whether it exists.
func (s *Structure) StringOffset(idx int) (int, bool) {
	if idx <= 0 {
		return 0, false
	}
	pos, ok := skipStrings(s.StringArea, 0, idx-1)
	if !ok || pos >= len(s.StringArea) || atAreaTerminator(s.StringArea, pos) {
		return 0, false
	}
	return s.StringsOff + pos, true
}

// stringAreaEnd locates the end of a structure's string text area, which
// begins at strOff (== structure offset + formatted length). Per DSP0134 the
// area is "str1\0str2\0...\0\0": every string is NUL-terminated and the area
// itself is terminated by an additional NUL. A structure without strings has
// an area of exactly one NUL byte.
//
// The walk mirrors the Linux kernel's dmi_scan.c: consume strings while the
// current byte is not NUL, then step over the final NUL. This deliberately
// does NOT treat a "00 00" pair as area-plus-padding: when the next structure
// happens to be Type 0 (whose type byte is 0x00) that reading would swallow
// the next header's first byte and desynchronize the whole walk.
//
// Space-padding hazard: the planner shortens a string by writing the new text,
// a NUL, then padding the rest of the slot with spaces (so no stray NUL
// boundary renumbers later strings). A run of spaces therefore sits BETWEEN a
// string's NUL and the next string's text. The naive walk above treats that
// space run as the start of another string and keeps consuming, which makes it
// step over the area's real terminating NUL and run into the following
// structure header. To stay correct we bound the walk: once we have stepped
// over a NUL, if the next byte is a space we are looking at padding, not a new
// string, so we skip the whole space run and re-test for the terminator
// instead of treating the spaces as string content. Concretely: after each
// string's NUL, consume any immediately-following spaces, then if the next byte
// is NUL the area is done; otherwise a real string follows.
//
// It returns the offset one past the area's final NUL, or -1 when the blob
// ends before a terminator is found (the caller then clamps to len(table)).
func stringAreaEnd(table []byte, strOff int) int {
	p := strOff
	for p < len(table) && table[p] != 0 {
		for p < len(table) && table[p] != 0 {
			p++
		}
		// p is now on the NUL that ends a string. Step over it.
		p++
		// Skip any space padding that follows the NUL (shortened-string slots
		// are space-padded). Padding is not string content, so it must not be
		// counted as the start of a new string.
		for p < len(table) && table[p] == ' ' {
			p++
		}
		// If the byte after the padding is NUL, that NUL is the area's
		// terminator and the walk is done (do NOT step over it here).
		if p < len(table) && table[p] == 0 {
			return p + 1
		}
		// Otherwise a real string follows; loop back and consume it.
	}
	if p >= len(table) {
		return -1
	}
	return p + 1
}

// ParseTable walks a raw SMBIOS structure table and returns every structure it
// contains. It stops at the end-of-table marker (Type 127) or when the blob is
// exhausted. Checksums are verified per structure but a bad checksum does not
// abort the walk.
func ParseTable(table []byte) ([]*Structure, error) {
	var out []*Structure
	off := 0
	for off+hdrMinSize <= len(table) {
		styp := table[off+hdrType]
		slen := int(table[off+hdrLength])
		if slen < hdrMinSize {
			return out, fmt.Errorf("smbios: structure at offset %d has invalid length %d", off, slen)
		}
		if off+slen > len(table) {
			return out, fmt.Errorf("smbios: structure at offset %d overruns table", off)
		}
		handle := binary.LittleEndian.Uint16(table[off+hdrHandle : off+hdrHandle+2])

		strOff := off + slen
		strEnd := stringAreaEnd(table, strOff)
		if strEnd < 0 {
			// No terminator found; treat the rest of the blob as the string area.
			strEnd = len(table)
		}

		st := &Structure{
			Type:       styp,
			Length:     uint8(slen),
			Handle:     handle,
			Offset:     off,
			StringsOff: strOff,
			StringsEnd: strEnd,
			Formatted:  table[off : off+slen],
		}
		if strOff < strEnd {
			st.StringArea = table[strOff:strEnd]
		}
		st.ChecksumOK = checksum(table[off:strEnd]) == 0
		out = append(out, st)

		if styp == TypeEndOfTable {
			break
		}
		if strEnd <= off {
			// Defensive: a zero-length structure cannot happen (length >= 4),
			// but never spin on a malformed blob.
			break
		}
		off = strEnd
	}
	return out, nil
}

// checksum returns the modulo-256 sum of b (0 means the structure is valid).
func checksum(b []byte) byte {
	var sum byte
	for _, v := range b {
		sum += v
	}
	return sum
}

// ParseEntryPoint32 validates and decodes a 32-bit SMBIOS 2.x entry point
// (_SM_ ... _DMI_ ...). It returns the table physical address, length and
// major.minor version.
func ParseEntryPoint32(ep []byte) (tableAddr uint32, tableLen uint16, major, minor byte, err error) {
	if len(ep) < 16 {
		err = errors.New("smbios: entry point too short")
		return
	}
	if string(ep[0:4]) != "_SM_" {
		err = errors.New("smbios: bad _SM_ signature")
		return
	}
	eplen := int(ep[5])
	if eplen < 0x1E || eplen > 0x20 {
		err = fmt.Errorf("smbios: unexpected entry point length %#x", eplen)
		return
	}
	if len(ep) < eplen {
		err = errors.New("smbios: entry point truncated")
		return
	}
	if checksum(ep[:eplen]) != 0 {
		err = errors.New("smbios: entry point checksum mismatch")
		return
	}
	// The _DMI_ anchor lives at offset 0x10 within the entry point.
	if eplen < 0x1E || string(ep[0x10:0x15]) != "_DMI_" {
		err = errors.New("smbios: bad _DMI_ anchor")
		return
	}
	// DSP0134: the anchor checksum covers 0x10-0x17 (anchor string, the
	// checksum byte itself, and the table maximum size).
	if checksum(ep[0x10:0x18]) != 0 {
		err = errors.New("smbios: _DMI_ anchor checksum mismatch")
		return
	}
	major = ep[6]
	minor = ep[7]
	tableLen = binary.LittleEndian.Uint16(ep[0x16:0x18])
	tableAddr = binary.LittleEndian.Uint32(ep[0x18:0x1C])
	return
}

// ParseEntryPoint64 validates and decodes a 64-bit SMBIOS 3.x entry point
// (_SM3_). It returns the table physical address, length and major.minor.patch
// version. Layout (cross-checked against the Linux kernel's dmi_scan.c,
// dmi_smbios3_present): 5-byte signature at 0x00-0x04, checksum at 0x05,
// entry-point length at 0x06, BE24 version at 0x07-0x09, table length (LE32)
// at 0x0C, table address (LE64) at 0x10.
func ParseEntryPoint64(ep []byte) (tableAddr uint64, tableLen uint32, major, minor, patch byte, err error) {
	if len(ep) < 16 {
		err = errors.New("smbios: entry point too short")
		return
	}
	if string(ep[0:5]) != "_SM3_" {
		err = errors.New("smbios: bad _SM3_ signature")
		return
	}
	eplen := int(ep[6])
	if eplen < 0x18 || eplen > 0x20 {
		err = fmt.Errorf("smbios: unexpected _SM3_ length %#x", eplen)
		return
	}
	if len(ep) < eplen {
		err = errors.New("smbios: entry point truncated")
		return
	}
	if checksum(ep[:eplen]) != 0 {
		err = errors.New("smbios: entry point checksum mismatch")
		return
	}
	major = ep[7]
	minor = ep[8]
	patch = ep[9]
	tableLen = binary.LittleEndian.Uint32(ep[0x0C:0x10])
	tableAddr = binary.LittleEndian.Uint64(ep[0x10:0x18])
	return
}
