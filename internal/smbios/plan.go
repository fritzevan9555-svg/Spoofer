package smbios

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Patch is a single in-memory byte-range rewrite. Offset is relative to the
// start of the SMBIOS structure table blob (the region the driver maps). The
// driver verifies OldBytes at Offset before writing NewBytes and keeps the
// original bytes so the patch can be reverted exactly.
type Patch struct {
	Offset      int    `json:"offset"`
	OldBytes    []byte `json:"oldBytes"`
	NewBytes    []byte `json:"newBytes"`
	Description string `json:"description,omitempty"`
}

// Skip records a value the planner could not write into the tables (for
// example a replacement string longer than the slot it must fit). The engine
// reports these so the operator knows a field will diverge from the registry.
type Skip struct {
	Description string `json:"description"`
	OldValue    string `json:"oldValue"`
	NewValue    string `json:"newValue"`
	Reason      string `json:"reason"`
}

// Values carries the spoofed firmware identity to write into the SMBIOS
// tables. Empty fields are left untouched. The engine maps the spoof profile
// onto this struct; keeping it separate from model.Report keeps this package
// pure and trivially testable.
type Values struct {
	// Type 1 (System)
	SystemUUID         string // canonical 8-4-4-4-12 form
	SystemManufacturer string
	SystemProduct      string
	SystemVersion      string
	SystemSerial       string
	SystemSKU          string
	SystemFamily       string
	// Type 2 (Baseboard)
	BoardManufacturer string
	BoardProduct      string
	BoardVersion      string
	BoardSerial       string
	BoardAssetTag     string
	// Type 0 (BIOS)
	BIOSVendor  string
	BIOSVersion string
}

// Plan is the result of PlanPatches: the byte-range rewrites plus any fields
// that could not be written.
type Plan struct {
	Patches []Patch
	Skipped []Skip
}

// PlanPatches parses table and returns the byte-range patches needed to
// rewrite the firmware identity described by v. Fields whose replacement does
// not fit the existing string slot are reported in Plan.Skipped instead of
// shifting the strings that follow. Checksum bytes of every touched structure
// are regenerated so the tables stay byte-perfect.
func PlanPatches(table []byte, v Values) (*Plan, error) {
	structs, err := ParseTable(table)
	if err != nil {
		return nil, err
	}
	plan := &Plan{}

	for _, st := range structs {
		var deltas []Patch
		switch st.Type {
		case TypeSystem:
			deltas = planSystem(st, v, plan)
		case TypeBaseboard:
			deltas = planBaseboard(st, v, plan)
		case TypeBIOS:
			deltas = planBIOS(st, v, plan)
		default:
			continue
		}
		if len(deltas) == 0 {
			continue
		}
		plan.Patches = append(plan.Patches, deltas...)
		// Regenerate the structure checksum: the sum of every byte in
		// [Offset, StringsEnd) including the checksum byte itself must be 0
		// mod 256. The checksum byte sits at Offset+Length-1 and none of the
		// data patches can overlap it (strings live after the formatted area,
		// the UUID lives inside it).
		delta := 0
		for _, p := range deltas {
			for i := range p.NewBytes {
				delta += int(p.NewBytes[i]) - int(p.OldBytes[i])
			}
		}
		ckOff := st.Offset + int(st.Length) - 1
		if ckOff >= st.Offset && ckOff < len(table) {
			old := table[ckOff]
			nb := byte(old - byte(delta))
			plan.Patches = append(plan.Patches, Patch{
				Offset:      ckOff,
				OldBytes:    []byte{old},
				NewBytes:    []byte{nb},
				Description: fmt.Sprintf("Type%d checksum", st.Type),
			})
		}
	}
	return plan, nil
}

func planSystem(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, sysManufacturer, v.SystemManufacturer, "Type1 Manufacturer", plan)
	addStr(&out, st, sysProduct, v.SystemProduct, "Type1 Product", plan)
	addStr(&out, st, sysVersion, v.SystemVersion, "Type1 Version", plan)
	addStr(&out, st, sysSerial, v.SystemSerial, "Type1 Serial", plan)
	if v.SystemUUID != "" {
		u, err := ParseUUID(v.SystemUUID)
		if err != nil {
			plan.Skipped = append(plan.Skipped, Skip{
				Description: "Type1 UUID", NewValue: v.SystemUUID, Reason: err.Error(),
			})
		} else {
			off := st.Offset + sysUUID
			out = append(out, Patch{
				Offset:      off,
				OldBytes:    clone(st.Formatted[sysUUID : sysUUID+16]),
				NewBytes:    u,
				Description: "Type1 UUID",
			})
		}
	}
	// SKU and Family only exist on SMBIOS >= 2.4 structures (length > 0x1A).
	if st.Length > sysFamily {
		addStr(&out, st, sysSKU, v.SystemSKU, "Type1 SKU", plan)
		addStr(&out, st, sysFamily, v.SystemFamily, "Type1 Family", plan)
	}
	return out
}

func planBaseboard(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, bbManufacturer, v.BoardManufacturer, "Type2 Manufacturer", plan)
	addStr(&out, st, bbProduct, v.BoardProduct, "Type2 Product", plan)
	addStr(&out, st, bbVersion, v.BoardVersion, "Type2 Version", plan)
	addStr(&out, st, bbSerial, v.BoardSerial, "Type2 Serial", plan)
	if st.Length > bbAssetTag {
		addStr(&out, st, bbAssetTag, v.BoardAssetTag, "Type2 AssetTag", plan)
	}
	return out
}

func planBIOS(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, biosVendor, v.BIOSVendor, "Type0 Vendor", plan)
	addStr(&out, st, biosVersion, v.BIOSVersion, "Type0 Version", plan)
	return out
}

// addStr appends a patch that rewrites the string referenced by the formatted
// area's string-index byte at offset fOff to value. A replacement that does
// not fit the existing slot (string + NUL) is reported on plan.Skipped rather
// than clobbering the next string.
func addStr(out *[]Patch, st *Structure, fOff int, value, desc string, plan *Plan) {
	if value == "" {
		return
	}
	if fOff >= len(st.Formatted) {
		return
	}
	// The byte at fOff holds the 1-based string NUMBER, not an offset; 0 means
	// the field is not present in this structure.
	strNum := int(st.Formatted[fOff])
	if strNum == 0 {
		return
	}
	old, ok := st.String(strNum)
	if !ok {
		// The structure references this string index but the string area does
		// not contain it; nothing sensible to patch.
		return
	}
	strOff, ok := st.StringOffset(strNum)
	if !ok {
		return
	}
	// The slot runs from strOff to the NUL that terminates this string.
	slotEnd := strOff
	for slotEnd < st.StringsEnd && st.StringArea[slotEnd-st.StringsOff] != 0 {
		slotEnd++
	}
	slotEnd++ // include the terminating NUL
	oldLen := slotEnd - strOff
	newLen := len(value) + 1 // +NUL

	if newLen > oldLen {
		// Replacing with a longer string would overflow into the next string
		// or require shifting every later structure; refuse and report.
		plan.Skipped = append(plan.Skipped, Skip{
			Description: desc,
			OldValue:    old,
			NewValue:    value,
			Reason:      fmt.Sprintf("replacement (%d bytes) does not fit slot (%d bytes)", newLen, oldLen),
		})
		return
	}
	// Write the new string + NUL, then pad the remainder with spaces so no
	// stray NUL boundary is created (which would renumber later strings).
	nb := make([]byte, oldLen)
	copy(nb, value)
	nb[len(value)] = 0
	for i := len(value) + 1; i < oldLen; i++ {
		nb[i] = ' '
	}
	*out = append(*out, Patch{
		Offset:      strOff,
		OldBytes:    clone(st.StringArea[strOff-st.StringsOff : slotEnd-st.StringsOff]),
		NewBytes:    nb,
		Description: desc,
	})
}

// ParseUUID decodes a canonical UUID string ("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
// into the 16 byte SMBIOS representation. SMBIOS >= 2.6 stores the first three
// fields little-endian and the last two big-endian (the "%pUl" layout Windows
// and WMI display), which is what we emit here so the tables agree with the
// registry GUID strings.
func ParseUUID(s string) ([]byte, error) {
	hexStr := strings.ReplaceAll(s, "-", "")
	if len(hexStr) != 32 {
		return nil, fmt.Errorf("invalid uuid %q", s)
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("invalid uuid %q: %w", s, err)
	}
	// raw is big-endian bytes [b0..b15]. SMBIOS wants the first 8 bytes
	// byte-reversed within each of the first two 4-byte groups.
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5], out[6], out[7] = raw[7], raw[6], raw[5], raw[4]
	// Last 8 bytes: copy as-is (big-endian).
	copy(out[8:16], raw[8:16])
	return out, nil
}

// FormatUUID encodes the 16 byte SMBIOS UUID representation back into the
// canonical 8-4-4-4-12 string form.
func FormatUUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	var h [16]byte
	copy(h[:], b)
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		h[3], h[2], h[1], h[0], h[7], h[6], h[5], h[4], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15])
}

// ApplyPatches writes every patch into table after verifying the expected old
// bytes. It returns the number of patches applied and the first mismatch
// error, if any. This is the same operation the kernel driver performs, so
// the Go side can dry-run a plan against a table blob it already holds.
func ApplyPatches(table []byte, patches []Patch) (int, error) {
	applied := 0
	for _, p := range patches {
		if len(p.OldBytes) != len(p.NewBytes) {
			return applied, fmt.Errorf("patch %q: old (%d bytes) and new (%d bytes) lengths differ", p.Description, len(p.OldBytes), len(p.NewBytes))
		}
		if p.Offset < 0 || p.Offset+len(p.OldBytes) > len(table) {
			return applied, fmt.Errorf("patch %q at offset %d overruns table (%d bytes)", p.Description, p.Offset, len(table))
		}
		for i, b := range p.OldBytes {
			if table[p.Offset+i] != b {
				return applied, fmt.Errorf("patch %q: byte at offset %d is %02x, expected %02x", p.Description, p.Offset+i, table[p.Offset+i], b)
			}
		}
		copy(table[p.Offset:], p.NewBytes)
		applied++
	}
	return applied, nil
}

func clone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
