package spoof

import (
	"encoding/binary"
	"fmt"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Monitor identity (wave 4, area 2): the PnP QUERY_ID strings a monitor PDO
// answers ("DISPLAY\<MFR####>", "MONITOR\<MFR####>") are derived from the EDID
// manufacturer/product fields, so a registry-only EDID rewrite still leaves
// the live enumeration leaking the real code. The SPMN section carries
// old -> new 7-char codes; driver/monitorflt.c rewrites them in
// IRP_MN_QUERY_ID completions for the Monitor class upper filter.
//
// Wire: "SPMN" | u32 version (1) | u32 count, then entries of
// OldCode[8] + NewCode[8] (ASCII, NUL-padded). Cap 8 entries.
const (
	monPlanMagic  = "SPMN"
	monPlanVer    = 1
	monPlanMax    = 8
	monCodeLen    = 7
	monEntryLen   = 16
	monHeaderSize = 12
)

// monCode formats one EDID identity as the 7-char PnP code: 3 manufacturer
// letters + 4 uppercase hex product digits (the Windows pVideoPortGetEDIDId
// encoding: letters from EDID bytes 8-9, product LE from bytes 10-11).
func monCode(manufacturer string, product uint16) (string, error) {
	code, ok := encodeEDIDMfr(manufacturer)
	if !ok {
		return "", fmt.Errorf("monitor: manufacturer %q has no 3-letter code", manufacturer)
	}
	letters := decodeEDIDMfr(code)
	if len(letters) != 3 {
		return "", fmt.Errorf("monitor: manufacturer %q decoded to %q", manufacturer, letters)
	}
	return fmt.Sprintf("%s%04X", letters, product), nil
}

// monProductFor mirrors patchEDID's product derivation: honor a 4-hex-digit
// ProductCode from the profile, else derive deterministically.
func monProductFor(d model.Display) uint16 {
	if v, ok := parseHexU16(d.ProductCode); ok {
		return v
	}
	return uint16(edidDeterministicHash("edid-product:" + d.Manufacturer + "|" + d.ProductCode + "|" + d.Serial))
}

// MonitorPlanFor builds the SPMN section pairing each enumerated real EDID
// (sorted by registry path, the same position mapping planEDIDSpoof uses)
// with the spoofed display at the same index. Returns nil when nothing
// would change.
func MonitorPlanFor(inputs []EDIDInput, displays []model.Display) []byte {
	if len(inputs) == 0 || len(displays) == 0 {
		return nil
	}
	sorted := append([]EDIDInput(nil), inputs...)
	// Sort by KeyPath to match planEDIDSpoof's positional mapping.
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j].KeyPath < sorted[j-1].KeyPath; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	type pair struct{ old, new string }
	var pairs []pair
	for i, in := range sorted {
		if i >= len(displays) || len(in.EDID) < edidBaseLen {
			continue
		}
		info := ParseEDID(in.EDID)
		if info.Manufacturer == "" {
			continue
		}
		old, err := monCode(info.Manufacturer, info.ProductCode)
		if err != nil {
			continue
		}
		new, err := monCode(displays[i].Manufacturer, monProductFor(displays[i]))
		if err != nil || new == old {
			continue
		}
		pairs = append(pairs, pair{old, new})
		if len(pairs) >= monPlanMax {
			break
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	out := make([]byte, monHeaderSize+len(pairs)*monEntryLen)
	copy(out[0:4], monPlanMagic)
	binary.LittleEndian.PutUint32(out[4:8], monPlanVer)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(pairs)))
	for i, p := range pairs {
		e := out[monHeaderSize+i*monEntryLen:]
		copy(e[0:8], p.old)
		copy(e[8:16], p.new)
	}
	return out
}

// ParseMonitorPlan decodes an SPMN section (tests / verify).
func ParseMonitorPlan(data []byte) (pairs [][2]string, err error) {
	if len(data) < monHeaderSize {
		return nil, fmt.Errorf("monitor plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != monPlanMagic {
		return nil, fmt.Errorf("monitor plan: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != monPlanVer {
		return nil, fmt.Errorf("monitor plan: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	if count > monPlanMax || len(data) < monHeaderSize+count*monEntryLen {
		return nil, fmt.Errorf("monitor plan: count %d overruns %d bytes", count, len(data))
	}
	for i := 0; i < count; i++ {
		e := data[monHeaderSize+i*monEntryLen:]
		old := cstr(e[0:8])
		new := cstr(e[8:16])
		if len(old) != monCodeLen || len(new) != monCodeLen {
			return nil, fmt.Errorf("monitor plan: entry %d codes %q/%q not %d chars", i, old, new, monCodeLen)
		}
		pairs = append(pairs, [2]string{old, new})
	}
	return pairs, nil
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
