package spoof

import (
	"encoding/binary"
	"hash/fnv"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// UEFIVarRecord persists one UEFI variable write so restore can put the
// original value back and verify can read the spoofed value back. Present
// records whether the variable existed before the spoof: the UEFI variable
// API has no delete operation, so a variable this tool created cannot be
// removed on restore — it is left holding the spoofed value and restore says
// so.
type UEFIVarRecord struct {
	Name     string `json:"name"`
	OldHex   string `json:"oldHex"`   // original value bytes; empty when absent
	OldAttrs uint32 `json:"oldAttrs"` // original attributes; ignored when absent
	Present  bool   `json:"present"`
	NewHex   string `json:"newHex"` // value the spoof wrote
}

// isUEFIFirmware reports whether the report describes a UEFI-booted system.
// Only those have a variable store for the SystemEnvironmentValueEx calls.
func isUEFIFirmware(r *model.Report) bool {
	return strings.EqualFold(r.BIOS.FirmwareType, "UEFI")
}

// planSecureBootVar returns the value bytes the SecureBoot variable should
// hold for the spoofed report: 1 when Secure Boot is on, 0 when off. The
// variable is a single byte on every conforming firmware.
func planSecureBootVar(r *model.Report) []byte {
	if r.BIOS.SecureBoot {
		return []byte{1}
	}
	return []byte{0}
}

// planUEFISetupMode returns the SetupMode variable value that agrees with
// the spoofed SecureBoot state: 0 (user mode, PK installed) when Secure
// Boot is on, 1 (setup mode, PK absent) when it is off. A SecureBoot=1 with
// SetupMode=1 (or vice versa) is an obvious firmware inconsistency.
func planUEFISetupMode(r *model.Report) []byte {
	if r.BIOS.SecureBoot {
		return []byte{0}
	}
	return []byte{1}
}

// uefiHashGUID is EFI_CERT_SHA256_GUID (and the SHA-1/SHA-384 variants share
// the same entry layout): a 16-byte GUID, then SignatureHeaderSize u32,
// SignatureSize u32, then header+data. The hash itself is the tail of the
// entry, so it can be swapped for a random digest of the same length without
// disturbing the entry framing.
var uefiHashGUID = [16]byte{
	0x4E, 0x4D, 0x44, 0xAA, 0x1A, 0xBB, 0xD2, 0x11,
	0xB9, 0xA4, 0x00, 0xA0, 0x98, 0xA2, 0xFE, 0x2D,
}

// planUEFIDbDbx rewrites every hash entry in a db/dbx blob with a
// deterministic random digest seeded by name + machine GUID. Non-hash entries
// (X.509 certs, etc.) are left untouched. Returns nil when the blob has no
// parseable hash entries.
func planUEFIDbDbx(name string, blob []byte, seed string) []byte {
	if len(blob) < 24 {
		return nil
	}
	out := append([]byte(nil), blob...)
	h := fnv.New64a()
	_, _ = h.Write([]byte("msfirmware-uefi-db-v1\x00" + name + "\x00" + seed))
	v := h.Sum64()
	pos := 0
	rewrote := false
	for pos+24 <= len(out) {
		if string(out[pos:pos+16]) != string(uefiHashGUID[:]) {
			break
		}
		hdrSize := int(binary.LittleEndian.Uint32(out[pos+16 : pos+20]))
		sigSize := int(binary.LittleEndian.Uint32(out[pos+20 : pos+24]))
		if hdrSize < 0 || sigSize < hdrSize || pos+24+sigSize > len(out) {
			break
		}
		hashLen := sigSize - hdrSize
		if hashLen > 0 {
			for i := 0; i < hashLen; i++ {
				out[pos+24+hdrSize+i] = byte(v % 251)
				v = v/251 + 0x9E3779B97F4A7C15
			}
			rewrote = true
		}
		pos += 24 + sigSize
	}
	if !rewrote {
		return nil
	}
	return out
}

// uefiGuidVariants lists the two textual spellings of EFI_GLOBAL_VARIABLE
// (braced and bare). The Windows API takes a binary LPGUID (see
// parseEFIGUID); this helper documents the canonical spellings for tests and
// logs.
func uefiGuidVariants() []string {
	return []string{"{" + efiGlobalVariableGUIDText + "}", efiGlobalVariableGUIDText}
}
