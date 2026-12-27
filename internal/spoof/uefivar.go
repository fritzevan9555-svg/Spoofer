package spoof

import (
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

// uefiGuidVariants lists the two textual spellings of EFI_GLOBAL_VARIABLE
// (braced and bare). The Windows API takes a binary LPGUID (see
// parseEFIGUID); this helper documents the canonical spellings for tests and
// logs.
func uefiGuidVariants() []string {
	return []string{"{" + efiGlobalVariableGUIDText + "}", efiGlobalVariableGUIDText}
}
