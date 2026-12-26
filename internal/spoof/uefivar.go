package spoof

import (
	"strings"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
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

// uefiGuidVariants lists the vendor-GUID spellings to try, braced first (the
// PI spec's GUID_STRING form). ntoskrnl parses this string into a binary
// GUID before handing it to the firmware; which spellings it accepts has not
// been stable across Windows versions, so probing both makes the module
// self-verifying instead of betting on one.
func uefiGuidVariants() []string {
	const g = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C" // EFI_GLOBAL_VARIABLE
	return []string{"{" + g + "}", g}
}
