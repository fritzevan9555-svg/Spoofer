//go:build windows

package spoof

import (
	"encoding/hex"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
)

// UEFI variable access through the ntdll SystemEnvironmentValueEx pair.
// Confirm-SecureBootUEFI (and anti-cheats that read the variable store
// directly) see these values, not the registry mirror under
// Control\SecureBoot\State that the fingerprint surface writes.
var (
	ntdll                  = syscall.NewLazyDLL("ntdll.dll")
	procZwQuerySystemEnvEx = ntdll.NewProc("ZwQuerySystemEnvironmentValueEx")
	procZwSetSystemEnvEx   = ntdll.NewProc("ZwSetSystemEnvironmentValueEx")
)

// NTSTATUS codes this module reacts to. Everything else is an error.
const (
	ntStatusSuccess        = 0x00000000
	ntStatusNotFound       = 0xC000000F
	ntStatusBufferTooSmall = 0xC0000023
)

// uefiVarAttrsDefault is EFI_VARIABLE_NON_VOLATILE|BOOTSERVICE_ACCESS|
// RUNTIME_ACCESS — the attribute set every platform variable (SecureBoot,
// PK, KEK, db, dbx) carries on a conforming UEFI system. Used only when the
// existing variable's attributes could not be read.
const uefiVarAttrsDefault = 0x7

// ntUnicodeString mirrors the Win32 UNICODE_STRING layout (ntdef.h: two
// USHORT lengths in bytes, then the buffer pointer).
type ntUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

// newUnicodeString builds a UNICODE_STRING the way RtlInitUnicodeString
// does: Length excludes the NUL terminator, MaximumLength includes it.
func newUnicodeString(s string) ntUnicodeString {
	if s == "" {
		return ntUnicodeString{}
	}
	u, err := syscall.UTF16FromString(s)
	if err != nil || len(u) == 0 {
		return ntUnicodeString{}
	}
	return ntUnicodeString{
		Length:        uint16((len(u) - 1) * 2),
		MaximumLength: uint16(len(u) * 2),
		Buffer:        &u[0],
	}
}

// readUEFIVariableRaw reads one UEFI variable under one GUID spelling. It
// reports (value, attrs, found, err); found=false with err=nil means the
// variable genuinely does not exist (STATUS_NOT_FOUND).
func readUEFIVariableRaw(name, guidStr string) (value []byte, attrs uint32, found bool, err error) {
	nameUS := newUnicodeString(name)
	guidUS := newUnicodeString(guidStr)
	size := 64
	for i := 0; i < 4; i++ { // bound the growth loop; 64B→16KB is ample
		buf := make([]byte, size)
		inLen := uint32(size)
		var outAttrs uint32
		r1, _, _ := procZwQuerySystemEnvEx.Call(
			uintptr(unsafe.Pointer(&nameUS)),
			uintptr(unsafe.Pointer(&guidUS)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&inLen)),
			uintptr(unsafe.Pointer(&outAttrs)),
		)
		switch uint32(r1) {
		case ntStatusSuccess:
			n := inLen
			if uint32(len(buf)) < n {
				n = uint32(len(buf))
			}
			return buf[:n], outAttrs, true, nil
		case ntStatusBufferTooSmall:
			if inLen > uint32(size) {
				size = int(inLen)
			} else {
				size *= 4
			}
		case ntStatusNotFound:
			return nil, 0, false, nil
		default:
			return nil, 0, false, fmt.Errorf("ZwQuerySystemEnvironmentValueEx(%s): status 0x%08X", name, uint32(r1))
		}
	}
	return nil, 0, false, fmt.Errorf("ZwQuerySystemEnvironmentValueEx(%s): buffer did not stabilize", name)
}

// readUEFIVariable reads one UEFI variable, trying both GUID spellings. A
// spelling that yields SUCCESS is authoritative; NOT_FOUND from every
// spelling means the variable is absent (or no spelling is accepted, which
// the write path re-probes anyway).
func readUEFIVariable(name string) (value []byte, attrs uint32, found bool, err error) {
	for _, g := range uefiGuidVariants() {
		v, a, f, e := readUEFIVariableRaw(name, g)
		if e != nil {
			return nil, 0, false, e
		}
		if f {
			return v, a, true, nil
		}
	}
	return nil, 0, false, nil
}

// writeUEFIVariable writes one UEFI variable under every GUID spelling until
// one is accepted, then reads the value back through the same path to prove
// the write stuck (firmware can silently refuse runtime writes).
func writeUEFIVariable(name string, value []byte, attrs uint32) error {
	nameUS := newUnicodeString(name)
	var lastErr error
	for _, g := range uefiGuidVariants() {
		guidUS := newUnicodeString(g)
		var ptr unsafe.Pointer
		if len(value) > 0 {
			ptr = unsafe.Pointer(unsafe.SliceData(value))
		}
		r1, _, _ := procZwSetSystemEnvEx.Call(
			uintptr(unsafe.Pointer(&nameUS)),
			uintptr(unsafe.Pointer(&guidUS)),
			uintptr(ptr),
			uintptr(len(value)),
			uintptr(attrs),
		)
		if uint32(r1) != ntStatusSuccess {
			lastErr = fmt.Errorf("ZwSetSystemEnvironmentValueEx(%s): status 0x%08X", name, uint32(r1))
			continue
		}
		back, _, _, rerr := readUEFIVariable(name)
		if rerr != nil {
			return rerr
		}
		if !equalBytes(back, value) {
			return fmt.Errorf("UEFI variable %s: write-back mismatch (got %X, want %X)", name, back, value)
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("ZwSetSystemEnvironmentValueEx(%s): no GUID spelling accepted", name)
	}
	return lastErr
}

// applySecureBootVar writes the UEFI SecureBoot variable so it agrees with
// the spoofed report — the surface Confirm-SecureBootUEFI reads directly.
// Skipped (silently) on legacy-BIOS systems and when the variable already
// holds the wanted value; skipped with a warning when BitLocker is active,
// because the firmware re-measures PCR7 from the variable at the next boot
// and a changed PCR7 can trip a recovery prompt. The original value and
// attributes are recorded in the state for restore.
func applySecureBootVar(r *model.Report, st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"BitLocker active on %s: skipped the UEFI SecureBoot variable write (PCR7 re-measurement could trip recovery)",
			strings.Join(bl, ", ")))
		return changes, warnings
	}
	old, oldAttrs, present, err := readUEFIVariable("SecureBoot")
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("UEFI variable SecureBoot: %v", err))
		return changes, warnings
	}
	want := planSecureBootVar(r)
	if present && equalBytes(old, want) {
		return changes, warnings // already consistent; apply skips it too
	}
	attrs := oldAttrs
	if !present {
		attrs = uefiVarAttrsDefault
	}
	if err := writeUEFIVariable("SecureBoot", want, attrs); err != nil {
		warnings = append(warnings, fmt.Sprintf("UEFI variable SecureBoot: %v", err))
		return changes, warnings
	}
	if st != nil {
		st.SecureBootVar = &UEFIVarRecord{
			Name:     "SecureBoot",
			OldHex:   hex.EncodeToString(old),
			OldAttrs: oldAttrs,
			Present:  present,
			NewHex:   hex.EncodeToString(want),
		}
	}
	oldDesc := "(absent)"
	if present {
		oldDesc = hex.EncodeToString(old)
	}
	changes = append(changes, Change{
		Target: "uefi", Key: "SecureBoot", Type: "BINARY",
		Old: oldDesc, New: hex.EncodeToString(want),
	})
	return changes, warnings
}

// dryRunSecureBootVar reports the SecureBoot variable change Apply would
// make, reading the current value back but writing nothing.
func dryRunSecureBootVar(r *model.Report) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"BitLocker active on %s: would skip the UEFI SecureBoot variable write",
			strings.Join(bl, ", ")))
		return changes, warnings
	}
	old, _, present, err := readUEFIVariable("SecureBoot")
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("UEFI variable SecureBoot: %v", err))
		return changes, warnings
	}
	want := planSecureBootVar(r)
	if present && equalBytes(old, want) {
		return changes, warnings
	}
	oldDesc := "(absent)"
	if present {
		oldDesc = hex.EncodeToString(old)
	}
	changes = append(changes, Change{
		Target: "uefi", Key: "SecureBoot", Type: "BINARY",
		Old: oldDesc, New: hex.EncodeToString(want),
	})
	return changes, warnings
}

// restoreUEFIVar reverts the SecureBoot variable from its persisted record.
// A variable the spoof created has nothing to restore to — the UEFI variable
// API has no delete — so it is left holding the spoofed value and the
// warning says so.
func restoreUEFIVar(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	rec := st.SecureBootVar
	if rec == nil || rec.Name != "SecureBoot" {
		return changes, warnings
	}
	if !rec.Present {
		warnings = append(warnings, "UEFI variable SecureBoot did not exist before the spoof and cannot be deleted; it stays at "+rec.NewHex)
		return changes, warnings
	}
	old, err := hex.DecodeString(rec.OldHex)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("UEFI variable SecureBoot: backup is not valid hex: %v", err))
		return changes, warnings
	}
	attrs := rec.OldAttrs
	if attrs == 0 {
		attrs = uefiVarAttrsDefault
	}
	if err := writeUEFIVariable(rec.Name, old, attrs); err != nil {
		warnings = append(warnings, fmt.Sprintf("UEFI variable %s: %v", rec.Name, err))
		return changes, warnings
	}
	changes = append(changes, Change{Target: "uefi", Key: rec.Name, New: "(restored " + rec.OldHex + ")"})
	return changes, warnings
}

// verifySecureBootVar reads the SecureBoot variable back and compares it
// with the value the apply wrote (recorded in state).
func verifySecureBootVar(st *State) []VerifyItem {
	var items []VerifyItem
	rec := st.SecureBootVar
	if rec == nil || rec.Name != "SecureBoot" {
		return items
	}
	item := VerifyItem{Check: "uefi SecureBoot", Expected: rec.NewHex}
	got, _, found, err := readUEFIVariable(rec.Name)
	want, werr := hex.DecodeString(rec.NewHex)
	switch {
	case err != nil:
		item.Status = "skipped"
		item.Detail = err.Error()
	case werr != nil:
		item.Status = "skipped"
		item.Detail = "state record is not valid hex"
	case !found:
		item.Status = "mismatch"
		item.Actual = "(absent)"
		item.Detail = "variable disappeared after the spoof"
	default:
		item.Actual = hex.EncodeToString(got)
		if !equalBytes(got, want) {
			item.Status = "mismatch"
		} else {
			item.Status = "ok"
			item.Detail = fmt.Sprintf("%d bytes", len(got))
		}
	}
	items = append(items, item)
	return items
}
