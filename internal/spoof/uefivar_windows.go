//go:build windows

package spoof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// UEFI variable access through the ntdll SystemEnvironmentValueEx pair.
// Confirm-SecureBootUEFI (and anti-cheats that read the variable store
// directly) see these values, not the registry mirror under
// Control\SecureBoot\State that the fingerprint surface writes.
var (
	ntdll                  = syscall.NewLazyDLL("ntdll.dll")
	procZwQuerySystemEnvEx = ntdll.NewProc("ZwQuerySystemEnvironmentValueEx")
	procZwSetSystemEnvEx   = ntdll.NewProc("ZwSetSystemEnvironmentValueEx")
	procRtlAdjustPrivilege = ntdll.NewProc("RtlAdjustPrivilege")
)

// seSystemEnvironmentPrivilege is the LUID value of
// SeSystemEnvironmentPrivilege (winnt.h SE_SYSTEM_ENVIRONMENT_NAME).
const seSystemEnvironmentPrivilege = 22

// ensureSystemEnvironmentPrivilege enables SeSystemEnvironmentPrivilege in
// the current process token. Without it ZwSetSystemEnvironmentValueEx returns
// STATUS_PRIVILEGE_NOT_HELD even for an elevated administrator. Best-effort:
// if the process is not elevated the API call itself reports the real error.
func ensureSystemEnvironmentPrivilege() {
	if procRtlAdjustPrivilege.Find() != nil {
		return
	}
	var old uint32
	_, _, _ = procRtlAdjustPrivilege.Call(
		uintptr(seSystemEnvironmentPrivilege), 1 /* enable */, 0, /* current thread/process token */
		uintptr(unsafe.Pointer(&old)),
	)
}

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

// readUEFIVariableRaw reads one UEFI variable under the binary vendor GUID.
// It reports (value, attrs, found, err); found=false with err=nil means the
// variable genuinely does not exist (STATUS_NOT_FOUND).
func readUEFIVariableRaw(name string, guid efiGUID) (value []byte, attrs uint32, found bool, err error) {
	ensureSystemEnvironmentPrivilege()
	nameUS := newUnicodeString(name)
	size := 64
	for i := 0; i < 8; i++ { // bound the growth loop; 64B→16KB is ample
		buf := make([]byte, size)
		inLen := uint32(size)
		var outAttrs uint32
		r1, _, _ := procZwQuerySystemEnvEx.Call(
			uintptr(unsafe.Pointer(&nameUS)),
			uintptr(unsafe.Pointer(&guid)),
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

// readUEFIVariable reads one variable under EFI_GLOBAL_VARIABLE.
func readUEFIVariable(name string) (value []byte, attrs uint32, found bool, err error) {
	return readUEFIVariableRaw(name, efiGlobalVariableGUID())
}

// writeUEFIVariable writes one UEFI variable and reads the value back through
// the same path to prove the write stuck (firmware can silently refuse runtime
// writes). The vendor GUID is passed as the 16-byte LPGUID the API expects.
func writeUEFIVariable(name string, value []byte, attrs uint32) error {
	ensureSystemEnvironmentPrivilege()
	nameUS := newUnicodeString(name)
	guid := efiGlobalVariableGUID()
	var ptr unsafe.Pointer
	if len(value) > 0 {
		ptr = unsafe.Pointer(unsafe.SliceData(value))
	}
	r1, _, _ := procZwSetSystemEnvEx.Call(
		uintptr(unsafe.Pointer(&nameUS)),
		uintptr(unsafe.Pointer(&guid)),
		uintptr(ptr),
		uintptr(len(value)),
		uintptr(attrs),
	)
	if uint32(r1) != ntStatusSuccess {
		return fmt.Errorf("ZwSetSystemEnvironmentValueEx(%s): status 0x%08X", name, uint32(r1))
	}
	back, _, found, rerr := readUEFIVariable(name)
	if rerr != nil {
		return rerr
	}
	if !found || !equalBytes(back, value) {
		return fmt.Errorf("UEFI variable %s: write-back mismatch (got %X, want %X)", name, back, value)
	}
	return nil
}

// applySecureBootVar writes the UEFI SecureBoot variable so it agrees with
// the spoofed report — the surface Confirm-SecureBootUEFI reads directly.
// Skipped (silently) on legacy-BIOS systems and when the variable already
// holds the wanted value; skipped with a warning when BitLocker is active
// and NOT suspended (the caller suspends before the UEFI writes; a changed
// PCR7 under active protection can trip a recovery prompt). The original
// value and attributes are recorded in the state for restore.
func applySecureBootVar(r *model.Report, st *State, suspended bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if !suspended {
		if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (not suspended): skipped the UEFI SecureBoot variable write (PCR7 re-measurement could trip recovery)",
				strings.Join(bl, ", ")))
			return changes, warnings
		}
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
	// SetupMode must agree with SecureBoot (see planUEFISetupMode).
	if oldSM, attrsSM, presentSM, errSM := readUEFIVariable("SetupMode"); errSM == nil && presentSM {
		if wantSM := planUEFISetupMode(r); !equalBytes(oldSM, wantSM) {
			if err := writeUEFIVariable("SetupMode", wantSM, attrsSM); err != nil {
				warnings = append(warnings, fmt.Sprintf("UEFI variable SetupMode: %v", err))
			} else if st != nil {
				st.UEFIVars = append(st.UEFIVars, UEFIVarRecord{
					Name: "SetupMode", OldHex: hex.EncodeToString(oldSM),
					OldAttrs: attrsSM, Present: true, NewHex: hex.EncodeToString(wantSM),
				})
				changes = append(changes, Change{
					Target: "uefi", Key: "SetupMode", Type: "BINARY",
					Old: hex.EncodeToString(oldSM), New: hex.EncodeToString(wantSM),
				})
			}
		}
	}
	// SecureBoot=1 with no PK variable is an inconsistency firmware and
	// Vanguard both notice; warn rather than invent a certificate.
	if r.BIOS.SecureBoot {
		if _, _, pkPresent, pkErr := readUEFIVariable("PK"); pkErr == nil && !pkPresent {
			warnings = append(warnings, "SecureBoot=1 but the PK variable is absent (cannot fabricate a valid PK certificate)")
		}
	}
	return changes, warnings
}

// dryRunSecureBootVar reports the SecureBoot variable change Apply would
// make, reading the current value back but writing nothing. suspended
// mirrors apply's BitLocker state (see applySecureBootVar).
func dryRunSecureBootVar(r *model.Report, suspended bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if !suspended {
		if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (not suspended): would skip the UEFI SecureBoot variable write",
				strings.Join(bl, ", ")))
			return changes, warnings
		}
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
	// SetupMode must agree with SecureBoot (see planUEFISetupMode).
	if oldSM, _, presentSM, err := readUEFIVariable("SetupMode"); err == nil && presentSM {
		if wantSM := planUEFISetupMode(r); !equalBytes(oldSM, wantSM) {
			changes = append(changes, Change{
				Target: "uefi", Key: "SetupMode", Type: "BINARY",
				Old: hex.EncodeToString(oldSM), New: hex.EncodeToString(wantSM),
			})
		}
	}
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

// applyUEFIDbDbx rewrites the hash entries of the db and dbx UEFI variables
// with random digests, so direct firmware reads (Confirm-SecureBootUEFI and
// Vanguard's own UEFI reads) see a different allowed/blocked set. Skipped
// when BitLocker is active and not suspended (PCR7), like the SecureBoot
// variable.
func applyUEFIDbDbx(r *model.Report, st *State, suspended bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if !suspended {
		if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (not suspended): skipped the UEFI db/dbx hash rewrites (PCR7)",
				strings.Join(bl, ", ")))
			return changes, warnings
		}
	}
	for _, name := range []string{"db", "dbx"} {
		old, attrs, present, err := readUEFIVariable(name)
		if err != nil || !present {
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("UEFI variable %s: %v", name, err))
			}
			continue
		}
		want := planUEFIDbDbx(name, old, r.Identifiers.MachineGUID)
		if want == nil || equalBytes(want, old) {
			continue
		}
		if err := writeUEFIVariable(name, want, attrs); err != nil {
			warnings = append(warnings, fmt.Sprintf("UEFI variable %s: %v", name, err))
			continue
		}
		st.UEFIVars = append(st.UEFIVars, UEFIVarRecord{
			Name: name, OldHex: hex.EncodeToString(old), OldAttrs: attrs,
			Present: true, NewHex: hex.EncodeToString(want),
		})
		changes = append(changes, Change{Target: "uefi", Key: name, Type: "BINARY",
			Old: fmt.Sprintf("%d bytes", len(old)), New: fmt.Sprintf("%d bytes (hashes rewritten)", len(want))})
	}
	return changes, warnings
}

func dryRunUEFIDbDbx(r *model.Report, suspended bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if !suspended {
		if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (not suspended): would skip the UEFI db/dbx hash rewrites",
				strings.Join(bl, ", ")))
			return changes, warnings
		}
	}
	for _, name := range []string{"db", "dbx"} {
		old, _, present, err := readUEFIVariable(name)
		if err != nil || !present {
			continue
		}
		if want := planUEFIDbDbx(name, old, r.Identifiers.MachineGUID); want != nil && !equalBytes(want, old) {
			changes = append(changes, Change{Target: "uefi", Key: name, Type: "BINARY",
				Old: fmt.Sprintf("%d bytes", len(old)), New: fmt.Sprintf("%d bytes (hashes rewritten)", len(want))})
		}
	}
	return changes, warnings
}

func restoreUEFIDbDbx(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for _, rec := range st.UEFIVars {
		old, derr := hex.DecodeString(rec.OldHex)
		if derr != nil {
			warnings = append(warnings, fmt.Sprintf("UEFI %s: bad stored hex", rec.Name))
			continue
		}
		if err := writeUEFIVariable(rec.Name, old, rec.OldAttrs); err != nil {
			warnings = append(warnings, fmt.Sprintf("UEFI %s restore: %v", rec.Name, err))
			continue
		}
		changes = append(changes, Change{Target: "uefi", Key: rec.Name, New: "(restored)"})
	}
	return changes, warnings
}

func verifyUEFIDbDbx(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	for _, rec := range st.UEFIVars {
		item := VerifyItem{Check: "uefi " + rec.Name, Expected: rec.NewHex}
		got, _, found, err := readUEFIVariable(rec.Name)
		want, werr := hex.DecodeString(rec.NewHex)
		switch {
		case err != nil || werr != nil:
			item.Status = "skipped"
		case !found:
			item.Status = "mismatch"
			item.Actual = "(absent)"
		case !equalBytes(got, want):
			item.Status = "mismatch"
		default:
			item.Status = "ok"
		}
		items = append(items, item)
	}
	return items, nil
}

// reassertUEFIVarsPostReboot re-writes SecureBoot/SetupMode and extends
// PCR7 with the spoofed SecureBoot digest after a reboot (BitLocker PCR7
// re-measurement on boot otherwise re-exposes the OEM value). Requires
// BitLocker suspended; skipped with a warning when protection is active.
func reassertUEFIVarsPostReboot(r *model.Report, st *State) []string {
	var warnings []string
	if !isUEFIFirmware(r) {
		return warnings
	}
	if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
		warnings = append(warnings, "reassert UEFI: BitLocker active on "+strings.Join(bl, ", ")+"; SecureBoot/PCR7 not re-asserted")
		return warnings
	}
	want := planSecureBootVar(r)
	if old, attrs, present, err := readUEFIVariable("SecureBoot"); err == nil && present && !equalBytes(old, want) {
		if err := writeUEFIVariable("SecureBoot", want, attrs); err != nil {
			warnings = append(warnings, "reassert UEFI SecureBoot: "+err.Error())
		}
	}
	if old, attrs, present, err := readUEFIVariable("SetupMode"); err == nil && present {
		if wantSM := planUEFISetupMode(r); !equalBytes(old, wantSM) {
			if err := writeUEFIVariable("SetupMode", wantSM, attrs); err != nil {
				warnings = append(warnings, "reassert UEFI SetupMode: "+err.Error())
			}
		}
	}
	if sess, err := openTPMSession(); err == nil {
		defer sess.close()
		d := sha256.Sum256(want)
		if !sess.pcrExtend(7, d[:]) {
			warnings = append(warnings, "reassert UEFI: PCR7 extend failed")
		}
	}
	return warnings
}
