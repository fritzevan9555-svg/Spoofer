//go:build windows

package spoof

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// applyUEFIPKKEK replaces the PK and KEK UEFI variables with planned
// fake signature databases. Skipped when BitLocker is active and not
// suspended (PCR7). Absent variables are created with the default platform
// attributes.
func applyUEFIPKKEK(r *model.Report, st *State, suspended bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if !suspended {
		if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (not suspended): skipped the UEFI PK/KEK writes (PCR7)",
				strings.Join(bl, ", ")))
			return changes, warnings
		}
	}
	for _, v := range []struct {
		name string
		want []byte
	}{
		{"PK", planPK(r.Identifiers.MachineGUID)},
		{"KEK", planKEK(r.Identifiers.MachineGUID)},
	} {
		old, attrs, present, err := readUEFIVariable(v.name)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("UEFI variable %s: %v", v.name, err))
			continue
		}
		if present && equalBytes(old, v.want) {
			continue
		}
		if !present {
			attrs = uefiVarAttrsDefault
		}
		if err := writeUEFIVariable(v.name, v.want, attrs); err != nil {
			warnings = append(warnings, fmt.Sprintf("UEFI variable %s: %v", v.name, err))
			continue
		}
		st.UEFIVars = append(st.UEFIVars, UEFIVarRecord{
			Name: v.name, OldHex: hex.EncodeToString(old), OldAttrs: attrs,
			Present: present, NewHex: hex.EncodeToString(v.want),
		})
		changes = append(changes, Change{Target: "uefi", Key: v.name, Type: "BINARY",
			Old: fmt.Sprintf("%d bytes", len(old)), New: fmt.Sprintf("%d bytes (planned cert)", len(v.want))})
	}
	return changes, warnings
}

// dryRunUEFIPKKEK reports the PK/KEK writes Apply would make, reading the
// current values back but writing nothing. suspended mirrors apply's
// BitLocker state (see applyUEFIPKKEK).
func dryRunUEFIPKKEK(r *model.Report, suspended bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !isUEFIFirmware(r) {
		return changes, warnings
	}
	if !suspended {
		if bl := bitLockerProtectedVolumes(); len(bl) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (not suspended): would skip the UEFI PK/KEK writes",
				strings.Join(bl, ", ")))
			return changes, warnings
		}
	}
	for _, v := range []struct {
		name string
		want []byte
	}{
		{"PK", planPK(r.Identifiers.MachineGUID)},
		{"KEK", planKEK(r.Identifiers.MachineGUID)},
	} {
		old, _, present, err := readUEFIVariable(v.name)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("UEFI variable %s: %v", v.name, err))
			continue
		}
		if present && equalBytes(old, v.want) {
			continue
		}
		changes = append(changes, Change{Target: "uefi", Key: v.name, Type: "BINARY",
			Old: fmt.Sprintf("%d bytes", len(old)), New: fmt.Sprintf("%d bytes (planned cert)", len(v.want))})
	}
	return changes, warnings
}

func verifyUEFIPKKEK(st *State) []VerifyItem {
	var items []VerifyItem
	for _, rec := range st.UEFIVars {
		if rec.Name != "PK" && rec.Name != "KEK" {
			continue
		}
		item := VerifyItem{Check: "uefi " + rec.Name, Expected: rec.NewHex}
		got, _, found, err := readUEFIVariable(rec.Name)
		if err != nil || !found {
			item.Status = "missing"
			item.Actual = "(absent)"
			if err != nil {
				item.Detail = err.Error()
			}
		} else if hex.EncodeToString(got) == rec.NewHex {
			item.Status = "ok"
			item.Actual = fmt.Sprintf("%d bytes", len(got))
		} else {
			item.Status = "mismatch"
			item.Actual = fmt.Sprintf("%d bytes", len(got))
		}
		items = append(items, item)
	}
	return items
}
