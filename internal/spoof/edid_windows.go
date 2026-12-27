//go:build windows

package spoof

import (
	"encoding/hex"
	"fmt"
	"sort"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// enumerateEDIDValues walks the persistent Enum\DISPLAY tree and returns every
// monitor's base EDID block (HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\
// <mfr><code>\<instance>\Device Parameters\EDID).
func enumerateEDIDValues() []EDIDInput {
	root := `SYSTEM\CurrentControlSet\Enum\DISPLAY`
	mfrs, err := registrySubKeys(root)
	if err != nil {
		return nil
	}
	var out []EDIDInput
	for _, mfr := range mfrs {
		insts, err := registrySubKeys(root + `\` + mfr)
		if err != nil {
			continue
		}
		for _, inst := range insts {
			rel := root + `\` + mfr + `\` + inst + `\Device Parameters`
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, rel, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			blob, _, berr := k.GetBinaryValue("EDID")
			k.Close()
			if berr != nil || len(blob) < edidBaseLen {
				continue
			}
			out = append(out, EDIDInput{
				KeyPath: `HKLM\` + rel + `\EDID`,
				EDID:    blob,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyPath < out[j].KeyPath })
	return out
}

// applyEDIDSpoof rewrites each monitor's EDID identity fields so the monitor
// serial/product code/name reported by WmiMonitorID and the EDID itself carry
// the spoofed display identity. Originals are backed up through the normal
// registry-change path (restore/re-verify come for free).
func applyEDIDSpoof(r *model.Report, st *State) ([]Change, []string) {
	inputs := enumerateEDIDValues()
	if len(inputs) == 0 {
		return nil, nil
	}
	recs := planEDIDSpoof(inputs, r.Displays)
	if len(recs) == 0 {
		return nil, nil
	}
	if st != nil {
		st.EDIDSpoofed = recs
	}
	var changes []Change
	var warnings []string
	for _, rec := range recs {
		blob, err := hex.DecodeString(rec.EDID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("edid %s: %v", rec.KeyPath, err))
			continue
		}
		c := Change{Target: "registry", Key: rec.KeyPath, Type: "BINARY", New: hex.EncodeToString(blob)}
		if err := setRegistryChange(c, st); err != nil {
			warnings = append(warnings, fmt.Sprintf("edid %s: %v", rec.KeyPath, err))
			continue
		}
		changes = append(changes, c)
	}
	return changes, warnings
}

// verifyEDIDSpoof reads every patched EDID value back and compares it with the
// bytes the apply planned.
func verifyEDIDSpoof(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	for _, rec := range st.EDIDSpoofed {
		items = append(items, verifyRegistryChange(Change{
			Target: "registry", Key: rec.KeyPath, Type: "BINARY", New: rec.EDID,
		}))
	}
	return items, warnings
}
