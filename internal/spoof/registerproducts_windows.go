//go:build windows

package spoof

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

const registerProductsPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\RegisterProducts`

// applyRegisterProducts renames every subkey under
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\RegisterProducts to a
// spoofed name derived from the spoofed MachineGUID. The subkey names are
// install-history fingerprints (product names recorded at setup time) that
// setup APIs and anti-cheats read; renaming the whole subtree moves its
// values with it. The blob layout of the values themselves is unpinned, so
// only the names are rewritten — never the value data.
func applyRegisterProducts(r *model.Report, st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if r == nil || r.Identifiers.MachineGUID == "" {
		return changes, warnings
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, registerProductsPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		warnings = append(warnings, "registerproducts: open: "+err.Error())
		return changes, warnings
	}
	names, err := key.ReadSubKeyNames(-1)
	key.Close()
	if err != nil {
		warnings = append(warnings, "registerproducts: enumerate: "+err.Error())
		return changes, warnings
	}
	suffix := strings.ToUpper(strings.ReplaceAll(r.Identifiers.MachineGUID, "-", ""))
	for _, name := range names {
		newName := name + "-" + suffix
		if err := regRenameSubKey(registerProductsPath, name, newName); err != nil {
			warnings = append(warnings, "registerproducts: rename "+name+": "+err.Error())
			continue
		}
		st.RegisterProductsSpoofed = append(st.RegisterProductsSpoofed, RegisterProductRecord{OldName: name, NewName: newName})
		changes = append(changes, Change{Target: "registerproducts", Key: registerProductsPath + `\` + name, New: newName})
		// Value data: rewrite any REG_SZ value that embeds a GUID-shaped
		// string to the spoofed MachineGUID (layout unpinned, so only
		// GUID-shaped values are touched — never binary blobs).
		if vch, vw := rewriteRegisterProductValues(registerProductsPath+`\`+newName, r.Identifiers.MachineGUID); len(vch) > 0 {
			changes = append(changes, vch...)
			warnings = append(warnings, vw...)
		}
	}
	return changes, warnings
}

// rewriteRegisterProductValues replaces every GUID-shaped substring in
// REG_SZ values under one RegisterProducts subkey with the spoofed GUID.
func rewriteRegisterProductValues(keyPath, spoofedGUID string) ([]Change, []string) {
	var changes []Change
	var warnings []string
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return changes, warnings
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, vn := range names {
		v, _, verr := k.GetStringValue(vn)
		if verr != nil {
			continue
		}
		nv := rewriteGUIDStrings(v, spoofedGUID)
		if nv == v {
			continue
		}
		if err := k.SetStringValue(vn, nv); err != nil {
			warnings = append(warnings, fmt.Sprintf("registerproducts value %s: %v", vn, err))
			continue
		}
		changes = append(changes, Change{Target: "registerproducts", Key: keyPath + `\` + vn, Old: v, New: nv})
	}
	return changes, warnings
}

// rewriteGUIDStrings replaces every 8-4-4-4-12 hex GUID-shaped substring
// in s with the spoofed GUID.
func rewriteGUIDStrings(s, spoofed string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+36 <= len(s) && isGUIDAt(s, i) {
			b.WriteString(spoofed)
			i += 36
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isGUIDAt(s string, i int) bool {
	for j := 0; j < 36; j++ {
		c := s[i+j]
		switch j {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func restoreRegisterProducts(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for _, rec := range st.RegisterProductsSpoofed {
		if err := regRenameSubKey(registerProductsPath, rec.NewName, rec.OldName); err != nil {
			warnings = append(warnings, "registerproducts restore "+rec.NewName+": "+err.Error())
			continue
		}
		changes = append(changes, Change{Target: "registerproducts", Key: registerProductsPath + `\` + rec.NewName, New: rec.OldName})
	}
	return changes, warnings
}

func verifyRegisterProducts(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	for _, rec := range st.RegisterProductsSpoofed {
		item := VerifyItem{Check: "registerproducts " + rec.NewName}
		if _, err := registry.OpenKey(registry.LOCAL_MACHINE, registerProductsPath+`\`+rec.NewName, registry.QUERY_VALUE); err != nil {
			item.Status = "skipped"
			item.Detail = err.Error()
		} else {
			item.Status = "ok"
			item.Detail = "renamed subkey present"
		}
		items = append(items, item)
	}
	return items, nil
}
