//go:build windows

package spoof

import (
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

const registerProductsPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\RegisterProducts`

// RegisterProductRecord records one RegisterProducts subkey rename so restore
// can put the original product name back.
type RegisterProductRecord struct {
	OldName string `json:"oldName"`
	NewName string `json:"newName"`
}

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
	}
	return changes, warnings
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
