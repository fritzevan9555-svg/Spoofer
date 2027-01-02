//go:build windows

package spoof

import (
	"os"
	"path/filepath"
	"strings"
)

// purgeJumpLists removes the Explorer Jump List files and Recent folder
// entries that name the spoofer's exe (and its output binaries). Best-effort.
func purgeJumpLists() []string {
	var warnings []string
	home := os.Getenv("USERPROFILE")
	if home == "" {
		return append(warnings, "jumplist purge: USERPROFILE unset")
	}
	roam := filepath.Join(home, "AppData", "Roaming")
	for _, sub := range []string{"Microsoft", "Windows", "Recent", "AutomaticDestinations", "CustomDestinations"} {
		dir := filepath.Join(roam, sub)
		if sub == "Recent" {
			dir = filepath.Join(roam, "Microsoft", "Windows", "Recent")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := strings.ToUpper(e.Name())
			if strings.Contains(name, "MSFIRMWARE") || strings.Contains(name, "SPOOFER") || strings.Contains(name, "SPOOF") {
				if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
					warnings = append(warnings, "jumplist remove "+e.Name()+": "+err.Error())
				}
			}
		}
	}
	return warnings
}
