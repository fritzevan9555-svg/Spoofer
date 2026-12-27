//go:build windows

package spoof

import (
	"golang.org/x/sys/windows/registry"
)

// purgeAppCompatCache deletes the AppCompatCache subkeys that record every
// exe's path and hash (including this exe). Best-effort: locked entries are
// warnings, not failures.
func purgeAppCompatCache() []string {
	var warnings []string
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`,
		registry.ALL_ACCESS)
	if err != nil {
		return append(warnings, "appcompat purge: "+err.Error())
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return append(warnings, "appcompat read: "+err.Error())
	}
	for _, n := range names {
		if err := registry.DeleteKey(k, n); err != nil {
			warnings = append(warnings, "appcompat delete "+n+": "+err.Error())
		}
	}
	return warnings
}
