//go:build windows

package spoof

import (
	"os"
	"path/filepath"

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
		// Recurse first: registry.DeleteKey only removes a key once its
		// subkeys are gone (Amcache nests Inventory\Application etc.).
		if child, err := registry.OpenKey(k, n, registry.ALL_ACCESS); err == nil {
			purgeAppCompatSubtree(child)
			child.Close()
		}
		if err := registry.DeleteKey(k, n); err != nil {
			warnings = append(warnings, "appcompat delete "+n+": "+err.Error())
		}
	}
	return warnings
}

// purgeAppCompatSubtree deletes every subkey of k, deepest first.
func purgeAppCompatSubtree(k registry.Key) {
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, n := range names {
		if child, err := registry.OpenKey(k, n, registry.ALL_ACCESS); err == nil {
			purgeAppCompatSubtree(child)
			child.Close()
		}
		_ = registry.DeleteKey(k, n)
	}
}

// purgeAmcacheFiles removes the Amcache hive files that record every exe's
// path, hash and first-run time (mounted at AppCompatCache\Amcache). The
// mounted hive may hold the file open; deletion is best-effort and Windows
// recreates an empty hive on next boot.
func purgeAmcacheFiles() []string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	var warnings []string
	dir := filepath.Join(root, `AppCompat\Programs`)
	for _, f := range []string{"Amcache.hve", "Amcache.hve.LOG1", "Amcache.hve.LOG2", "Amcache.hve.LOG"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, "amcache delete "+f+": "+err.Error())
		}
	}
	return warnings
}
