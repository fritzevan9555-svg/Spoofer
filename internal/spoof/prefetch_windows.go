//go:build windows

package spoof

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// purgePrefetch removes the Prefetch entries the spoofer's own exe creates
// (C:\Windows\Prefetch\SPOOFER-*.pf) and disables prefetching/superfetch so
// future runs don't recreate them. Best-effort: a locked .pf file is a
// warning, not a failure.
func purgePrefetch() []string {
	var warnings []string
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	dir := filepath.Join(root, "Prefetch")
	entries, err := os.ReadDir(dir)
	if err != nil {
		warnings = append(warnings, "prefetch purge: "+err.Error())
	} else {
		for _, e := range entries {
			name := e.Name()
			up := strings.ToUpper(name)
			if (strings.HasPrefix(up, "MSFIRMWARE") || strings.HasPrefix(up, "SPOOFER")) && strings.HasSuffix(strings.ToLower(name), ".pf") {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					warnings = append(warnings, "prefetch remove "+name+": "+err.Error())
				}
			}
		}
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`,
		registry.SET_VALUE)
	if err != nil {
		warnings = append(warnings, "prefetch disable: "+err.Error())
		return warnings
	}
	defer k.Close()
	if err := k.SetDWordValue("EnablePrefetcher", 0); err != nil {
		warnings = append(warnings, "prefetch disable EnablePrefetcher: "+err.Error())
	}
	if err := k.SetDWordValue("EnableSuperfetch", 0); err != nil {
		warnings = append(warnings, "prefetch disable EnableSuperfetch: "+err.Error())
	}
	return warnings
}
