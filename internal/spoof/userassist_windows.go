//go:build windows

package spoof

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// purgeUserAssist deletes the UserAssist subkeys recording every exe the
// user ran (including this one). Best-effort.
func purgeUserAssist() []string {
	var warnings []string
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`,
		registry.ALL_ACCESS)
	if err != nil {
		return append(warnings, "userassist purge: "+err.Error())
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return append(warnings, "userassist read: "+err.Error())
	}
	for _, n := range names {
		// Each child (e.g. {...}\Count) holds the recorded runs; delete
		// its children first, then the child itself.
		child, err := registry.OpenKey(k, n, registry.ALL_ACCESS)
		if err != nil {
			continue
		}
		grand, _ := child.ReadSubKeyNames(-1)
		for _, g := range grand {
			_ = registry.DeleteKey(child, g)
		}
		child.Close()
		if err := registry.DeleteKey(k, n); err != nil {
			warnings = append(warnings, "userassist delete "+n+": "+err.Error())
		}
	}
	return warnings
}

// purgeSRUDB removes the System Runtime Database (SRUDB.dat), which logs
// per-exe runtime history. Best-effort: SRUM may hold it open.
func purgeSRUDB() []string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := filepath.Join(root, `System32\sru\SRUDB.dat`)
	if err := os.Remove(p); err != nil {
		return []string{"sru purge: " + err.Error()}
	}
	return nil
}
