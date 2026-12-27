//go:build windows

package spoof

import (
	"os"
	"path/filepath"
	"strings"
)

// purgeSetupAPILogs deletes the SetupAPI logs that record the driver install
// (including the installing exe's path). Best-effort: a locked log is a
// warning, not a failure.
func purgeSetupAPILogs() []string {
	var warnings []string
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	dir := filepath.Join(root, "INF")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return append(warnings, "setupapi purge: "+err.Error())
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(strings.ToLower(name), "setupapi") && strings.HasSuffix(strings.ToLower(name), ".log") {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				warnings = append(warnings, "setupapi remove "+name+": "+err.Error())
			}
		}
	}
	return warnings
}
