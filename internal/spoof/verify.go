package spoof

import (
	"fmt"
	"strings"
)

// cpuHardwarePrefix is the registry subtree the kernel rebuilds from CPUID at
// every boot. Unlike the BIOS subtree (rebuilt from the persistent
// SystemInformation cache), CPU identity has no persistent counterpart, so
// spoofed values there revert on reboot — verify downgrades those to
// informational skips when it detects a reboot since the apply.
const cpuHardwarePrefix = `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\`

// isVolatileCPUKey reports whether a registry key lives in the CPUID-rebuilt
// CPU subtree. Pure and cross-platform so the classification is unit-testable.
func isVolatileCPUKey(key string) bool {
	return strings.HasPrefix(key, cpuHardwarePrefix)
}

// VerifyItem is one check performed by Engine.Verify. Status is one of:
//   - "ok":       the platform value matches the applied profile
//   - "mismatch": the platform value disagrees with the profile
//   - "missing":  a value the apply should have written is not there
//   - "skipped":  the check could not run (value absent on this OS version,
//     raw volume access needs admin, ...) — informational, not an error
type VerifyItem struct {
	Check    string `json:"check"`
	Status   string `json:"status"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// VerifyResult aggregates every check for one verify run.
type VerifyResult struct {
	Applied     bool         `json:"applied"`
	ProfileName string       `json:"profileName,omitempty"`
	Items       []VerifyItem `json:"items"`
	Warnings    []string     `json:"warnings,omitempty"`
}

// Verifier is an optional Backend extension: a backend that implements it can
// read spoofed values back from the platform and report whether they still
// match the applied state. Backends that do not implement it simply contribute
// no platform checks (the engine still runs the portable sanity checks).
type Verifier interface {
	Verify(st *State) ([]VerifyItem, []string)
}

// Verify reads the applied spoof state back from the platform and cross-checks
// it: portable consistency checks on the state itself, plus backend-specific
// read-back (registry values on Windows, env.sh elsewhere). It never modifies
// anything, so it is safe to run at any time — including after a reboot, which
// is exactly when persistence matters.
func (e *Engine) Verify() (*VerifyResult, error) {
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}
	res := &VerifyResult{}
	if st == nil || st.Report == nil {
		return res, nil // Applied stays false; the CLI explains what to do next
	}
	res.Applied = true
	res.ProfileName = st.ProfileName

	add := func(check, status, expected, actual, detail string) {
		res.Items = append(res.Items, VerifyItem{Check: check, Status: status, Expected: expected, Actual: actual, Detail: detail})
	}

	// Portable sanity checks: an applied spoof must carry a profile and have
	// recorded at least one backup or env var, otherwise the apply was
	// interrupted or the state file was tampered with.
	if st.Profile == nil {
		add("state.profile", "missing", "profile object", "absent", "state.json may be truncated")
	}
	if len(st.Backups) == 0 && len(st.EnvVars) == 0 && len(st.VolumeBackups) == 0 {
		add("state.backups", "mismatch", "at least one recorded backup", "none", "apply may have been interrupted")
	}
	if st.Report.Identifiers.MachineGUID == "" {
		add("state.report", "mismatch", "machine GUID in report", "empty", "spoofed report has no identity to verify against")
	}

	if v, ok := e.backend.(Verifier); ok {
		items, warnings := v.Verify(st)
		res.Items = append(res.Items, items...)
		res.Warnings = append(res.Warnings, warnings...)
	}
	return res, nil
}

// VerifyOK reports whether every item passed (ok or skipped).
func (r *VerifyResult) VerifyOK() bool {
	for _, it := range r.Items {
		if it.Status == "mismatch" || it.Status == "missing" {
			return false
		}
	}
	return true
}

// String renders one item for console output.
func (it VerifyItem) String() string {
	line := fmt.Sprintf("  %-8s %s", it.Status, it.Check)
	switch it.Status {
	case "mismatch":
		line += fmt.Sprintf("\n           expected: %s", it.Expected)
		line += fmt.Sprintf("\n           actual:   %s", it.Actual)
	case "missing":
		if it.Detail != "" {
			line += " — " + it.Detail
		}
	case "skipped":
		if it.Detail != "" {
			line += " (" + it.Detail + ")"
		}
	}
	return line
}
