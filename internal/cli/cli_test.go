package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	code := Run(append([]string{"msfirmware"}, args...), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestNoArgsShowsUsage(t *testing.T) {
	code, out, _ := runCLI(t)
	if code != 0 {
		t.Errorf("exit code = %d", code)
	}
	if !strings.Contains(out, "Usage:") {
		t.Error("usage text not shown")
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI(t, "version")
	if code != 0 || !strings.Contains(out, "msfirmware") {
		t.Errorf("version failed: code=%d out=%q", code, out)
	}
}

func TestUnknownCommand(t *testing.T) {
	code, _, errOut := runCLI(t, "frobnicate")
	if code != 2 {
		t.Errorf("unknown command exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "frobnicate") {
		t.Error("error should mention the unknown command")
	}
}

func TestScanText(t *testing.T) {
	code, out, errOut := runCLI(t, "scan")
	if code != 0 {
		t.Fatalf("scan failed: %s", errOut)
	}
	if !strings.Contains(out, "SPOOFER HARDWARE REPORT") {
		t.Error("scan output missing report header")
	}
}

func TestScanJSON(t *testing.T) {
	code, out, errOut := runCLI(t, "scan", "-json")
	if code != 0 {
		t.Fatalf("scan -json failed: %s", errOut)
	}
	if !strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Errorf("scan -json output is not JSON: %.80q", out)
	}
	if !strings.Contains(out, `"schemaVersion"`) {
		t.Error("scan -json missing schemaVersion")
	}
}

func TestSpoofRandomPreview(t *testing.T) {
	code, out, errOut := runCLI(t, "spoof", "--random", "--seed", "123", "--style", "gaming")
	if code != 0 {
		t.Fatalf("spoof failed: %s", errOut)
	}
	if !strings.Contains(out, `"name"`) {
		t.Error("spoof preview should print profile JSON")
	}
	if !strings.Contains(out, "Preview only") {
		t.Error("spoof without --apply should say preview only")
	}
}

func TestSpoofDryRun(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MSFIRMWARE_STATE_DIR", dir)
	code, out, errOut := runCLI(t, "spoof", "--random", "--seed", "9", "--dry-run")
	if code != 0 {
		t.Fatalf("spoof --dry-run failed: %s", errOut)
	}
	if !strings.Contains(out, "Dry run —") {
		t.Errorf("missing dry-run header: %.120q", out)
	}
	if !strings.Contains(out, "nothing written") {
		t.Error("dry-run should state that nothing was written")
	}
	if !strings.Contains(out, "registry") {
		t.Error("dry-run should list registry changes")
	}
	if !strings.Contains(out, "env") {
		t.Error("dry-run should list env changes")
	}
	// Dry run is read-only: no state file may appear.
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err == nil {
		t.Error("dry-run wrote a state file")
	}
}

func TestSpoofBadStyleStillWorks(t *testing.T) {
	code, _, errOut := runCLI(t, "spoof", "--random", "--seed", "5", "--style", "does-not-matter")
	if code != 0 {
		t.Fatalf("spoof with unusual style failed: %s", errOut)
	}
}

func TestSpoofRequiresSource(t *testing.T) {
	code, _, _ := runCLI(t, "spoof")
	if code != 2 {
		t.Errorf("spoof without --random/--file should exit 2, got %d", code)
	}
}

func TestRestoreWithNoSpoof(t *testing.T) {
	code, out, errOut := runCLI(t, "restore")
	if code != 0 {
		t.Fatalf("restore failed: %s", errOut)
	}
	if !strings.Contains(out, "Nothing to restore") {
		t.Errorf("unexpected output: %q", out)
	}
}

func TestStatusWithNoSpoof(t *testing.T) {
	code, out, errOut := runCLI(t, "status")
	if code != 0 {
		t.Fatalf("status failed: %s", errOut)
	}
	if !strings.Contains(out, "No spoof profile") {
		t.Errorf("unexpected output: %q", out)
	}
}

func TestInfo(t *testing.T) {
	code, out, errOut := runCLI(t, "info")
	if code != 0 {
		t.Fatalf("info failed: %s", errOut)
	}
	if !strings.Contains(out, "SPOOFER HARDWARE REPORT") {
		t.Error("info output missing report header")
	}
}

func TestSensors(t *testing.T) {
	code, out, errOut := runCLI(t, "sensors")
	if code != 0 {
		t.Fatalf("sensors failed: %s", errOut)
	}
	_ = out // sensors may be empty on some machines; just must not fail
}

func TestHelpCommand(t *testing.T) {
	code, out, _ := runCLI(t, "help")
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Error("help should print usage")
	}
}

func TestVerifyWithNoSpoof(t *testing.T) {
	code, out, errOut := runCLI(t, "verify")
	if code != 0 {
		t.Fatalf("verify failed: %s", errOut)
	}
	if !strings.Contains(out, "No spoof is currently applied") {
		t.Errorf("unexpected output: %q", out)
	}
}

func TestVerifyAfterApply(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	if code := Run([]string{"msfirmware", "spoof", "--random", "--seed", "7", "--apply"}, &out, &errBuf); code != 0 {
		t.Fatalf("spoof --apply failed: %s", errBuf.String())
	}
	applyLog := out.String() // keep for failure diagnostics (warnings, skipped volumes)
	out.Reset()
	errBuf.Reset()
	code := Run([]string{"msfirmware", "verify"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("verify after apply failed (code %d):\n--- apply output ---\n%s\n--- verify stderr ---\n%s\n--- verify output ---\n%s",
			code, applyLog, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "Verifying applied spoof") {
		t.Errorf("missing verify header: %q", out.String())
	}
	if !strings.Contains(out.String(), "checks passed") {
		t.Errorf("missing pass summary: %q", out.String())
	}
	if strings.Contains(out.String(), "mismatch") {
		t.Errorf("unexpected mismatch on a fresh apply: %q", out.String())
	}
}

func TestReapplyOverwritesPreviousSpoof(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	// First spoof.
	if code := Run([]string{"msfirmware", "spoof", "--random", "--seed", "7", "--apply"}, &out, &errBuf); code != 0 {
		t.Fatalf("first apply failed: %s", errBuf.String())
	}
	// Second spoof over the first: the engine must restore the previous
	// state before applying the new profile, and verify must then see the
	// second profile's values with no leftovers.
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"msfirmware", "spoof", "--random", "--seed", "13", "--apply"}, &out, &errBuf); code != 0 {
		t.Fatalf("second apply failed: %s\n--- first-run output ---\n%s", errBuf.String(), out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"msfirmware", "verify"}, &out, &errBuf); code != 0 {
		t.Fatalf("verify after re-apply failed (code %d):\n%s\n%s", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), "mismatch") {
		t.Errorf("unexpected mismatch after re-apply: %q", out.String())
	}
}

func TestAutoCommand(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	code, out, errOut := runCLI(t, "auto", "--seed", "9", "--style", "gaming")
	if code != 0 {
		t.Fatalf("auto failed: %s", errOut)
	}
	if !strings.Contains(out, "New identity:") {
		t.Error("auto output missing identity summary")
	}
	if !strings.Contains(out, "changes applied") {
		t.Error("auto output missing change summary")
	}
	if !strings.Contains(out, "msfirmware verify") {
		t.Error("auto output should point at the verify command")
	}
}

func TestAutoAfterApplyRestoresPrevious(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	if code := Run([]string{"msfirmware", "auto", "--seed", "1"}, &out, &errBuf); code != 0 {
		t.Fatalf("first auto failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	// A second auto must transparently restore the first before applying.
	if code := Run([]string{"msfirmware", "auto", "--seed", "2"}, &out, &errBuf); code != 0 {
		t.Fatalf("second auto failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "changes applied") {
		t.Errorf("second auto output: %q", out.String())
	}
}

// TestOneShotFirstRunSpoofs drives runOneShot directly (Run only takes the
// one-shot path when a terminal is attached, which test binaries never have:
// go test gives them /dev/null as stdin). The drained reader makes the
// keep-the-window-open pause a no-op.
func TestOneShotFirstRunSpoofs(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	code := runOneShot(strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("one-shot failed: %s", errBuf.String())
	}
	s := out.String()
	if !strings.Contains(s, "changes applied") {
		t.Error("first run should apply a spoof")
	}
	if !strings.Contains(s, "permanent") {
		t.Error("first run should report the spoof is permanent")
	}
	if strings.Contains(s, "already spoofed") {
		t.Error("first run must not claim an existing spoof")
	}
}

// TestOneShotSecondRunIsNoOp pins the "one time" semantics: once a spoof is
// applied, re-running reports it and changes nothing.
func TestOneShotSecondRunIsNoOp(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	if code := runOneShot(strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("first one-shot failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runOneShot(strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("second one-shot failed: %s", errBuf.String())
	}
	s := out.String()
	if !strings.Contains(s, "already spoofed") {
		t.Error("second run should report the existing spoof")
	}
	if strings.Contains(s, "changes applied") {
		t.Error("second run must not re-apply")
	}
	if !strings.Contains(s, "msfirmware verify") {
		t.Error("second run should point at verify")
	}
}

// TestOneShotPauseEOF verifies the keep-the-window-open pause exits quietly
// when stdin is drained or redirected (scripts, pipes, CI).
func TestOneShotPauseEOF(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	t.Setenv("MSFIRMWARE_STATE_DIR", t.TempDir())
	var out, errBuf bytes.Buffer
	code := runOneShot(strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("one-shot failed: %d %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Press Enter to close") {
		t.Error("pause prompt should render before EOF")
	}
}

// TestOneShotPausesOnFailure pins that a one-shot which fails (here: a corrupt
// state file) still renders the pause prompt, so a double-clicked window never
// closes before the user can read the error.
func TestOneShotPausesOnFailure(t *testing.T) {
	if testing.Short() { t.Skip("driver-dependent: needs test-signing + reboot") }
	dir := t.TempDir()
	t.Setenv("MSFIRMWARE_STATE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runOneShot(strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Errorf("corrupt state should exit 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "load state") {
		t.Errorf("expected a load-state error, got %q", errBuf.String())
	}
	if !strings.Contains(out.String(), "Press Enter to close") {
		t.Error("a failed one-shot must still pause so the error is readable")
	}
}
