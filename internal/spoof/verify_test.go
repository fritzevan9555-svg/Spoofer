package spoof

import (
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// fakeVerifyBackend is a Backend that also implements Verifier, so engine-level
// tests can run on any platform.
type fakeVerifyBackend struct {
	items    []VerifyItem
	warnings []string
	called   bool
}

func (f *fakeVerifyBackend) Apply(r *model.Report, st *State) ([]Change, []string, error) {
	return nil, nil, nil
}
func (f *fakeVerifyBackend) DryRun(r *model.Report) ([]Change, []string) {
	return []Change{{Target: "registry", Key: `HKLM\TEST\DryRun`, New: "x"}}, nil
}
func (f *fakeVerifyBackend) Restore(st *State) ([]Change, []string, error) { return nil, nil, nil }
func (f *fakeVerifyBackend) SetEnv(changes []Change, st *State) error      { return nil }
func (f *fakeVerifyBackend) Verify(st *State) ([]VerifyItem, []string) {
	f.called = true
	return f.items, f.warnings
}

// TestEngineDryRun pins the dry-run contract: the backend's planned changes
// plus the env changes come back, nothing is written, and no state is created.
func TestEngineDryRun(t *testing.T) {
	dir := t.TempDir()
	e := &Engine{StateDir: dir, backend: &fakeVerifyBackend{}}
	res, err := e.DryRun(&model.Report{
		CPU: model.CPU{Model: "M"},
	}, &Profile{Name: "dry", Enabled: true})
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	var sawRegistry, sawEnv bool
	for _, c := range res.Changes {
		switch c.Target {
		case "registry":
			sawRegistry = true
		case "env":
			sawEnv = true
		}
	}
	if !sawRegistry {
		t.Error("dry run did not include the backend's registry changes")
	}
	if !sawEnv {
		t.Error("dry run did not include env changes")
	}
	st, err := (&Engine{StateDir: dir}).LoadState()
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if st != nil {
		t.Error("DryRun wrote a state file, want none")
	}
}

func TestEngineDryRunRejectsBadProfile(t *testing.T) {
	e := &Engine{StateDir: t.TempDir(), backend: &fakeVerifyBackend{}}
	if _, err := e.DryRun(&model.Report{}, nil); err == nil {
		t.Error("DryRun(nil profile) = nil error, want error")
	}
	if _, err := e.DryRun(&model.Report{}, &Profile{Name: "off"}); err == nil {
		t.Error("DryRun(disabled profile) = nil error, want error")
	}
}

func TestEngineVerifyNoState(t *testing.T) {
	e := &Engine{StateDir: t.TempDir(), backend: &fakeVerifyBackend{}}
	res, err := e.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Applied {
		t.Error("Applied = true with no state, want false")
	}
	if len(res.Items) != 0 {
		t.Errorf("items = %+v, want none", res.Items)
	}
}

func TestEngineVerifySanityChecks(t *testing.T) {
	dir := t.TempDir()
	st := &State{
		ProfileName: "broken",
		Report:      &model.Report{}, // no MachineGUID
		// Profile nil, no backups, no env vars
	}
	if err := saveStateForTest(t, dir, st); err != nil {
		t.Fatal(err)
	}
	fb := &fakeVerifyBackend{}
	e := &Engine{StateDir: dir, backend: fb}
	res, err := e.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Applied {
		t.Fatal("Applied = false, want true")
	}
	if !fb.called {
		t.Error("backend Verify was not called")
	}
	if res.VerifyOK() {
		t.Error("VerifyOK = true with broken state, want false")
	}
	wantChecks := map[string]string{
		"state.profile": "missing",
		"state.backups": "mismatch",
		"state.report":  "mismatch",
	}
	got := map[string]string{}
	for _, it := range res.Items {
		got[it.Check] = it.Status
	}
	for check, want := range wantChecks {
		if got[check] != want {
			t.Errorf("check %q = %q, want %q (all: %v)", check, got[check], want, got)
		}
	}
}

func TestEngineVerifyHealthyState(t *testing.T) {
	dir := t.TempDir()
	st := &State{
		ProfileName: "good",
		Profile:     &Profile{Name: "good"},
		Report:      &model.Report{Identifiers: model.Identifiers{MachineGUID: "abc"}},
		Backups:     map[string]string{`HKLM\X`: "SZ:old"},
	}
	if err := saveStateForTest(t, dir, st); err != nil {
		t.Fatal(err)
	}
	fb := &fakeVerifyBackend{items: []VerifyItem{
		{Check: "registry X", Status: "ok"},
		{Check: "volume Y", Status: "skipped", Detail: "no admin"},
	}}
	e := &Engine{StateDir: dir, backend: fb}
	res, err := e.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.VerifyOK() {
		t.Errorf("VerifyOK = false for healthy state: %+v", res.Items)
	}
	if res.ProfileName != "good" {
		t.Errorf("ProfileName = %q", res.ProfileName)
	}
}

func TestVerifyResultVerifyOK(t *testing.T) {
	r := &VerifyResult{Items: []VerifyItem{{Status: "ok"}, {Status: "skipped"}}}
	if !r.VerifyOK() {
		t.Error("VerifyOK = false for ok+skipped, want true")
	}
	r.Items = append(r.Items, VerifyItem{Status: "mismatch"})
	if r.VerifyOK() {
		t.Error("VerifyOK = true with a mismatch, want false")
	}
	r2 := &VerifyResult{Items: []VerifyItem{{Status: "missing"}}}
	if r2.VerifyOK() {
		t.Error("VerifyOK = true with a missing item, want false")
	}
}

func TestVerifyItemString(t *testing.T) {
	it := VerifyItem{Check: "registry X", Status: "mismatch", Expected: "want", Actual: "got"}
	s := it.String()
	if !strings.Contains(s, "registry X") || !strings.Contains(s, "want") || !strings.Contains(s, "got") {
		t.Errorf("String() = %q, want check/expected/actual", s)
	}
	it2 := VerifyItem{Check: "volume Z", Status: "skipped", Detail: "needs admin"}
	if s := it2.String(); !strings.Contains(s, "needs admin") {
		t.Errorf("String() = %q, want detail", s)
	}
}

// TestIsVolatileCPUKey pins the classifier to the keys the builder actually
// emits: every CentralProcessor key must be volatile (CPUID-rebuilt at boot,
// so verify downgrades it after a reboot), and no persistent key may be.
func TestIsVolatileCPUKey(t *testing.T) {
	r := &model.Report{
		CPU:         model.CPU{Model: "M", Vendor: "V", BaseClockMHz: 3600},
		Motherboard: model.Motherboard{Manufacturer: "ASUS"},
		BIOS:        model.BIOS{Version: "1.0"},
		Identifiers: model.Identifiers{MachineGUID: "guid", ComputerName: "PC"},
	}
	cpuKeys, otherKeys := 0, 0
	for _, c := range RegistryChanges(r) {
		switch {
		case strings.HasPrefix(c.Key, `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\`):
			cpuKeys++
			if !isVolatileCPUKey(c.Key) {
				t.Errorf("isVolatileCPUKey(%q) = false, want true", c.Key)
			}
		case strings.HasPrefix(c.Key, `HKLM\HARDWARE\DESCRIPTION\System\BIOS\`):
			if isVolatileCPUKey(c.Key) {
				t.Errorf("isVolatileCPUKey(%q) = true, want false (BIOS subtree persists via SystemInformation)", c.Key)
			}
			otherKeys++
		default:
			if isVolatileCPUKey(c.Key) {
				t.Errorf("isVolatileCPUKey(%q) = true, want false", c.Key)
			}
			otherKeys++
		}
	}
	if cpuKeys == 0 {
		t.Fatal("builder emitted no CentralProcessor keys — test no longer pins anything")
	}
	if otherKeys == 0 {
		t.Fatal("builder emitted no non-CPU keys — test no longer pins anything")
	}
}

func saveStateForTest(t *testing.T, dir string, st *State) error {
	t.Helper()
	e := &Engine{StateDir: dir}
	return e.saveState(st)
}
