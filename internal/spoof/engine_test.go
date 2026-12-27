package spoof

import (
	"sync"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestEngineApplyRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MSFIRMWARE_STATE_DIR", dir)

	engine, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if st, err := engine.LoadState(); err != nil || st != nil {
		t.Fatalf("fresh engine should have no state (st=%v err=%v)", st, err)
	}

	real := &model.Report{
		CPU: model.CPU{Model: "Real CPU"},
		GPU: model.GPU{Name: "Real GPU"},
	}
	p := &Profile{
		Name:    "engine-test",
		Enabled: true,
		CPU:     &model.CPU{Model: "Fake CPU", LogicalProcessors: 32},
	}
	res, err := engine.Apply(real, p)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(res.Changes) == 0 {
		t.Error("expected some changes")
	}

	st, err := engine.LoadState()
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if st == nil || st.ProfileName != "engine-test" {
		t.Fatalf("state not persisted: %+v", st)
	}
	if st.Report.CPU.Model != "Fake CPU" {
		t.Errorf("state report wrong: %q", st.Report.CPU.Model)
	}

	// CurrentReport should reflect the spoof.
	cur := engine.CurrentReport(real)
	if cur.CPU.Model != "Fake CPU" {
		t.Errorf("CurrentReport should show spoofed CPU, got %q", cur.CPU.Model)
	}
	if cur.Host.Source != "spoofed" {
		t.Errorf("CurrentReport source = %q", cur.Host.Source)
	}

	// Restore clears the state and reports the env removals.
	res2, err := engine.Restore()
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(res2.Changes) == 0 {
		t.Error("expected restore to report env var removals")
	}
	if st, err := engine.LoadState(); err != nil || st != nil {
		t.Fatalf("state should be cleared after restore (st=%v err=%v)", st, err)
	}
	after := engine.CurrentReport(real)
	if after.CPU.Model != "Real CPU" {
		t.Errorf("after restore should show real CPU, got %q", after.CPU.Model)
	}
}

func TestEngineApplyRejectsDisabledProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MSFIRMWARE_STATE_DIR", dir)
	engine, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := engine.Apply(&model.Report{}, &Profile{Name: "off", Enabled: false}); err == nil {
		t.Error("expected error for disabled profile")
	}
}

func TestRegistryChangesCoverCategories(t *testing.T) {
	r := &model.Report{
		CPU:         model.CPU{Model: "M", Vendor: "V", BaseClockMHz: 3600},
		Motherboard: model.Motherboard{Manufacturer: "ASUS", Model: "X670"},
		BIOS:        model.BIOS{Vendor: "AWARD", Version: "1.0", Date: "2024-01-01", Serial: "S1"},
		Identifiers: model.Identifiers{MachineGUID: "guid", ComputerName: "PC"},
		Network: model.Network{Adapters: []model.Adapter{
			{Name: "Ethernet", MAC: "AA-BB-CC-DD-EE-FF"},
		}},
		GPU: model.GPU{Name: "Spoofed GPU"},
	}
	changes := RegistryChanges(r)
	if len(changes) == 0 {
		t.Fatal("no registry changes generated")
	}
	found := map[string]bool{}
	for _, c := range changes {
		found[c.Key] = true
	}
	// These keys are the core identity surfaces verify reads back; if the
	// builder ever stops emitting one, verify would silently lose coverage.
	for _, want := range []string{
		`HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`,
		`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`,
		`HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName\ComputerName`,
		`HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName\ComputerName`,
		`HKLM\SYSTEM\CurrentControlSet\Control\Class\` + classNetGUID + `\0\DriverDesc`,
		`HKLM\SYSTEM\CurrentControlSet\Control\Class\` + classNetGUID + `\0\NetworkAddress`,
		`HKLM\SYSTEM\CurrentControlSet\Control\Class\` + classDisplayGUID + `\0\DriverDesc`,
	} {
		if !found[want] {
			t.Errorf("missing registry change %q", want)
		}
	}
}

func TestSensorSimulatorJitter(t *testing.T) {
	base := &model.Sensors{
		Temperatures: []model.Reading{{Name: "CPU", Value: 50, Unit: "°C"}},
	}
	sim := NewSensorSimulator(base)
	first := sim.Live()
	if len(first.Temperatures) != 1 {
		t.Fatalf("expected 1 temp reading, got %d", len(first.Temperatures))
	}
	// Readings should stay near the baseline.
	v := first.Temperatures[0].Value
	if v < 45 || v > 55 {
		t.Errorf("jittered value %v outside plausible range", v)
	}
	// Base must not be mutated.
	if base.Temperatures[0].Value != 50 {
		t.Errorf("simulator mutated base reading: %v", base.Temperatures[0].Value)
	}
}

// TestSensorSimulatorConcurrentLive pins that Live is safe under concurrent
// HTTP handlers: run with -race to catch the shared-mrand source racing.
func TestSensorSimulatorConcurrentLive(t *testing.T) {
	base := &model.Sensors{
		Temperatures: []model.Reading{{Name: "CPU", Value: 50, Unit: "°C"}},
		Voltages:     []model.Reading{{Name: "VCore", Value: 1.2, Unit: "V"}},
	}
	sim := NewSensorSimulator(base)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				got := sim.Live()
				if len(got.Temperatures) != 1 || len(got.Voltages) != 1 {
					t.Error("concurrent Live returned wrong reading count")
					return
				}
			}
		}()
	}
	wg.Wait()
	if base.Temperatures[0].Value != 50 || base.Voltages[0].Value != 1.2 {
		t.Errorf("concurrent Live mutated base: %+v", base)
	}
}

func TestSensorSimulatorNilSafe(t *testing.T) {
	var sim *SensorSimulator
	if got := sim.Live(); got == nil || len(got.Temperatures) != 0 {
		t.Error("nil simulator should return empty sensors")
	}
}
