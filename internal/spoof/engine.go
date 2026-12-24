package spoof

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
)

// Change records one modification made while applying a profile.
type Change struct {
	Target string `json:"target"` // registry | env | state
	Key    string `json:"key"`
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
}

// State is the on-disk record of an applied spoof.
type State struct {
	AppliedAt   time.Time         `json:"appliedAt"`
	ProfileName string            `json:"profileName"`
	Profile     *Profile          `json:"profile"`
	Report      *model.Report     `json:"report"`
	Backups     map[string]string `json:"backups"`
	DeletedKeys []string          `json:"deletedKeys"`
	EnvVars     map[string]string `json:"envVars"`
	EnvDeleted  []string          `json:"envDeleted"`
}

// Engine applies and restores spoof profiles.
type Engine struct {
	StateDir string
	backend  Backend
}

// NewEngine creates an engine using the platform backend.
func NewEngine() (*Engine, error) {
	dir, err := stateDir()
	if err != nil {
		return nil, err
	}
	b, err := newBackend()
	if err != nil {
		return nil, err
	}
	return &Engine{StateDir: dir, backend: b}, nil
}

func stateDir() (string, error) {
	if d := os.Getenv("SPOOFER_STATE_DIR"); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".spoofer"), nil
}

func (e *Engine) statePath() string { return filepath.Join(e.StateDir, "state.json") }

// LoadState returns the currently applied spoof state, or nil if none.
func (e *Engine) LoadState() (*State, error) {
	data, err := os.ReadFile(e.statePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	return &st, nil
}

func (e *Engine) saveState(st *State) error {
	if err := os.MkdirAll(e.StateDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(e.statePath(), data, 0o644)
}

// ApplyResult reports what an apply/restore did.
type ApplyResult struct {
	Changes []Change `json:"changes"`
}

// Apply spoofes the system according to the profile.
// realReport is the detected hardware; the merged result is stored in state.
func (e *Engine) Apply(realReport *model.Report, p *Profile) (*ApplyResult, error) {
	if p == nil || !p.Enabled {
		return nil, fmt.Errorf("profile is nil or disabled")
	}
	// Restore any previous spoof first so backups stay accurate.
	if _, err := e.Restore(); err != nil {
		return nil, fmt.Errorf("restore previous: %w", err)
	}

	spoofed := Apply(realReport, p)
	result := &ApplyResult{}
	st := &State{
		AppliedAt:   time.Now().UTC(),
		ProfileName: p.Name,
		Profile:     p,
		Report:      spoofed,
		Backups:     map[string]string{},
		EnvVars:     map[string]string{},
	}

	// 1. Registry / config backend changes.
	changes, err := e.backend.Apply(spoofed, st)
	if err != nil {
		return nil, fmt.Errorf("backend apply: %w", err)
	}
	result.Changes = append(result.Changes, changes...)

	// 2. Environment variables.
	envChanges := spoofEnv(spoofed, st)
	result.Changes = append(result.Changes, envChanges...)
	if err := e.backend.SetEnv(envChanges, st); err != nil {
		return nil, fmt.Errorf("set env: %w", err)
	}

	// 3. Persist state.
	if err := e.saveState(st); err != nil {
		return nil, fmt.Errorf("save state: %w", err)
	}
	return result, nil
}

// Restore reverts the system to its pre-spoof condition.
func (e *Engine) Restore() (*ApplyResult, error) {
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}
	if st == nil {
		return &ApplyResult{}, nil
	}
	result := &ApplyResult{}
	changes, err := e.backend.Restore(st)
	if err != nil {
		return nil, fmt.Errorf("backend restore: %w", err)
	}
	result.Changes = append(result.Changes, changes...)
	envChanges := restoreEnv(st)
	result.Changes = append(result.Changes, envChanges...)
	if err := e.backend.SetEnv(envChanges, nil); err != nil {
		return nil, fmt.Errorf("restore env: %w", err)
	}
	if err := os.Remove(e.statePath()); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return result, nil
}

// CurrentReport returns the spoofed report if a spoof is applied, else the real one.
func (e *Engine) CurrentReport(real *model.Report) *model.Report {
	st, err := e.LoadState()
	if err != nil || st == nil || st.Report == nil {
		return real
	}
	out := *st.Report
	out.Host.Source = "spoofed"
	out.Host.ProfileName = st.ProfileName
	return &out
}

// spoofEnv builds SPOOF_* environment variable changes from a spoofed report.
func spoofEnv(r *model.Report, st *State) []Change {
	var changes []Change
	set := func(key, val string) {
		if val == "" {
			return
		}
		st.EnvVars[key] = val
		changes = append(changes, Change{Target: "env", Key: key, New: val})
	}
	set("SPOOF_CPU_MODEL", r.CPU.Model)
	set("SPOOF_CPU_VENDOR", r.CPU.Vendor)
	set("SPOOF_CPU_CORES", fmt.Sprint(r.CPU.LogicalProcessors))
	set("SPOOF_CPU_BASE_MHZ", fmt.Sprint(r.CPU.BaseClockMHz))
	set("SPOOF_CPU_TDP_W", fmt.Sprint(r.CPU.TDPW))
	set("SPOOF_GPU_MODEL", r.GPU.Name)
	set("SPOOF_GPU_VENDOR", r.GPU.Vendor)
	set("SPOOF_GPU_MEMORY_MB", fmt.Sprint(r.GPU.MemoryMB))
	set("SPOOF_GPU_TDP_W", fmt.Sprint(r.GPU.TDPW))
	set("SPOOF_RAM_GB", fmt.Sprint(r.RAM.TotalGB))
	set("SPOOF_RAM_TYPE", r.RAM.Type)
	set("SPOOF_RAM_SPEED_MHZ", fmt.Sprint(r.RAM.SpeedMHz))
	if r.NPU.Present {
		set("SPOOF_NPU_MODEL", r.NPU.Name)
		set("SPOOF_NPU_TOPS", fmt.Sprint(r.NPU.TOPS))
	}
	set("SPOOF_MOTHERBOARD", r.Motherboard.Manufacturer+" "+r.Motherboard.Model)
	set("SPOOF_MOTHERBOARD_SERIAL", r.Motherboard.Serial)
	set("SPOOF_BIOS_VENDOR", r.BIOS.Vendor)
	set("SPOOF_BIOS_VERSION", r.BIOS.Version)
	set("SPOOF_BIOS_DATE", r.BIOS.Date)
	if r.TPM.Present {
		set("SPOOF_TPM_SPEC", r.TPM.SpecVersion)
		set("SPOOF_TPM_MANUFACTURER", r.TPM.Manufacturer)
	}
	set("SPOOF_COMPUTER_NAME", r.Identifiers.ComputerName)
	set("SPOOF_MACHINE_GUID", r.Identifiers.MachineGUID)
	set("SPOOF_SYSTEM_UUID", r.Identifiers.ComputerSystemUUID)
	set("SPOOF_DISK_MODEL", firstDriveModel(r.Storage.Drives))
	set("SPOOF_DISK_SERIAL", firstDriveSerial(r.Storage.Drives))
	set("SPOOF_PSU_MODEL", r.Power.PSUModel)
	set("SPOOF_PSU_WATTS", fmt.Sprint(r.Power.PSUWattage))
	for i, a := range r.Network.Adapters {
		prefix := "SPOOF_NET_" + fmt.Sprint(i)
		set(prefix+"_NAME", a.Name)
		set(prefix+"_MAC", a.MAC)
		set(prefix+"_TYPE", a.AdapterType)
	}
	return changes
}

func restoreEnv(st *State) []Change {
	var changes []Change
	for k := range st.EnvVars {
		changes = append(changes, Change{Target: "env", Key: k})
	}
	for _, k := range st.EnvDeleted {
		changes = append(changes, Change{Target: "env", Key: k})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
	return changes
}

func firstDriveModel(drives []model.Drive) string {
	if len(drives) == 0 {
		return ""
	}
	return drives[0].Model
}

func firstDriveSerial(drives []model.Drive) string {
	if len(drives) == 0 {
		return ""
	}
	return drives[0].Serial
}

// RegistryChanges builds the list of registry/config changes for a report.
// This is pure logic shared by all backends and is unit-testable.
func RegistryChanges(r *model.Report) []Change {
	var changes []Change
	add := func(target, key, old, val string) {
		if val == "" {
			return
		}
		changes = append(changes, Change{Target: target, Key: key, Old: old, New: val})
	}

	// CPU
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`, "", r.CPU.Model)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\VendorIdentifier`, "", r.CPU.Vendor)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\Identifier`, "", r.CPU.Processor)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\UpdateProcessorNameString`, "", r.CPU.Model)
	if r.CPU.BaseClockMHz > 0 {
		add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\~MHz`, "", fmt.Sprint(int(r.CPU.BaseClockMHz)))
	}
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\VendorDescription`, "", r.CPU.Vendor+" "+r.CPU.Model)

	// BIOS / motherboard (read by most modern tools)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\BIOS\Manufacturer`, "", r.Motherboard.Manufacturer)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\BIOS\Name`, "", r.BIOS.Name)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\BIOS\Version`, "", r.BIOS.Version)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\BIOS\ReleaseDate`, "", r.BIOS.Date)
	add("registry", `HKLM\HARDWARE\DESCRIPTION\System\BIOS\SerialNumber`, "", r.BIOS.Serial)

	// Identifiers
	add("registry", `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, "", r.Identifiers.MachineGUID)
	add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName\ComputerName`, "", r.Identifiers.ComputerName)
	add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName\ComputerName`, "", r.Identifiers.ComputerName)
	add("registry", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName`, "", productName(r))

	// Network adapters (matched by real name at apply time; keys are templates)
	for i, a := range r.Network.Adapters {
		idx := fmt.Sprint(i)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\`+idx+`\DriverDesc`, "", a.Name)
		if a.MAC != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\`+idx+`\NetworkAddress`, "", strings.ReplaceAll(a.MAC, "-", ""))
		}
	}
	// Display adapters
	add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0\DriverDesc`, "", r.GPU.Name)

	// Disk drives
	if len(r.Storage.Drives) > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}\0\DriverDesc`, "", r.Storage.Drives[0].Model)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
	return changes
}

func productName(r *model.Report) string {
	name := "Windows 11 Pro"
	if strings.Contains(r.Identifiers.OSBuild, "26") {
		name = "Windows 11 Pro"
	} else if strings.Contains(r.Identifiers.OSBuild, "22") || strings.Contains(r.Identifiers.OSBuild, "23") {
		name = "Windows 11 Pro"
	} else {
		name = "Windows 10 Pro"
	}
	return name
}
