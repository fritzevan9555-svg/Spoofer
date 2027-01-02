package spoof

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Change records one modification made while applying a profile.
type Change struct {
	Target string `json:"target"` // registry | env | uefi | disksig | gpt | volume | driver | state
	Key    string `json:"key"`
	Type   string `json:"type,omitempty"` // SZ | DWORD | MULTI | BINARY (hex); empty = SZ
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
}

// State is the on-disk record of an applied spoof.
// RegisterProductRecord persists one RegisterProducts subkey rename.
type RegisterProductRecord struct {
	OldName string `json:"oldName"`
	NewName string `json:"newName"`
}

// NetMACRecord persists one Enum\PCI instance-key MAC rewrite.
type NetMACRecord struct {
	InstancePath string `json:"instancePath"` // HKLM\SYSTEM\CurrentControlSet\Enum\PCI\...
	OldNetwork   string `json:"oldNetwork,omitempty"`
	OldPermanent string `json:"oldPermanent,omitempty"`
}

type State struct {
	AppliedAt     time.Time         `json:"appliedAt"`
	ProfileName   string            `json:"profileName"`
	Profile       *Profile          `json:"profile"`
	Report        *model.Report     `json:"report"`
	Backups       map[string]string `json:"backups"`
	DeletedKeys   []string          `json:"deletedKeys"`
	EnvVars       map[string]string `json:"envVars"`
	EnvDeleted    []string          `json:"envDeleted"`
	VolumeBackups map[string]string `json:"volumeBackups,omitempty"` // drive letter -> original 8-hex volume serial
	// NetworkListSpoofed records what the NetworkList rewrite wrote, so
	// verify can read every profile/signature value back. Empty on state
	// files created before NetworkList spoofing existed.
	NetworkListSpoofed []NetListRecord `json:"networkListSpoofed,omitempty"`
	// VideoSpoofed records what the Control\Video rewrite wrote, so verify
	// can read every per-adapter GPU identity value back. Empty on state
	// files created before Control\Video spoofing existed.
	VideoSpoofed []VideoRecord `json:"videoSpoofed,omitempty"`
	// EnumSpoofed records what the PnP Enum FriendlyName rewrite wrote, so
	// verify can read every device-instance name back. Empty on state files
	// created before Enum spoofing existed.
	EnumSpoofed []EnumRecord `json:"enumSpoofed,omitempty"`
	// MountSpoofed records what the MountedDevices rewrite wrote (volume-GUID
	// renames and MBR disk-signature blobs), so restore can put every value
	// back and verify can read every written blob back. Empty on state files
	// created before MountedDevices spoofing existed.
	MountSpoofed []MountRecord `json:"mountSpoofed,omitempty"`
	// DiskSigSpoofed records the on-disk MBR signature patches (physical-drive
	// index -> original signature), so restore can revert them. Empty on state
	// files created before disk-signature patching existed.
	DiskSigSpoofed []DiskSigRecord `json:"diskSigSpoofed,omitempty"`
	// GptSpoofed records the on-disk GPT rewrites (disk GUID + per-partition
	// unique GUIDs, per physical drive), so restore can revert them and verify
	// can read them back. Empty on state files created before GPT spoofing
	// existed.
	GptSpoofed []GptRecord `json:"gptSpoofed,omitempty"`
	// SmbiosDriver records the kernel driver's applied plan (SMBIOS table
	// patches, storage rewrite table, CPU registry values, and the DiskDrive
	// class-filter registration), so verify can read everything back and
	// restore can revert it and remove the driver. Nil on state files created
	// before driver spoofing existed, and on systems where the driver could
	// not be installed (registry-only mode).
	SmbiosDriver *SmbiosDriverRecord `json:"smbiosDriver,omitempty"`
	// EDIDSpoofed records the monitor EDID base blocks rewritten under
	// Enum\DISPLAY so verify can read them back and restore can revert them
	// through the normal registry-change backups.
	EDIDSpoofed []EDIDRecord `json:"edidSpoofed,omitempty"`
	// EnumDiskRenamed records the PnP disk instance keys renamed so their
	// path carries the spoofed serial instead of the real one.
	EnumDiskRenamed []EnumDiskRenameRecord `json:"enumDiskRenamed,omitempty"`
	// RegisterProductsSpoofed records the RegisterProducts subkey renames,
	// so restore can put every original subkey name back and verify can
	// read the renamed subkeys back. Empty on state files created before
	// RegisterProducts spoofing existed.
	RegisterProductsSpoofed []RegisterProductRecord `json:"registerProductsSpoofed,omitempty"`
	// SecureBootVar records the UEFI SecureBoot variable write (original value
	// and attributes), so restore can put the original back and verify can
	// read the variable back. Nil on state files created before UEFI variable
	// spoofing existed, on legacy-BIOS systems, and where the write was
	// skipped (BitLocker PCR7 risk, firmware refusing runtime writes).
	SecureBootVar *UEFIVarRecord `json:"secureBootVar,omitempty"`
	// TPMNVSpoofed records the TPM 2.0 NV index rewrites (index -> original
	// and spoofed bytes, hex), so restore can write the originals back and
	// verify can read the spoofed bytes back. Empty on state files created
	// before TPM NV spoofing existed, on machines without a TPM 2.0, and when
	// no NV index passed the spoofability filters.
	TPMNVSpoofed []TPMNVRewriteRecord `json:"tpmNVSpoofed,omitempty"`
	// TPMEKHex records the endorsement key public unique buffer (read-only:
	// the EK is immutable without a platform reset).
	TPMEKHex string `json:"tpmEKHex,omitempty"`
	// TPMEKCertWritten records a PlatformCreate + NV_Write to the EK cert
	// index 0x01C00002 during apply (PlatformCreate re-mints the EK).
	TPMEKCertWritten bool `json:"tpmEKCertWritten,omitempty"`
	// TPMChangeEPSApplied records a successful TPM2_ChangeEPS before
	// PlatformCreate (the seed rotation that makes the re-minted EK differ).
	TPMChangeEPSApplied bool `json:"tpmChangeEPSApplied,omitempty"`
	// TPMFirmwareVersion records GetCapability PT_FIRMWARE_VERSION (0x102)
	// read during apply; only a TPM filter can spoof it, so this is a
	// documented residual, recorded for verify.
	TPMFirmwareVersion uint32 `json:"tpmFirmwareVersion,omitempty"`
	// TPMPCRs records PCR extends (original + extend digest per PCR).
	TPMPCRs []TPMPCRRecord `json:"tpmPCRs,omitempty"`
	// UEFIVars records extra UEFI variable writes (db/dbx hash rewrites).
	UEFIVars []UEFIVarRecord `json:"uefiVars,omitempty"`
	// NetMACs records Enum\PCI instance-key MAC rewrites (permanent MAC).
	NetMACs []NetMACRecord `json:"netMACs,omitempty"`
	// CpuIdSpoofed records the CPUID leaf override plan applied through the
	// hypervisor shim (msfirmware.sys), so verify can read the patched leaves
	// back and restore can remove the plan. Nil when CPUID spoofing was not
	// part of the profile or the shim could not be installed.
	CpuIdSpoofed *CpuIdSpoofRecord `json:"cpuIdSpoofed,omitempty"`
	// PciConfigSpoofed records the raw PCI config-space override plan applied
	// on top of the hypervisor shim's config access path. Nil when no PCI
	// device had a spoofable override or the shim is unavailable.
	PciConfigSpoofed *PciConfigSpoofRecord `json:"pciConfigSpoofed,omitempty"`
	// UsbSerialSpoofed records the USB serial-descriptor plan applied by the
	// USB filter driver. Nil when no device exposed a serial string or the
	// filter could not be installed.
	UsbSerialSpoofed *UsbSerialSpoofRecord `json:"usbSerialSpoofed,omitempty"`
	// GpuIdentitySpoofed records the GPU UUID/LUID + EDID-over-cable plan
	// applied by the display miniport filter. Nil when no GPU needed an
	// identity patch or the filter could not be installed.
	GpuIdentitySpoofed *GpuIdentitySpoofRecord `json:"gpuIdentitySpoofed,omitempty"`
}

// Engine applies and restores spoof profiles.
type Engine struct {
	StateDir string
	// SkipSmbiosDriver disables the optional kernel-driver SMBIOS patches
	// (registry-only mode). The driver is used by default on Windows; this
	// escape hatch exists for debugging and for hosts where an extra
	// boot-start service is unwanted.
	SkipSmbiosDriver bool
	backend          Backend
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
	if d := os.Getenv("MSFIRMWARE_STATE_DIR"); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".msfirmware"), nil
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
	data = unobfuscateState(data)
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
	return os.WriteFile(e.statePath(), obfuscateState(data), 0o600)
}

// obfuscateState XOR-masks the state JSON (same mask family as the driver
// plan) so a plain read of state.json shows no firmware values. Plain JSON
// (legacy files) decodes unchanged.
func obfuscateState(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ byte(0x5A+i*13)
	}
	return out
}

func unobfuscateState(data []byte) []byte {
	if len(data) > 0 && data[0] == '{' {
		return data // legacy plain JSON
	}
	if len(data) > 0 && data[0]^byte(0x5A) == '{' {
		return obfuscateState(data) // XOR is its own inverse
	}
	return data
}

// ApplyResult reports what an apply/restore did. Non-fatal problems (a key
// that does not exist on this Windows version, a volume that cannot be
// opened, ...) are collected in Warnings instead of aborting the whole run,
// so one unsupported target can never make the command "fail with errors".
type ApplyResult struct {
	Changes  []Change `json:"changes"`
	Warnings []string `json:"warnings,omitempty"`
}

// DryRun reports exactly what Apply would change on this system — including
// the current values — without writing anything or touching the state file.
func (e *Engine) DryRun(realReport *model.Report, p *Profile) (*ApplyResult, error) {
	if p == nil || !p.Enabled {
		return nil, fmt.Errorf("profile is nil or disabled")
	}
	spoofed := Apply(realReport, p)
	changes, warnings := e.backend.DryRun(spoofed)
	// The Enum planner runs read-only (write=false, nil state): same plan as
	// apply, current values reported, nothing recorded.
	if ep, ok := e.backend.(enumPlanner); ok {
		enumChangesList, enumWarnings := ep.planEnum(realReport, spoofed, nil, false)
		changes = append(changes, enumChangesList...)
		warnings = append(warnings, enumWarnings...)
	}
	// The SMBIOS driver planner runs read-only (write=false, nil state): the
	// table comes from the firmware-table API, nothing is installed or written.
	if sp, ok := e.backend.(smbiosPlanner); ok && !e.SkipSmbiosDriver {
		smbiosChangesList, smbiosWarnings := sp.planSmbios(realReport, spoofed, nil, false)
		changes = append(changes, smbiosChangesList...)
		warnings = append(warnings, smbiosWarnings...)
	}
	// Env changes go through a throwaway state: DryRun must not record.
	envChanges := spoofEnv(spoofed, &State{EnvVars: map[string]string{}})
	changes = append(changes, envChanges...)
	return &ApplyResult{Changes: changes, Warnings: warnings}, nil
}

// Apply spoofes the system according to the profile.
// realReport is the detected hardware; the merged result is stored in state.
func (e *Engine) Apply(realReport *model.Report, p *Profile) (*ApplyResult, error) {
	if p == nil || !p.Enabled {
		return nil, fmt.Errorf("profile is nil or disabled")
	}
	result := &ApplyResult{}

	// Restore any previous spoof first so backups stay accurate. Failures
	// here are warnings, not fatal: a broken previous state must not wedge
	// the next apply.
	if prev, err := e.Restore(); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("restore previous: %v", err))
	} else if prev != nil {
		result.Warnings = append(result.Warnings, prev.Warnings...)
	}

	spoofed := Apply(realReport, p)
	st := &State{
		AppliedAt:     time.Now().UTC(),
		ProfileName:   p.Name,
		Profile:       p,
		Report:        spoofed,
		Backups:       map[string]string{},
		EnvVars:       map[string]string{},
		VolumeBackups: map[string]string{},
	}

	// 1. Registry / config backend changes (includes Vanguard targets and
	// volume serial patches; partial failures become warnings).
	changes, warnings, err := e.backend.Apply(spoofed, st)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("backend apply: %v", err))
	}
	result.Changes = append(result.Changes, changes...)
	result.Warnings = append(result.Warnings, warnings...)

	// 1b. PnP Enum FriendlyName rewrites (platforms with a persistent Enum
	// tree). The planner needs both reports: the real one verifies which
	// device each Enum key belongs to, the spoofed one supplies the name.
	if ep, ok := e.backend.(enumPlanner); ok {
		enumChangesList, enumWarnings := ep.planEnum(realReport, spoofed, st, true)
		result.Changes = append(result.Changes, enumChangesList...)
		result.Warnings = append(result.Warnings, enumWarnings...)
	}

	// 1c. SMBIOS table patches through the optional kernel driver: install
	// and start it on demand, persist the boot plan in the service key, and
	// patch the live tables so WMI/firmware-table/anti-cheat readers all see
	// the spoofed firmware identity. Backends without the driver (or hosts
	// where it cannot load) report a warning and keep registry-only spoofing.
	// ARM64 hosts get registry-only spoofing: the driver/hypervisor shim is x64-only.
	if runtime.GOARCH == "arm64" {
		result.Warnings = append(result.Warnings, "ARM64: registry-only spoof (x64 driver/hypervisor shim not loaded)")
	} else if sp, ok := e.backend.(smbiosPlanner); ok && !e.SkipSmbiosDriver {
		smbiosChangesList, smbiosWarnings := sp.planSmbios(realReport, spoofed, st, true)
		result.Changes = append(result.Changes, smbiosChangesList...)
		result.Warnings = append(result.Warnings, smbiosWarnings...)
	}

	// 2. Environment variables.
	envChanges := spoofEnv(spoofed, st)
	result.Changes = append(result.Changes, envChanges...)
	if err := e.backend.SetEnv(envChanges, st); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("set env: %v", err))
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
	changes, warnings, err := e.backend.Restore(st)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("backend restore: %v", err))
	}
	result.Changes = append(result.Changes, changes...)
	result.Warnings = append(result.Warnings, warnings...)
	envChanges := restoreEnv(st)
	result.Changes = append(result.Changes, envChanges...)
	if err := e.backend.SetEnv(envChanges, nil); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("restore env: %v", err))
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
	set("SPOOF_CPU_FAMILY", r.CPU.Family)
	set("SPOOF_CPU_PROCESSOR", r.CPU.Processor)
	set("SPOOF_CPU_REVISION", r.CPU.Revision)
	set("SPOOF_CPU_CODENAME", r.CPU.Codename)
	set("SPOOF_CPU_SOCKETS", fmt.Sprint(r.CPU.Sockets))
	set("SPOOF_CPU_CORES_PER_SOCKET", fmt.Sprint(r.CPU.CoresPerSocket))
	set("SPOOF_CPU_THREADS_PER_CORE", fmt.Sprint(r.CPU.ThreadsPerCore))
	set("SPOOF_CPU_BOOST_MHZ", fmt.Sprint(r.CPU.BoostClockMHz))
	set("SPOOF_CPU_L1_CACHE_KB", fmt.Sprint(r.CPU.L1CacheKB))
	set("SPOOF_CPU_L2_CACHE_KB", fmt.Sprint(r.CPU.L2CacheKB))
	set("SPOOF_CPU_L3_CACHE_KB", fmt.Sprint(r.CPU.L3CacheKB))
	set("SPOOF_CPU_CACHE_LINE_BYTES", fmt.Sprint(r.CPU.CacheLineBytes))
	set("SPOOF_CPU_VOLTAGE", fmt.Sprint(r.CPU.Voltage))
	set("SPOOF_CPU_PACKAGE_POWER_W", fmt.Sprint(r.CPU.PackagePowerW))
	set("SPOOF_CPU_TEMP_C", fmt.Sprint(r.CPU.TempC))
	set("SPOOF_CPU_SERIAL", r.CPU.Serial)
	set("SPOOF_CPU_LOT", r.CPU.Lot)
	set("SPOOF_CPU_MICROCODE", r.CPU.MicrocodeUpdate)
	set("SPOOF_CPU_VIRTUALIZATION", fmt.Sprint(r.CPU.Virtualization))
	set("SPOOF_CPU_FLAGS", strings.Join(r.CPU.Flags, ","))
	set("SPOOF_CPU_FEATURES", strings.Join(r.CPU.Features, ","))
	set("SPOOF_GPU_MODEL", r.GPU.Name)
	set("SPOOF_GPU_VENDOR", r.GPU.Vendor)
	set("SPOOF_GPU_MEMORY_MB", fmt.Sprint(r.GPU.MemoryMB))
	set("SPOOF_GPU_TDP_W", fmt.Sprint(r.GPU.TDPW))
	set("SPOOF_GPU_MEMORY_TYPE", r.GPU.MemoryType)
	set("SPOOF_GPU_ARCHITECTURE", r.GPU.Architecture)
	set("SPOOF_GPU_SHADER_UNITS", fmt.Sprint(r.GPU.ShaderUnits))
	set("SPOOF_GPU_SERIAL", r.GPU.Serial)
	set("SPOOF_GPU_BIOS_VERSION", r.GPU.BIOSVersion)
	set("SPOOF_GPU_PCIE_GEN", r.GPU.PCIeGen)
	set("SPOOF_GPU_PCIE_LINK_WIDTH", fmt.Sprint(r.GPU.PCIeLinkWidth))
	set("SPOOF_GPU_RESOLUTION", r.GPU.Resolution)
	set("SPOOF_GPU_MONITORS_CONNECTED", fmt.Sprint(r.GPU.MonitorsConnected))
	set("SPOOF_GPU_DRIVER_VERSION", r.GPU.DriverVersion)
	set("SPOOF_GPU_DRIVER_DATE", r.GPU.DriverDate)
	set("SPOOF_GPU_CORE_CLOCK_MHZ", fmt.Sprint(r.GPU.CoreClockMHz))
	set("SPOOF_GPU_MEMORY_CLOCK_MHZ", fmt.Sprint(r.GPU.MemoryClockMHz))
	set("SPOOF_GPU_BOOST_CLOCK_MHZ", fmt.Sprint(r.GPU.BoostClockMHz))
	set("SPOOF_GPU_TEMP_C", fmt.Sprint(r.GPU.TempC))
	set("SPOOF_GPU_FAN_PERCENT", fmt.Sprint(r.GPU.FanPercent))
	set("SPOOF_GPU_POWER_DRAW_W", fmt.Sprint(r.GPU.PowerDrawW))
	set("SPOOF_GPU_VENDOR_ID", r.GPU.VendorID)
	set("SPOOF_GPU_DEVICE_ID", r.GPU.DeviceID)
	set("SPOOF_GPU_SUBSYS_VENDOR_ID", r.GPU.SubSysVendorID)
	set("SPOOF_GPU_SUBSYS_DEVICE_ID", r.GPU.SubSysDeviceID)
	set("SPOOF_GPU_REVISION", r.GPU.Revision)
	set("SPOOF_PROFILE_NAME", r.Host.ProfileName)
	set("SPOOF_HOST_OS", r.Host.OS)
	set("SPOOF_HOST_PLATFORM", r.Host.Platform)
	set("SPOOF_HOST_HOSTNAME", r.Host.Hostname)
	set("SPOOF_HOST_ARCH", r.Host.Arch)
	set("SPOOF_HOST_SOURCE", r.Host.Source)
	set("SPOOF_TPM_PRESENT", fmt.Sprint(r.TPM.Present))
	set("SPOOF_TPM_SPEC_VERSION", r.TPM.SpecVersion)
	set("SPOOF_TPM_MANUFACTURER", r.TPM.Manufacturer)
	set("SPOOF_TPM_MANUFACTURER_ID", r.TPM.ManufacturerID)
	set("SPOOF_TPM_PRESENCE_LATENCY", r.TPM.PresenceLatency)
	set("SPOOF_TPM_FIRMWARE_VERSION", r.TPM.FirmwareVersion)
	set("SPOOF_TPM_ENABLED", fmt.Sprint(r.TPM.Enabled))
	set("SPOOF_TPM_ACTIVATED", fmt.Sprint(r.TPM.Activated))
	set("SPOOF_TPM_OWNED", fmt.Sprint(r.TPM.Owned))
	set("SPOOF_PCIE_VERSION", r.PCIe.Version)
	for i, dev := range r.PCIe.Devices {
		prefix := fmt.Sprintf("SPOOF_PCIE_DEVICE_%d_", i)
		set(prefix+"VENDOR_ID", dev.VendorID)
		set(prefix+"DEVICE_ID", dev.DeviceID)
		set(prefix+"SUBSYSTEM_ID", dev.SubsystemID)
		set(prefix+"REVISION", dev.Revision)
		set(prefix+"CLASS", dev.Class)
		set(prefix+"NAME", dev.Name)
		set(prefix+"SLOT", dev.Slot)
		set(prefix+"LANE_WIDTH", fmt.Sprint(dev.LaneWidth))
		set(prefix+"LINK_GEN", dev.LinkGen)
		set(prefix+"DRIVER", dev.Driver)
		set(prefix+"IRQ", fmt.Sprint(dev.IRQ))
	}
	for i, v := range r.Storage.Volumes {
		prefix := fmt.Sprintf("SPOOF_VOLUME_%d_", i)
		set(prefix+"DRIVE", v.Drive)
		set(prefix+"FILE_SYSTEM", v.FileSystem)
		set(prefix+"CAPACITY_GB", fmt.Sprint(v.CapacityGB))
		set(prefix+"FREE_GB", fmt.Sprint(v.FreeGB))
		set(prefix+"LABEL", v.Label)
		set(prefix+"SERIAL", v.Serial)
	}
	set("SPOOF_RAM_GB", fmt.Sprint(r.RAM.TotalGB))
	set("SPOOF_RAM_TYPE", r.RAM.Type)
	set("SPOOF_RAM_SPEED_MHZ", fmt.Sprint(r.RAM.SpeedMHz))
	set("SPOOF_RAM_ECC", fmt.Sprint(r.RAM.ECC))
	set("SPOOF_RAM_FORM_FACTOR", r.RAM.FormFactor)
	set("SPOOF_RAM_VOLTAGE", fmt.Sprint(r.RAM.Voltage))
	set("SPOOF_RAM_TEMP_C", fmt.Sprint(r.RAM.TempC))
	set("SPOOF_RAM_MAX_CAPACITY_GB", fmt.Sprint(r.RAM.MaxCapacityGB))
	set("SPOOF_RAM_SLOTS_USED", fmt.Sprint(r.RAM.SlotsUsed))
	set("SPOOF_RAM_SOCKET", r.RAM.SocketDesignation)
	set("SPOOF_RAM_MANUFACTURER", r.RAM.Manufacturer)
	for i, m := range r.RAM.Modules {
		prefix := fmt.Sprintf("SPOOF_RAM_MODULE_%d_", i)
		set(prefix+"DEVICE_LOCATOR", m.DeviceLocator)
		set(prefix+"BANK_LABEL", m.BankLabel)
		set(prefix+"MANUFACTURER", m.Manufacturer)
		set(prefix+"PART_NUMBER", m.PartNumber)
		set(prefix+"SERIAL_NUMBER", m.SerialNumber)
	}
	if r.NPU.Present {
		set("SPOOF_NPU_MODEL", r.NPU.Name)
		set("SPOOF_NPU_TOPS", fmt.Sprint(r.NPU.TOPS))
		set("SPOOF_NPU_VENDOR", r.NPU.Vendor)
		set("SPOOF_NPU_DEVICE_ID", r.NPU.DeviceID)
		set("SPOOF_NPU_CLOCK_MHZ", fmt.Sprint(r.NPU.ClockMHz))
		set("SPOOF_NPU_MEMORY_MB", fmt.Sprint(r.NPU.MemoryMB))
		set("SPOOF_NPU_DRIVER_VERSION", r.NPU.DriverVersion)
		set("SPOOF_NPU_TDP_W", fmt.Sprint(r.NPU.TDPW))
		set("SPOOF_NPU_TEMP_C", fmt.Sprint(r.NPU.TempC))
		set("SPOOF_NPU_ARCHITECTURE", r.NPU.Architecture)
	}
	set("SPOOF_MOTHERBOARD", r.Motherboard.Manufacturer+" "+r.Motherboard.Model)
	set("SPOOF_MOTHERBOARD_SERIAL", r.Motherboard.Serial)
	set("SPOOF_MOTHERBOARD_VERSION", r.Motherboard.Version)
	set("SPOOF_MOTHERBOARD_UUID", r.Motherboard.UUID)
	set("SPOOF_MOTHERBOARD_CHASSIS_TYPE", r.Motherboard.ChassisType)
	set("SPOOF_MOTHERBOARD_ASSET_TAG", r.Motherboard.AssetTag)
	set("SPOOF_BIOS_VENDOR", r.BIOS.Vendor)
	set("SPOOF_BIOS_VERSION", r.BIOS.Version)
	set("SPOOF_BIOS_DATE", r.BIOS.Date)
	set("SPOOF_BIOS_NAME", r.BIOS.Name)
	set("SPOOF_BIOS_SERIAL", r.BIOS.Serial)
	set("SPOOF_BIOS_SMBIOS_VERSION", r.BIOS.SMBIOSVersion)
	set("SPOOF_BIOS_FIRMWARE_TYPE", r.BIOS.FirmwareType)
	set("SPOOF_BIOS_SECURE_BOOT", fmt.Sprint(r.BIOS.SecureBoot))
	set("SPOOF_BIOS_ACPI_VENDOR", r.BIOS.ACPIVendor)
	set("SPOOF_BIOS_APIC_VERSION", r.BIOS.APICVersion)
	set("SPOOF_MOTHERBOARD_FEATURES", strings.Join(r.Motherboard.Features, ","))
	set("SPOOF_BIOS_FEATURES", strings.Join(r.BIOS.Features, ","))
	if r.TPM.Present {
		set("SPOOF_TPM_SPEC", r.TPM.SpecVersion)
		set("SPOOF_TPM_MANUFACTURER", r.TPM.Manufacturer)
	}
	set("SPOOF_COMPUTER_NAME", r.Identifiers.ComputerName)
	set("SPOOF_MACHINE_GUID", r.Identifiers.MachineGUID)
	set("SPOOF_SYSTEM_UUID", r.Identifiers.ComputerSystemUUID)
	set("SPOOF_SYSTEM_SKU", r.Identifiers.ComputerSystemSKU)
	set("SPOOF_BIOS_LICENSE", r.Identifiers.BIOSLicense)
	set("SPOOF_PRODUCT_ID", r.Identifiers.ProductID)
	set("SPOOF_OS_BUILD", r.Identifiers.OSBuild)
	set("SPOOF_INSTALLATION_DATE", r.Identifiers.InstallationDate)
	set("SPOOF_BOOT_FROM", r.Identifiers.BootFrom)
	set("SPOOF_WINDOWS_PRODUCT_ID", r.Identifiers.WindowsProductID)
	set("SPOOF_WINDOWS_PRODUCT_ID2", r.Identifiers.WindowsProductID2)
	set("SPOOF_DOMAIN", r.Identifiers.Domain)
	set("SPOOF_WORKGROUP", r.Identifiers.Workgroup)
	set("SPOOF_COMPUTER_NAME", r.Identifiers.ComputerName)
	set("SPOOF_PRIMARY_DNS", r.Identifiers.PrimaryDNS)
	set("SPOOF_SYSTEM_UUID", r.Identifiers.ComputerSystemUUID)
	set("SPOOF_WINDOWS_PRODUCT_ID", r.Identifiers.WindowsProductID)
	set("SPOOF_DISK_MODEL", firstDriveModel(r.Storage.Drives))
	set("SPOOF_DISK_SERIAL", firstDriveSerial(r.Storage.Drives))
	for i, d := range r.Storage.Drives {
		prefix := fmt.Sprintf("SPOOF_DISK_%d_", i)
		set(prefix+"NAME", d.Name)
		set(prefix+"MODEL", d.Model)
		set(prefix+"SERIAL", d.Serial)
		set(prefix+"FIRMWARE", d.Firmware)
		set(prefix+"INTERFACE", d.Interface)
		set(prefix+"MEDIA_TYPE", d.MediaType)
		set(prefix+"RPM", fmt.Sprint(d.RPM))
		set(prefix+"CAPACITY_GB", fmt.Sprint(d.CapacityGB))
		set(prefix+"PARTITIONS", fmt.Sprint(d.Partitions))
		set(prefix+"FIRMWARE_DATE", d.FirmwareDate)
		set(prefix+"TEMP_C", fmt.Sprint(d.TempC))
		set(prefix+"POWER_DRAW_W", fmt.Sprint(d.PowerDrawW))
		set(prefix+"HEALTH", d.Health)
		set(prefix+"WEAR_PERCENT", fmt.Sprint(d.WearPercent))
		set(prefix+"POWER_ON_HOURS", fmt.Sprint(d.PowerOnHours))
		set(prefix+"DATA_WRITTEN_TB", fmt.Sprint(d.DataWrittenTB))
		set(prefix+"DATA_READ_TB", fmt.Sprint(d.DataReadTB))
		set(prefix+"REALLOCATED_SECTORS", fmt.Sprint(d.ReallocatedSectors))
		set(prefix+"PENDING_SECTORS", fmt.Sprint(d.PendingSectors))
		set(prefix+"CORRECTION_UNCORRECTABLE", fmt.Sprint(d.CorrectionUncorrectable))
		set(prefix+"COMMAND_TIMEOUTS", fmt.Sprint(d.CommandTimeouts))
		set(prefix+"SMART_ENABLED", fmt.Sprint(d.SmartEnabled))
		set(prefix+"ENCRYPTION_CAPABLE", fmt.Sprint(d.EncryptionCapable))
		set(prefix+"IS_EXTERNAL", fmt.Sprint(d.IsExternal))
	}
	for _, v := range r.Storage.Volumes {
		if v.Serial != "" {
			set("SPOOF_VOLUME_"+strings.TrimSuffix(v.Drive, ":"), v.Serial)
		}
	}
	set("SPOOF_PSU_MODEL", r.Power.PSUModel)
	set("SPOOF_PSU_WATTS", fmt.Sprint(r.Power.PSUWattage))
	set("SPOOF_PSU_VENDOR", r.Power.PSUVendor)
	set("SPOOF_PSU_EFFICIENCY", r.Power.PSUEfficiency)
	set("SPOOF_PSU_SERIAL", r.Power.PSUSerial)
	set("SPOOF_PSU_FANLESS", fmt.Sprint(r.Power.PSUFanless))
	set("SPOOF_SYSTEM_POWER_W", fmt.Sprint(r.Power.SystemPowerW))
	set("SPOOF_RAIL_12V", fmt.Sprint(r.Power.Rail12V))
	set("SPOOF_RAIL_5V", fmt.Sprint(r.Power.Rail5V))
	set("SPOOF_RAIL_3_3V", fmt.Sprint(r.Power.Rail3_3V))
	set("SPOOF_BATTERY_PRESENT", fmt.Sprint(r.Power.BatteryPresent))
	set("SPOOF_HEALTH_OVERALL", r.Health.Overall)
	set("SPOOF_HEALTH_UPTIME_HOURS", fmt.Sprint(r.Health.UptimeHours))
	set("SPOOF_HEALTH_BOOT_COUNT", fmt.Sprint(r.Health.BootCount))
	set("SPOOF_HEALTH_CRITICAL_ERRORS", fmt.Sprint(r.Health.CriticalErrors))
	for i, a := range r.Network.Adapters {
		prefix := "SPOOF_NET_" + fmt.Sprint(i)
		set(prefix+"_NAME", a.Name)
		set(prefix+"_MAC", a.MAC)
		set(prefix+"_TYPE", a.AdapterType)
		set(prefix+"_MANUFACTURER", a.Manufacturer)
		set(prefix+"_GUID", a.GUID)
		set(prefix+"_PERMANENT_MAC", a.PermanentMAC)
		set(prefix+"_LINK_SPEED_MBPS", fmt.Sprint(a.LinkSpeedMbps))
		set(prefix+"_STATUS", a.Status)
		set(prefix+"_FIRMWARE_VERSION", a.FirmwareVersion)
		set(prefix+"_DRIVER_VERSION", a.DriverVersion)
		set(prefix+"_WIFI_STANDARD", a.WiFiStandard)
		set(prefix+"_FREQUENCY_BANDS", strings.Join(a.FrequencyBands, ","))
		set(prefix+"_CHANNELS", fmt.Sprint(a.Channels))
		set(prefix+"_BLUETOOTH_VERSION", a.BluetoothVersion)
		set(prefix+"_SERIAL", a.Serial)
	}
	for i, u := range r.USB {
		prefix := fmt.Sprintf("SPOOF_USB_%d_", i)
		set(prefix+"NAME", u.Name)
		set(prefix+"VENDOR_ID", u.VendorID)
		set(prefix+"PRODUCT_ID", u.ProductID)
		set(prefix+"REVISION", u.Revision)
		set(prefix+"SPEED", u.Speed)
		set(prefix+"SERIAL", u.Serial)
		set(prefix+"PORT", u.Port)
		set(prefix+"CLASS", u.Class)
		set(prefix+"IS_HUB", fmt.Sprint(u.IsHub))
		set(prefix+"POWER_DRAWM_A", fmt.Sprint(u.PowerDrawmA))
	}
	peripherals := append(append(append([]model.Peripheral{}, r.Peripherals.Keyboards...), r.Peripherals.Mice...), r.Peripherals.Other...)
	for i, p := range peripherals {
		prefix := fmt.Sprintf("SPOOF_PERIPHERAL_%d_", i)
		set(prefix+"NAME", p.Name)
		set(prefix+"MANUFACTURER", p.Manufacturer)
		set(prefix+"DEVICE_ID", p.DeviceID)
		set(prefix+"SERIAL", p.Serial)
		set(prefix+"FIRMWARE_VERSION", p.FirmwareVersion)
		set(prefix+"WIRELESS", fmt.Sprint(p.Wireless))
		set(prefix+"BATTERY_LEVEL", fmt.Sprint(p.BatteryLevel))
	}
	for i, w := range r.Webcams {
		prefix := fmt.Sprintf("SPOOF_WEBCAM_%d_", i)
		set(prefix+"NAME", w.Name)
		set(prefix+"MANUFACTURER", w.Manufacturer)
		set(prefix+"RESOLUTION", w.Resolution)
		set(prefix+"MAX_FPS", fmt.Sprint(w.MaxFPS))
		set(prefix+"MICROPHONE", fmt.Sprint(w.Microphone))
		set(prefix+"IR", fmt.Sprint(w.IR))
		set(prefix+"DRIVER_VERSION", w.DriverVersion)
		set(prefix+"SERIAL", w.Serial)
	}
	for i, d := range r.Displays {
		prefix := fmt.Sprintf("SPOOF_DISPLAY_%d_", i)
		set(prefix+"NAME", d.Name)
		set(prefix+"MANUFACTURER", d.Manufacturer)
		set(prefix+"PRODUCT_CODE", d.ProductCode)
		set(prefix+"SERIAL", d.Serial)
		set(prefix+"RESOLUTION", d.Resolution)
		set(prefix+"REFRESH_HZ", fmt.Sprint(d.RefreshHz))
		set(prefix+"DIAGONAL_INCHES", fmt.Sprint(d.DiagonalInches))
		set(prefix+"PANEL_TYPE", d.PanelType)
		set(prefix+"CONNECTED_TO", d.ConnectedTo)
		set(prefix+"HDR", fmt.Sprint(d.HDR))
	}
	for i, c := range r.Storage.Controllers {
		prefix := fmt.Sprintf("SPOOF_CONTROLLER_%d_", i)
		set(prefix+"NAME", c.Name)
		set(prefix+"DRIVER", c.Driver)
		set(prefix+"TYPE", c.Type)
		set(prefix+"FIRMWARE", c.Firmware)
	}
	sensorGroups := []struct {
		key  string
		list []model.Reading
	}{
		{"TEMP", r.Sensors.Temperatures},
		{"VOLT", r.Sensors.Voltages},
		{"POWER", r.Sensors.PowerDraws},
		{"CLOCK", r.Sensors.ClockSpeeds},
		{"FAN", r.Sensors.FanSpeeds},
	}
	for _, g := range sensorGroups {
		for i, rd := range g.list {
			prefix := fmt.Sprintf("SPOOF_SENSOR_%s_%d_", g.key, i)
			set(prefix+"NAME", rd.Name)
			set(prefix+"VALUE", fmt.Sprint(rd.Value))
			set(prefix+"UNIT", rd.Unit)
			set(prefix+"HIGH", fmt.Sprint(rd.High))
			set(prefix+"CRITICAL", fmt.Sprint(rd.Critical))
		}
	}
	for i, h := range r.Health.Components {
		prefix := fmt.Sprintf("SPOOF_HEALTH_COMPONENT_%d_", i)
		set(prefix+"COMPONENT", h.Component)
		set(prefix+"STATUS", h.Status)
		set(prefix+"HEALTH_PERCENT", fmt.Sprint(h.HealthPercent))
		set(prefix+"EST_LIFESPAN_DAYS", fmt.Sprint(h.EstLifespanDays))
		set(prefix+"POWER_ON_HOURS", fmt.Sprint(h.PowerOnHours))
		set(prefix+"ERROR_COUNT", fmt.Sprint(h.ErrorCount))
		set(prefix+"NOTES", h.Notes)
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

// Device-class GUIDs used by the Windows backend. Defined here (rather than
// in the windows-only file) so the pure change logic can reference them.
const (
	classNetGUID     = `{4d36e972-e325-11ce-bfc1-08002be10318}`
	classDisplayGUID = `{4d36e968-e325-11ce-bfc1-08002be10318}`
	classDiskGUID    = `{4d36e967-e325-11ce-bfc1-08002be10318}`
	classMonitorGUID = `{4d36e96e-e325-11ce-bfc1-08002be10318}`
	classUSBGUID     = `{88bae032-5a81-49f0-bc3d-a4ff138216d6}` // USBDevice class (peripheral devices)
	classHIDGUID     = `{745a17a0-74d3-11d0-b6fe-00a0c90f57da}`
	classImageGUID   = `{6bdd1fc6-810f-11d0-bec7-08002be20925}`
)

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
	if r.CPU.Serial != "" {
		add("registry", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorId`, "", r.CPU.Serial)
	}
	if rev, err := strconv.ParseUint(strings.TrimSpace(r.CPU.Revision), 16, 32); err == nil && r.CPU.Revision != "" {
		changes = append(changes, Change{Target: "registry", Key: `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\Revision`, Type: "DWORD", New: fmt.Sprint(rev)})
	}
	var family, modelNum, stepping int
	if _, err := fmt.Sscanf(strings.TrimSpace(r.CPU.Processor), "%*s Family %d Model %d Stepping %d", &family, &modelNum, &stepping); err == nil {
		changes = append(changes, Change{Target: "registry", Key: `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorLevel`, Type: "DWORD", New: fmt.Sprint(family)})
		changes = append(changes, Change{Target: "registry", Key: `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\SteppingID`, Type: "DWORD", New: fmt.Sprint(stepping)})
	}
	if r.CPU.BaseClockMHz > 0 {
		// Declared DWORD explicitly: the write heuristic also produces a DWORD
		// for ~MHz, but verify compares types, so the builder must state it.
		changes = append(changes, Change{
			Target: "registry",
			Key:    `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\~MHz`,
			Type:   "DWORD",
			New:    fmt.Sprint(int(r.CPU.BaseClockMHz)),
		})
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
	if r.Identifiers.Domain != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName\Domain`, "", r.Identifiers.Domain)
	} else if r.Identifiers.Workgroup != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName\Domain`, "", r.Identifiers.Workgroup)
	}
	add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName\ComputerName`, "", r.Identifiers.ComputerName)
	if r.Identifiers.Domain != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName\Domain`, "", r.Identifiers.Domain)
	} else if r.Identifiers.Workgroup != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName\Domain`, "", r.Identifiers.Workgroup)
	}
	add("registry", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName`, "", productName(r))

	// Network adapters (matched by real name at apply time; keys are templates)
	for i, a := range r.Network.Adapters {
		idx := fmt.Sprint(i)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\DriverDesc`, "", a.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\FriendlyName`, "", a.Name)
		if a.MAC != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\NetworkAddress`, "", strings.ReplaceAll(a.MAC, "-", ""))
		}
		if a.PermanentMAC != "" {
			// NDIS permanent-address keyword: some miniports honor it for
			// OID_GEN_PERMANENT_ADDRESS / WMI PermanentAddress; paired with
			// NetworkAddress so current and burned-in MACs agree.
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\PermanentAddress`, "", strings.ReplaceAll(a.PermanentMAC, "-", ""))
		}
		if a.Manufacturer != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\ProviderName`, "", a.Manufacturer)
		}
		if a.DriverVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\DriverVersion`, "", a.DriverVersion)
		}
		if a.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\SerialNumber`, "", a.Serial)
		}
		if a.FirmwareVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\FirmwareVersion`, "", a.FirmwareVersion)
		}
		if a.WiFiStandard != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\WiFiStandard`, "", a.WiFiStandard)
		}
		if a.AdapterType != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\AdapterType`, "", a.AdapterType)
		}
		if a.BluetoothVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\BluetoothVersion`, "", a.BluetoothVersion)
		}
		if a.LinkSpeedMbps > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\LinkSpeedMbps`, "", fmt.Sprint(a.LinkSpeedMbps))
		}
		if a.Status != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\Status`, "", a.Status)
		}
		if a.Channels > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\Channels`, "", fmt.Sprint(a.Channels))
		}
		if a.FrequencyBands != nil {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\FrequencyBands`, "", strings.Join(a.FrequencyBands, ","))
		}
		if a.GUID != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\InterfaceGUID`, "", a.GUID)
		}
		if a.PermanentMAC != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\PermanentMAC`, "", a.PermanentMAC)
		}
		if a.AdapterType != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\AdapterType`, "", a.AdapterType)
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classNetGUID+`\`+idx+`\Name`, "", a.Name)
	}
	// Bluetooth class: separate instance keys from the NDIS network class.
	btIdx := 0
	for _, a := range r.Network.Adapters {
		if !strings.EqualFold(strings.TrimSpace(a.AdapterType), "Bluetooth") {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\DriverDesc`, "", a.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\FriendlyName`, "", a.Name)
		if a.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\SerialNumber`, "", a.Serial)
		}
		if a.DriverVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\DriverVersion`, "", a.DriverVersion)
		}
		if a.Manufacturer != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\ProviderName`, "", a.Manufacturer)
		}
		if a.FirmwareVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\FirmwareVersion`, "", a.FirmwareVersion)
		}
		if a.BluetoothVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\BluetoothVersion`, "", a.BluetoothVersion)
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\Name`, "", a.Name)
		if a.MAC != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\MAC`, "", a.MAC)
		}
		if a.PermanentMAC != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\PermanentMAC`, "", a.PermanentMAC)
		}
		if a.GUID != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(btIdx)+`\InterfaceGUID`, "", a.GUID)
		}
		btIdx++
	}
	// Display adapters
	add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\DriverDesc`, "", r.GPU.Name)
	add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\FriendlyName`, "", r.GPU.Name)
	// ProviderName / DriverVersion / DriverDate leak the real driver vendor
	// and version even when DriverDesc is renamed.
	if r.GPU.Vendor != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\ProviderName`, "", r.GPU.Vendor)
	}
	if r.GPU.DriverVersion != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\DriverVersion`, "", r.GPU.DriverVersion)
	}
	if r.GPU.DriverDate != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\DriverDate`, "", r.GPU.DriverDate)
	}
	if r.GPU.Serial != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\SerialNumber`, "", r.GPU.Serial)
	}
	if r.GPU.BIOSVersion != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\BIOSVersion`, "", r.GPU.BIOSVersion)
	}
	if r.GPU.MemoryType != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\MemoryType`, "", r.GPU.MemoryType)
	}
	if r.GPU.MemoryMB > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\MemoryMB`, "", fmt.Sprint(r.GPU.MemoryMB))
	}
	if r.GPU.PCIeGen != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\PCIeGen`, "", r.GPU.PCIeGen)
	}
	if r.GPU.PCIeLinkWidth > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\PCIeLinkWidth`, "", fmt.Sprint(r.GPU.PCIeLinkWidth))
	}
	if r.GPU.Resolution != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\Resolution`, "", r.GPU.Resolution)
	}
	if r.GPU.MonitorsConnected > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\MonitorsConnected`, "", fmt.Sprint(r.GPU.MonitorsConnected))
	}
	if r.GPU.CoreClockMHz > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\CoreClockMHz`, "", fmt.Sprint(r.GPU.CoreClockMHz))
	}
	if r.GPU.TDPW > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\TDPW`, "", fmt.Sprint(r.GPU.TDPW))
	}
	if r.GPU.TempC > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\TempC`, "", fmt.Sprint(r.GPU.TempC))
	}
	if r.GPU.FanPercent > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\FanPercent`, "", fmt.Sprint(r.GPU.FanPercent))
	}
	if r.GPU.MemoryClockMHz > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\MemoryClockMHz`, "", fmt.Sprint(r.GPU.MemoryClockMHz))
	}
	if r.GPU.BoostClockMHz > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\BoostClockMHz`, "", fmt.Sprint(r.GPU.BoostClockMHz))
	}
	if r.GPU.PowerDrawW > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\PowerDrawW`, "", fmt.Sprint(r.GPU.PowerDrawW))
	}
	if r.GPU.VendorID != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\VendorID`, "", r.GPU.VendorID)
	}
	if r.GPU.DeviceID != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\DeviceID`, "", r.GPU.DeviceID)
	}
	if r.GPU.SubSysVendorID != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\SubSysVendorID`, "", r.GPU.SubSysVendorID)
	}
	if r.GPU.SubSysDeviceID != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\SubSysDeviceID`, "", r.GPU.SubSysDeviceID)
	}
	if r.GPU.Revision != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\Revision`, "", r.GPU.Revision)
	}
	if r.GPU.Name != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\Name`, "", r.GPU.Name)
	}
	if r.GPU.Architecture != "" {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\Architecture`, "", r.GPU.Architecture)
	}
	if r.GPU.ShaderUnits > 0 {
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDisplayGUID+`\0\ShaderUnits`, "", fmt.Sprint(r.GPU.ShaderUnits))
	}

	// Monitors (class keys are per-instance; matched by position at apply time)
	for i, d := range r.Displays {
		if d.Name == "" {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\DriverDesc`, "", d.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\FriendlyName`, "", d.Name)
		if d.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\SerialNumber`, "", d.Serial)
		}
		if d.Manufacturer != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\ProviderName`, "", d.Manufacturer)
		}
		if d.Resolution != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\Resolution`, "", d.Resolution)
		}
		if d.PanelType != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\PanelType`, "", d.PanelType)
		}
		if d.RefreshHz > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\RefreshHz`, "", fmt.Sprint(d.RefreshHz))
		}
		if d.DiagonalInches > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\DiagonalInches`, "", fmt.Sprint(d.DiagonalInches))
		}
		if d.HDR {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\HDR`, "", "true")
		}
		if d.ConnectedTo != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\ConnectedTo`, "", d.ConnectedTo)
		}
		if d.ProductCode != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\ProductCode`, "", d.ProductCode)
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classMonitorGUID+`\`+fmt.Sprint(i)+`\Name`, "", d.Name)
	}

	// USB devices and HID peripherals
	for i, u := range r.USB {
		if u.Name == "" {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\DriverDesc`, "", u.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\FriendlyName`, "", u.Name)
		if u.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\SerialNumber`, "", u.Serial)
		}
		if u.Revision != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\Revision`, "", u.Revision)
		}
		if u.Speed != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\Speed`, "", u.Speed)
		}
		if u.Class != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\Class`, "", u.Class)
		}
		if u.Port != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\Port`, "", u.Port)
		}
		if u.IsHub {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\IsHub`, "", "true")
		}
		if u.PowerDrawmA > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\PowerDrawmA`, "", fmt.Sprint(u.PowerDrawmA))
		}
		if u.VendorID != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\VendorID`, "", u.VendorID)
		}
		if u.ProductID != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\ProductID`, "", u.ProductID)
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classUSBGUID+`\`+fmt.Sprint(i)+`\Name`, "", u.Name)
	}
	peripherals := append(append([]model.Peripheral{}, r.Peripherals.Keyboards...), r.Peripherals.Mice...)
	peripherals = append(peripherals, r.Peripherals.Other...)
	for i, p := range peripherals {
		if p.Name == "" {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\DriverDesc`, "", p.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\FriendlyName`, "", p.Name)
		if p.Manufacturer != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\ProviderName`, "", p.Manufacturer)
		}
		if p.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\SerialNumber`, "", p.Serial)
		}
		if p.FirmwareVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\FirmwareVersion`, "", p.FirmwareVersion)
		}
		if p.Wireless {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\Wireless`, "", "true")
		}
		if p.DeviceID != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\DeviceID`, "", p.DeviceID)
		}
		if p.BatteryLevel > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\BatteryLevel`, "", fmt.Sprint(p.BatteryLevel))
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classHIDGUID+`\`+fmt.Sprint(i)+`\Name`, "", p.Name)
	}

	// Webcams / imaging devices
	for i, c := range r.Webcams {
		if c.Name == "" {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\DriverDesc`, "", c.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\FriendlyName`, "", c.Name)
		if c.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\SerialNumber`, "", c.Serial)
		}
		if c.Manufacturer != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\ProviderName`, "", c.Manufacturer)
		}
		if c.DriverVersion != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\DriverVersion`, "", c.DriverVersion)
		}
		if c.Resolution != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\Resolution`, "", c.Resolution)
		}
		if c.MaxFPS > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\MaxFPS`, "", fmt.Sprint(c.MaxFPS))
		}
		if c.Microphone {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\Microphone`, "", "true")
		}
		if c.IR {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\IR`, "", "true")
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classImageGUID+`\`+fmt.Sprint(i)+`\Name`, "", c.Name)
	}

	// Storage controllers (SCSI adapter class keys are positional).
	for i, c := range r.Storage.Controllers {
		if c.Name == "" {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\DriverDesc`, "", c.Name)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\FriendlyName`, "", c.Name)
		if c.Firmware != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\FirmwareVersion`, "", c.Firmware)
		}
		if c.Driver != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\DriverVersion`, "", c.Driver)
		}
		if c.Type != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\Type`, "", c.Type)
		}
		if c.Driver != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\ProviderName`, "", c.Driver)
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\Name`, "", c.Name)
		if c.Firmware != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}\`+fmt.Sprint(i)+`\Firmware`, "", c.Firmware)
		}
	}

	// Disk drives — every physical disk, not only disk 0
	for i, d := range r.Storage.Drives {
		if d.Model == "" {
			continue
		}
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\DriverDesc`, "", d.Model)
		add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\FriendlyName`, "", d.Model)
		if d.Serial != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\SerialNumber`, "", d.Serial)
		}
		if d.Firmware != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\FirmwareVersion`, "", d.Firmware)
		}
		if d.FirmwareDate != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\FirmwareDate`, "", d.FirmwareDate)
		}
		if d.MediaType != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\MediaType`, "", d.MediaType)
		}
		if d.Interface != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\Interface`, "", d.Interface)
		}
		if d.RPM > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\RPM`, "", fmt.Sprint(d.RPM))
		}
		if d.CapacityGB > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\CapacityGB`, "", fmt.Sprint(d.CapacityGB))
		}
		if d.Health != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\Health`, "", d.Health)
		}
		if d.WearPercent > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\WearPercent`, "", fmt.Sprint(d.WearPercent))
		}
		if d.TempC > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\TempC`, "", fmt.Sprint(d.TempC))
		}
		if d.PowerOnHours > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\PowerOnHours`, "", fmt.Sprint(d.PowerOnHours))
		}
		if d.DataWrittenTB > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\DataWrittenTB`, "", fmt.Sprint(d.DataWrittenTB))
		}
		if d.DataReadTB > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\DataReadTB`, "", fmt.Sprint(d.DataReadTB))
		}
		if d.SmartEnabled {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\SmartEnabled`, "", "true")
		}
		if d.EncryptionCapable {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\EncryptionCapable`, "", "true")
		}
		if d.IsExternal {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\IsExternal`, "", "true")
		}
		if d.ReallocatedSectors > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\ReallocatedSectors`, "", fmt.Sprint(d.ReallocatedSectors))
		}
		if d.PendingSectors > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\PendingSectors`, "", fmt.Sprint(d.PendingSectors))
		}
		if d.CorrectionUncorrectable > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\CorrectionUncorrectable`, "", fmt.Sprint(d.CorrectionUncorrectable))
		}
		if d.CommandTimeouts > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\CommandTimeouts`, "", fmt.Sprint(d.CommandTimeouts))
		}
		if d.Partitions > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\Partitions`, "", fmt.Sprint(d.Partitions))
		}
		if d.PowerDrawW > 0 {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\PowerDrawW`, "", fmt.Sprint(d.PowerDrawW))
		}
		if d.Name != "" {
			add("registry", `HKLM\SYSTEM\CurrentControlSet\Control\Class\`+classDiskGUID+`\`+fmt.Sprint(i)+`\Name`, "", d.Name)
		}
	}

	// Vanguard / kernel-anti-cheat fingerprint targets.
	changes = append(changes, VanguardRegistryChanges(r)...)

	// Remaining persistent fingerprint surfaces (TCP/IP host identity, DHCPv6
	// DUID, SQM, Windows Update IDs, hardware profile GUID, per-adapter
	// network identity).
	changes = append(changes, FingerprintRegistryChanges(r)...)

	sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
	return changes
}

// sortedEnvKeys returns env var names in deterministic order. Shared by the
// per-platform verify implementations.
func sortedEnvKeys(vars map[string]string) []string {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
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
