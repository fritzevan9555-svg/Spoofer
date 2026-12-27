// Package spoof contains the spoofing engine: profile loading/merging,
// random generation, and application to the running system.
package spoof

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Profile is a partial hardware description used to override real values.
// Only fields that are non-zero/non-empty override the real report.
type Profile struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Author      string             `json:"author"`
	Enabled     bool               `json:"enabled"`
	CPU         *model.CPU         `json:"cpu,omitempty"`
	GPU         *model.GPU         `json:"gpu,omitempty"`
	RAM         *model.RAM         `json:"ram,omitempty"`
	NPU         *model.NPU         `json:"npu,omitempty"`
	Storage     *model.Storage     `json:"storage,omitempty"`
	Motherboard *model.Motherboard `json:"motherboard,omitempty"`
	BIOS        *model.BIOS        `json:"bios,omitempty"`
	TPM         *model.TPM         `json:"tpm,omitempty"`
	PCIe        *model.PCIe        `json:"pcie,omitempty"`
	Power       *model.Power       `json:"power,omitempty"`
	Cooling     *model.Cooling     `json:"cooling,omitempty"`
	Batteries   []model.Battery    `json:"batteries,omitempty"`
	Network     *model.Network     `json:"network,omitempty"`
	Displays    []model.Display    `json:"displays,omitempty"`
	Audio       []model.Audio      `json:"audio,omitempty"`
	Webcams     []model.Webcam     `json:"webcams,omitempty"`
	USB         []model.USBDevice  `json:"usb,omitempty"`
	Peripherals *model.Peripherals `json:"peripherals,omitempty"`
	Identifiers *model.Identifiers `json:"identifiers,omitempty"`
	Sensors     *model.Sensors     `json:"sensors,omitempty"`
	Health      *model.Health      `json:"health,omitempty"`
}

// LoadProfile reads a profile from a JSON file.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile %s: %w", path, err)
	}
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse profile %s: %w", path, err)
	}
	return &p, nil
}

// SaveProfile writes a profile to a JSON file.
func SaveProfile(path string, p *Profile) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create dir for %s: %w", path, err)
	}
	return os.WriteFile(path, data, 0o644)
}

// Apply merges a profile into a real hardware report.
// Only non-zero/non-empty fields in the profile override the real values.
func Apply(real *model.Report, p *Profile) *model.Report {
	if p == nil {
		return real
	}
	out := *real // shallow copy of top-level struct

	if p.CPU != nil {
		out.CPU = mergeCPU(out.CPU, *p.CPU)
	}
	if p.GPU != nil {
		out.GPU = mergeGPU(out.GPU, *p.GPU)
	}
	if p.RAM != nil {
		out.RAM = mergeRAM(out.RAM, *p.RAM)
	}
	if p.NPU != nil {
		out.NPU = mergeNPU(out.NPU, *p.NPU)
	}
	if p.Storage != nil {
		out.Storage = mergeStorage(out.Storage, *p.Storage)
	}
	if p.Motherboard != nil {
		out.Motherboard = mergeMotherboard(out.Motherboard, *p.Motherboard)
	}
	if p.BIOS != nil {
		out.BIOS = mergeBIOS(out.BIOS, *p.BIOS)
	}
	if p.TPM != nil {
		out.TPM = mergeTPM(out.TPM, *p.TPM)
	}
	if p.PCIe != nil {
		out.PCIe = mergePCIe(out.PCIe, *p.PCIe)
	}
	if p.Power != nil {
		out.Power = mergePower(out.Power, *p.Power)
	}
	if p.Cooling != nil {
		out.Cooling = mergeCooling(out.Cooling, *p.Cooling)
	}
	if len(p.Batteries) > 0 {
		out.Batteries = p.Batteries
	}
	if p.Network != nil {
		out.Network = mergeNetwork(out.Network, *p.Network)
	}
	if len(p.Displays) > 0 {
		out.Displays = p.Displays
	}
	if len(p.Audio) > 0 {
		out.Audio = p.Audio
	}
	if len(p.Webcams) > 0 {
		out.Webcams = p.Webcams
	}
	if len(p.USB) > 0 {
		out.USB = p.USB
	}
	if p.Peripherals != nil {
		out.Peripherals = mergePeripherals(out.Peripherals, *p.Peripherals)
	}
	if p.Identifiers != nil {
		out.Identifiers = mergeIdentifiers(out.Identifiers, *p.Identifiers)
	}
	if p.Sensors != nil {
		out.Sensors = mergeSensors(out.Sensors, *p.Sensors)
	}
	if p.Health != nil {
		out.Health = mergeHealth(out.Health, *p.Health)
	}
	out.Host.Source = "spoofed"
	out.Host.ProfileName = p.Name
	return &out
}

func strOr(orig, repl string) string {
	if repl != "" {
		return repl
	}
	return orig
}

func intOr(orig, repl int) int {
	if repl != 0 {
		return repl
	}
	return orig
}

func floatOr(orig, repl float64) float64 {
	if repl != 0 {
		return repl
	}
	return orig
}

func boolOr(orig, repl bool) bool {
	return repl || orig
}

func mergeCPU(o, p model.CPU) model.CPU {
	o.Model = strOr(o.Model, p.Model)
	o.Vendor = strOr(o.Vendor, p.Vendor)
	o.Family = strOr(o.Family, p.Family)
	o.Processor = strOr(o.Processor, p.Processor)
	o.Revision = strOr(o.Revision, p.Revision)
	o.Codename = strOr(o.Codename, p.Codename)
	o.Sockets = intOr(o.Sockets, p.Sockets)
	o.CoresPerSocket = intOr(o.CoresPerSocket, p.CoresPerSocket)
	o.ThreadsPerCore = intOr(o.ThreadsPerCore, p.ThreadsPerCore)
	o.LogicalProcessors = intOr(o.LogicalProcessors, p.LogicalProcessors)
	o.BaseClockMHz = floatOr(o.BaseClockMHz, p.BaseClockMHz)
	o.BoostClockMHz = floatOr(o.BoostClockMHz, p.BoostClockMHz)
	o.L1CacheKB = floatOr(o.L1CacheKB, p.L1CacheKB)
	o.L2CacheKB = floatOr(o.L2CacheKB, p.L2CacheKB)
	o.L3CacheKB = floatOr(o.L3CacheKB, p.L3CacheKB)
	o.CacheLineBytes = intOr(o.CacheLineBytes, p.CacheLineBytes)
	o.Voltage = floatOr(o.Voltage, p.Voltage)
	o.PackagePowerW = floatOr(o.PackagePowerW, p.PackagePowerW)
	o.TDPW = floatOr(o.TDPW, p.TDPW)
	o.TempC = floatOr(o.TempC, p.TempC)
	o.Serial = strOr(o.Serial, p.Serial)
	o.Lot = strOr(o.Lot, p.Lot)
	o.MicrocodeUpdate = strOr(o.MicrocodeUpdate, p.MicrocodeUpdate)
	if len(p.Flags) > 0 {
		o.Flags = p.Flags
	}
	if len(p.Features) > 0 {
		o.Features = p.Features
	}
	return o
}

func mergeGPU(o, p model.GPU) model.GPU {
	o.Name = strOr(o.Name, p.Name)
	o.Vendor = strOr(o.Vendor, p.Vendor)
	o.VendorID = strOr(o.VendorID, p.VendorID)
	o.DeviceID = strOr(o.DeviceID, p.DeviceID)
	o.Revision = strOr(o.Revision, p.Revision)
	o.SubSysVendorID = strOr(o.SubSysVendorID, p.SubSysVendorID)
	o.SubSysDeviceID = strOr(o.SubSysDeviceID, p.SubSysDeviceID)
	o.MemoryMB = intOr(o.MemoryMB, p.MemoryMB)
	o.MemoryType = strOr(o.MemoryType, p.MemoryType)
	o.DriverVersion = strOr(o.DriverVersion, p.DriverVersion)
	o.DriverDate = strOr(o.DriverDate, p.DriverDate)
	o.CoreClockMHz = floatOr(o.CoreClockMHz, p.CoreClockMHz)
	o.MemoryClockMHz = floatOr(o.MemoryClockMHz, p.MemoryClockMHz)
	o.BoostClockMHz = floatOr(o.BoostClockMHz, p.BoostClockMHz)
	o.TDPW = floatOr(o.TDPW, p.TDPW)
	o.TempC = floatOr(o.TempC, p.TempC)
	o.FanPercent = floatOr(o.FanPercent, p.FanPercent)
	o.PowerDrawW = floatOr(o.PowerDrawW, p.PowerDrawW)
	o.PCIeGen = strOr(o.PCIeGen, p.PCIeGen)
	o.PCIeLinkWidth = intOr(o.PCIeLinkWidth, p.PCIeLinkWidth)
	o.Resolution = strOr(o.Resolution, p.Resolution)
	o.MonitorsConnected = intOr(o.MonitorsConnected, p.MonitorsConnected)
	o.Serial = strOr(o.Serial, p.Serial)
	o.BIOSVersion = strOr(o.BIOSVersion, p.BIOSVersion)
	o.Architecture = strOr(o.Architecture, p.Architecture)
	o.ShaderUnits = intOr(o.ShaderUnits, p.ShaderUnits)
	return o
}

func mergeRAM(o, p model.RAM) model.RAM {
	o.TotalGB = floatOr(o.TotalGB, p.TotalGB)
	o.SpeedMHz = intOr(o.SpeedMHz, p.SpeedMHz)
	o.Type = strOr(o.Type, p.Type)
	o.ECC = boolOr(o.ECC, p.ECC)
	o.FormFactor = strOr(o.FormFactor, p.FormFactor)
	if len(p.Modules) > 0 {
		o.Modules = p.Modules
	}
	o.Voltage = floatOr(o.Voltage, p.Voltage)
	o.TempC = floatOr(o.TempC, p.TempC)
	o.MaxCapacityGB = intOr(o.MaxCapacityGB, p.MaxCapacityGB)
	o.SlotsUsed = intOr(o.SlotsUsed, p.SlotsUsed)
	o.SocketDesignation = strOr(o.SocketDesignation, p.SocketDesignation)
	o.Manufacturer = strOr(o.Manufacturer, p.Manufacturer)
	return o
}

func mergeNPU(o, p model.NPU) model.NPU {
	o.Name = strOr(o.Name, p.Name)
	o.Vendor = strOr(o.Vendor, p.Vendor)
	o.DeviceID = strOr(o.DeviceID, p.DeviceID)
	o.TOPS = floatOr(o.TOPS, p.TOPS)
	o.ClockMHz = floatOr(o.ClockMHz, p.ClockMHz)
	o.MemoryMB = intOr(o.MemoryMB, p.MemoryMB)
	o.DriverVersion = strOr(o.DriverVersion, p.DriverVersion)
	o.TDPW = floatOr(o.TDPW, p.TDPW)
	o.TempC = floatOr(o.TempC, p.TempC)
	o.Architecture = strOr(o.Architecture, p.Architecture)
	o.Present = boolOr(o.Present, p.Present)
	return o
}

func mergeStorage(o, p model.Storage) model.Storage {
	if len(p.Drives) > 0 {
		o.Drives = p.Drives
	}
	if len(p.Volumes) > 0 {
		o.Volumes = mergeVolumes(o.Volumes, p.Volumes)
	}
	if len(p.Controllers) > 0 {
		o.Controllers = p.Controllers
	}
	return o
}

// mergeVolumes merges profile volumes into the real volumes per drive letter:
// a profile entry overrides only the fields it sets on the matching real
// volume (so a profile carrying just a C: serial keeps D:, E: ... and their
// other fields), and drive letters not present on the machine are appended.
func mergeVolumes(real, profile []model.Volume) []model.Volume {
	out := make([]model.Volume, len(real))
	copy(out, real)
	byLetter := make(map[string]int, len(out))
	for i, v := range out {
		byLetter[volumeKey(v.Drive)] = i
	}
	for _, pv := range profile {
		if i, ok := byLetter[volumeKey(pv.Drive)]; ok {
			rv := &out[i]
			if pv.FileSystem != "" {
				rv.FileSystem = pv.FileSystem
			}
			if pv.CapacityGB > 0 {
				rv.CapacityGB = pv.CapacityGB
			}
			if pv.FreeGB > 0 {
				rv.FreeGB = pv.FreeGB
			}
			if pv.Label != "" {
				rv.Label = pv.Label
			}
			if pv.Serial != "" {
				rv.Serial = pv.Serial
			}
			continue
		}
		out = append(out, pv)
	}
	return out
}

// volumeKey normalizes a drive letter ("c:", "D:\\", "/e") to "C:" etc. so
// profile entries match the machine's real volumes regardless of formatting.
func volumeKey(drive string) string {
	s := strings.ToUpper(strings.TrimSpace(drive))
	s = strings.TrimSuffix(strings.TrimSuffix(s, `\`), "/")
	if s != "" && !strings.HasSuffix(s, ":") {
		s += ":"
	}
	return s
}

func mergeMotherboard(o, p model.Motherboard) model.Motherboard {
	o.Manufacturer = strOr(o.Manufacturer, p.Manufacturer)
	o.Model = strOr(o.Model, p.Model)
	o.Version = strOr(o.Version, p.Version)
	o.Serial = strOr(o.Serial, p.Serial)
	o.UUID = strOr(o.UUID, p.UUID)
	o.ChassisType = strOr(o.ChassisType, p.ChassisType)
	o.AssetTag = strOr(o.AssetTag, p.AssetTag)
	if len(p.Features) > 0 {
		o.Features = p.Features
	}
	return o
}

func mergeBIOS(o, p model.BIOS) model.BIOS {
	o.Vendor = strOr(o.Vendor, p.Vendor)
	o.Name = strOr(o.Name, p.Name)
	o.Version = strOr(o.Version, p.Version)
	o.Date = strOr(o.Date, p.Date)
	o.Serial = strOr(o.Serial, p.Serial)
	o.SMBIOSVersion = strOr(o.SMBIOSVersion, p.SMBIOSVersion)
	o.FirmwareType = strOr(o.FirmwareType, p.FirmwareType)
	o.SecureBoot = boolOr(o.SecureBoot, p.SecureBoot)
	if len(p.Features) > 0 {
		o.Features = p.Features
	}
	o.ACPIVendor = strOr(o.ACPIVendor, p.ACPIVendor)
	o.APICVersion = strOr(o.APICVersion, p.APICVersion)
	return o
}

func mergeTPM(o, p model.TPM) model.TPM {
	o.Present = boolOr(o.Present, p.Present)
	o.SpecVersion = strOr(o.SpecVersion, p.SpecVersion)
	o.Manufacturer = strOr(o.Manufacturer, p.Manufacturer)
	o.ManufacturerID = strOr(o.ManufacturerID, p.ManufacturerID)
	o.PresenceLatency = strOr(o.PresenceLatency, p.PresenceLatency)
	o.FirmwareVersion = strOr(o.FirmwareVersion, p.FirmwareVersion)
	o.Enabled = boolOr(o.Enabled, p.Enabled)
	o.Activated = boolOr(o.Activated, p.Activated)
	o.Owned = boolOr(o.Owned, p.Owned)
	return o
}

func mergePCIe(o, p model.PCIe) model.PCIe {
	o.Version = strOr(o.Version, p.Version)
	if len(p.Devices) > 0 {
		o.Devices = p.Devices
	}
	return o
}

func mergePower(o, p model.Power) model.Power {
	o.PSUModel = strOr(o.PSUModel, p.PSUModel)
	o.PSUVendor = strOr(o.PSUVendor, p.PSUVendor)
	o.PSUWattage = intOr(o.PSUWattage, p.PSUWattage)
	o.PSUEfficiency = strOr(o.PSUEfficiency, p.PSUEfficiency)
	o.PSUSerial = strOr(o.PSUSerial, p.PSUSerial)
	o.PSUFanless = boolOr(o.PSUFanless, p.PSUFanless)
	o.SystemPowerW = floatOr(o.SystemPowerW, p.SystemPowerW)
	o.Rail12V = floatOr(o.Rail12V, p.Rail12V)
	o.Rail5V = floatOr(o.Rail5V, p.Rail5V)
	o.Rail3_3V = floatOr(o.Rail3_3V, p.Rail3_3V)
	o.BatteryPresent = boolOr(o.BatteryPresent, p.BatteryPresent)
	return o
}

func mergeCooling(o, p model.Cooling) model.Cooling {
	if len(p.Fans) > 0 {
		o.Fans = p.Fans
	}
	return o
}

func mergeNetwork(o, p model.Network) model.Network {
	if len(p.Adapters) > 0 {
		// Adapter GUIDs are persistent per-machine identity (they key the
		// Tcpip\Interfaces and Control\Network registry stores). A profile
		// that renames adapters or rewrites MACs should not orphan those
		// keys, so carry real GUIDs over when profile adapters lack them.
		// Copy the slice so the caller's profile is not mutated.
		adapters := make([]model.Adapter, len(p.Adapters))
		copy(adapters, p.Adapters)
		for i := range adapters {
			if adapters[i].GUID == "" && i < len(o.Adapters) {
				adapters[i].GUID = o.Adapters[i].GUID
			}
		}
		o.Adapters = adapters
	}
	return o
}

func mergePeripherals(o, p model.Peripherals) model.Peripherals {
	if len(p.Keyboards) > 0 {
		o.Keyboards = p.Keyboards
	}
	if len(p.Mice) > 0 {
		o.Mice = p.Mice
	}
	if len(p.Other) > 0 {
		o.Other = p.Other
	}
	return o
}

func mergeIdentifiers(o, p model.Identifiers) model.Identifiers {
	o.ComputerSystemUUID = strOr(o.ComputerSystemUUID, p.ComputerSystemUUID)
	o.ComputerSystemSKU = strOr(o.ComputerSystemSKU, p.ComputerSystemSKU)
	o.BIOSLicense = strOr(o.BIOSLicense, p.BIOSLicense)
	o.MachineGUID = strOr(o.MachineGUID, p.MachineGUID)
	o.ProductID = strOr(o.ProductID, p.ProductID)
	o.OSBuild = strOr(o.OSBuild, p.OSBuild)
	o.InstallationDate = strOr(o.InstallationDate, p.InstallationDate)
	o.BootFrom = strOr(o.BootFrom, p.BootFrom)
	o.WindowsProductID = strOr(o.WindowsProductID, p.WindowsProductID)
	o.WindowsProductID2 = strOr(o.WindowsProductID2, p.WindowsProductID2)
	o.Domain = strOr(o.Domain, p.Domain)
	o.Workgroup = strOr(o.Workgroup, p.Workgroup)
	o.ComputerName = strOr(o.ComputerName, p.ComputerName)
	o.PrimaryDNS = strOr(o.PrimaryDNS, p.PrimaryDNS)
	return o
}

func mergeSensors(o, p model.Sensors) model.Sensors {
	if len(p.Temperatures) > 0 {
		o.Temperatures = p.Temperatures
	}
	if len(p.Voltages) > 0 {
		o.Voltages = p.Voltages
	}
	if len(p.PowerDraws) > 0 {
		o.PowerDraws = p.PowerDraws
	}
	if len(p.ClockSpeeds) > 0 {
		o.ClockSpeeds = p.ClockSpeeds
	}
	if len(p.FanSpeeds) > 0 {
		o.FanSpeeds = p.FanSpeeds
	}
	return o
}

func mergeHealth(o, p model.Health) model.Health {
	o.Overall = strOr(o.Overall, p.Overall)
	o.UptimeHours = floatOr(o.UptimeHours, p.UptimeHours)
	o.BootCount = intOr(o.BootCount, p.BootCount)
	o.CriticalErrors = intOr(o.CriticalErrors, p.CriticalErrors)
	if len(p.Components) > 0 {
		o.Components = p.Components
	}
	return o
}
