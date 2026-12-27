// Package report renders hardware reports as human-readable text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// JSON marshals a report with indentation.
func JSON(w io.Writer, r *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Text renders a formatted, human-readable report.
func Text(w io.Writer, r *model.Report) {
	fmt.Fprintf(w, "============================================================\n")
	fmt.Fprintf(w, " SPOOFER HARDWARE REPORT\n")
	fmt.Fprintf(w, " Generated: %s\n", r.GeneratedAt)
	fmt.Fprintf(w, " Source:    %s", r.Host.Source)
	if r.Host.ProfileName != "" {
		fmt.Fprintf(w, " (profile: %s)", r.Host.ProfileName)
	}
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, " Host:      %s / %s / %s\n", r.Host.OS, r.Host.Platform, r.Host.Hostname)
	fmt.Fprintf(w, "============================================================\n\n")

	sectionCPU(w, r)
	sectionGPU(w, r)
	sectionRAM(w, r)
	sectionNPU(w, r)
	sectionStorage(w, r)
	sectionMotherboard(w, r)
	sectionBIOS(w, r)
	sectionTPM(w, r)
	sectionPCIe(w, r)
	sectionPower(w, r)
	sectionCooling(w, r)
	sectionBatteries(w, r)
	sectionNetwork(w, r)
	sectionDisplays(w, r)
	sectionAudio(w, r)
	sectionWebcams(w, r)
	sectionUSB(w, r)
	sectionPeripherals(w, r)
	sectionIdentifiers(w, r)
	sectionSensors(w, r)
	sectionHealth(w, r)
}

func header(w io.Writer, title string) {
	fmt.Fprintf(w, "\n--- %s %s\n", title, strings.Repeat("-", max(0, 60-len(title))))
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func kv(w io.Writer, key, format string, args ...interface{}) {
	if format == "" {
		return
	}
	fmt.Fprintf(w, "  %-24s %s\n", key+":", fmt.Sprintf(format, args...))
}

func kvStr(w io.Writer, key, val string) {
	if val != "" {
		fmt.Fprintf(w, "  %-24s %s\n", key+":", val)
	}
}

func sectionCPU(w io.Writer, r *model.Report) {
	header(w, "CPU")
	c := r.CPU
	kvStr(w, "Model", c.Model)
	kvStr(w, "Vendor", c.Vendor)
	kvStr(w, "Codename", c.Codename)
	kv(w, "Sockets/Cores/Threads", "%d / %d / %d", c.Sockets, c.CoresPerSocket, c.LogicalProcessors)
	kv(w, "Clocks", "%.0f MHz base / %.0f MHz boost", c.BaseClockMHz, c.BoostClockMHz)
	kv(w, "Cache", "L2 %.0f KB, L3 %.0f KB", c.L2CacheKB, c.L3CacheKB)
	kv(w, "TDP / Voltage", "%.0f W / %.3f V", c.TDPW, c.Voltage)
	kv(w, "Temperature", "%.1f °C", c.TempC)
	kvStr(w, "Serial", c.Serial)
}

func sectionGPU(w io.Writer, r *model.Report) {
	header(w, "GPU")
	g := r.GPU
	kvStr(w, "Model", g.Name)
	kvStr(w, "Vendor", g.Vendor)
	kvStr(w, "Architecture", g.Architecture)
	if g.MemoryMB > 0 {
		kv(w, "Memory", "%d MB (%s)", g.MemoryMB, g.MemoryType)
	}
	kv(w, "Clocks", "%.0f MHz core / %.0f MHz boost", g.CoreClockMHz, g.BoostClockMHz)
	kv(w, "TDP / Power", "%.0f W / %.0f W", g.TDPW, g.PowerDrawW)
	kv(w, "Temperature", "%.1f °C", g.TempC)
	kvStr(w, "Driver", g.DriverVersion)
	kvStr(w, "Resolution", g.Resolution)
	kvStr(w, "Serial", g.Serial)
}

func sectionRAM(w io.Writer, r *model.Report) {
	header(w, "RAM")
	m := r.RAM
	kv(w, "Total", "%.0f GB (%s @ %d MHz)", m.TotalGB, m.Type, m.SpeedMHz)
	kvStr(w, "Form Factor", m.FormFactor)
	kv(w, "ECC", "%v", m.ECC)
	kv(w, "Modules", "%d", len(m.Modules))
	for _, mod := range m.Modules {
		kvStr(w, "  "+mod.DeviceLocator, fmt.Sprintf("%.0f GB %s %s %s", mod.CapacityGB, mod.Manufacturer, mod.PartNumber, mod.SerialNumber))
	}
}

func sectionNPU(w io.Writer, r *model.Report) {
	header(w, "NPU")
	n := r.NPU
	if !n.Present || n.Name == "" {
		kvStr(w, "Status", "No NPU detected")
		return
	}
	kvStr(w, "Model", n.Name)
	kvStr(w, "Vendor", n.Vendor)
	kvStr(w, "Architecture", n.Architecture)
	kv(w, "AI Performance", "%.1f TOPS", n.TOPS)
	kv(w, "Clock / TDP", "%.0f MHz / %.1f W", n.ClockMHz, n.TDPW)
	kv(w, "Temperature", "%.1f °C", n.TempC)
}

func sectionStorage(w io.Writer, r *model.Report) {
	header(w, "Storage")
	for _, d := range r.Storage.Drives {
		ext := ""
		if d.IsExternal {
			ext = " (external)"
		}
		kvStr(w, d.Name, fmt.Sprintf("%s | %s | %.0f GB | %s | %s%s", d.Model, d.Interface, d.CapacityGB, d.MediaType, d.Health, ext))
		kvStr(w, "  Serial", d.Serial)
		kvStr(w, "  Firmware", d.Firmware)
	}
	for _, v := range r.Storage.Volumes {
		kvStr(w, "Volume "+v.Drive, fmt.Sprintf("%s | %.0f GB total, %.0f GB free", v.FileSystem, v.CapacityGB, v.FreeGB))
	}
	for _, c := range r.Storage.Controllers {
		kvStr(w, "Controller", fmt.Sprintf("%s (%s) [%s]", c.Name, c.Driver, c.Type))
	}
}

func sectionMotherboard(w io.Writer, r *model.Report) {
	header(w, "Motherboard")
	m := r.Motherboard
	kvStr(w, "Manufacturer", m.Manufacturer)
	kvStr(w, "Model", m.Model)
	kvStr(w, "Version", m.Version)
	kvStr(w, "Serial", m.Serial)
	kvStr(w, "UUID", m.UUID)
	kvStr(w, "Chassis", m.ChassisType)
}

func sectionBIOS(w io.Writer, r *model.Report) {
	header(w, "BIOS / UEFI")
	b := r.BIOS
	kvStr(w, "Vendor", b.Vendor)
	kvStr(w, "Version", b.Version)
	kvStr(w, "Date", b.Date)
	kvStr(w, "Serial", b.Serial)
	kvStr(w, "Firmware Type", b.FirmwareType)
	kv(w, "Secure Boot", "%v", b.SecureBoot)
	kvStr(w, "SMBIOS", b.SMBIOSVersion)
}

func sectionTPM(w io.Writer, r *model.Report) {
	header(w, "TPM")
	t := r.TPM
	if !t.Present {
		kvStr(w, "Status", "No TPM detected")
		return
	}
	kvStr(w, "Spec", t.SpecVersion)
	kvStr(w, "Manufacturer", t.Manufacturer)
	kvStr(w, "Manufacturer ID", t.ManufacturerID)
	kv(w, "Enabled/Activated/Owned", "%v/%v/%v", t.Enabled, t.Activated, t.Owned)
	kvStr(w, "Firmware", t.FirmwareVersion)
}

func sectionPCIe(w io.Writer, r *model.Report) {
	header(w, "PCIe Devices")
	kvStr(w, "PCIe Version", r.PCIe.Version)
	for _, d := range r.PCIe.Devices {
		kvStr(w, d.Name, fmt.Sprintf("[%s %s] %s:%s", d.Class, d.LinkGen, d.VendorID, d.DeviceID))
	}
}

func sectionPower(w io.Writer, r *model.Report) {
	header(w, "Power / PSU")
	p := r.Power
	kvStr(w, "PSU", fmt.Sprintf("%s %s (%d W, %s)", p.PSUVendor, p.PSUModel, p.PSUWattage, p.PSUEfficiency))
	kvStr(w, "PSU Serial", p.PSUSerial)
	kv(w, "System Power", "%.0f W", p.SystemPowerW)
	kv(w, "Rails", "12V: %.0f A, 5V: %.0f A, 3.3V: %.0f A", p.Rail12V, p.Rail5V, p.Rail3_3V)
}

func sectionCooling(w io.Writer, r *model.Report) {
	header(w, "Cooling / Fans")
	if len(r.Cooling.Fans) == 0 {
		kvStr(w, "Status", "No fan data available")
		return
	}
	for _, f := range r.Cooling.Fans {
		kvStr(w, f.Name, fmt.Sprintf("%d RPM (max %d), %s, %s, %.1f °C", f.RPM, f.MaxRPM, f.Size, f.Type, f.TempC))
	}
}

func sectionBatteries(w io.Writer, r *model.Report) {
	if len(r.Batteries) == 0 {
		return
	}
	header(w, "Batteries")
	for _, b := range r.Batteries {
		kvStr(w, b.Name, fmt.Sprintf("%s | %.0f%% health | %d cycles | %s", b.Manufacturer, b.HealthPercent, b.CycleCount, b.Status))
		kv(w, "Capacity", "%d / %d mAh (design)", b.CurrentCapacitymAh, b.FullChargeCapacitymAh)
		kv(w, "Voltage / Temp", "%.1f V / %.1f °C", b.Voltage, b.TempC)
	}
}

func sectionNetwork(w io.Writer, r *model.Report) {
	header(w, "Network")
	for _, a := range r.Network.Adapters {
		kvStr(w, a.Name, fmt.Sprintf("[%s] %s | MAC %s | %d Mbps | %s", a.AdapterType, a.Manufacturer, a.MAC, a.LinkSpeedMbps, a.Status))
		if a.WiFiStandard != "" {
			kvStr(w, "  Wi-Fi", fmt.Sprintf("%s | bands: %s", a.WiFiStandard, strings.Join(a.FrequencyBands, ", ")))
		}
		if a.BluetoothVersion != "" {
			kvStr(w, "  Bluetooth", "v"+a.BluetoothVersion)
		}
	}
}

func sectionDisplays(w io.Writer, r *model.Report) {
	if len(r.Displays) == 0 {
		return
	}
	header(w, "Displays")
	for _, d := range r.Displays {
		kvStr(w, d.Name, fmt.Sprintf("%s | %s | %d Hz | %.0f\" | %s", d.Manufacturer, d.Resolution, d.RefreshHz, d.DiagonalInches, d.PanelType))
		kvStr(w, "  Serial", d.Serial)
	}
}

func sectionAudio(w io.Writer, r *model.Report) {
	if len(r.Audio) == 0 {
		return
	}
	header(w, "Audio")
	for _, a := range r.Audio {
		kvStr(w, a.Name, fmt.Sprintf("[%s] %s", a.DeviceType, a.Manufacturer))
	}
}

func sectionWebcams(w io.Writer, r *model.Report) {
	if len(r.Webcams) == 0 {
		return
	}
	header(w, "Webcams")
	for _, c := range r.Webcams {
		kvStr(w, c.Name, fmt.Sprintf("%s | %s | %d fps", c.Manufacturer, c.Resolution, c.MaxFPS))
	}
}

func sectionUSB(w io.Writer, r *model.Report) {
	if len(r.USB) == 0 {
		return
	}
	header(w, "USB Devices")
	for _, u := range r.USB {
		kvStr(w, u.Name, fmt.Sprintf("VID %s PID %s | %s | %s", u.VendorID, u.ProductID, u.Speed, u.Class))
	}
}

func sectionPeripherals(w io.Writer, r *model.Report) {
	header(w, "Peripherals")
	for _, k := range r.Peripherals.Keyboards {
		kvStr(w, "Keyboard", k.Name+" ("+k.Manufacturer+")")
	}
	for _, m := range r.Peripherals.Mice {
		kvStr(w, "Mouse", m.Name+" ("+m.Manufacturer+")")
	}
	for _, o := range r.Peripherals.Other {
		kvStr(w, "Other", o.Name+" ("+o.Manufacturer+")")
	}
}

func sectionIdentifiers(w io.Writer, r *model.Report) {
	header(w, "Identifiers")
	i := r.Identifiers
	kvStr(w, "Computer Name", i.ComputerName)
	kvStr(w, "System UUID", i.ComputerSystemUUID)
	kvStr(w, "Machine GUID", i.MachineGUID)
	kvStr(w, "Product ID", i.ProductID)
	kvStr(w, "SKU", i.ComputerSystemSKU)
	kvStr(w, "BIOS License", i.BIOSLicense)
	kvStr(w, "OS Build", i.OSBuild)
	kvStr(w, "Installed", i.InstallationDate)
	kvStr(w, "Workgroup", i.Workgroup)
	kvStr(w, "Domain", i.Domain)
}

func sectionSensors(w io.Writer, r *model.Report) {
	header(w, "Sensors")
	printReadings(w, "Temperatures", r.Sensors.Temperatures)
	printReadings(w, "Voltages", r.Sensors.Voltages)
	printReadings(w, "Power", r.Sensors.PowerDraws)
	printReadings(w, "Clocks", r.Sensors.ClockSpeeds)
	printReadings(w, "Fans", r.Sensors.FanSpeeds)
}

func printReadings(w io.Writer, title string, readings []model.Reading) {
	if len(readings) == 0 {
		return
	}
	fmt.Fprintf(w, "  %s:\n", title)
	for _, rd := range readings {
		fmt.Fprintf(w, "    %-28s %8.2f %s\n", rd.Name, rd.Value, rd.Unit)
	}
}

func sectionHealth(w io.Writer, r *model.Report) {
	header(w, "Health")
	kvStr(w, "Overall", r.Health.Overall)
	kv(w, "Uptime", "%.0f hours", r.Health.UptimeHours)
	kv(w, "Boot Count", "%d", r.Health.BootCount)
	kv(w, "Critical Errors", "%d", r.Health.CriticalErrors)
	for _, c := range r.Health.Components {
		kvStr(w, c.Component, fmt.Sprintf("[%s] %.0f%% | %d h | %d errors | %s", c.Status, c.HealthPercent, c.PowerOnHours, c.ErrorCount, c.Notes))
	}
}
