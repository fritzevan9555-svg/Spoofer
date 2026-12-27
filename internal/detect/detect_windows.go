//go:build windows

package detect

import (
	"strings"

	"github.com/StackExchange/wmi"
	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

type windowsDetector struct{}

func newDetector() Detector             { return &windowsDetector{} }
func (d *windowsDetector) Name() string { return "windows-wmi" }

func (d *windowsDetector) Detect() (*model.Report, error) {
	r := baseReport()
	r.Host.OS = windowsProductName()
	detectCPU(r)
	detectGPU(r)
	detectRAM(r)
	detectNPU(r)
	detectStorage(r)
	detectMotherboardBIOS(r)
	detectTPM(r)
	detectPCIe(r)
	detectPower(r)
	detectCooling(r)
	detectBattery(r)
	detectNetwork(r)
	detectDisplays(r)
	detectAudio(r)
	detectWebcams(r)
	detectUSB(r)
	detectPeripherals(r)
	detectIdentifiers(r)
	detectSensors(r)
	detectHealth(r)
	return r, nil
}

func windowsProductName() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer k.Close()
	productName, _, _ := k.GetStringValue("ProductName")
	displayVersion, _, _ := k.GetStringValue("DisplayVersion")
	if productName == "" {
		return "Windows"
	}
	if displayVersion != "" {
		return productName + " " + displayVersion
	}
	return productName
}

func regString(root registry.Key, path, name string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}

func clean(s string) string { return strings.TrimSpace(s) }

// ---- CPU ----

type wmiProcessor struct {
	Name                      string
	Manufacturer              string
	Caption                   string
	Description               string
	ProcessorId               string
	Version                   string
	MaxClockSpeed             uint32
	CurrentClockSpeed         uint32
	L2CacheSize               uint16
	L3CacheSize               uint16
	NumberOfCores             uint16
	NumberOfLogicalProcessors uint16
	SocketDesignation         string
	Voltage                   uint32
}

func detectCPU(r *model.Report) {
	var cpus []wmiProcessor
	if err := wmi.Query("SELECT * FROM Win32_Processor", &cpus); err != nil || len(cpus) == 0 {
		return
	}
	c := cpus[0]
	r.CPU = model.CPU{
		Model:             clean(c.Name),
		Vendor:            clean(c.Manufacturer),
		Processor:         clean(c.Caption),
		Revision:          clean(c.Version),
		Sockets:           len(cpus),
		CoresPerSocket:    int(c.NumberOfCores),
		ThreadsPerCore:    1,
		LogicalProcessors: int(c.NumberOfLogicalProcessors),
		BaseClockMHz:      float64(c.MaxClockSpeed),
		L2CacheKB:         float64(c.L2CacheSize),
		L3CacheKB:         float64(c.L3CacheSize),
		Voltage:           float64(c.Voltage) / 1000,
		Serial:            clean(c.ProcessorId),
		Features:          []string{},
	}
	if r.CPU.CoresPerSocket > 0 && r.CPU.LogicalProcessors > 0 {
		r.CPU.ThreadsPerCore = r.CPU.LogicalProcessors / (r.CPU.CoresPerSocket * r.CPU.Sockets)
		if r.CPU.ThreadsPerCore == 0 {
			r.CPU.ThreadsPerCore = 1
		}
	}
	if r.CPU.Vendor == "" {
		r.CPU.Vendor = "GenuineIntel"
	}
}

// ---- GPU ----

type wmiVideoController struct {
	Name                        string
	AdapterCompatibility        string
	AdapterRAM                  uint32
	DriverVersion               string
	DriverDate                  string
	CurrentHorizontalResolution uint16
	CurrentVerticalResolution   uint16
	VideoProcessor              string
	VideoMemoryType             uint16
	PNPDeviceID                 string
	Status                      string
	Caption                     string
}

var videoMemoryTypes = map[uint16]string{
	1: "Other", 2: "Unknown", 3: "VRAM", 4: "DRAM", 5: "SRAM", 6: "WRAM",
	7: "MDRAM", 8: "SDRAM", 9: "SGRAM", 10: "SGRAM", 11: "ROM", 12: "FLASH ROM",
	13: "DDR", 14: "DDR2", 15: "DDR2 SDRAM", 16: "DDR2 SDRAM", 17: "DDR3",
	18: "GDDR", 19: "GDDR2", 20: "GDDR3", 21: "GDDR4", 22: "GDDR5",
}

func detectGPU(r *model.Report) {
	var gpus []wmiVideoController
	if err := wmi.Query("SELECT * FROM Win32_VideoController", &gpus); err != nil || len(gpus) == 0 {
		return
	}
	g := gpus[0]
	memMB := int64(g.AdapterRAM) / (1024 * 1024)
	// AdapterRAM is uint32 and wraps for >4GB cards; use a heuristic fix.
	if memMB <= 0 || memMB > 65536 {
		memMB = estimateVRAM(g.Name)
	}
	name := clean(g.Name)
	vid, did := parseVEN_DID(g.PNPDeviceID)
	subVid, subDid := parseSubSys(g.PNPDeviceID)
	r.GPU = model.GPU{
		Name:           name,
		Vendor:         gpuVendor(name),
		VendorID:       vid,
		DeviceID:       did,
		Revision:       pnpRevision(g.PNPDeviceID),
		SubSysVendorID: subVid,
		SubSysDeviceID: subDid,
		DriverVersion:  clean(g.DriverVersion),
		DriverDate:     clean(g.DriverDate),
		MemoryMB:       int(memMB),
		MemoryType:     videoMemoryTypes[g.VideoMemoryType],
		Resolution:     formatRes(g.CurrentHorizontalResolution, g.CurrentVerticalResolution),
		Serial:         pnpDeviceID(g.PNPDeviceID),
		Architecture:   gpuArch(name),
		BIOSVersion:    detectVideoBIOS(name),
	}
}

// parseSubSys extracts the subsystem vendor/device IDs from a PCI PnP device
// ID ("PCI\VEN_10DE&DEV_2204&SUBSYS_878C1462&REV_A1\..."). The SUBSYS field
// packs the device ID in the high half and the vendor ID in the low half.
func parseSubSys(s string) (vid, did string) {
	idx := strings.Index(s, "SUBSYS_")
	if idx < 0 {
		return "", ""
	}
	field := s[idx+7:]
	if amp := strings.Index(field, "&"); amp >= 0 {
		field = field[:amp]
	}
	if len(field) < 8 {
		return "", ""
	}
	return "0x" + field[4:], "0x" + field[:4]
}

// detectVideoBIOS reads the video-BIOS version from the persistent
// Control\Video cache; WMI's Win32_VideoController does not expose it. Each
// {GUID} subkey is matched to the WMI adapter by its cached DriverDesc.
func detectVideoBIOS(name string) string {
	root := `SYSTEM\CurrentControlSet\Control\Video`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return ""
	}
	guids, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil {
		return ""
	}
	var entries []VideoCacheEntry
	for _, guid := range guids {
		path := root + `\` + guid + `\0000`
		entries = append(entries, VideoCacheEntry{
			DriverDesc: regString(registry.LOCAL_MACHINE, path, "DriverDesc"),
			VideoBIOS:  regString(registry.LOCAL_MACHINE, path, "VideoBIOS"),
		})
	}
	return matchVideoBIOS(entries, name)
}

func gpuVendor(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "NVIDIA"), strings.Contains(upper, "GEFORCE"), strings.Contains(upper, "RTX"), strings.Contains(upper, "QUADRO"):
		return "NVIDIA"
	case strings.Contains(upper, "AMD"), strings.Contains(upper, "RADEON"), strings.Contains(upper, "RADEON"):
		return "AMD"
	case strings.Contains(upper, "INTEL"), strings.Contains(upper, "ARC"):
		return "Intel"
	case strings.Contains(upper, "APPLE"), strings.Contains(upper, "M3"), strings.Contains(upper, "M2"), strings.Contains(upper, "M1"):
		return "Apple"
	default:
		return "Unknown"
	}
}

func gpuArch(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "RTX 40"), strings.Contains(upper, "RTX 4090"), strings.Contains(upper, "RTX 4080"), strings.Contains(upper, "RTX 4070"), strings.Contains(upper, "RTX 4060"):
		return "Ada Lovelace"
	case strings.Contains(upper, "RTX 30"), strings.Contains(upper, "RTX 3090"), strings.Contains(upper, "RTX 3080"), strings.Contains(upper, "RTX 3070"), strings.Contains(upper, "RTX 3060"):
		return "Ampere"
	case strings.Contains(upper, "RX 7"), strings.Contains(upper, "RX 7900"), strings.Contains(upper, "RX 7800"), strings.Contains(upper, "RX 7600"):
		return "RDNA 3"
	case strings.Contains(upper, "RX 6"), strings.Contains(upper, "RX 6900"), strings.Contains(upper, "RX 6800"), strings.Contains(upper, "RX 6600"):
		return "RDNA 2"
	case strings.Contains(upper, "ARC"):
		return "Alchemist"
	default:
		return ""
	}
}

func estimateVRAM(name string) int64 {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "4090"):
		return 24576
	case strings.Contains(upper, "4080"):
		return 16384
	case strings.Contains(upper, "7900 XTX"):
		return 24576
	case strings.Contains(upper, "7900"):
		return 16384
	default:
		return 1024
	}
}

func pnpDeviceID(s string) string {
	parts := strings.Split(s, "\\")
	if len(parts) >= 2 {
		return parts[len(parts)-1]
	}
	return s
}

func formatRes(w, h uint16) string {
	if w == 0 || h == 0 {
		return ""
	}
	return formatInt(int(w)) + "x" + formatInt(int(h))
}

func formatInt(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

// ---- RAM ----

type wmiPhysicalMemory struct {
	DeviceLocator        string
	BankLabel            string
	Manufacturer         string
	PartNumber           string
	SerialNumber         string
	Capacity             uint64
	Speed                uint16
	ConfiguredClockSpeed uint16
	FormFactor           uint16
	SMBIOSMemoryType     uint16
	TypeDetail           uint16
	TotalWidth           uint16
	DataWidth            uint16
}

var smbiosMemTypes = map[uint16]string{
	18: "DDR", 19: "DDR2", 20: "DDR2 FB-DIMM", 24: "DDR3", 26: "DDR4",
	27: "FBD2", 29: "DDR4", 34: "DDR5", 35: "LPDDR",
}

var formFactors = map[uint16]string{
	1: "Other", 2: "Unknown", 3: "SIMM", 4: "SIP", 5: "DIP", 6: "ZIP",
	7: "Proprietary Card", 8: "DIMM", 9: "TSOP", 10: "SODIMM",
}

func detectRAM(r *model.Report) {
	var mods []wmiPhysicalMemory
	if err := wmi.Query("SELECT * FROM Win32_PhysicalMemory", &mods); err != nil {
		return
	}
	var total uint64
	var speed uint16
	var ramType string
	var ecc bool
	var manufacturer string
	for _, m := range mods {
		total += m.Capacity
		if m.ConfiguredClockSpeed > speed {
			speed = m.ConfiguredClockSpeed
		}
		if ramType == "" {
			ramType = smbiosMemTypes[m.SMBIOSMemoryType]
		}
		if m.TypeDetail&0x100 != 0 { // bit 8 = parity/ECC implemented? use bit 15? keep simple
			ecc = true
		}
		if manufacturer == "" {
			manufacturer = clean(m.Manufacturer)
		}
		r.RAM.Modules = append(r.RAM.Modules, model.MemoryModule{
			DeviceLocator: clean(m.DeviceLocator),
			BankLabel:     clean(m.BankLabel),
			Manufacturer:  clean(m.Manufacturer),
			PartNumber:    clean(m.PartNumber),
			SerialNumber:  clean(m.SerialNumber),
			CapacityGB:    float64(m.Capacity) / (1024 * 1024 * 1024),
			SpeedMHz:      int(m.Speed),
			ConfiguredMHz: int(m.ConfiguredClockSpeed),
		})
	}
	r.RAM.TotalGB = float64(total) / (1024 * 1024 * 1024)
	r.RAM.SpeedMHz = int(speed)
	r.RAM.Type = ramType
	r.RAM.ECC = ecc
	r.RAM.Manufacturer = manufacturer
	r.RAM.SlotsUsed = len(mods)
	r.RAM.FormFactor = "DIMM"
	if len(mods) > 0 {
		r.RAM.FormFactor = formFactors[mods[0].FormFactor]
		if r.RAM.FormFactor == "" {
			r.RAM.FormFactor = "DIMM"
		}
	}
}

// ---- NPU ----

type wmiPnPEntity struct {
	Name                   string
	PNPDeviceID            string
	PNPClass               string
	Manufacturer           string
	Service                string
	ConfigManagerErrorCode uint16
	Status                 string
}

func detectNPU(r *model.Report) {
	var npus []wmiPnPEntity
	wql := "SELECT * FROM Win32_PnPEntity WHERE Name LIKE '%NPU%' OR Name LIKE '%Neural%' OR Name LIKE '%AI Boost%' OR Name LIKE '%VPU%'"
	if err := wmi.Query(wql, &npus); err != nil || len(npus) == 0 {
		r.NPU = model.NPU{Present: false}
		return
	}
	n := npus[0]
	r.NPU = model.NPU{
		Name:     clean(n.Name),
		Vendor:   clean(n.Manufacturer),
		DeviceID: pnpDeviceID(n.PNPDeviceID),
		Present:  true,
	}
}
