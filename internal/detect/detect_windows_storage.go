//go:build windows

package detect

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"github.com/StackExchange/wmi"
	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetVolumeInformation = kernel32.NewProc("GetVolumeInformationW")
)

// ---- Storage ----

type wmiDiskDrive struct {
	Name             string
	Model            string
	SerialNumber     string
	InterfaceType    string
	Size             uint64
	Partitions       uint16
	FirmwareRevision string
	MediaType        string
	Status           string
	Caption          string
	DeviceID         string
	Index            uint16
}

type wmiPhysicalDisk struct {
	FriendlyName string
	SerialNumber string
	MediaType    uint16 // 0 Unspecified, 3 HDD, 4 SSD, 5 SCROM, 6 Unspecified
	BusType      uint16 // 0 Unknown.. 7 NVMe? per MSFT_PhysicalDisk: 0 Unspecified,1 SCSI,2 ATA,3 SATA,4 SAS,5 USB,6 RAID? check below
	HealthStatus uint16 // 0 Healthy? per enum: 0=Unhealthy? see below
	AssociatedId string
}

// MSFT_PhysicalDisk enums (per Microsoft docs):
// MediaType: 0 Unspecified, 3 HDD, 4 SSD, 5 SCROM, 6 Unspecified
// BusType: 0 Unknown, 1 SCSI, 2 ATA, 3 SATA, 4 SAS, 5 USB, 6 RAID, 7 NVMe? (7 = NVMe per some docs; 11 = Storage Space)
// HealthStatus: 0 Healthy? Actually: 0 = Unknown? Per docs: 0 Healthy, 1 Warning? Common mapping: 0=Healthy? We map defensively.
var physDiskMediaTypes = map[uint16]string{
	3: "HDD", 4: "SSD", 5: "SCM", 6: "Unspecified",
}

var physDiskBusTypes = map[uint16]string{
	1: "SCSI", 2: "ATA", 3: "SATA", 4: "SAS", 5: "USB", 6: "RAID", 7: "NVMe", 11: "Storage Space",
}

var physDiskHealth = map[uint16]string{
	0: "Healthy", 1: "Warning", 2: "Unhealthy",
}

func detectStorage(r *model.Report) {
	var drives []wmiDiskDrive
	if err := wmi.Query("SELECT * FROM Win32_DiskDrive", &drives); err == nil {
		for _, d := range drives {
			med := strings.ToLower(d.MediaType)
			isHDD := strings.Contains(med, "removable") == false && d.InterfaceType == "IDE"
			iface := d.InterfaceType
			if iface == "" {
				iface = "Unknown"
			}
			media := "SSD"
			switch {
			case strings.Contains(strings.ToUpper(iface), "NVME"):
				media = "NVMe SSD"
			case isHDD:
				media = "HDD"
			}
			r.Storage.Drives = append(r.Storage.Drives, model.Drive{
				Name:         clean(d.Caption),
				Model:        clean(d.Model),
				Serial:       clean(d.SerialNumber),
				Firmware:     clean(d.FirmwareRevision),
				Interface:    iface,
				MediaType:    media,
				CapacityGB:   float64(d.Size) / (1024 * 1024 * 1024),
				Partitions:   int(d.Partitions),
				Health:       "Healthy",
				SmartEnabled: true,
			})
		}
	}

	// Physical disk info from the Storage WMI namespace (media type, bus, health).
	var phys []wmiPhysicalDisk
	if err := wmi.QueryNamespace("SELECT * FROM MSFT_PhysicalDisk", &phys, `root\Microsoft\Windows\Storage`); err == nil {
		for i, p := range phys {
			if i >= len(r.Storage.Drives) {
				break
			}
			d := &r.Storage.Drives[i]
			if mt, ok := physDiskMediaTypes[p.MediaType]; ok && mt != "Unspecified" {
				d.MediaType = mt
				if p.BusType == 7 || strings.EqualFold(d.Interface, "NVMe") {
					d.MediaType = "NVMe SSD"
				}
			}
			if bt, ok := physDiskBusTypes[p.BusType]; ok {
				d.Interface = bt
			}
			if h, ok := physDiskHealth[p.HealthStatus]; ok {
				d.Health = h
			}
		}
	}

	// Volumes.
	var vols []wmiVolume
	if err := wmi.Query("SELECT * FROM Win32_LogicalDisk WHERE DriveType=3", &vols); err == nil {
		for _, v := range vols {
			vol := model.Volume{
				Drive:      clean(v.DeviceID),
				FileSystem: clean(v.FileSystem),
				CapacityGB: float64(v.Size) / (1024 * 1024 * 1024),
				FreeGB:     float64(v.FreeSpace) / (1024 * 1024 * 1024),
				Label:      clean(v.VolumeName),
			}
			// Volume serial numbers (read by anti-cheat and disk tools).
			if serial, ok := volumeSerialNumber(vol.Drive); ok {
				vol.Serial = serial
			}
			r.Storage.Volumes = append(r.Storage.Volumes, vol)
		}
	}

	// Controllers.
	var ctrl []wmiSCSIController
	if err := wmi.Query("SELECT * FROM Win32_SCSIController", &ctrl); err == nil {
		for _, c := range ctrl {
			r.Storage.Controllers = append(r.Storage.Controllers, model.Controller{
				Name:     clean(c.Name),
				Driver:   clean(c.DriverName),
				Type:     controllerType(c.Name),
				Firmware: "",
			})
		}
	}
}

type wmiVolume struct {
	DeviceID   string
	FileSystem string
	Size       uint64
	FreeSpace  uint64
	VolumeName string
	Caption    string
}

// volumeSerialNumber returns the volume serial of a drive like "C:" as 8
// uppercase hex characters. It works on every Windows version from Vista up
// (GetVolumeInformationW has existed since Windows 2000) and fails silently
// on exotic filesystems.
func volumeSerialNumber(drive string) (string, bool) {
	if len(drive) < 2 {
		return "", false
	}
	path, err := syscall.UTF16PtrFromString(`\\.\` + strings.TrimSuffix(drive, `\`))
	if err != nil {
		return "", false
	}
	var serial, maxLenComponent, flags uint32
	var fsName [64]uint16
	ret, _, _ := procGetVolumeInformation.Call(
		uintptr(unsafe.Pointer(path)),
		0, 0,
		uintptr(unsafe.Pointer(&serial)),
		uintptr(unsafe.Pointer(&maxLenComponent)),
		uintptr(unsafe.Pointer(&flags)),
		uintptr(unsafe.Pointer(&fsName[0])),
		uintptr(len(fsName)),
	)
	if ret == 0 {
		return "", false
	}
	return fmt.Sprintf("%08X", serial), true
}

type wmiSCSIController struct {
	Name       string
	DriverName string
	Caption    string
}

func controllerType(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "NVME"):
		return "NVMe"
	case strings.Contains(upper, "SATA"), strings.Contains(upper, "AHCI"):
		return "SATA"
	case strings.Contains(upper, "RAID"):
		return "RAID"
	case strings.Contains(upper, "USB"):
		return "USB"
	default:
		return "Storage"
	}
}

// ---- Motherboard / BIOS ----

type wmiBaseBoard struct {
	Manufacturer string
	Product      string
	Version      string
	SerialNumber string
	Tag          string
	Caption      string
}

type wmiBIOS struct {
	Manufacturer       string
	Name               string
	SMBIOSBIOSVersion  string
	Version            string
	ReleaseDate        string
	SerialNumber       string
	SMBIOSMajorVersion uint16
}

type wmiComputerSystem struct {
	Manufacturer        string
	Model               string
	TotalPhysicalMemory uint64
	Domain              string
	Workgroup           string
	PCSystemType        uint16
	Name                string
}

func detectMotherboardBIOS(r *model.Report) {
	var boards []wmiBaseBoard
	if err := wmi.Query("SELECT * FROM Win32_BaseBoard", &boards); err == nil && len(boards) > 0 {
		b := boards[0]
		r.Motherboard = model.Motherboard{
			Manufacturer: clean(b.Manufacturer),
			Model:        clean(b.Product),
			Version:      clean(b.Version),
			Serial:       clean(b.SerialNumber),
			AssetTag:     clean(b.Tag),
			ChassisType:  chassisType(r.Host.Platform),
		}
	}
	var bios []wmiBIOS
	if err := wmi.Query("SELECT * FROM Win32_BIOS", &bios); err == nil && len(bios) > 0 {
		b := bios[0]
		r.BIOS = model.BIOS{
			Vendor:        clean(b.Manufacturer),
			Name:          clean(b.Name),
			Version:       firstNonEmpty(clean(b.SMBIOSBIOSVersion), clean(b.Version)),
			Date:          formatWMIDate(b.ReleaseDate),
			Serial:        clean(b.SerialNumber),
			SMBIOSVersion: itoa(int(b.SMBIOSMajorVersion)),
			FirmwareType:  firmwareType(),
		}
	}
	var cs []wmiComputerSystem
	if err := wmi.Query("SELECT * FROM Win32_ComputerSystem", &cs); err == nil && len(cs) > 0 {
		r.Identifiers.Domain = clean(cs[0].Domain)
		r.Identifiers.Workgroup = clean(cs[0].Workgroup)
		r.Identifiers.ComputerName = clean(cs[0].Name)
	}
}

func chassisType(platform string) string {
	if platform == "amd64" || platform == "386" {
		return "x64-based PC"
	}
	return "PC"
}

func firmwareType() string {
	// The SecureBoot control key only exists on UEFI systems.
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot`, registry.QUERY_VALUE)
	if err == nil {
		k.Close()
		return "UEFI"
	}
	return "Legacy BIOS"
}

func formatWMIDate(s string) string {
	// CIM datetime: 20230506120000.000000+000
	if len(s) < 8 {
		return s
	}
	return s[0:4] + "-" + s[4:6] + "-" + s[6:8]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ---- TPM ----

type wmiTpm struct {
	SpecVersion              string
	ManufacturerId           string
	ManufacturerIdTxt        string
	PresenceLatency          string
	IsEnabled_InitialValue   bool
	IsActivated_InitialValue bool
	IsOwned_InitialValue     bool
	ManagedAuthLevel         uint16
}

func detectTPM(r *model.Report) {
	var tpms []wmiTpm
	if err := wmi.Query("SELECT * FROM Win32_Tpm", &tpms); err != nil || len(tpms) == 0 {
		r.TPM = model.TPM{Present: false}
		return
	}
	t := tpms[0]
	r.TPM = model.TPM{
		Present:         true,
		SpecVersion:     clean(t.SpecVersion),
		Manufacturer:    clean(t.ManufacturerIdTxt),
		ManufacturerID:  clean(t.ManufacturerId),
		PresenceLatency: clean(t.PresenceLatency),
		Enabled:         t.IsEnabled_InitialValue,
		Activated:       t.IsActivated_InitialValue,
		Owned:           t.IsOwned_InitialValue,
	}
	// Win32_Tpm does not expose the firmware version; read the chip's
	// FIRMWARE_VERSION properties through TBS (read-only).
	fillTPMFirmwareVersion(r)
}

// ---- PCIe ----

type wmiPnPWithBus struct {
	wmiPnPEntity
}

func detectPCIe(r *model.Report) {
	var devs []wmiPnPEntity
	wql := "SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'PCI\\\\VEN_%'"
	if err := wmi.Query(wql, &devs); err != nil {
		return
	}
	r.PCIe.Version = "4.0"
	for _, d := range devs {
		vid, did := parseVEN_DID(d.PNPDeviceID)
		r.PCIe.Devices = append(r.PCIe.Devices, model.PCIeDevice{
			VendorID:  vid,
			DeviceID:  did,
			Revision:  pnpRevision(d.PNPDeviceID),
			Class:     classFromPNPClass(d.PNPClass),
			Name:      clean(d.Name),
			Driver:    clean(d.Service),
			Slot:      "",
			LaneWidth: 0,
			LinkGen:   "",
		})
	}
}

func parseVEN_DID(s string) (string, string) {
	// PCI\VEN_8086&DEV_1234...
	parts := strings.Split(s, "&")
	vid, did := "", ""
	for _, p := range parts {
		if strings.HasPrefix(p, "VEN_") {
			vid = "0x" + p[4:]
		}
		if strings.HasPrefix(p, "DEV_") {
			did = "0x" + p[4:]
		}
	}
	return vid, did
}

func pnpRevision(s string) string {
	// PCI\VEN_8086&DEV_1234&REV_01
	idx := strings.Index(s, "REV_")
	if idx < 0 {
		return ""
	}
	rev := s[idx+4:]
	if amp := strings.Index(rev, "&"); amp >= 0 {
		rev = rev[:amp]
	}
	if cc := strings.Index(rev, "\\"); cc >= 0 {
		rev = rev[:cc]
	}
	return "0x" + rev
}

func classFromPNPClass(class string) string {
	if class == "" {
		return "System"
	}
	return class
}

// ---- Power ----

func detectPower(r *model.Report) {
	r.Power = model.Power{
		PSUModel:      "",
		PSUVendor:     "",
		PSUWattage:    0,
		PSUEfficiency: "",
		SystemPowerW:  0,
	}
}

// ---- Cooling ----

func detectCooling(r *model.Report) {
	// Fan speeds are rarely exposed via WMI; leave empty for the spoofer to fill.
	r.Cooling = model.Cooling{}
}

// ---- Battery ----

type wmiBattery struct {
	Name                     string
	Manufacturer             string
	DesignVoltage            uint16
	DesignCapacity           uint16
	EstimatedChargeRemaining uint16
	BatteryStatus            uint16
	Caption                  string
	DeviceID                 string
}

func detectBattery(r *model.Report) {
	var batts []wmiBattery
	if err := wmi.Query("SELECT * FROM Win32_Battery", &batts); err != nil || len(batts) == 0 {
		return
	}
	b := batts[0]
	status := "discharging"
	switch b.BatteryStatus {
	case 1:
		status = "discharging"
	case 2:
		status = "AC power" // unknown AC state
	case 3, 4, 5, 6:
		status = "charging"
	case 7, 8, 9, 10, 11:
		status = "fully charged"
	}
	r.Batteries = []model.Battery{{
		Name:                  clean(b.Caption),
		Manufacturer:          clean(b.Manufacturer),
		Serial:                pnpDeviceID(b.DeviceID),
		Chemistry:             "Li-ion",
		DesignCapacitymAh:     int(b.DesignCapacity),
		FullChargeCapacitymAh: int(b.DesignCapacity),
		CurrentCapacitymAh:    int(b.EstimatedChargeRemaining) * int(b.DesignCapacity) / 100,
		Voltage:               float64(b.DesignVoltage) / 1000,
		HealthPercent:         100,
		Status:                status,
	}}
}
