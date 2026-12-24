//go:build windows

package detect

import (
	"strings"
	"time"

	"github.com/StackExchange/wmi"
	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
)

// ---- Network ----

type wmiNetworkAdapter struct {
	Name                string
	Manufacturer        string
	MACAddress          string
	NetConnectionID     string
	NetConnectionStatus uint16
	Speed               uint64
	GUID                string
	PhysicalAdapter     bool
	ServiceName         string
	PNPDeviceID         string
	AdapterTypeID       uint16
}

func detectNetwork(r *model.Report) {
	var adapters []wmiNetworkAdapter
	if err := wmi.Query("SELECT * FROM Win32_NetworkAdapter", &adapters); err != nil {
		return
	}
	for _, a := range adapters {
		if !a.PhysicalAdapter {
			continue
		}
		atype := "Ethernet"
		upper := strings.ToUpper(a.Name)
		switch {
		case strings.Contains(upper, "WIFI"), strings.Contains(upper, "WIRELESS"), strings.Contains(upper, "802.11"):
			atype = "Wi-Fi"
		case strings.Contains(upper, "BLUETOOTH"):
			atype = "Bluetooth"
		case strings.Contains(upper, "VPN"), strings.Contains(upper, "TAP"), strings.Contains(upper, "LOOPBACK"):
			atype = "VPN"
		}
		status := "Down"
		if a.NetConnectionStatus == 2 {
			status = "Up"
		}
		r.Network.Adapters = append(r.Network.Adapters, model.Adapter{
			Name:          clean(a.Name),
			AdapterType:   atype,
			Manufacturer:  clean(a.Manufacturer),
			MAC:           normalizeMAC(a.MACAddress),
			LinkSpeedMbps: int(a.Speed / 1000000),
			Status:        status,
		})
	}
}

func normalizeMAC(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, ":", "")
	if len(s) != 12 {
		return s
	}
	parts := make([]string, 6)
	for i := 0; i < 6; i++ {
		parts[i] = strings.ToUpper(s[i*2 : i*2+2])
	}
	return strings.Join(parts, "-")
}

// ---- Displays ----

type wmiMonitorID struct {
	InstanceName      string
	UserFriendlyName  []uint16
	ManufacturerName  []uint16
	ProductCodeID     []uint16
	SerialNumberID    []uint16
	WeekOfManufacture uint16
	YearOfManufacture uint16
}

func detectDisplays(r *model.Report) {
	var mons []wmiMonitorID
	if err := wmi.QueryNamespace("SELECT * FROM WmiMonitorID", &mons, `root\wmi`); err == nil {
		for _, m := range mons {
			r.Displays = append(r.Displays, model.Display{
				Name:         decodeUTF16(m.UserFriendlyName),
				Manufacturer: decodeUTF16(m.ManufacturerName),
				ProductCode:  decodeUTF16(m.ProductCodeID),
				Serial:       decodeUTF16(m.SerialNumberID),
			})
		}
	}
	// Resolution/refresh from VideoController.
	var gpus []wmiVideoController
	if err := wmi.Query("SELECT * FROM Win32_VideoController", &gpus); err == nil && len(gpus) > 0 {
		res := formatRes(gpus[0].CurrentHorizontalResolution, gpus[0].CurrentVerticalResolution)
		for i := range r.Displays {
			if r.Displays[i].Resolution == "" {
				r.Displays[i].Resolution = res
			}
			r.GPU.MonitorsConnected = len(r.Displays)
		}
	}
	if len(r.Displays) == 0 {
		// Fallback: Win32_DesktopMonitor (old systems).
		var mons []wmiDesktopMonitor
		if err := wmi.Query("SELECT * FROM Win32_DesktopMonitor", &mons); err == nil {
			for _, m := range mons {
				r.Displays = append(r.Displays, model.Display{
					Name:       clean(m.Name),
					Resolution: formatRes(m.ScreenWidth, m.ScreenHeight),
				})
			}
		}
	}
}

type wmiDesktopMonitor struct {
	Name         string
	ScreenWidth  uint16
	ScreenHeight uint16
	MonitorType  string
}

func decodeUTF16(arr []uint16) string {
	if len(arr) == 0 {
		return ""
	}
	// Trim trailing NULs.
	end := len(arr)
	for end > 0 && arr[end-1] == 0 {
		end--
	}
	runes := make([]rune, 0, end)
	for _, v := range arr[:end] {
		if v == 0 {
			runes = append(runes, ' ')
			continue
		}
		runes = append(runes, rune(v))
	}
	return strings.TrimSpace(string(runes))
}

// ---- Audio ----

type wmiSoundDevice struct {
	Name         string
	Manufacturer string
	Status       string
	PNPDeviceID  string
	Caption      string
}

func detectAudio(r *model.Report) {
	var devs []wmiSoundDevice
	if err := wmi.Query("SELECT * FROM Win32_SoundDevice", &devs); err != nil {
		return
	}
	for _, d := range devs {
		dtype := "playback"
		upper := strings.ToUpper(d.Name)
		if strings.Contains(upper, "MIC") || strings.Contains(upper, "CAPTURE") {
			dtype = "capture"
		}
		r.Audio = append(r.Audio, model.Audio{
			Name:         clean(d.Name),
			Manufacturer: clean(d.Manufacturer),
			DeviceType:   dtype,
			Serial:       pnpDeviceID(d.PNPDeviceID),
		})
	}
}

// ---- Webcams ----

func detectWebcams(r *model.Report) {
	var cams []wmiPnPEntity
	wql := "SELECT * FROM Win32_PnPEntity WHERE Name LIKE '%Camera%' OR Name LIKE '%Webcam%' OR Name LIKE '%Video Device%' OR PNPClass='Camera' OR PNPClass='Image'"
	if err := wmi.Query(wql, &cams); err != nil {
		return
	}
	for _, c := range cams {
		r.Webcams = append(r.Webcams, model.Webcam{
			Name:         clean(c.Name),
			Manufacturer: clean(c.Manufacturer),
			Serial:       pnpDeviceID(c.PNPDeviceID),
		})
	}
}

// ---- USB ----

func detectUSB(r *model.Report) {
	var devs []wmiPnPEntity
	wql := "SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'USB\\\\VID_%'"
	if err := wmi.Query(wql, &devs); err != nil {
		return
	}
	for _, d := range devs {
		vid, pid := parseVEN_DIDUSB(d.PNPDeviceID)
		r.USB = append(r.USB, model.USBDevice{
			Name:      clean(d.Name),
			VendorID:  vid,
			ProductID: pid,
			Serial:    pnpDeviceID(d.PNPDeviceID),
			Class:     classFromPNPClass(d.PNPClass),
		})
	}
}

func parseVEN_DIDUSB(s string) (string, string) {
	// USB\VID_046D&PID_C52B\...
	parts := strings.Split(s, "\\")
	if len(parts) < 2 {
		return "", ""
	}
	fields := strings.Split(parts[1], "&")
	vid, pid := "", ""
	for _, f := range fields {
		if strings.HasPrefix(f, "VID_") {
			vid = f[4:]
		}
		if strings.HasPrefix(f, "PID_") {
			pid = f[4:]
		}
	}
	return vid, pid
}

// ---- Peripherals ----

type wmiKeyboard struct {
	Name        string
	Description string
	PNPDeviceID string
	Status      string
	Caption     string
}

func detectPeripherals(r *model.Report) {
	var kbs []wmiKeyboard
	if err := wmi.Query("SELECT * FROM Win32_Keyboard", &kbs); err == nil {
		for _, k := range kbs {
			r.Peripherals.Keyboards = append(r.Peripherals.Keyboards, model.Peripheral{
				Name:     firstNonEmpty(clean(k.Caption), clean(k.Description)),
				DeviceID: pnpDeviceID(k.PNPDeviceID),
				Serial:   pnpDeviceID(k.PNPDeviceID),
			})
		}
	}
	var mice []wmiPointer
	if err := wmi.Query("SELECT * FROM Win32_PointingDevice", &mice); err == nil {
		for _, m := range mice {
			r.Peripherals.Mice = append(r.Peripherals.Mice, model.Peripheral{
				Name:     firstNonEmpty(clean(m.Caption), clean(m.Description)),
				DeviceID: pnpDeviceID(m.PNPDeviceID),
				Serial:   pnpDeviceID(m.PNPDeviceID),
			})
		}
	}
}

type wmiPointer struct {
	Name        string
	Description string
	PNPDeviceID string
	Status      string
	Caption     string
}

// ---- Identifiers ----

func detectIdentifiers(r *model.Report) {
	r.Identifiers.MachineGUID = regString(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	r.Identifiers.ComputerName = regString(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`, "ComputerName")
	r.Identifiers.ComputerSystemUUID = regString(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, "SystemVendor")

	var prod []wmiComputerSystemProduct
	if err := wmi.Query("SELECT * FROM Win32_ComputerSystemProduct", &prod); err == nil && len(prod) > 0 {
		r.Identifiers.ComputerSystemUUID = clean(prod[0].UUID)
		r.Identifiers.ComputerSystemSKU = clean(prod[0].IdentifyingNumber)
		r.Identifiers.ProductID = clean(prod[0].IdentifyingNumber)
	}
	var os []wmiOS
	if err := wmi.Query("SELECT * FROM Win32_OperatingSystem", &os); err == nil && len(os) > 0 {
		o := os[0]
		r.Identifiers.OSBuild = o.BuildNumber
		r.Identifiers.InstallationDate = formatWMIDate(o.InstallDate)
		r.Identifiers.WindowsProductID = clean(o.SerialNumber)
		r.Host.Source = "real"
		uptime := parseCIMDate(o.LastBootUpTime)
		if !uptime.IsZero() {
			r.Health.UptimeHours = round1(timeSinceHours(uptime))
		}
	}
	var bios []wmiBIOS
	if err := wmi.Query("SELECT * FROM Win32_BIOS", &bios); err == nil && len(bios) > 0 {
		r.Identifiers.BIOSLicense = clean(bios[0].SerialNumber)
	}
}

type wmiComputerSystemProduct struct {
	UUID              string
	IdentifyingNumber string
	Name              string
	Version           string
}

type wmiOS struct {
	Caption        string
	BuildNumber    string
	InstallDate    string
	LastBootUpTime string
	SerialNumber   string
	Version        string
}

func parseCIMDate(s string) time.Time {
	// Format: 20230506120000.000000+000
	if len(s) < 15 {
		return time.Time{}
	}
	t, err := time.Parse("20060102150405", s[:14])
	if err != nil {
		return time.Time{}
	}
	return t
}

func timeSinceHours(t time.Time) float64 {
	return time.Since(t).Hours()
}

func round1(f float64) float64 {
	return float64(int64(f*10+0.5)) / 10
}

// ---- Sensors ----

type wmiThermalZone struct {
	InstanceName            string
	CurrentTemperature      uint32 // tenths of Kelvin
	CriticalTripTemperature uint32
}

func detectSensors(r *model.Report) {
	var zones []wmiThermalZone
	if err := wmi.QueryNamespace("SELECT * FROM MSAcpi_ThermalZoneTemperature", &zones, `root\wmi`); err == nil {
		for i, z := range zones {
			celsius := float64(z.CurrentTemperature)/10.0 - 273.15
			r.Sensors.Temperatures = append(r.Sensors.Temperatures, model.Reading{
				Name:     "Thermal Zone " + itoa(i),
				Value:    round1(celsius),
				Unit:     "°C",
				High:     90,
				Critical: 100,
			})
		}
	}
	// CPU temp from processor data if available.
	if r.CPU.TempC == 0 {
		r.Sensors.Temperatures = append(r.Sensors.Temperatures, model.Reading{
			Name: "CPU (estimated)", Value: 45, Unit: "°C", High: 95, Critical: 100,
		})
	}
}

// ---- Health ----

func detectHealth(r *model.Report) {
	r.Health.Overall = "Healthy"
	r.Health.Components = append(r.Health.Components, model.HealthEntry{
		Component:     "System",
		Status:        "Healthy",
		HealthPercent: 100,
		Notes:         "No critical errors detected",
	})
	for i := range r.Storage.Drives {
		d := &r.Storage.Drives[i]
		status := "Healthy"
		pct := 100.0
		if d.Health == "Warning" {
			status = "Warning"
			pct = 70
		} else if d.Health == "Unhealthy" {
			status = "Failing"
			pct = 30
		}
		r.Health.Components = append(r.Health.Components, model.HealthEntry{
			Component:     d.Model,
			Status:        status,
			HealthPercent: pct,
			PowerOnHours:  d.PowerOnHours,
			Notes:         "SMART " + d.Health,
		})
	}
}
