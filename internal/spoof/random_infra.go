package spoof

import (
	"fmt"
	mrand "math/rand/v2"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

var psuCatalog = []struct {
	vendor  string
	model   string
	wattage int
	eff     string
	fanless bool
}{
	{"Corsair", "AX1600i", 1600, "80 Plus Titanium", false},
	{"Seasonic", "PRIME PX-1000", 1000, "80 Plus Platinum", false},
	{"Seasonic", "FOCUS GX-850", 850, "80 Plus Gold", false},
	{"Corsair", "RM1000x", 1000, "80 Plus Gold", false},
	{"EVGA", "SuperNOVA 850 G6", 850, "80 Plus Gold", false},
	{"be quiet!", "Dark Power 13 1000W", 1000, "80 Plus Platinum", false},
	{"Cooler Master", "MWE 550 Gold", 550, "80 Plus Gold", false},
	{"Thermaltake", "Smart BX1 750W", 750, "80 Plus Bronze", false},
	{"Seasonic", "CORE GX-650", 650, "80 Plus Gold", false},
	{"FSP", "Hyper K65P 650W", 650, "80 Plus Bronze", false},
	{"SilverStone", "SX700-G", 700, "80 Plus Gold", false},
	{"noctua", "NA-F14 (fanless reference)", 450, "80 Plus Gold", true},
}

func randomPower(rng *mrand.Rand, style string, gpu *model.GPU, cpu *model.CPU) *model.Power {
	p := pick(rng, psuCatalog)
	w := p.wattage
	if style == "workstation" && w < 1000 {
		w = 1200
	}
	if style == "budget" && w > 750 {
		w = 550
	}
	return &model.Power{
		PSUModel:       p.model,
		PSUVendor:      p.vendor,
		PSUWattage:     w,
		PSUEfficiency:  p.eff,
		PSUSerial:      randSerial(rng, "PSU"),
		PSUFanless:     p.fanless,
		SystemPowerW:   (gpu.TDPW+cpu.TDPW)*(0.3+rng.Float64()*0.5) + 40 + rng.Float64()*60,
		Rail12V:        float64(w) * 0.92 / 12,
		Rail5V:         float64(w) * 0.04,
		Rail3_3V:       float64(w) * 0.03,
		BatteryPresent: false,
	}
}

var fanCatalog = []struct {
	name   string
	size   string
	ftype  string
	maxRPM int
}{
	{"CPU Fan", "120mm", "CPU", 2000},
	{"Case Fan 1", "120mm", "case", 1800},
	{"Case Fan 2", "120mm", "case", 1800},
	{"Case Fan 3", "140mm", "case", 1600},
	{"Rear Exhaust", "120mm", "chassis", 1800},
	{"GPU Axial Fan", "90mm", "GPU", 2500},
	{"AIO Pump", "None", "pump", 3000},
	{"PSU Fan", "135mm", "PSU", 1800},
}

func randomCooling(rng *mrand.Rand, style string) *model.Cooling {
	n := 3
	if style == "workstation" || style == "server" {
		n = 5 + rng.IntN(3)
	}
	if style == "budget" || style == "laptop" {
		n = 1 + rng.IntN(2)
	}
	var fans []model.Fan
	for i := 0; i < n && i < len(fanCatalog); i++ {
		f := fanCatalog[i]
		fans = append(fans, model.Fan{
			Name:        f.name,
			RPM:         600 + rng.IntN(f.maxRPM-600),
			MaxRPM:      f.maxRPM,
			Size:        f.size,
			Type:        f.ftype,
			Voltage:     pick(rng, []float64{5, 12, 12, 24}),
			BearingType: pick(rng, []string{"Fluid Dynamic Bearing", "Ball Bearing", "Sleeve Bearing"}),
			TempC:       30 + rng.Float64()*15,
			FailureDays: 365 * (2 + rng.IntN(8)),
		})
	}
	return &model.Cooling{Fans: fans}
}

func randomBattery(rng *mrand.Rand) model.Battery {
	design := 4000 + rng.IntN(6000)
	health := 70 + rng.IntN(30)
	full := int(float64(design) * float64(health) / 100)
	cycle := 50 + rng.IntN(900)
	return model.Battery{
		Name:                  "Internal Battery",
		Manufacturer:          pick(rng, []string{"SMP", "Simplo", "LGC", "SDI", "ATL", "NEC"}),
		Serial:                randSerial(rng, "BAT"),
		Chemistry:             "Li-ion",
		DesignCapacitymAh:     design,
		FullChargeCapacitymAh: full,
		CurrentCapacitymAh:    full * (40 + rng.IntN(60)) / 100,
		Voltage:               11.1 + rng.Float64()*1.5,
		CycleCount:            cycle,
		HealthPercent:         float64(health),
		TempC:                 25 + rng.Float64()*12,
		Status:                pick(rng, []string{"discharging", "charging", "full"}),
		TimeRemainingMin:      rng.IntN(480),
	}
}

type netAdapter struct {
	name         string
	atype        string
	manufacturer string
	wifi         bool
	bt           bool
	speeds       []int
}

var netCatalog = []netAdapter{
	{name: "Intel(R) Ethernet Connection (17) I219-V", atype: "Ethernet", manufacturer: "Intel", speeds: []int{1000, 2500}},
	{name: "Realtek Gaming 2.5GbE Family Controller", atype: "Ethernet", manufacturer: "Realtek", speeds: []int{1000, 2500}},
	{name: "Killer E3100G 2.5 Gigabit Ethernet Controller", atype: "Ethernet", manufacturer: "Killer", speeds: []int{1000, 2500}},
	{name: "Intel(R) Wi-Fi 6E AX210 160MHz", atype: "Wi-Fi", manufacturer: "Intel", wifi: true, bt: true, speeds: []int{1200, 2400}},
	{name: "Intel(R) Wireless-AC 9560", atype: "Wi-Fi", manufacturer: "Intel", wifi: true, bt: true, speeds: []int{866, 1733}},
	{name: "Killer AX1675i 160MHz Wireless", atype: "Wi-Fi", manufacturer: "Killer", wifi: true, bt: true, speeds: []int{1200, 1605}},
	{name: "MediaTek Wi-Fi 6 MT7921", atype: "Wi-Fi", manufacturer: "MediaTek", wifi: true, bt: true, speeds: []int{1200, 2400}},
	{name: "Qualcomm FastConnect 7800 Wi-Fi 7", atype: "Wi-Fi", manufacturer: "Qualcomm", wifi: true, bt: true, speeds: []int{2400, 5800}},
	{name: "Realtek Bluetooth Adapter", atype: "Bluetooth", manufacturer: "Realtek", bt: true, speeds: []int{50}},
	{name: "Intel(R) Wireless Bluetooth(R)", atype: "Bluetooth", manufacturer: "Intel", bt: true, speeds: []int{50}},
}

func randomNetwork(rng *mrand.Rand, style string) *model.Network {
	var adapters []model.Adapter
	ethCount := 1
	if style == "server" {
		ethCount = 2 + rng.IntN(2)
	}
	for i := 0; i < ethCount; i++ {
		c := pick(rng, []netAdapter{netCatalog[0], netCatalog[1], netCatalog[2]})
		adapters = append(adapters, makeAdapter(rng, c))
	}
	if style != "server" || rng.IntN(2) == 0 {
		wifiC := pick(rng, []netAdapter{netCatalog[3], netCatalog[4], netCatalog[5], netCatalog[6], netCatalog[7]})
		adapters = append(adapters, makeAdapter(rng, wifiC))
	}
	if rng.IntN(3) != 0 {
		bt := pick(rng, []netAdapter{netCatalog[8], netCatalog[9]})
		adapters = append(adapters, makeAdapter(rng, bt))
	}
	return &model.Network{Adapters: adapters}
}

func makeAdapter(rng *mrand.Rand, c netAdapter) model.Adapter {
	speed := pick(rng, c.speeds)
	mac, permMac := randMACPairFor(rng, c.manufacturer)
	a := model.Adapter{
		Name:            c.name,
		AdapterType:     c.atype,
		Manufacturer:    c.manufacturer,
		MAC:             mac,
		PermanentMAC:    permMac,
		LinkSpeedMbps:   speed,
		Status:          "Up",
		FirmwareVersion: fmt.Sprintf("%d.%d", 1+rng.IntN(30), rng.IntN(20)),
		DriverVersion:   fmt.Sprintf("%d.%d.%d", rng.IntN(30), rng.IntN(20), rng.IntN(30)),
		Serial:          randSerial(rng, "NET"),
	}
	if c.wifi {
		a.WiFiStandard = pick(rng, []string{"802.11ax (Wi-Fi 6)", "802.11ax (Wi-Fi 6E)", "802.11be (Wi-Fi 7)", "802.11ac (Wi-Fi 5)"})
		a.FrequencyBands = []string{"2.4 GHz", "5 GHz", "6 GHz"}
		a.Channels = 1 + rng.IntN(13)
	}
	if c.bt {
		a.BluetoothVersion = pick(rng, []string{"5.1", "5.2", "5.3", "5.4"})
	}
	return a
}

var displayCatalog = []struct {
	manufacturer string
	model        string
	res          string
	hz           int
	diag         float64
	panel        string
}{
	{"Dell", "Alienware AW3423DWF", "3440x1440", 165, 34, "QD-OLED"},
	{"LG", "27GP850-B", "2560x1440", 165, 27, "IPS"},
	{"ASUS", "VG27AQ", "2560x1440", 165, 27, "IPS"},
	{"Samsung", "Odyssey G7", "2560x1440", 240, 27, "VA"},
	{"MSI", "MAG 274QRF", "2560x1440", 165, 27, "IPS"},
	{"AOC", "24G2", "1920x1080", 144, 24, "IPS"},
	{"BenQ", "EW2780U", "3840x2160", 60, 27, "IPS"},
	{"LG", "27UN850", "3840x2160", 144, 27, "IPS"},
	{"Apple", "Studio Display", "5120x2880", 60, 27, "IPS"},
	{"Samsung", "Odyssey OLED G9", "5120x1440", 240, 49, "OLED"},
}

func randomDisplays(rng *mrand.Rand) []model.Display {
	n := 1 + rng.IntN(2)
	var out []model.Display
	used := map[int]bool{}
	for i := 0; i < n; i++ {
		idx := rng.IntN(len(displayCatalog))
		if used[idx] {
			continue
		}
		used[idx] = true
		d := displayCatalog[idx]
		out = append(out, model.Display{
			Name:           d.model,
			Manufacturer:   d.manufacturer,
			ProductCode:    randHex(rng, 4),
			Serial:         randSerial(rng, "MON"),
			Resolution:     d.res,
			RefreshHz:      d.hz,
			DiagonalInches: d.diag,
			PanelType:      d.panel,
			HDR:            rng.IntN(2) == 0,
		})
	}
	return out
}

func randomAudio(rng *mrand.Rand) []model.Audio {
	return []model.Audio{
		{
			Name:          pick(rng, []string{"Realtek(R) Audio", "Realtek High Definition Audio", "Conexant SmartAudio HD", "VDW HD Audio"}),
			Manufacturer:  pick(rng, []string{"Realtek", "Conexant", "Intel", "NVIDIA"}),
			DeviceType:    "playback",
			DriverVersion: fmt.Sprintf("%d.%d.%d.%d", rng.IntN(10), rng.IntN(300), rng.IntN(300), rng.IntN(100)),
			Serial:        "",
		},
		{
			Name:          "NVIDIA High Definition Audio",
			Manufacturer:  "NVIDIA",
			DeviceType:    "playback",
			DriverVersion: fmt.Sprintf("%d.%d.%d", rng.IntN(10), rng.IntN(30), rng.IntN(30)),
			Serial:        "",
		},
		{
			Name:          "Microphone (Realtek Audio)",
			Manufacturer:  "Realtek",
			DeviceType:    "capture",
			DriverVersion: fmt.Sprintf("%d.%d.%d.%d", rng.IntN(10), rng.IntN(300), rng.IntN(300), rng.IntN(100)),
			Serial:        "",
		},
	}
}

func randomWebcams(rng *mrand.Rand) []model.Webcam {
	if rng.IntN(3) == 0 {
		return nil
	}
	return []model.Webcam{
		{
			Name:          pick(rng, []string{"Logitech HD Pro Webcam C920", "Logitech BRIO 4K", "Microsoft LifeCam HD-3000", "Razer Kiyo Pro", "Elgato Facecam"}),
			Manufacturer:  pick(rng, []string{"Logitech", "Microsoft", "Razer", "Elgato"}),
			Resolution:    pick(rng, []string{"1920x1080", "3840x2160", "1280x720"}),
			MaxFPS:        pick(rng, []int{30, 60}),
			Microphone:    rng.IntN(2) == 0,
			IR:            rng.IntN(3) == 0,
			DriverVersion: fmt.Sprintf("%d.%d.%d", rng.IntN(20), rng.IntN(20), rng.IntN(20)),
			Serial:        randSerial(rng, "CAM"),
		},
	}
}

var usbCatalog = []struct {
	name  string
	vid   string
	pid   string
	speed string
	class string
}{
	{"USB Composite Device", "046D", "C543", "High-Speed", "HID"},
	{"USB Mass Storage Device", "0781", "5581", "SuperSpeed", "Mass Storage"},
	{"USB Human Interface Device", "045E", "0918", "Full-Speed", "HID"},
	{"USB4 Root Hub", "8086", "15EB", "SuperSpeedPlus", "Hub"},
	{"xHCI Host Controller", "1022", "43B9", "SuperSpeedPlus", "Host controller"},
	{"USB Receiver (Wireless)", "046D", "C548", "Full-Speed", "HID"},
	{"Webcam", "046D", "085D", "High-Speed", "Image"},
	{"USB Audio Device", "1038", "1322", "Full-Speed", "Audio"},
}

func randomUSB(rng *mrand.Rand) []model.USBDevice {
	n := 2 + rng.IntN(4)
	var out []model.USBDevice
	used := map[int]bool{}
	for len(out) < n {
		idx := rng.IntN(len(usbCatalog))
		if used[idx] && len(used) < len(usbCatalog) {
			continue
		}
		used[idx] = true
		u := usbCatalog[idx]
		out = append(out, model.USBDevice{
			Name:        u.name,
			VendorID:    u.vid,
			ProductID:   u.pid,
			Revision:    fmt.Sprintf("1.%02d", rng.IntN(100)),
			Speed:       u.speed,
			Serial:      randSerial(rng, ""),
			Port:        fmt.Sprintf("Port_%02d", 1+rng.IntN(12)),
			Class:       u.class,
			IsHub:       u.class == "Hub" || u.class == "Host controller",
			PowerDrawmA: 100 + rng.IntN(900),
		})
	}
	return out
}

var keyboardCatalog = []struct {
	name string
	mfr  string
	wire bool
}{
	{"Keychron K2 Wireless Keyboard", "Keychron", true},
	{"Logitech G715 Gaming Keyboard", "Logitech", true},
	{"Corsair K70 RGB MK.2", "Corsair", false},
	{"Razer BlackWidow V4", "Razer", false},
	{"Apple Magic Keyboard", "Apple", true},
	{"Logitech MX Keys", "Logitech", true},
}

var mouseCatalog = []struct {
	name string
	mfr  string
	wire bool
}{
	{"Logitech G Pro X Superlight", "Logitech", true},
	{"Razer Viper V3 Pro", "Razer", true},
	{"Logitech MX Master 3S", "Logitech", true},
	{"Corsair DARK CORE RGB PRO", "Corsair", true},
	{"Apple Magic Mouse", "Apple", true},
	{"SteelSeries Rival 5", "SteelSeries", false},
}

func randomPeripherals(rng *mrand.Rand, style string) *model.Peripherals {
	kb := pick(rng, keyboardCatalog)
	ms := pick(rng, mouseCatalog)
	per := &model.Peripherals{
		Keyboards: []model.Peripheral{{
			Name:            kb.name,
			Manufacturer:    kb.mfr,
			DeviceID:        "0x" + randHex(rng, 4),
			Serial:          randSerial(rng, "KB"),
			FirmwareVersion: fmt.Sprintf("%d.%d", rng.IntN(20), rng.IntN(20)),
			Wireless:        kb.wire,
			BatteryLevel:    map[bool]int{true: 20 + rng.IntN(80), false: 0}[kb.wire],
		}},
		Mice: []model.Peripheral{{
			Name:            ms.name,
			Manufacturer:    ms.mfr,
			DeviceID:        "0x" + randHex(rng, 4),
			Serial:          randSerial(rng, "MS"),
			FirmwareVersion: fmt.Sprintf("%d.%d", rng.IntN(20), rng.IntN(20)),
			Wireless:        ms.wire,
			BatteryLevel:    map[bool]int{true: 20 + rng.IntN(80), false: 0}[ms.wire],
		}},
	}
	if style != "laptop" {
		per.Other = append(per.Other, model.Peripheral{
			Name:         "USB Composite Device",
			Manufacturer: "Generic",
			DeviceID:     "0x" + randHex(rng, 4),
			Serial:       randSerial(rng, ""),
			Wireless:     false,
		})
	}
	return per
}

// randomIdentifiers builds the machine-identity block of a random profile.
//
// Field policy (the "no drift" rule): a field is populated only when apply
// writes it to the system, or when it is a derivation detect performs the same
// way on read-back. A fabricated value for anything else is a trace — a fresh
// post-reboot scan cannot reproduce it, so the saved report and the rescanned
// report disagree and the diff proves tampering. Fields detect never populates
// (BootFrom, PrimaryDNS, WindowsProductID2) and fields the kernel or the live
// system owns (OSBuild, Workgroup, Domain) stay empty so mergeIdentifiers
// carries the real values through.
func randomIdentifiers(rng *mrand.Rand, hostname string, bios *model.BIOS, adapters []model.Adapter) *model.Identifiers {
	name := hostname
	if name == "" {
		prefixes := []string{"DESKTOP", "LAPTOP", "WORKSTATION", "SERVER", "PC"}
		name = fmt.Sprintf("%s-%s", pick(rng, prefixes), randHex(rng, 7))
	}
	// WMI's IdentifyingNumber feeds BOTH ComputerSystemSKU and ProductID on
	// read-back (see detect_windows_devices.go), and the SMBIOS Type 1 SKU
	// patch carries ComputerSystemSKU — so the two must hold the same value
	// or the report disagrees with WMI after a reboot.
	sku := fmt.Sprintf("20%s%d", randHex(rng, 4), 1+rng.IntN(9))
	return &model.Identifiers{
		// Firmware-shaped v1 UUID: timestamp anchored to the BIOS date, node
		// copied from the primary adapter's burned-in MAC (see random_uuid.go).
		ComputerSystemUUID: randSystemUUID(rng, bios.Date, primaryNodeMAC(adapters)),
		ComputerSystemSKU:  sku,
		// detect derives BIOSLicense from Win32_BIOS.SerialNumber — the Type 1
		// serial the driver patches — so mirror that derivation exactly.
		BIOSLicense: bios.Serial,
		MachineGUID: randMachineGUID(rng),
		ProductID:   sku,
		// OSBuild: the kernel build (RtlGetVersion) cannot be spoofed, so a
		// fabricated CurrentBuild would contradict it; empty keeps the real
		// build, which is also the bare WMI BuildNumber detect reports.
		OSBuild: "",
		// InstallationDate is written to CurrentVersion\InstallDate and read
		// back through Win32_OperatingSystem.InstallDate as YYYY-MM-DD.
		InstallationDate: fmt.Sprintf("20%02d-%02d-%02d", 21+rng.IntN(5), 1+rng.IntN(12), 1+rng.IntN(28)),
		BootFrom:         "",
		WindowsProductID: randWindowsProductID(rng),
		// WindowsProductID2, BootFrom, PrimaryDNS: detect never populates
		// these on any machine; a random value here is the one thing a fresh
		// scan could never reproduce.
		WindowsProductID2: "",
		Domain:            "",
		// Workgroup comes from the live join information, which apply does not
		// rewrite; claiming "WORKGROUP" would drift on custom-workgroup hosts.
		Workgroup:    "",
		ComputerName: name,
		PrimaryDNS:   "",
	}
}

func randomSensors(rng *mrand.Rand, cpu *model.CPU, gpu *model.GPU) *model.Sensors {
	baseTemp := func(lo, hi float64) []model.Reading {
		return []model.Reading{
			{Name: "CPU Package", Value: cpu.TempC, Unit: "°C", High: 95, Critical: 100},
			{Name: "CPU Core Max", Value: cpu.TempC + 3 + rng.Float64()*5, Unit: "°C", High: 95, Critical: 100},
			{Name: "GPU Temperature", Value: gpu.TempC, Unit: "°C", High: 83, Critical: 91},
			{Name: "GPU Hot Spot", Value: gpu.TempC + 8 + rng.Float64()*6, Unit: "°C", High: 105, Critical: 110},
			{Name: "Motherboard", Value: 28 + rng.Float64()*14, Unit: "°C", High: 60, Critical: 75},
			{Name: "SSD Composite", Value: 32 + rng.Float64()*16, Unit: "°C", High: 70, Critical: 80},
			{Name: "VRM", Value: 45 + rng.Float64()*25, Unit: "°C", High: 110, Critical: 125},
			{Name: "Ambient", Value: 22 + rng.Float64()*6, Unit: "°C", High: 40, Critical: 50},
		}
	}
	return &model.Sensors{
		Temperatures: baseTemp(0, 0),
		Voltages: []model.Reading{
			{Name: "CPU Core Voltage (Vcore)", Value: cpu.Voltage, Unit: "V", High: 1.45, Critical: 1.5},
			{Name: "+12V Rail", Value: 11.8 + rng.Float64()*0.5, Unit: "V", High: 12.6, Critical: 13},
			{Name: "+5V Rail", Value: 4.95 + rng.Float64()*0.15, Unit: "V", High: 5.25, Critical: 5.5},
			{Name: "+3.3V Rail", Value: 3.26 + rng.Float64()*0.1, Unit: "V", High: 3.47, Critical: 3.6},
			{Name: "DRAM Voltage", Value: 1.2 + rng.Float64()*0.2, Unit: "V", High: 1.45, Critical: 1.5},
			{Name: "Battery Voltage", Value: 15.2 + rng.Float64()*2.4, Unit: "V", High: 17.6, Critical: 18},
		},
		PowerDraws: []model.Reading{
			{Name: "CPU Package Power", Value: cpu.PackagePowerW, Unit: "W", High: cpu.TDPW * 1.2, Critical: cpu.TDPW * 1.5},
			{Name: "GPU Power", Value: gpu.PowerDrawW, Unit: "W", High: gpu.TDPW * 1.15, Critical: gpu.TDPW * 1.4},
			{Name: "Total System Power", Value: cpu.PackagePowerW + gpu.PowerDrawW + 45 + rng.Float64()*50, Unit: "W", High: 900, Critical: 1000},
			{Name: "DRAM Power", Value: 3 + rng.Float64()*5, Unit: "W", High: 20, Critical: 30},
			{Name: "Storage Power", Value: 2 + rng.Float64()*6, Unit: "W", High: 25, Critical: 35},
		},
		ClockSpeeds: []model.Reading{
			{Name: "CPU Core 0", Value: cpu.BaseClockMHz + rng.Float64()*(cpu.BoostClockMHz-cpu.BaseClockMHz), Unit: "MHz", High: cpu.BoostClockMHz, Critical: cpu.BoostClockMHz * 1.1},
			{Name: "CPU All-Core", Value: cpu.BaseClockMHz * (0.9 + rng.Float64()*0.2), Unit: "MHz", High: cpu.BaseClockMHz * 1.3, Critical: cpu.BoostClockMHz},
			{Name: "GPU Core", Value: gpu.CoreClockMHz + rng.Float64()*(gpu.BoostClockMHz-gpu.CoreClockMHz), Unit: "MHz", High: gpu.BoostClockMHz, Critical: gpu.BoostClockMHz * 1.1},
			{Name: "Memory", Value: float64(1 + rng.IntN(4)*100), Unit: "GHz", High: 8, Critical: 9},
		},
		FanSpeeds: []model.Reading{
			{Name: "CPU Fan", Value: 800 + rng.Float64()*1200, Unit: "RPM", High: 2000, Critical: 2500},
			{Name: "Case Fans", Value: 600 + rng.Float64()*900, Unit: "RPM", High: 1800, Critical: 2200},
			{Name: "GPU Fans", Value: 0 + rng.Float64()*1800, Unit: "RPM", High: 2500, Critical: 3000},
			{Name: "PSU Fan", Value: 0 + rng.Float64()*1400, Unit: "RPM", High: 1800, Critical: 2200},
		},
	}
}

func randomHealth(rng *mrand.Rand) *model.Health {
	comps := []model.HealthEntry{
		{Component: "CPU", Status: "Healthy", HealthPercent: float64(98 + rng.IntN(3)), EstLifespanDays: 365 * 10, PowerOnHours: int64(rng.IntN(40000)), ErrorCount: 0, Notes: "No throttling events"},
		{Component: "GPU", Status: "Healthy", HealthPercent: float64(95 + rng.IntN(6)), EstLifespanDays: 365 * (4 + rng.IntN(5)), PowerOnHours: int64(rng.IntN(30000)), ErrorCount: 0, Notes: "Fan bearings nominal"},
		{Component: "System RAM", Status: "Healthy", HealthPercent: 99, EstLifespanDays: 365 * 12, PowerOnHours: int64(rng.IntN(40000)), ErrorCount: rng.IntN(2), Notes: "No ECC errors"},
		{Component: "Boot Drive", Status: "Healthy", HealthPercent: float64(90 + rng.IntN(10)), EstLifespanDays: 365 * (5 + rng.IntN(6)), PowerOnHours: int64(rng.IntN(45000)), ErrorCount: rng.IntN(3), Notes: "Wear under 10%"},
		{Component: "Battery", Status: "Healthy", HealthPercent: float64(75 + rng.IntN(25)), EstLifespanDays: 365 * (2 + rng.IntN(3)), PowerOnHours: int64(rng.IntN(20000)), ErrorCount: 0, Notes: "Cycle count moderate"},
		{Component: "PSU", Status: "Healthy", HealthPercent: float64(96 + rng.IntN(5)), EstLifespanDays: 365 * 10, PowerOnHours: int64(rng.IntN(40000)), ErrorCount: 0, Notes: "Voltage rails stable"},
	}
	for i := range comps {
		if rng.IntN(10) == 0 {
			comps[i].Status = "Warning"
			comps[i].HealthPercent -= 15
			comps[i].Notes = "Check SMART attributes"
		}
	}
	return &model.Health{
		Overall:        "Healthy",
		UptimeHours:    float64(rng.IntN(2000)),
		BootCount:      10 + rng.IntN(500),
		CriticalErrors: 0,
		Components:     comps,
	}
}
