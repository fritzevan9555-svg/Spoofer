package spoof

import (
	"fmt"
	mrand "math/rand/v2"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

type driveCandidate struct {
	model    string
	iface    string
	media    string
	capGB    []float64
	rpm      int
	nvme     bool
	external bool
	hdd      bool
}

var driveCatalog = []driveCandidate{
	{model: "Samsung SSD 990 PRO 2TB", iface: "NVMe", media: "NVMe SSD", capGB: []float64{1000, 2000, 4000}, nvme: true},
	{model: "Samsung SSD 980 PRO 1TB", iface: "NVMe", media: "NVMe SSD", capGB: []float64{500, 1000, 2000}, nvme: true},
	{model: "Western Digital Black SN850X 2TB", iface: "NVMe", media: "NVMe SSD", capGB: []float64{1000, 2000, 4000}, nvme: true},
	{model: "Crucial P3 Plus 4TB", iface: "NVMe", media: "NVMe SSD", capGB: []float64{2000, 4000}, nvme: true},
	{model: "Seagate FireCuda 530 2TB", iface: "NVMe", media: "NVMe SSD", capGB: []float64{1000, 2000, 4000}, nvme: true},
	{model: "Samsung 870 EVO 2TB", iface: "SATA", media: "SATA SSD", capGB: []float64{500, 1000, 2000, 4000}},
	{model: "Crucial MX500 1TB", iface: "SATA", media: "SATA SSD", capGB: []float64{500, 1000, 2000}},
	{model: "Western Digital Blue 3D NAND 2TB", iface: "SATA", media: "SATA SSD", capGB: []float64{1000, 2000}},
	{model: "Seagate Barracuda 4TB", iface: "SATA", media: "HDD", capGB: []float64{2000, 4000, 8000}, rpm: 5400, hdd: true},
	{model: "Western Digital Blue 2TB", iface: "SATA", media: "HDD", capGB: []float64{1000, 2000}, rpm: 7200, hdd: true},
	{model: "Toshiba X300 8TB", iface: "SATA", media: "HDD", capGB: []float64{4000, 8000}, rpm: 7200, hdd: true},
	{model: "Seagate Expansion 5TB", iface: "USB", media: "External HDD", capGB: []float64{2000, 4000, 5000}, rpm: 5400, external: true, hdd: true},
	{model: "Samsung T9 Portable SSD 2TB", iface: "USB", media: "External NVMe SSD", capGB: []float64{1000, 2000, 4000}, nvme: true, external: true},
	{model: "SanDisk Extreme Portable SSD 1TB", iface: "USB", media: "External SSD", capGB: []float64{500, 1000, 2000}, external: true},
	{model: "LaCie Rugged SSD Pro 4TB", iface: "Thunderbolt", media: "External NVMe SSD", capGB: []float64{2000, 4000}, nvme: true, external: true},
	{model: "Intel SSD DC P4510 4TB", iface: "NVMe", media: "NVMe SSD", capGB: []float64{2000, 4000, 8000}, nvme: true},
}

func randomStorage(rng *mrand.Rand, style string) *model.Storage {
	var drives []model.Drive
	boot := pick(rng, driveCatalog)
	if style == "server" {
		boot = driveCandidate{
			model: "Samsung SSD 910 PRO 4TB", iface: "NVMe", media: "NVMe SSD",
			capGB: []float64{2000, 4000, 8000}, nvme: true,
		}
	}
	drives = append(drives, makeDrive(rng, boot, false))
	nExtra := rng.IntN(3)
	for i := 0; i < nExtra; i++ {
		d := pick(rng, driveCatalog)
		drives = append(drives, makeDrive(rng, d, d.external))
	}
	return &model.Storage{
		Drives: drives,
		Volumes: []model.Volume{
			// Drive letter must be a real volume for boot-sector patching;
			// mergeStorage maps this onto the machine's actual C: volume.
			{Drive: "C:", FileSystem: "NTFS", CapacityGB: drives[0].CapacityGB, FreeGB: drives[0].CapacityGB * (0.2 + rng.Float64()*0.6), Label: "System", Serial: randHex(rng, 8)},
		},
		Controllers: []model.Controller{
			{Name: "Standard NVM Express Controller", Driver: "stornvme.sys", Type: "NVMe", Firmware: "N/A"},
			{Name: "Standard SATA AHCI Controller", Driver: "storahci.sys", Type: "SATA", Firmware: "N/A"},
		},
	}
}

func makeDrive(rng *mrand.Rand, c driveCandidate, external bool) model.Drive {
	cap := pick(rng, c.capGB)
	d := model.Drive{
		Model:             c.model,
		Serial:            randSerial(rng, "WD-"),
		Firmware:          fmt.Sprintf("%s%s", randHex(rng, 4), randHex(rng, 3)),
		Interface:         c.iface,
		MediaType:         c.media,
		CapacityGB:        cap,
		Partitions:        1 + rng.IntN(4),
		FirmwareDate:      fmt.Sprintf("20%02d-%02d-%02d", 21+rng.IntN(5), 1+rng.IntN(12), 1+rng.IntN(28)),
		TempC:             30 + rng.Float64()*18,
		PowerDrawW:        2 + rng.Float64()*6,
		Health:            "Healthy",
		WearPercent:       rng.Float64() * 12,
		PowerOnHours:      int64(rng.IntN(45000)),
		DataWrittenTB:     rng.Float64() * 80,
		DataReadTB:        rng.Float64() * 120,
		SmartEnabled:      true,
		EncryptionCapable: rng.IntN(2) == 0,
		IsExternal:        external,
	}
	if c.rpm > 0 {
		d.RPM = c.rpm
	}
	if rng.IntN(8) == 0 {
		d.Health = "Warning"
		d.ReallocatedSectors = int64(rng.IntN(64))
	}
	if d.WearPercent > 8 {
		d.Health = "Warning"
	}
	if c.nvme {
		d.Serial = randSerial(rng, "S") + "N" + randHex(rng, 6)
	}
	return d
}

var mbCatalog = []struct {
	vendor string
	model  string
}{
	{"ASUS", "ROG STRIX B760-F GAMING WIFI"},
	{"ASUS", "PROART X670E-CREATOR WIFI"},
	{"MSI", "MAG B650 TOMAHAWK WIFI"},
	{"MSI", "MPG Z790 CARBON WIFI"},
	{"Gigabyte", "Z790 AORUS MASTER"},
	{"Gigabyte", "B650E AORUS ELITE X AX"},
	{"ASRock", "B760 Steel Legend"},
	{"ASRock", "Z790 Taichi"},
	{"Dell", "0K2XN2 (Alienware X51)"},
	{"HP", "84B7 (OMEN 25L)"},
	{"Lenovo", "30F7 (ThinkPad T14 Gen 4)"},
	{"Supermicro", "X13SAE-F"},
	{"Tyan", "S8030 GM1NE"},
}

func randomMotherboard(rng *mrand.Rand, style string, biosDate string) *model.Motherboard {
	m := pick(rng, mbCatalog)
	return &model.Motherboard{
		Manufacturer: m.vendor,
		Model:        m.model,
		Version:      fmt.Sprintf("%d.%02d", 1+rng.IntN(3), rng.IntN(100)),
		Serial:       randSerial(rng, "MB"),
		// Firmware-shaped v1/DCE UUID stamped before the BIOS release (the
		// board cannot post-ship its own firmware); synthetic universal node
		// since no adapter MAC is in scope here.
		UUID:        randSystemUUID(rng, biosDate, ""),
		ChassisType: pick(rng, []string{"Desktop", "Tower", "Mini Tower", "Rack Mount Chassis", "Laptop"}),
		AssetTag:    "AT-" + randHex(rng, 8),
		Features:    []string{"USB 3.2 Gen 2x2", "PCIe 5.0", "M.2 NVMe", "Wi-Fi 6E", "2.5GbE LAN", "Audio CODEC"},
	}
}

var biosCatalog = []struct {
	vendor string
	name   string
}{
	{"American Megatrends Inc.", "ALASKA - 1072009"},
	{"AMI", "F70 v2.20.1277"},
	{"Phoenix Technologies Ltd", "Lenovo R2AJK30W"},
	{"Dell Inc.", "1.19.0"},
	{"HP", "F.36"},
	{"LENOVO", "N3QET47W"},
	{"Insyde Software Corp.", "INSYDE H"},
}

func randomBIOS(rng *mrand.Rand) *model.BIOS {
	b := pick(rng, biosCatalog)
	uefi := rng.IntN(10) < 9
	vendor := b.vendor
	name := b.name
	return &model.BIOS{
		Vendor:        vendor,
		Name:          name,
		Version:       fmt.Sprintf("%s.%s", randHex(rng, 2), randHex(rng, 4)),
		Date:          fmt.Sprintf("%02d/%02d/%04d", 1+rng.IntN(12), 1+rng.IntN(28), 2022+rng.IntN(4)),
		Serial:        randSerial(rng, "BIOS"),
		SMBIOSVersion: fmt.Sprintf("%d.%d", 3, rng.IntN(8)),
		FirmwareType:  "UEFI",
		SecureBoot:    uefi && rng.IntN(2) == 0,
		Features:      []string{"ACPI", "APIC", "APIC x2APIC model", "SMBIOS", "USB", "PCI", "WOL", "PXE", "Secure Boot", "TPM 2.0", "Virtualization"},
		ACPIVendor:    vendor,
		APICVersion:   fmt.Sprintf("v%x.%x", 1+rng.IntN(3), rng.IntN(16)),
	}
}

func randomTPM(rng *mrand.Rand) *model.TPM {
	return &model.TPM{
		Present:         true,
		SpecVersion:     fmt.Sprintf("2.0, 00.%02d", rng.IntN(100)),
		Manufacturer:    pick(rng, []string{"IFX", "NTC", "INTC", "STM", "WEC", "AMB"}),
		ManufacturerID:  "0x" + randHex(rng, 3),
		PresenceLatency: fmt.Sprintf("%d.%02d seconds", rng.IntN(3), rng.IntN(100)),
		FirmwareVersion: fmt.Sprintf("%d.%d.%d.%d", 7+rng.IntN(3), rng.IntN(3), rng.IntN(30), rng.IntN(30)),
		Enabled:         true,
		Activated:       true,
		Owned:           rng.IntN(4) != 0,
	}
}

func randomPCIe(rng *mrand.Rand, gpu *model.GPU) *model.PCIe {
	devices := []model.PCIeDevice{
		{
			VendorID: "0x" + randHex(rng, 4), DeviceID: "0x" + randHex(rng, 4),
			SubsystemID: "0x" + randHex(rng, 4), Revision: "0xA1",
			Class: "Display", Name: gpu.Name, Slot: "PCIe x16 (M.2? no - slot 1)",
			LaneWidth: 16, LinkGen: "4.0", Driver: gpu.Vendor + " display driver", IRQ: 32 + rng.IntN(32),
		},
		{
			VendorID: "0x8086", DeviceID: "0x" + randHex(rng, 4),
			SubsystemID: "0x" + randHex(rng, 4), Revision: "0x01",
			Class: "Network", Name: "Ethernet Controller", Slot: "Onboard",
			LaneWidth: 1, LinkGen: "1.0", Driver: "e2f.inf", IRQ: 0,
		},
		{
			VendorID: "0x1022", DeviceID: "0x" + randHex(rng, 4),
			SubsystemID: "0x1450", Revision: "0x01",
			Class: "Host bridge", Name: "Root Port", Slot: "Chipset",
			LaneWidth: 4, LinkGen: "4.0", Driver: "pci.sys", IRQ: 0,
		},
		{
			VendorID: "0x1234", DeviceID: "0x5678",
			SubsystemID: "0x1234", Revision: "0x00",
			Class: "Encryption controller", Name: "Storage Controller", Slot: "M.2",
			LaneWidth: 4, LinkGen: "4.0", Driver: "stornvme", IRQ: 0,
		},
	}
	// fix the GPU slot label
	devices[0].Slot = "PCIe x16 #1"
	if rng.IntN(2) == 0 {
		devices = append(devices, model.PCIeDevice{
			VendorID: "0x" + randHex(rng, 4), DeviceID: "0x" + randHex(rng, 4),
			SubsystemID: "0x" + randHex(rng, 4), Revision: "0x01",
			Class: "Sound", Name: "Audio device", Slot: "PCIe x1",
			LaneWidth: 1, LinkGen: "1.0", Driver: "hdac.sys", IRQ: 0,
		})
	}
	return &model.PCIe{Version: pick(rng, []string{"3.0", "4.0", "5.0"}), Devices: devices}
}
