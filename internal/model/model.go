// Package model defines the complete hardware data model used by Spoofer.
// Every hardware category the spoofer can inventory and spoof is described here.
package model

// Report is the top-level hardware inventory / spoofing document.
type Report struct {
	SchemaVersion int         `json:"schemaVersion"`
	GeneratedAt   string      `json:"generatedAt"`
	Host          HostInfo    `json:"host"`
	CPU           CPU         `json:"cpu"`
	GPU           GPU         `json:"gpu"`
	RAM           RAM         `json:"ram"`
	NPU           NPU         `json:"npu"`
	Storage       Storage     `json:"storage"`
	Motherboard   Motherboard `json:"motherboard"`
	BIOS          BIOS        `json:"bios"`
	TPM           TPM         `json:"tpm"`
	PCIe          PCIe        `json:"pcie"`
	Power         Power       `json:"power"`
	Cooling       Cooling     `json:"cooling"`
	Batteries     []Battery   `json:"batteries"`
	Network       Network     `json:"network"`
	Displays      []Display   `json:"displays"`
	Audio         []Audio     `json:"audio"`
	Webcams       []Webcam    `json:"webcams"`
	USB           []USBDevice `json:"usb"`
	Peripherals   Peripherals `json:"peripherals"`
	Identifiers   Identifiers `json:"identifiers"`
	Sensors       Sensors     `json:"sensors"`
	Health        Health      `json:"health"`
}

// HostInfo describes the machine running Spoofer (used to label real vs spoofed output).
type HostInfo struct {
	OS          string `json:"os"`
	Platform    string `json:"platform"`
	Hostname    string `json:"hostname"`
	Arch        string `json:"arch"`
	Source      string `json:"source"` // "real" | "spoofed" | "profile"
	ProfileName string `json:"profileName,omitempty"`
}

// CPU describes the central processing unit and its sockets/cores.
type CPU struct {
	Model             string   `json:"model"`
	Vendor            string   `json:"vendor"`
	Family            string   `json:"family"`
	Processor         string   `json:"processor"` // e.g. "Intel64 Family 6 Model 151"
	Revision          string   `json:"revision"`
	Codename          string   `json:"codename"`
	Sockets           int      `json:"sockets"`
	CoresPerSocket    int      `json:"coresPerSocket"`
	ThreadsPerCore    int      `json:"threadsPerCore"`
	LogicalProcessors int      `json:"logicalProcessors"`
	BaseClockMHz      float64  `json:"baseClockMHz"`
	BoostClockMHz     float64  `json:"boostClockMHz"`
	L1CacheKB         float64  `json:"l1CacheKB"`
	L2CacheKB         float64  `json:"l2CacheKB"`
	L3CacheKB         float64  `json:"l3CacheKB"`
	CacheLineBytes    int      `json:"cacheLineBytes"`
	Voltage           float64  `json:"voltage"`
	PackagePowerW     float64  `json:"packagePowerW"`
	TDPW              float64  `json:"tdpW"`
	TempC             float64  `json:"tempC"`
	Serial            string   `json:"serial"`
	Lot               string   `json:"lot"`
	MicrocodeUpdate   string   `json:"microcodeUpdate"`
	Flags             []string `json:"flags"`
	Virtualization    bool     `json:"virtualization"`
	Features          []string `json:"features"`
}

// GPU describes a graphics processing unit.
type GPU struct {
	Name              string  `json:"name"`
	Vendor            string  `json:"vendor"`
	VendorID          string  `json:"vendorId"`
	DeviceID          string  `json:"deviceId"`
	Revision          string  `json:"revision"`
	SubSysVendorID    string  `json:"subSysVendorId,omitempty"` // PCI config 0x2C, e.g. "1462"
	SubSysDeviceID    string  `json:"subSysDeviceId,omitempty"` // PCI config 0x2E, e.g. "878C"
	MemoryMB          int     `json:"memoryMB"`
	MemoryType        string  `json:"memoryType"` // GDDR6, GDDR6X, HBM2e...
	DriverVersion     string  `json:"driverVersion"`
	DriverDate        string  `json:"driverDate"`
	CoreClockMHz      float64 `json:"coreClockMHz"`
	MemoryClockMHz    float64 `json:"memoryClockMHz"`
	BoostClockMHz     float64 `json:"boostClockMHz"`
	TDPW              float64 `json:"tdpW"`
	TempC             float64 `json:"tempC"`
	FanPercent        float64 `json:"fanPercent"`
	PowerDrawW        float64 `json:"powerDrawW"`
	PCIeGen           string  `json:"pcieGen"`
	PCIeLinkWidth     int     `json:"pcieLinkWidth"`
	Resolution        string  `json:"resolution"`
	MonitorsConnected int     `json:"monitorsConnected"`
	Serial            string  `json:"serial"`
	BIOSVersion       string  `json:"biosVersion"`
	Architecture      string  `json:"architecture"` // Turing, Ampere, Ada...
	ShaderUnits       int     `json:"shaderUnits"`
}

// RAM describes installed physical memory.
type RAM struct {
	TotalGB           float64        `json:"totalGB"`
	SpeedMHz          int            `json:"speedMHz"`
	Type              string         `json:"type"` // DDR4, DDR5, LPDDR5...
	ECC               bool           `json:"ecc"`
	FormFactor        string         `json:"formFactor"`
	Modules           []MemoryModule `json:"modules"`
	Voltage           float64        `json:"voltage"`
	TempC             float64        `json:"tempC"`
	MaxCapacityGB     int            `json:"maxCapacityGB"`
	SlotsUsed         int            `json:"slotsUsed"`
	SocketDesignation string         `json:"socketDesignation"`
	Manufacturer      string         `json:"manufacturer"`
}

// MemoryModule is one physical RAM stick.
type MemoryModule struct {
	DeviceLocator string  `json:"deviceLocator"`
	BankLabel     string  `json:"bankLabel"`
	Manufacturer  string  `json:"manufacturer"`
	PartNumber    string  `json:"partNumber"`
	SerialNumber  string  `json:"serialNumber"`
	CapacityGB    float64 `json:"capacityGB"`
	SpeedMHz      int     `json:"speedMHz"`
	ConfiguredMHz int     `json:"configuredMHz"`
	Voltage       float64 `json:"voltage"`
	AssetTag      string  `json:"assetTag"`
}

// NPU describes a neural processing unit (AI accelerator).
type NPU struct {
	Name          string  `json:"name"`
	Vendor        string  `json:"vendor"`
	DeviceID      string  `json:"deviceId"`
	TOPS          float64 `json:"tops"` // INT8 trillion operations per second
	ClockMHz      float64 `json:"clockMHz"`
	MemoryMB      int     `json:"memoryMB"`
	DriverVersion string  `json:"driverVersion"`
	TDPW          float64 `json:"tdpW"`
	TempC         float64 `json:"tempC"`
	Architecture  string  `json:"architecture"`
	Present       bool    `json:"present"`
}

// Storage describes all storage controllers, drives and volumes.
type Storage struct {
	Drives      []Drive      `json:"drives"`
	Volumes     []Volume     `json:"volumes"`
	Controllers []Controller `json:"controllers"`
}

// Drive is one physical disk.
type Drive struct {
	Name                    string  `json:"name"`
	Model                   string  `json:"model"`
	Serial                  string  `json:"serial"`
	Firmware                string  `json:"firmware"`
	Interface               string  `json:"interface"` // NVMe, SATA, SCSI, USB, eMMC...
	MediaType               string  `json:"mediaType"` // HDD, SSD, NVMe SSD, External HDD...
	RPM                     int     `json:"rpm"`
	CapacityGB              float64 `json:"capacityGB"`
	Partitions              int     `json:"partitions"`
	FirmwareDate            string  `json:"firmwareDate"`
	TempC                   float64 `json:"tempC"`
	PowerDrawW              float64 `json:"powerDrawW"`
	Health                  string  `json:"health"`
	WearPercent             float64 `json:"wearPercent"`
	PowerOnHours            int64   `json:"powerOnHours"`
	DataWrittenTB           float64 `json:"dataWrittenTB"`
	DataReadTB              float64 `json:"dataReadTB"`
	ReallocatedSectors      int64   `json:"reallocatedSectors"`
	PendingSectors          int64   `json:"pendingSectors"`
	CorrectionUncorrectable int64   `json:"correctionUncorrectable"`
	CommandTimeouts         int64   `json:"commandTimeouts"`
	SmartEnabled            bool    `json:"smartEnabled"`
	EncryptionCapable       bool    `json:"encryptionCapable"`
	IsExternal              bool    `json:"isExternal"`
}

// Volume is a filesystem volume.
type Volume struct {
	Drive      string  `json:"drive"`
	FileSystem string  `json:"fileSystem"`
	CapacityGB float64 `json:"capacityGB"`
	FreeGB     float64 `json:"freeGB"`
	Label      string  `json:"label"`
	Serial     string  `json:"serial,omitempty"` // NTFS/FAT/exFAT volume serial, 8 hex chars (e.g. "A1B2C3D4")
}

// Controller is a storage controller (SATA, NVMe, RAID...).
type Controller struct {
	Name     string `json:"name"`
	Driver   string `json:"driver"`
	Type     string `json:"type"`
	Firmware string `json:"firmware"`
}

// Motherboard describes the baseboard / chassis.
type Motherboard struct {
	Manufacturer string   `json:"manufacturer"`
	Model        string   `json:"model"`
	Version      string   `json:"version"`
	Serial       string   `json:"serial"`
	UUID         string   `json:"uuid"`
	ChassisType  string   `json:"chassisType"`
	AssetTag     string   `json:"assetTag"`
	Features     []string `json:"features"`
}

// BIOS describes firmware (legacy BIOS and UEFI).
type BIOS struct {
	Vendor        string   `json:"vendor"`
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Date          string   `json:"date"`
	Serial        string   `json:"serial"`
	SMBIOSVersion string   `json:"smbiosVersion"`
	FirmwareType  string   `json:"firmimeType"` // Legacy BIOS or UEFI
	SecureBoot    bool     `json:"secureBoot"`
	Features      []string `json:"features"`
	ACPIVendor    string   `json:"acpiVendor"`
	APICVersion   string   `json:"apicVersion"`
}

// TPM describes the trusted platform module.
type TPM struct {
	Present         bool   `json:"present"`
	SpecVersion     string `json:"specVersion"`
	Manufacturer    string `json:"manufacturer"`
	ManufacturerID  string `json:"manufacturerId"`
	PresenceLatency string `json:"presenceLatency"`
	FirmwareVersion string `json:"firmwareVersion"`
	Enabled         bool   `json:"enabled"`
	Activated       bool   `json:"activated"`
	Owned           bool   `json:"owned"`
}

// PCIe describes the PCI Express root complex and installed cards.
type PCIe struct {
	Version string       `json:"version"` // e.g. 4.0, 5.0
	Devices []PCIeDevice `json:"devices"`
}

// PCIeDevice is one device on the PCI/PCIe bus.
type PCIeDevice struct {
	VendorID    string `json:"vendorId"`
	DeviceID    string `json:"deviceId"`
	SubsystemID string `json:"subsystemId"`
	Revision    string `json:"revision"`
	Class       string `json:"class"`
	Name        string `json:"name"`
	Slot        string `json:"slot"`
	LaneWidth   int    `json:"laneWidth"`
	LinkGen     string `json:"linkGen"`
	Driver      string `json:"driver"`
	IRQ         int    `json:"irq"`
}

// Power describes the power supply unit and power delivery.
type Power struct {
	PSUModel       string  `json:"psuModel"`
	PSUVendor      string  `json:"psuVendor"`
	PSUWattage     int     `json:"psuWattage"`
	PSUEfficiency  string  `json:"psuEfficiency"` // 80 Plus Bronze/Gold/Platinum...
	PSUSerial      string  `json:"psuSerial"`
	PSUFanless     bool    `json:"psuFanless"`
	SystemPowerW   float64 `json:"systemPowerW"`
	Rail12V        float64 `json:"rail12V"`
	Rail5V         float64 `json:"rail5V"`
	Rail3_3V       float64 `json:"rail3_3V"`
	BatteryPresent bool    `json:"batteryPresent"`
}

// Cooling describes fans and cooling.
type Cooling struct {
	Fans []Fan `json:"fans"`
}

// Fan is one cooling fan.
type Fan struct {
	Name        string  `json:"name"`
	RPM         int     `json:"rpm"`
	MaxRPM      int     `json:"maxRPM"`
	Size        string  `json:"size"`
	Type        string  `json:"type"` // case, CPU, GPU, chassis, pump
	Voltage     float64 `json:"voltage"`
	BearingType string  `json:"bearingType"`
	TempC       float64 `json:"tempC"`
	FailureDays int     `json:"failureDays"` // estimated MTTF remaining
}

// Battery describes a battery (laptop, UPS, peripheral).
type Battery struct {
	Name                  string  `json:"name"`
	Manufacturer          string  `json:"manufacturer"`
	Serial                string  `json:"serial"`
	Chemistry             string  `json:"chemistry"` // Li-ion, LiPo...
	DesignCapacitymAh     int     `json:"designCapacitymAh"`
	FullChargeCapacitymAh int     `json:"fullChargeCapacitymAh"`
	CurrentCapacitymAh    int     `json:"currentCapacitymAh"`
	Voltage               float64 `json:"voltage"`
	CycleCount            int     `json:"cycleCount"`
	HealthPercent         float64 `json:"healthPercent"`
	TempC                 float64 `json:"tempC"`
	Status                string  `json:"status"` // charging, discharging, full
	TimeRemainingMin      int     `json:"timeRemainingMin"`
}

// Network describes all network adapters.
type Network struct {
	Adapters []Adapter `json:"adapters"`
}

// Adapter is one Ethernet / Wi-Fi / Bluetooth adapter.
type Adapter struct {
	Name             string   `json:"name"`
	AdapterType      string   `json:"adapterType"` // Ethernet, Wi-Fi, Bluetooth, Cellular, VPN
	Manufacturer     string   `json:"manufacturer"`
	GUID             string   `json:"guid,omitempty"` // network interface GUID ({...}), Windows only
	MAC              string   `json:"mac"`
	PermanentMAC     string   `json:"permanentMAC"`
	LinkSpeedMbps    int      `json:"linkSpeedMbps"`
	Status           string   `json:"status"`
	FirmwareVersion  string   `json:"firmwareVersion"`
	DriverVersion    string   `json:"driverVersion"`
	WiFiStandard     string   `json:"wifiStandard"`
	FrequencyBands   []string `json:"frequencyBands"`
	Channels         int      `json:"channels"`
	BluetoothVersion string   `json:"bluetoothVersion"`
	Serial           string   `json:"serial"`
}

// Display describes a connected monitor.
type Display struct {
	Name           string  `json:"name"`
	Manufacturer   string  `json:"manufacturer"`
	ProductCode    string  `json:"productCode"`
	Serial         string  `json:"serial"`
	Resolution     string  `json:"resolution"`
	RefreshHz      int     `json:"refreshHz"`
	DiagonalInches float64 `json:"diagonalInches"`
	PanelType      string  `json:"panelType"`   // IPS, VA, OLED...
	ConnectedTo    string  `json:"connectedTo"` // GPU name
	HDR            bool    `json:"hdr"`
}

// Audio describes an audio device.
type Audio struct {
	Name          string `json:"name"`
	Manufacturer  string `json:"manufacturer"`
	DeviceType    string `json:"deviceType"` // playback, capture, MIDI
	DriverVersion string `json:"driverVersion"`
	Serial        string `json:"serial"`
}

// Webcam describes a camera device.
type Webcam struct {
	Name          string `json:"name"`
	Manufacturer  string `json:"manufacturer"`
	Resolution    string `json:"resolution"`
	MaxFPS        int    `json:"maxFPS"`
	Microphone    bool   `json:"microphone"`
	IR            bool   `json:"ir"`
	DriverVersion string `json:"driverVersion"`
	Serial        string `json:"serial"`
}

// USBDevice is a device on the USB bus.
type USBDevice struct {
	Name        string `json:"name"`
	VendorID    string `json:"vendorId"`
	ProductID   string `json:"productId"`
	Revision    string `json:"revision"`
	Speed       string `json:"speed"` // Low, Full, High, Super, SuperPlus
	Serial      string `json:"serial"`
	Port        string `json:"port"`
	Class       string `json:"class"`
	IsHub       bool   `json:"isHub"`
	PowerDrawmA int    `json:"powerDrawmA"`
}

// Peripherals describes HID and other peripherals.
type Peripherals struct {
	Keyboards []Peripheral `json:"keyboards"`
	Mice      []Peripheral `json:"mice"`
	Other     []Peripheral `json:"other"`
}

// Peripheral is a keyboard, mouse or other HID device.
type Peripheral struct {
	Name            string `json:"name"`
	Manufacturer    string `json:"manufacturer"`
	DeviceID        string `json:"deviceId"`
	Serial          string `json:"serial"`
	FirmwareVersion string `json:"firmwareVersion"`
	Wireless        bool   `json:"wireless"`
	BatteryLevel    int    `json:"batteryLevel"`
}

// Identifiers groups every machine-level identifier and serial number.
type Identifiers struct {
	ComputerSystemUUID string `json:"computerSystemUUID"`
	ComputerSystemSKU  string `json:"computerSystemSKU"`
	BIOSLicense        string `json:"biosLicense"`
	MachineGUID        string `json:"machineGUID"`
	ProductID          string `json:"productID"`
	OSBuild            string `json:"osBuild"`
	InstallationDate   string `json:"installationDate"`
	BootFrom           string `json:"bootFrom"`
	WindowsProductID   string `json:"windowsProductID"`
	WindowsProductID2  string `json:"windowsProductId2"`
	Domain             string `json:"domain"`
	Workgroup          string `json:"workgroup"`
	ComputerName       string `json:"computerName"`
	PrimaryDNS         string `json:"primaryDNS"`
}

// Sensors groups live sensor readings (temperature, voltage, power, clocks).
type Sensors struct {
	Temperatures []Reading `json:"temperatures"`
	Voltages     []Reading `json:"voltages"`
	PowerDraws   []Reading `json:"powerDraws"`
	ClockSpeeds  []Reading `json:"clockSpeeds"`
	FanSpeeds    []Reading `json:"fanSpeeds"`
}

// Reading is one sensor value.
type Reading struct {
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Unit     string  `json:"unit"`
	High     float64 `json:"high"` // alarm threshold
	Critical float64 `json:"critical"`
}

// Health groups hardware health, lifespan and usage statistics.
type Health struct {
	Overall        string        `json:"overall"`
	UptimeHours    float64       `json:"uptimeHours"`
	BootCount      int           `json:"bootCount"`
	CriticalErrors int           `json:"criticalErrors"`
	Components     []HealthEntry `json:"components"`
}

// HealthEntry is per-component health info.
type HealthEntry struct {
	Component       string  `json:"component"`
	Status          string  `json:"status"` // Healthy, Warning, Failing, Unknown
	HealthPercent   float64 `json:"healthPercent"`
	EstLifespanDays int     `json:"estLifespanDays"`
	PowerOnHours    int64   `json:"powerOnHours"`
	ErrorCount      int     `json:"errorCount"`
	Notes           string  `json:"notes"`
}
