package spoof

import (
	"fmt"
	mrand "math/rand/v2"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

type cpuCandidate struct {
	vendor   string
	model    string
	codename string
	family   string
	sockets  int
	cores    int
	threads  int
	baseMHz  float64
	boostMHz float64
	l2KB     float64
	l3KB     float64
	tdpW     float64
	voltage  float64
	server   bool
	laptop   bool
	highEnd  bool
}

var cpuCatalog = []cpuCandidate{
	{vendor: "GenuineIntel", model: "14th Gen Intel Core i9-14900K", codename: "Raptor Lake", family: "Core i9", sockets: 1, cores: 24, threads: 32, baseMHz: 3200, boostMHz: 6000, l2KB: 32, l3KB: 36864, tdpW: 125, voltage: 1.25, highEnd: true},
	{vendor: "GenuineIntel", model: "14th Gen Intel Core i7-14700K", codename: "Raptor Lake", family: "Core i7", sockets: 1, cores: 20, threads: 28, baseMHz: 3400, boostMHz: 5600, l2KB: 28, l3KB: 33792, tdpW: 125, voltage: 1.2, highEnd: true},
	{vendor: "GenuineIntel", model: "13th Gen Intel Core i5-13600K", codename: "Raptor Lake", family: "Core i5", sockets: 1, cores: 14, threads: 20, baseMHz: 3500, boostMHz: 5100, l2KB: 24, l3KB: 24576, tdpW: 125, voltage: 1.18},
	{vendor: "GenuineIntel", model: "12th Gen Intel Core i5-12400", codename: "Alder Lake", family: "Core i5", sockets: 1, cores: 6, threads: 12, baseMHz: 2500, boostMHz: 4400, l2KB: 12.5, l3KB: 18432, tdpW: 65, voltage: 1.1},
	{vendor: "GenuineIntel", model: "Xeon W9-3495X", codename: "Sapphire Rapids", family: "Xeon W", sockets: 1, cores: 56, threads: 112, baseMHz: 1900, boostMHz: 4800, l2KB: 112, l3KB: 110592, tdpW: 350, voltage: 1.4, server: true, highEnd: true},
	{vendor: "GenuineIntel", model: "Xeon Gold 6448Y", codename: "Sapphire Rapids", family: "Xeon Gold", sockets: 2, cores: 32, threads: 64, baseMHz: 2100, boostMHz: 4100, l2KB: 64, l3KB: 49152, tdpW: 225, voltage: 1.35, server: true},
	{vendor: "AuthenticAMD", model: "AMD Ryzen 9 7950X3D", codename: "Raphael", family: "Ryzen 9", sockets: 1, cores: 16, threads: 32, baseMHz: 4200, boostMHz: 5700, l2KB: 16, l3KB: 131072, tdpW: 120, voltage: 1.2, highEnd: true},
	{vendor: "AuthenticAMD", model: "AMD Ryzen 7 7800X3D", codename: "Raphael", family: "Ryzen 7", sockets: 1, cores: 8, threads: 16, baseMHz: 4200, boostMHz: 5000, l2KB: 8, l3KB: 98304, tdpW: 120, voltage: 1.15, highEnd: true},
	{vendor: "AuthenticAMD", model: "AMD Ryzen 5 7600", codename: "Raphael", family: "Ryzen 5", sockets: 1, cores: 6, threads: 12, baseMHz: 3800, boostMHz: 5100, l2KB: 6, l3KB: 32768, tdpW: 65, voltage: 1.1},
	{vendor: "AuthenticAMD", model: "AMD Ryzen 5 5600G", codename: "Cezanne", family: "Ryzen 5", sockets: 1, cores: 6, threads: 12, baseMHz: 3900, boostMHz: 4400, l2KB: 3, l3KB: 16384, tdpW: 65, voltage: 1.05},
	{vendor: "AuthenticAMD", model: "EPYC 9654", codename: "Genoa", family: "EPYC", sockets: 2, cores: 96, threads: 192, baseMHz: 2400, boostMHz: 3700, l2KB: 96, l3KB: 384000, tdpW: 360, voltage: 1.45, server: true, highEnd: true},
	{vendor: "AuthenticAMD", model: "EPYC 7763", codename: "Milan", family: "EPYC", sockets: 2, cores: 64, threads: 128, baseMHz: 2450, boostMHz: 3500, l2KB: 32, l3KB: 256000, tdpW: 280, voltage: 1.4, server: true},
	{vendor: "AuthenticAMD", model: "Ryzen AI 9 HX 370", codename: "Strix Point", family: "Ryzen AI", sockets: 1, cores: 12, threads: 24, baseMHz: 2000, boostMHz: 5100, l2KB: 12, l3KB: 24576, tdpW: 28, voltage: 1.0, laptop: true},
	{vendor: "GenuineIntel", model: "Core Ultra 9 185H", codename: "Meteor Lake", family: "Core Ultra", sockets: 1, cores: 16, threads: 22, baseMHz: 1800, boostMHz: 5100, l2KB: 16, l3KB: 24576, tdpW: 45, voltage: 1.05, laptop: true},
	{vendor: "GenuineIntel", model: "Core i7-13620H", codename: "Raptor Lake-H", family: "Core i7", sockets: 1, cores: 10, threads: 16, baseMHz: 2100, boostMHz: 4900, l2KB: 10, l3KB: 24576, tdpW: 45, voltage: 1.05, laptop: true},
}

func cpuCandidatesFor(style string) []cpuCandidate {
	var out []cpuCandidate
	for _, c := range cpuCatalog {
		switch style {
		case "server":
			if c.server {
				out = append(out, c)
			}
		case "laptop":
			if c.laptop {
				out = append(out, c)
			}
		case "workstation":
			if c.highEnd || c.server {
				out = append(out, c)
			}
		case "budget":
			if c.tdpW <= 125 && !c.highEnd && !c.server {
				out = append(out, c)
			}
		default: // gaming, home-lab and anything else: everything
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return cpuCatalog
	}
	return out
}

func randomCPU(rng *mrand.Rand, style string) *model.CPU {
	c := pick(rng, cpuCandidatesFor(style))
	familyNum := 6 + rng.IntN(14)
	modelNum := rng.IntN(255)
	stepping := rng.IntN(11)
	processor := fmt.Sprintf("Intel64 Family %d Model %d Stepping %d", familyNum, modelNum, stepping)
	featureFlags := "BFEBFBFF"
	if c.vendor == "AuthenticAMD" {
		processor = fmt.Sprintf("AMD64 Family 25 Model %d Stepping %d", 1+rng.IntN(10), rng.IntN(3))
		featureFlags = "178BFBFF"
	}
	cpu := &model.CPU{
		Model:             c.model,
		Vendor:            c.vendor,
		Family:            c.family,
		Processor:         processor,
		Revision:          fmt.Sprintf("%04X", rng.IntN(65536)),
		Codename:          c.codename,
		Sockets:           c.sockets,
		CoresPerSocket:    c.cores,
		ThreadsPerCore:    c.threads / c.cores,
		LogicalProcessors: c.threads * c.sockets,
		BaseClockMHz:      c.baseMHz,
		BoostClockMHz:     c.boostMHz,
		L1CacheKB:         float64(c.cores) * 96,
		L2CacheKB:         c.l2KB * float64(c.cores),
		L3CacheKB:         c.l3KB,
		CacheLineBytes:    64,
		Voltage:           c.voltage,
		PackagePowerW:     c.tdpW * (0.55 + rng.Float64()*0.7),
		TDPW:              c.tdpW,
		TempC:             38 + rng.Float64()*27,
		Serial:            processorIDFor(processor, featureFlags),
		Lot:               randHex(rng, 8),
		MicrocodeUpdate:   fmt.Sprintf("0x%08X", rng.IntN(0x1B000000)),
		Virtualization:    true,
		Flags: []string{
			"fpu", "vme", "de", "pse", "tsc", "msr", "pae", "mce", "cx8", "apic",
			"sep", "mtrr", "pge", "mca", "cmov", "pat", "pse36", "pn", "clflush",
			"dts", "acpi", "mmx", "fxsr", "sse", "sse2", "ss", "ht", "tm", "pbe",
		},
		Features: []string{"SSE4.2", "AVX2", "AES-NI", "VT-x", "TXT", "MPX", "FMA3", "BMI1", "BMI2"},
	}
	if c.vendor == "AuthenticAMD" {
		cpu.Features = append(cpu.Features, "SME", "SEV", "SEV-ES", "AVX512")
	} else {
		cpu.Features = append(cpu.Features, "AVX-VNNI", "AMX")
	}
	return cpu
}

type gpuCandidate struct {
	vendor      string
	vendorID    string
	deviceID    string
	subVendorID string
	subDeviceID string
	revision    string
	name        string
	arch        string
	memMB       int
	memType     string
	coreMHz     float64
	boostMHz    float64
	tdpW        float64
	shaders     int
	laptop      bool
	budget      bool
}

var gpuCatalog = []gpuCandidate{
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2684", subVendorID: "0x10DE", subDeviceID: "0x165B", revision: "0xA1", name: "NVIDIA GeForce RTX 4090", arch: "Ada Lovelace", memMB: 24576, memType: "GDDR6X", coreMHz: 2235, boostMHz: 2520, tdpW: 450, shaders: 16384},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2702", subVendorID: "0x10DE", subDeviceID: "0x1679", revision: "0xA1", name: "NVIDIA GeForce RTX 4080 SUPER", arch: "Ada Lovelace", memMB: 16384, memType: "GDDR6X", coreMHz: 2295, boostMHz: 2550, tdpW: 320, shaders: 10240},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2786", subVendorID: "0x10DE", subDeviceID: "0x16A9", revision: "0xA1", name: "NVIDIA GeForce RTX 4070", arch: "Ada Lovelace", memMB: 12288, memType: "GDDR6X", coreMHz: 1920, boostMHz: 2475, tdpW: 200, shaders: 5888},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2882", subVendorID: "0x10DE", subDeviceID: "0x16C2", revision: "0xA1", name: "NVIDIA GeForce RTX 4060", arch: "Ada Lovelace", memMB: 8192, memType: "GDDR6", coreMHz: 2295, boostMHz: 2520, tdpW: 115, shaders: 3072, budget: true},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x28E0", subVendorID: "0x1028", subDeviceID: "0x0C9B", revision: "0xA1", name: "NVIDIA GeForce RTX 4060 Laptop GPU", arch: "Ada Lovelace", memMB: 8192, memType: "GDDR6", coreMHz: 1470, boostMHz: 2370, tdpW: 115, shaders: 3072, laptop: true, budget: true},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2860", subVendorID: "0x17AA", subDeviceID: "0x3B0B", revision: "0xA1", name: "NVIDIA GeForce RTX 4070 Laptop GPU", arch: "Ada Lovelace", memMB: 8192, memType: "GDDR6", coreMHz: 1550, boostMHz: 2175, tdpW: 115, shaders: 4608, laptop: true},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2204", subVendorID: "0x10DE", subDeviceID: "0x1467", revision: "0xA1", name: "NVIDIA GeForce RTX 3080", arch: "Ampere", memMB: 10240, memType: "GDDR6X", coreMHz: 1440, boostMHz: 1710, tdpW: 320, shaders: 8704},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2230", subVendorID: "0x10DE", subDeviceID: "0x147D", revision: "0xA1", name: "NVIDIA RTX A6000", arch: "Ampere", memMB: 49152, memType: "GDDR6 ECC", coreMHz: 1410, boostMHz: 1860, tdpW: 300, shaders: 10752},
	{vendor: "NVIDIA", vendorID: "0x10DE", deviceID: "0x2330", subVendorID: "0x10DE", subDeviceID: "0x16C1", revision: "0xA1", name: "NVIDIA H100 80GB HBM3", arch: "Hopper", memMB: 81920, memType: "HBM3", coreMHz: 1593, boostMHz: 1980, tdpW: 700, shaders: 16896},
	{vendor: "AMD", vendorID: "0x1002", deviceID: "0x744C", subVendorID: "0x1002", subDeviceID: "0x0E3B", revision: "0xC8", name: "AMD Radeon RX 7900 XTX", arch: "RDNA 3", memMB: 24576, memType: "GDDR6", coreMHz: 1910, boostMHz: 2500, tdpW: 355, shaders: 6144},
	{vendor: "AMD", vendorID: "0x1002", deviceID: "0x747E", subVendorID: "0x1002", subDeviceID: "0x0E3C", revision: "0xC8", name: "AMD Radeon RX 7800 XT", arch: "RDNA 3", memMB: 16384, memType: "GDDR6", coreMHz: 1910, boostMHz: 2430, tdpW: 263, shaders: 3840},
	{vendor: "AMD", vendorID: "0x1002", deviceID: "0x7480", subVendorID: "0x1002", subDeviceID: "0x0E3D", revision: "0xC8", name: "AMD Radeon RX 7600", arch: "RDNA 3", memMB: 8192, memType: "GDDR6", coreMHz: 2200, boostMHz: 2650, tdpW: 165, shaders: 2048, budget: true},
	{vendor: "AMD", vendorID: "0x1002", deviceID: "0x7448", subVendorID: "0x1002", subDeviceID: "0x0E3E", revision: "0xC8", name: "AMD Radeon PRO W7900", arch: "RDNA 3", memMB: 49152, memType: "GDDR6 ECC", coreMHz: 1750, boostMHz: 2450, tdpW: 295, shaders: 7680},
	{vendor: "Intel", vendorID: "0x8086", deviceID: "0x56A0", subVendorID: "0x8086", subDeviceID: "0x1020", revision: "0x08", name: "Intel Arc A770", arch: "Alchemist", memMB: 16384, memType: "GDDR6", coreMHz: 2100, boostMHz: 2400, tdpW: 225, shaders: 32, budget: true},
}

func randomGPU(rng *mrand.Rand, style string, cpu *model.CPU) *model.GPU {
	var candidates []gpuCandidate
	for _, g := range gpuCatalog {
		if style == "server" && (g.vendor == "NVIDIA" && g.name != "NVIDIA H100 80GB HBM3") {
			continue
		}
		if style == "budget" && !g.budget && g.tdpW > 200 {
			continue
		}
		if style == "laptop" && !g.laptop && g.vendor != "NVIDIA" {
			continue
		}
		candidates = append(candidates, g)
	}
	if len(candidates) == 0 {
		candidates = gpuCatalog
	}
	g := pick(rng, candidates)
	memClock := g.coreMHz * (1.2 + rng.Float64()*0.4)
	return &model.GPU{
		Name:              g.name,
		Vendor:            g.vendor,
		VendorID:          g.vendorID,
		DeviceID:          g.deviceID,
		Revision:          g.revision,
		SubSysVendorID:    g.subVendorID,
		SubSysDeviceID:    g.subDeviceID,
		MemoryMB:          g.memMB,
		MemoryType:        g.memType,
		DriverVersion:     fmt.Sprintf("%d.%d.%d", 31+rng.IntN(4), rng.IntN(30), rng.IntN(20)),
		DriverDate:        fmt.Sprintf("20%02d-%02d-%02d", 23+rng.IntN(3), 1+rng.IntN(12), 1+rng.IntN(28)),
		CoreClockMHz:      g.coreMHz,
		MemoryClockMHz:    memClock,
		BoostClockMHz:     g.boostMHz,
		TDPW:              g.tdpW,
		TempC:             41 + rng.Float64()*24,
		FanPercent:        rng.Float64() * 45,
		PowerDrawW:        g.tdpW * (0.3 + rng.Float64()*0.6),
		PCIeGen:           "4.0",
		PCIeLinkWidth:     16,
		Architecture:      g.arch,
		ShaderUnits:       g.shaders,
		Serial:            randSerial(rng, "VID-"),
		BIOSVersion:       "95.02." + fmt.Sprintf("%02d.%02d.%02d", rng.IntN(50), rng.IntN(50), rng.IntN(50)),
		MonitorsConnected: 1 + rng.IntN(2),
	}
}

var ramTypes = []struct {
	name    string
	speeds  []int
	maxGB   int
	voltage float64
	form    string
}{
	{name: "DDR5", speeds: []int{4800, 5200, 5600, 6000, 6400, 7200}, maxGB: 128, voltage: 1.25, form: "DIMM"},
	{name: "DDR4", speeds: []int{2400, 2666, 3000, 3200, 3600}, maxGB: 64, voltage: 1.35, form: "DIMM"},
	{name: "LPDDR5", speeds: []int{5200, 6400, 7500}, maxGB: 64, voltage: 1.1, form: "SODIMM"},
}

var ramMakers = []string{"Corsair", "G.Skill", "Kingston", "Crucial", "Samsung", "SK Hynix", "Micron", "TeamGroup", "ADATA", "Western Digital"}

func randomRAM(rng *mrand.Rand, style string) *model.RAM {
	rt := ramTypes[0]
	if style == "budget" || style == "laptop" {
		rt = ramTypes[1+rng.IntN(2)]
	}
	totalChoices := []float64{16, 32, 64, 128, 256, 512}
	total := pick(rng, totalChoices)
	if style == "budget" {
		total = pick(rng, []float64{8, 16, 32})
	}
	modulesCount := 1
	if total >= 32 {
		modulesCount = 2
	}
	if total >= 128 {
		modulesCount = 4
	}
	if style == "server" {
		total = pick(rng, []float64{128, 256, 512, 1024})
		modulesCount = pick(rng, []int{8, 12, 16})
	}
	modGB := total / float64(modulesCount)
	speed := pick(rng, rt.speeds)
	maker := pick(rng, ramMakers)

	var mods []model.MemoryModule
	used := 0
	for i := 0; i < modulesCount; i++ {
		locator := fmt.Sprintf("DIMM %02d", 1+rng.IntN(4))
		if style == "server" {
			locator = fmt.Sprintf("P1-DIMM%s1", string(rune('A'+i%4)))
		}
		mods = append(mods, model.MemoryModule{
			DeviceLocator: locator,
			BankLabel:     fmt.Sprintf("Bank %d", i+1),
			Manufacturer:  maker,
			PartNumber:    fmt.Sprintf("%s%dG-%s%dA%dFX", shortName(maker), int(modGB), randHex(rng, 2), 20+rng.IntN(6), rng.IntN(9)),
			SerialNumber:  randSerial(rng, ""),
			CapacityGB:    modGB,
			SpeedMHz:      speed,
			ConfiguredMHz: speed,
			Voltage:       rt.voltage,
			AssetTag:      "",
		})
		used++
	}
	return &model.RAM{
		TotalGB:           total,
		SpeedMHz:          speed,
		Type:              rt.name,
		ECC:               style == "server" || style == "workstation",
		FormFactor:        rt.form,
		Modules:           mods,
		Voltage:           rt.voltage,
		TempC:             34 + rng.Float64()*12,
		MaxCapacityGB:     rt.maxGB,
		SlotsUsed:         used,
		SocketDesignation: "System Memory Socket 1",
		Manufacturer:      maker,
	}
}

var npuCatalog = []struct {
	name   string
	vendor string
	arch   string
	tops   float64
	memMB  int
}{
	{name: "Intel AI Boost NPU", vendor: "Intel", arch: "Meteor Lake NPU", tops: 11, memMB: 0},
	{name: "Intel AI Boost NPU", vendor: "Intel", arch: "Arrow Lake NPU", tops: 13, memMB: 0},
	{name: "AMD Ryzen AI NPU (XDNA)", vendor: "AMD", arch: "XDNA", tops: 16, memMB: 0},
	{name: "AMD Ryzen AI 2 NPU (XDNA 2)", vendor: "AMD", arch: "XDNA 2", tops: 50, memMB: 0},
	{name: "Apple Neural Engine", vendor: "Apple", arch: "ANE 16-core", tops: 38, memMB: 0},
	{name: "Qualcomm Hexagon NPU", vendor: "Qualcomm", arch: "Hexagon", tops: 45, memMB: 8},
	{name: "Google Edge TPU", vendor: "Google", arch: "Edge TPU ML", tops: 4, memMB: 0},
	{name: "Hailo-8 AI Accelerator", vendor: "Hailo", arch: "Hailo-8", tops: 26, memMB: 0},
}

func randomNPU(rng *mrand.Rand) *model.NPU {
	n := pick(rng, npuCatalog)
	return &model.NPU{
		Name:          n.name,
		Vendor:        n.vendor,
		DeviceID:      "0x" + randHex(rng, 4),
		TOPS:          n.tops,
		ClockMHz:      800 + rng.Float64()*800,
		MemoryMB:      n.memMB,
		DriverVersion: fmt.Sprintf("%d.%d.%d", rng.IntN(5), rng.IntN(20), rng.IntN(30)),
		TDPW:          3 + rng.Float64()*15,
		TempC:         35 + rng.Float64()*15,
		Architecture:  n.arch,
		Present:       true,
	}
}

// processorIDFor builds the 16-hex-digit WMI ProcessorId (EDX feature flags
// followed by EAX signature) that matches the profile's CPUID.1 caption so the
// CPUID shim and SMBIOS Type 4 ProcessorID agree.
func processorIDFor(processor, featureFlags string) string {
	var cpu model.CPU
	cpu.Processor = processor
	eax, ok := cpuSignatureFromReport(cpu)
	if !ok {
		eax = 0x000606A9
	}
	flags, err := decodeHex32(featureFlags)
	if err != nil {
		flags = 0xBFEBFBFF
	}
	return fmt.Sprintf("%08X%08X", flags, eax)
}

func decodeHex32(s string) (uint32, error) {
	if len(s) != 8 {
		return 0, fmt.Errorf("len")
	}
	var v uint32
	for i := 0; i < 8; i++ {
		c := s[i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, fmt.Errorf("hex")
		}
		v = v*16 + d
	}
	return v, nil
}

func shortName(s string) string {
	if len(s) >= 2 {
		return s[:2]
	}
	return s
}
