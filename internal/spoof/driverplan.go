package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Unified boot-plan envelope shared with the kernel driver. The driver reads
// one obfuscated REG_BINARY value ("DriverData") from its service key at
// DriverEntry and re-applies everything before any anti-cheat driver loads:
//
//	header:  "SPD2" | u32 version (3) | u32 sectionCount
//	section: u32 type | u32 length | bytes[length]
//
// Section types:
//
//	1 = SMBIOS byte-patch plan (SPPT, internal/smbios/ser.go)
//	2 = storage rewrite table   (SPST, storage.go)
//	3 = CPU registry values     (SCPU, below)
//	4 = CPUID leaf overrides    (SCPD, cpuid.go)
//	5 = PCI config overrides    (SCFG, pciconfig.go)
//	6 = USB serial descriptors  (SUSB, usbserial.go)
//	7 = GPU identity + EDID     (SGPU, gpuident.go)
//	8 = ACPI OEM identity       (ACPI, acpiplan.go)
//	9 = MSDM OEM key body       (MSDM, msdmplan.go)
//	10 = monitor PnP codes      (SPMN, monident.go)
//
// The stored value is XOR-obfuscated so the registry does not literally spell
// out a patch plan; the driver decodes it with the same fixed byte mask.
const (
	driverDataMagic      = "SPD2"
	driverDataVersion    = 3
	driverDataHeaderSize = 12
	driverSectionHeader  = 8

	sectionSmbios  = 1
	sectionStorage = 2
	sectionCPU     = 3
	sectionCPUID   = 4
	sectionPCI     = 5
	sectionUSB     = 6
	sectionGPU     = 7
	sectionACPI    = 8
	sectionMSDM    = 9
	sectionMonitor = 10
	sectionBIOS     = 11
	sectionGPUUUID  = 12

	cpuPlanMagic   = "SCPU"
	cpuPlanVersion = 1
	cpuRegSZ       = 1
	cpuRegDword    = 4
)

// BuildDriverData assembles the SPD2 envelope from the section payloads.
// Empty sections are skipped so a registry-only/SMBIOS-only plan stays small.
func BuildDriverData(smbiosPlan, storagePlan, cpuPlan, cpuIDPlan, pciPlan, usbPlan, gpuPlan, acpiPlan, msdmPlan, monPlan, biosPlan, gpuUUIDPlan []byte) []byte {
	sections := []struct {
		typ  uint32
		data []byte
	}{
		{sectionSmbios, smbiosPlan},
		{sectionStorage, storagePlan},
		{sectionCPU, cpuPlan},
		{sectionCPUID, cpuIDPlan},
		{sectionPCI, pciPlan},
		{sectionUSB, usbPlan},
		{sectionGPU, gpuPlan},
		{sectionACPI, acpiPlan},
		{sectionMSDM, msdmPlan},
		{sectionMonitor, monPlan},
		{sectionBIOS, biosPlan},
		{sectionGPUUUID, gpuUUIDPlan},
	}
	count := 0
	for _, s := range sections {
		if len(s.data) > 0 {
			count++
		}
	}
	total := len(smbiosPlan) + len(storagePlan) + len(cpuPlan) + len(cpuIDPlan) + len(pciPlan) + len(usbPlan) + len(gpuPlan) + len(acpiPlan) + len(msdmPlan) + len(monPlan) + len(biosPlan) + len(gpuUUIDPlan)
	out := make([]byte, 0, driverDataHeaderSize+count*driverSectionHeader+total)
	hdr := make([]byte, driverDataHeaderSize)
	copy(hdr[0:4], driverDataMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], driverDataVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(count))
	out = append(out, hdr...)
	for _, s := range sections {
		if len(s.data) == 0 {
			continue
		}
		sh := make([]byte, driverSectionHeader)
		binary.LittleEndian.PutUint32(sh[0:4], s.typ)
		binary.LittleEndian.PutUint32(sh[4:8], uint32(len(s.data)))
		out = append(out, sh...)
		out = append(out, s.data...)
	}
	return out
}

// DriverDataSections is the decoded form of an SPD2 envelope.
type DriverDataSections struct {
	Smbios  []byte
	Storage []byte
	CPU     []byte
	CPUID   []byte
	PCI     []byte
	USB     []byte
	GPU     []byte
	ACPI    []byte
	MSDM    []byte
	Mon     []byte
	BIOS    []byte
	GPUUUID []byte
}

// ParseDriverData decodes an SPD2 envelope.
func ParseDriverData(data []byte) (DriverDataSections, error) {
	var out DriverDataSections
	if len(data) < driverDataHeaderSize {
		return out, fmt.Errorf("driver data: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != driverDataMagic {
		return out, fmt.Errorf("driver data: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != driverDataVersion {
		return out, fmt.Errorf("driver data: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	off := driverDataHeaderSize
	for i := 0; i < count; i++ {
		if off+driverSectionHeader > len(data) {
			return out, fmt.Errorf("driver data: section %d header truncated", i)
		}
		typ := binary.LittleEndian.Uint32(data[off : off+4])
		n := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		off += driverSectionHeader
		if n < 0 || off+n > len(data) {
			return out, fmt.Errorf("driver data: section %d payload truncated", i)
		}
		payload := append([]byte(nil), data[off:off+n]...)
		off += n
		switch typ {
		case sectionSmbios:
			out.Smbios = payload
		case sectionStorage:
			out.Storage = payload
		case sectionCPU:
			out.CPU = payload
		case sectionCPUID:
			out.CPUID = payload
		case sectionPCI:
			out.PCI = payload
		case sectionUSB:
			out.USB = payload
		case sectionGPU:
			out.GPU = payload
		case sectionACPI:
			out.ACPI = payload
		case sectionMSDM:
			out.MSDM = payload
		case sectionMonitor:
			out.Mon = payload
		case sectionBIOS:
			out.BIOS = payload
		case sectionGPUUUID:
			out.GPUUUID = payload
		}
	}
	return out, nil
}

// ObfuscateDriverData applies the fixed rolling XOR mask the driver reverses
// on read (and userland reverses when verifying the persisted value).
func ObfuscateDriverData(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ byte(0x5A+i*13)
	}
	return out
}

// CPUPlanEntry is one registry value the driver writes into
// HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 at boot. The kernel
// rebuilds that key from CPUID on every boot, so a userland write is reverted
// by the next reboot; the boot-start driver re-applies it before readers run.
type CPUPlanEntry struct {
	Name string
	Type uint32 // cpuRegSZ | cpuRegDword
	Data []byte
}

// CPUPlanFor builds the CPU registry section for a spoofed CPU.
func CPUPlanFor(cpu model.CPU) []byte {
	var entries []CPUPlanEntry
	addSZ := func(name, val string) {
		if val == "" {
			return
		}
		u := utf16.Encode([]rune(val))
		b := make([]byte, 2*len(u)+2) // include NUL terminator
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[i*2:], c)
		}
		entries = append(entries, CPUPlanEntry{Name: name, Type: cpuRegSZ, Data: b})
	}
	addDword := func(name string, val uint32) {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, val)
		entries = append(entries, CPUPlanEntry{Name: name, Type: cpuRegDword, Data: b})
	}
	addSZ("ProcessorNameString", cpu.Model)
	addSZ("VendorIdentifier", cpu.Vendor)
	addSZ("Identifier", cpu.Processor)
	addSZ("UpdateProcessorNameString", cpu.Model)
	if cpu.Vendor != "" || cpu.Model != "" {
		addSZ("VendorDescription", strings.TrimSpace(cpu.Vendor+" "+cpu.Model))
	}
	if cpu.BaseClockMHz > 0 {
		addDword("~MHz", uint32(cpu.BaseClockMHz))
	}
	addSZ("ProcessorId", cpu.Serial)
	if rev, err := strconv.ParseUint(strings.TrimSpace(cpu.Revision), 16, 32); err == nil && cpu.Revision != "" {
		addDword("Revision", uint32(rev))
	}
	var family, modelNum, stepping int
	if _, err := fmt.Sscanf(strings.TrimSpace(cpu.Processor), "%*s Family %d Model %d Stepping %d", &family, &modelNum, &stepping); err == nil {
		addDword("ProcessorLevel", uint32(family))
		addDword("SteppingID", uint32(stepping))
	}
	return encodeSCPU(entries)
}

// encodeSCPU serializes registry entries in the SCPU wire format shared by
// the CPU and BIOS boot plans (same magic/version; the driver picks the
// target key path per section).
func encodeSCPU(entries []CPUPlanEntry) []byte {
	// Filter first: the header count must match the entries actually written,
	// or the driver over-reads into the next section.
	kept := entries[:0]
	for _, e := range entries {
		if sanitizeStorageStr(e.Name, 255) == "" || len(e.Data) > 0xFFFF {
			continue
		}
		kept = append(kept, e)
	}
	entries = kept
	out := make([]byte, 12)
	copy(out[0:4], cpuPlanMagic)
	binary.LittleEndian.PutUint32(out[4:8], cpuPlanVersion)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(entries)))
	for _, e := range entries {
		name := sanitizeStorageStr(e.Name, 255)
		hdr := make([]byte, 4)
		hdr[0] = byte(len(name))
		hrow := e.Type
		hdr[1] = byte(hrow)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(e.Data)))
		out = append(out, hdr...)
		out = append(out, name...)
		out = append(out, e.Data...)
	}
	return out
}

// SGPZ entry: one registry SZ value at its own key path, for boot-plan
// section 12 (magic "SGPZ"). Unlike the CPU/BIOS plans the key path varies
// per entry, so each entry carries it. The driver applies the section on
// every AddDevice until all instance keys exist.
type sgpzEntry struct {
	keyPath string
	name    string
	data    []byte
}

func utf16SZ(val string) []byte {
	u := utf16.Encode([]rune(val))
	b := make([]byte, 2*len(u)+2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

func encodeSGPZ(entries []sgpzEntry) []byte {
	if len(entries) == 0 {
		return nil
	}
	out := make([]byte, 0, 12+len(entries)*64)
	hdr := make([]byte, 12)
	copy(hdr[0:4], "SGPZ")
	binary.LittleEndian.PutUint32(hdr[4:8], 1)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(entries)))
	out = append(out, hdr...)
	for _, e := range entries {
		ku := utf16.Encode([]rune(e.keyPath))
		keyBytes := make([]byte, 2*len(ku)+2)
		for i, c := range ku {
			binary.LittleEndian.PutUint16(keyBytes[i*2:], c)
		}
		out = append(out, byte(len(keyBytes)))
		out = append(out, byte(len(e.name)))
		out = append(out, cpuRegSZ)
		var dl [2]byte
		binary.LittleEndian.PutUint16(dl[:], uint16(len(e.data)))
		out = append(out, dl[:]...)
		out = append(out, keyBytes...)
		out = append(out, []byte(e.name)...)
		out = append(out, e.data...)
	}
	return out
}

// planGPUUUID derives the deterministic per-machine GPU UUID (from the
// profile seed) recorded in each Control\Video instance key.
func planGPUUUID(r *model.Report) string {
	h := sha256.Sum256([]byte("gpu-uuid\x00" + r.Identifiers.MachineGUID))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// GPUUUIDPlanFor builds the Control\Video AdapterUUID boot plan (section 12).
func GPUUUIDPlanFor(uuid string, instances []VideoInstanceInput) []byte {
	var entries []sgpzEntry
	data := utf16SZ(uuid)
	for _, inst := range instances {
		for _, sub := range inst.Instances {
			keyPath := `\Registry\Machine\SYSTEM\CurrentControlSet\Control\Video\` + inst.GUID + `\` + sub
			entries = append(entries, sgpzEntry{keyPath: keyPath, name: "AdapterUUID", data: data})
		}
	}
	return encodeSGPZ(entries)
}

// BootRegPlanFor builds the combined section-12 plan: GPU AdapterUUID plus
// the positional class-key identities (network DriverDesc/NetworkAddress/
// PermanentAddress, display DriverDesc) the userland engine writes. The
// driver stack rewrites class keys when devices start, so these need the
// same boot-time re-apply as the GPU UUID.
func BootRegPlanFor(r *model.Report, instances []VideoInstanceInput) []byte {
	var entries []sgpzEntry
	if uuid := planGPUUUID(r); uuid != "" {
		data := utf16SZ(uuid)
		for _, inst := range instances {
			for _, sub := range inst.Instances {
				keyPath := `\Registry\Machine\SYSTEM\CurrentControlSet\Control\Video\` + inst.GUID + `\` + sub
				entries = append(entries, sgpzEntry{keyPath: keyPath, name: "AdapterUUID", data: data})
			}
		}
	}
	// MachineGuid / ComputerName: fixed paths, same SGPZ format.
	if r.Identifiers.MachineGUID != "" {
		entries = append(entries, sgpzEntry{
			keyPath: `\Registry\Machine\SOFTWARE\Microsoft\Cryptography`,
			name:     "MachineGuid", data: utf16SZ(r.Identifiers.MachineGUID)})
	}
	if r.Identifiers.ComputerName != "" {
		for _, p := range []string{
			`\Registry\Machine\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`,
			`\Registry\Machine\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName`,
		} {
			entries = append(entries, sgpzEntry{keyPath: p, name: "ComputerName", data: utf16SZ(r.Identifiers.ComputerName)})
		}
	}
	classRoot := `\Registry\Machine\SYSTEM\CurrentControlSet\Control\Class\`
	for i, a := range r.Network.Adapters {
		keyPath := classRoot + `{4d36e972-e325-11ce-bfc1-08002be10318}` + `\` + fmt.Sprint(i)
		if a.Name != "" {
			entries = append(entries, sgpzEntry{keyPath: keyPath, name: "DriverDesc", data: utf16SZ(a.Name)})
			entries = append(entries, sgpzEntry{keyPath: keyPath, name: "FriendlyName", data: utf16SZ(a.Name)})
		}
		if a.MAC != "" {
			entries = append(entries, sgpzEntry{keyPath: keyPath, name: "NetworkAddress", data: utf16SZ(strings.ReplaceAll(a.MAC, "-", ""))})
		}
		if a.PermanentMAC != "" {
			entries = append(entries, sgpzEntry{keyPath: keyPath, name: "PermanentAddress", data: utf16SZ(strings.ReplaceAll(a.PermanentMAC, "-", ""))})
		}
	}
	if r.GPU.Name != "" {
		entries = append(entries, sgpzEntry{
			keyPath: classRoot + `{4d36e968-e325-11ce-bfc1-08002be10318}` + `\0`,
			name:     "DriverDesc", data: utf16SZ(r.GPU.Name)})
		entries = append(entries, sgpzEntry{
			keyPath: classRoot + `{4d36e968-e325-11ce-bfc1-08002be10318}` + `\0`,
			name:     "FriendlyName", data: utf16SZ(r.GPU.Name)})
	}
	return encodeSGPZ(entries)
}

// BIOSPlanFor builds the BIOS registry boot plan (section 11). The kernel
// rebuilds HKLM\HARDWARE\DESCRIPTION\System\BIOS from SMBIOS at every
// boot, so a userland write is reverted; the boot-start driver re-applies
// it from the same SCPU wire format, targeting the BIOS key instead.
func BIOSPlanFor(bios model.BIOS) []byte {
	var entries []CPUPlanEntry
	addSZ := func(name, val string) {
		if val == "" {
			return
		}
		u := utf16.Encode([]rune(val))
		b := make([]byte, 2*len(u)+2)
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[i*2:], c)
		}
		entries = append(entries, CPUPlanEntry{Name: name, Type: cpuRegSZ, Data: b})
	}
	addSZ("Manufacturer", bios.Vendor)
	addSZ("Name", bios.Name)
	addSZ("Version", bios.Version)
	addSZ("ReleaseDate", bios.Date)
	addSZ("SerialNumber", bios.Serial)
	return encodeSCPU(entries)
}

// ParseCPUPlan decodes the SCPU section (used by tests and verify).
func ParseCPUPlan(data []byte) ([]CPUPlanEntry, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("cpu plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != cpuPlanMagic {
		return nil, fmt.Errorf("cpu plan: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != cpuPlanVersion {
		return nil, fmt.Errorf("cpu plan: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	off := 12
	var out []CPUPlanEntry
	for i := 0; i < count; i++ {
		if off+4 > len(data) {
			return nil, fmt.Errorf("cpu plan: entry %d header truncated", i)
		}
		nameLen := int(data[off])
		typ := uint32(data[off+1])
		dataLen := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+nameLen+dataLen > len(data) {
			return nil, fmt.Errorf("cpu plan: entry %d payload truncated", i)
		}
		out = append(out, CPUPlanEntry{
			Name: string(data[off : off+nameLen]),
			Type: typ,
			Data: append([]byte(nil), data[off+nameLen:off+nameLen+dataLen]...),
		})
		off += nameLen + dataLen
	}
	return out, nil
}
