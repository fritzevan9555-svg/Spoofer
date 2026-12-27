package spoof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"strings"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
	"github.com/fritzevan9555-svg/spoofer/internal/smbios"
)

// smbiosPlanner is an optional Backend extension (same idiom as enumPlanner):
// backends with an optional kernel driver plan in-memory SMBIOS table patches
// so every read path — WMI, GetSystemFirmwareTable, Win32_BIOS/BaseBoard,
// anti-cheat, Vanguard — sees the spoofed firmware identity, not just the
// registry. The engine calls it during apply (write=true: install/load the
// driver if needed, write the serialized plan to the service registry key for
// boot-time re-application, send the APPLY IOCTL, record st.SmbiosDriver) and
// during dry-run (write=false: plan against a table read without installing
// anything, touch nothing).
type smbiosPlanner interface {
	planSmbios(real, spoofed *model.Report, st *State, write bool) ([]Change, []string)
}

// SmbiosDriverRecord persists what the kernel driver patched, so verify can
// read every value back out of the live table and restore can revert it.
// Empty on state files created before driver spoofing existed.
type SmbiosDriverRecord struct {
	// Patched is true when the driver holds applied patches (or held them at
	// apply time). Restore reverts the table and deletes the boot plan.
	Patched bool `json:"patched"`
	// PatchCount is the number of byte-range patches in the applied plan.
	PatchCount int `json:"patchCount"`
	// TableLen is the mapped SMBIOS table size the patches were planned
	// against; verify re-reads exactly this many bytes.
	TableLen int `json:"tableLen"`
	// Values are the spoofed firmware identity written into the tables — the
	// same values verify reads back through the driver.
	Values smbios.Values `json:"values"`
	// Skipped records fields the planner could not write (a replacement too
	// long for its string slot); reported as warnings so the operator knows a
	// field will diverge from the tables.
	Skipped []smbios.Skip `json:"skipped,omitempty"`
	// StorageEntries are the disk identity rewrites carried in the same boot
	// plan (the DiskDrive upper filter applies them at boot).
	StorageEntries []StorageEntry `json:"storageEntries,omitempty"`
	// FilterInstalled records that the driver was added to the DiskDrive
	// class UpperFilters list; FilterExisted/FilterBackup hold the original
	// value so restore puts the class list back exactly.
	FilterInstalled bool     `json:"filterInstalled,omitempty"`
	FilterExisted   bool     `json:"filterExisted,omitempty"`
	FilterBackup    []string `json:"filterBackup,omitempty"`
	// DriverName is the per-install driver identity (service name, device
	// symlink, driver file name, UpperFilters entry). Derived from the
	// profile's MachineGUID so every install looks like a different,
	// boring Microsoft-style module instead of the fixed "msfirmware".
	// Empty on state files written before random naming existed (restore
	// falls back to "msfirmware").
	DriverName string `json:"driverName,omitempty"`
	// DriverHidden records that the driver unlinked itself from
	// PsLoadedModuleList (IOCTL 0x805) after apply.
	DriverHidden bool `json:"driverHidden,omitempty"`
}

// driverNameForSeed derives the per-install driver identity from a profile
// seed (the spoofed MachineGUID). Deterministic, 8 base-36 characters after
// a "drv" prefix: distinct installs get distinct names, re-applies of the
// same profile keep the same name (so restore finds the service).
func driverNameForSeed(seed string) string {
	if seed == "" {
		return "msfirmware"
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte("spoofer-driver-v1\x00" + seed))
	v := h.Sum64()
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	b.WriteString("drv")
	for i := 0; i < 8; i++ {
		b.WriteByte(alphabet[v%36])
		v /= 36
	}
	return b.String()
}

// planNameForDriverName derives the service-key value name that holds the
// XOR-obfuscated boot plan, so "DriverData" never appears in the registry.
// Deterministic from the driver identity; the driver reads the name from a
// REG_SZ "PlanName" value in its own service key.
func planNameForDriverName(driverName string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte("spoofer-plan-v1\x00" + driverName))
	v := h.Sum64()
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	for i := 0; i < 8; i++ {
		b.WriteByte(alphabet[v%36])
		v /= 36
	}
	return b.String()
}

// displayNameForDriver picks a boring Microsoft-style service DisplayName from
// the driver identity, so installs don't all share one string.
func displayNameForDriver(driverName string) string {
	names := []string{
		"Microsoft Firmware Identity Driver",
		"Microsoft Hardware Identity Service",
		"Microsoft System Firmware Driver",
		"Microsoft Firmware Information Driver",
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte("spoofer-display-v1\x00" + driverName))
	return names[h.Sum64()%uint64(len(names))]
}

// smbiosValues maps a spoofed report onto the SMBIOS firmware identity. The
// mapping mirrors how Windows itself derives the WMI classes, so every read
// path agrees after the patch:
//
//   - Win32_BIOS.SerialNumber comes from the Type 1 (System) serial number,
//     while Win32_BaseBoard.SerialNumber comes from the Type 2 (Baseboard)
//     serial — hence BIOS.Serial feeds Type1 and Motherboard.Serial feeds
//     Type2.
//   - Win32_ComputerSystemProduct.UUID / .IdentifyingNumber come from the
//     Type 1 UUID and SKU fields.
//   - Win32_BaseBoard.Manufacturer/.Product/.Version/.Tag come from the
//     Type 2 fields; Win32_BIOS.Manufacturer/.SMBIOSBIOSVersion from Type 0.
//
// Empty report fields leave the corresponding SMBIOS field untouched, which
// keeps the planner a no-op for anything the profile did not spoof.
func smbiosValues(r *model.Report) smbios.Values {
	if r == nil {
		return smbios.Values{}
	}
	v := smbios.Values{
		// Type 1 (System)
		SystemUUID:         r.Identifiers.ComputerSystemUUID,
		SystemManufacturer: r.Motherboard.Manufacturer,
		SystemProduct:      r.Motherboard.Model,
		SystemVersion:      r.Motherboard.Version,
		SystemSerial:       r.BIOS.Serial,
		SystemSKU:          r.Identifiers.ComputerSystemSKU,
		SystemFamily:       r.Motherboard.Model,
		// Type 2 (Baseboard)
		BoardManufacturer: r.Motherboard.Manufacturer,
		BoardProduct:      r.Motherboard.Model,
		BoardVersion:      r.Motherboard.Version,
		BoardSerial:       r.Motherboard.Serial,
		BoardAssetTag:     r.Motherboard.AssetTag,
		// Type 0 (BIOS)
		BIOSVendor:  r.BIOS.Vendor,
		BIOSVersion: r.BIOS.Version,
		// Type 3 (Chassis): the enclosure shares the board identity in
		// OEM machines; its serial tracks the system serial (Type 1) as
		// Win32_SystemEnclosure.SerialNumber expects.
		ChassisManufacturer: r.Motherboard.Manufacturer,
		ChassisVersion:      r.Motherboard.Version,
		ChassisSerial:       r.BIOS.Serial,
		ChassisAssetTag:     r.Motherboard.AssetTag,
		// Type 4 (Processor Information)
		ProcessorManufacturer: smbiosCPUManufacturer(r.CPU.Vendor),
		ProcessorVersion:      r.CPU.Model,
		ProcessorSerial:       r.CPU.Serial,
		ProcessorAssetTag:     smbiosCPUTag(r, "cpu-asset"),
		ProcessorPartNumber:   smbiosCPUPart(r),
		ProcessorMaxSpeedMHz:  smbiosCPUMaxMHz(r),
		ProcessorSpeedMHz:     smbiosCPUMHz(r),
		ProcessorCoreCount:    r.CPU.CoresPerSocket,
		ProcessorThreadCount:  r.CPU.CoresPerSocket * r.CPU.ThreadsPerCore,
	}
	// Type 17 (Memory Device): one structure per installed DIMM, in table
	// order; the report's module list comes from Win32_PhysicalMemory in the
	// same order. An empty asset tag gets a deterministic one so the real
	// board tag has something to be replaced with.
	for i, m := range r.RAM.Modules {
		dev := smbios.MemoryDevice{
			Manufacturer: m.Manufacturer,
			Serial:       m.SerialNumber,
			AssetTag:     m.AssetTag,
			PartNumber:   m.PartNumber,
		}
		if dev.AssetTag == "" {
			dev.AssetTag = smbiosTag(fmt.Sprintf("ram-asset:%s:%d", r.Identifiers.MachineGUID, i), 8)
		}
		v.MemoryDevices = append(v.MemoryDevices, dev)
	}
	return v
}

// smbiosCPUManufacturer maps CPUID vendor strings (what Win32_Processor and
// the CPU registry value carry) to the shorter marketing names SMBIOS Type 4
// normally stores.
func smbiosCPUManufacturer(vendor string) string {
	switch {
	case strings.Contains(strings.ToLower(vendor), "intel"):
		return "Intel"
	case strings.Contains(strings.ToLower(vendor), "amd"):
		return "AMD"
	default:
		return vendor
	}
}

func smbiosCPUMHz(r *model.Report) int {
	if r.CPU.BaseClockMHz > 0 {
		return int(r.CPU.BaseClockMHz)
	}
	return int(r.CPU.BoostClockMHz)
}

func smbiosCPUMaxMHz(r *model.Report) int {
	if r.CPU.BoostClockMHz > r.CPU.BaseClockMHz {
		return int(r.CPU.BoostClockMHz)
	}
	return smbiosCPUMHz(r)
}

// smbiosCPUTag derives a deterministic uppercase hex tag from the machine
// identity (no random source; repeat applies of a profile stay identical).
func smbiosTag(seed string, n int) string {
	if n <= 0 {
		return ""
	}
	h := sha256.Sum256([]byte(seed))
	s := strings.ToUpper(hex.EncodeToString(h[:]))
	if n > len(s) {
		n = len(s)
	}
	return s[:n]
}

func smbiosCPUTag(r *model.Report, what string) string {
	return smbiosTag(what+":"+r.Identifiers.MachineGUID+"|"+r.CPU.Serial, 10)
}

// smbiosCPUPart derives a plausible processor part number shaped like the
// vendor's real numbering: boxed Intel "BX..." codes and AMD OPN "100-..."
// numbers.
func smbiosCPUPart(r *model.Report) string {
	seed := "cpu-part:" + r.Identifiers.MachineGUID + "|" + r.CPU.Model
	switch {
	case strings.Contains(strings.ToLower(r.CPU.Vendor), "intel"):
		return "BX" + smbiosTag(seed, 8)
	case strings.Contains(strings.ToLower(r.CPU.Vendor), "amd"):
		return "100-" + smbiosTag(seed, 9)
	default:
		return "PN" + smbiosTag(seed, 8)
	}
}
