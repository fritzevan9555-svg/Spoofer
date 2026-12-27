package smbios

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Patch is a single in-memory byte-range rewrite. Offset is relative to the
// start of the SMBIOS structure table blob (the region the driver maps). The
// driver verifies OldBytes at Offset before writing NewBytes and keeps the
// original bytes so the patch can be reverted exactly.
type Patch struct {
	Offset      int    `json:"offset"`
	OldBytes    []byte `json:"oldBytes"`
	NewBytes    []byte `json:"newBytes"`
	Description string `json:"description,omitempty"`
}

// Skip records a value the planner could not write into the tables (for
// example a replacement string longer than the slot it must fit). The engine
// reports these so the operator knows a field will diverge from the registry.
type Skip struct {
	Description string `json:"description"`
	OldValue    string `json:"oldValue"`
	NewValue    string `json:"newValue"`
	Reason      string `json:"reason"`
}

// MemoryDevice is the spoofed identity of one populated Type 17 memory
// structure, in table order. Empty/zero fields are left untouched.
type MemoryDevice struct {
	Manufacturer            string `json:"manufacturer,omitempty"`
	Serial                  string `json:"serial,omitempty"`
	AssetTag                string `json:"assetTag,omitempty"`
	PartNumber              string `json:"partNumber,omitempty"`
	SizeMB                  int    `json:"sizeMB,omitempty"`
	SpeedMHz                int    `json:"speedMHz,omitempty"`
	ConfiguredMHz           int    `json:"configuredMHz,omitempty"`
	ConfiguredVoltageMilliV int    `json:"configuredVoltageMilliV,omitempty"`
}

// Values carries the spoofed firmware identity to write into the SMBIOS
// tables. Empty fields are left untouched. The engine maps the spoof profile
// onto this struct; keeping it separate from model.Report keeps this package
// pure and trivially testable.
type Values struct {
	// Type 1 (System)
	SystemUUID         string // canonical 8-4-4-4-12 form
	SystemManufacturer string
	SystemProduct      string
	SystemVersion      string
	SystemSerial       string
	SystemSKU          string
	SystemFamily       string
	// Type 2 (Baseboard)
	BoardManufacturer string
	BoardProduct      string
	BoardVersion      string
	BoardSerial       string
	BoardAssetTag     string
	// Type 0 (BIOS)
	BIOSVendor       string
	BIOSVersion      string
	BIOSReleaseDate  string
	BIOSROMSizeUnits int // Type 0 byte 5, 64 KiB units; 0 leaves untouched
	// Type 3 (Chassis)
	ChassisManufacturer string
	ChassisVersion      string
	ChassisSerial       string
	ChassisAssetTag     string
	ChassisType         int // SMBIOS MISC_CHASSIS_TYPE code; 0 leaves untouched
	// Type 4 (Processor Information)
	ProcessorManufacturer string
	ProcessorVersion      string
	ProcessorSerial       string
	ProcessorAssetTag     string
	ProcessorPartNumber   string
	ProcessorID           string // 16 hex digits (EDX:EAX, WMI ProcessorId form)
	ProcessorFamily       int    // SMBIOS family byte, or extended Family2 code (>0xFF)
	ProcessorVoltage      float64
	ProcessorMaxSpeedMHz  int
	ProcessorSpeedMHz     int
	ProcessorCoreCount    int
	ProcessorThreadCount  int
	// Type 7 (Cache Information), sizes in KiB.
	CacheL1KB int
	CacheL2KB int
	CacheL3KB int
	// Type 17 (Memory Device), mapped to populated structures in table order.
	MemoryDevices []MemoryDevice
	// Type 9 (System Slot): one designation per slot structure, in table
	// order. Designations are firmware-chosen labels ("PCIEX16_1") that
	// anti-cheat can fingerprint against the board.
	SystemSlotDesignations []string
	// Type 32 (System Boot Information): boot status byte (offset 4).
	// 0 = leave untouched; 1 = normal boot (most common real value).
	BootStatus int
	// Type 16 (Physical Memory Array): max capacity in MB (u32 @7,
	// SMBIOS >= 2.4 formatted areas only). 0 leaves untouched.
	PhysicalArrayMaxMB uint32
	// Type 38 (IPMI Device Information): I2C slave address @4 and
	// interface type @5 (1 = I2C). 0 leaves each untouched.
	IPMIAddr      int
	IPMIInterface int
	// Types 11/35/41 and OEM-defined (128-254): every string is replaced
	// with the next entry of OEMStrings, cycling. Empty leaves untouched.
	OEMStrings []string
	// Type 43 (TPM Device)
	TPMVendorID        string // up to 4 ASCII characters, NUL padded on write
	TPMSpecMajor       int
	TPMSpecMinor       int
	TPMFirmwareVersion string // dotted quad, e.g. "7.85.4352.0"
	TPMDescription     string
}

// IsZero reports whether v carries no spoof values at all. Values contains a
// slice now, so it is no longer comparable with ==.
func (v Values) IsZero() bool {
	return v.SystemUUID == "" && v.SystemManufacturer == "" && v.SystemProduct == "" &&
		v.SystemVersion == "" && v.SystemSerial == "" && v.SystemSKU == "" &&
		v.SystemFamily == "" && v.BoardManufacturer == "" && v.BoardProduct == "" &&
		v.BoardVersion == "" && v.BoardSerial == "" && v.BoardAssetTag == "" &&
		v.BIOSVendor == "" && v.BIOSVersion == "" && v.BIOSReleaseDate == "" && v.BIOSROMSizeUnits == 0 &&
		v.ChassisManufacturer == "" && v.ChassisVersion == "" &&
		v.ChassisSerial == "" && v.ChassisAssetTag == "" && v.ChassisType == 0 &&
		v.ProcessorManufacturer == "" && v.ProcessorVersion == "" &&
		v.ProcessorSerial == "" && v.ProcessorAssetTag == "" &&
		v.ProcessorPartNumber == "" && v.ProcessorID == "" && v.ProcessorFamily == 0 &&
		v.ProcessorVoltage == 0 &&
		v.ProcessorMaxSpeedMHz == 0 &&
		v.ProcessorSpeedMHz == 0 && v.ProcessorCoreCount == 0 &&
		v.ProcessorThreadCount == 0 && v.CacheL1KB == 0 && v.CacheL2KB == 0 &&
		v.CacheL3KB == 0 && len(v.MemoryDevices) == 0 &&
		len(v.SystemSlotDesignations) == 0 && v.BootStatus == 0 && v.PhysicalArrayMaxMB == 0 &&
		v.IPMIAddr == 0 && v.IPMIInterface == 0 &&
		v.TPMVendorID == "" && v.TPMSpecMajor == 0 && v.TPMSpecMinor == 0 &&
		v.TPMFirmwareVersion == "" && v.TPMDescription == "" && len(v.OEMStrings) == 0
}

// stringEdit is one planned string-slot replacement, remembered per structure
// so an over-long replacement can trigger a whole-string-area compaction.
type stringEdit struct {
	strNum int
	value  string
	desc   string
}

// Plan is the result of PlanPatches: the byte-range rewrites plus any fields
// that could not be written.
type Plan struct {
	Patches   []Patch
	Skipped   []Skip
	strEdits  map[int][]stringEdit
	overflows map[int][]stringEdit
}

// PlanPatches parses table and returns the byte-range patches needed to
// rewrite the firmware identity described by v. Fields whose replacement does
// not fit the existing string slot are reported in Plan.Skipped instead of
// shifting the strings that follow. SMBIOS has no per-structure checksum
// (only the entry point is checksummed), so no trailing byte is synthesized:
// the last byte of a structure is a real field (System Family, a string
// index, a voltage, ...) and must never be adjusted as if it were a checksum.
func PlanPatches(table []byte, v Values) (*Plan, error) {
	structs, err := ParseTable(table)
	if err != nil {
		return nil, err
	}
	plan := &Plan{}
	memIdx := 0
	slotIdx := 0

	for _, st := range structs {
		var deltas []Patch
		switch st.Type {
		case TypeSystem:
			deltas = planSystem(st, v, plan)
		case TypeBaseboard:
			deltas = planBaseboard(st, v, plan)
		case TypeBIOS:
			deltas = planBIOS(st, v, plan)
		case TypeChassis:
			deltas = planChassis(st, v, plan)
		case TypeProcessor:
			deltas = planProcessor(st, v, plan)
		case TypeCache:
			deltas = planCache(st, v, plan)
		case TypeIPMI:
			deltas = planIPMI(st, v.IPMIAddr, v.IPMIInterface, plan)
		case TypePhysArray:
			deltas = planPhysArray(st, v.PhysicalArrayMaxMB, plan)
		case TypeBootInfo:
			deltas = planBootInfo(st, v.BootStatus, plan)
		case TypeSystemSlot:
			if slotIdx < len(v.SystemSlotDesignations) {
				deltas = planSystemSlot(st, v.SystemSlotDesignations[slotIdx], slotIdx, plan)
			}
			slotIdx++
		case TypeMemoryDevice:
			if memoryPopulated(st) {
				if memIdx < len(v.MemoryDevices) {
					deltas = planMemoryDevice(st, v.MemoryDevices[memIdx], memIdx, plan)
				}
				memIdx++
			}
		case TypeTPMDevice:
			deltas = planTPMDevice(st, v, plan)
		case TypeOEMStrings, TypeMgmtDevice, TypeOnboardExt:
			deltas = planOEMStrings(st, v, plan)
		default:
			if st.Type >= 128 && st.Type <= 254 {
				deltas = planOEMStrings(st, v, plan)
			} else {
				continue
			}
		}
		if len(plan.overflows[st.Offset]) > 0 {
			if area, ok := rebuildStringArea(st, plan.strEdits[st.Offset]); ok {
				// Drop the per-field string patches in this structure: the
				// whole-area patch replaces them and must match the original
				// bytes on apply.
				kept := deltas[:0]
				for _, p := range deltas {
					if p.Offset >= st.StringsOff && p.Offset < st.StringsEnd {
						continue
					}
					kept = append(kept, p)
				}
				deltas = append(kept, Patch{
					Offset:      st.StringsOff,
					OldBytes:    clone(st.StringArea),
					NewBytes:    area,
					Description: fmt.Sprintf("Type%d strings", st.Type),
				})
			} else {
				for _, e := range plan.overflows[st.Offset] {
					old, _ := st.String(e.strNum)
					plan.Skipped = append(plan.Skipped, Skip{
						Description: e.desc,
						OldValue:    old,
						NewValue:    e.value,
						Reason:      fmt.Sprintf("replacement (%d bytes) does not fit the structure's string area", len(e.value)+1),
					})
				}
			}
		}
		if len(deltas) > 0 {
			plan.Patches = append(plan.Patches, deltas...)
		}
	}
	return plan, nil
}

// parseStringList decodes the structure's original NUL-terminated strings
// (the area ends with an extra NUL).
func parseStringList(area []byte) []string {
	var out []string
	pos := 0
	for pos < len(area) {
		if area[pos] == 0 {
			break // area terminator
		}
		start := pos
		for pos < len(area) && area[pos] != 0 {
			pos++
		}
		out = append(out, strings.TrimRight(string(area[start:pos]), " "))
		if pos < len(area) {
			pos++
		}
		if pos < len(area) && area[pos] == 0 {
			break // area terminator after this string
		}
	}
	return out
}

// rebuildStringArea applies every replacement for one structure and rebuilds
// its string area at exactly the original byte length (padding the final
// string with spaces before its NUL). It succeeds only when the combined
// replacements fit the existing area, preserving all structure offsets.
func rebuildStringArea(st *Structure, edits []stringEdit) ([]byte, bool) {
	if len(edits) == 0 {
		return nil, false
	}
	vals := parseStringList(st.StringArea)
	if len(vals) == 0 {
		return nil, false
	}
	for _, e := range edits {
		if e.strNum < 1 || e.strNum > len(vals) {
			return nil, false
		}
		vals[e.strNum-1] = e.value
	}
	origLen := len(st.StringArea)
	total := 1 // final area terminator
	for _, v := range vals {
		total += len(v) + 1
	}
	if total > origLen {
		return nil, false
	}
	pad := origLen - total
	out := make([]byte, 0, origLen)
	for i, v := range vals {
		out = append(out, v...)
		if i == len(vals)-1 {
			for p := 0; p < pad; p++ {
				out = append(out, ' ')
			}
		}
		out = append(out, 0)
	}
	out = append(out, 0)
	if len(out) != origLen {
		return nil, false
	}
	return out, true
}

// memoryPopulated reports whether a Type 17 structure describes an installed
// module. Size == 0 is the spec's "no module installed" marker; the remaining
// fields are meaningless for empty slots.
func memoryPopulated(st *Structure) bool {
	if len(st.Formatted) < memSize+2 {
		return false
	}
	return binary.LittleEndian.Uint16(st.Formatted[memSize:memSize+2]) != 0
}

func planSystem(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, sysManufacturer, v.SystemManufacturer, "Type1 Manufacturer", plan)
	addStr(&out, st, sysProduct, v.SystemProduct, "Type1 Product", plan)
	addStr(&out, st, sysVersion, v.SystemVersion, "Type1 Version", plan)
	addStr(&out, st, sysSerial, v.SystemSerial, "Type1 Serial", plan)
	if v.SystemUUID != "" {
		u, err := ParseUUID(v.SystemUUID)
		if err != nil {
			plan.Skipped = append(plan.Skipped, Skip{
				Description: "Type1 UUID", NewValue: v.SystemUUID, Reason: err.Error(),
			})
		} else {
			off := st.Offset + sysUUID
			out = append(out, Patch{
				Offset:      off,
				OldBytes:    clone(st.Formatted[sysUUID : sysUUID+16]),
				NewBytes:    u,
				Description: "Type1 UUID",
			})
		}
	}
	// SKU and Family only exist on SMBIOS >= 2.4 structures (length > 0x1A).
	if st.Length > sysFamily {
		addStr(&out, st, sysSKU, v.SystemSKU, "Type1 SKU", plan)
		addStr(&out, st, sysFamily, v.SystemFamily, "Type1 Family", plan)
	}
	return out
}

func planBaseboard(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, bbManufacturer, v.BoardManufacturer, "Type2 Manufacturer", plan)
	addStr(&out, st, bbProduct, v.BoardProduct, "Type2 Product", plan)
	addStr(&out, st, bbVersion, v.BoardVersion, "Type2 Version", plan)
	addStr(&out, st, bbSerial, v.BoardSerial, "Type2 Serial", plan)
	if st.Length > bbAssetTag {
		addStr(&out, st, bbAssetTag, v.BoardAssetTag, "Type2 AssetTag", plan)
	}
	return out
}

func planBIOS(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, biosVendor, v.BIOSVendor, "Type0 Vendor", plan)
	addStr(&out, st, biosVersion, v.BIOSVersion, "Type0 Version", plan)
	addStr(&out, st, biosReleaseDate, v.BIOSReleaseDate, "Type0 ReleaseDate", plan)
	if v.BIOSROMSizeUnits > 0 && 5 < len(st.Formatted) && st.Formatted[5] != byte(v.BIOSROMSizeUnits) {
		out = append(out, Patch{
			Offset:      st.Offset + 5,
			OldBytes:    []byte{st.Formatted[5]},
			NewBytes:    []byte{byte(v.BIOSROMSizeUnits)},
			Description: "Type0 ROMSize",
		})
	}
	return out
}

func planChassis(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, chassisManufacturer, v.ChassisManufacturer, "Type3 Manufacturer", plan)
	addStr(&out, st, chassisVersion, v.ChassisVersion, "Type3 Version", plan)
	addStr(&out, st, chassisSerial, v.ChassisSerial, "Type3 Serial", plan)
	if st.Length > chassisAssetTag {
		addStr(&out, st, chassisAssetTag, v.ChassisAssetTag, "Type3 AssetTag", plan)
	}
	if v.ChassisType > 0 && v.ChassisType <= 0xFF && chassisType < len(st.Formatted) {
		if int(st.Formatted[chassisType]) != v.ChassisType {
			out = append(out, Patch{
				Offset:      st.Offset + chassisType,
				OldBytes:    clone(st.Formatted[chassisType : chassisType+1]),
				NewBytes:    []byte{byte(v.ChassisType)},
				Description: "Type3 ChassisType",
			})
		}
	}
	return out
}

func planProcessor(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, procManufacturer, v.ProcessorManufacturer, "Type4 Manufacturer", plan)
	addStr(&out, st, procVersion, v.ProcessorVersion, "Type4 Version", plan)
	if st.Length > procPartNumber {
		addStr(&out, st, procSerial, v.ProcessorSerial, "Type4 Serial", plan)
		addStr(&out, st, procAssetTag, v.ProcessorAssetTag, "Type4 AssetTag", plan)
		addStr(&out, st, procPartNumber, v.ProcessorPartNumber, "Type4 PartNumber", plan)
	}
	addU16(&out, st, procMaxSpeed, v.ProcessorMaxSpeedMHz, "Type4 MaxSpeed", plan)
	addU16(&out, st, procCurrentSpeed, v.ProcessorSpeedMHz, "Type4 CurrentSpeed", plan)
	if v.ProcessorID != "" {
		if raw, ok := parseProcessorID(v.ProcessorID); ok && procID+8 <= len(st.Formatted) {
			if !bytesEqual(st.Formatted[procID:procID+8], raw) {
				out = append(out, Patch{
					Offset:      st.Offset + procID,
					OldBytes:    clone(st.Formatted[procID : procID+8]),
					NewBytes:    raw,
					Description: "Type4 ProcessorID",
				})
			}
		} else if !ok {
			plan.Skipped = append(plan.Skipped, Skip{
				Description: "Type4 ProcessorID", NewValue: v.ProcessorID,
				Reason: "processor id is not 16 hex digits",
			})
		}
	}
	if v.ProcessorFamily > 0 {
		if v.ProcessorFamily <= 0xFF {
			if procFamily < len(st.Formatted) && int(st.Formatted[procFamily]) != v.ProcessorFamily {
				out = append(out, Patch{
					Offset:      st.Offset + procFamily,
					OldBytes:    clone(st.Formatted[procFamily : procFamily+1]),
					NewBytes:    []byte{byte(v.ProcessorFamily)},
					Description: "Type4 Family",
				})
			}
		} else if procFamily2+2 <= len(st.Formatted) {
			nb := make([]byte, 2)
			binary.LittleEndian.PutUint16(nb, uint16(v.ProcessorFamily))
			if int(st.Formatted[procFamily]) != 0xFE {
				out = append(out, Patch{
					Offset:      st.Offset + procFamily,
					OldBytes:    clone(st.Formatted[procFamily : procFamily+1]),
					NewBytes:    []byte{0xFE},
					Description: "Type4 Family",
				})
			}
			if !bytesEqual(st.Formatted[procFamily2:procFamily2+2], nb) {
				out = append(out, Patch{
					Offset:      st.Offset + procFamily2,
					OldBytes:    clone(st.Formatted[procFamily2 : procFamily2+2]),
					NewBytes:    nb,
					Description: "Type4 Family2",
				})
			}
		}
	}
	if v.ProcessorVoltage > 0 && procVoltage < len(st.Formatted) {
		tenths := int(v.ProcessorVoltage*10 + 0.5)
		if tenths < 0 {
			tenths = 0
		}
		if tenths > 0x7F {
			tenths = 0x7F
		}
		want := byte(0x80 | tenths)
		if st.Formatted[procVoltage] != want {
			out = append(out, Patch{
				Offset:      st.Offset + procVoltage,
				OldBytes:    clone(st.Formatted[procVoltage : procVoltage+1]),
				NewBytes:    []byte{want},
				Description: "Type4 Voltage",
			})
		}
	}
	// Core/thread counts are only defined from SMBIOS 2.5 (structure length
	// through 0x25); dmidecode refuses to read them below 0x28. Patch the
	// legacy bytes when the structure carries them, and mirror large counts
	// into the SMBIOS 3.0 extended words (0x2A/0x2C/0x2E) when present.
	if v.ProcessorCoreCount > 0 && len(st.Formatted) > procThreadCount {
		addCount(&out, st, procCoreCount, procCoreCount2, v.ProcessorCoreCount, "Type4 CoreCount", plan)
		addCount(&out, st, procCoreEnabled, procCoreEnabled2, v.ProcessorCoreCount, "Type4 CoreEnabled", plan)
		if v.ProcessorThreadCount > 0 {
			addCount(&out, st, procThreadCount, procThreadCount2, v.ProcessorThreadCount, "Type4 ThreadCount", plan)
			addU16(&out, st, procThreadEnabled2, v.ProcessorThreadCount, "Type4 ThreadEnabled", plan)
		}
	}
	return out
}

// planSystemSlot patches the Type 9 slot designation string (offset 4, a
// string index) so firmware-chosen labels stop fingerprinting the board.
// Only the string is rewritten; slot type/usage/characteristics bytes are
// left exactly as firmware reported them.
func planSystemSlot(st *Structure, designation string, idx int, plan *Plan) []Patch {
	var out []Patch
	addStr(&out, st, 4, designation, fmt.Sprintf("Type9[%d] Designation", idx), plan)
	return out
}

// planBootInfo patches the Type 32 boot status byte (offset 4) to a normal
// boot, hiding firmware/ACPI debug boot markers left by anti-cheat tools.
func planBootInfo(st *Structure, status int, plan *Plan) []Patch {
	var out []Patch
	if status <= 0 || 4 >= len(st.Formatted) {
		return out
	}
	if st.Formatted[4] == byte(status) {
		return out
	}
	out = append(out, Patch{
		Offset:      st.Offset + 4,
		OldBytes:    []byte{st.Formatted[4]},
		NewBytes:    []byte{byte(status)},
		Description: "Type32 BootStatus",
	})
	return out
}

// planPhysArray patches the Type 16 max-capacity u32 (offset 7, MB) when the
// structure is a SMBIOS 2.4+ formatted area (length >= 11). Older short
// structures carry no capacity field and are left alone.
func planPhysArray(st *Structure, maxMB uint32, plan *Plan) []Patch {
	var out []Patch
	if maxMB == 0 || 11 > len(st.Formatted) {
		return out
	}
	if binary.LittleEndian.Uint32(st.Formatted[7:11]) == maxMB {
		return out
	}
	nb := make([]byte, 4)
	binary.LittleEndian.PutUint32(nb, maxMB)
	out = append(out, Patch{
		Offset:      st.Offset + 7,
		OldBytes:    clone(st.Formatted[7:11]),
		NewBytes:    nb,
		Description: "Type16 MaxCapacity",
	})
	return out
}

// planIPMI patches the Type 38 I2C slave address and interface type.
func planIPMI(st *Structure, addr, iface int, plan *Plan) []Patch {
	var out []Patch
	if len(st.Formatted) < 6 {
		return out
	}
	if addr > 0 && st.Formatted[4] != byte(addr) {
		out = append(out, Patch{
			Offset:      st.Offset + 4,
			OldBytes:    []byte{st.Formatted[4]},
			NewBytes:    []byte{byte(addr)},
			Description: "Type38 I2CAddress",
		})
	}
	if iface > 0 && st.Formatted[5] != byte(iface) {
		out = append(out, Patch{
			Offset:      st.Offset + 5,
			OldBytes:    []byte{st.Formatted[5]},
			NewBytes:    []byte{byte(iface)},
			Description: "Type38 InterfaceType",
		})
	}
	return out
}

// planCache patches Type 7 installed/maximum cache sizes by cache level. The
// 16-bit SMBIOS_CACHE_SIZE uses bit15 for 64 KiB granularity; SMBIOS 3.1 adds
// 32-bit size fields (same bit31 convention) when the structure is long enough.
func planCache(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	if st.Length < cacheInstalled+2 {
		return out
	}
	cfg := binary.LittleEndian.Uint16(st.Formatted[cacheConfig : cacheConfig+2])
	level := int((cfg >> 5) & 0x7)
	var kb int
	switch level {
	case 1:
		kb = v.CacheL1KB
	case 2:
		kb = v.CacheL2KB
	case 3:
		kb = v.CacheL3KB
	default:
		if v.CacheL1KB == 0 && v.CacheL2KB == 0 && v.CacheL3KB == 0 {
			return out
		}
		// Unknown level: leave it to the explicit sizes below.
		if st.Length >= cacheInstalled2+4 {
			// nothing to infer; skip an unattributed cache structure
		}
		return out
	}
	if kb <= 0 {
		return out
	}
	raw, ok := encodeCacheSize16(kb)
	if ok {
		if cacheMaxSize+2 <= len(st.Formatted) {
			old := binary.LittleEndian.Uint16(st.Formatted[cacheMaxSize : cacheMaxSize+2])
			if old != raw {
				nb := make([]byte, 2)
				binary.LittleEndian.PutUint16(nb, raw)
				out = append(out, Patch{
					Offset:      st.Offset + cacheMaxSize,
					OldBytes:    clone(st.Formatted[cacheMaxSize : cacheMaxSize+2]),
					NewBytes:    nb,
					Description: fmt.Sprintf("Type7 L%d MaxSize", level),
				})
			}
		}
		old := binary.LittleEndian.Uint16(st.Formatted[cacheInstalled : cacheInstalled+2])
		if old != raw {
			nb := make([]byte, 2)
			binary.LittleEndian.PutUint16(nb, raw)
			out = append(out, Patch{
				Offset:      st.Offset + cacheInstalled,
				OldBytes:    clone(st.Formatted[cacheInstalled : cacheInstalled+2]),
				NewBytes:    nb,
				Description: fmt.Sprintf("Type7 L%d InstalledSize", level),
			})
		}
	}
	if cacheInstalled2+4 <= len(st.Formatted) {
		raw32 := encodeCacheSize32(kb)
		if cacheMaxSize2+4 <= len(st.Formatted) {
			old := binary.LittleEndian.Uint32(st.Formatted[cacheMaxSize2 : cacheMaxSize2+4])
			if old != raw32 {
				nb := make([]byte, 4)
				binary.LittleEndian.PutUint32(nb, raw32)
				out = append(out, Patch{
					Offset:      st.Offset + cacheMaxSize2,
					OldBytes:    clone(st.Formatted[cacheMaxSize2 : cacheMaxSize2+4]),
					NewBytes:    nb,
					Description: fmt.Sprintf("Type7 L%d MaxSize2", level),
				})
			}
		}
		old := binary.LittleEndian.Uint32(st.Formatted[cacheInstalled2 : cacheInstalled2+4])
		if old != raw32 {
			nb := make([]byte, 4)
			binary.LittleEndian.PutUint32(nb, raw32)
			out = append(out, Patch{
				Offset:      st.Offset + cacheInstalled2,
				OldBytes:    clone(st.Formatted[cacheInstalled2 : cacheInstalled2+4]),
				NewBytes:    nb,
				Description: fmt.Sprintf("Type7 L%d InstalledSize2", level),
			})
		}
	}
	return out
}

func encodeCacheSize16(kb int) (uint16, bool) {
	if kb <= 0x7FFF {
		return uint16(kb), true
	}
	if kb%64 == 0 && kb/64 <= 0x7FFF {
		return uint16(0x8000 | (kb / 64)), true
	}
	return 0, false
}

func encodeCacheSize32(kb int) uint32 {
	if kb > 0x7FFF && kb%64 == 0 && kb/64 <= 0x7FFFFFFF {
		return 0x80000000 | uint32(kb/64)
	}
	if kb > 0x7FFFFFFF {
		return 0x80000000 | uint32(kb/64)
	}
	return uint32(kb)
}

func planMemoryDevice(st *Structure, dev MemoryDevice, idx int, plan *Plan) []Patch {
	var out []Patch
	prefix := fmt.Sprintf("Type17[%d] ", idx)
	addStr(&out, st, memManufacturer, dev.Manufacturer, prefix+"Manufacturer", plan)
	if st.Length > memPartNumber {
		addStr(&out, st, memSerial, dev.Serial, prefix+"Serial", plan)
		addStr(&out, st, memAssetTag, dev.AssetTag, prefix+"AssetTag", plan)
		addStr(&out, st, memPartNumber, dev.PartNumber, prefix+"PartNumber", plan)
	}
	if dev.SizeMB > 0 && memSize+2 <= len(st.Formatted) {
		if dev.SizeMB <= 0x7FFF {
			// bit15 set = megabytes in bits 14:0.
			want := uint16(0x8000 | dev.SizeMB)
			if binary.LittleEndian.Uint16(st.Formatted[memSize:memSize+2]) != want {
				nb := make([]byte, 2)
				binary.LittleEndian.PutUint16(nb, want)
				out = append(out, Patch{
					Offset: st.Offset + memSize, OldBytes: clone(st.Formatted[memSize : memSize+2]),
					NewBytes: nb, Description: prefix + "Size",
				})
			}
		} else if memExtSize+4 <= len(st.Formatted) {
			if binary.LittleEndian.Uint16(st.Formatted[memSize:memSize+2]) != 0x7FFF {
				out = append(out, Patch{
					Offset: st.Offset + memSize, OldBytes: clone(st.Formatted[memSize : memSize+2]),
					NewBytes: []byte{0xFF, 0x7F}, Description: prefix + "Size",
				})
			}
			nb := make([]byte, 4)
			binary.LittleEndian.PutUint32(nb, uint32(dev.SizeMB)&0x7FFFFFFF)
			if !bytesEqual(st.Formatted[memExtSize:memExtSize+4], nb) {
				out = append(out, Patch{
					Offset: st.Offset + memExtSize, OldBytes: clone(st.Formatted[memExtSize : memExtSize+4]),
					NewBytes: nb, Description: prefix + "ExtendedSize",
				})
			}
		}
	}
	addU16(&out, st, memSpeed, dev.SpeedMHz, prefix+"Speed", plan)
	addU16(&out, st, memConfigSpeed, dev.ConfiguredMHz, prefix+"ConfiguredSpeed", plan)
	addU16(&out, st, memVoltage, dev.ConfiguredVoltageMilliV, prefix+"ConfiguredVoltage", plan)
	return out
}

func planTPMDevice(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	if len(v.TPMVendorID) > 0 && tpmVendorID+4 <= len(st.Formatted) {
		var want [4]byte
		for i := 0; i < 4; i++ {
			if i < len(v.TPMVendorID) {
				want[i] = v.TPMVendorID[i]
			} else {
				want[i] = 0
			}
		}
		if !bytesEqual(st.Formatted[tpmVendorID:tpmVendorID+4], want[:]) {
			out = append(out, Patch{
				Offset: st.Offset + tpmVendorID, OldBytes: clone(st.Formatted[tpmVendorID : tpmVendorID+4]),
				NewBytes: clone(want[:]), Description: "Type43 VendorID",
			})
		}
	}
	if v.TPMSpecMajor > 0 && tpmMinorSpec < len(st.Formatted) {
		if int(st.Formatted[tpmMajorSpec]) != v.TPMSpecMajor || int(st.Formatted[tpmMinorSpec]) != v.TPMSpecMinor {
			out = append(out, Patch{
				Offset: st.Offset + tpmMajorSpec, OldBytes: clone(st.Formatted[tpmMajorSpec : tpmMinorSpec+1]),
				NewBytes: []byte{byte(v.TPMSpecMajor), byte(v.TPMSpecMinor)}, Description: "Type43 SpecVersion",
			})
		}
	}
	if v.TPMFirmwareVersion != "" {
		if fw1, fw2, ok := ParseTPMFirmwareVersion(v.TPMFirmwareVersion); ok && tpmFirmware2+4 <= len(st.Formatted) {
			want := make([]byte, 8)
			binary.LittleEndian.PutUint32(want[0:4], fw1)
			binary.LittleEndian.PutUint32(want[4:8], fw2)
			if !bytesEqual(st.Formatted[tpmFirmware1:tpmFirmware1+8], want) {
				out = append(out, Patch{
					Offset: st.Offset + tpmFirmware1, OldBytes: clone(st.Formatted[tpmFirmware1 : tpmFirmware1+8]),
					NewBytes: want, Description: "Type43 FirmwareVersion",
				})
			}
		}
	}
	addStr(&out, st, tpmDescription, v.TPMDescription, "Type43 Description", plan)
	return out
}

// ParseTPMFirmwareVersion parses a dotted quad "a.b.c.d" into the two 32-bit
// SMBIOS Type 43 firmware words: major.minor and build.revision.
func ParseTPMFirmwareVersion(s string) (fw1, fw2 uint32, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 4 {
		return 0, 0, false
	}
	var vals [4]uint32
	for i, p := range parts {
		n, err := parseDecimal(p)
		if err != nil || n > 0xFFFF {
			return 0, 0, false
		}
		vals[i] = n
	}
	return (vals[0] << 16) | vals[1], (vals[2] << 16) | vals[3], true
}

func parseDecimal(s string) (uint32, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	var n uint32
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("not decimal")
		}
		n = n*10 + uint32(c-'0')
	}
	return n, nil
}

// parseProcessorID converts a 16-hex-digit WMI ProcessorId ("EDX:EAX", with
// EDX first) into the 8-byte SMBIOS layout: EAX little-endian then EDX
// little-endian.
func parseProcessorID(s string) ([]byte, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if len(s) != 16 {
		return nil, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return nil, false
	}
	edx := uint32(v >> 32)
	eax := uint32(v)
	out := make([]byte, 8)
	binary.LittleEndian.PutUint32(out[0:4], eax)
	binary.LittleEndian.PutUint32(out[4:8], edx)
	return out, true
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// addU16 appends a little-endian u16 patch when the field exists and changes.
func addU16(out *[]Patch, st *Structure, off, val int, desc string, plan *Plan) {
	if val <= 0 || off+2 > len(st.Formatted) {
		return
	}
	if val > 0xFFFF {
		val = 0xFFFF
	}
	old := binary.LittleEndian.Uint16(st.Formatted[off : off+2])
	if old == uint16(val) {
		return
	}
	nb := make([]byte, 2)
	binary.LittleEndian.PutUint16(nb, uint16(val))
	*out = append(*out, Patch{
		Offset:      st.Offset + off,
		OldBytes:    clone(st.Formatted[off : off+2]),
		NewBytes:    nb,
		Description: desc,
	})
}

// addCount writes a byte count field and, when the count exceeds 0xFE (the
// spec's 0xFF "see extended field" sentinel), the 16-bit extended companion
// at extOff. The extended word is only written when the structure is long
// enough to carry it.
func addCount(out *[]Patch, st *Structure, off, extOff, val int, desc string, plan *Plan) {
	if val <= 0 || off >= len(st.Formatted) {
		return
	}
	byteVal := val
	extended := false
	if val > 0xFE {
		byteVal = 0xFF
		extended = true
	}
	if int(st.Formatted[off]) != byteVal {
		*out = append(*out, Patch{
			Offset:      st.Offset + off,
			OldBytes:    clone(st.Formatted[off : off+1]),
			NewBytes:    []byte{byte(byteVal)},
			Description: desc,
		})
	}
	if extended && extOff+2 <= len(st.Formatted) {
		nb := make([]byte, 2)
		binary.LittleEndian.PutUint16(nb, uint16(val))
		if st.Formatted[extOff] != nb[0] || st.Formatted[extOff+1] != nb[1] {
			*out = append(*out, Patch{
				Offset:      st.Offset + extOff,
				OldBytes:    clone(st.Formatted[extOff : extOff+2]),
				NewBytes:    nb,
				Description: desc + "2",
			})
		}
	}
}

// addStr appends a patch that rewrites the string referenced by the formatted
// area's string-index byte at offset fOff to value. A replacement that does
// not fit the existing slot (string + NUL) is reported on plan.Skipped rather
// than clobbering the next string.
// planOEMStrings replaces every string in OEM-string / management-device /
// onboard-device / OEM-defined structures with a spoofed string, cycling
// through v.OEMStrings. These structures carry no other identity fields of
// consequence; the strings alone fingerprint the board.
func planOEMStrings(st *Structure, v Values, plan *Plan) []Patch {
	var out []Patch
	if len(v.OEMStrings) == 0 || len(st.StringArea) == 0 {
		return out
	}
	n := 1
	for {
		if _, ok := st.String(n); !ok {
			break
		}
		addStrNum(&out, st, n, v.OEMStrings[(n-1)%len(v.OEMStrings)],
			fmt.Sprintf("Type%d string %d", st.Type, n), plan)
		n++
	}
	return out
}

func addStr(out *[]Patch, st *Structure, fOff int, value, desc string, plan *Plan) {
	if value == "" {
		return
	}
	if fOff >= len(st.Formatted) {
		return
	}
	// The byte at fOff holds the 1-based string NUMBER, not an offset; 0 means
	// the field is not present in this structure.
	strNum := int(st.Formatted[fOff])
	if strNum == 0 {
		return
	}
	addStrNum(out, st, strNum, value, desc, plan)
}

// addStrNum is addStr for a string addressed by its 1-based number directly.
func addStrNum(out *[]Patch, st *Structure, strNum int, value, desc string, plan *Plan) {
	if value == "" || strNum <= 0 {
		return
	}
	_, ok := st.String(strNum)
	if !ok {
		// The structure references this string index but the string area does
		// not contain it; nothing sensible to patch.
		return
	}
	strOff, ok := st.StringOffset(strNum)
	if !ok {
		return
	}
	// The slot runs from strOff to the NUL that terminates this string.
	slotEnd := strOff
	for slotEnd < st.StringsEnd && st.StringArea[slotEnd-st.StringsOff] != 0 {
		slotEnd++
	}
	slotEnd++ // include the terminating NUL
	oldLen := slotEnd - strOff
	newLen := len(value) + 1 // +NUL

	if newLen > oldLen {
		// Replacing with a longer string would overflow this slot; remember it
		// and let PlanPatches try compacting the whole string area. If that
		// still does not fit, it is reported as a Skip after planning.
		edit := stringEdit{strNum: strNum, value: value, desc: desc}
		if plan.strEdits == nil {
			plan.strEdits = map[int][]stringEdit{}
		}
		if plan.overflows == nil {
			plan.overflows = map[int][]stringEdit{}
		}
		plan.strEdits[st.Offset] = append(plan.strEdits[st.Offset], edit)
		plan.overflows[st.Offset] = append(plan.overflows[st.Offset], edit)
		return
	}
	if plan.strEdits == nil {
		plan.strEdits = map[int][]stringEdit{}
	}
	plan.strEdits[st.Offset] = append(plan.strEdits[st.Offset], stringEdit{strNum: strNum, value: value, desc: desc})
	// Write the new string + trailing spaces + NUL inside the existing slot.
	// Padding MUST sit before the NUL (inside the same string): a space after
	// the NUL would be parsed as an extra string by standard SMBIOS walkers
	// (dmidecode, Windows), shifting every later string index in the area.
	nb := make([]byte, oldLen)
	for i := range nb {
		nb[i] = ' '
	}
	copy(nb, value)
	nb[oldLen-1] = 0
	*out = append(*out, Patch{
		Offset:      strOff,
		OldBytes:    clone(st.StringArea[strOff-st.StringsOff : slotEnd-st.StringsOff]),
		NewBytes:    nb,
		Description: desc,
	})
}

// ParseUUID decodes a canonical UUID string ("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
// into the 16 byte SMBIOS representation. SMBIOS >= 2.6 stores the first three
// fields little-endian and the last two big-endian (the "%pUl" layout Windows
// and WMI display), which is what we emit here so the tables agree with the
// registry GUID strings.
func ParseUUID(s string) ([]byte, error) {
	hexStr := strings.ReplaceAll(s, "-", "")
	if len(hexStr) != 32 {
		return nil, fmt.Errorf("invalid uuid %q", s)
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("invalid uuid %q: %w", s, err)
	}
	// raw is big-endian bytes [b0..b15]. SMBIOS wants the first 8 bytes
	// byte-reversed within each of the first two 4-byte groups.
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5], out[6], out[7] = raw[7], raw[6], raw[5], raw[4]
	// Last 8 bytes: copy as-is (big-endian).
	copy(out[8:16], raw[8:16])
	return out, nil
}

// FormatUUID encodes the 16 byte SMBIOS UUID representation back into the
// canonical 8-4-4-4-12 string form.
func FormatUUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	var h [16]byte
	copy(h[:], b)
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		h[3], h[2], h[1], h[0], h[7], h[6], h[5], h[4], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15])
}

// ApplyPatches writes every patch into table after verifying the expected old
// bytes. It returns the number of patches applied and the first mismatch
// error, if any. This is the same operation the kernel driver performs, so
// the Go side can dry-run a plan against a table blob it already holds.
func ApplyPatches(table []byte, patches []Patch) (int, error) {
	applied := 0
	for _, p := range patches {
		if len(p.OldBytes) != len(p.NewBytes) {
			return applied, fmt.Errorf("patch %q: old (%d bytes) and new (%d bytes) lengths differ", p.Description, len(p.OldBytes), len(p.NewBytes))
		}
		if p.Offset < 0 || p.Offset+len(p.OldBytes) > len(table) {
			return applied, fmt.Errorf("patch %q at offset %d overruns table (%d bytes)", p.Description, p.Offset, len(table))
		}
		for i, b := range p.OldBytes {
			if table[p.Offset+i] != b {
				return applied, fmt.Errorf("patch %q: byte at offset %d is %02x, expected %02x", p.Description, p.Offset+i, table[p.Offset+i], b)
			}
		}
		copy(table[p.Offset:], p.NewBytes)
		applied++
	}
	return applied, nil
}

func clone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
