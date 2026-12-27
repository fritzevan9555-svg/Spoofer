package spoof

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Storage identity plan shared with the kernel disk filter. The filter
// intercepts the storage stack (IOCTL_STORAGE_QUERY_PROPERTY, SCSI/ATA
// pass-through, NVMe identify, PnP query-id) and rewrites drive identity from
// this table. Each entry is matched against what the hardware really reports
// (old fields, trimmed, case-insensitive) and replaced by the new values.
//
// Layout (little-endian, fixed-size so the C side needs no allocator):
//
//	header:  "SPST" | u32 version (1) | u32 count
//	entry:   char OldVendor[16]  char OldModel[48]
//	         char OldFirmware[16] char OldSerial[32]
//	         char NewVendor[16]  char NewModel[48]
//	         char NewFirmware[16] char NewSerial[32]
//
// All strings are NUL-terminated ASCII and zero-padded to the field size.
const (
	storagePlanMagic     = "SPST"
	storagePlanVersion   = 2
	storageVendorMax     = 16
	storageModelMax      = 48
	storageFirmwareMax   = 16
	storageSerialMax     = 32
	storagePlanHeaderLen = 12
	// Legacy v1 entry: 2*(vendor+model+firmware+serial) = 224 bytes. v2 appends
	// NewCapacityBytes (u64) + NewBusType (u8) + 7 reserved bytes = 240 bytes.
	storageEntryV1Size = 2 * (storageVendorMax + storageModelMax + storageFirmwareMax + storageSerialMax)
	storageEntrySize   = storageEntryV1Size + 16
	maxStorageEntries  = 16
)

// StorageEntry is one drive's real (old) and spoofed (new) identity. Old
// fields are the match key; New fields are what every storage read path must
// return after the filter is active. An empty New field keeps the original.
type StorageEntry struct {
	OldVendor   string `json:"oldVendor,omitempty"`
	OldModel    string `json:"oldModel,omitempty"`
	OldFirmware string `json:"oldFirmware,omitempty"`
	OldSerial   string `json:"oldSerial,omitempty"`
	NewVendor   string `json:"newVendor,omitempty"`
	NewModel    string `json:"newModel,omitempty"`
	NewFirmware string `json:"newFirmware,omitempty"`
	NewSerial   string `json:"newSerial,omitempty"`
	// NewCapacityBytes, when non-zero, is the capacity reported by
	// IOCTL_DISK_GET_LENGTH_INFO / GET_DRIVE_GEOMETRY_EX / READ_CAPACITY.
	NewCapacityBytes uint64 `json:"newCapacityBytes,omitempty"`
	// NewBusType, when non-zero, is the STORAGE_BUS_TYPE (NVMe=17, SATA=11,
	// USB=7, ...) returned in STORAGE_DEVICE_DESCRIPTOR.
	NewBusType uint8 `json:"newBusType,omitempty"`
}

// storageBytesFromGB converts a profile capacity in GiB to exact bytes.
func storageBytesFromGB(gb float64) uint64 {
	if gb <= 0 {
		return 0
	}
	return uint64(gb * 1024 * 1024 * 1024)
}

// storageBusType maps the profile's interface label to STORAGE_BUS_TYPE.
func storageBusType(iface string) uint8 {
	switch strings.ToLower(strings.TrimSpace(iface)) {
	case "nvme", "thunderbolt":
		// STORAGE_BUS_TYPE has no NVMe value (NVMe drives report
		// BusTypeUnknown); leave the descriptor BusType untouched.
		return 0
	case "sata":
		return 11 // BusTypeSata
	case "usb":
		return 7 // BusTypeUsb
	case "scsi":
		return 1 // BusTypeScsi
	case "sas":
		return 10 // BusTypeSas
	case "raid":
		return 8 // BusTypeRAID
	case "iscsi":
		return 9 // BusTypeiScsi
	case "emmc", "mmc":
		return 13 // BusTypeMmc
	case "sd":
		return 12 // BusTypeSd
	case "ata", "ide":
		return 3 // BusTypeAta
	case "virtual":
		return 14 // BusTypeVirtual
	default:
		return 0
	}
}

// storagePlanEntries derives the per-drive rewrite table from the real and
// spoofed reports. Drives pair by position (the detection order is the
// physical enumeration order, and the profile merge keeps that order); a
// machine with more physical drives than the profile overrides keeps the
// surplus drives real rather than guessing.
func storagePlanEntries(real, spoofed *model.Report) []StorageEntry {
	if real == nil || spoofed == nil {
		return nil
	}
	n := len(real.Storage.Drives)
	if len(spoofed.Storage.Drives) < n {
		n = len(spoofed.Storage.Drives)
	}
	var out []StorageEntry
	for i := 0; i < n; i++ {
		od, nd := real.Storage.Drives[i], spoofed.Storage.Drives[i]
		e := StorageEntry{
			OldModel:    strings.TrimSpace(od.Model),
			OldFirmware: strings.TrimSpace(od.Firmware),
			OldSerial:   strings.TrimSpace(od.Serial),
			NewModel:    strings.TrimSpace(nd.Model),
			NewFirmware: strings.TrimSpace(nd.Firmware),
			NewSerial:   strings.TrimSpace(nd.Serial),
		}
		if nc, oc := storageBytesFromGB(nd.CapacityGB), storageBytesFromGB(od.CapacityGB); nc > 0 && nc != oc {
			e.NewCapacityBytes = nc
		}
		if nb, ob := storageBusType(nd.Interface), storageBusType(od.Interface); nb != 0 && nb != ob {
			e.NewBusType = nb
		}
		// Keep the spoofed serial no longer than the real slot when the real
		// serial is known: the same length-bounded replacement then fits every
		// path that rewrites in place (VPD 0x83 / StorageDeviceIdProperty
		// tokens, PnP instance id), instead of only the descriptor rebuild.
		if n := len(e.OldSerial); n > 0 && len(e.NewSerial) > n {
			maxLen := n
			if maxLen < 8 {
				maxLen = 8
			}
			if maxLen > storageSerialMax-1 {
				maxLen = storageSerialMax - 1
			}
			e.NewSerial = sanitizeStorageStr(e.NewSerial, maxLen)
		}
		if e.OldModel == "" && e.OldSerial == "" {
			continue // nothing the filter could match on
		}
		if e.NewModel == "" && e.NewFirmware == "" && e.NewSerial == "" {
			continue // no spoofed identity to write
		}
		if sameStorageIdentity(e) {
			continue
		}
		out = append(out, e)
		if len(out) >= maxStorageEntries {
			break
		}
	}
	return out
}

func sameStorageIdentity(e StorageEntry) bool {
	return strings.EqualFold(e.OldModel, e.NewModel) &&
		strings.EqualFold(e.OldFirmware, e.NewFirmware) &&
		strings.EqualFold(e.OldSerial, e.NewSerial) &&
		e.NewCapacityBytes == 0 && e.NewBusType == 0
}

// EncodeStoragePlan serializes entries into the SPST v2 blob the driver parses.
func EncodeStoragePlan(entries []StorageEntry) []byte {
	count := len(entries)
	if count > maxStorageEntries {
		count = maxStorageEntries
	}
	out := make([]byte, storagePlanHeaderLen+count*storageEntrySize)
	copy(out[0:4], storagePlanMagic)
	binary.LittleEndian.PutUint32(out[4:8], storagePlanVersion)
	binary.LittleEndian.PutUint32(out[8:12], uint32(count))
	for i := 0; i < count; i++ {
		e := entries[i]
		base := storagePlanHeaderLen + i*storageEntrySize
		putFixedStr(out[base:base+storageVendorMax], e.OldVendor)
		putFixedStr(out[base+storageVendorMax:base+storageVendorMax+storageModelMax], e.OldModel)
		off := base + storageVendorMax + storageModelMax
		putFixedStr(out[off:off+storageFirmwareMax], e.OldFirmware)
		off += storageFirmwareMax
		putFixedStr(out[off:off+storageSerialMax], e.OldSerial)
		off += storageSerialMax
		putFixedStr(out[off:off+storageVendorMax], e.NewVendor)
		off += storageVendorMax
		putFixedStr(out[off:off+storageModelMax], e.NewModel)
		off += storageModelMax
		putFixedStr(out[off:off+storageFirmwareMax], e.NewFirmware)
		off += storageFirmwareMax
		putFixedStr(out[off:off+storageSerialMax], e.NewSerial)
		off += storageSerialMax
		binary.LittleEndian.PutUint64(out[off:off+8], e.NewCapacityBytes)
		out[off+8] = e.NewBusType
	}
	return out
}

// DecodeStoragePlan parses an SPST blob back into entries.
func DecodeStoragePlan(data []byte) ([]StorageEntry, error) {
	if len(data) < storagePlanHeaderLen {
		return nil, fmt.Errorf("storage plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != storagePlanMagic {
		return nil, fmt.Errorf("storage plan: bad magic %q", string(data[0:4]))
	}
	ver := binary.LittleEndian.Uint32(data[4:8])
	entrySize := storageEntrySize
	if ver == 1 {
		entrySize = storageEntryV1Size
	} else if ver != storagePlanVersion {
		return nil, fmt.Errorf("storage plan: unsupported version %d", ver)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	if count < 0 || count > maxStorageEntries {
		return nil, fmt.Errorf("storage plan: implausible entry count %d", count)
	}
	if len(data) < storagePlanHeaderLen+count*entrySize {
		return nil, fmt.Errorf("storage plan: truncated body (%d bytes for %d entries)", len(data), count)
	}
	const (
		offOldVendor   = 0
		offOldModel    = offOldVendor + storageVendorMax
		offOldFirmware = offOldModel + storageModelMax
		offOldSerial   = offOldFirmware + storageFirmwareMax
		offNewVendor   = offOldSerial + storageSerialMax
		offNewModel    = offNewVendor + storageVendorMax
		offNewFirmware = offNewModel + storageModelMax
		offNewSerial   = offNewFirmware + storageFirmwareMax
		offNewCapacity = offNewSerial + storageSerialMax
		offNewBusType  = offNewCapacity + 8
	)
	out := make([]StorageEntry, 0, count)
	for i := 0; i < count; i++ {
		base := storagePlanHeaderLen + i*entrySize
		get := func(off, size int) string {
			return fixedStr(data[base+off : base+off+size])
		}
		e := StorageEntry{
			OldVendor:   get(offOldVendor, storageVendorMax),
			OldModel:    get(offOldModel, storageModelMax),
			OldFirmware: get(offOldFirmware, storageFirmwareMax),
			OldSerial:   get(offOldSerial, storageSerialMax),
			NewVendor:   get(offNewVendor, storageVendorMax),
			NewModel:    get(offNewModel, storageModelMax),
			NewFirmware: get(offNewFirmware, storageFirmwareMax),
			NewSerial:   get(offNewSerial, storageSerialMax),
		}
		if ver == 2 {
			e.NewCapacityBytes = binary.LittleEndian.Uint64(data[base+offNewCapacity : base+offNewCapacity+8])
			e.NewBusType = data[base+offNewBusType]
		}
		out = append(out, e)
	}
	return out, nil
}

// putFixedStr writes at most size-1 bytes of s plus a NUL, truncating any
// embedded NUL or control byte so the C side always sees a clean C string.
func putFixedStr(dst []byte, s string) {
	if len(dst) == 0 {
		return
	}
	s = sanitizeStorageStr(s, len(dst)-1)
	copy(dst, s)
}

func sanitizeStorageStr(s string, max int) string {
	if max <= 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= max {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func fixedStr(b []byte) string {
	if i := indexByteZero(b); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

func indexByteZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}
