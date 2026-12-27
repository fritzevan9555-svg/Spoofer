package spoof

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Raw PCI config-space spoofing. PnP device IDs, driver keys, and fingerprint
// tools all read a device's vendor/device/revision from its PCI config space
// header — a surface below the PnP tree the registry rewrites cannot reach.
// The kernel driver's hypervisor shim exposes a config-space access path, and
// this section carries the per-device register overrides it applies on top.
//
// The wire format is address-keyed: one entry per (device, register) patch,
// with a per-byte write mask so a partial register update (e.g. only the
// revision byte of config 0x08) never clobbers its neighbours.
const (
	pciPlanMagic   = "SCFG"
	pciPlanVersion = 1

	// pciCfgEntrySize: addr(4) + mask(4) + value(4).
	pciCfgEntrySize = 12
	// pciCfgMaxEntries bounds the section.
	pciCfgMaxEntries = 32
)

// PciCfgOverride is one config-space register patch. Addr packs the standard
// config address: (bus<<16)|(dev<<11)|(fn<<8)|reg, where reg is a DWORD offset.
type PciCfgOverride struct {
	Addr  uint32 `json:"addr"`
	Mask  uint32 `json:"mask"`
	Value uint32 `json:"value"`
}

// PciConfigSpoofRecord is the persisted config-space plan. Verify reads every
// address back through the driver's config service and compares the masked
// bits; restore clears the driver-side plan.
type PciConfigSpoofRecord struct {
	Overrides []PciCfgOverride `json:"overrides"`
}

// PciConfigAddr packs a config-space address from its parts.
func PciConfigAddr(bus, dev, fn uint32, reg uint32) uint32 {
	return (bus << 16) | (dev << 11) | (fn << 8) | reg
}

// PCIConfigSpoofFor builds the SCFG section payload. Returns nil for an empty
// plan so the section is skipped in the envelope.
func PCIConfigSpoofFor(overrides []PciCfgOverride) []byte {
	if len(overrides) == 0 {
		return nil
	}
	if len(overrides) > pciCfgMaxEntries {
		overrides = overrides[:pciCfgMaxEntries]
	}
	out := make([]byte, 0, 12+len(overrides)*pciCfgEntrySize)
	hdr := make([]byte, 12)
	copy(hdr[0:4], pciPlanMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], pciPlanVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(overrides)))
	out = append(out, hdr...)
	for _, o := range overrides {
		e := make([]byte, pciCfgEntrySize)
		binary.LittleEndian.PutUint32(e[0:4], o.Addr)
		binary.LittleEndian.PutUint32(e[4:8], o.Mask)
		binary.LittleEndian.PutUint32(e[8:12], o.Value)
		out = append(out, e...)
	}
	return out
}

// ParsePCIConfigSpoof decodes an SCFG section (used by tests and verify).
func ParsePCIConfigSpoof(data []byte) ([]PciCfgOverride, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("pci config plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != pciPlanMagic {
		return nil, fmt.Errorf("pci config plan: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != pciPlanVersion {
		return nil, fmt.Errorf("pci config plan: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	var out []PciCfgOverride
	off := 12
	for i := 0; i < count; i++ {
		if off+pciCfgEntrySize > len(data) {
			return nil, fmt.Errorf("pci config plan: entry %d truncated", i)
		}
		out = append(out, PciCfgOverride{
			Addr:  binary.LittleEndian.Uint32(data[off : off+4]),
			Mask:  binary.LittleEndian.Uint32(data[off+4 : off+8]),
			Value: binary.LittleEndian.Uint32(data[off+8 : off+12]),
		})
		off += pciCfgEntrySize
	}
	return out, nil
}

// planPCIConfigSpoof derives the config-space overrides from a real/spoofed
// report pair. Pure: the GPU's config header registers (0x00 vendor/device,
// 0x08 revision) are patched when the profile changes them. The GPU's bus/
// device/function are resolved by the driver at apply time (it enumerates the
// bus for the real VID/DID), so the planner emits addr with a wildcard bus/
// dev/fn (0xFFFF/0x1F/0x07) and the driver fills them in during resolution.
// Returns nil when nothing is spoofable.
func planPCIConfigSpoof(real, spoofed *model.Report) []PciCfgOverride {
	if real == nil || spoofed == nil {
		return nil
	}
	var out []PciCfgOverride

	rg, sg := &real.GPU, &spoofed.GPU
	rgVid, rgDid, okR := parseVENDEV(rg.VendorID, rg.DeviceID)
	sgVid, sgDid, okS := parseVENDEV(sg.VendorID, sg.DeviceID)
	// Only patch when both sides carry parseable IDs and they differ — an
	// unparseable real ID means the driver cannot resolve the device anyway.
	// Config 0x00 is (device_id << 16) | vendor_id (vendor in the low half).
	if okR && okS && (rgVid != sgVid || rgDid != sgDid) {
		out = append(out, PciCfgOverride{
			Addr:  PciConfigAddr(0xFFFF, 0x1F, 0x07, 0x00),
			Mask:  0xFFFFFFFF,
			Value: (uint32(sgDid) << 16) | uint32(sgVid),
		})
	}

	// Revision lives in the low byte of config 0x08; patch only those bits.
	if rg.Revision != "" && sg.Revision != "" &&
		!strings.EqualFold(strings.TrimSpace(rg.Revision), strings.TrimSpace(sg.Revision)) {
		if rv, okR := parseHexByte(rg.Revision); okR {
			if sv, okS := parseHexByte(sg.Revision); okS && rv != sv {
				out = append(out, PciCfgOverride{
					Addr:  PciConfigAddr(0xFFFF, 0x1F, 0x07, 0x08),
					Mask:  0x000000FF,
					Value: sv,
				})
			}
		}
	}

	// Subsystem vendor/device IDs live in one DWORD at config 0x2C:
	// subsystem vendor in the low half, subsystem device in the high half.
	rSubVid, rSubDid, rSubOK := parseSubSys(rg.SubSysVendorID, rg.SubSysDeviceID)
	sSubVid, sSubDid, sSubOK := parseSubSys(sg.SubSysVendorID, sg.SubSysDeviceID)
	if rSubOK && sSubOK && (rSubVid != sSubVid || rSubDid != sSubDid) {
		out = append(out, PciCfgOverride{
			Addr:  PciConfigAddr(0xFFFF, 0x1F, 0x07, 0x2C),
			Mask:  0xFFFFFFFF,
			Value: (uint32(sSubDid) << 16) | uint32(sSubVid),
		})
	}
	return out
}

// parseVENDEV parses "10DE"/"2204"-style hex IDs into u16 values.
func parseVENDEV(vendorID, deviceID string) (vid, did uint16, ok bool) {
	v, ok1 := parseHexU16(vendorID)
	d, ok2 := parseHexU16(deviceID)
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return v, d, true
}

// parseHexByte parses a 1-2 digit hex string (with optional 0x prefix) into
// a byte value.
func parseHexByte(s string) (uint32, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	if s == "" || len(s) > 2 {
		return 0, false
	}
	n, ok := parseHexU16(s)
	return uint32(n), ok
}
