package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// GPU identity spoofing below the registry surface. Three identifiers survive
// every registry rewrite and are read straight off the hardware path:
//
//   - the GPU's PCI subsystem vendor/device IDs (config 0x2C/0x2E), which
//     DXGI's DXGI_ADAPTER_DESC reports as SubSysId and which OEM cards bake
//     into the board's VBIOS. The SCFG config-register plan patches them;
//     this section's tail carries the real GPU VID/DID so the driver can
//     resolve wildcard SCFG entries to the exact GPU function instead of
//     guessing from the PCI class code;
//   - the monitor EDID (manufacturer code, product code, serial) that
//     WmiMonitorID / Device Manager derive their identity from. The applier
//     rewrites the registry copy under Enum\DISPLAY\...\Device Parameters\EDID
//     in place; the DDC cable read itself is GPU MMIO and is not intercepted
//     (README "Limits" residual), and the Enum\DISPLAY key paths keep the
//     real manufacturer/product codes. The blocks ride this section's wire
//     so state and verify can confirm the registry rewrite stayed applied;
//   - the adapter LUID, which dxgkrnl assigns per boot from the (already
//     spoofed) device instance path — no separate patch needed, but it is
//     recorded here so verify can confirm the assignment stayed stable.
const (
	gpuPlanMagic   = "SGPU"
	gpuPlanVersion = 1

	// gpuEdidMaxBlocks bounds the EDID section (one per monitor).
	gpuEdidMaxBlocks = 4
	// gpuEdidBlockLen is the base EDID block length (128 bytes).
	gpuEdidBlockLen = 128
	// gpuTailSize: SubSysVid(2) + SubSysDid(2) + RealVid(2) + RealDid(2) + LuidLow(4) + LuidHigh(4).
	gpuTailSize = 16
)

// GpuEdidBlock is one monitor EDID base block of the registry rewrite: Old
// is the block the device reports, New the substituted one. Old/New are full
// 128-byte blocks; both carry valid EDID checksums.
type GpuEdidBlock struct {
	AdapterIndex uint32 `json:"adapterIndex"`
	OldHex       string `json:"oldHex"`
	NewHex       string `json:"newHex"`
}

// GpuIdentitySpoofRecord is the persisted GPU identity plan. Verify re-reads
// the config-space subsystem IDs and the EDID blocks through the driver;
// restore clears the driver-side plan.
type GpuIdentitySpoofRecord struct {
	// RealVid/RealDid are the real GPU vendor/device IDs (from the real
	// report). They ride the SGPU tail's RealVid/RealDid fields so the driver
	// can resolve wildcard SCFG entries to the exact GPU function instead of
	// guessing from PCI class code.
	RealVid uint16 `json:"realVid,omitempty"`
	RealDid uint16 `json:"realDid,omitempty"`
	// SubSysVid/SubSysDid patch PCI config 0x2C/0x2E when the profile changes
	// them; zero means "leave the real subsystem IDs alone".
	SubSysVid uint16 `json:"subSysVid,omitempty"`
	SubSysDid uint16 `json:"subSysDid,omitempty"`
	// AdapterLuid is the dxgkrnl-assigned LUID (low/high u32) observed at
	// apply time. It is informational: dxgkrnl derives it from the device
	// instance path, which the enum rename already spoofs, so the LUID
	// follows the identity rather than being patched directly.
	AdapterLuidLow  uint32 `json:"adapterLuidLow,omitempty"`
	AdapterLuidHigh uint32 `json:"adapterLuidHigh,omitempty"`
	// EdidBlocks are the registry-side EDID substitutions (Old/New 128-byte
	// base blocks per monitor); the driver counts them, the applier rewrites
	// the registry copies, verify re-reads them.
	EdidBlocks []GpuEdidBlock `json:"edidBlocks,omitempty"`
}

// GPUIdentitySpoofFor builds the SGPU section payload. Returns nil for an
// empty plan so the section is skipped in the envelope.
func GPUIdentitySpoofFor(rec *GpuIdentitySpoofRecord) []byte {
	if rec == nil {
		return nil
	}
	blocks := rec.EdidBlocks
	if len(blocks) == 0 && rec.SubSysVid == 0 && rec.SubSysDid == 0 &&
		rec.RealVid == 0 && rec.RealDid == 0 {
		return nil
	}
	if len(blocks) > gpuEdidMaxBlocks {
		blocks = blocks[:gpuEdidMaxBlocks]
	}
	out := make([]byte, 0, 12+gpuTailSize+len(blocks)*(4+2*gpuEdidBlockLen))
	hdr := make([]byte, 12)
	copy(hdr[0:4], gpuPlanMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], gpuPlanVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(blocks)))
	out = append(out, hdr...)
	tail := make([]byte, gpuTailSize)
	binary.LittleEndian.PutUint16(tail[0:2], rec.SubSysVid)
	binary.LittleEndian.PutUint16(tail[2:4], rec.SubSysDid)
	// tail[4:8] was reserved; it now carries the real GPU VID/DID so the
	// driver can resolve wildcard PCI-config entries unambiguously.
	binary.LittleEndian.PutUint16(tail[4:6], rec.RealVid)
	binary.LittleEndian.PutUint16(tail[6:8], rec.RealDid)
	binary.LittleEndian.PutUint32(tail[8:12], rec.AdapterLuidLow)
	binary.LittleEndian.PutUint32(tail[12:16], rec.AdapterLuidHigh)
	out = append(out, tail...)
	for _, b := range blocks {
		e := make([]byte, 4+2*gpuEdidBlockLen)
		binary.LittleEndian.PutUint32(e[0:4], b.AdapterIndex)
		copy(e[4:4+gpuEdidBlockLen], mustHexBytes(b.OldHex))
		copy(e[4+gpuEdidBlockLen:], mustHexBytes(b.NewHex))
		out = append(out, e...)
	}
	return out
}

// ParseGPUSpoof decodes an SGPU section (used by tests and verify).
func ParseGPUSpoof(data []byte) (*GpuIdentitySpoofRecord, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("gpu plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != gpuPlanMagic {
		return nil, fmt.Errorf("gpu plan: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != gpuPlanVersion {
		return nil, fmt.Errorf("gpu plan: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	var out GpuIdentitySpoofRecord
	off := 12
	if off+gpuTailSize > len(data) {
		return nil, fmt.Errorf("gpu plan: tail truncated")
	}
	out.SubSysVid = binary.LittleEndian.Uint16(data[off : off+2])
	out.SubSysDid = binary.LittleEndian.Uint16(data[off+2 : off+4])
	out.RealVid = binary.LittleEndian.Uint16(data[off+4 : off+6])
	out.RealDid = binary.LittleEndian.Uint16(data[off+6 : off+8])
	out.AdapterLuidLow = binary.LittleEndian.Uint32(data[off+8 : off+12])
	out.AdapterLuidHigh = binary.LittleEndian.Uint32(data[off+12 : off+16])
	off += gpuTailSize
	for i := 0; i < count; i++ {
		if off+4+2*gpuEdidBlockLen > len(data) {
			return nil, fmt.Errorf("gpu plan: block %d truncated", i)
		}
		out.EdidBlocks = append(out.EdidBlocks, GpuEdidBlock{
			AdapterIndex: binary.LittleEndian.Uint32(data[off : off+4]),
			OldHex:       hex.EncodeToString(data[off+4 : off+4+gpuEdidBlockLen]),
			NewHex:       hex.EncodeToString(data[off+4+gpuEdidBlockLen : off+4+2*gpuEdidBlockLen]),
		})
		off += 4 + 2*gpuEdidBlockLen
	}
	return &out, nil
}

// planGPUIdentitySpoof derives the GPU identity plan from a real/spoofed
// report pair plus the enumerated monitor EDID registry values. Pure: the
// subsystem IDs are patched when the profile changes them (the driver
// resolves the GPU's config address the same way as the vendor/device
// header), and each monitor's EDID base block is substituted with the same
// position-matched patching the registry-side EDID rewrite uses. edidInputs
// may be nil (no EDID spoofing possible). Returns nil when nothing is
// spoofable.
func planGPUIdentitySpoof(real, spoofed *model.Report, edidInputs []EDIDInput) *GpuIdentitySpoofRecord {
	if real == nil || spoofed == nil {
		return nil
	}
	rec := &GpuIdentitySpoofRecord{}

	// Subsystem IDs: patch only when both sides carry parseable IDs and the
	// profile changed them. Keep the real GPU VID/DID in the tail for the
	// driver's wildcard PCI-config resolution.
	rg, sg := &real.GPU, &spoofed.GPU
	rVid, rDid, rVenOK := parseVENDEV(rg.VendorID, rg.DeviceID)
	if rVenOK {
		rec.RealVid = rVid
		rec.RealDid = rDid
	}
	rSubVid, rSubDid, rOK := parseSubSys(rg.SubSysVendorID, rg.SubSysDeviceID)
	sSubVid, sSubDid, sOK := parseSubSys(sg.SubSysVendorID, sg.SubSysDeviceID)
	if rOK && sOK && (rSubVid != sSubVid || rSubDid != sSubDid) {
		rec.SubSysVid = sSubVid
		rec.SubSysDid = sSubDid
	}

	// EDID blocks: same sort-by-path/position mapping as planEDIDSpoof, so
	// this section's record and the registry rewrite always agree.
	if len(edidInputs) > 0 {
		sorted := append([]EDIDInput(nil), edidInputs...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].KeyPath < sorted[j].KeyPath })
		for i, in := range sorted {
			if i >= len(spoofed.Displays) || i >= gpuEdidMaxBlocks || len(in.EDID) < edidBaseLen {
				continue
			}
			patched, changed := patchEDID(in.EDID, spoofed.Displays[i])
			if !changed {
				continue
			}
			rec.EdidBlocks = append(rec.EdidBlocks, GpuEdidBlock{
				AdapterIndex: uint32(i),
				OldHex:       hex.EncodeToString(in.EDID[:edidBaseLen]),
				NewHex:       hex.EncodeToString(patched),
			})
		}
	}

	// The GPU section is only worth emitting when some GPU identity surface
	// actually changes; otherwise a tail carrying just the real VID/DID would
	// manufacture an empty "gpu-identity" plan entry for every apply.
	sVid, sDid, sVenOK := parseVENDEV(sg.VendorID, sg.DeviceID)
	gpuIDsChanged := rVenOK && sVenOK && (rVid != sVid || rDid != sDid)
	revChanged := !strings.EqualFold(strings.TrimSpace(rg.Revision), strings.TrimSpace(sg.Revision)) &&
		rg.Revision != "" && sg.Revision != ""
	if rec.SubSysVid == 0 && rec.SubSysDid == 0 && len(rec.EdidBlocks) == 0 &&
		!gpuIDsChanged && !revChanged {
		return nil
	}
	return rec
}

// parseSubSys parses subsystem vendor/device hex IDs ("1462"/"878C") into
// u16 values. ok=false when either side is missing or unparseable.
func parseSubSys(subVid, subDid string) (vid, did uint16, ok bool) {
	v, ok1 := parseHexU16(subVid)
	d, ok2 := parseHexU16(subDid)
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return v, d, true
}

// mustHexBytes decodes a hex string, returning an empty slice on error (the
// planners only ever feed well-formed hex; this keeps the wire builders total).
func mustHexBytes(s string) []byte {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return []byte{}
	}
	return b
}
