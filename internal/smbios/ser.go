package smbios

import (
	"encoding/binary"
	"fmt"
)

// Serialized plan wire format. The SPPT blob is section type 1 of the SPD2
// "DriverData" envelope the .exe stores in the service registry key (the
// driver reads it at DriverEntry to re-apply the spoof every boot) and is
// also the input of the APPLY IOCTL, wrapped in that envelope.
// All integers little-endian, mirroring driver/spoofdrv.c:
//
//	header: uint32 Magic ('SPPT'), uint32 Version (1), uint32 Count, uint32 Reserved
//	Count x entry:
//	  uint32 Offset   (absolute offset into the mapped table)
//	  uint32 OldLen
//	  uint32 NewLen
//	  byte   OldBytes[OldLen]
//	  byte   NewBytes[NewLen]
const (
	PlanMagic      = 0x54505053 // 'SPPT' little-endian
	PlanVersion    = 1
	planHeaderSize = 16
)

// SerializePlan encodes a plan into the driver wire format. It rejects
// offsets and lengths the driver could not honor (negative offsets, entries
// whose header or payload would not fit a 32-bit length) so a plan that
// serializes is always a plan the driver can at least parse.
func SerializePlan(p *Plan) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("nil plan")
	}
	if len(p.Patches) > 0xFFFFFFFF {
		return nil, fmt.Errorf("plan has %d patches, max %d", len(p.Patches), uint32(0xFFFFFFFF))
	}
	out := make([]byte, 0, planHeaderSize+64*len(p.Patches))
	hdr := make([]byte, planHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0:], PlanMagic)
	binary.LittleEndian.PutUint32(hdr[4:], PlanVersion)
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(p.Patches)))
	binary.LittleEndian.PutUint32(hdr[12:], 0) // Reserved
	out = append(out, hdr...)

	entry := make([]byte, 12)
	for i, pt := range p.Patches {
		if pt.Offset < 0 {
			return nil, fmt.Errorf("patch %d (%s): negative offset %d", i, pt.Description, pt.Offset)
		}
		if pt.Offset > 0xFFFFFFFF {
			return nil, fmt.Errorf("patch %d (%s): offset %d overflows uint32", i, pt.Description, pt.Offset)
		}
		if len(pt.OldBytes) > 0xFFFFFFFF || len(pt.NewBytes) > 0xFFFFFFFF {
			return nil, fmt.Errorf("patch %d (%s): payload overflows uint32", i, pt.Description)
		}
		binary.LittleEndian.PutUint32(entry[0:], uint32(pt.Offset))
		binary.LittleEndian.PutUint32(entry[4:], uint32(len(pt.OldBytes)))
		binary.LittleEndian.PutUint32(entry[8:], uint32(len(pt.NewBytes)))
		out = append(out, entry...)
		out = append(out, pt.OldBytes...)
		out = append(out, pt.NewBytes...)
	}
	return out, nil
}

// ParsePlan decodes the driver wire format. It is the exact inverse of
// SerializePlan and is used by tests and by any tooling that needs to inspect
// a persisted SPPT plan blob (e.g. one decoded out of an SPD2 envelope).
func ParsePlan(buf []byte) (*Plan, error) {
	if len(buf) < planHeaderSize {
		return nil, fmt.Errorf("plan too short: %d bytes", len(buf))
	}
	if m := binary.LittleEndian.Uint32(buf[0:]); m != PlanMagic {
		return nil, fmt.Errorf("bad plan magic %08x", m)
	}
	if v := binary.LittleEndian.Uint32(buf[4:]); v != PlanVersion {
		return nil, fmt.Errorf("unsupported plan version %d", v)
	}
	count := binary.LittleEndian.Uint32(buf[8:])
	plan := &Plan{Patches: make([]Patch, 0, count)}
	off := planHeaderSize
	for i := uint32(0); i < count; i++ {
		if off+12 > len(buf) {
			return nil, fmt.Errorf("patch %d: truncated header", i)
		}
		pOff := int(binary.LittleEndian.Uint32(buf[off:]))
		oldLen := int(binary.LittleEndian.Uint32(buf[off+4:]))
		newLen := int(binary.LittleEndian.Uint32(buf[off+8:]))
		if oldLen < 0 || newLen < 0 || off+12+oldLen+newLen > len(buf) {
			return nil, fmt.Errorf("patch %d: truncated payload", i)
		}
		oldBytes := make([]byte, oldLen)
		copy(oldBytes, buf[off+12:off+12+oldLen])
		newBytes := make([]byte, newLen)
		copy(newBytes, buf[off+12+oldLen:off+12+oldLen+newLen])
		plan.Patches = append(plan.Patches, Patch{
			Offset:   pOff,
			OldBytes: oldBytes,
			NewBytes: newBytes,
		})
		off += 12 + oldLen + newLen
	}
	return plan, nil
}
