package spoof

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// MSDM (OEM Key) plan: the firmware's MSDM table carries the Windows
// OEM key blob. The driver replaces the table body (everything after
// the 36-byte ACPI header) with this deterministic fake, fixing the
// table length and checksum. Body layout (ACPI MSDM spec):
// 16-byte key GUID, 16-byte serial, u16 KeyState, u32 KeyType,
// then the key blob itself.
func msdmBody(r *model.Report) []byte {
	h := sha256.Sum256([]byte("msdm-key:" + r.Identifiers.MachineGUID))
	b := make([]byte, 0, 16+16+2+4+32)
	keyGUID := h[:16]
	keyGUID[6] = (keyGUID[6] & 0x0f) | 0x40 // version 4
	keyGUID[8] = (keyGUID[8] & 0x3f) | 0x80 // variant
	b = append(b, keyGUID...)
	serial := sha256.Sum256([]byte("msdm-serial:" + r.Identifiers.MachineGUID))
	b = append(b, serial[:16]...)
	var tail [6]byte
	binary.LittleEndian.PutUint16(tail[0:2], 1)       // KeyState: present
	binary.LittleEndian.PutUint32(tail[2:6], 0x10001) // KeyType: RSA
	b = append(b, tail[:]...)
	key := sha256.Sum256([]byte("msdm-blob:" + r.Identifiers.MachineGUID))
	b = append(b, key[:32]...)
	return b
}

func MsdmPlanFor(r *model.Report) []byte {
	if r == nil || r.Identifiers.MachineGUID == "" {
		return nil
	}
	body := msdmBody(r)
	out := make([]byte, 0, 8+len(body))
	out = append(out, "MSDM"...)
	out = append(out, 1, 0, 0, 0)
	var lb [4]byte
	binary.LittleEndian.PutUint32(lb[:], uint32(len(body)))
	out = append(out, lb[:]...)
	out = append(out, body...)
	return out
}
