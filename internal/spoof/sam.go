package spoof

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// planSAMMachineSID rewrites the machine SID stored binary in the SAM hive
// value HKLM\SAM\SAM\Domains\Account\F. The value is:
//
//	header[4] (00 00 01 00) | SID: revision[1] subauthCount[1]
//	authority[6] (00 00 00 00 00 01) | subauths u32 LE [...]
//
// A machine SID is S-1-5-21-<rid1>-<rid2>-<rid3> (subauthCount 5), so the
// last three subauths are the random ones. They are replaced with values
// derived from the profile seed (MachineGUID); the 1/5/21 prefix is kept.
// Returns nil when the blob is not a machine SID.
func planSAMMachineSID(current []byte, r *model.Report) []byte {
	if r == nil || r.Identifiers.MachineGUID == "" || len(current) < 4+8+20 {
		return nil
	}
	if current[0] != 0x00 || current[1] != 0x00 || current[2] != 0x01 || current[3] != 0x00 {
		return nil
	}
	sid := current[4:]
	if sid[0] != 1 { // revision
		return nil
	}
	count := int(sid[1])
	if count < 5 || len(sid) < 8+4*count {
		return nil
	}
	if !bytesEqual(sid[2:8], []byte{0, 0, 0, 0, 0, 1}) {
		return nil
	}
	sub := func(i int) uint32 { return binary.LittleEndian.Uint32(sid[8+i*4:]) }
	if sub(0) != 5 || sub(1) != 21 {
		return nil
	}
	h := sha256.Sum256([]byte("sam-machine-sid\x00" + r.Identifiers.MachineGUID))
	out := make([]byte, len(current))
	copy(out, current)
	base := 4 + 8 + 4*(count-3) // first of the last three subauths
	for i := 0; i < 3; i++ {
		binary.LittleEndian.PutUint32(out[base+i*4:], binary.LittleEndian.Uint32(h[i*4:]))
	}
	return out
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
