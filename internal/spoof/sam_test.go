package spoof

import (
	"encoding/binary"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestPlanSAMMachineSID(t *testing.T) {
	// S-1-5-21-11111111-22222222-33333333 in the F-value layout.
	cur := []byte{0, 0, 1, 0, 1, 5, 0, 0, 0, 0, 0, 1}
	for _, v := range []uint32{5, 21, 0x11111111, 0x22222222, 0x33333333} {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		cur = append(cur, b[:]...)
	}
	r := &model.Report{Identifiers: model.Identifiers{MachineGUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	next := planSAMMachineSID(cur, r)
	if next == nil {
		t.Fatal("nil plan")
	}
	if binary.LittleEndian.Uint32(next[12:]) != 5 || binary.LittleEndian.Uint32(next[16:]) != 21 {
		t.Errorf("prefix changed: %x", next[12:20])
	}
	if binary.LittleEndian.Uint32(next[20:]) == 0x11111111 {
		t.Errorf("rid1 not rewritten")
	}
	if planSAMMachineSID([]byte{1, 2, 3}, r) != nil {
		t.Errorf("short blob accepted")
	}
	if planSAMMachineSID(cur, &model.Report{}) != nil {
		t.Errorf("empty MachineGUID accepted")
	}
}
