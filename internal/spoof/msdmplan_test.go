package spoof

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestMsdmPlanFor(t *testing.T) {
	if MsdmPlanFor(nil) != nil || MsdmPlanFor(&model.Report{}) != nil {
		t.Fatal("empty MachineGUID should skip the section")
	}
	r := &model.Report{}
	r.Identifiers.MachineGUID = "11111111-2222-3333-4444-555555555555"
	p := MsdmPlanFor(r)
	if len(p) != 12+70 || string(p[:4]) != "MSDM" {
		t.Fatalf("payload = %d bytes %q", len(p), p[:4])
	}
	if binary.LittleEndian.Uint32(p[4:8]) != 1 || int(binary.LittleEndian.Uint32(p[8:12])) != 70 {
		t.Fatalf("header = %v", p[:12])
	}
	if !bytes.Equal(p, MsdmPlanFor(r)) {
		t.Error("MsdmPlanFor not deterministic")
	}
}
