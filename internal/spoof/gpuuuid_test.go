//go:build windows

package spoof

import (
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestPlanGPUUUIDDeterministic(t *testing.T) {
	r := &model.Report{}
	r.Identifiers.MachineGUID = "11111111-2222-3333-4444-555555555555"
	a := planGPUUUID(r)
	if a == "" || len(a) != 36 {
		t.Fatalf("planGPUUUID = %q, want 36-char UUID", a)
	}
	if a != planGPUUUID(r) {
		t.Errorf("planGPUUUID not deterministic: %q", a)
	}
	r.Identifiers.MachineGUID = "99999999-8888-7777-6666-555555555555"
	if planGPUUUID(r) == a {
		t.Errorf("planGPUUUID ignores MachineGUID")
	}
}
