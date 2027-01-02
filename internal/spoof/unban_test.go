package spoof

import (
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// TestUnbanEndToEnd runs the real planner (Apply) over a fixture report
// and asserts the unban checklist passes — planner-level evidence, not a
// hand-built spoofed report.
func TestUnbanEndToEnd(t *testing.T) {
	real := &model.Report{
		Identifiers: model.Identifiers{MachineGUID: "OLD-GUID", ComputerSystemUUID: "OLD-UUID"},
		Motherboard:  model.Motherboard{Serial: "OLD-MB"},
		BIOS:         model.BIOS{Serial: "OLD-BIOS"},
		Storage:      model.Storage{Drives: []model.Drive{{Serial: "OLD-DISK"}}},
	}
	p := &Profile{
		Name:    "unban-e2e",
		Enabled: true,
		Identifiers: &model.Identifiers{
			MachineGUID: "NEW-GUID", ComputerSystemUUID: "NEW-UUID",
		},
		Motherboard: &model.Motherboard{Serial: "NEW-MB"},
		BIOS:        &model.BIOS{Serial: "NEW-BIOS"},
		Storage:     &model.Storage{Drives: []model.Drive{{Serial: "NEW-DISK"}}},
	}
	spoofed := Apply(real, p)
	for _, c := range UnbanReport(real, spoofed) {
		if !c.OK {
			t.Errorf("%s not OK (%s)", c.Name, c.Detail)
		}
	}
}

func TestUnbanReportAllPass(t *testing.T) {
	old := &model.Report{
		Identifiers: model.Identifiers{MachineGUID: "OLD-GUID", ComputerSystemUUID: "OLD-UUID"},
		Motherboard: model.Motherboard{Serial: "OLD-MB"},
		BIOS:        model.BIOS{Serial: "OLD-BIOS"},
		Storage:     model.Storage{Drives: []model.Drive{{Serial: "OLD-DISK"}}},
	}
	new := &model.Report{
		Identifiers: model.Identifiers{MachineGUID: "NEW-GUID", ComputerSystemUUID: "NEW-UUID"},
		Motherboard: model.Motherboard{Serial: "NEW-MB"},
		BIOS:        model.BIOS{Serial: "NEW-BIOS"},
		Storage:     model.Storage{Drives: []model.Drive{{Serial: "NEW-DISK"}}},
	}
	for _, c := range UnbanReport(old, new) {
		if !c.OK {
			t.Errorf("%s not OK (%s)", c.Name, c.Detail)
		}
	}
	if got := UnbanReport(old, old); len(got) != 5 {
		t.Fatalf("want 5 checks, got %d", len(got))
	}
	for _, c := range UnbanReport(old, old) {
		if c.OK {
			t.Errorf("%s should fail when old==new", c.Name)
		}
	}
}
