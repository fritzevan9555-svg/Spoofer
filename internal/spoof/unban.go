package spoof

import (
	"fmt"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// UnbanCheck is one HWID surface that must differ from the banned machine.
type UnbanCheck struct {
	Name   string
	Detail string
	OK     bool
}

// UnbanReport returns the post-apply checklist an operator runs after a
// reboot to prove the machine presents a fresh HWID. It is the evidence
// behind "fully unban": every check must be true before re-queueing in
// Vanguard. Genuinely-real surfaces (OEM-signed EK cert, descriptor-table
// far base) are README limits, not checks.
func UnbanReport(old, new *model.Report) []UnbanCheck {
	var out []UnbanCheck
	add := func(name string, ok bool, detail string) {
		out = append(out, UnbanCheck{Name: name, Detail: detail, OK: ok})
	}
	if old == nil || new == nil {
		add("report", false, "nil report")
		return out
	}
	add("MachineGUID changed", old.Identifiers.MachineGUID != new.Identifiers.MachineGUID,
		fmt.Sprintf("%s -> %s", old.Identifiers.MachineGUID, new.Identifiers.MachineGUID))
	add("Motherboard serial changed", old.Motherboard.Serial != new.Motherboard.Serial,
		fmt.Sprintf("%s -> %s", old.Motherboard.Serial, new.Motherboard.Serial))
	add("System UUID changed", old.Identifiers.ComputerSystemUUID != new.Identifiers.ComputerSystemUUID,
		fmt.Sprintf("%s -> %s", old.Identifiers.ComputerSystemUUID, new.Identifiers.ComputerSystemUUID))
	add("BIOS serial changed", old.BIOS.Serial != new.BIOS.Serial,
		fmt.Sprintf("%s -> %s", old.BIOS.Serial, new.BIOS.Serial))
	if len(old.Storage.Drives) > 0 && len(new.Storage.Drives) > 0 {
		add("Disk serial changed", old.Storage.Drives[0].Serial != new.Storage.Drives[0].Serial,
			fmt.Sprintf("%s -> %s", old.Storage.Drives[0].Serial, new.Storage.Drives[0].Serial))
	} else {
		add("Disk serial changed", false, "no drives reported")
	}
	return out
}
