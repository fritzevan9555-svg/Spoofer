//go:build windows

package spoof

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// applyEnumSCSIRenames renames the persistent PnP instance keys under
// Enum\SCSI\<deviceID> so the port-generated instance path (e.g.
// "0&1&0&0&0") is not the real one. Records reuse EnumDiskRenameRecord
// with Enumerator "SCSI", so restore/verify share the disk paths.
func applyEnumSCSIRenames(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	root := `SYSTEM\CurrentControlSet\Enum\SCSI`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return changes, warnings
	}
	devIDs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, devID := range devIDs {
		parent := root + `\` + devID
		pk, err := registry.OpenKey(registry.LOCAL_MACHINE, parent, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		instances, _ := pk.ReadSubKeyNames(-1)
		pk.Close()
		for _, inst := range instances {
			if !strings.Contains(inst, "&") {
				continue
			}
			newInst := inst + "-SPOOF"
			if err := regRenameSubKey(parent, inst, newInst); err != nil {
				warnings = append(warnings, fmt.Sprintf("enum scsi %s: %v", inst, err))
				continue
			}
			st.EnumDiskRenamed = append(st.EnumDiskRenamed, EnumDiskRenameRecord{
				Enumerator: "SCSI", DeviceID: devID, OldInstance: inst, NewInstance: newInst,
			})
			changes = append(changes, Change{Target: "registry", Key: parent + `\` + inst, New: "(instance renamed)"})
		}
	}
	return changes, warnings
}
