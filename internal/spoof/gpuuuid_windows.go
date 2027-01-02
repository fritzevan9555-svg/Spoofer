package spoof

import (
	"fmt"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// GPU UUID: dxgkrnl derives the adapter LUID from the device instance
// path, so no UUID is patched in the driver; this records a deterministic
// per-machine UUID (from the profile seed) in each Control\Video instance
// key so registry-based readers see a consistent, non-real GPU identity.
// The planner itself lives in driverplan.go (shared with the boot plan).

func applyGPUUUID(r *model.Report, st *State) ([]Change, []string) {
	uuid := planGPUUUID(r)
	var changes []Change
	var warnings []string
	// NVAPI/ADL do not read this registry value: they read PCI config
	// subsystem IDs (spoofed by the PCI plan) and the VBIOS ROM (0xFF
	// via EPT). This registry write only covers registry/WMI readers.
	warnings = append(warnings, "GPU AdapterUUID: NVAPI/ADL read PCI config + VBIOS ROM, not this registry value")
	for _, inst := range enumerateVideoInstances() {
		for _, sub := range inst.Instances {
			key := fmt.Sprintf(`HKLM\SYSTEM\CurrentControlSet\Control\Video\%s\%s\AdapterUUID`, inst.GUID, sub)
			c := Change{Target: "registry", Key: key, Type: "SZ", New: uuid}
			if err := setRegistryChange(c, st); err != nil {
				warnings = append(warnings, fmt.Sprintf("registry %s: %v", key, err))
				continue
			}
			changes = append(changes, c)
		}
	}
	return changes, warnings
}
