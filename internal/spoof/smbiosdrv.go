package spoof

import (
	"github.com/fritzevan9555-svg/spoofer/internal/model"
	"github.com/fritzevan9555-svg/spoofer/internal/smbios"
)

// smbiosPlanner is an optional Backend extension (same idiom as enumPlanner):
// backends with an optional kernel driver plan in-memory SMBIOS table patches
// so every read path — WMI, GetSystemFirmwareTable, Win32_BIOS/BaseBoard,
// anti-cheat, Vanguard — sees the spoofed firmware identity, not just the
// registry. The engine calls it during apply (write=true: install/load the
// driver if needed, write the serialized plan to the service registry key for
// boot-time re-application, send the APPLY IOCTL, record st.SmbiosDriver) and
// during dry-run (write=false: plan against a table read without installing
// anything, touch nothing).
type smbiosPlanner interface {
	planSmbios(spoofed *model.Report, st *State, write bool) ([]Change, []string)
}

// SmbiosDriverRecord persists what the kernel driver patched, so verify can
// read every value back out of the live table and restore can revert it.
// Empty on state files created before driver spoofing existed.
type SmbiosDriverRecord struct {
	// Patched is true when the driver holds applied patches (or held them at
	// apply time). Restore reverts the table and deletes the boot plan.
	Patched bool `json:"patched"`
	// PatchCount is the number of byte-range patches in the applied plan.
	PatchCount int `json:"patchCount"`
	// TableLen is the mapped SMBIOS table size the patches were planned
	// against; verify re-reads exactly this many bytes.
	TableLen int `json:"tableLen"`
	// Values are the spoofed firmware identity written into the tables — the
	// same values verify reads back through the driver.
	Values smbios.Values `json:"values"`
	// Skipped records fields the planner could not write (a replacement too
	// long for its string slot); reported as warnings so the operator knows a
	// field will diverge from the tables.
	Skipped []smbios.Skip `json:"skipped,omitempty"`
}

// smbiosValues maps a spoofed report onto the SMBIOS firmware identity. The
// mapping mirrors how Windows itself derives the WMI classes, so every read
// path agrees after the patch:
//
//   - Win32_BIOS.SerialNumber comes from the Type 1 (System) serial number,
//     while Win32_BaseBoard.SerialNumber comes from the Type 2 (Baseboard)
//     serial — hence BIOS.Serial feeds Type1 and Motherboard.Serial feeds
//     Type2.
//   - Win32_ComputerSystemProduct.UUID / .IdentifyingNumber come from the
//     Type 1 UUID and SKU fields.
//   - Win32_BaseBoard.Manufacturer/.Product/.Version/.Tag come from the
//     Type 2 fields; Win32_BIOS.Manufacturer/.SMBIOSBIOSVersion from Type 0.
//
// Empty report fields leave the corresponding SMBIOS field untouched, which
// keeps the planner a no-op for anything the profile did not spoof.
func smbiosValues(r *model.Report) smbios.Values {
	if r == nil {
		return smbios.Values{}
	}
	return smbios.Values{
		// Type 1 (System)
		SystemUUID:         r.Identifiers.ComputerSystemUUID,
		SystemManufacturer: r.Motherboard.Manufacturer,
		SystemProduct:      r.Motherboard.Model,
		SystemVersion:      r.Motherboard.Version,
		SystemSerial:       r.BIOS.Serial,
		SystemSKU:          r.Identifiers.ComputerSystemSKU,
		// Type 2 (Baseboard)
		BoardManufacturer: r.Motherboard.Manufacturer,
		BoardProduct:      r.Motherboard.Model,
		BoardVersion:      r.Motherboard.Version,
		BoardSerial:       r.Motherboard.Serial,
		BoardAssetTag:     r.Motherboard.AssetTag,
		// Type 0 (BIOS)
		BIOSVendor:  r.BIOS.Vendor,
		BIOSVersion: r.BIOS.Version,
	}
}
