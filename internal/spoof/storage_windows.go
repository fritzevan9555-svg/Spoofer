//go:build windows

package spoof

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// ioctlStorageQueryProperty: CTL_CODE(FILE_DEVICE_MASS_STORAGE=0x2d, 0x0500,
// METHOD_BUFFERED, FILE_ANY_ACCESS) = 0x002D1400.
const ioctlStorageQueryProperty = 0x002D1400

// driveIdentity is one physical drive's real, currently reported identity.
type driveIdentity struct {
	Index    int
	Vendor   string
	Model    string
	Firmware string
	Serial   string
}

// readPhysicalDriveIdentity queries StorageDeviceProperty (the same path
// Win32_DiskDrive/Get-PhysicalDisk use) for one \\.\PhysicalDriveN.
func readPhysicalDriveIdentity(index int) (driveIdentity, bool) {
	id := driveIdentity{Index: index}
	path, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, index))
	if err != nil {
		return id, false
	}
	h, err := windows.CreateFile(path, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return id, false
	}
	defer windows.CloseHandle(h)

	query := make([]byte, 12) // STORAGE_PROPERTY_QUERY: DeviceProperty=0, StandardQuery=0
	out := make([]byte, 1024)
	var returned uint32
	if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty,
		&query[0], uint32(len(query)), &out[0], uint32(len(out)), &returned, nil); err != nil {
		return id, false
	}
	if returned < 0x24 {
		return id, false
	}
	desc := out[:returned]
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(desc[off : off+4]) }
	str := func(off uint32) string {
		if off == 0 || int(off) >= len(desc) {
			return ""
		}
		end := int(off)
		for end < len(desc) && desc[end] != 0 {
			end++
		}
		return strings.TrimSpace(string(desc[off:end]))
	}
	id.Vendor = str(u32(0x0C))
	id.Model = str(u32(0x10))
	id.Firmware = str(u32(0x14))
	id.Serial = str(u32(0x18))
	return id, id.Serial != "" || id.Model != ""
}

// verifyStorageSpoof checks the disk identity rewrite:
//   - After the DiskDrive filter has attached (next boot), the storage stack
//     reports the new serial/model/firmware for planned drives -> "ok".
//   - Before a reboot the filter is not in the existing disk stack yet, so the
//     real (old) identity is expected -> "skipped" with a reboot note.
//   - Anything else is a mismatch.
func verifyStorageSpoof(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	rec := st.SmbiosDriver
	if rec == nil || len(rec.StorageEntries) == 0 {
		return items, warnings
	}
	var drives []driveIdentity
	for n := 0; n < 16; n++ {
		if id, ok := readPhysicalDriveIdentity(n); ok {
			drives = append(drives, id)
		}
	}
	for _, e := range rec.StorageEntries {
		wantModel := e.NewModel
		if wantModel == "" {
			wantModel = e.OldModel
		}
		wantSerial := e.NewSerial
		if wantSerial == "" {
			wantSerial = e.OldSerial
		}
		wantFirmware := e.NewFirmware
		if wantFirmware == "" {
			wantFirmware = e.OldFirmware
		}
		item := VerifyItem{
			Check:    "storage " + strings.TrimSpace(e.NewModel+" "+e.NewSerial),
			Expected: strings.TrimSpace(wantModel + " / " + wantSerial + " / " + wantFirmware),
		}
		matched := false
		for _, d := range drives {
			// A drive whose reported identity already equals the new plan.
			if (e.NewSerial != "" && strings.EqualFold(d.Serial, e.NewSerial)) ||
				(e.NewModel != "" && strings.EqualFold(d.Model, e.NewModel)) {
				got := strings.TrimSpace(d.Model + " / " + d.Serial + " / " + d.Firmware)
				if (e.NewSerial == "" || strings.EqualFold(d.Serial, e.NewSerial)) &&
					(e.NewModel == "" || strings.EqualFold(d.Model, e.NewModel)) &&
					(e.NewFirmware == "" || strings.EqualFold(d.Firmware, e.NewFirmware)) {
					item.Status = "ok"
					item.Actual = got
				} else {
					item.Status = "mismatch"
					item.Actual = got
					item.Detail = "filter reports a partial rewrite"
				}
				matched = true
				break
			}
		}
		if !matched {
			for _, d := range drives {
				if (e.OldSerial != "" && strings.EqualFold(d.Serial, e.OldSerial)) ||
					(e.OldModel != "" && strings.EqualFold(d.Model, e.OldModel)) {
					item.Status = "skipped"
					item.Actual = strings.TrimSpace(d.Model + " / " + d.Serial + " / " + d.Firmware)
					item.Detail = "disk filter attaches at next boot — reboot, then verify again"
					matched = true
					break
				}
			}
		}
		if !matched {
			item.Status = "skipped"
			item.Detail = "no physical drive matches the planned old identity"
		}
		items = append(items, item)
	}
	return items, warnings
}
