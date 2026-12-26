//go:build windows

package spoof

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const hkeyLocalMachine = 0x80000002

var (
	advapi32Reg       = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW = advapi32Reg.NewProc("RegOpenKeyExW")
	procRegRenameKey  = advapi32Reg.NewProc("RegRenameKey")
	procRegCloseKey   = advapi32Reg.NewProc("RegCloseKey")
)

// regRenameSubKey renames oldName to newName under HKLM\parentPath using
// RegRenameKey (Windows 10 1709+). The whole instance subtree — Device
// Parameters, Properties, Driver — moves with it.
func regRenameSubKey(parentPath, oldName, newName string) error {
	pPtr, err := syscall.UTF16PtrFromString(parentPath)
	if err != nil {
		return err
	}
	var h uintptr
	ret, _, _ := procRegOpenKeyExW.Call(hkeyLocalMachine, uintptr(unsafe.Pointer(pPtr)), 0,
		0xF003F /* KEY_ALL_ACCESS */, uintptr(unsafe.Pointer(&h)))
	if ret != 0 {
		return fmt.Errorf("RegOpenKeyExW(%s): %w", parentPath, syscall.Errno(ret))
	}
	defer procRegCloseKey.Call(h)
	oldPtr, err := syscall.UTF16PtrFromString(oldName)
	if err != nil {
		return err
	}
	newPtr, err := syscall.UTF16PtrFromString(newName)
	if err != nil {
		return err
	}
	ret, _, _ = procRegRenameKey.Call(h, uintptr(unsafe.Pointer(oldPtr)), uintptr(unsafe.Pointer(newPtr)))
	if ret != 0 {
		return fmt.Errorf("RegRenameKey(%s): %w", oldName, syscall.Errno(ret))
	}
	return nil
}

// applyEnumDiskSerialRenames keeps the persistent PnP Enum tree consistent
// with the storage filter's serial rewrite: any USBSTOR/SCSI instance key
// whose name embeds the real serial is renamed to carry the spoofed serial,
// HKLM\SYSTEM\CurrentControlSet\Services\disk\Enum values are updated, and the
// engine's Enum FriendlyName records are re-pointed at the renamed keys so
// verify keeps passing after the move.
func applyEnumDiskSerialRenames(entries []StorageEntry, st *State) ([]Change, []string) {
	if len(entries) == 0 {
		return nil, nil
	}
	var changes []Change
	var warnings []string
	var recs []EnumDiskRenameRecord

	for _, enc := range []string{"USBSTOR", "SCSI"} {
		root := enumRoot + `\` + enc
		relRoot := strings.TrimPrefix(root, `HKLM\`)
		devIDs, err := registrySubKeys(relRoot)
		if err != nil {
			continue
		}
		for _, devID := range devIDs {
			insts, err := registrySubKeys(relRoot + `\` + devID)
			if err != nil {
				continue
			}
			for _, inst := range insts {
				renamed := false
				for _, e := range entries {
					if e.OldSerial == "" || e.NewSerial == "" || strings.EqualFold(e.OldSerial, e.NewSerial) {
						continue
					}
					newInst, ok := replaceSubstrFold(inst, e.OldSerial, e.NewSerial)
					if !ok || newInst == inst {
						continue
					}
					if nk, nerr := registry.OpenKey(registry.LOCAL_MACHINE, relRoot+`\`+devID+`\`+newInst, registry.QUERY_VALUE); nerr == nil {
						nk.Close()
						warnings = append(warnings, fmt.Sprintf(
							"enum disk: %s\\%s already exists; left %s unrenamed", enc, newInst, inst))
						continue
					}
					if err := regRenameSubKey(relRoot+`\`+devID, inst, newInst); err != nil {
						warnings = append(warnings, fmt.Sprintf("enum disk: rename %s: %v", inst, err))
						continue
					}
					rec := EnumDiskRenameRecord{
						Enumerator: enc, DeviceID: devID, OldInstance: inst, NewInstance: newInst,
					}
					recs = append(recs, rec)
					changes = append(changes, Change{
						Target: "registry",
						Key:    enumRoot + `\` + enc + `\` + devID + `\` + newInst,
						New:    "(instance serial rewritten)",
					})
					// Re-point engine Enum FriendlyName records at the moved key.
					if st != nil {
						oldPrefix := enumRoot + `\` + enc + `\` + devID + `\` + inst + `\`
						newPrefix := enumRoot + `\` + enc + `\` + devID + `\` + newInst + `\`
						for i := range st.EnumSpoofed {
							if strings.HasPrefix(st.EnumSpoofed[i].KeyPath, oldPrefix) {
								st.EnumSpoofed[i].KeyPath = newPrefix + strings.TrimPrefix(st.EnumSpoofed[i].KeyPath, oldPrefix)
							}
						}
					}
					renamed = true
					break
				}
				if renamed {
					break
				}
			}
		}
	}

	// Disk service enumeration cache: REG_SZ values holding full instance paths.
	svcRel := `SYSTEM\CurrentControlSet\Services\disk\Enum`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, svcRel, registry.QUERY_VALUE); err == nil {
		names, _ := k.ReadValueNames(-1)
		for _, name := range names {
			cur, _, gerr := k.GetStringValue(name)
			if gerr != nil {
				continue
			}
			for _, e := range entries {
				if e.OldSerial == "" || e.NewSerial == "" || strings.EqualFold(e.OldSerial, e.NewSerial) {
					continue
				}
				updated, ok := replaceSubstrFold(cur, e.OldSerial, e.NewSerial)
				if !ok {
					continue
				}
				c := Change{Target: "registry", Key: `HKLM\` + svcRel + `\` + name, Type: "SZ", New: updated}
				if err := setRegistryChange(c, st); err != nil {
					warnings = append(warnings, fmt.Sprintf("disk Enum\\%s: %v", name, err))
				} else {
					changes = append(changes, c)
				}
				break
			}
		}
		k.Close()
	}

	if st != nil && len(recs) > 0 {
		st.EnumDiskRenamed = append(st.EnumDiskRenamed, recs...)
	}
	return changes, warnings
}

// restoreEnumDiskSerialRenames reverses the instance-key renames. Called
// before the generic backup restore in Backend.Restore so the FriendlyName
// backups recorded under the old paths land back on the old keys.
func restoreEnumDiskSerialRenames(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for i := len(st.EnumDiskRenamed) - 1; i >= 0; i-- {
		rec := st.EnumDiskRenamed[i]
		parent := `SYSTEM\CurrentControlSet\Enum\` + rec.Enumerator + `\` + rec.DeviceID
		if err := regRenameSubKey(parent, rec.NewInstance, rec.OldInstance); err != nil {
			// If the key is already back at the old name, nothing to do.
			if ok, kerr := registry.OpenKey(registry.LOCAL_MACHINE, parent+`\`+rec.OldInstance, registry.QUERY_VALUE); kerr == nil {
				ok.Close()
				continue
			}
			warnings = append(warnings, fmt.Sprintf("enum disk: restore %s: %v", rec.OldInstance, err))
			continue
		}
		changes = append(changes, Change{
			Target: "registry",
			Key:    enumRoot + `\` + rec.Enumerator + `\` + rec.DeviceID + `\` + rec.OldInstance,
			New:    "(instance serial restored)",
		})
	}
	return changes, warnings
}

// verifyEnumDiskRenames checks each renamed instance key still exists under
// its spoofed name (and the old key is gone after boot).
func verifyEnumDiskRenames(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	for _, rec := range st.EnumDiskRenamed {
		parent := `SYSTEM\CurrentControlSet\Enum\` + rec.Enumerator + `\` + rec.DeviceID
		item := VerifyItem{
			Check:    "enum disk " + rec.DeviceID + `\` + rec.NewInstance,
			Expected: rec.NewInstance,
		}
		if ok, err := registry.OpenKey(registry.LOCAL_MACHINE, parent+`\`+rec.NewInstance, registry.QUERY_VALUE); err == nil {
			ok.Close()
			item.Status = "ok"
		} else if oldKey, oldErr := registry.OpenKey(registry.LOCAL_MACHINE, parent+`\`+rec.OldInstance, registry.QUERY_VALUE); oldErr == nil {
			oldKey.Close()
			item.Status = "mismatch"
			item.Actual = rec.OldInstance
		} else {
			item.Status = "missing"
			item.Detail = err.Error()
		}
		items = append(items, item)
	}
	return items, warnings
}
