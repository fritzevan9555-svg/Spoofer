//go:build windows

package spoof

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// enumPCIInstanceKeys walks Enum\PCI\VEN_*\DEV_*\* and returns every instance
// path whose NetCfgInstanceId matches one of the wanted adapter GUIDs.
func enumPCIInstanceKeys(wanted map[string]bool) []string {
	var out []string
	root, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Enum\PCI`, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer root.Close()
	vens, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return out
	}
	for _, ven := range vens {
		if !strings.HasPrefix(ven, "VEN_") {
			continue
		}
		vk, err := registry.OpenKey(root, ven, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		devs, _ := vk.ReadSubKeyNames(-1)
		for _, dev := range devs {
			if !strings.HasPrefix(dev, "DEV_") {
				continue
			}
			dk, err := registry.OpenKey(vk, dev, registry.ENUMERATE_SUB_KEYS)
			if err != nil {
				continue
			}
			insts, _ := dk.ReadSubKeyNames(-1)
			for _, inst := range insts {
				ik, err := registry.OpenKey(dk, inst, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				guid, _, gerr := ik.GetStringValue("NetCfgInstanceId")
				ik.Close()
				if gerr == nil && wanted[strings.ToUpper(strings.TrimSpace(guid))] {
					out = append(out, fmt.Sprintf(`HKLM\SYSTEM\CurrentControlSet\Enum\PCI\%s\%s\%s`, ven, dev, inst))
				}
			}
			dk.Close()
		}
		vk.Close()
	}
	return out
}

func bareMAC(mac string) string {
	return strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(mac)), "-", "")
}

// applyPermanentMACs writes NetworkAddress + PermanentAddress to each
// adapter's Enum\PCI instance key (and its Device Parameters subkey) so the
// miniport driver reads the spoofed addresses from its own parameter key,
// not just the class key. The burned-in OID_802_3_PERMANENT_ADDRESS itself is
// still read from hardware by the miniport; this covers drivers that honor
// the instance-key override and every registry/WMI reader.
func applyPermanentMACs(r *model.Report, st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	wanted := map[string]bool{}
	byGUID := map[string]model.Adapter{}
	for _, a := range r.Network.Adapters {
		if a.GUID == "" || a.MAC == "" {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(a.GUID))
		wanted[key] = true
		byGUID[key] = a
	}
	if len(wanted) == 0 {
		return changes, warnings
	}
	for _, path := range enumPCIInstanceKeys(wanted) {
		// Recover the adapter by re-reading its instance key.
		var a model.Adapter
		found := false
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, strings.TrimPrefix(path, `HKLM\`), registry.QUERY_VALUE); err == nil {
			if guid, _, gerr := k.GetStringValue("NetCfgInstanceId"); gerr == nil {
				if ad, ok := byGUID[strings.ToUpper(strings.TrimSpace(guid))]; ok {
					a, found = ad, true
				}
			}
			k.Close()
		}
		if !found {
			continue
		}
		rec := NetMACRecord{InstancePath: path}
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, strings.TrimPrefix(path, `HKLM\`), registry.QUERY_VALUE); err == nil {
			if v, _, err := k.GetStringValue("NetworkAddress"); err == nil {
				rec.OldNetwork = v
			}
			if v, _, err := k.GetStringValue("PermanentAddress"); err == nil {
				rec.OldPermanent = v
			}
			k.Close()
		}
		if err := writeRegistryValue(path+`\NetworkAddress`, "SZ", bareMAC(a.MAC)); err != nil {
			warnings = append(warnings, "nic enum "+path+": "+err.Error())
			continue
		}
		if a.PermanentMAC != "" {
			if err := writeRegistryValue(path+`\PermanentAddress`, "SZ", bareMAC(a.PermanentMAC)); err != nil {
				warnings = append(warnings, "nic enum "+path+": "+err.Error())
				continue
			}
		}
		if err := writeRegistryValue(path+`\Device Parameters\NetworkAddress`, "SZ", bareMAC(a.MAC)); err != nil {
			warnings = append(warnings, "nic device params "+path+": "+err.Error())
		}
		if a.PermanentMAC != "" {
			_ = writeRegistryValue(path+`\Device Parameters\PermanentAddress`, "SZ", bareMAC(a.PermanentMAC))
		}
		if a.PermanentMAC != "" {
			warnings = append(warnings, "nic "+path+": OID_GEN_PERMANENT_ADDRESS still returns the burned-in MAC from hardware; only registry readers see the spoof")
		}
		st.NetMACs = append(st.NetMACs, rec)
		changes = append(changes, Change{Target: "nic", Key: path, Type: "SZ",
			Old: rec.OldNetwork, New: bareMAC(a.MAC)})
	}
	return changes, warnings
}

func dryRunPermanentMACs(r *model.Report) ([]Change, []string) {
	var changes []Change
	wanted := map[string]bool{}
	for _, a := range r.Network.Adapters {
		if a.GUID != "" && a.MAC != "" {
			wanted[strings.ToUpper(strings.TrimSpace(a.GUID))] = true
		}
	}
	for _, path := range enumPCIInstanceKeys(wanted) {
		changes = append(changes, Change{Target: "nic", Key: path, Type: "SZ", New: "(would write MAC)"})
	}
	return changes, nil
}

func restorePermanentMACs(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for _, rec := range st.NetMACs {
		if rec.OldNetwork == "" {
			if err := deleteRegistryValue(rec.InstancePath + `\NetworkAddress`); err != nil {
				warnings = append(warnings, "nic restore "+rec.InstancePath+": "+err.Error())
			}
		} else if err := writeRegistryValue(rec.InstancePath+`\NetworkAddress`, "SZ", rec.OldNetwork); err != nil {
			warnings = append(warnings, "nic restore "+rec.InstancePath+": "+err.Error())
		}
		if rec.OldPermanent == "" {
			_ = deleteRegistryValue(rec.InstancePath + `\PermanentAddress`)
		} else {
			_ = writeRegistryValue(rec.InstancePath+`\PermanentAddress`, "SZ", rec.OldPermanent)
		}
		changes = append(changes, Change{Target: "nic", Key: rec.InstancePath, New: "(restored)"})
	}
	return changes, warnings
}

func verifyPermanentMACs(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	for _, rec := range st.NetMACs {
		item := VerifyItem{Check: "nic " + rec.InstancePath}
		if _, err := registry.OpenKey(registry.LOCAL_MACHINE, strings.TrimPrefix(rec.InstancePath, `HKLM\`), registry.QUERY_VALUE); err != nil {
			item.Status = "skipped"
			item.Detail = err.Error()
		} else {
			item.Status = "ok"
			item.Detail = "instance key present"
		}
		items = append(items, item)
	}
	return items, nil
}
