package spoof

import (
	"sort"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// enumRoot is the persistent PnP device tree. Under it, every device class
// enumerator (USB, USBSTOR, SCSI, HID, ...) has device-ID keys holding
// instance subkeys whose FriendlyName value is what Device Manager, the
// setup API and Win32_PnPEntity.Name report. Unlike HKLM\HARDWARE these keys
// survive reboots, so a fingerprinter can cross-check them against every
// other identity surface — they must carry the spoofed names too.
const enumRoot = `HKLM\SYSTEM\CurrentControlSet\Enum`

// enumEnumerators lists the enumerators walked by the Enum spoof. HID and
// the remaining enumerators are deliberately left out: their FriendlyName
// values are generic driver descriptions ("HID Keyboard Device") rather than
// hardware identity. PCI is included for the GPU entry (FriendlyName matches
// the real adapter name); its hardware-ID keys themselves are left alone.
var enumEnumerators = []string{"USB", "USBSTOR", "SCSI", "PCI", "HID", "DISPLAY", "MONITOR"}

// EnumInstanceInput is one device-instance key enumerated from the Enum tree.
type EnumInstanceInput struct {
	Enumerator   string // USB | USBSTOR | SCSI
	ID           string // device-ID subkey (VID_046D&PID_C543, Disk&Ven_...)
	Instance     string // instance subkey name
	FriendlyName string // current FriendlyName value ("" when absent)
	DeviceDesc      string // current DeviceDesc value ("" when absent)
	HardwareID      string // current HardwareID value, newline-joined ("" when absent)
	MatchingDeviceID string // current MatchingDeviceId value ("" when absent)
}

// EnumRecord is the planned FriendlyName rewrite for one instance key. It is
// persisted in State so verify can read every written value back.
type EnumRecord struct {
	KeyPath      string `json:"keyPath"` // ...\Enum\<enumerator>\<id>\<instance>\FriendlyName
	FriendlyName string `json:"friendlyName"`
	DeviceDesc   string `json:"deviceDesc,omitempty"` // new DeviceDesc value
	HardwareID   string `json:"hardwareID,omitempty"` // new HardwareID value, newline-joined
	MatchingDeviceID string `json:"matchingDeviceId,omitempty"` // new MatchingDeviceId value
}

// enumPlanner is an optional Backend extension (same idiom as Verifier):
// backends with a persistent PnP Enum tree plan FriendlyName rewrites there.
// The engine calls it during apply (write=true: perform the writes, record
// backups in st, persist the plan in st.EnumSpoofed) and during dry-run
// (write=false: report the same changes with their current values, touch
// nothing).
type enumPlanner interface {
	planEnum(real, spoofed *model.Report, st *State, write bool) ([]Change, []string)
}

// planEnumSpoof derives the Enum FriendlyName rewrite from the real and the
// spoofed report. Two joins are used, each with a verification guard so a
// wrong guess can never rename a device:
//
//   - USB: the device-ID path embeds VID/PID, so an instance is renamed to
//     the spoofed report's name for the same VID/PID. A VID/PID the report
//     names inconsistently (two entries, different names) is left alone.
//   - Disks (SCSI/USBSTOR): device IDs carry no reliable join key, so the
//     instance's current FriendlyName is verified against the real report's
//     drive models and the matching position's spoofed model is written —
//     but only when both reports carry the same drive count (a wholesale
//     list replacement makes positions meaningless) and the match is unique.
//
// Pure and unit-testable on every platform.
func planEnumSpoof(instances []EnumInstanceInput, real, spoofed *model.Report) []EnumRecord {
	if spoofed == nil {
		return nil
	}
	// USB: VID/PID -> spoofed name, dropping pairs the report names twice
	// with different names (ambiguous — renaming either way is a guess).
	usbNames := map[string]string{}
	usbConflict := map[string]bool{}
	for _, u := range spoofed.USB {
		vid, pid, ok := splitUSBVIDPID(u.VendorID, u.ProductID)
		if !ok {
			continue
		}
		name := strings.TrimSpace(u.Name)
		if name == "" {
			continue
		}
		key := vid + "|" + pid
		if prev, ok := usbNames[key]; ok && !strings.EqualFold(prev, name) {
			usbConflict[key] = true
			delete(usbNames, key)
			continue
		}
		usbNames[key] = name
	}

	var recs []EnumRecord
	for _, in := range instances {
		if in.Enumerator == "" || in.ID == "" || in.Instance == "" {
			continue
		}
		var want string
		switch in.Enumerator {
		case "USB", "HID":
			// HID instance IDs (HID\VID_046D&PID_C543&MI_01&...) embed
			// the same VID/PID as their USB parent, so the USB join applies.
			vid, pid, ok := parseEnumVIDPID(in.ID)
			if !ok {
				continue
			}
			key := vid + "|" + pid
			if usbConflict[key] {
				continue
			}
			want = usbNames[key]
		case "USBSTOR", "SCSI":
			want = diskSpoofedModel(in.FriendlyName, real, spoofed)
			if hw := diskHardwareIDRewrite(in, real, spoofed); hw != "" {
				recs = append(recs, EnumRecord{
					KeyPath:    enumRoot + `\` + in.Enumerator + `\` + in.ID + `\` + in.Instance + `\FriendlyName`,
					HardwareID: hw,
				})
			}
			if md := diskMatchingDeviceIDRewrite(in, real, spoofed); md != "" {
				recs = append(recs, EnumRecord{
					KeyPath:         enumRoot + `\` + in.Enumerator + `\` + in.ID + `\` + in.Instance + `\FriendlyName`,
					MatchingDeviceID: md,
				})
			}
		case "DISPLAY", "MONITOR":
			// MONITOR\<MFR####> uses the same EDID code as DISPLAY.
			want = displaySpoofedName(in.ID, real, spoofed)
		case "PCI":
			want = gpuSpoofedName(in.FriendlyName, real, spoofed)
			if hw := pciHardwareIDRewrite(in, real, spoofed); hw != "" {
				// HardwareID rewrite is independent of the name rewrite.
				recs = append(recs, EnumRecord{
					KeyPath:    enumRoot + `\` + in.Enumerator + `\` + in.ID + `\` + in.Instance + `\FriendlyName`,
					HardwareID: hw,
				})
			}
			if md := pciMatchingDeviceIDRewrite(in, real, spoofed); md != "" {
				recs = append(recs, EnumRecord{
					KeyPath:         enumRoot + `\` + in.Enumerator + `\` + in.ID + `\` + in.Instance + `\FriendlyName`,
					MatchingDeviceID: md,
				})
			}
		default:
			continue
		}
		current := strings.TrimSpace(in.FriendlyName)
		if want == "" || strings.EqualFold(want, current) {
			continue // nothing to write, or already consistent
		}
		recs = append(recs, EnumRecord{
			KeyPath:      enumRoot + `\` + in.Enumerator + `\` + in.ID + `\` + in.Instance + `\FriendlyName`,
			FriendlyName: want,
		})
		// DeviceDesc (the INF description) leaks the real name on the same
		// instance key even when FriendlyName is renamed.
		if dd := strings.TrimSpace(in.DeviceDesc); dd != "" && !strings.EqualFold(dd, want) {
			recs = append(recs, EnumRecord{
				KeyPath:    enumRoot + `\` + in.Enumerator + `\` + in.ID + `\` + in.Instance + `\FriendlyName`,
				DeviceDesc: want,
			})
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].KeyPath < recs[j].KeyPath })
	return recs
}

// enumChanges turns one planned record into the typed registry change to
// write. Apply, dry-run and Verify all build their expectations from this
// function, so expected == written by construction.
func enumChanges(rec EnumRecord) []Change {
	var out []Change
	if rec.FriendlyName != "" {
		out = append(out, Change{
			Target: "registry",
			Key:    rec.KeyPath,
			Type:   "SZ",
			New:    rec.FriendlyName,
		})
	}
	if rec.HardwareID != "" {
		out = append(out, Change{
			Target: "registry",
			Key:    strings.TrimSuffix(rec.KeyPath, `\FriendlyName`) + `\HardwareID`,
			Type:   "MULTI",
			New:    rec.HardwareID,
		})
	}
	if rec.MatchingDeviceID != "" {
		out = append(out, Change{
			Target: "registry",
			Key:    strings.TrimSuffix(rec.KeyPath, `\FriendlyName`) + `\MatchingDeviceId`,
			Type:   "SZ",
			New:    rec.MatchingDeviceID,
		})
	}
	if rec.DeviceDesc != "" {
		out = append(out, Change{
			Target: "registry",
			Key:    strings.TrimSuffix(rec.KeyPath, `\FriendlyName`) + `\DeviceDesc`,
			Type:   "SZ",
			New:    rec.DeviceDesc,
		})
	}
	return out
}

// pciMatchingDeviceIDRewrite rewrites the single MatchingDeviceId string
// (the device ID the PnP manager actually matched) to the spoofed GPU IDs,
// using the same GPU verification as pciHardwareIDRewrite.
func pciMatchingDeviceIDRewrite(in EnumInstanceInput, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil || in.MatchingDeviceID == "" {
		return ""
	}
	if !strings.EqualFold(strings.TrimSpace(in.FriendlyName), strings.TrimSpace(real.GPU.Name)) {
		return ""
	}
	vid, pid := strings.TrimSpace(spoofed.GPU.VendorID), strings.TrimSpace(spoofed.GPU.DeviceID)
	if vid == "" || pid == "" {
		return ""
	}
	vid = strings.ToUpper(strings.TrimPrefix(vid, "0x"))
	pid = strings.ToUpper(strings.TrimPrefix(pid, "0x"))
	var subsys string
	if sv, sd := strings.TrimSpace(spoofed.GPU.SubSysVendorID), strings.TrimSpace(spoofed.GPU.SubSysDeviceID); sv != "" && sd != "" {
		subsys = strings.ToUpper(strings.TrimPrefix(sd, "0x")) + strings.ToUpper(strings.TrimPrefix(sv, "0x"))
	}
	fields := strings.Split(in.MatchingDeviceID, "&")
	changed := false
	for j, f := range fields {
		switch {
		case strings.HasPrefix(strings.ToUpper(f), "VEN_"):
			if fields[j] != "VEN_"+vid {
				fields[j] = "VEN_" + vid
				changed = true
			}
		case strings.HasPrefix(strings.ToUpper(f), "DEV_"):
			if fields[j] != "DEV_"+pid {
				fields[j] = "DEV_" + pid
				changed = true
			}
		case strings.HasPrefix(strings.ToUpper(f), "SUBSYS_") && subsys != "":
			if fields[j] != "SUBSYS_"+subsys {
				fields[j] = "SUBSYS_" + subsys
				changed = true
			}
		}
	}
	if !changed {
		return ""
	}
	return strings.Join(fields, "&")
}

// diskMatchingDeviceIDRewrite rewrites the Prod_ token of a disk's single
// MatchingDeviceId string to the spoofed drive at the verified position.
func diskMatchingDeviceIDRewrite(in EnumInstanceInput, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil || in.MatchingDeviceID == "" {
		return ""
	}
	realDrives, spoofedDrives := real.Storage.Drives, spoofed.Storage.Drives
	if len(realDrives) == 0 || len(realDrives) != len(spoofedDrives) {
		return ""
	}
	cur := strings.TrimSpace(in.FriendlyName)
	match := -1
	for i, d := range realDrives {
		if strings.EqualFold(strings.TrimSpace(d.Model), cur) {
			if match >= 0 {
				return ""
			}
			match = i
		}
	}
	if match < 0 {
		return ""
	}
	prod := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(spoofedDrives[match].Model), " ", "_"))
	if prod == "" {
		return ""
	}
	fields := strings.Split(in.MatchingDeviceID, "&")
	changed := false
	for j, f := range fields {
		if strings.HasPrefix(strings.ToUpper(f), "PROD_") && fields[j] != "PROD_"+prod {
			fields[j] = "PROD_" + prod
			changed = true
		}
	}
	if !changed {
		return ""
	}
	return strings.Join(fields, "&")
}

// pciHardwareIDRewrite rewrites the VEN_/DEV_/SUBSYS_ tokens of a PCI
// instance's HardwareID list to the spoofed GPU's IDs. Only the GPU instance
// (FriendlyName verifies against the real report) is touched, and only when
// the spoofed report carries the IDs. Returns "" when nothing changes.
func pciHardwareIDRewrite(in EnumInstanceInput, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil || in.HardwareID == "" {
		return ""
	}
	if !strings.EqualFold(strings.TrimSpace(in.FriendlyName), strings.TrimSpace(real.GPU.Name)) {
		return ""
	}
	vid, pid := strings.TrimSpace(spoofed.GPU.VendorID), strings.TrimSpace(spoofed.GPU.DeviceID)
	if vid == "" || pid == "" {
		return ""
	}
	vid = strings.ToUpper(strings.TrimPrefix(vid, "0x"))
	pid = strings.ToUpper(strings.TrimPrefix(pid, "0x"))
	var subsys string
	if sv, sd := strings.TrimSpace(spoofed.GPU.SubSysVendorID), strings.TrimSpace(spoofed.GPU.SubSysDeviceID); sv != "" && sd != "" {
		subsys = strings.ToUpper(strings.TrimPrefix(sd, "0x")) + strings.ToUpper(strings.TrimPrefix(sv, "0x"))
	}
	lines := strings.Split(in.HardwareID, "\n")
	changed := false
	for i, line := range lines {
		if !strings.HasPrefix(strings.ToUpper(line), "PCI\\") {
			continue
		}
		fields := strings.Split(line, "&")
		for j, f := range fields {
			switch {
			case strings.HasPrefix(strings.ToUpper(f), "VEN_"):
				if fields[j] != "VEN_"+vid {
					fields[j] = "VEN_" + vid
					changed = true
				}
			case strings.HasPrefix(strings.ToUpper(f), "DEV_"):
				if fields[j] != "DEV_"+pid {
					fields[j] = "DEV_" + pid
					changed = true
				}
			case strings.HasPrefix(strings.ToUpper(f), "SUBSYS_") && subsys != "":
				if fields[j] != "SUBSYS_"+subsys {
					fields[j] = "SUBSYS_" + subsys
					changed = true
				}
			}
		}
		lines[i] = strings.Join(fields, "&")
	}
	if !changed {
		return ""
	}
	return strings.Join(lines, "\n")
}

// diskSpoofedModel resolves one Enum disk instance's current FriendlyName to
// the spoofed report's model for that drive. It returns "" (skip) unless:
// both reports carry the same non-zero drive count; the FriendlyName matches
// exactly one real drive's model (case-insensitive); and the spoofed model at
// that position differs from the current one.
func gpuSpoofedName(current string, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil {
		return ""
	}
	cur := strings.TrimSpace(current)
	if cur == "" || !strings.EqualFold(cur, strings.TrimSpace(real.GPU.Name)) {
		return ""
	}
	want := strings.TrimSpace(spoofed.GPU.Name)
	if want == "" || strings.EqualFold(want, cur) {
		return ""
	}
	return want
}

func diskSpoofedModel(current string, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil {
		return ""
	}
	cur := strings.TrimSpace(current)
	if cur == "" {
		return ""
	}
	realDrives, spoofedDrives := real.Storage.Drives, spoofed.Storage.Drives
	if len(realDrives) == 0 || len(realDrives) != len(spoofedDrives) {
		return "" // list replaced wholesale (--random): positions mean nothing
	}
	match := -1
	for i, d := range realDrives {
		if strings.EqualFold(strings.TrimSpace(d.Model), cur) {
			if match >= 0 {
				return "" // two real drives share this model: ambiguous position
			}
			match = i
		}
	}
	if match < 0 {
		return "" // FriendlyName does not verify against any real drive
	}
	sm := strings.TrimSpace(spoofedDrives[match].Model)
	if sm == "" || strings.EqualFold(sm, cur) {
		return "" // unchanged or unknown
	}
	return sm
}

// diskHardwareIDRewrite rewrites the Prod_ token of a disk instance's
// HardwareID list (e.g. SCSI\Disk&Ven_SAMSUNG&Prod_SSD_980...) to the
// spoofed drive at the same verified position. The Ven_ token has no
// separate vendor field in the model, so only Prod_ is rewritten.
func diskHardwareIDRewrite(in EnumInstanceInput, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil || in.HardwareID == "" {
		return ""
	}
	realDrives, spoofedDrives := real.Storage.Drives, spoofed.Storage.Drives
	if len(realDrives) == 0 || len(realDrives) != len(spoofedDrives) {
		return ""
	}
	cur := strings.TrimSpace(in.FriendlyName)
	match := -1
	for i, d := range realDrives {
		if strings.EqualFold(strings.TrimSpace(d.Model), cur) {
			if match >= 0 {
				return ""
			}
			match = i
		}
	}
	if match < 0 {
		return ""
	}
	prod := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(spoofedDrives[match].Model), " ", "_"))
	if prod == "" {
		return ""
	}
	lines := strings.Split(in.HardwareID, "\n")
	changed := false
	for i, line := range lines {
		fields := strings.Split(line, "&")
		for j, f := range fields {
			if strings.HasPrefix(strings.ToUpper(f), "PROD_") && fields[j] != "PROD_"+prod {
				fields[j] = "PROD_" + prod
				changed = true
			}
		}
		lines[i] = strings.Join(fields, "&")
	}
	if !changed {
		return ""
	}
	return strings.Join(lines, "\n")
}

// displaySpoofedName joins a DISPLAY instance ID ("DISPLAY\<MFR####>") to
// the spoofed display at the same verified position: the real report's
// display whose EDID code matches the instance ID. Counts must match, else
// positions are meaningless.
func displaySpoofedName(id string, real, spoofed *model.Report) string {
	if real == nil || spoofed == nil {
		return ""
	}
	code := strings.ToUpper(strings.TrimSpace(id))
	if i := strings.LastIndexByte(code, '\\'); i >= 0 {
		code = code[i+1:]
	}
	if len(code) != monCodeLen {
		return ""
	}
	if len(real.Displays) == 0 || len(real.Displays) != len(spoofed.Displays) {
		return ""
	}
	match := -1
	for i, d := range real.Displays {
		c, err := monCode(d.Manufacturer, monProductFor(d))
		if err != nil || !strings.EqualFold(c, code) {
			continue
		}
		if match >= 0 {
			return "" // ambiguous
		}
		match = i
	}
	if match < 0 {
		return ""
	}
	return strings.TrimSpace(spoofed.Displays[match].Name)
}

// splitUSBVIDPID normalizes a report USB device's VID/PID into the bare
// uppercase hex pair used by Enum device-ID paths.
func splitUSBVIDPID(vid, pid string) (string, string, bool) {
	vid = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(vid), "0X"))
	pid = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(pid), "0X"))
	if vid == "" || pid == "" {
		return "", "", false
	}
	return vid, pid, true
}

// parseEnumVIDPID extracts the VID/PID pair from an Enum USB device-ID
// subkey name (VID_046D&PID_C543, optionally with extra &REV_... fields).
// Matching is case-insensitive; real Enum IDs are uppercase.
func parseEnumVIDPID(id string) (string, string, bool) {
	var vid, pid string
	for _, field := range strings.Split(id, "&") {
		if i := strings.IndexByte(field, '\\'); i >= 0 {
			field = field[i+1:] // strip enumerator prefix (HID\, USB\...)
		}
		upper := strings.ToUpper(field)
		switch {
		case strings.HasPrefix(upper, "VID_"):
			vid = strings.ToUpper(field[4:])
		case strings.HasPrefix(upper, "PID_"):
			pid = strings.ToUpper(field[4:])
		}
	}
	if vid == "" || pid == "" {
		return "", "", false
	}
	return vid, pid, true
}
