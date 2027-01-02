//go:build windows

package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

const hklmEnvPath = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

var (
	user32                 = syscall.NewLazyDLL("user32.dll")
	procSendMessageTimeout = user32.NewProc("SendMessageTimeoutW")

	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procCreateFile     = kernel32.NewProc("CreateFileW")
	procGetTickCount64 = kernel32.NewProc("GetTickCount64")
)

// bootTime estimates the start of the current boot from the kernel uptime
// (GetTickCount64 is monotonic milliseconds since boot). Used to tell whether
// a reboot happened since the spoof was applied.
func bootTime() time.Time {
	r1, _, _ := procGetTickCount64.Call()
	return time.Now().Add(-time.Duration(r1) * time.Millisecond)
}

const (
	hWndBroadcast    = uintptr(0xffff)
	WM_SETTINGCHANGE = 0x001A
	SMTO_ABORTIFHUNG = 0x0002
)

const (
	genericRead     = 0x80000000
	genericWrite    = 0x40000000
	fileShareRead   = 0x00000001
	fileShareWrite  = 0x00000002
	openExisting    = 3 // OPEN_EXISTING
	fileAttrNormal  = 0x80
	infiniteTimeout = 0xFFFFFFFF
)

// windowsBackend writes spoofed values into the registry and broadcasts
// environment changes to running processes.
type windowsBackend struct{}

func newBackend() (Backend, error) { return &windowsBackend{}, nil }

func broadcastEnvChange() {
	msg, _ := syscall.UTF16PtrFromString("Environment")
	var result uint32
	procSendMessageTimeout.Call(
		hWndBroadcast,
		WM_SETTINGCHANGE,
		0,
		uintptr(unsafe.Pointer(msg)),
		SMTO_ABORTIFHUNG,
		5000,
		uintptr(unsafe.Pointer(&result)),
	)
}

// Apply writes registry changes derived from the spoofed report, patches
// volume serials in the boot sectors, and records backups in st. Individual
// failures (a value that cannot be written, a volume that cannot be opened)
// are collected as warnings instead of aborting the whole apply.
func (b *windowsBackend) Apply(report *model.Report, st *State) ([]Change, []string, error) {
	bitLockerVols := bitLockerProtectedVolumes()
	var warnings []string
	// Suspend BitLocker BEFORE any UEFI variable write: the SecureBoot,
	// PK/KEK and db/dbx writes change the inputs firmware re-measures into
	// PCR7 at the next boot, and an active BitLocker can turn that into a
	// recovery prompt. Suspension without -rc resumes protection on the
	// next boot, so there is nothing to re-enable here.
	bitLockerSuspended := false
	if len(bitLockerVols) > 0 {
		bitLockerSuspended = suspendBitLocker(bitLockerVols)
		if bitLockerSuspended {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker suspended on %s: UEFI variable writes applied; on-disk disk-signature/GPT-GUID rewrites applied during suspension",
				strings.Join(bitLockerVols, ", ")))
		} else {
			warnings = append(warnings, fmt.Sprintf(
				"BitLocker active on %s (suspend failed): UEFI variable writes keep PCR7 stable; on-disk disk-signature/GPT-GUID rewrites skipped to avoid a recovery prompt",
				strings.Join(bitLockerVols, ", ")))
		}
	}
	changes := resolveDeviceClassKeys(RegistryChanges(report))
	if len(bitLockerVols) > 0 && !bitLockerSuspended && isUEFIFirmware(report) {
		// Suspend failed: applySecureBootVar skips the UEFI variable under
		// BitLocker (to keep PCR7 stable); drop the registry mirror too so
		// both agree.
		changes = dropChangeByKey(changes, regSecureBoot)
	}
	for _, c := range changes {
		if err := setRegistryChange(c, st); err != nil {
			warnings = append(warnings, fmt.Sprintf("registry %s: %v", c.Key, err))
		}
	}
	// ProductName is managed by the licensing service on Server editions:
	// re-assert it last so the value is spoofed immediately after Apply
	// even if an earlier pass raced a license-manager rewrite.
	for _, c := range changes {
		if strings.HasSuffix(c.Key, `\CurrentVersion\ProductName`) {
			if err := setRegistryChange(c, st); err != nil {
				warnings = append(warnings, fmt.Sprintf("registry %s (re-assert): %v", c.Key, err))
			}
		}
	}
	// DigitalProductId blobs embed the product key and a hardware fingerprint;
	// patch them in place so they agree with the spoofed report.
	dpidChanges, dpidWarnings := applyDPIDPatches(report, st)
	changes = append(changes, dpidChanges...)
	warnings = append(warnings, dpidWarnings...)

	// NetworkList holds saved-network SSIDs and BSSID-derived signature
	// blobs; it is persistent and read by boot-time fingerprinters, so the
	// real network history must not survive into the spoofed identity.
	nlChanges, nlWarnings := applyNetworkListSpoof(report, st)
	changes = append(changes, nlChanges...)
	warnings = append(warnings, nlWarnings...)

	// Control\Video caches the per-adapter GPU identity persistently; left
	// real next to a spoofed display class key it is a cross-checkable
	// inconsistency, so it must carry the same identity.
	videoChangesList, videoWarnings := applyVideoSpoof(report, st)
	changes = append(changes, videoChangesList...)
	warnings = append(warnings, videoWarnings...)
	gpuUUIDChanges, gpuUUIDWarnings := applyGPUUUID(report, st)
	changes = append(changes, gpuUUIDChanges...)
	warnings = append(warnings, gpuUUIDWarnings...)
	samChanges, samWarnings := applySAMMachineSID(report, st)
	changes = append(changes, samChanges...)
	warnings = append(warnings, samWarnings...)

	// Monitor EDID base blocks under Enum\DISPLAY carry the monitor's
	// manufacturer/product/serial; rewrite them to the spoofed display.
	edidChangesList, edidWarnings := applyEDIDSpoof(report, st)
	changes = append(changes, edidChangesList...)
	warnings = append(warnings, edidWarnings...)

	// The UEFI SecureBoot variable: Confirm-SecureBootUEFI reads the variable
	// store directly, so the registry mirror above is not enough for tools
	// that bypass the registry.
	uefiChangesList, uefiWarnings := applySecureBootVar(report, st, bitLockerSuspended)
	changes = append(changes, uefiChangesList...)
	warnings = append(warnings, uefiWarnings...)
	// Post-reboot re-assert: BitLocker PCR7 re-measurement on boot
	// otherwise re-exposes the OEM SecureBoot value.
	warnings = append(warnings, reassertUEFIVarsPostReboot(report, st)...)

	// TPM 2.0 NV indices: OEM provisioning blobs and platform strings live in
	// the chip's NV, readable by any tool that talks TBS directly (WMI's
	// Win32_Tpm only exposes a slice of it). Rewrite the spoofable ones.
	tpmChangesList, tpmWarnings := applyTPMNVSpoof(report, st)
	changes = append(changes, tpmChangesList...)
	warnings = append(warnings, tpmWarnings...)

	// TPM endorsement key + PCRs 0..23: read the EK public key and extend
	// the firmware/SecureBoot measurement PCRs with random digests.
	ekChangesList, ekWarnings := applyTPMIdentity(report, st)
	changes = append(changes, ekChangesList...)
	warnings = append(warnings, ekWarnings...)

	// UEFI PK/KEK: replace the trust-root cert blobs with planned fakes.
	pkChangesList, pkWarnings := applyUEFIPKKEK(report, st, bitLockerSuspended)
	changes = append(changes, pkChangesList...)
	warnings = append(warnings, pkWarnings...)

	// UEFI db/dbx: rewrite each signature hash with a random digest.
	dbChangesList, dbWarnings := applyUEFIDbDbx(report, st, bitLockerSuspended)
	changes = append(changes, dbChangesList...)
	warnings = append(warnings, dbWarnings...)

	// NIC permanent MAC: write both MACs to each adapter's Enum\PCI
	// instance key so the miniport reads the spoofed addresses from its own
	// parameter key, not just the class key.
	netChangesList, netWarnings := applyPermanentMACs(report, st)
	changes = append(changes, netChangesList...)
	warnings = append(warnings, netWarnings...)

	rpChangesList, rpWarnings := applyRegisterProducts(report, st)
	changes = append(changes, rpChangesList...)
	warnings = append(warnings, rpWarnings...)

	// MountedDevices holds the mount manager's volume database: volume-GUID
	// symbolic links and per-volume unique-id blobs (MBR disk signature +
	// partition offset, or GPT partition GUID). Boot-time anti-cheat and disk
	// tools read it, and the volume GUIDs are a stable machine fingerprint, so
	// they must carry the spoofed identity. MBR signatures are patched on disk
	// too, or the next reboot reverts them. On a BitLocker-protected system
	// whose suspension failed the on-disk disk/partition GUID rewrites are
	// skipped (they can trigger a recovery prompt); volume-GUID link renames
	// still apply.
	skipDiskIDs := len(bitLockerVols) > 0 && !bitLockerSuspended
	mountChangesList, mountWarnings := applyMountedDevicesSpoof(report, st, skipDiskIDs)
	changes = append(changes, mountChangesList...)
	warnings = append(warnings, mountWarnings...)

	// Volume serials live in the boot sector, not the registry; anti-cheat
	// and disk tools read them through the volume API.
	for _, v := range report.Storage.Volumes {
		if v.Serial == "" || len(v.Drive) < 2 {
			continue
		}
		old, err := patchVolumeSerial(v.Drive, v.Serial, st)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("volume %s: %v", v.Drive, err))
			continue
		}
		if old != "" && old != strings.ToUpper(v.Serial) {
			changes = append(changes, Change{Target: "volume", Key: strings.ToUpper(v.Drive), Old: old, New: strings.ToUpper(v.Serial)})
		}
	}
	// The exe's own Prefetch entries name the tool; purge them and stop
	// the prefetcher from recreating them on the next run.
	warnings = append(warnings, purgePrefetch()...)
	warnings = append(warnings, purgeAppCompatCache()...)
	warnings = append(warnings, purgeAmcacheFiles()...)
	warnings = append(warnings, purgeUserAssist()...)
	warnings = append(warnings, purgeSRUDB()...)
	warnings = append(warnings, purgeSetupAPILogs()...)
	warnings = append(warnings, purgeJumpLists()...)
	broadcastEnvChange()
	return changes, warnings, nil
}

func dropChangeByKey(changes []Change, key string) []Change {
	out := changes[:0]
	for _, c := range changes {
		if !strings.EqualFold(c.Key, key) {
			out = append(out, c)
		}
	}
	return out
}

// DryRun reports the changes Apply would make without writing anything: the
// same builders and planners run in the same order, every current value is
// read back as Old, and nothing is recorded in a State. Skips mirror apply's
// (a value or blob absent on this system is not reported, a blob that would
// not change is not reported).
func (b *windowsBackend) DryRun(report *model.Report) ([]Change, []string) {
	var changes []Change
	var warnings []string
	bitLockerVols := bitLockerProtectedVolumes()
	// Apply suspends BitLocker before the UEFI variable writes, so the dry
	// run mirrors the suspended path optimistically; a suspend failure on
	// the real machine would fall back to the PCR7-stable skips.
	bitLockerSuspended := len(bitLockerVols) > 0
	if bitLockerSuspended {
		warnings = append(warnings, fmt.Sprintf(
			"BitLocker on %s: Apply suspends protection before the UEFI writes (protection resumes at the next boot)",
			strings.Join(bitLockerVols, ", ")))
	}
	describe := func(c Change) {
		if old, _, err := readRegistryReadOnly(c.Key); err == nil {
			c.Old = old
		} else {
			c.Old = "(new value)"
		}
		changes = append(changes, c)
	}
	regChanges := resolveDeviceClassKeys(RegistryChanges(report))
	if len(bitLockerVols) > 0 && !bitLockerSuspended && isUEFIFirmware(report) {
		regChanges = dropChangeByKey(regChanges, regSecureBoot)
	}
	for _, c := range regChanges {
		describe(c)
	}

	// DPID blobs: run the same patch computations, report instead of write.
	p := DPIDPatchFromReport(report)
	v3 := func(blob []byte) ([]byte, error) { return PatchDPIDBlob(blob, p) }
	v4 := func(blob []byte) ([]byte, error) {
		out := PatchDPIDBlob4(blob, p.ProductKey)
		if out == nil {
			return nil, fmt.Errorf("blob too short for a product key (%d bytes)", len(blob))
		}
		return out, nil
	}
	patchPreview := func(path string, mutate func([]byte) ([]byte, error)) {
		val, kind, err := readRegistryReadOnly(path)
		if err != nil {
			return // not present on this Windows version; apply skips it too
		}
		if kind != "BINARY" {
			warnings = append(warnings, fmt.Sprintf("%s: unexpected value type %s (want BINARY)", path, kind))
			return
		}
		blob, err := hex.DecodeString(val)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: value is not valid hex", path))
			return
		}
		patched, err := mutate(blob)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", path, err))
			return
		}
		newHex := hex.EncodeToString(patched)
		if newHex == val {
			return // already consistent; apply skips it too
		}
		changes = append(changes, Change{
			Target: "registry", Key: path, Type: "BINARY",
			Old: fmt.Sprintf("(binary, %d bytes)", len(blob)), New: newHex,
		})
	}
	patchPreview(dpidRegPath, v3)
	patchPreview(dpid4RegPath, v4)
	patchPreview(ieDpidRegPath, v3)
	patchPreview(ieDpid4RegPath, v4)

	// NetworkList and Control\Video: the planners are pure, so running them
	// against the current enumeration reproduces apply's plan exactly.
	if profs, sigs := enumerateNetworkList(); len(profs) > 0 || len(sigs) > 0 {
		for _, rec := range planNetworkListSpoof(profs, sigs, report.Identifiers.MachineGUID, installDateUnix(report)) {
			for _, c := range networkListChanges(rec) {
				describe(c)
			}
		}
	}
	for _, rec := range planVideoSpoof(enumerateVideoInstances(), report) {
		for _, c := range videoChanges(rec) {
			describe(c)
		}
	}
	for _, rec := range planEDIDSpoof(enumerateEDIDValues(), report.Displays) {
		describe(Change{Target: "registry", Key: rec.KeyPath, Type: "BINARY", New: rec.EDID})
	}

	// UEFI SecureBoot variable: read the variable store, report the write
	// Apply would make. Nothing is written and nothing is recorded.
	uefiDryChanges, uefiDryWarnings := dryRunSecureBootVar(report, bitLockerSuspended)
	changes = append(changes, uefiDryChanges...)
	warnings = append(warnings, uefiDryWarnings...)

	// TPM NV: same scan and seed as apply, reported instead of written.
	tpmDryChanges, tpmDryWarnings := dryRunTPMNV(report)
	changes = append(changes, tpmDryChanges...)
	warnings = append(warnings, tpmDryWarnings...)

	ekDryChanges, ekDryWarnings := dryRunTPMIdentity(report)
	changes = append(changes, ekDryChanges...)
	warnings = append(warnings, ekDryWarnings...)

	// UEFI PK/KEK and db/dbx: same reads and plans as apply, reported
	// instead of written.
	pkDryChanges, pkDryWarnings := dryRunUEFIPKKEK(report, bitLockerSuspended)
	changes = append(changes, pkDryChanges...)
	warnings = append(warnings, pkDryWarnings...)

	dbDryChanges, dbDryWarnings := dryRunUEFIDbDbx(report, bitLockerSuspended)
	changes = append(changes, dbDryChanges...)
	warnings = append(warnings, dbDryWarnings...)

	netDryChanges, netDryWarnings := dryRunPermanentMACs(report)
	changes = append(changes, netDryChanges...)
	warnings = append(warnings, netDryWarnings...)

	// MountedDevices: the planner is pure, so running it against the current
	// enumeration reproduces apply's plan exactly. The value names contain
	// backslashes, so the generic describe() (which splits at the last
	// backslash) cannot read them back — the current blob is already in each
	// record's OldData, so the change is reported directly. Apply suspends
	// BitLocker first, so the on-disk rewrites are always planned here; only
	// a suspend failure on the real machine would skip them.
	skipDiskIDs := false
	if len(bitLockerVols) > 0 && !bitLockerSuspended {
		skipDiskIDs = true
		warnings = append(warnings, fmt.Sprintf(
			"BitLocker active on %s (suspend failed): would skip on-disk disk-signature/GPT-GUID rewrites",
			strings.Join(bitLockerVols, ", ")))
	}
	if vals := enumerateMountedDevices(); len(vals) > 0 {
		var mountRecs []MountRecord
		if skipDiskIDs {
			mountRecs = planVolumeGUIDRenames(vals, report.Identifiers.MachineGUID)
		} else {
			mountRecs = planMountedDevices(vals, report.Identifiers.MachineGUID)
		}
		for _, rec := range mountRecs {
			changes = append(changes, Change{
				Target: "registry",
				Key:    mountedDevicesRoot + `\` + rec.Name,
				Type:   "BINARY",
				Old:    fmt.Sprintf("(binary, %d bytes)%s", len(rec.OldData)/2, renameNote(rec)),
				New:    rec.Data,
			})
		}
		if !skipDiskIDs {
			// On-disk MBR signature patches: report the current signature as Old.
			sigMap := mountSigMap(vals, report.Identifiers.MachineGUID)
			for n := 0; n < 64; n++ {
				f, err := openPhysicalDrive(n)
				if err != nil {
					continue
				}
				sector, err := readBootSector(f)
				f.Close()
				if err != nil || len(sector) < mbrSigOff+mbrSigSize {
					continue
				}
				old := binary.LittleEndian.Uint32(sector[mbrSigOff : mbrSigOff+mbrSigSize])
				newSig, ok := sigMap[old]
				if !ok || newSig == old {
					continue
				}
				changes = append(changes, Change{
					Target: "disksig", Key: fmt.Sprintf("PhysicalDrive%d", n),
					Old: fmt.Sprintf("%08X", old), New: fmt.Sprintf("%08X", newSig),
				})
			}
		}
	}

	// On-disk GPT tables: the same read-only plan apply runs — disk GUID and
	// partition-GUID rewrites per GPT disk, reported instead of written.
	if !skipDiskIDs {
		gptDryChanges, gptDryWarnings := dryRunGPT(report.Identifiers.MachineGUID)
		changes = append(changes, gptDryChanges...)
		warnings = append(warnings, gptDryWarnings...)
	}

	// Volume serials: read the boot sectors, never write.
	for _, v := range report.Storage.Volumes {
		serial := strings.ToUpper(strings.TrimSpace(v.Serial))
		if serial == "" || len(v.Drive) < 2 {
			continue
		}
		f, err := openVolume(v.Drive)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("volume %s: %v", v.Drive, err))
			continue
		}
		sector, err := readBootSector(f)
		f.Close()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("volume %s: %v", v.Drive, err))
			continue
		}
		old, ok := parseVolumeSerial(sector)
		if !ok || old == serial {
			continue
		}
		changes = append(changes, Change{Target: "volume", Key: strings.ToUpper(v.Drive), Old: old, New: serial})
	}
	return changes, warnings
}

// Restore reverts registry changes and volume serial patches from backups.
func (b *windowsBackend) Restore(st *State) ([]Change, []string, error) {
	var changes []Change
	var warnings []string
	// Undo PnP disk instance renames first so FriendlyName backups recorded
	// under the old instance paths land back on the old keys.
	renameChanges, renameWarnings := restoreEnumDiskSerialRenames(st)
	changes = append(changes, renameChanges...)
	warnings = append(warnings, renameWarnings...)
	keys := make([]string, 0, len(st.Backups))
	for k := range st.Backups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		old := st.Backups[k]
		if old == "\x00DELETED" {
			if err := deleteRegistryValue(k); err != nil {
				warnings = append(warnings, fmt.Sprintf("registry %s: %v", k, err))
				continue
			}
			changes = append(changes, Change{Target: "registry", Key: k, New: "(removed)"})
			continue
		}
		kind, val := splitBackup(old)
		if err := writeRegistryValue(k, kind, val); err != nil {
			warnings = append(warnings, fmt.Sprintf("registry %s: %v", k, err))
			continue
		}
		changes = append(changes, Change{Target: "registry", Key: k, New: "(restored)"})
	}
	for _, d := range sortedVolumeKeys(st.VolumeBackups) {
		old := st.VolumeBackups[d]
		if old == "" || old == "\x00DELETED" {
			continue
		}
		if _, err := patchVolumeSerial(d, old, nil); err != nil {
			warnings = append(warnings, fmt.Sprintf("volume %s: %v", d, err))
			continue
		}
		changes = append(changes, Change{Target: "volume", Key: d, New: "(restored " + old + ")"})
	}
	// MountedDevices volume-GUID renames, blob patches and on-disk MBR
	// signatures are reverted from their persisted plans (not st.Backups, whose
	// key format cannot represent the backslash-bearing value names).
	mountChangesList, mountWarnings := restoreMountedDevices(st)
	changes = append(changes, mountChangesList...)
	warnings = append(warnings, mountWarnings...)
	// On-disk GPT tables are reverted from their persisted records.
	gptChangesList, gptWarnings := restoreGPTSpoof(st)
	changes = append(changes, gptChangesList...)
	warnings = append(warnings, gptWarnings...)
	// The SMBIOS driver spoof is reverted from its persisted record: RESTORE
	// the live tables, delete the boot plan, and uninstall the driver so a
	// restored machine carries no driver artifact at all.
	drvChangesList, drvWarnings := restoreSmbiosDriver(st, true)
	changes = append(changes, drvChangesList...)
	warnings = append(warnings, drvWarnings...)
	// The UEFI SecureBoot variable is reverted from its persisted record.
	uefiChangesList, uefiWarnings := restoreUEFIVar(st)
	changes = append(changes, uefiChangesList...)
	warnings = append(warnings, uefiWarnings...)
	// The TPM NV rewrites are reverted from their persisted originals.
	tpmChangesList, tpmWarnings := restoreTPMNVSpoof(st)
	changes = append(changes, tpmChangesList...)
	warnings = append(warnings, tpmWarnings...)
	pcrChangesList, pcrWarnings := restoreTPMPCRs(st)
	changes = append(changes, pcrChangesList...)
	warnings = append(warnings, pcrWarnings...)
	dbChangesList, dbWarnings := restoreUEFIDbDbx(st)
	changes = append(changes, dbChangesList...)
	warnings = append(warnings, dbWarnings...)
	netChangesList, netWarnings := restorePermanentMACs(st)
	changes = append(changes, netChangesList...)
	warnings = append(warnings, netWarnings...)
	rpChangesList, rpWarnings := restoreRegisterProducts(st)
	changes = append(changes, rpChangesList...)
	warnings = append(warnings, rpWarnings...)
	broadcastEnvChange()
	return changes, warnings, nil
}

// SetEnv writes machine-level environment variables and notifies processes.
func (b *windowsBackend) SetEnv(changes []Change, st *State) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, hklmEnvPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for _, c := range changes {
		if c.New == "" {
			if err := k.DeleteValue(c.Key); err != nil && err != registry.ErrNotExist {
				return err
			}
			syscall.Unsetenv(c.Key)
			continue
		}
		if err := k.SetStringValue(c.Key, c.New); err != nil {
			return err
		}
		syscall.Setenv(c.Key, c.New)
	}
	broadcastEnvChange()
	return nil
}

// Verify reads the spoofed values back from the registry and boot sectors and
// compares them with the applied state. It is strictly read-only: nothing is
// written and no backups are recorded. Checks that cannot run on this system
// (a value this Windows version does not have, a volume that needs admin to
// open) are reported as "skipped" instead of failing.
func (b *windowsBackend) Verify(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	r := st.Report
	if r == nil {
		return items, warnings
	}

	// A reboot since the apply reverts the CPUID-rebuilt CPU subtree (it has
	// no persistent counterpart, unlike the BIOS subtree), so mismatches
	// there are expected reverts, not failed writes; the loop below
	// downgrades them to informational skips. AppliedAt is wall-clock and
	// boot time comes from the monotonic kernel uptime, so a clock change
	// between apply and verify can skew the comparison — the failure
	// direction is a strict check, never a hidden one.
	rebooted := !st.AppliedAt.IsZero() && st.AppliedAt.Before(bootTime())

	// 1. Read back every deterministic registry target. RegistryChanges is the
	// same builder the apply used (it already aggregates the Vanguard and
	// fingerprint surfaces), run through the same device-class key resolution,
	// so expected == written by construction. This covers the core identity
	// keys — MachineGuid, ComputerName, class-key DriverDesc, MAC
	// NetworkAddress — as well as the anti-cheat fingerprint targets.
	expected := resolveDeviceClassKeys(RegistryChanges(r))
	for _, c := range expected {
		item := verifyRegistryChange(c)
		if rebooted && isVolatileCPUKey(c.Key) && (item.Status == "mismatch" || item.Status == "missing") {
			item.Status = "skipped"
			item.Detail = "rebuilt from CPUID at boot — the reboot reverted it; re-apply to refresh userland readers"
		}
		if strings.HasSuffix(c.Key, `\CurrentVersion\ProductName`) && item.Status == "mismatch" && strings.HasPrefix(item.Actual, "Windows Server") {
			// Edition-derived and rewritten by the licensing service on
			// Server hosts; the value cannot be held spoofed there.
			item.Status = "skipped"
			item.Detail = "host is a Server edition; ProductName is edition-derived"
		}
		items = append(items, item)
	}

	// Machine-level environment variables: SetEnv wrote these to the HKLM
	// Environment key at apply time; read them back so a silently reverted env
	// (cleanup scripts, group policy) is caught.
	for _, k := range sortedEnvKeys(st.EnvVars) {
		item := VerifyItem{Check: "env " + k, Expected: st.EnvVars[k]}
		val, kind, err := readRegistryReadOnly(hklmEnvPath + "\\" + k)
		switch {
		case err != nil:
			item.Status = "missing"
			item.Detail = err.Error()
		case !typeMatches("SZ", kind):
			item.Status = "mismatch"
			item.Actual = kind + ":" + summarizeActual(val)
			item.Detail = fmt.Sprintf("expected type SZ, found %s", kind)
		case !valueMatches("SZ", st.EnvVars[k], val):
			item.Status = "mismatch"
			item.Actual = summarizeActual(val)
		default:
			item.Status = "ok"
		}
		items = append(items, item)
	}

	// 2. DPID blobs: structure and the embedded product key. The v3 blob must
	// decode to the same key the apply encoded, proving the blob patch stuck.
	p := DPIDPatchFromReport(r)
	wantKey := FormatProductKey(p.ProductKey)
	checkDPID := func(path string, v3 bool) {
		item := VerifyItem{Check: "registry " + path}
		val, kind, err := readRegistryReadOnly(path)
		if err != nil {
			item.Status = "skipped"
			item.Detail = "not present on this Windows version"
			items = append(items, item)
			return
		}
		if kind != "BINARY" {
			item.Status = "mismatch"
			item.Actual = kind
			item.Detail = "expected REG_BINARY"
			items = append(items, item)
			return
		}
		blob, err := hex.DecodeString(val)
		if err != nil {
			item.Status = "mismatch"
			item.Detail = "value is not valid hex"
			items = append(items, item)
			return
		}
		item.Detail = fmt.Sprintf("%d bytes", len(blob))
		if v3 {
			if len(blob) < dpidMinSize {
				item.Status = "mismatch"
				item.Detail = fmt.Sprintf("blob too short to hold a product key (%d < %d bytes)", len(blob), dpidMinSize)
				items = append(items, item)
				return
			}
			if wantKey != "" {
				item.Expected = "product key " + wantKey
				if got := FormatProductKey(blob[dpidOffCDKey : dpidOffCDKey+15]); got != wantKey {
					item.Status = "mismatch"
					item.Actual = "product key " + got
					items = append(items, item)
					return
				}
			}
		}
		item.Status = "ok"
		items = append(items, item)
	}
	checkDPID(dpidRegPath, true)
	checkDPID(dpid4RegPath, false)

	// NetworkList: read back every profile/signature value the apply wrote.
	// The records were persisted in state at apply time, so old state files
	// without them simply verify nothing here.
	for _, rec := range st.NetworkListSpoofed {
		for _, c := range networkListChanges(rec) {
			items = append(items, verifyRegistryChange(c))
		}
	}

	// Control\Video: same treatment — the planned adapter identities were
	// persisted in state at apply time; empty on older state files.
	for _, rec := range st.VideoSpoofed {
		for _, c := range videoChanges(rec) {
			items = append(items, verifyRegistryChange(c))
		}
	}

	// PnP Enum: same treatment — the planned instance renames were persisted
	// in state at apply time; empty on older state files.
	for _, rec := range st.EnumSpoofed {
		for _, c := range enumChanges(rec) {
			items = append(items, verifyRegistryChange(c))
		}
	}
	enumDiskItems, enumDiskWarnings := verifyEnumDiskRenames(st)
	items = append(items, enumDiskItems...)
	warnings = append(warnings, enumDiskWarnings...)

	// MountedDevices: the planned volume-GUID renames, blob patches and
	// on-disk MBR signatures were persisted in state at apply time; empty on
	// older state files. Read back through the dedicated MountedDevices helper
	// (the value names carry backslashes the generic reader cannot split).
	mountItems, mountWarnings := verifyMountedDevices(st)
	items = append(items, mountItems...)
	warnings = append(warnings, mountWarnings...)

	// GPT: the on-disk disk/partition GUID rewrites were persisted in state at
	// apply time; empty on older state files. Read back from the raw disk.
	gptItems, gptWarnings := verifyGPTSpoof(st)
	items = append(items, gptItems...)
	warnings = append(warnings, gptWarnings...)

	// Monitor EDID values: read every patched base block back.
	edidItems, edidWarnings := verifyEDIDSpoof(st)
	items = append(items, edidItems...)
	warnings = append(warnings, edidWarnings...)

	// UEFI SecureBoot variable: read the variable store back. The record is
	// empty on older state files and on systems where the write was skipped.
	items = append(items, verifySecureBootVar(st)...)

	// TPM NV: read every recorded index back. Empty on older state files and
	// on machines where nothing was spoofable.
	tpmItems, tpmWarnings := verifyTPMNVSpoof(st)
	items = append(items, tpmItems...)
	warnings = append(warnings, tpmWarnings...)
	pcrItems, pcrWarnings := verifyTPMIdentity(st)
	items = append(items, pcrItems...)
	warnings = append(warnings, pcrWarnings...)
	dbItems, dbWarnings := verifyUEFIDbDbx(st)
	items = append(items, dbItems...)
	warnings = append(warnings, dbWarnings...)
	items = append(items, verifyUEFIPKKEK(st)...)
	netItems, netWarnings := verifyPermanentMACs(st)
	items = append(items, netItems...)
	warnings = append(warnings, netWarnings...)
	rpItems, rpWarnings := verifyRegisterProducts(st)
	items = append(items, rpItems...)
	warnings = append(warnings, rpWarnings...)

	// Disk identity rewrites (storage filter): ok after the filter attaches at
	// boot, skipped (reboot required) before it.
	storageItems, storageWarnings := verifyStorageSpoof(st)
	items = append(items, storageItems...)
	warnings = append(warnings, storageWarnings...)

	// 3. Volume serials, read back from the boot sectors.
	for _, v := range r.Storage.Volumes {
		serial := strings.ToUpper(strings.TrimSpace(v.Serial))
		if serial == "" || len(v.Drive) < 2 {
			continue
		}
		item := VerifyItem{Check: "volume " + strings.ToUpper(v.Drive), Expected: serial}
		f, err := openVolume(v.Drive)
		if err != nil {
			item.Status = "skipped"
			item.Detail = "cannot open volume (administrator required?): " + err.Error()
			items = append(items, item)
			continue
		}
		sector, err := readBootSector(f)
		if err != nil {
			f.Close()
			item.Status = "skipped"
			item.Detail = err.Error()
			items = append(items, item)
			continue
		}
		got, ok := parseVolumeSerial(sector)
		if !ok {
			f.Close()
			item.Status = "skipped"
			item.Detail = "unrecognized boot sector (not NTFS/FAT/exFAT)"
			items = append(items, item)
			continue
		}
		// exFAT volumes: also verify the boot-region checksum. A stale
		// checksum (e.g. left by a tool that patched the serial without
		// recomputing) makes Windows refuse to mount the volume, so "ok"
		// must mean the region still validates, not just the serial.
		if isExFatSector(sector) {
			if sectSize, szOK := exfatSectorSize(sector); szOK {
				if region, rerr := readBootRegion(f, exfatBootSectors*sectSize); rerr == nil {
					want, _ := exfatBootChecksum(region, sectSize)
					stored := binary.LittleEndian.Uint32(region[(exfatBootSectors-1)*sectSize:])
					if stored != want {
						f.Close()
						item.Status = "mismatch"
						item.Actual = fmt.Sprintf("%s (checksum %08X, want %08X)", got, stored, want)
						items = append(items, item)
						continue
					}
				}
			}
		}
		f.Close()
		if got != serial {
			item.Status = "mismatch"
			item.Actual = got
			items = append(items, item)
			continue
		}
		item.Status = "ok"
		items = append(items, item)
	}

	// SMBIOS driver: the in-memory table patches were persisted in state at
	// apply time; nil on older state files and on hosts running registry-only.
	// Read the live tables back through the driver.
	drvItems, drvWarnings := verifySmbiosDriver(st)
	items = append(items, drvItems...)
	warnings = append(warnings, drvWarnings...)

	return items, warnings
}

// readRegistryReadOnly reads a registry value without creating the key if it
// is absent (unlike splitRegistryPath, which auto-creates for writes).
func readRegistryReadOnly(full string) (string, string, error) {
	full = strings.TrimPrefix(full, "HKLM\\")
	full = strings.TrimPrefix(full, "HKEY_LOCAL_MACHINE\\")
	idx := strings.LastIndex(full, "\\")
	if idx < 0 {
		return "", "", fmt.Errorf("invalid registry path %q", full)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, full[:idx], registry.QUERY_VALUE)
	if err != nil {
		return "", "", err
	}
	defer k.Close()
	return readRegistryValue(k, full[idx+1:])
}

// typeOrSZ renders a change type for messages (empty type means REG_SZ).
func typeOrSZ(t string) string {
	if t == "" {
		return "SZ"
	}
	return t
}

// typeMatches reports whether a registry value of the given kind satisfies
// the change's expected type (empty = SZ).
func typeMatches(want, kind string) bool {
	if want == "" {
		want = "SZ"
	}
	return want == kind
}

// valueMatches compares a registry value against the expected one. BINARY
// values are hex strings and compared case-insensitively; DWORDs numerically;
// everything else verbatim.
func valueMatches(typ, want, actual string) bool {
	switch typeOrSZ(typ) {
	case "BINARY":
		return strings.EqualFold(want, actual)
	case "DWORD":
		w, err1 := strconv.ParseUint(want, 10, 64)
		a, err2 := strconv.ParseUint(actual, 10, 64)
		return err1 == nil && err2 == nil && w == a
	default:
		return want == actual
	}
}

// summarizeActual truncates long actual values for console output.
func summarizeActual(s string) string {
	if len(s) > 70 {
		return s[:67] + "..."
	}
	return s
}

// resolveDeviceClassKeys rewrites template device-class keys (which use a
// synthetic 0-based index) to real subkey names (0000, 0001, ...) that exist
// on this machine, matched by position. Keys with no real counterpart are
// dropped.
func resolveDeviceClassKeys(changes []Change) []Change {
	classSubkeys := map[string][]string{
		classNetGUID:     listClassSubkeys(classNetGUID),
		classDisplayGUID: listClassSubkeys(classDisplayGUID),
		classDiskGUID:    listClassSubkeys(classDiskGUID),
		classMonitorGUID: listClassSubkeys(classMonitorGUID),
		classUSBGUID:     listClassSubkeys(classUSBGUID),
		classHIDGUID:     listClassSubkeys(classHIDGUID),
		classImageGUID:   listClassSubkeys(classImageGUID),
	}
	var out []Change
	for _, c := range changes {
		rewritten, ok := rewriteKey(c.Key, classSubkeys)
		if !ok {
			out = append(out, c)
			continue
		}
		if rewritten == "" {
			continue // no real device at that index; skip
		}
		c.Key = rewritten
		out = append(out, c)
	}
	return out
}

func rewriteKey(key string, classSubkeys map[string][]string) (string, bool) {
	for guid, subs := range classSubkeys {
		marker := `\Control\Class\` + guid + `\`
		idx := strings.Index(key, marker)
		if idx < 0 {
			continue
		}
		rest := key[idx+len(marker):]
		numStr := rest
		suffix := ""
		if slash := strings.Index(rest, `\`); slash >= 0 {
			numStr = rest[:slash]
			suffix = rest[slash:]
		}
		n, err := strconv.Atoi(numStr)
		if err != nil {
			return key, true
		}
		if n >= len(subs) {
			return "", true // drop: machine has fewer devices
		}
		return key[:idx] + marker + subs[n] + suffix, true
	}
	return key, false
}

func listClassSubkeys(guid string) []string {
	path := `SYSTEM\CurrentControlSet\Control\Class\` + guid
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var subs []string
	for _, n := range names {
		if len(n) == 4 && strings.HasPrefix(n, "0") {
			subs = append(subs, n)
		}
	}
	sort.Strings(subs)
	return subs
}

// splitRegistryPath splits "HKLM\A\B\Value" into an open key and value name.
func splitRegistryPath(full string) (registry.Key, string, error) {
	full = strings.TrimPrefix(full, "HKLM\\")
	full = strings.TrimPrefix(full, "HKEY_LOCAL_MACHINE\\")
	idx := strings.LastIndex(full, "\\")
	if idx < 0 {
		return 0, "", fmt.Errorf("invalid registry path %q", full)
	}
	keyPath := full[:idx]
	valueName := full[idx+1:]
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		k2, _, err2 := registry.CreateKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE)
		if err2 != nil {
			return 0, "", fmt.Errorf("open/create %s: %w", keyPath, err)
		}
		return k2, valueName, nil
	}
	return k, valueName, nil
}

// verifyRegistryChange reads one change's key back and compares it, the
// shared core of the verify checks (every registry target and NetworkList).
func verifyRegistryChange(c Change) VerifyItem {
	item := VerifyItem{Check: "registry " + c.Key, Expected: c.New}
	val, kind, err := readRegistryReadOnly(c.Key)
	switch {
	case err != nil:
		item.Status = "missing"
		item.Detail = err.Error()
	case c.Type != "" && !typeMatches(c.Type, kind):
		// Typed changes pin their registry type. Untyped changes (the core
		// builder leaves Type empty) went through the write heuristic — ~MHz
		// as DWORD, embedded newlines as MULTI — so the stored type is an
		// implementation detail; only value equality is meaningful for those.
		item.Status = "mismatch"
		item.Actual = kind + ":" + summarizeActual(val)
		item.Detail = fmt.Sprintf("expected type %s, found %s", typeOrSZ(c.Type), kind)
	case !valueMatches(c.Type, c.New, val):
		item.Status = "mismatch"
		item.Actual = summarizeActual(val)
	default:
		item.Status = "ok"
	}
	return item
}

// registrySubKeys lists the subkeys of an HKLM path, sorted for determinism.
func registrySubKeys(path string) ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// enumerateNetworkList reads the real NetworkList profiles and signatures.
// An absent NetworkList root (server SKUs, freshly installed Windows) is
// normal and simply yields empty lists.
func enumerateNetworkList() ([]NetProfileInput, []NetSigInput) {
	root := strings.TrimPrefix(networkListRoot, `HKLM\`)
	var profs []NetProfileInput
	if names, err := registrySubKeys(root + `\Profiles`); err == nil {
		for _, guid := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\Profiles\`+guid, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			p := NetProfileInput{GUID: guid}
			p.Description, _, _ = readRegistryValue(k, "Description")
			if c, kind, err := readRegistryValue(k, "Category"); err == nil && kind == "DWORD" {
				p.Category, _ = strconv.Atoi(c)
			}
			k.Close()
			profs = append(profs, p)
		}
	}
	var sigs []NetSigInput
	for _, sub := range []struct {
		name    string
		managed bool
	}{{"Unmanaged", false}, {"Managed", true}} {
		path := root + `\Signatures\` + sub.name
		names, err := registrySubKeys(path)
		if err != nil {
			continue
		}
		for _, guid := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+guid, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			s := NetSigInput{GUID: guid, Managed: sub.managed}
			s.FirstNetwork, _, _ = readRegistryValue(k, "FirstNetwork")
			k.Close()
			sigs = append(sigs, s)
		}
	}
	return profs, sigs
}

// applyNetworkListSpoof rewrites the saved-network store so the spoofed
// identity does not carry the machine's real Wi-Fi history. Backups make the
// rewrite reversible through the standard restore path.
func applyNetworkListSpoof(r *model.Report, st *State) ([]Change, []string) {
	profs, sigs := enumerateNetworkList()
	if len(profs) == 0 && len(sigs) == 0 {
		return nil, nil // no NetworkList on this system; nothing to do
	}
	recs := planNetworkListSpoof(profs, sigs, r.Identifiers.MachineGUID, installDateUnix(r))
	if len(recs) == 0 {
		return nil, nil
	}
	st.NetworkListSpoofed = recs
	var changes []Change
	var warnings []string
	for _, rec := range recs {
		for _, c := range networkListChanges(rec) {
			if err := setRegistryChange(c, st); err != nil {
				warnings = append(warnings, fmt.Sprintf("registry %s: %v", c.Key, err))
				continue
			}
			changes = append(changes, c)
		}
	}
	return changes, warnings
}

// enumerateVideoInstances walks Control\Video and returns one entry per
// adapter {GUID} subkey with its instance subkey names (0000, 0001, ...).
func enumerateVideoInstances() []VideoInstanceInput {
	guids, err := registrySubKeys(strings.TrimPrefix(videoRoot, `HKLM\`))
	if err != nil {
		return nil
	}
	var out []VideoInstanceInput
	for _, guid := range guids {
		in := VideoInstanceInput{GUID: guid}
		in.Instances, _ = registrySubKeys(videoRoot + `\` + guid)
		out = append(out, in)
	}
	return out
}

// applyVideoSpoof rewrites the persistent per-adapter GPU identity cache so
// the spoofed display class key is not contradicted by a real-named Control
// entry. Backups make the rewrite reversible through the standard restore path.
func applyVideoSpoof(r *model.Report, st *State) ([]Change, []string) {
	recs := planVideoSpoof(enumerateVideoInstances(), r)
	if len(recs) == 0 {
		return nil, nil
	}
	st.VideoSpoofed = recs
	var changes []Change
	var warnings []string
	for _, rec := range recs {
		for _, c := range videoChanges(rec) {
			if err := setRegistryChange(c, st); err != nil {
				warnings = append(warnings, fmt.Sprintf("registry %s: %v", c.Key, err))
				continue
			}
			changes = append(changes, c)
		}
	}
	return changes, warnings
}

// ---------------------------------------------------------------------------
// MountedDevices: volume-GUID renames + MBR disk-signature blobs
// ---------------------------------------------------------------------------

// enumerateMountedDevices reads every BINARY value of HKLM\SYSTEM\MountedDevices.
// The value names contain backslashes (e.g. `\??\C:`), so the generic
// splitRegistryPath helper cannot address them — the key is opened directly and
// each value read by name. An absent key (a system with no mounted volumes) is
// normal and yields nothing.
func enumerateMountedDevices() []MountValueInput {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\MountedDevices`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil
	}
	var out []MountValueInput
	for _, name := range names {
		blob, _, err := k.GetBinaryValue(name)
		if err != nil {
			continue // non-BINARY value; the planner only rewrites blobs
		}
		out = append(out, MountValueInput{Name: name, Data: blob})
	}
	return out
}

// openPhysicalDrive opens \\.\PhysicalDriveN for raw read/write. Requires admin.
// The device name keeps its canonical casing (PhysicalDriveN is not a DOS drive
// letter, so it must not be upper-cased like openVolume does).
func openPhysicalDrive(index int) (*os.File, error) {
	name := fmt.Sprintf(`\\.\PhysicalDrive%d`, index)
	pathPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, _, errr := procCreateFile.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		genericRead|genericWrite,
		fileShareRead|fileShareWrite,
		0,
		openExisting,
		fileAttrNormal,
		0,
	)
	if h == ^uintptr(0) || h == 0 {
		return nil, fmt.Errorf("CreateFile(%s): %w", name, errr)
	}
	return os.NewFile(h, name), nil
}

// applyMountedDevicesSpoof rewrites the mount manager's volume database: it
// renames volume-GUID links, patches MBR disk-signature blobs in the registry
// AND on disk, and patches GPT partition-GUID blobs in the registry in
// lockstep with the on-disk GPT table. The plan is persisted in st so restore
// can revert it and verify can read it back. The registry half is skipped when
// there is nothing to rewrite; the on-disk halves (MBR signatures, GPT tables)
// always run, since a disk's own GUIDs are fingerprints even with no mounted
// volume to keep consistent.
//
// When skipDiskIDs is true (BitLocker-protected system) only the volume-GUID
// link renames are applied: the MBR signature / GPT GUID rewrites move the
// on-disk unique ids and can trigger a BitLocker recovery prompt.
func applyMountedDevicesSpoof(r *model.Report, st *State, skipDiskIDs bool) ([]Change, []string) {
	var changes []Change
	var warnings []string

	vals := enumerateMountedDevices()
	if len(vals) > 0 {
		var recs []MountRecord
		if skipDiskIDs {
			recs = planVolumeGUIDRenames(vals, r.Identifiers.MachineGUID)
		} else {
			recs = planMountedDevices(vals, r.Identifiers.MachineGUID)
		}
		if len(recs) > 0 {
			st.MountSpoofed = recs
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\MountedDevices`, registry.SET_VALUE|registry.QUERY_VALUE)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("MountedDevices: %v", err))
			} else {
				for _, rec := range recs {
					blob, err := hex.DecodeString(rec.Data)
					if err != nil {
						warnings = append(warnings, fmt.Sprintf("MountedDevices %s: %v", rec.Name, err))
						continue
					}
					if err := k.SetBinaryValue(rec.Name, blob); err != nil {
						warnings = append(warnings, fmt.Sprintf("MountedDevices %s: %v", rec.Name, err))
						continue
					}
					// A rename is write-new-name + delete-old-name; x/sys has no rename.
					if rec.OldName != "" && rec.OldName != rec.Name {
						if err := k.DeleteValue(rec.OldName); err != nil && err != registry.ErrNotExist {
							warnings = append(warnings, fmt.Sprintf("MountedDevices delete %s: %v", rec.OldName, err))
						}
					}
					changes = append(changes, Change{Target: "registry", Key: mountedDevicesRoot + `\` + rec.Name, Type: "BINARY", New: rec.Data})
				}
				k.Close()
			}
		}

		if !skipDiskIDs {
			sigChanges, sigWarnings := applyDiskSigPatches(vals, r.Identifiers.MachineGUID, st)
			changes = append(changes, sigChanges...)
			warnings = append(warnings, sigWarnings...)
		}
	}

	if !skipDiskIDs {
		// On-disk GPT tables: partition GUIDs (+ disk GUIDs) rewritten on every
		// GPT disk, primary and backup copies. The registry blobs above already
		// carry the same new partition GUIDs (deriveGptPartGUID is shared), so
		// the boot-time blob match against the patched table succeeds.
		gptChanges, gptWarnings := applyGPTSpoof(r.Identifiers.MachineGUID, st)
		changes = append(changes, gptChanges...)
		warnings = append(warnings, gptWarnings...)
	}
	return changes, warnings
}

// applyDiskSigPatches rewrites the on-disk MBR signature (sector 0, offset
// 0x1B8) of every physical disk whose signature appears among the enumerated
// MountedDevices values. partmgr rebuilds each volume's unique id from the
// disk's signature at every boot, so without this the registry-only signature
// spoof would be reverted at the next reboot and the volume treated as new.
// Backups are recorded in st.DiskSigSpoofed.
func applyDiskSigPatches(vals []MountValueInput, seed string, st *State) ([]Change, []string) {
	sigMap := mountSigMap(vals, seed)
	if len(sigMap) == 0 {
		return nil, nil // no MBR volumes on this system
	}
	var changes []Change
	var warnings []string
	for n := 0; n < 64; n++ {
		f, err := openPhysicalDrive(n)
		if err != nil {
			continue // no such drive or no access; physical-drive numbers are dense
		}
		sector, err := readBootSector(f)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
			continue
		}
		if len(sector) < mbrSigOff+mbrSigSize {
			f.Close()
			continue
		}
		old := binary.LittleEndian.Uint32(sector[mbrSigOff : mbrSigOff+mbrSigSize])
		newSig, ok := sigMap[old]
		if !ok || newSig == old {
			f.Close()
			continue
		}
		if st != nil {
			st.DiskSigSpoofed = append(st.DiskSigSpoofed, DiskSigRecord{
				DriveIndex: n,
				OldSig:     fmt.Sprintf("%08X", old),
				NewSig:     fmt.Sprintf("%08X", newSig),
			})
		}
		binary.LittleEndian.PutUint32(sector[mbrSigOff:mbrSigOff+mbrSigSize], newSig)
		if err := writeBootSector(f, sector); err != nil {
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
		} else {
			changes = append(changes, Change{
				Target: "disksig", Key: fmt.Sprintf("PhysicalDrive%d", n),
				Old: fmt.Sprintf("%08X", old), New: fmt.Sprintf("%08X", newSig),
			})
		}
		f.Close()
	}
	return changes, warnings
}

// restoreMountedDevices reverts the MountedDevices rewrite from the persisted
// plan: renamed values get their old name and blob back, patched blobs get the
// original bytes back. On-disk MBR signatures are reverted from st.DiskSigSpoofed.
func restoreMountedDevices(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if len(st.MountSpoofed) == 0 && len(st.DiskSigSpoofed) == 0 {
		return nil, nil
	}

	if len(st.MountSpoofed) > 0 {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\MountedDevices`, registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("MountedDevices restore: %v", err))
		} else {
			for _, rec := range st.MountSpoofed {
				name := rec.Name
				if rec.OldName != "" {
					name = rec.OldName
				}
				blob, err := hex.DecodeString(rec.OldData)
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("MountedDevices %s: %v", name, err))
					continue
				}
				if err := k.SetBinaryValue(name, blob); err != nil {
					warnings = append(warnings, fmt.Sprintf("MountedDevices %s: %v", name, err))
					continue
				}
				// Undo a rename by removing the new name (the old name is back).
				if rec.OldName != "" && rec.OldName != rec.Name {
					if err := k.DeleteValue(rec.Name); err != nil && err != registry.ErrNotExist {
						warnings = append(warnings, fmt.Sprintf("MountedDevices delete %s: %v", rec.Name, err))
					}
				}
				changes = append(changes, Change{Target: "registry", Key: mountedDevicesRoot + `\` + name, Type: "BINARY", New: "(restored)"})
			}
			k.Close()
		}
	}

	for _, d := range st.DiskSigSpoofed {
		f, err := openPhysicalDrive(d.DriveIndex)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", d.DriveIndex, err))
			continue
		}
		sector, err := readBootSector(f)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", d.DriveIndex, err))
			continue
		}
		if len(sector) >= mbrSigOff+mbrSigSize {
			if old, err := strconv.ParseUint(d.OldSig, 16, 32); err == nil {
				binary.LittleEndian.PutUint32(sector[mbrSigOff:mbrSigOff+mbrSigSize], uint32(old))
				if err := writeBootSector(f, sector); err != nil {
					warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", d.DriveIndex, err))
				} else {
					changes = append(changes, Change{Target: "disksig", Key: fmt.Sprintf("PhysicalDrive%d", d.DriveIndex), New: "(restored " + d.OldSig + ")"})
				}
			}
		}
		f.Close()
	}
	return changes, warnings
}

// renameNote renders a short ", renamed from X" suffix for a dry-run change,
// or "" when the value keeps its name. Used to surface volume-GUID renames.
func renameNote(rec MountRecord) string {
	if rec.OldName != "" && rec.OldName != rec.Name {
		return fmt.Sprintf(", renamed from %s", rec.OldName)
	}
	return ""
}

// openMountedDevices opens HKLM\SYSTEM\MountedDevices with the given access.
// The value names contain backslashes (e.g. `\??\C:`), so the generic
// splitRegistryPath / readRegistryReadOnly helpers — which split at the last
// backslash — cannot address them; every MountedDevices read/write goes through
// this key directly.
func openMountedDevices(access uint32) (registry.Key, error) {
	return registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\MountedDevices`, access)
}

// readMountValue reads one BINARY value of an open MountedDevices key and
// returns it as an uppercase-hex string (the representation Change uses).
func readMountValue(k registry.Key, name string) (string, error) {
	blob, _, err := k.GetBinaryValue(name)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(blob), nil
}

// verifyMountedDevices reads the planned MountedDevices values back and
// compares them with the applied state, plus the on-disk MBR signatures.
func verifyMountedDevices(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	if len(st.MountSpoofed) > 0 {
		k, err := openMountedDevices(registry.QUERY_VALUE)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("MountedDevices verify: %v", err))
		} else {
			for _, rec := range st.MountSpoofed {
				item := VerifyItem{Check: "registry " + mountedDevicesRoot + `\` + rec.Name, Expected: rec.Data}
				val, err := readMountValue(k, rec.Name)
				switch {
				case err != nil:
					item.Status = "missing"
					item.Detail = err.Error()
				case !strings.EqualFold(val, rec.Data):
					item.Status = "mismatch"
					item.Actual = summarizeActual(val)
				default:
					item.Status = "ok"
				}
				items = append(items, item)
			}
			k.Close()
		}
	}
	for _, d := range st.DiskSigSpoofed {
		item := VerifyItem{Check: fmt.Sprintf("disksig PhysicalDrive%d", d.DriveIndex), Expected: d.NewSig}
		f, err := openPhysicalDrive(d.DriveIndex)
		if err != nil {
			item.Status = "skipped"
			item.Detail = "cannot open physical drive (administrator required?): " + err.Error()
			items = append(items, item)
			continue
		}
		sector, err := readBootSector(f)
		f.Close()
		if err != nil {
			item.Status = "skipped"
			item.Detail = err.Error()
			items = append(items, item)
			continue
		}
		if len(sector) < mbrSigOff+mbrSigSize {
			item.Status = "skipped"
			item.Detail = "sector too short for an MBR signature"
			items = append(items, item)
			continue
		}
		got := fmt.Sprintf("%08X", binary.LittleEndian.Uint32(sector[mbrSigOff:mbrSigOff+mbrSigSize]))
		if got != d.NewSig {
			item.Status = "mismatch"
			item.Actual = got
			items = append(items, item)
			continue
		}
		item.Status = "ok"
		items = append(items, item)
	}
	return items, warnings
}

// enumerateEnumInstances walks the persistent PnP Enum tree (USB, USBSTOR,
// SCSI) and returns one entry per device-instance key with its current
// FriendlyName. An absent enumerator (server SKUs, freshly installed
// Windows) is normal and simply yields nothing.
func enumerateEnumInstances() []EnumInstanceInput {
	root := strings.TrimPrefix(enumRoot, `HKLM\`)
	var out []EnumInstanceInput
	for _, enc := range enumEnumerators {
		encRoot := root + `\` + enc
		ids, err := registrySubKeys(encRoot)
		if err != nil {
			continue
		}
		for _, id := range ids {
			instances, err := registrySubKeys(encRoot + `\` + id)
			if err != nil {
				continue
			}
			for _, inst := range instances {
				in := EnumInstanceInput{Enumerator: enc, ID: id, Instance: inst}
				if k, err := registry.OpenKey(registry.LOCAL_MACHINE, encRoot+`\`+id+`\`+inst, registry.QUERY_VALUE); err == nil {
					in.FriendlyName, _, _ = readRegistryValue(k, "FriendlyName")
					in.DeviceDesc, _, _ = readRegistryValue(k, "DeviceDesc")
					if v, _, err := k.GetStringsValue("HardwareID"); err == nil {
						in.HardwareID = strings.Join(v, "\n")
					}
					in.MatchingDeviceID, _, _ = readRegistryValue(k, "MatchingDeviceId")
					k.Close()
				}
				out = append(out, in)
			}
		}
	}
	return out
}

// planEnum implements enumPlanner: it rewrites FriendlyName on device-
// instance keys under the persistent Enum tree so the names Device Manager,
// Win32_PnPEntity and the setup API report agree with the spoofed report.
// Backups make the rewrite reversible through the standard restore path;
// with write=false the same plan is reported read-only for dry-run.
func (b *windowsBackend) planEnum(real, spoofed *model.Report, st *State, write bool) ([]Change, []string) {
	recs := planEnumSpoof(enumerateEnumInstances(), real, spoofed)
	if write && st != nil {
		st.EnumSpoofed = recs
	}
	var changes []Change
	var warnings []string
	for _, rec := range recs {
		for _, c := range enumChanges(rec) {
			if write {
				if err := setRegistryChange(c, st); err != nil {
					warnings = append(warnings, fmt.Sprintf("registry %s: %v", c.Key, err))
					continue
				}
			} else if old, _, err := readRegistryReadOnly(c.Key); err == nil {
				c.Old = old
			} else {
				c.Old = "(new value)"
			}
			changes = append(changes, c)
		}
	}
	return changes, warnings
}

// setRegistryChange writes one change to the registry, recording the
// previous value (with its type) in st.Backups the first time it is touched.
func setRegistryChange(c Change, st *State) error {
	k, valueName, err := splitRegistryPath(c.Key)
	if err != nil {
		return err
	}
	defer k.Close()

	if st != nil {
		if st.Backups == nil {
			// A state loaded from a truncated or ancient state file may carry
			// a nil map; assigning without this check panics.
			st.Backups = map[string]string{}
		}
		if _, exists := st.Backups[c.Key]; !exists {
			old, kind, err := readRegistryValue(k, valueName)
			if err != nil {
				st.Backups[c.Key] = "\x00DELETED"
			} else {
				st.Backups[c.Key] = kind + ":" + old
			}
		}
	}
	if err := writeTypedValue(k, valueName, c.Type, c.New); err != nil {
		return err
	}
	// Vanguard reads ControlSet001 too; mirror every CurrentControlSet
	// write there (best-effort: the backup set may not exist).
	if m, ok := controlSet001Path(c.Key); ok {
		_ = writeRegistryValue(m, c.Type, c.New)
	}
	return nil
}

// controlSet001Path maps a HKLM\SYSTEM\CurrentControlSet\... path to its
// ControlSet001 twin. Returns ok=false for paths outside CurrentControlSet.
func controlSet001Path(full string) (string, bool) {
	if !strings.Contains(full, `\CurrentControlSet\`) {
		return "", false
	}
	return strings.Replace(full, `\CurrentControlSet\`, `\ControlSet001\`, 1), true
}

// patchRegistryBinary reads the BINARY value at fullPath, transforms it with
// mutate, and writes the result back, recording the original in st.Backups the
// first time the value is touched. Returns nil (no error) when the value does
// not exist on this system, so callers can patch optional targets uniformly.
func patchRegistryBinary(fullPath string, mutate func([]byte) ([]byte, error), st *State) (*Change, error) {
	k, valueName, err := splitRegistryPath(fullPath)
	if err != nil {
		return nil, err
	}
	defer k.Close()

	old, kind, err := readRegistryValue(k, valueName)
	if err != nil {
		return nil, nil // value not present on this system; nothing to patch
	}
	if kind != "BINARY" {
		return nil, fmt.Errorf("unexpected value type %s (want BINARY)", kind)
	}
	blob, err := hex.DecodeString(old)
	if err != nil {
		return nil, fmt.Errorf("value is not valid hex: %w", err)
	}
	patched, err := mutate(blob)
	if err != nil {
		return nil, err
	}
	newHex := hex.EncodeToString(patched)
	if newHex == old {
		return nil, nil // already consistent; skip the write and the backup
	}
	if st != nil {
		if st.Backups == nil {
			st.Backups = map[string]string{}
		}
		if _, exists := st.Backups[fullPath]; !exists {
			st.Backups[fullPath] = kind + ":" + old
		}
	}
	if err := writeTypedValue(k, valueName, "BINARY", newHex); err != nil {
		return nil, err
	}
	return &Change{Target: "registry", Key: fullPath, Type: "BINARY", New: newHex}, nil
}

// applyDPIDPatches patches every DigitalProductId-shaped registry value that
// exists on this system so the encoded product key and the embedded hardware
// fingerprint (boot volume serial, RAM size, BIOS/video checksums) agree with
// the spoofed report. Values absent on this Windows version are skipped;
// individual failures are collected as warnings instead of aborting the apply.
func applyDPIDPatches(r *model.Report, st *State) ([]Change, []string) {
	p := DPIDPatchFromReport(r)
	var changes []Change
	var warnings []string

	patchV3 := func(path string) {
		ch, err := patchRegistryBinary(path, func(blob []byte) ([]byte, error) {
			return PatchDPIDBlob(blob, p)
		}, st)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", path, err))
			return
		}
		if ch != nil {
			changes = append(changes, *ch)
		}
	}
	patchV4 := func(path string) {
		ch, err := patchRegistryBinary(path, func(blob []byte) ([]byte, error) {
			out := PatchDPIDBlob4(blob, p.ProductKey)
			if out == nil {
				return nil, fmt.Errorf("blob too short for a product key (%d bytes)", len(blob))
			}
			return out, nil
		}, st)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", path, err))
			return
		}
		if ch != nil {
			changes = append(changes, *ch)
		}
	}

	patchV3(dpidRegPath)
	patchV4(dpid4RegPath)
	patchV3(ieDpidRegPath)
	patchV4(ieDpid4RegPath)
	return changes, warnings
}

func writeRegistryValue(fullPath, kind, value string) error {
	k, valueName, err := splitRegistryPath(fullPath)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := writeTypedValue(k, valueName, kind, value); err != nil {
		return err
	}
	if m, ok := controlSet001Path(fullPath); ok {
		_ = writeRegistryValue(m, kind, value)
	}
	return nil
}

func splitBackup(s string) (string, string) {
	if i := strings.Index(s, ":"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "SZ", s
}

// writeTypedValue writes a value using the registry type recorded in the
// change (or backup). An empty type keeps the historical heuristic: ~MHz is
// a DWORD, embedded newlines mean MULTI, everything else is SZ.
func writeTypedValue(k registry.Key, valueName, typ, value string) error {
	switch typ {
	case "DWORD":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return err
		}
		return k.SetDWordValue(valueName, uint32(n))
	case "MULTI":
		return k.SetStringsValue(valueName, strings.Split(value, "\n"))
	case "BINARY":
		b, err := hex.DecodeString(value)
		if err != nil {
			return err
		}
		return k.SetBinaryValue(valueName, b)
	}
	if valueName == "~MHz" {
		if n, err := strconv.ParseUint(value, 10, 32); err == nil {
			return k.SetDWordValue(valueName, uint32(n))
		}
	}
	if strings.Contains(value, "\n") {
		return k.SetStringsValue(valueName, strings.Split(value, "\n"))
	}
	return k.SetStringValue(valueName, value)
}

func readRegistryValue(k registry.Key, valueName string) (string, string, error) {
	v, _, err := k.GetStringValue(valueName)
	if err == nil {
		return v, "SZ", nil
	}
	d, _, err2 := k.GetIntegerValue(valueName)
	if err2 == nil {
		return strconv.FormatUint(d, 10), "DWORD", nil
	}
	multi, _, err3 := k.GetStringsValue(valueName)
	if err3 == nil {
		return strings.Join(multi, "\n"), "MULTI", nil
	}
	bin, _, err4 := k.GetBinaryValue(valueName)
	if err4 == nil {
		return hex.EncodeToString(bin), "BINARY", nil
	}
	return "", "", fmt.Errorf("no value %s: %w", valueName, err)
}

func deleteRegistryValue(fullPath string) error {
	k, valueName, err := splitRegistryPath(fullPath)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(valueName); err != nil && err != registry.ErrNotExist {
		return err
	}
	if m, ok := controlSet001Path(fullPath); ok {
		_ = deleteRegistryValue(m)
	}
	return nil
}

func sortedVolumeKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// openVolume opens \\.\X: for raw read/write access. Requires admin.
func openVolume(drive string) (*os.File, error) {
	name := strings.ToUpper(strings.TrimSuffix(strings.TrimSuffix(drive, `\`), "/"))
	if len(name) < 2 || name[0] != '\\' {
		name = `\\.\` + name
	}
	pathPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, _, errr := procCreateFile.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		genericRead|genericWrite,
		fileShareRead|fileShareWrite,
		0,
		openExisting,
		fileAttrNormal,
		0,
	)
	if h == ^uintptr(0) || h == 0 {
		return nil, fmt.Errorf("CreateFile(%s): %w", name, errr)
	}
	return os.NewFile(h, name), nil
}

// patchVolumeSerial sets the serial of a volume (drive like "C:") to the
// given 8-hex-char value. The original serial is recorded in st.VolumeBackups
// the first time a drive is patched (pass st=nil to skip backup recording).
// Returns the previous serial ("" if the volume has no recognizable serial).
func patchVolumeSerial(drive, serial string, st *State) (string, error) {
	serial = strings.ToUpper(strings.TrimSpace(serial))
	if len(serial) != 8 {
		return "", fmt.Errorf("serial %q is not 8 hex chars", serial)
	}
	if _, err := strconv.ParseUint(serial, 16, 32); err != nil {
		return "", fmt.Errorf("serial %q is not hex", serial)
	}
	key := strings.ToUpper(strings.TrimSuffix(strings.TrimSuffix(drive, `\`), "/"))
	if !strings.HasSuffix(key, ":") {
		key += ":"
	}
	f, err := openVolume(key)
	if err != nil {
		return "", err
	}
	defer f.Close()

	sector, err := readBootSector(f)
	if err != nil {
		return "", err
	}
	old, _ := parseVolumeSerial(sector)
	if st != nil && old != "" {
		if st.VolumeBackups == nil {
			st.VolumeBackups = map[string]string{}
		}
		if _, exists := st.VolumeBackups[key]; !exists {
			st.VolumeBackups[key] = old
		}
	}
	if old == serial {
		return old, nil // nothing to do
	}
	if err := writeVolumeSerial(sector, serial); err != nil {
		return old, err
	}
	// exFAT's boot region spans 12 logical sectors and ends with the boot
	// checksum replicated across sector 11; patching the serial invalidates
	// it, so recompute over the whole region and write it back. Sector 0 has
	// no checksum field of its own, so nothing else in the region changes.
	if isExFatSector(sector) {
		if sectSize, ok := exfatSectorSize(sector); ok {
			region, err := readBootRegion(f, exfatBootSectors*sectSize)
			if err != nil {
				return old, err
			}
			copy(region, sector) // sector holds the patched first 512 bytes
			if err := exfatWriteBootChecksum(region, sectSize); err != nil {
				return old, err
			}
			if err := writeBootRegion(f, region); err != nil {
				return old, err
			}
			return old, nil
		}
		// Bogus sector-size shift factor: the region layout is untrustworthy,
		// so patch just the first sector and leave the (already invalid)
		// checksum alone.
	}
	if err := writeBootSector(f, sector); err != nil {
		return old, err
	}
	return old, nil
}
