//go:build windows

package spoof

import (
	"os/exec"

	"github.com/StackExchange/wmi"
)

// bitLockerProtectedVolumes returns the drive letters of volumes whose
// BitLocker state would make an on-disk disk-signature / GPT-GUID rewrite
// risky (a changed disk or partition GUID can trip a recovery prompt). The
// query is best-effort: a system without the BitLocker WMI provider returns
// nil (no BitLocker).
func bitLockerProtectedVolumes() []string {
	type encVol struct {
		DriveLetter      string
		ProtectionStatus uint32
		ConversionStatus uint32
	}
	var vols []encVol
	if err := wmi.QueryNamespace(
		`SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume`,
		&vols, `root\CIMV2\Security\MicrosoftVolumeEncryption`); err != nil {
		return nil
	}
	var out []string
	for _, v := range vols {
		if v.ProtectionStatus == 1 || v.ConversionStatus != 0 {
			letter := v.DriveLetter
			if letter == "" {
				letter = "(unknown volume)"
			}
			out = append(out, letter)
		}
	}
	return out
}

// suspendBitLocker suspends protection on every lettered volume via
// manage-bde -protectors -disable (suspension lasts until next reboot).
// Returns true only when every lettered volume suspended; "(unknown volume)"
// entries are ignored. Rewrites done during suspension do not trip a
// recovery prompt, so the caller can safely rewrite disk/partition GUIDs.
func suspendBitLocker(vols []string) bool {
	ok := true
	for _, v := range vols {
		if len(v) < 2 || v[1] != ':' {
			continue
		}
		if err := exec.Command("manage-bde.exe", "-protectors", "-disable", v[:2]).Run(); err != nil {
			ok = false
		}
	}
	return ok && len(vols) > 0
}
