//go:build windows

package spoof

import "github.com/StackExchange/wmi"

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
