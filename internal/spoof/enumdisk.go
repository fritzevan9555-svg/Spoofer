package spoof

import "strings"

// EnumDiskRenameRecord records one PnP instance key renamed because its
// instance id embedded the real disk serial (e.g. USBSTOR\<id>\<serial>&0).
// The storage filter rewrites the same serial in IRP_MN_QUERY_ID at boot, so
// Windows keeps using the existing (renamed) instance key instead of creating
// a new one and leaving the real serial behind in the old key.
type EnumDiskRenameRecord struct {
	Enumerator  string `json:"enumerator"` // USBSTOR | SCSI
	DeviceID    string `json:"deviceId"`
	OldInstance string `json:"oldInstance"`
	NewInstance string `json:"newInstance"`
}

// replaceSubstrFold replaces the first case-insensitive occurrence of old in s
// with repl. It is the pure core of the enum instance-id serial rewrite.
func replaceSubstrFold(s, old, repl string) (string, bool) {
	if old == "" || len(old) > len(s) {
		return s, false
	}
	for i := 0; i+len(old) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(old)], old) {
			return s[:i] + repl + s[i+len(old):], true
		}
	}
	return s, false
}
