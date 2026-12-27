package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// efiGUID is the 16-byte binary GUID layout the Windows UEFI variable APIs
// (ZwQuerySystemEnvironmentValueEx / ZwSetSystemEnvironmentValueEx) expect
// via LPGUID. The first three fields are little-endian in memory, matching
// the Windows GUID struct and the EFI_GUID struct on disk.
type efiGUID [16]byte

// parseEFIGUID parses a canonical "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
// GUID string (braces and surrounding whitespace optional) into its 16-byte
// binary Windows/EFI representation.
func parseEFIGUID(s string) (efiGUID, error) {
	var out efiGUID
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = s[1 : len(s)-1]
	}
	parts := strings.Split(s, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 ||
		len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		return out, fmt.Errorf("invalid GUID %q", s)
	}
	raw, err := hex.DecodeString(parts[0] + parts[1] + parts[2] + parts[3] + parts[4])
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("invalid GUID %q", s)
	}
	// Data1 (uint32), Data2 (uint16), Data3 (uint16) are stored little-endian.
	binary.LittleEndian.PutUint32(out[0:4], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(out[6:8], binary.BigEndian.Uint16(raw[6:8]))
	copy(out[8:16], raw[8:16])
	return out, nil
}

// efiGlobalVariableGUIDText is the UEFI global variable vendor GUID
// (EFI_GLOBAL_VARIABLE) that owns SecureBoot, PK, KEK, db, dbx, SetupMode.
const efiGlobalVariableGUIDText = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C"

// efiGlobalVariableGUID returns the binary EFI_GLOBAL_VARIABLE GUID.
func efiGlobalVariableGUID() efiGUID {
	g, err := parseEFIGUID(efiGlobalVariableGUIDText)
	if err != nil {
		// The constant is well-formed; this branch is unreachable.
		panic(err)
	}
	return g
}
