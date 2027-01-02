package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Additional persistent fingerprint surfaces beyond the core Vanguard targets.
// Like the Vanguard keys, every one of these lives under SOFTWARE or
// CurrentControlSet (never the volatile HKLM\HARDWARE), so writes persist
// across reboots — which is when boot-time kernel drivers and anti-cheats
// read them.
const (
	regSQMMachineID = `HKLM\SOFTWARE\Microsoft\SQMClient\MachineId`
	regTcpipParams  = `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	regTcpip6Params = `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`
	regTcpipIfaces  = `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Interfaces`
	regWuKey        = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate`
	regHwProfile    = `HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001`
	regNetworkClass = `HKLM\SYSTEM\CurrentControlSet\Control\Network\` + classNetGUID
	regSecureBoot   = `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled`
	regWinNTVersion = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
)

// FingerprintRegistryChanges returns the typed registry changes for the
// remaining persistent fingerprint surfaces that kernel anti-cheats,
// telemetry, and identity tools read at boot:
//
//   - Tcpip\Parameters Hostname / NV Hostname / NodeId (winlogon, kernel32
//     and netid all read these; NodeId is the first adapter MAC as raw bytes)
//   - Tcpip6\Parameters Duid (DHCPv6 client identifier, DUID-LLT per RFC 8415)
//   - SQMClient MachineId (telemetry machine identity)
//   - WindowsUpdate PingId / AccountDomainSid (Windows Update client identity)
//   - IDConfigDB HwProfileGuid (hardware profile identity)
//   - Per-adapter Tcpip\Interfaces\{GUID}\NodeId and
//     Control\Network\{class}\{GUID}\Connection\Name, keyed by the adapter's
//     real interface GUID so the writes land on keys that already exist
//
// This is pure logic shared by all backends and is unit-testable on any
// platform. Values are derived deterministically from the machine identity,
// so repeated applies of the same profile produce the same values.
func FingerprintRegistryChanges(r *model.Report) []Change {
	var changes []Change
	add := func(key, typ, val string) {
		if val == "" {
			return
		}
		changes = append(changes, Change{Target: "registry", Key: key, Type: typ, New: val})
	}

	// TCP/IP host identity. Hostname / NV Hostname mirror the computer name;
	// NodeId is the first adapter's MAC as 6 raw bytes.
	if name := strings.TrimSpace(r.Identifiers.ComputerName); name != "" {
		add(regTcpipParams+`\Hostname`, "SZ", name)
		add(regTcpipParams+`\NV Hostname`, "SZ", name)
	}
	mac, haveMAC := firstAdapterMAC(r)
	if haveMAC {
		add(regTcpipParams+`\NodeId`, "BINARY", hex.EncodeToString(mac))
		// DHCPv6 DUID (DUID-LLT): DUID type 1 + hardware type 1 (Ethernet)
		// + 4-byte timestamp in seconds since 2000-01-01 (RFC 8415 §10.3)
		// + the MAC. Deterministic from the install date so the same profile
		// always yields the same DUID.
		add(regTcpip6Params+`\Duid`, "BINARY", hex.EncodeToString(duidLLT(mac, installDateUnix(r))))
	}

	// SQM Client MachineId — the telemetry machine identity, a braced GUID.
	if r.Identifiers.MachineGUID != "" {
		add(regSQMMachineID, "SZ", "{"+strings.ToUpper(deterministicGUID("sqm:"+r.Identifiers.MachineGUID))+"}")
	}

	// Windows Update client identity. PingId is a GUID string;
	// AccountDomainSid is the machine SID (S-1-5-21-...). "Reset Windows
	// Update" scripts delete both, which tells us anti-cheats can too.
	if r.Identifiers.MachineGUID != "" {
		add(regWuKey+`\PingId`, "SZ", strings.ToUpper(deterministicGUID("wu:"+r.Identifiers.MachineGUID)))
		add(regWuKey+`\AccountDomainSid`, "SZ", accountDomainSID(r))
		add(regHwProfile+`\HwProfileGuid`, "SZ", "{"+strings.ToUpper(deterministicGUID("hwprofile:"+r.Identifiers.MachineGUID))+"}")
	}

	// Windows install date: Win32_OperatingSystem.InstallDate is derived
	// from the InstallDate DWORD (Unix seconds) under CurrentVersion.
	// The profile's spoofed InstallationDate must be written here, not
	// only consumed by the DUID/NetworkList signatures.
	if d := strings.TrimSpace(r.Identifiers.InstallationDate); d != "" {
		// Only write when the profile actually carries a date; installDateUnix
		// falls back to a deterministic value for empty reports.
		for _, layout := range []string{"2006-01-02", "01/02/2006", "2006.01.02"} {
			if t, err := time.ParseInLocation(layout, d, time.UTC); err == nil {
				add(regWinNTVersion+`\InstallDate`, "DWORD", fmt.Sprintf("%d", t.Unix()))
				break
			}
		}
	}

	// Secure Boot registry mirror. Confirm-SecureBootUEFI reads the UEFI
	// variable directly (see applySecureBootVar), but the registry copy is
	// what policies and a number of fingerprinting tools read; keep it
	// consistent with the spoofed BIOS.
	if isUEFIFirmware(r) || r.BIOS.SecureBoot {
		v := "0"
		if r.BIOS.SecureBoot {
			v = "1"
		}
		add(regSecureBoot, "DWORD", v)
	}

	// Registration identity: RegisteredOwner/Organization and EditionID
	// are read by licensing tools alongside ProductId.
	if r.Identifiers.MachineGUID != "" {
		if name := strings.TrimSpace(r.Identifiers.ComputerName); name != "" {
			add(regWinNTVersion+`\RegisteredOwner`, "SZ", name)
		}
		add(regWinNTVersion+`\RegisteredOrganization`, "SZ", "OEM")
		add(regWinNTVersion+`\EditionID`, "SZ", "Professional")
	}

	// Winlogon DefaultDomainName leaks the real domain/workgroup.
	if d := strings.TrimSpace(r.Identifiers.Domain); d != "" {
		add(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultDomainName`, "SZ", d)
	} else if w := strings.TrimSpace(r.Identifiers.Workgroup); w != "" {
		add(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultDomainName`, "SZ", w)
	}

	// Per-adapter network identity keyed by the real interface GUID. These
	// keys already exist on the machine, so the writes update values in place
	// instead of creating orphan keys. Adapters without a usable GUID are
	// skipped (non-Windows detection, or profiles with synthetic adapters).
	for _, a := range r.Network.Adapters {
		if !isValidGUID(a.GUID) {
			continue
		}
		if b, err := macBytes(a.MAC); err == nil {
			add(regTcpipIfaces+`\`+a.GUID+`\NodeId`, "BINARY", hex.EncodeToString(b))
			// The Parameters\Interfaces sibling key carries the same NodeId.
			add(regTcpipParams+`\Interfaces\`+a.GUID+`\NodeId`, "BINARY", hex.EncodeToString(b))
			// Per-adapter DHCPv6 DUID (same DUID-LLT derivation as the
			// global Parameters\Duid) so lease readers agree.
			add(regTcpip6Params+`\Interfaces\`+a.GUID+`\Duid`, "BINARY", hex.EncodeToString(duidLLT(b, installDateUnix(r))))
		}
		if a.Name != "" {
			add(regNetworkClass+`\`+a.GUID+`\Connection\Name`, "SZ", a.Name)
			add(regNetworkClass+`\`+a.GUID+`\Description`, "SZ", a.Name)
		}
		if name := strings.TrimSpace(r.Identifiers.ComputerName); name != "" {
			// NetBT NetbiosName mirrors the computer name per interface.
			add(`HKLM\SYSTEM\CurrentControlSet\Services\Netbt\Parameters\Interfaces\`+a.GUID+`\NetbiosName`, "SZ", name)
		}
	}
	return changes
}

// deterministicGUID returns a lowercase RFC 4122 version-4-shaped GUID derived
// from SHA-256 of the seed. The version and variant bits are set so the value
// parses as a standard GUID and looks machine-generated.
func deterministicGUID(seed string) string {
	h := sha256.Sum256([]byte("guid:" + seed))
	h[6] = (h[6] & 0x0f) | 0x40 // version 4
	h[8] = (h[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.BigEndian.Uint32(h[0:4]),
		binary.BigEndian.Uint16(h[4:6]),
		binary.BigEndian.Uint16(h[6:8]),
		binary.BigEndian.Uint16(h[8:10]),
		h[10:16])
}

// isValidGUID reports whether s is a GUID in {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
// form (braces optional, any hex case). Dashes are required at the canonical
// positions: a 36-char run of bare hex digits is NOT a GUID.
func isValidGUID(s string) bool {
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && len(s) >= 2 {
		s = s[1 : len(s)-1]
	}
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// macBytes parses a MAC in "AA-BB-CC-DD-EE-FF" or "AA:BB:CC:DD:EE:FF" form
// into 6 raw bytes.
func macBytes(mac string) ([]byte, error) {
	s := strings.ToUpper(strings.NewReplacer("-", "", ":", "", " ", "").Replace(strings.TrimSpace(mac)))
	if len(s) != 12 {
		return nil, fmt.Errorf("invalid MAC %q", mac)
	}
	return hex.DecodeString(s)
}

// firstAdapterMAC returns the MAC of the first adapter that has a parseable
// one, mirroring how Windows picks the NodeId source adapter.
func firstAdapterMAC(r *model.Report) ([]byte, bool) {
	for _, a := range r.Network.Adapters {
		if b, err := macBytes(a.MAC); err == nil {
			return b, true
		}
	}
	return nil, false
}

// duidLLT builds a 14-byte DUID-LLT: type (1) + hardware type (1 = Ethernet)
// + the timestamp as 4 big-endian bytes of seconds since 2000-01-01 00:00:00
// UTC (clamped at 0) + the 6-byte MAC. unixTS is a Unix timestamp.
func duidLLT(mac []byte, unixTS int64) []byte {
	const since2000 = int64(946684800) // 1970-01-01..2000-01-01 in seconds
	secs := unixTS - since2000
	if secs < 0 {
		secs = 0
	}
	out := make([]byte, 0, 14)
	out = append(out, 0x00, 0x01) // DUID type: DUID-LLT
	out = append(out, 0x00, 0x01) // hardware type: Ethernet
	out = binary.BigEndian.AppendUint32(out, uint32(secs))
	out = append(out, mac...)
	return out
}

// accountDomainSID returns a plausible machine SID (S-1-5-21-X-Y-Z) derived
// deterministically from the machine identity. The three relative IDs are
// 32-bit values like the ones Windows assigns at install time.
func accountDomainSID(r *model.Report) string {
	h := sha256.Sum256([]byte("accountsid:" + r.Identifiers.MachineGUID + "|" + r.Identifiers.ComputerSystemUUID))
	return fmt.Sprintf("S-1-5-21-%d-%d-%d",
		binary.BigEndian.Uint32(h[0:4]),
		binary.BigEndian.Uint32(h[4:8]),
		binary.BigEndian.Uint32(h[8:12]))
}
