package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// Registry targets fingerprinted by Riot Vanguard's kernel driver (and similar
// kernel-level anti-cheats) when the driver loads at boot. Unlike
// HKLM\HARDWARE (volatile — rebuilt from hardware at every boot), these keys
// live under SOFTWARE / CurrentControlSet, so writes here persist across
// reboots, which is exactly when Vanguard reads them.
const (
	regProductID    = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId`
	regInstallDate  = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate`
	regRNGSeed      = `HKLM\SOFTWARE\Microsoft\Cryptography\RNG\Seed`
	regSystemInfo   = `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation`
	regDisplayClass = `HKLM\SYSTEM\CurrentControlSet\Control\Class\` + classDisplayGUID + `\0`
	regIEProductID  = `HKLM\SOFTWARE\Microsoft\Internet Explorer\Registration\ProductId`
	// BackupProductKeyDefault is the Software Protection service's plaintext
	// copy of the product key; activation-era tools cross-check it against the
	// DPID blobs, so it must carry the same key the blobs encode.
	regBackupProductKey = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform\BackupProductKeyDefault`
)

// VanguardRegistryChanges returns the typed registry changes that target
// Vanguard's fingerprint points. This is pure logic shared by all backends
// and is unit-testable on any platform.
func VanguardRegistryChanges(r *model.Report) []Change {
	var changes []Change
	add := func(key, typ, val string) {
		if val == "" {
			return
		}
		changes = append(changes, Change{Target: "registry", Key: key, Type: typ, New: val})
	}

	// Windows product ID ("00345-OEM-89927-00003" style). Vanguard's setup
	// enumeration reads this alongside MachineGuid.
	add(regProductID, "SZ", productIDValue(r))

	// Installation date as a Unix timestamp DWORD; used for machine-age
	// plausibility checks.
	if ts := installDateUnix(r); ts > 0 {
		add(regInstallDate, "DWORD", strconv.FormatInt(ts, 10))
		// OriginalInstallDate is the FIRST install (<= InstallDate after a
		// reinstall); leave it 0–90 days earlier, deterministically.
		h := sha256.Sum256([]byte("originstall:" + r.Identifiers.MachineGUID))
		off := int64(binary.BigEndian.Uint32(h[0:4])) % (90 * 24 * 60 * 60)
		add(regWinNTVersion+`\OriginalInstallDate`, "DWORD", strconv.FormatInt(ts-off, 10))
	}

	// ProductGuid: braced GUID under CurrentVersion read by licensing and
	// fingerprint tools alongside ProductId.
	if r.Identifiers.MachineGUID != "" {
		add(regWinNTVersion+`\ProductGuid`, "SZ", "{"+strings.ToUpper(deterministicGUID("productguid:"+r.Identifiers.MachineGUID))+"}")
	}

	// 128-byte RNG seed. The kernel RNG is initialized from this value; a
	// stale/identical seed across "different" machines is a fingerprint.
	add(regRNGSeed, "BINARY", rngSeedHex(r))

	// SystemInformation — read through the SetupAPI by Vanguard and games.
	// This key is the PERSISTENT cache the volatile HKLM\HARDWARE\...\BIOS
	// values are rebuilt from at every boot, so the BIOS identity fields must
	// live here or they revert after a reboot.
	add(regSystemInfo+`\SystemManufacturer`, "SZ", r.Motherboard.Manufacturer)
	add(regSystemInfo+`\BIOSVersion`, "SZ", r.BIOS.Version)
	add(regSystemInfo+`\BIOSReleaseDate`, "SZ", r.BIOS.Date)
	add(regSystemInfo+`\SystemVersion`, "SZ", r.Motherboard.Version)
	if hwID := computerHardwareID(r); hwID != "" {
		add(regSystemInfo+`\ComputerHardwareId`, "SZ", hwID)
	}
	add(regSystemInfo+`\SystemSKU`, "SZ", r.Identifiers.ComputerSystemSKU)
	add(regSystemInfo+`\SystemFamily`, "SZ", systemFamily(r))

	// GPU driver version — cross-checked against the enumerated display
	// adapter (DriverDesc is covered by RegistryChanges).
	add(regDisplayClass+`\DriverVersion`, "SZ", r.GPU.DriverVersion)

	// IE Registration keeps its own ProductId/DigitalProductId copies that
	// activation-era tools cross-check; keep the string in sync (the binary
	// blobs are patched by the Windows backend, which can read them first).
	add(regIEProductID, "SZ", productIDValue(r))

	// Software Protection's plaintext product-key copy. Must equal the key the
	// DPID blobs encode (GenerateProductKey is the single source for both).
	add(regBackupProductKey, "SZ", GenerateProductKey(r))

	return changes
}

// productIDValue returns a plausible Windows ProductId. A profile-supplied
// value with the classic four-group layout wins; otherwise a deterministic ID
// is derived from the machine identity so repeated applies of the same
// profile produce the same value.
func productIDValue(r *model.Report) string {
	if pid := r.Identifiers.WindowsProductID; strings.Count(pid, "-") >= 3 {
		return pid
	}
	h := sha256.Sum256([]byte("productid:" + r.Identifiers.MachineGUID + "|" + r.Identifiers.ComputerSystemUUID))
	return fmt.Sprintf("%05d-OEM-%05d-%05d",
		binary.BigEndian.Uint32(h[0:4])%100000,
		binary.BigEndian.Uint32(h[4:8])%100000,
		binary.BigEndian.Uint32(h[8:12])%100000)
}

// installDateUnix converts the report's installation date ("2024-03-15") to a
// Unix timestamp. Falls back to a deterministic timestamp derived from the
// machine identity when the date is missing or unparseable.
func installDateUnix(r *model.Report) int64 {
	if d := r.Identifiers.InstallationDate; d != "" {
		for _, layout := range []string{"2006-01-02", "01/02/2006", "2006.01.02"} {
			if t, err := time.ParseInLocation(layout, d, time.UTC); err == nil {
				return t.Unix()
			}
		}
	}
	h := sha256.Sum256([]byte("installdate:" + r.Identifiers.MachineGUID))
	// Deterministic window: 2021-01-01 .. 2025-01-01.
	const base = int64(1609459200) // 2021-01-01T00:00:00Z
	const span = int64(4 * 365 * 24 * 60 * 60)
	return base + int64(binary.BigEndian.Uint32(h[0:4]))%span
}

// rngSeedHex returns 128 bytes (256 hex chars) of deterministic
// pseudorandom data for the Cryptography\RNG\Seed value, expanded from a
// SHA-256 hash chain seeded with the machine identity.
func rngSeedHex(r *model.Report) string {
	seed := []byte("rngseed:" + r.Identifiers.MachineGUID + "|" + r.Identifiers.ComputerSystemUUID)
	out := make([]byte, 0, 128)
	for len(out) < 128 {
		h := sha256.Sum256(seed)
		out = append(out, h[:]...)
		seed = h[:]
	}
	return hex.EncodeToString(out[:128])
}

// computerHardwareID formats the "Manufacturer, Product" string that the
// SetupAPI reports for the computer system.
func computerHardwareID(r *model.Report) string {
	mfr := strings.TrimSpace(r.Motherboard.Manufacturer)
	model := strings.TrimSpace(r.Motherboard.Model)
	if mfr == "" && model == "" {
		return ""
	}
	if mfr == "" {
		return model
	}
	if model == "" {
		return mfr
	}
	return mfr + ", " + model
}

// systemFamily returns a plausible SystemFamily for the report's hardware.
func systemFamily(r *model.Report) string {
	if r.Motherboard.Model != "" {
		return r.Motherboard.Model
	}
	return "Desktop"
}
