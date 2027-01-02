package spoof

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func testReport() *model.Report {
	return &model.Report{
		Motherboard: model.Motherboard{Manufacturer: "Acme Corp", Model: "X990E", Version: "RGB16"},
		BIOS:        model.BIOS{Version: "L1.22", Date: "2024-03-15"},
		GPU:         model.GPU{DriverVersion: "32.0.101.5768"},
		Identifiers: model.Identifiers{
			MachineGUID:        "12345678-9abc-def0-1234-56789abcdef0",
			ComputerSystemUUID: "4c4c4544-0050-3712-8034-b6c04f445a31",
			ComputerSystemSKU:  "SKU_Non_Retail",
			InstallationDate:   "2024-03-15",
			WindowsProductID:   "00345-OEM-89927-00003",
		},
	}
}

func TestVanguardRegistryChangesDeterministic(t *testing.T) {
	a := VanguardRegistryChanges(testReport())
	b := VanguardRegistryChanges(testReport())
	if len(a) == 0 {
		t.Fatal("no changes generated")
	}
	if len(a) != len(b) {
		t.Fatalf("change count differs: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Key != b[i].Key || a[i].Type != b[i].Type || a[i].New != b[i].New {
			t.Fatalf("change %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestVanguardRegistryChangesTargets(t *testing.T) {
	changes := VanguardRegistryChanges(testReport())
	byKey := map[string]Change{}
	for _, c := range changes {
		if c.Target != "registry" {
			t.Fatalf("change %q has target %q, want registry", c.Key, c.Target)
		}
		byKey[c.Key] = c
	}
	for _, key := range []string{
		regProductID,
		regInstallDate,
		regRNGSeed,
		regSystemInfo + `\SystemManufacturer`,
		regSystemInfo + `\BIOSVersion`,
		regSystemInfo + `\BIOSReleaseDate`,
		regSystemInfo + `\SystemVersion`,
		regSystemInfo + `\ComputerHardwareId`,
		regSystemInfo + `\SystemSKU`,
		regSystemInfo + `\SystemFamily`,
		regBackupProductKey,
	} {
		if _, ok := byKey[key]; !ok {
			t.Fatalf("missing change for %s", key)
		}
	}
	if byKey[regSystemInfo+`\BIOSVersion`].New != "L1.22" {
		t.Errorf("BIOSVersion = %q, want L1.22", byKey[regSystemInfo+`\BIOSVersion`].New)
	}
	if byKey[regSystemInfo+`\SystemVersion`].New != "RGB16" {
		t.Errorf("SystemVersion = %q, want RGB16", byKey[regSystemInfo+`\SystemVersion`].New)
	}
	if byKey[regInstallDate].Type != "DWORD" {
		t.Errorf("InstallDate type = %q, want DWORD", byKey[regInstallDate].Type)
	}
	// OriginalInstallDate must be present and not later than InstallDate.
	orig, ok := byKey[regWinNTVersion+`\OriginalInstallDate`]
	if !ok {
		t.Fatalf("missing OriginalInstallDate")
	}
	if orig.Type != "DWORD" {
		t.Errorf("OriginalInstallDate type = %q, want DWORD", orig.Type)
	}
	if got, _ := strconv.ParseInt(orig.New, 10, 64); got > installDateUnix(testReport()) {
		t.Errorf("OriginalInstallDate %d after InstallDate", got)
	}
	if pg, ok := byKey[regWinNTVersion+`\ProductGuid`]; !ok || len(pg.New) != 38 || !strings.HasPrefix(pg.New, "{") {
		t.Errorf("ProductGuid = %+v", pg)
	}
	if byKey[regRNGSeed].Type != "BINARY" {
		t.Errorf("RNG seed type = %q, want BINARY", byKey[regRNGSeed].Type)
	}
	// The plaintext product-key copy must agree with the key the DPID blobs
	// encode — one source (GenerateProductKey), two destinations.
	if want := GenerateProductKey(testReport()); byKey[regBackupProductKey].New != want {
		t.Errorf("BackupProductKeyDefault = %q, want %q", byKey[regBackupProductKey].New, want)
	}
}

func TestVanguardProductIdHonorsProfileValue(t *testing.T) {
	r := testReport()
	got := productIDValue(r)
	if got != "00345-OEM-89927-00003" {
		t.Fatalf("profile ProductId with 3 dashes should win, got %q", got)
	}
	// A malformed value must fall back to the deterministic derivation.
	r.Identifiers.WindowsProductID = "garbage"
	d1 := productIDValue(r)
	r2 := testReport()
	r2.Identifiers.WindowsProductID = "garbage"
	if d2 := productIDValue(r2); d1 != d2 {
		t.Fatalf("fallback not deterministic: %q vs %q", d1, d2)
	}
	if strings.Count(d1, "-") != 3 {
		t.Fatalf("fallback %q does not have the classic four-group layout", d1)
	}
	for _, group := range strings.Split(d1, "-") {
		if len(group) == 0 {
			t.Fatalf("fallback %q has an empty group", d1)
		}
	}
}

func TestVanguardInstallDate(t *testing.T) {
	r := testReport()
	want := time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC).Unix()
	if got := installDateUnix(r); got != want {
		t.Fatalf("got %d, want %d", got, want)
	}
	// Missing date -> deterministic value inside the plausibility window.
	r.Identifiers.InstallationDate = ""
	got := installDateUnix(r)
	if got < 1609459200 || got >= 1609459200+4*365*24*60*60 {
		t.Fatalf("fallback %d outside 2021..2025 window", got)
	}
	if got != installDateUnix(testReportWithoutDate()) {
		t.Fatal("fallback not deterministic per machine")
	}
}

func testReportWithoutDate() *model.Report {
	r := testReport()
	r.Identifiers.InstallationDate = ""
	return r
}

func TestVanguardRNGSeed(t *testing.T) {
	seed := rngSeedHex(testReport())
	if len(seed) != 256 {
		t.Fatalf("seed hex length = %d, want 256 (128 bytes)", len(seed))
	}
	// Different machine identity -> different seed; same identity -> same seed.
	other := testReport()
	other.Identifiers.MachineGUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	if rngSeedHex(other) == seed {
		t.Fatal("different machines produced the same seed")
	}
	if rngSeedHex(testReport()) != seed {
		t.Fatal("same machine produced different seeds")
	}
}

func TestVanguardComputerHardwareID(t *testing.T) {
	r := testReport()
	if got := computerHardwareID(r); got != "Acme Corp, X990E" {
		t.Fatalf("got %q", got)
	}
	r.Motherboard.Manufacturer = ""
	if got := computerHardwareID(r); got != "X990E" {
		t.Fatalf("got %q", got)
	}
	r.Motherboard.Model = ""
	if got := computerHardwareID(r); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestVanguardSystemFamily(t *testing.T) {
	r := testReport()
	if got := systemFamily(r); got != "X990E" {
		t.Fatalf("got %q", got)
	}
	r.Motherboard.Model = ""
	if got := systemFamily(r); got != "Desktop" {
		t.Fatalf("got %q, want Desktop fallback", got)
	}
}
