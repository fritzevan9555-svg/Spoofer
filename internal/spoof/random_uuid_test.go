package spoof

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"github.com/fritzevan9555-svg/msfirmware/internal/smbios"
)

// uuidV1DCE is the canonical shape a strict observer expects from firmware:
// lowercase 8-4-4-4-12, version nibble 1, DCE variant (10xx) clock_seq.
var uuidV1DCE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRandomSystemUUIDShape(t *testing.T) {
	for seed := int64(1); seed <= 200; seed++ {
		u := randSystemUUID(newRNG(seed), "03/15/2024", "")
		if !uuidV1DCE.MatchString(u) {
			t.Fatalf("seed %d: uuid %q is not a lowercase v1/DCE 8-4-4-4-12 string", seed, u)
		}
	}
}

func TestRandomSystemUUIDDeterministic(t *testing.T) {
	a := randSystemUUID(newRNG(99), "01/02/2023", "DC-53-60-A1-B2-C3")
	b := randSystemUUID(newRNG(99), "01/02/2023", "DC-53-60-A1-B2-C3")
	if a != b {
		t.Fatalf("same seed produced different uuids: %q vs %q", a, b)
	}
}

func TestRandomSystemUUIDNodeFromBurnedInMAC(t *testing.T) {
	// 0xDC has the I/G and U/L bits clear: universally administered unicast,
	// exactly the burned-in form firmware copies into the UUID node.
	u := randSystemUUID(newRNG(7), "01/02/2023", "DC-53-60-A1-B2-C3")
	if got := u[24:]; got != "dc5360a1b2c3" {
		t.Fatalf("node half = %q, want dc5360a1b2c3 (the burned-in MAC bytes)", got)
	}
}

func TestRandomSystemUUIDNodeSkipsLocallyAdministered(t *testing.T) {
	// 0x02 has the U/L bit set (locally administered override): firmware would
	// not stamp this into a UUID node, so the generator must fall back to a
	// synthetic universal/unicast node.
	u := randSystemUUID(newRNG(7), "01/02/2023", "02-53-60-A1-B2-C3")
	node := u[24:]
	if node == "025360a1b2c3" {
		t.Fatalf("node half copied a locally-administered MAC: %q", node)
	}
	first, err := strconv.ParseUint(node[:2], 16, 8)
	if err != nil {
		t.Fatalf("bad node hex %q: %v", node[:2], err)
	}
	if first&0x03 != 0 {
		t.Fatalf("synthetic node first byte 0x%02x is not universal/unicast", first)
	}
}

func TestRandomSystemUUIDTimestampBeforeBIOSDate(t *testing.T) {
	biosDate := "06/30/2025"
	biosDay, err := time.Parse("01/02/2006", biosDate)
	if err != nil {
		t.Fatal(err)
	}
	for seed := int64(1); seed <= 50; seed++ {
		u := randSystemUUID(newRNG(seed), biosDate, "")
		ticks := uuidTicks(t, u)
		stamped := time.Unix(0, (ticks-uuidEpochOffset)*100).UTC()
		// The stamp must land on or before the day before the BIOS release.
		if !stamped.Before(biosDay) {
			t.Fatalf("seed %d: uuid stamped %s, at/after BIOS date %s", seed, stamped.Format(time.RFC3339), biosDate)
		}
		// ...and never absurdly old.
		if stamped.Before(biosDay.AddDate(-9, 0, 0)) {
			t.Fatalf("seed %d: uuid stamped %s, implausibly far before BIOS date %s", seed, stamped.Format(time.RFC3339), biosDate)
		}
	}
}

func TestRandomSystemUUIDBadDateFallsBack(t *testing.T) {
	// An unparseable BIOS date must not wedge generation; the fallback window
	// still produces a valid v1/DCE uuid.
	u := randSystemUUID(newRNG(5), "not-a-date", "")
	if !uuidV1DCE.MatchString(u) {
		t.Fatalf("uuid %q invalid with fallback date", u)
	}
}

func TestRandomSystemUUIDSurvivesSMBIOSRoundTrip(t *testing.T) {
	// The driver path parses the model string into the 16-byte SMBIOS
	// representation and back; the canonical lowercase form must survive it
	// byte-identically so WMI and the profile agree after a reboot.
	u := randSystemUUID(newRNG(11), "01/02/2023", "")
	raw, err := smbios.ParseUUID(u)
	if err != nil {
		t.Fatalf("ParseUUID(%q): %v", u, err)
	}
	if got := smbios.FormatUUID(raw); got != u {
		t.Fatalf("round-trip mismatch: %q -> %q", u, got)
	}
}

func TestPrimaryNodeMACPrefersBurnedIn(t *testing.T) {
	adapters := []model.Adapter{
		{Name: "override", MAC: "02-11-22-33-44-55", PermanentMAC: "02-11-22-33-44-55"}, // local: skip
		{Name: "wifi", MAC: "A4-4E-31-00-11-22", PermanentMAC: "A4-4E-31-00-11-22"},     // universal: pick
	}
	if got := primaryNodeMAC(adapters); got != "A4-4E-31-00-11-22" {
		t.Fatalf("primaryNodeMAC = %q, want the universal PermanentMAC", got)
	}
	// PermanentMAC wins over the current (possibly overridden) MAC.
	adapters = []model.Adapter{
		{Name: "lan", MAC: "02-AA-AA-AA-AA-AA", PermanentMAC: "DC-53-60-B0-B0-B0"},
	}
	if got := primaryNodeMAC(adapters); got != "DC-53-60-B0-B0-B0" {
		t.Fatalf("primaryNodeMAC = %q, want the burned-in PermanentMAC", got)
	}
	if got := primaryNodeMAC(nil); got != "" {
		t.Fatalf("primaryNodeMAC(nil) = %q, want empty", got)
	}
}

func TestRandomProfileUUIDNodeMatchesPrimaryAdapter(t *testing.T) {
	styles := []string{"gaming", "workstation", "budget", "server", "laptop", "home-lab"}
	for _, style := range styles {
		p, err := RandomProfile(RandomOptions{Seed: 4242, Style: style})
		if err != nil {
			t.Fatalf("style %s: %v", style, err)
		}
		u := p.Identifiers.ComputerSystemUUID
		if !uuidV1DCE.MatchString(u) {
			t.Fatalf("style %s: profile uuid %q is not v1/DCE", style, u)
		}
		// Independently recompute the expected node: first adapter with a
		// universal/unicast MAC (permanent preferred), per firmware behavior.
		// The node is the full 6-byte MAC packed big-endian (12 hex chars).
		want := ""
		for _, a := range p.Network.Adapters {
			for _, mac := range []string{a.PermanentMAC, a.MAC} {
				hexStr := strings.ReplaceAll(strings.ToUpper(mac), "-", "")
				if len(hexStr) != 12 {
					continue
				}
				b0, err := strconv.ParseUint(hexStr[:2], 16, 8)
				if err == nil && b0&0x03 == 0 {
					want = strings.ToLower(hexStr)
					break
				}
			}
			if want != "" {
				break
			}
		}
		if want != "" && u[24:] != want {
			t.Fatalf("style %s: uuid node %q != primary adapter MAC tail %q", style, u[24:], want)
		}
	}
}

// machineGUIDShape is the canonical 8-4-4-4-12 lowercase form every real
// HKLM\...\Cryptography\MachineGuid value uses.
var machineGUIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func TestRandomMachineGUIDShape(t *testing.T) {
	for seed := int64(1); seed <= 100; seed++ {
		g := randMachineGUID(newRNG(seed))
		if !machineGUIDShape.MatchString(g) {
			t.Fatalf("seed %d: machine guid %q is not a lowercase dashed GUID", seed, g)
		}
	}
	a := randMachineGUID(newRNG(5))
	b := randMachineGUID(newRNG(5))
	if a != b {
		t.Fatalf("same seed produced different guids: %q vs %q", a, b)
	}
}

var windowsProductIDShape = regexp.MustCompile(`^[0-9]{5}-OEM-[0-9]{5}-[0-9]{5}$`)

func TestRandomWindowsProductIDShape(t *testing.T) {
	for seed := int64(1); seed <= 100; seed++ {
		pid := randWindowsProductID(newRNG(seed))
		if !windowsProductIDShape.MatchString(pid) {
			t.Fatalf("seed %d: product id %q is not NNNNN-OEM-NNNNN-NNNNN", seed, pid)
		}
		// productIDValue only honors profile IDs with >= 3 dashes; the DPID
		// blob embeds strings up to 23 chars.
		if strings.Count(pid, "-") != 3 || len(pid) > 23 {
			t.Fatalf("product id %q would not survive productIDValue/DPID", pid)
		}
	}
}

func TestRandomProfileProductIDMatchesSKU(t *testing.T) {
	// WMI IdentifyingNumber feeds both fields on read-back, so the profile
	// must keep them equal or the report disagrees with a post-reboot scan.
	p, err := RandomProfile(RandomOptions{Seed: 777, Style: "gaming"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Identifiers.ProductID != p.Identifiers.ComputerSystemSKU {
		t.Fatalf("ProductID %q != SKU %q", p.Identifiers.ProductID, p.Identifiers.ComputerSystemSKU)
	}
}

func TestRandomProfileProductIDFlowsThroughProductIDValue(t *testing.T) {
	// The registry ProductId, the IE Registration copy, and the DPID-embedded
	// string must all equal the profile's WindowsProductID — not a divergent
	// hash-derived fallback.
	p, err := RandomProfile(RandomOptions{Seed: 778, Style: "workstation"})
	if err != nil {
		t.Fatal(err)
	}
	r := &model.Report{Identifiers: *p.Identifiers}
	if got := productIDValue(r); got != p.Identifiers.WindowsProductID {
		t.Fatalf("productIDValue = %q, want profile value %q", got, p.Identifiers.WindowsProductID)
	}
}

func TestRandomProfileBoardUUIDIsV1DCE(t *testing.T) {
	p, err := RandomProfile(RandomOptions{Seed: 779, Style: "server"})
	if err != nil {
		t.Fatal(err)
	}
	u := p.Motherboard.UUID
	if !uuidV1DCE.MatchString(u) {
		t.Fatalf("board uuid %q is not a lowercase v1/DCE string", u)
	}
	// The board cannot ship with a UUID newer than its own BIOS.
	biosDay, err := time.Parse("01/02/2006", p.BIOS.Date)
	if err != nil {
		t.Fatal(err)
	}
	stamped := time.Unix(0, (uuidTicks(t, u)-uuidEpochOffset)*100).UTC()
	if !stamped.Before(biosDay) {
		t.Fatalf("board uuid stamped %s, at/after BIOS date %s", stamped.Format(time.RFC3339), p.BIOS.Date)
	}
}

func TestRandomIdentifiersNoDriftFieldPolicy(t *testing.T) {
	// A field is populated only when apply writes it somewhere a rescan reads
	// back, or when detect derives it the same way. Fabricated values for
	// anything else make the saved report and a post-reboot rescan disagree —
	// the diff itself is the tampering proof.
	bios := &model.BIOS{Serial: "SP-FAKE-0001", Date: "06/30/2025"}
	ids := randomIdentifiers(newRNG(4242), "TEST-PC", bios, nil)
	if ids.BIOSLicense != bios.Serial {
		t.Fatalf("BIOSLicense %q != BIOS serial %q: detect derives it from Win32_BIOS.SerialNumber", ids.BIOSLicense, bios.Serial)
	}
	if ids.ProductID != ids.ComputerSystemSKU {
		t.Fatalf("ProductID %q != SKU %q", ids.ProductID, ids.ComputerSystemSKU)
	}
	for _, f := range []struct {
		name, val string
	}{
		{"OSBuild", ids.OSBuild},
		{"BootFrom", ids.BootFrom},
		{"WindowsProductID2", ids.WindowsProductID2},
		{"Domain", ids.Domain},
		{"Workgroup", ids.Workgroup},
		{"PrimaryDNS", ids.PrimaryDNS},
	} {
		if f.val != "" {
			t.Errorf("%s = %q, want empty: a fresh rescan cannot reproduce it", f.name, f.val)
		}
	}
	if ids.MachineGUID == "" || ids.ComputerSystemUUID == "" || ids.WindowsProductID == "" {
		t.Error("identity fields the profile owns must stay populated")
	}
}

// uuidTicks decodes the 60-bit timestamp out of a canonical v1 uuid string.
func uuidTicks(t *testing.T, u string) int64 {
	t.Helper()
	parts := strings.Split(u, "-")
	if len(parts) != 5 {
		t.Fatalf("uuid %q is not 8-4-4-4-12", u)
	}
	low, _ := strconv.ParseUint(parts[0], 16, 32)
	mid, _ := strconv.ParseUint(parts[1], 16, 16)
	hi, _ := strconv.ParseUint(parts[2], 16, 16)
	return int64(low) | int64(mid)<<32 | int64(hi&0x0FFF)<<48
}
