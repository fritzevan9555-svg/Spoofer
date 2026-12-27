package spoof

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func fingerprintReport() *model.Report {
	return &model.Report{
		Network: model.Network{
			Adapters: []model.Adapter{
				{
					Name: "Intel(R) Wi-Fi 6E AX210 160MHz",
					GUID: "{2EBE1DDE-5555-4ABE-9E4A-9C5DB36541AB}",
					MAC:  "AA-BB-CC-DD-EE-FF",
				},
				{
					Name: "Realtek Gaming 2.5GbE Family Controller",
					GUID: "{2850B04F-4BEA-4C80-B13B-5E329F86F36D}",
					MAC:  "11-22-33-44-55-66",
				},
			},
		},
		Identifiers: model.Identifiers{
			MachineGUID:        "0dd2c9c6-3e5f-4a67-9b18-1f0b6a3c4d5e",
			ComputerName:       "DESKTOP-SPOOFED",
			ComputerSystemUUID: "4C4C4544-0043-3310-8046-B8C04F4C454C",
		},
	}
}

func TestDeterministicGUID(t *testing.T) {
	g := deterministicGUID("test-seed")
	if len(g) != 36 {
		t.Fatalf("GUID %q has length %d, want 36", g, len(g))
	}
	if !isValidGUID(g) {
		t.Fatalf("GUID %q failed validation", g)
	}
	if g[14] != '4' {
		t.Errorf("GUID %q version nibble = %c, want '4'", g, g[14])
	}
	if v := g[19]; v != '8' && v != '9' && v != 'a' && v != 'b' {
		t.Errorf("GUID %q variant nibble = %c, want 8/9/a/b", g, v)
	}
	if g2 := deterministicGUID("test-seed"); g != g2 {
		t.Errorf("GUID not deterministic: %q vs %q", g, g2)
	}
	if g2 := deterministicGUID("other-seed"); g == g2 {
		t.Errorf("different seeds produced the same GUID %q", g)
	}
}

func TestIsValidGUID(t *testing.T) {
	valid := []string{
		"{2EBE1DDE-5555-4ABE-9E4A-9C5DB36541AB}",
		"2ebe1dde-5555-4abe-9e4a-9c5db36541ab",
		"2EBE1DDE-5555-4ABE-9E4A-9C5DB36541AB",
	}
	for _, s := range valid {
		if !isValidGUID(s) {
			t.Errorf("isValidGUID(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"",
		"{2EBE1DDE-5555-4ABE-9E4A-9C5DB36541}",   // one char short inside braces
		"{2EBE1DDE5-555-4ABE-9E4A-9C5DB36541AB}", // dashes in wrong places
		"{2EBE1DDE-5555-4ABE-9E4A-9C5DB36541ZZ}", // non-hex
		"2EBE1DDE-5555-4ABE-9E4A-9C5DB36541AB}",  // trailing } without leading {
		"zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",   // 36 chars, no hex digits
		"2ebe1dde55554abe9e4a9c5db36541ababcd",   // 36 hex chars, no dashes at all
		"{}",                                     // empty inside braces
	}
	for _, s := range invalid {
		if isValidGUID(s) {
			t.Errorf("isValidGUID(%q) = true, want false", s)
		}
	}
}

func TestMacBytes(t *testing.T) {
	b, err := macBytes("AA-BB-CC-DD-EE-FF")
	if err != nil || len(b) != 6 || b[0] != 0xAA || b[5] != 0xFF {
		t.Fatalf("macBytes(dashes) = %x, %v", b, err)
	}
	b, err = macBytes("aa:bb:cc:dd:ee:ff")
	if err != nil || len(b) != 6 || b[0] != 0xAA || b[5] != 0xFF {
		t.Fatalf("macBytes(colons, lowercase) = %x, %v", b, err)
	}
	for _, bad := range []string{"", "AA-BB", "AA-BB-CC-DD-EE-FF-GG", "zzzzzzzzzzzz"} {
		if _, err := macBytes(bad); err == nil {
			t.Errorf("macBytes(%q) = nil error, want error", bad)
		}
	}
}

func TestDuidLLT(t *testing.T) {
	mac := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	d := duidLLT(mac, 1700000000) // 2023-11-14T22:13:20Z
	if len(d) != 14 {
		t.Fatalf("DUID length = %d, want 14", len(d))
	}
	if d[0] != 0x00 || d[1] != 0x01 || d[2] != 0x00 || d[3] != 0x01 {
		t.Errorf("DUID header = %02x %02x %02x %02x, want 00 01 00 01", d[0], d[1], d[2], d[3])
	}
	// Seconds since 2000-01-01, big-endian.
	wantSecs := uint32(1700000000 - 946684800)
	gotSecs := uint32(d[4])<<24 | uint32(d[5])<<16 | uint32(d[6])<<8 | uint32(d[7])
	if gotSecs != wantSecs {
		t.Errorf("DUID time = %d, want %d", gotSecs, wantSecs)
	}
	if hex.EncodeToString(d[8:]) != "aabbccddeeff" {
		t.Errorf("DUID MAC = %x, want aabbccddeeff", d[8:])
	}
	// Pre-2000 timestamps clamp to zero instead of wrapping.
	d2 := duidLLT(mac, 0)
	for i := 4; i < 8; i++ {
		if d2[i] != 0 {
			t.Errorf("clamped DUID time byte %d = %02x, want 00", i, d2[i])
		}
	}
}

func TestFingerprintRegistryChanges(t *testing.T) {
	r := fingerprintReport()
	changes := FingerprintRegistryChanges(r)
	byKey := map[string]Change{}
	for _, c := range changes {
		byKey[c.Key] = c
	}

	want := []struct {
		key string
		typ string
		val string
	}{
		{regTcpipParams + `\Hostname`, "SZ", "DESKTOP-SPOOFED"},
		{regTcpipParams + `\NV Hostname`, "SZ", "DESKTOP-SPOOFED"},
		{regTcpipParams + `\NodeId`, "BINARY", "aabbccddeeff"},
		{regTcpip6Params + `\Duid`, "BINARY", ""}, // value checked separately
		{regSQMMachineID, "SZ", ""},               // format checked separately
		{regWuKey + `\PingId`, "SZ", ""},
		{regWuKey + `\AccountDomainSid`, "SZ", ""},
		{regHwProfile + `\HwProfileGuid`, "SZ", ""},
		{regTcpipIfaces + `\{2EBE1DDE-5555-4ABE-9E4A-9C5DB36541AB}\NodeId`, "BINARY", "aabbccddeeff"},
		{regTcpipIfaces + `\{2850B04F-4BEA-4C80-B13B-5E329F86F36D}\NodeId`, "BINARY", "112233445566"},
		{regNetworkClass + `\{2EBE1DDE-5555-4ABE-9E4A-9C5DB36541AB}\Connection\Name`, "SZ", "Intel(R) Wi-Fi 6E AX210 160MHz"},
		{regNetworkClass + `\{2850B04F-4BEA-4C80-B13B-5E329F86F36D}\Connection\Name`, "SZ", "Realtek Gaming 2.5GbE Family Controller"},
	}
	for _, w := range want {
		c, ok := byKey[w.key]
		if !ok {
			t.Errorf("missing change for %s", w.key)
			continue
		}
		if c.Target != "registry" {
			t.Errorf("%s: target = %q, want registry", w.key, c.Target)
		}
		if c.Type != w.typ {
			t.Errorf("%s: type = %q, want %q", w.key, c.Type, w.typ)
		}
		if w.val != "" && c.New != w.val {
			t.Errorf("%s: value = %q, want %q", w.key, c.New, w.val)
		}
	}

	// DUID must start with the DUID-LLT/Ethernet header.
	if d := byKey[regTcpip6Params+`\Duid`].New; !strings.HasPrefix(strings.ToLower(d), "00010001") {
		t.Errorf("Duid = %q, want prefix 00010001", d)
	}
	// SQM / HwProfile GUIDs must be braced; PingId unbraced; all uppercase.
	for _, key := range []string{regSQMMachineID, regHwProfile + `\HwProfileGuid`} {
		v := byKey[key].New
		if !strings.HasPrefix(v, "{") || !strings.HasSuffix(v, "}") {
			t.Errorf("%s = %q, want braced GUID", key, v)
		}
		if v != strings.ToUpper(v) {
			t.Errorf("%s = %q, want uppercase", key, v)
		}
		if !isValidGUID(strings.TrimPrefix(strings.TrimSuffix(v, "}"), "{")) {
			t.Errorf("%s = %q, not a valid GUID", key, v)
		}
	}
	if v := byKey[regWuKey+`\PingId`].New; strings.HasPrefix(v, "{") {
		t.Errorf("PingId = %q, want unbraced GUID", v)
	}
	if v := byKey[regWuKey+`\AccountDomainSid`].New; !strings.HasPrefix(v, "S-1-5-21-") {
		t.Errorf("AccountDomainSid = %q, want S-1-5-21-... prefix", v)
	}

	// Deterministic: same report -> identical changes.
	again := FingerprintRegistryChanges(r)
	if len(again) != len(changes) {
		t.Fatalf("change count differs between runs: %d vs %d", len(changes), len(again))
	}
	for i := range changes {
		if again[i] != changes[i] {
			t.Errorf("change %d not deterministic: %+v vs %+v", i, changes[i], again[i])
		}
	}

	// A different machine identity must produce different derived values.
	r2 := fingerprintReport()
	r2.Identifiers.MachineGUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	for _, c := range FingerprintRegistryChanges(r2) {
		if orig, ok := byKey[c.Key]; ok && (c.Key == regSQMMachineID || c.Key == regWuKey+`\PingId` || c.Key == regHwProfile+`\HwProfileGuid` || c.Key == regWuKey+`\AccountDomainSid`) {
			if c.New == orig.New {
				t.Errorf("%s did not change with machine identity: %q", c.Key, c.New)
			}
		}
	}
}

func TestFingerprintRegistryChangesEmpty(t *testing.T) {
	// An empty report must produce no changes and no panics.
	if changes := FingerprintRegistryChanges(&model.Report{}); len(changes) != 0 {
		t.Errorf("empty report produced %d changes: %+v", len(changes), changes)
	}
	// An adapter without a GUID or MAC contributes nothing per-adapter.
	r := &model.Report{
		Network:     model.Network{Adapters: []model.Adapter{{Name: "NoGUID"}}},
		Identifiers: model.Identifiers{ComputerName: "PC"},
	}
	changes := FingerprintRegistryChanges(r)
	if len(changes) != 2 { // Hostname + NV Hostname only
		t.Errorf("changes = %+v, want only Hostname and NV Hostname", changes)
	}
}

func TestMergeNetworkCarriesGUIDs(t *testing.T) {
	real := model.Network{Adapters: []model.Adapter{
		{Name: "Real NIC", GUID: "{11111111-1111-1111-1111-111111111111}", MAC: "01-02-03-04-05-06"},
		{Name: "Real WiFi", GUID: "{22222222-2222-2222-2222-222222222222}", MAC: "0A-0B-0C-0D-0E-0F"},
	}}
	profile := model.Network{Adapters: []model.Adapter{
		{Name: "Fake NIC", MAC: "AA-BB-CC-DD-EE-FF"}, // no GUID
	}}
	out := mergeNetwork(real, profile)
	if len(out.Adapters) != 1 {
		t.Fatalf("adapter count = %d, want 1", len(out.Adapters))
	}
	if out.Adapters[0].GUID != "{11111111-1111-1111-1111-111111111111}" {
		t.Errorf("GUID carry-over failed: %q", out.Adapters[0].GUID)
	}
	if out.Adapters[0].Name != "Fake NIC" || out.Adapters[0].MAC != "AA-BB-CC-DD-EE-FF" {
		t.Errorf("profile values not applied: %+v", out.Adapters[0])
	}
	// The caller's profile slice must not be mutated.
	if profile.Adapters[0].GUID != "" {
		t.Errorf("mergeNetwork mutated the profile: %+v", profile.Adapters[0])
	}
	// Profile adapters that already have a GUID keep it.
	profile2 := model.Network{Adapters: []model.Adapter{
		{Name: "X", GUID: "{33333333-3333-3333-3333-333333333333}"},
	}}
	out2 := mergeNetwork(real, profile2)
	if out2.Adapters[0].GUID != "{33333333-3333-3333-3333-333333333333}" {
		t.Errorf("existing GUID overwritten: %q", out2.Adapters[0].GUID)
	}
}
