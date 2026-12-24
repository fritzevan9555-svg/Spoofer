package spoof

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestPlanNetworkListSpoofDeterministic(t *testing.T) {
	profs := []NetProfileInput{
		{GUID: "{aaa}", Description: "RealHomeNet", Category: 0},
		{GUID: "{bbb}", Description: "OfficeWiFi", Category: 1},
	}
	sigs := []NetSigInput{
		{GUID: "{aaa}", FirstNetwork: "RealHomeNet"},
		{GUID: "{bbb}", FirstNetwork: "OfficeWiFi", Managed: true},
	}
	now := timeNowUnix
	timeNowUnix = func() int64 { return 1750000000 }
	defer func() { timeNowUnix = now }()

	a := planNetworkListSpoof(profs, sigs, "guid-seed", 1600000000)
	b := planNetworkListSpoof(profs, sigs, "guid-seed", 1600000000)
	if len(a) != 2 {
		t.Fatalf("len = %d, want 2", len(a))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("record %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestPlanNetworkListSpoofSSIDIsPlausibleAndUnique(t *testing.T) {
	real := []string{"MyRealNetwork", " FritzBox 7590 ", "CorpGuest_5G"}
	profs := make([]NetProfileInput, 0, len(real))
	for i, r := range real {
		profs = append(profs, NetProfileInput{GUID: "{g" + string(rune('0'+i)) + "}", Description: r})
	}
	now := timeNowUnix
	timeNowUnix = func() int64 { return 1750000000 }
	defer func() { timeNowUnix = now }()

	recs := planNetworkListSpoof(profs, nil, "seed", 1600000000)
	if len(recs) != len(profs) {
		t.Fatalf("len = %d, want %d", len(recs), len(profs))
	}
	seen := map[string]bool{}
	for _, rec := range recs {
		if rec.SSID == "" {
			t.Fatal("empty spoofed SSID")
		}
		for _, r := range real {
			if rec.SSID == r {
				t.Errorf("spoofed SSID kept the real one: %q", r)
			}
		}
		if seen[rec.SSID] {
			t.Errorf("duplicate spoofed SSID %q", rec.SSID)
		}
		seen[rec.SSID] = true
		// Plausibility: non-empty, sane length, no control chars.
		if len(rec.SSID) < 3 || len(rec.SSID) > 32 {
			t.Errorf("SSID %q has implausible length %d", rec.SSID, len(rec.SSID))
		}
	}
}

func TestPlanNetworkListSpoofSignaturesJoinByRealSSID(t *testing.T) {
	profs := []NetProfileInput{
		{GUID: "{aaa}", Description: "RealHomeNet"},
	}
	sigs := []NetSigInput{
		{GUID: "{sig1}", FirstNetwork: "RealHomeNet"},
	}
	now := timeNowUnix
	timeNowUnix = func() int64 { return 1750000000 }
	defer func() { timeNowUnix = now }()

	recs := planNetworkListSpoof(profs, sigs, "seed", 1600000000)
	if len(recs) != 1 {
		t.Fatalf("len = %d, want 1 (signature must join its profile)", len(recs))
	}
	rec := recs[0]
	if rec.ProfilePath == "" || rec.SigPath == "" {
		t.Fatalf("record must carry both profile and sig paths: %+v", rec)
	}
	if !strings.Contains(rec.SigPath, `\Signatures\Unmanaged\{sig1}`) {
		t.Errorf("SigPath = %q, want Unmanaged/{sig1}", rec.SigPath)
	}
	if rec.SetIDHex == "" || rec.NetworkIDHex == "" {
		t.Errorf("joined record missing signature blobs: %+v", rec)
	}
}

func TestPlanNetworkListSpoofOrphanSignatureSpoofedStandalone(t *testing.T) {
	profs := []NetProfileInput{
		{GUID: "{aaa}", Description: "RealHomeNet"},
	}
	sigs := []NetSigInput{
		{GUID: "{orphan}", FirstNetwork: "GhostNet"},
	}
	now := timeNowUnix
	timeNowUnix = func() int64 { return 1750000000 }
	defer func() { timeNowUnix = now }()

	recs := planNetworkListSpoof(profs, sigs, "seed", 1600000000)
	if len(recs) != 2 {
		t.Fatalf("len = %d, want 2", len(recs))
	}
	var orphan *NetListRecord
	for i := range recs {
		if strings.Contains(recs[i].SigPath, "{orphan}") {
			orphan = &recs[i]
		}
	}
	if orphan == nil {
		t.Fatal("orphan signature record not produced")
	}
	if orphan.SSID == "GhostNet" {
		t.Error("orphan kept its real SSID")
	}
	if orphan.SetIDHex == "" || orphan.NetworkIDHex == "" {
		t.Error("orphan record missing signature blobs")
	}
}

func TestPlanNetworkListSpoofTimestampsPlausible(t *testing.T) {
	const install, now = int64(1600000000), int64(1750000000)
	timeNowUnix = func() int64 { return now }
	defer func() { timeNowUnix = func() int64 { return now } }()

	profs := []NetProfileInput{
		{GUID: "{a}", Description: "Net1"},
		{GUID: "{b}", Description: "Net2"},
		{GUID: "{c}", Description: "Net3"},
	}
	recs := planNetworkListSpoof(profs, nil, "seed", install)
	for _, rec := range recs {
		if rec.CreatedUnix < install || rec.CreatedUnix > now {
			t.Errorf("created %d outside [%d, %d]", rec.CreatedUnix, install, now)
		}
		if rec.LastConnUnix < rec.CreatedUnix || rec.LastConnUnix > now {
			t.Errorf("last %d outside [created %d, now %d]", rec.LastConnUnix, rec.CreatedUnix, now)
		}
	}
}

func TestPlanNetworkListSpoofBadInstallDateFallsBack(t *testing.T) {
	now := timeNowUnix
	timeNowUnix = func() int64 { return 1750000000 }
	defer func() { timeNowUnix = now }()

	profs := []NetProfileInput{{GUID: "{a}", Description: "Net"}}
	recs := planNetworkListSpoof(profs, nil, "seed", 1750000001) // install in the future
	if len(recs) != 1 {
		t.Fatalf("len = %d, want 1", len(recs))
	}
	if recs[0].CreatedUnix <= 0 || recs[0].CreatedUnix > 1750000000 {
		t.Errorf("created %d not in fallback window", recs[0].CreatedUnix)
	}
}

func TestNetworkListChangesTargets(t *testing.T) {
	rec := NetListRecord{
		ProfilePath:  networkListRoot + `\Profiles\{aaa}`,
		SigPath:      networkListRoot + `\Signatures\Unmanaged\{aaa}`,
		SSID:         "StormNet42",
		CreatedUnix:  1650000000,
		LastConnUnix: 1749000000,
		SetIDHex:     strings.Repeat("ab", 16),
		NetworkIDHex: strings.Repeat("cd", 16),
	}
	got := map[string]Change{}
	for _, c := range networkListChanges(rec) {
		if _, dup := got[c.Key]; dup {
			t.Errorf("duplicate change for %s", c.Key)
		}
		got[c.Key] = c
	}
	want := []string{
		rec.ProfilePath + `\Description`,
		rec.ProfilePath + `\ProfileName`,
		rec.ProfilePath + `\DateCreated`,
		rec.ProfilePath + `\DateLastConnected`,
		rec.SigPath + `\FirstNetwork`,
		rec.SigPath + `\SetId`,
		rec.SigPath + `\NetworkId`,
	}
	for _, key := range want {
		c, ok := got[key]
		if !ok {
			t.Fatalf("missing change for %s", key)
		}
		if c.Target != "registry" {
			t.Errorf("%s: target = %q", key, c.Target)
		}
	}
	if got[rec.ProfilePath+`\Description`].New != "StormNet42" {
		t.Errorf("Description = %q", got[rec.ProfilePath+`\Description`].New)
	}
	if got[rec.SigPath+`\FirstNetwork`].New != "StormNet42" {
		t.Errorf("FirstNetwork = %q", got[rec.SigPath+`\FirstNetwork`].New)
	}
	if got[rec.ProfilePath+`\DateCreated`].Type != "BINARY" {
		t.Errorf("DateCreated type = %q, want BINARY", got[rec.ProfilePath+`\DateCreated`].Type)
	}
	if unix := filetimeToUnix(mustHex(t, got[rec.ProfilePath+`\DateCreated`].New)); unix != 1650000000 {
		t.Errorf("DateCreated decodes to %d, want 1650000000", unix)
	}
}

func TestNetworkListChangesSigOnlyRecord(t *testing.T) {
	rec := NetListRecord{
		SigPath:      networkListRoot + `\Signatures\Managed\{m}`,
		SSID:         "PeakWiFi",
		SetIDHex:     strings.Repeat("11", 16),
		NetworkIDHex: strings.Repeat("22", 16),
	}
	got := networkListChanges(rec)
	for _, c := range got {
		if strings.Contains(c.Key, `\Profiles\`) {
			t.Errorf("sig-only record must not touch profiles: %s", c.Key)
		}
		if strings.Contains(c.Key, `DateCreated`) || strings.Contains(c.Key, `DateLastConnected`) {
			t.Errorf("sig-only record must not write dates: %s", c.Key)
		}
	}
	if len(got) != 3 {
		t.Errorf("len = %d, want 3 (FirstNetwork/SetId/NetworkId)", len(got))
	}
}

func TestSigBlobHexIsDeterministicAndDomainSeparated(t *testing.T) {
	a := sigBlobHex("setid:", "Net")
	b := sigBlobHex("setid:", "Net")
	c := sigBlobHex("netid:", "Net")
	if a != b {
		t.Error("sigBlobHex not deterministic")
	}
	if a == c {
		t.Error("sigBlobHex domains not separated")
	}
	if len(a) != 32 { // 16 bytes hex
		t.Errorf("blob length = %d, want 32 hex chars", len(a))
	}
}

func TestFiletimeRoundTrip(t *testing.T) {
	for _, unix := range []int64{0, 1600000000, 1750000000, 4102444800} { // 4102444800 = 2100-01-01
		if got := filetimeToUnix(unixToFiletime(unix)); got != unix {
			t.Errorf("roundtrip %d -> %d", unix, got)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}
