package spoof

import (
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func videoReport() *model.Report {
	return &model.Report{
		GPU: model.GPU{
			Name:          "Spoofed RTX 4090",
			DriverVersion: "32.0.15.5500",
			DriverDate:    "06/20/2025",
			BIOSVersion:   "95.02.42.00.1b",
		},
	}
}

func TestPlanVideoSpoofWritesReportIdentity(t *testing.T) {
	in := []VideoInstanceInput{{GUID: "{aaa}", Instances: []string{"0000"}}}
	recs := planVideoSpoof(in, videoReport())
	if len(recs) != 1 {
		t.Fatalf("len = %d, want 1", len(recs))
	}
	rec := recs[0]
	if rec.KeyPath != videoRoot+`\{aaa}\0000` {
		t.Errorf("KeyPath = %q", rec.KeyPath)
	}
	if rec.DriverDesc != "Spoofed RTX 4090" {
		t.Errorf("DriverDesc = %q", rec.DriverDesc)
	}
	if rec.DriverVersion != "32.0.15.5500" || rec.DriverDate != "06/20/2025" {
		t.Errorf("driver identity not carried: %+v", rec)
	}
	if rec.VideoBIOS != "95.02.42.00.1b" {
		t.Errorf("VideoBIOS = %q", rec.VideoBIOS)
	}
}

func TestPlanVideoSpoofSkipsBadInstances(t *testing.T) {
	in := []VideoInstanceInput{
		{GUID: "", Instances: []string{"0000"}},        // no GUID
		{GUID: "{stale}", Instances: []string{"0001"}}, // secondary instance, still rewritten
		{GUID: "{empty}", Instances: nil},              // no instances at all
		{GUID: "{ok}", Instances: []string{"0000", "0001"}}, // both instances
	}
	recs := planVideoSpoof(in, videoReport())
	want := []string{
		videoRoot + `\{ok}\0000`,
		videoRoot + `\{ok}\0001`,
		videoRoot + `\{stale}\0001`,
	}
	if len(recs) != len(want) {
		t.Fatalf("plan = %+v, want %d records", recs, len(want))
	}
	for i, w := range want {
		if recs[i].KeyPath != w {
			t.Errorf("recs[%d].KeyPath = %q, want %q", i, recs[i].KeyPath, w)
		}
	}
}

func TestPlanVideoSpoofNilReportAndEmptyIdentity(t *testing.T) {
	in := []VideoInstanceInput{{GUID: "{aaa}", Instances: []string{"0000"}}}
	if recs := planVideoSpoof(in, nil); recs != nil {
		t.Errorf("nil report: len = %d, want nil", len(recs))
	}
	if recs := planVideoSpoof(in, &model.Report{}); len(recs) != 0 {
		t.Errorf("report without GPU identity: len = %d, want 0", len(recs))
	}
}

func TestPlanVideoSpoofSortedAndTrimmed(t *testing.T) {
	in := []VideoInstanceInput{
		{GUID: "{z}", Instances: []string{"0000"}},
		{GUID: "{a}", Instances: []string{"0000"}},
	}
	r := videoReport()
	r.GPU.Name = "  Padded Name  "
	recs := planVideoSpoof(in, r)
	if len(recs) != 2 {
		t.Fatalf("len = %d, want 2", len(recs))
	}
	if recs[0].KeyPath >= recs[1].KeyPath {
		t.Errorf("records not sorted by key: %q then %q", recs[0].KeyPath, recs[1].KeyPath)
	}
	if recs[0].DriverDesc != "Padded Name" {
		t.Errorf("DriverDesc = %q, want trimmed", recs[0].DriverDesc)
	}
}

func TestVideoChangesTypedSZOnlyForPresentFields(t *testing.T) {
	got := map[string]Change{}
	for _, c := range videoChanges(VideoRecord{
		KeyPath:       videoRoot + `\{aaa}\0000`,
		DriverDesc:    "Spoofed RTX 4090",
		DriverVersion: "32.0.15.5500",
		// DriverDate and VideoBIOS intentionally empty
	}) {
		if _, dup := got[c.Key]; dup {
			t.Errorf("duplicate change for %s", c.Key)
		}
		got[c.Key] = c
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (empty fields must not produce changes)", len(got))
	}
	for key, c := range got {
		if c.Target != "registry" {
			t.Errorf("%s: target = %q", key, c.Target)
		}
		if c.Type != "SZ" {
			t.Errorf("%s: type = %q, want SZ", key, c.Type)
		}
		if !strings.HasPrefix(key, videoRoot+`\{aaa}\0000\`) {
			t.Errorf("%s: key outside the planned instance path", key)
		}
	}
	if got[videoRoot+`\{aaa}\0000\DriverDesc`].New != "Spoofed RTX 4090" {
		t.Errorf("DriverDesc = %q", got[videoRoot+`\{aaa}\0000\DriverDesc`].New)
	}
}
