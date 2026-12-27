package detect

import (
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestCurrentDetectorExists(t *testing.T) {
	d := Current()
	if d == nil {
		t.Fatal("Current() returned nil detector")
	}
	if d.Name() == "" {
		t.Error("detector name is empty")
	}
}

func TestReportSucceeds(t *testing.T) {
	r, err := Report()
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if r == nil {
		t.Fatal("Report returned nil")
	}
	if r.SchemaVersion != 1 {
		t.Errorf("SchemaVersion = %d, want 1", r.SchemaVersion)
	}
	if r.GeneratedAt == "" {
		t.Error("GeneratedAt is empty")
	}
	if r.Host.Source != "real" {
		t.Errorf("Host.Source = %q, want real", r.Host.Source)
	}
	if r.Host.OS == "" || r.Host.Platform == "" {
		t.Errorf("Host OS/Platform not populated: %+v", r.Host)
	}
}

func TestReportIsFreshEachCall(t *testing.T) {
	r1, _ := Report()
	r2, _ := Report()
	if r1 == r2 {
		t.Error("Report() should return a new report each call")
	}
}

func TestBaseReportHasHost(t *testing.T) {
	r := baseReport()
	if r.Host.Source != "real" {
		t.Errorf("baseReport source = %q", r.Host.Source)
	}
	var _ *model.Report = r
}
