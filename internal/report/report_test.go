package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func sampleReport() *model.Report {
	return &model.Report{
		GeneratedAt: "2024-01-01T00:00:00Z",
		Host: model.HostInfo{
			OS: "windows", Platform: "amd64", Hostname: "TESTPC", Source: "real",
		},
		CPU: model.CPU{Model: "Test CPU 9950X", Vendor: "AMD", LogicalProcessors: 32},
		GPU: model.GPU{Name: "Test GPU RTX 4090", MemoryMB: 24576},
		RAM: model.RAM{TotalGB: 64, Type: "DDR5", SpeedMHz: 6000},
		Storage: model.Storage{
			Drives: []model.Drive{{Name: "NVMe0", Model: "Test SSD", CapacityGB: 2000, MediaType: "NVMe SSD", Health: "Healthy"}},
		},
	}
}

func TestTextContainsKeySections(t *testing.T) {
	var buf bytes.Buffer
	Text(&buf, sampleReport())
	out := buf.String()
	for _, want := range []string{"CPU", "Test CPU 9950X", "GPU", "Test GPU RTX 4090", "RAM", "DDR5", "Storage", "Test SSD"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q", want)
		}
	}
}

func TestJSONIsValid(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sampleReport()); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `"cpu"`) || !strings.Contains(out, `"Test CPU 9950X"`) {
		t.Errorf("JSON output missing expected fields: %s", out[:min(200, len(out))])
	}
}

func TestTextHandlesEmptyReport(t *testing.T) {
	var buf bytes.Buffer
	r := &model.Report{}
	Text(&buf, r) // must not panic
	if buf.Len() == 0 {
		t.Error("expected some output for empty report")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
