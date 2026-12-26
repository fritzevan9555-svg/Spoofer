package spoof

import (
	"encoding/json"
	"testing"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
)

func TestPlanSecureBootVar(t *testing.T) {
	on := &model.Report{}
	on.BIOS.SecureBoot = true
	on.BIOS.FirmwareType = "UEFI"
	if got := planSecureBootVar(on); len(got) != 1 || got[0] != 1 {
		t.Errorf("SecureBoot on: plan = %v, want [1]", got)
	}
	off := &model.Report{}
	off.BIOS.SecureBoot = false
	off.BIOS.FirmwareType = "UEFI"
	if got := planSecureBootVar(off); len(got) != 1 || got[0] != 0 {
		t.Errorf("SecureBoot off: plan = %v, want [0]", got)
	}
}

func TestIsUEFIFirmware(t *testing.T) {
	cases := []struct {
		firmwareType string
		want         bool
	}{
		{"UEFI", true},
		{"uefi", true},
		{"Uefi", true},
		{"Legacy BIOS", false},
		{"BIOS", false},
		{"", false},
	}
	for _, c := range cases {
		r := &model.Report{}
		r.BIOS.FirmwareType = c.firmwareType
		if got := isUEFIFirmware(r); got != c.want {
			t.Errorf("isUEFIFirmware(%q) = %v, want %v", c.firmwareType, got, c.want)
		}
	}
}

func TestUEFIVarRecordJSONRoundTrip(t *testing.T) {
	rec := UEFIVarRecord{
		Name:     "SecureBoot",
		OldHex:   "01",
		OldAttrs: 7,
		Present:  true,
		NewHex:   "00",
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back UEFIVarRecord
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back != rec {
		t.Errorf("round trip = %+v, want %+v", back, rec)
	}
}

func TestUEFIVarRecordOmittedWhenNil(t *testing.T) {
	// State files created before UEFI variable spoofing existed must keep
	// loading: the field is omitempty and a nil record serializes to nothing.
	st := State{}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := m["secureBootVar"]; ok {
		t.Errorf("nil SecureBootVar serialized as a key: %s", data)
	}
}

func TestUEFIVarGuidVariants(t *testing.T) {
	g := uefiGuidVariants()
	if len(g) != 2 {
		t.Fatalf("expected 2 GUID spellings, got %d", len(g))
	}
	// The braced spelling is the PI spec's GUID_STRING form; both must carry
	// the EFI_GLOBAL_VARIABLE GUID and differ only by the braces.
	const bare = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C"
	if g[1] != bare {
		t.Errorf("second spelling = %q, want %q", g[1], bare)
	}
	if g[0] != "{"+bare+"}" {
		t.Errorf("first spelling = %q, want braced %q", g[0], "{"+bare+"}")
	}
}
