package spoof

import (
	"encoding/json"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestPlanUEFISetupMode(t *testing.T) {
	on := &model.Report{}
	on.BIOS.SecureBoot = true
	if got := planUEFISetupMode(on); len(got) != 1 || got[0] != 0 {
		t.Errorf("SecureBoot on: SetupMode = %v, want [0] (user mode)", got)
	}
	off := &model.Report{}
	off.BIOS.SecureBoot = false
	if got := planUEFISetupMode(off); len(got) != 1 || got[0] != 1 {
		t.Errorf("SecureBoot off: SetupMode = %v, want [1] (setup mode)", got)
	}
}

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

func TestParseEFIGUIDBinaryLayout(t *testing.T) {
	// Windows GUID layout: first three fields little-endian, Data4 verbatim.
	g, err := parseEFIGUID("8BE4DF61-93CA-11D2-AA0D-00E098032B8C")
	if err != nil {
		t.Fatalf("parseEFIGUID: %v", err)
	}
	want := []byte{
		0x61, 0xDF, 0xE4, 0x8B,
		0xCA, 0x93,
		0xD2, 0x11,
		0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
	}
	if string(g[:]) != string(want) {
		t.Errorf("binary GUID = % X, want % X", g, want)
	}
	braced, err := parseEFIGUID(" {8be4df61-93ca-11d2-aa0d-00e098032b8c} ")
	if err != nil || braced != g {
		t.Errorf("braced/lowercase parse = (% X, %v), want % X", braced, err, g)
	}
	for _, bad := range []string{"", "8BE4DF61", "8BE4DF61-93CA-11D2-AA0D", "zzzzzzzz-93CA-11D2-AA0D-00E098032B8C"} {
		if _, err := parseEFIGUID(bad); err == nil {
			t.Errorf("parseEFIGUID(%q): want error", bad)
		}
	}
	if efiGlobalVariableGUID() != g {
		t.Error("efiGlobalVariableGUID does not match parsed constant")
	}
}
