package spoof

import (
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestMonitorPlanForPairing(t *testing.T) {
	inputs := []EDIDInput{
		{KeyPath: `HKLM\...\B\EDID`, EDID: testEDID("DEL", 0xA0C3, 1, "OLD", "OLD")},
		{KeyPath: `HKLM\...\A\EDID`, EDID: testEDID("SAM", 0x0042, 2, "OLD2", "OLD2")},
	}
	displays := []model.Display{
		{Manufacturer: "Lenovo", ProductCode: "00FF", Serial: "NEW1"},
		{Manufacturer: "Dell", ProductCode: "1234", Serial: "NEW2"},
	}
	blob := MonitorPlanFor(inputs, displays)
	if blob == nil {
		t.Fatal("MonitorPlanFor returned nil")
	}
	pairs, err := ParseMonitorPlan(blob)
	if err != nil {
		t.Fatalf("ParseMonitorPlan: %v", err)
	}
	// Sorted by KeyPath: A (SAM 0042) pairs with displays[0] (LEN 00FF),
	// B (DEL A0C3) pairs with displays[1] (DEL 1234).
	if len(pairs) != 2 || pairs[0] != [2]string{"SAM0042", "LEN00FF"} || pairs[1] != [2]string{"DELA0C3", "DEL1234"} {
		t.Errorf("pairs = %v, want SAM0042->LEN00FF, DELA0C3->DEL1234", pairs)
	}
	// Envelope round-trip.
	secs, err := ParseDriverData(BuildDriverData(nil, nil, nil, nil, nil, nil, nil, nil, nil, blob, nil, nil))
	if err != nil || string(secs.Mon) != string(blob) {
		t.Errorf("envelope Mon round-trip: err=%v equal=%v", err, string(secs.Mon) == string(blob))
	}
}

func TestMonitorPlanForNoChange(t *testing.T) {
	inputs := []EDIDInput{{KeyPath: "A", EDID: testEDID("DEL", 0x1234, 1, "X", "X")}}
	displays := []model.Display{{Manufacturer: "Dell", ProductCode: "1234", Serial: "Y"}}
	if got := MonitorPlanFor(inputs, displays); got != nil {
		t.Errorf("identical codes should yield nil plan, got %x", got)
	}
	if got := MonitorPlanFor(nil, displays); got != nil {
		t.Errorf("nil inputs should yield nil plan, got %x", got)
	}
}
