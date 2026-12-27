package smbios

import (
	"encoding/binary"
	"testing"
)

func TestPlanPhysArray(t *testing.T) {
	formatted := make([]byte, 11)
	binary.LittleEndian.PutUint32(formatted[7:11], 65536)
	table := buildStruct(t, TypePhysArray, 16, formatted, nil)

	plan, err := PlanPatches(table, Values{PhysicalArrayMaxMB: 32768})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Patches) != 1 {
		t.Fatalf("patches = %+v, want 1", plan.Patches)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	st := findStruct(t, work, TypePhysArray)
	if got := binary.LittleEndian.Uint32(st.Formatted[7:11]); got != 32768 {
		t.Errorf("max capacity = %d, want 32768", got)
	}
}
