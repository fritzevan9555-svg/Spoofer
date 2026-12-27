package smbios

import "testing"

func TestPlanBootInfo(t *testing.T) {
	formatted := make([]byte, 5)
	formatted[4] = 0x03 // non-normal boot status
	table := buildStruct(t, TypeBootInfo, 32, formatted, nil)

	plan, err := PlanPatches(table, Values{BootStatus: 1})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Patches) != 1 || plan.Patches[0].NewBytes[0] != 1 {
		t.Fatalf("patches = %+v, want one patch to 1", plan.Patches)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	st := findStruct(t, work, TypeBootInfo)
	if st.Formatted[4] != 1 {
		t.Errorf("boot status = %d, want 1", st.Formatted[9-5])
	}
}
