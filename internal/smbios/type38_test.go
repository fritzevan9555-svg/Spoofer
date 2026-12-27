package smbios

import "testing"

func TestPlanIPMI(t *testing.T) {
	formatted := make([]byte, 11)
	formatted[4] = 0x2A
	formatted[5] = 0x02
	table := buildStruct(t, TypeIPMI, 38, formatted, nil)

	plan, err := PlanPatches(table, Values{IPMIAddr: 0x20, IPMIInterface: 1})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	if len(plan.Patches) != 2 {
		t.Fatalf("patches = %+v, want 2", plan.Patches)
	}
	work := append([]byte{}, table...)
	if _, err := ApplyPatches(work, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	st := findStruct(t, work, TypeIPMI)
	if st.Formatted[4] != 0x20 || st.Formatted[5] != 1 {
		t.Errorf("IPMI = (%#x, %d), want (0x20, 1)", st.Formatted[4], st.Formatted[5])
	}
}
