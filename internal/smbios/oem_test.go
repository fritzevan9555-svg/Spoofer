package smbios

import "testing"

func TestPlanOEMStrings(t *testing.T) {
	formatted := make([]byte, 4)
	table := buildStruct(t, TypeOEMStrings, 4, formatted, []string{"REAL-OEM-SECRET", "SECOND-REAL"})

	plan, err := PlanPatches(table, Values{OEMStrings: []string{"OEM-aaaaaa", "OEM-bbbbbb"}})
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
	st := findStruct(t, work, TypeOEMStrings)
	if got, _ := st.String(1); got != "OEM-aaaaaa" {
		t.Errorf("string 1 = %q", got)
	}
	if got, _ := st.String(2); got != "OEM-bbbbbb" {
		t.Errorf("string 2 = %q", got)
	}
}

func TestPlanOEMDefinedType(t *testing.T) {
	formatted := make([]byte, 4)
	table := buildStruct(t, 200, 4, formatted, []string{"REAL-OEM-SECRET"})
	plan, err := PlanPatches(table, Values{OEMStrings: []string{"OEM-zzzzzz"}})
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
	st := findStruct(t, work, 200)
	if got, _ := st.String(1); got != "OEM-zzzzzz" {
		t.Errorf("string 1 = %q", got)
	}
}
