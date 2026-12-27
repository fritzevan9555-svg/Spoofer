package smbios

import "testing"

func TestPlanSystemSlotDesignation(t *testing.T) {
	// Type 9 formatted area: designation string index at offset 4.
	formatted := make([]byte, 10)
	formatted[4] = 1 // string 1 = designation
	table := buildStruct(t, TypeSystemSlot, 9, formatted, []string{"J2A1_REAL"})

	plan, err := PlanPatches(table, Values{SystemSlotDesignations: []string{"PCIEX16_1"}})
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
	st := findStruct(t, work, TypeSystemSlot)
	if got, ok := st.String(1); !ok || got != "PCIEX16_1" {
		t.Errorf("designation = (%q, %v), want PCIEX16_1", got, ok)
	}
}
