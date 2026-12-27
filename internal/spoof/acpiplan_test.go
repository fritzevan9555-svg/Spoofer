package spoof

import "testing"

func TestACPIPlanFor(t *testing.T) {
	if ACPIPlanFor("", "") != nil {
		t.Errorf("empty IDs should skip the section")
	}
	p := ACPIPlanFor("MSFT", "SPOOFER ")
	if len(p) != 22 {
		t.Fatalf("payload len = %d, want 22", len(p))
	}
	if string(p[:4]) != "ACPI" {
		t.Errorf("magic = %q", p[:4])
	}
	if string(p[8:14]) != "MSFT  " {
		t.Errorf("OEMID = %q, want space-padded", p[8:14])
	}
	if string(p[14:22]) != "SPOOFER " {
		t.Errorf("OEMTableID = %q", p[14:22])
	}
	id, tbl := acpiOEMFor("American Megatrends Inc.")
	if id != "AMERIC" || tbl != "SPOOFER " {
		t.Errorf("acpiOEMFor = (%q, %q)", id, tbl)
	}
}
