package smbios

import (
	"bytes"
	"testing"
)

func TestSerializeParseRoundTrip(t *testing.T) {
	in := &Plan{Patches: []Patch{
		{Offset: 0x100, OldBytes: []byte{1, 2, 3}, NewBytes: []byte{9, 8, 7}, Description: "Type1 Serial"},
		{Offset: 0x2000, OldBytes: []byte{0xAA}, NewBytes: []byte{0x55}, Description: "Type1 checksum"},
		{Offset: 0, OldBytes: []byte{}, NewBytes: []byte{0xFF}, Description: "grow-only"},
	}}
	blob, err := SerializePlan(in)
	if err != nil {
		t.Fatalf("SerializePlan: %v", err)
	}
	// Header sanity: magic, version, count, reserved.
	if blob[0] != 'S' || blob[1] != 'P' || blob[2] != 'P' || blob[3] != 'T' {
		t.Errorf("magic bytes = %q, want SPPT", blob[:4])
	}
	got, err := ParsePlan(blob)
	if err != nil {
		t.Fatalf("ParsePlan: %v", err)
	}
	if len(got.Patches) != len(in.Patches) {
		t.Fatalf("patch count = %d, want %d", len(got.Patches), len(in.Patches))
	}
	for i := range in.Patches {
		if got.Patches[i].Offset != in.Patches[i].Offset {
			t.Errorf("patch %d offset = %d, want %d", i, got.Patches[i].Offset, in.Patches[i].Offset)
		}
		if !bytes.Equal(got.Patches[i].OldBytes, in.Patches[i].OldBytes) {
			t.Errorf("patch %d old = %x, want %x", i, got.Patches[i].OldBytes, in.Patches[i].OldBytes)
		}
		if !bytes.Equal(got.Patches[i].NewBytes, in.Patches[i].NewBytes) {
			t.Errorf("patch %d new = %x, want %x", i, got.Patches[i].NewBytes, in.Patches[i].NewBytes)
		}
	}
}

func TestSerializePlanFromPlanner(t *testing.T) {
	// A planner-produced plan must serialize and re-apply cleanly through the
	// wire format — this is exactly the driver path. The values below use the
	// same lengths as validTable's strings so nothing is skipped.
	table := validTable(t)
	plan, err := PlanPatches(table, Values{
		SystemSerial: "SN-SYS-7777", // same length as SN-SYS-0001
		BoardSerial:  "SN-BRD-0007", // same length as SN-BRD-0002
		SystemUUID:   "01020304-0506-0708-090a-0b0c0d0e0f10",
		BIOSVendor:   "TestBIOS",
	})
	if err != nil {
		t.Fatalf("PlanPatches: %v", err)
	}
	blob, err := SerializePlan(plan)
	if err != nil {
		t.Fatalf("SerializePlan: %v", err)
	}
	parsed, err := ParsePlan(blob)
	if err != nil {
		t.Fatalf("ParsePlan: %v", err)
	}
	if len(parsed.Patches) != len(plan.Patches) {
		t.Fatalf("patch count = %d, want %d", len(parsed.Patches), len(plan.Patches))
	}
	// Re-applying the parsed plan to a fresh copy must produce identical bytes.
	copyTable := append([]byte(nil), table...)
	if _, err := ApplyPatches(copyTable, parsed.Patches); err != nil {
		t.Fatalf("ApplyPatches(parsed): %v", err)
	}
	want := append([]byte(nil), table...)
	if _, err := ApplyPatches(want, plan.Patches); err != nil {
		t.Fatalf("ApplyPatches(original): %v", err)
	}
	if !bytes.Equal(copyTable, want) {
		t.Error("serialized round-trip changed the table differently than the in-memory plan")
	}
}

func TestSerializeRejectsBadPlans(t *testing.T) {
	if _, err := SerializePlan(nil); err == nil {
		t.Error("nil plan: want error")
	}
	bad := &Plan{Patches: []Patch{{Offset: -1, OldBytes: []byte{1}, NewBytes: []byte{2}}}}
	if _, err := SerializePlan(bad); err == nil {
		t.Error("negative offset: want error")
	}
	if _, err := ParsePlan([]byte{1, 2, 3}); err == nil {
		t.Error("short buffer: want error")
	}
	hdr := make([]byte, 16)
	hdr[0], hdr[1], hdr[2], hdr[3] = 'X', 'P', 'P', 'T'
	if _, err := ParsePlan(hdr); err == nil {
		t.Error("bad magic: want error")
	}
}
