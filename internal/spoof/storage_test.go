package spoof

import (
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestStoragePlanEntriesAndRoundTrip(t *testing.T) {
	real := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "Real SSD 1TB", Serial: "REAL-001", Firmware: "FW1"},
		{Model: "Second Disk", Serial: "REAL-002", Firmware: "FW2"},
		{Model: "Untouched Disk", Serial: "REAL-003", Firmware: "FW3"},
	}}}
	spoofed := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "Samsung SSD 990 PRO 2TB", Serial: "NEW001", Firmware: "9B2Q"},
		{Model: "Second Disk", Serial: "REAL-002", Firmware: "FW2"},
		{Model: "Untouched Disk", Serial: "REAL-003", Firmware: "FW3"},
	}}}
	entries := storagePlanEntries(real, spoofed)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1 (%+v)", len(entries), entries)
	}
	e := entries[0]
	if e.OldModel != "Real SSD 1TB" || e.OldSerial != "REAL-001" || e.OldFirmware != "FW1" {
		t.Errorf("old fields = %+v", e)
	}
	if e.NewModel != "Samsung SSD 990 PRO 2TB" || e.NewSerial != "NEW001" || e.NewFirmware != "9B2Q" {
		t.Errorf("new fields = %+v", e)
	}

	blob := EncodeStoragePlan(entries)
	if string(blob[:4]) != "SPST" {
		t.Fatalf("magic = %q", blob[:4])
	}
	got, err := DecodeStoragePlan(blob)
	if err != nil {
		t.Fatalf("DecodeStoragePlan: %v", err)
	}
	if len(got) != 1 || got[0] != entries[0] {
		t.Errorf("round-trip = %+v, want %+v", got, entries)
	}
	// Trailing bytes (padding of the last field) are ignored.
	if _, err := DecodeStoragePlan(append(blob, 0, 0)); err != nil {
		t.Errorf("decode with trailing bytes: %v", err)
	}
	if _, err := DecodeStoragePlan(blob[:len(blob)-1]); err == nil {
		t.Error("decode truncated blob should error")
	}
}

func TestStoragePlanCapacityAndBusTypeV2(t *testing.T) {
	real := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "Real SATA", Serial: "REAL-1", Firmware: "FW1", Interface: "SATA", CapacityGB: 512},
	}}}
	spoofed := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "New NVMe", Serial: "NEW-1", Firmware: "FW9", Interface: "NVMe", CapacityGB: 2048},
	}}}
	entries := storagePlanEntries(real, spoofed)
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].NewCapacityBytes != 2048*1024*1024*1024 {
		t.Errorf("NewCapacityBytes = %d", entries[0].NewCapacityBytes)
	}
	// NVMe has no STORAGE_BUS_TYPE value: descriptor BusType stays untouched.
	if entries[0].NewBusType != 0 {
		t.Errorf("NewBusType = %d, want 0", entries[0].NewBusType)
	}
	got, err := DecodeStoragePlan(EncodeStoragePlan(entries))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got[0].NewCapacityBytes != entries[0].NewCapacityBytes {
		t.Errorf("round-trip capacity = %d", got[0].NewCapacityBytes)
	}
	// SATA -> USB mapping yields BusTypeUsb (7).
	if storageBusType("USB") != 7 || storageBusType("SATA") != 11 || storageBusType("NVMe") != 0 {
		t.Errorf("bus mapping: usb=%d sata=%d nvme=%d", storageBusType("USB"), storageBusType("SATA"), storageBusType("NVMe"))
	}
}

func TestStoragePlanTruncatesAndSanitizes(t *testing.T) {
	long := strings.Repeat("X", 100)
	e := StorageEntry{OldSerial: "OLD\nSER\x00", NewModel: long, NewSerial: "  NEW\tSER  "}
	blob := EncodeStoragePlan([]StorageEntry{e})
	got, err := DecodeStoragePlan(blob)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got[0].NewModel) != storageModelMax-1 {
		t.Errorf("NewModel length = %d, want %d", len(got[0].NewModel), storageModelMax-1)
	}
	if got[0].NewSerial != "NEWSER" {
		t.Errorf("NewSerial = %q, want NEWSER", got[0].NewSerial)
	}

	// More entries than the driver's fixed table are capped.
	many := make([]StorageEntry, maxStorageEntries+5)
	for i := range many {
		many[i] = StorageEntry{OldSerial: "O", NewSerial: "N"}
	}
	got, err = DecodeStoragePlan(EncodeStoragePlan(many))
	if err != nil {
		t.Fatalf("decode many: %v", err)
	}
	if len(got) != maxStorageEntries {
		t.Errorf("count = %d, want cap %d", len(got), maxStorageEntries)
	}
}

func TestStoragePlanEntriesPairingAndNoop(t *testing.T) {
	if got := storagePlanEntries(nil, &model.Report{}); got != nil {
		t.Errorf("nil real: %+v", got)
	}
	// Extra real drives beyond the spoofed list are left alone; extra
	// spoofed entries without a real counterpart cannot be matched.
	real := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "A", Serial: "1"}, {Model: "B", Serial: "2"},
	}}}
	spoofed := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "A2", Serial: "9"},
	}}}
	got := storagePlanEntries(real, spoofed)
	if len(got) != 1 || got[0].OldSerial != "1" || got[0].NewSerial != "9" {
		t.Fatalf("entries = %+v", got)
	}
	// Same identity (case-insensitively) is a no-op.
	same := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "a", Serial: "1"},
	}}}
	if got := storagePlanEntries(real, same); len(got) != 0 {
		t.Errorf("identical drive produced %+v", got)
	}
	if got := storagePlanEntries(real, &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "A", Serial: "1"},
	}}}); len(got) != 0 {
		t.Errorf("identical drives produced %+v", got)
	}
}
