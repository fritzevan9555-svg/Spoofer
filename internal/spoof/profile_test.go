package spoof

import (
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestMergeVolumesOverridesSerialByDriveLetter(t *testing.T) {
	real := []model.Volume{
		{Drive: "C:", FileSystem: "NTFS", CapacityGB: 500, FreeGB: 100, Label: "System", Serial: "AAAA1111"},
		{Drive: "D:", FileSystem: "NTFS", CapacityGB: 1000, FreeGB: 900, Label: "Data", Serial: "BBBB2222"},
	}
	profile := []model.Volume{
		{Drive: "C:", Serial: "DEADBEEF"},
	}
	got := mergeVolumes(real, profile)
	if len(got) != 2 {
		t.Fatalf("volume count = %d, want 2 (D: must survive)", len(got))
	}
	if got[0].Serial != "DEADBEEF" {
		t.Errorf("C: serial = %q, want DEADBEEF", got[0].Serial)
	}
	// Untouched fields keep their real values.
	if got[0].FileSystem != "NTFS" || got[0].CapacityGB != 500 || got[0].Label != "System" {
		t.Errorf("C: other fields clobbered: %+v", got[0])
	}
	if got[1].Serial != "BBBB2222" {
		t.Errorf("D: serial = %q, want BBBB2222", got[1].Serial)
	}
}

func TestMergeVolumesCaseAndFormatInsensitive(t *testing.T) {
	real := []model.Volume{{Drive: "C:", Serial: "AAAA1111"}}
	profile := []model.Volume{{Drive: "c:\\", Serial: "12345678"}}
	got := mergeVolumes(real, profile)
	if len(got) != 1 || got[0].Serial != "12345678" {
		t.Fatalf("case/backslash form did not match: %+v", got)
	}
}

func TestMergeVolumesAppendsUnknownDrives(t *testing.T) {
	real := []model.Volume{{Drive: "C:", Serial: "AAAA1111"}}
	profile := []model.Volume{
		{Drive: "C:", Serial: "11111111"},
		{Drive: "E:", FileSystem: "NTFS", Serial: "22222222"},
	}
	got := mergeVolumes(real, profile)
	if len(got) != 2 {
		t.Fatalf("volume count = %d, want 2", len(got))
	}
	if got[1].Drive != "E:" || got[1].Serial != "22222222" {
		t.Fatalf("unknown drive not appended: %+v", got[1])
	}
}

func TestMergeStorageKeepsVolumesWhenProfileHasNone(t *testing.T) {
	o := model.Storage{Volumes: []model.Volume{{Drive: "C:", Serial: "AAAA1111"}}}
	merged := mergeStorage(o, model.Storage{})
	if len(merged.Volumes) != 1 || merged.Volumes[0].Serial != "AAAA1111" {
		t.Fatalf("empty profile clobbered volumes: %+v", merged.Volumes)
	}
}

func TestVolumeKeyNormalization(t *testing.T) {
	cases := map[string]string{
		"C:":   "C:",
		"c:\\": "C:",
		"d:/":  "D:",
		" e ":  "E:",
		"":     "",
	}
	for in, want := range cases {
		if got := volumeKey(in); got != want {
			t.Fatalf("volumeKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRandomStorageVolumesHaveSerials(t *testing.T) {
	p, err := RandomProfile(RandomOptions{Seed: 42})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Storage.Volumes) == 0 {
		t.Fatal("random profile has no volumes")
	}
	for _, v := range p.Storage.Volumes {
		if len(v.Serial) != 8 {
			t.Fatalf("volume %s serial %q is not 8 hex chars", v.Drive, v.Serial)
		}
	}
}
