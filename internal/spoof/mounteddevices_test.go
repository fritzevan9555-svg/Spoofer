package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func mbrBlob(sig uint32, startOff uint64) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint32(b[0:4], sig)
	binary.LittleEndian.PutUint64(b[4:12], startOff)
	return b
}

func gptBlob(partGUID string) []byte {
	b := []byte("DMIO:ID:")
	g, err := hex.DecodeString(strings.ReplaceAll(partGUID, "-", ""))
	if err != nil {
		panic(err)
	}
	return append(b, g...)
}

func TestClassifyMountBlob(t *testing.T) {
	if got := classifyMountBlob(mbrBlob(0x1234, 0)); got != mountMBR {
		t.Errorf("12-byte blob = %v, want MBR", got)
	}
	if got := classifyMountBlob(gptBlob("01020304-0506-0708-090a-0b0c0d0e0f10")); got != mountGPT {
		t.Errorf("DMIO 24-byte blob = %v, want GPT", got)
	}
	if got := classifyMountBlob([]byte{1, 2, 3}); got != mountUnknown {
		t.Errorf("short blob = %v, want unknown", got)
	}
	if got := classifyMountBlob(make([]byte, 24)); got != mountUnknown {
		t.Errorf("24-byte non-DMIO blob = %v, want unknown", got)
	}
}

func TestMBRSigRoundTrip(t *testing.T) {
	blob := mbrBlob(0xAABBCCDD, 0x1000)
	if sig := mbrSignature(blob); sig != 0xAABBCCDD {
		t.Errorf("mbrSignature = %08X, want AABBCCDD", sig)
	}
	out := setMBRSigOverwrite(blob, 0x11223344)
	if sig := mbrSignature(out); sig != 0x11223344 {
		t.Errorf("after overwrite sig = %08X, want 11223344", sig)
	}
	// Starting offset must be preserved.
	if off := binary.LittleEndian.Uint64(out[4:12]); off != 0x1000 {
		t.Errorf("after overwrite offset = %d, want 4096", off)
	}
	// Original must not be mutated.
	if sig := mbrSignature(blob); sig != 0xAABBCCDD {
		t.Errorf("original mutated: sig = %08X", sig)
	}
}

func TestMountSigMap(t *testing.T) {
	vals := []MountValueInput{
		{Name: `\??\C:`, Data: mbrBlob(0x11111111, 0)},
		{Name: `\??\D:`, Data: mbrBlob(0x11111111, 1024)}, // same disk, same sig
		{Name: `\??\E:`, Data: mbrBlob(0x22222222, 0)},    // different disk
		{Name: `\??\Volume{g}`, Data: gptBlob("01020304-0506-0708-090a-0b0c0d0e0f10")},
	}
	m := mountSigMap(vals, "seed")
	if len(m) != 2 {
		t.Fatalf("sig map has %d entries, want 2 (GPT excluded, dedup)", len(m))
	}
	if _, ok := m[0x33333333]; ok {
		t.Errorf("unexpected sig key 33333333")
	}
	// Same old sig must map to the same new sig (dedup).
	a := m[0x11111111]
	b := m[0x11111111]
	if a != b {
		t.Errorf("non-deterministic sig map")
	}
	// Different old sigs must map to different new sigs (with high probability).
	if m[0x11111111] == m[0x22222222] {
		t.Errorf("distinct old sigs collided")
	}
	// Determinism across calls.
	m2 := mountSigMap(vals, "seed")
	if m[0x11111111] != m2[0x11111111] || m[0x22222222] != m2[0x22222222] {
		t.Errorf("mountSigMap not deterministic")
	}
	// Different seed -> different sigs.
	m3 := mountSigMap(vals, "other-seed")
	if m[0x11111111] == m3[0x11111111] {
		t.Errorf("seed change did not change derived sig")
	}
}

func TestDeriveMBRSig_NonZeroAndDeterministic(t *testing.T) {
	// A zero signature is treated by Windows as "no signature" and regenerated
	// at boot, so the derived signature must never be 0. Sweep a range of
	// (seed, old) pairs to confirm the guard holds on the happy path.
	for old := uint32(0); old < 1000; old++ {
		for _, seed := range []string{"seed", "other", "", "machine-guid-xyz"} {
			got := deriveMBRSig(seed, old)
			if got == 0 {
				t.Fatalf("deriveMBRSig(%q, %d) = 0, want non-zero", seed, old)
			}
		}
	}
	// Determinism: same inputs -> same output.
	if deriveMBRSig("seed", 42) != deriveMBRSig("seed", 42) {
		t.Errorf("deriveMBRSig not deterministic")
	}
}

func TestPlanMountedDevices_RenamesVolumeGUIDs(t *testing.T) {
	guid := "11111111-2222-3333-4444-555555555555"
	vals := []MountValueInput{
		{Name: `\??\Volume{` + guid + `}`, Data: mbrBlob(0xAAAA, 0)},
	}
	recs := planMountedDevices(vals, "seed")
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.OldName != `\??\Volume{`+guid+`}` {
		t.Errorf("OldName = %q", rec.OldName)
	}
	if rec.Name == rec.OldName {
		t.Errorf("volume GUID was not renamed")
	}
	if !strings.HasPrefix(rec.Name, `\??\Volume{`) || !strings.HasSuffix(rec.Name, `}`) {
		t.Errorf("new name malformed: %q", rec.Name)
	}
	// New GUID must be uppercase and valid.
	newGUID := rec.Name[len(`\??\Volume{`) : len(rec.Name)-1]
	if newGUID != strings.ToUpper(newGUID) {
		t.Errorf("new GUID not uppercase: %q", newGUID)
	}
	if !isValidGUID(newGUID) {
		t.Errorf("new GUID invalid: %q", newGUID)
	}
	// MBR blob signature must be patched, offset preserved.
	data, _ := hex.DecodeString(rec.Data)
	if mbrSignature(data) == 0xAAAA {
		t.Errorf("MBR sig not patched")
	}
	if off := binary.LittleEndian.Uint64(data[4:12]); off != 0 {
		t.Errorf("offset changed: %d", off)
	}
}

func TestPlanMountedDevices_DriveLetterPatchedNotRenamed(t *testing.T) {
	vals := []MountValueInput{
		{Name: `\??\C:`, Data: mbrBlob(0xBBBB, 512)},
		{Name: `\DosDevices\C:`, Data: mbrBlob(0xBBBB, 512)},
	}
	recs := planMountedDevices(vals, "seed")
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	for _, rec := range recs {
		if rec.OldName != "" {
			t.Errorf("drive-letter link renamed: %q -> %q", rec.OldName, rec.Name)
		}
		data, _ := hex.DecodeString(rec.Data)
		if mbrSignature(data) == 0xBBBB {
			t.Errorf("drive-letter MBR blob not patched")
		}
	}
	// Both copies of C: must get the SAME new signature.
	d0, _ := hex.DecodeString(recs[0].Data)
	d1, _ := hex.DecodeString(recs[1].Data)
	if mbrSignature(d0) != mbrSignature(d1) {
		t.Errorf("drive-letter copies got different sigs")
	}
}

func TestPlanMountedDevices_GPTBlobUntouchedButRenamed(t *testing.T) {
	guid := "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
	vals := []MountValueInput{
		{Name: `\??\Volume{` + guid + `}`, Data: gptBlob("01020304-0506-0708-090a-0b0c0d0e0f10")},
	}
	recs := planMountedDevices(vals, "seed")
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.OldName == "" {
		t.Errorf("GPT volume GUID not renamed")
	}
	// GPT blob must be byte-identical (partition GUID lives in the GPT table).
	if rec.Data != rec.OldData {
		t.Errorf("GPT blob was modified:\n old=%s\n new=%s", rec.OldData, rec.Data)
	}
}

func TestPlanMountedDevices_UnchangedSkipped(t *testing.T) {
	// A GPT volume-GUID link whose deterministic rename maps to itself is the
	// only case that could be a no-op; force it by checking a value that cannot
	// change is absent. Use an unknown-blob drive letter (no rename, no patch).
	vals := []MountValueInput{
		{Name: `\??\Z:`, Data: []byte{1, 2, 3, 4, 5}}, // unknown layout, not a volume GUID
	}
	recs := planMountedDevices(vals, "seed")
	if len(recs) != 0 {
		t.Errorf("unchanged unknown-blob value produced %d records, want 0", len(recs))
	}
}

func TestPlanMountedDevices_Deterministic(t *testing.T) {
	vals := []MountValueInput{
		{Name: `\??\Volume{11111111-2222-3333-4444-555555555555}`, Data: mbrBlob(0x1, 0)},
		{Name: `\??\C:`, Data: mbrBlob(0x1, 0)},
		{Name: `\??\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`, Data: gptBlob("01020304-0506-0708-090a-0b0c0d0e0f10")},
	}
	a := planMountedDevices(vals, "seed")
	b := planMountedDevices(vals, "seed")
	if len(a) != len(b) {
		t.Fatalf("record count differs: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("record %d differs:\n %+v\n %+v", i, a[i], b[i])
		}
	}
}
