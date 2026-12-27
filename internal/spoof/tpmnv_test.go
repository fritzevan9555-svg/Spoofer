package spoof

import (
	"math/rand/v2"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/tpm"
)

func TestSpoofableNV(t *testing.T) {
	base := tpm.NVPublic{
		Index:      0x01400000,
		NameAlg:    tpm.AlgSHA256,
		Attributes: 0x00070072, // ORDINARY, WRITTEN, OWNERWRITE|PPWRITE|AUTHWRITE|POLICYWRITE? — keep simple
		DataSize:   64,
	}
	// Rebuild attributes explicitly for clarity:
	// ORDINARY (NT=0) + WRITTEN (0x20000000) + owner-write + PP-read.
	base.Attributes = tpm.NvWritten | tpm.NvOwnerWrite | tpm.NvPPRead | tpm.NvOwnerRead
	if !spoofableNV(base) {
		t.Fatal("ordinary written index should be spoofable")
	}

	// Counter NT.
	c := base
	c.Attributes = base.Attributes | (tpm.NtCounter << tpm.NvNTShift)
	if spoofableNV(c) {
		t.Fatal("counter index must be skipped")
	}

	// Extend NT.
	e := base
	e.Attributes = base.Attributes | (tpm.NtExtend << tpm.NvNTShift)
	if spoofableNV(e) {
		t.Fatal("extend index must be skipped")
	}

	// Policy-protected.
	p := base
	p.PolicyLen = 32
	if spoofableNV(p) {
		t.Fatal("policy-protected index must be skipped")
	}

	// Not written yet.
	nw := base
	nw.Attributes &^= tpm.NvWritten
	if spoofableNV(nw) {
		t.Fatal("unwritten index must be skipped")
	}

	// Too small / too large.
	s := base
	s.DataSize = 4
	if spoofableNV(s) {
		t.Fatal("tiny index must be skipped")
	}
	big := base
	big.DataSize = 4096
	if spoofableNV(big) {
		t.Fatal("huge index must be skipped")
	}
}

func TestSpoofableContent(t *testing.T) {
	if !spoofableContent([]byte("IFXLAB\000\000\000")) {
		t.Fatal("padded ASCII should be spoofable")
	}
	if !spoofableContent(make([]byte, 32)) {
		t.Fatal("all-zero blob should be spoofable")
	}
	if spoofableContent([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02}) {
		t.Fatal("binary blob must be skipped")
	}
	if spoofableContent(nil) {
		t.Fatal("empty must be skipped")
	}
}

func TestNVRewriteBytes(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	orig := []byte("INSYDE\000\000\000\000\000\000\000\000\000")
	out := nvRewriteBytes(orig, rng)
	if len(out) != len(orig) {
		t.Fatalf("length changed: %d -> %d", len(orig), len(out))
	}
	if string(out[:7]) == string(orig[:7]) && out[0] != 0 {
		t.Fatalf("content unchanged (rng collision?): %q", out)
	}
	for i := 7; i < len(out); i++ {
		if out[i] != 0 {
			t.Fatalf("padding byte %d not NUL: %q", i, out)
		}
	}
	// All-zero input stays zero.
	z := nvRewriteBytes(make([]byte, 16), rng)
	if z == nil {
		t.Fatal("zero payload should return zeros, not nil")
	}
	for _, b := range z {
		if b != 0 {
			t.Fatal("zero payload corrupted")
		}
	}
}

func TestPlanTPMNVDeterministic(t *testing.T) {
	// Fake TPM with two spoofable indices and one skipped.
	indexes := map[uint32]tpm.NVPublic{
		0x01400000: {Index: 0x01400000, NameAlg: 0xB, Attributes: tpm.NvWritten | tpm.NvOwnerWrite, DataSize: 16},
		0x01401000: {Index: 0x01401000, NameAlg: 0xB, Attributes: tpm.NvWritten | tpm.NvOwnerWrite, DataSize: 32},
		0x01402000: {Index: 0x01402000, NameAlg: 0xB, Attributes: tpm.NvWritten | (tpm.NtCounter << tpm.NvNTShift), DataSize: 8},
	}
	contents := map[uint32][]byte{
		0x01400000: []byte("VENDOR1\000"),
		0x01401000: []byte("SERIAL-12345\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000"),
	}
	probe := func(h uint32) (tpm.NVPublic, bool) {
		p, ok := indexes[h]
		return p, ok
	}
	read := func(h uint32, size int) ([]byte, bool) {
		d, ok := contents[h]
		return d, ok
	}
	rng := rand.New(rand.NewPCG(7, 8))
	plan := PlanTPMNV(probe, read, rng)
	if len(plan.Rewrites) != 2 {
		t.Fatalf("expected 2 rewrites, got %d", len(plan.Rewrites))
	}
	if plan.Skipped["not-spoofable-attributes"] != 1 {
		t.Fatalf("counter index should be counted skipped: %v", plan.Skipped)
	}
	for _, r := range plan.Rewrites {
		if len(r.NewBytes) != len(r.OrigBytes) {
			t.Fatalf("rewrite length mismatch on 0x%X", r.Index)
		}
	}
	// Determinism: same RNG seed -> same plan.
	rng2 := rand.New(rand.NewPCG(7, 8))
	plan2 := PlanTPMNV(probe, read, rng2)
	if len(plan2.Rewrites) != len(plan.Rewrites) {
		t.Fatalf("non-deterministic plan size")
	}
	for i := range plan.Rewrites {
		if string(plan.Rewrites[i].NewBytes) != string(plan2.Rewrites[i].NewBytes) {
			t.Fatalf("non-deterministic rewrite at %d", i)
		}
	}
}

func TestPlanTPMNVHandlesUnaligned(t *testing.T) {
	// An OEM index at an unaligned handle (stride 0x1000 would miss it).
	indexes := map[uint32]tpm.NVPublic{
		0x01401234: {Index: 0x01401234, NameAlg: 0xB, Attributes: tpm.NvWritten | tpm.NvOwnerWrite, DataSize: 16},
	}
	contents := map[uint32][]byte{0x01401234: []byte("OEMSTRING\000\000\000\000\000\000")}
	probe := func(h uint32) (tpm.NVPublic, bool) { p, ok := indexes[h]; return p, ok }
	read := func(h uint32, size int) ([]byte, bool) { d, ok := contents[h]; return d, ok }
	rng := rand.New(rand.NewPCG(3, 4))
	plan := PlanTPMNVHandles([]uint32{0x01401234, 0x00000000}, probe, read, rng)
	if len(plan.Rewrites) != 1 || plan.Rewrites[0].Index != 0x01401234 {
		t.Fatalf("plan = %+v", plan)
	}
	// Out-of-candidate-range handles are ignored.
	plan = PlanTPMNVHandles([]uint32{0x00000001}, probe, read, rng)
	if len(plan.Rewrites) != 0 {
		t.Fatalf("non-NV handle produced %+v", plan)
	}
}
