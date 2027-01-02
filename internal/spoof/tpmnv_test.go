package spoof

import (
	"crypto/sha1"
	"crypto/sha256"
	"math/rand/v2"
	"strings"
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
		0x01402000: {0, 0, 0, 0, 0, 0, 0, 5}, // counter value 5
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
	if len(plan.Rewrites) != 3 {
		t.Fatalf("expected 3 rewrites (2 ordinary + 1 counter), got %d", len(plan.Rewrites))
	}
	if _, bad := plan.Skipped["not-spoofable-attributes"]; bad {
		t.Fatalf("no index should skip on attributes anymore: %v", plan.Skipped)
	}
	// The counter index is planned as a counter rewrite: the NV_Increment
	// result is the stored value plus one.
	var counter *TPMNVRewrite
	for i := range plan.Rewrites {
		if plan.Rewrites[i].Index == 0x01402000 {
			counter = &plan.Rewrites[i]
		}
	}
	if counter == nil || counter.Kind != nvKindCounter {
		t.Fatalf("0x01402000 not planned as a counter: %+v", plan.Rewrites)
	}
	if want := []byte{0, 0, 0, 0, 0, 0, 0, 6}; string(counter.NewBytes) != string(want) {
		t.Fatalf("counter new value %v, want %v", counter.NewBytes, want)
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

func TestPlanTPMNCounterGates(t *testing.T) {
	indexes := map[uint32]tpm.NVPublic{
		0x01403000: {Index: 0x01403000, NameAlg: tpm.AlgSHA256,
			Attributes: tpm.NvWritten | (tpm.NtCounter << tpm.NvNTShift), DataSize: 8, PolicyLen: 32},
		0x01404000: {Index: 0x01404000, NameAlg: tpm.AlgSHA256,
			Attributes: tpm.NvWritten | (tpm.NtCounter << tpm.NvNTShift), DataSize: 16},
		0x01405000: {Index: 0x01405000, NameAlg: tpm.AlgSHA256,
			Attributes: tpm.NvWritten | (tpm.NtCounter << tpm.NvNTShift), DataSize: 8},
	}
	contents := map[uint32][]byte{
		0x01405000: {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
	}
	probe := func(h uint32) (tpm.NVPublic, bool) { p, ok := indexes[h]; return p, ok }
	read := func(h uint32, size int) ([]byte, bool) { d, ok := contents[h]; return d, ok }
	rng := rand.New(rand.NewPCG(9, 10))
	plan := PlanTPMNV(probe, read, rng)
	if plan.Skipped["policy-index"] != 1 || plan.Skipped["counter-size"] != 1 {
		t.Fatalf("skip counts %v", plan.Skipped)
	}
	if len(plan.Rewrites) != 1 || plan.Rewrites[0].Kind != nvKindCounter {
		t.Fatalf("rewrites %+v", plan.Rewrites)
	}
	// 0xFFFF...F + 1 wraps to zero.
	if want := make([]byte, 8); string(plan.Rewrites[0].NewBytes) != string(want) {
		t.Fatalf("wrap result %v", plan.Rewrites[0].NewBytes)
	}
}

func TestPlanTPMNExtend(t *testing.T) {
	orig := make([]byte, 32)
	for i := range orig {
		orig[i] = byte(i + 1)
	}
	indexes := map[uint32]tpm.NVPublic{
		0x01406000: {Index: 0x01406000, NameAlg: tpm.AlgSHA256,
			Attributes: tpm.NvWritten | (tpm.NtExtend << tpm.NvNTShift), DataSize: 32},
		0x01407000: {Index: 0x01407000, NameAlg: 0x0012, // unsupported bank
			Attributes: tpm.NvWritten | (tpm.NtExtend << tpm.NvNTShift), DataSize: 32},
	}
	contents := map[uint32][]byte{0x01406000: orig}
	probe := func(h uint32) (tpm.NVPublic, bool) { p, ok := indexes[h]; return p, ok }
	read := func(h uint32, size int) ([]byte, bool) { d, ok := contents[h]; return d, ok }
	rng := rand.New(rand.NewPCG(11, 12))
	plan := PlanTPMNV(probe, read, rng)
	if plan.Skipped["extend-alg"] != 1 {
		t.Fatalf("skips %v", plan.Skipped)
	}
	if len(plan.Rewrites) != 1 || plan.Rewrites[0].Kind != nvKindExtend {
		t.Fatalf("rewrites %+v", plan.Rewrites)
	}
	r := plan.Rewrites[0]
	if len(r.NewBytes) != 32 || string(r.NewBytes) == string(r.OrigBytes) {
		t.Fatalf("extend digest %v", r.NewBytes)
	}
	if r.NameAlg != tpm.AlgSHA256 {
		t.Fatalf("extend NameAlg %#x, want SHA-256", r.NameAlg)
	}
	// Deterministic per seed, like the ordinary rewrites.
	rng2 := rand.New(rand.NewPCG(11, 12))
	plan2 := PlanTPMNV(probe, read, rng2)
	if string(plan2.Rewrites[0].NewBytes) != string(r.NewBytes) {
		t.Fatal("extend digest not deterministic per seed")
	}
}

func TestCounterIncrement(t *testing.T) {
	cur := []byte{0, 0, 0, 0, 0, 0, 0, 5}
	if got := counterIncrement(cur); got[7] != 6 {
		t.Fatalf("increment: %v", got)
	}
	if string(cur) != string([]byte{0, 0, 0, 0, 0, 0, 0, 5}) {
		t.Fatal("counterIncrement mutated its input")
	}
	wrap := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if got := counterIncrement(wrap); string(got) != string(make([]byte, 8)) {
		t.Fatalf("wrap: %v", got)
	}
}

func TestRandomBytesDeterministic(t *testing.T) {
	a := randomBytes(rand.New(rand.NewPCG(5, 6)), 32)
	b := randomBytes(rand.New(rand.NewPCG(5, 6)), 32)
	if len(a) != 32 || string(a) != string(b) {
		t.Fatal("randomBytes not deterministic")
	}
	if string(a) == string(make([]byte, 32)) {
		t.Fatal("all-zero draw (rng collision?)")
	}
	if got := randomBytes(rand.New(rand.NewPCG(5, 6)), 5); len(got) != 5 {
		t.Fatalf("short draw len %d", len(got))
	}
}

func TestExtendDigest(t *testing.T) {
	orig := make([]byte, 32)
	digest := make([]byte, 32)
	for i := range orig {
		orig[i] = byte(i)
		digest[i] = byte(i + 128)
	}
	got := extendDigest(tpm.AlgSHA256, orig, digest)
	want := sha256.Sum256(append(append([]byte{}, orig...), digest...))
	if string(got) != string(want[:]) {
		t.Fatal("SHA-256 extend digest mismatch")
	}
	got1 := extendDigest(tpm.AlgSHA1, orig, digest)
	want1 := sha1.Sum(append(append([]byte{}, orig...), digest...))
	if string(got1) != string(want1[:]) || len(got1) != 20 {
		t.Fatal("SHA-1 extend digest mismatch")
	}
	if extendDigest(0x0012, orig, digest) != nil {
		t.Fatal("unknown bank should yield nil")
	}
	// Order matters: H(orig || digest) != H(digest || orig).
	sumRev := sha256.Sum256(append(append([]byte{}, digest...), orig...))
	if string(got) == string(sumRev[:]) {
		t.Fatal("digest order collision (suspicious)")
	}
}

func TestPlanTPMNVWave4Types(t *testing.T) {
	indexes := map[uint32]tpm.NVPublic{
		0x01408000: {Index: 0x01408000, NameAlg: tpm.AlgSHA256, Attributes: tpm.NvWritten | (tpm.NtBits << tpm.NvNTShift), DataSize: 8},
		0x01409000: {Index: 0x01409000, NameAlg: tpm.AlgSHA256, Attributes: tpm.NvWritten | (tpm.NtPINFail << tpm.NvNTShift), DataSize: 16},
		0x0140A000: {Index: 0x0140A000, NameAlg: tpm.AlgSHA256, Attributes: tpm.NvWritten | (tpm.NtPINPass << tpm.NvNTShift), DataSize: 16},
		0x0140B000: {Index: 0x0140B000, NameAlg: tpm.AlgSHA256, Attributes: tpm.NvWritten | tpm.NvPolicyWrite, DataSize: 16},
		0x0140C000: {Index: 0x0140C000, NameAlg: tpm.AlgSHA256, Attributes: tpm.NvWritten | tpm.NvPlatformCreate, DataSize: 16},
		0x01C00002: {Index: 0x01C00002, NameAlg: tpm.AlgSHA256, Attributes: tpm.NvWritten | tpm.NvPlatformCreate, DataSize: 16},
	}
	contents := map[uint32][]byte{
		0x01408000: {1, 2, 3, 4, 5, 6, 7, 8},
		0x01409000: []byte("PINFAIL123456789"),
		0x0140A000: []byte("PINPASS123456789"),
		0x0140B000: []byte("POLICYWRITE12345"),
		0x0140C000: []byte("PLATFORMCR1234567"),
	}
	probe := func(h uint32) (tpm.NVPublic, bool) { p, ok := indexes[h]; return p, ok }
	read := func(h uint32, size int) ([]byte, bool) { d, ok := contents[h]; return d, ok }
	rng := rand.New(rand.NewPCG(13, 14))
	plan := PlanTPMNV(probe, read, rng)
	if len(plan.Rewrites) != 5 {
		t.Fatalf("rewrites %+v", plan.Rewrites)
	}
	kinds := map[string]int{}
	for _, rw := range plan.Rewrites {
		kinds[rw.Kind]++
	}
	if kinds[nvKindBits] != 1 || kinds[nvKindPin] != 2 || kinds[nvKindPolicy] != 1 || kinds[nvKindPlatformCreate] != 1 {
		t.Fatalf("kinds %v rewrites %+v", kinds, plan.Rewrites)
	}
	if plan.Skipped["platform-create"] != 0 || plan.Skipped["pin-counter"] != 0 || plan.Skipped["policy-index"] != 0 {
		t.Fatalf("skips %v", plan.Skipped)
	}
	// The EK cert index sits past the stride scan's limit; handle enumeration
	// must still skip it as platform-create.
	ek := PlanTPMNVHandles([]uint32{0x01C00002}, probe, read, rng)
	if len(ek.Rewrites) != 0 || ek.Skipped["platform-create"] != 1 {
		t.Fatalf("EK cert plan %+v", ek)
	}
}

func TestDescribeTPMNVKinds(t *testing.T) {
	plan := TPMNVPlan{
		Rewrites: []TPMNVRewrite{
			{Index: 0x01400000, OrigLen: 16},
			{Index: 0x01402000, Kind: nvKindCounter, OrigLen: 8},
			{Index: 0x01406000, Kind: nvKindExtend, OrigLen: 32},
		},
		Skipped: map[string]int{},
	}
	lines := DescribeTPMNV(plan)
	if len(lines) != 3 {
		t.Fatalf("lines %v", lines)
	}
	if !strings.Contains(lines[0], "bytes rewritten") {
		t.Fatalf("ordinary line %q", lines[0])
	}
	if !strings.Contains(lines[1], "counter incremented") {
		t.Fatalf("counter line %q", lines[1])
	}
	if !strings.Contains(lines[2], "extended with a fresh digest") {
		t.Fatalf("extend line %q", lines[2])
	}
}
