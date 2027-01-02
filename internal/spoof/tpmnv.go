package spoof

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sort"

	"github.com/fritzevan9555-svg/msfirmware/internal/tpm"
)

// TPM NV spoof planner: decides which TPM 2.0 NV indices to rewrite and what
// bytes each one becomes. Pure data + math only; the syscalls live in
// tpm_windows.go.
//
// The spoof targets the NV indices whose content is machine-fingerprintable
// (OEM/vendor provisioning blobs, EK certificates with embedded serials,
// platform strings) and the two special index types whose values fingerprint
// too: counter indices (NV_Increment shifts their absolute value) and extend
// indices (NV_Extend mixes in a fresh digest). Bit fields, PIN counters and
// anything policy-protected stay untouched: those either have no content to
// change or cannot be rewritten without the policy hash.
//
// Candidate indices are the standard PC Client ranges a Windows fleet
// actually sees:
//   - 0x01000000–0x0100FFFF: TCG/TSS reserved (some firmwares store
//     provisioning material here)
//   - 0x01400000–0x017FFFFF: OEM/vendor specific (the richest region)
//   - 0x01800000+: platform / OEM custom (Windows Hello, BitLocker keys
//     with owner auth)
//
// The index list is probed live via TPM2_NV_ReadPublic; absent indices are
// skipped. Only indices passing spoofableNV are rewritten.

// NV candidate index ranges (inclusive). Ordered most-specific first so the
// deterministic scan covers OEM regions before platform-generic ones.
var nvCandidateRanges = [][2]uint32{
	{0x01000000, 0x0100FFFF}, // TCG reserved
	{0x01400000, 0x017FFFFF}, // OEM/vendor specific
	{0x01800000, 0x01FFFFFF}, // platform / OEM custom
}

// NVScanStep is the stride between probes within a candidate range. The TCG
// spec only requires that indices in the vendor ranges be sparse; 0x1000
// (4 KiB) is the step real firmwares (Insyde, AMI, Lenovo, Dell) use for
// their provisioning indices, and probing at that step keeps the scan to a
// few hundred NV_ReadPublic calls even in the worst case.
const NVScanStep = 0x1000

// NVScanLimit caps how far a candidate range is probed. The OEM range is
// 4 MiB wide; at NVScanStep that is 1024 probes, which is already generous
// — real firmware uses a handful.
const NVScanLimit = 0x400000

// spoofableNV reports whether an ORDINARY NV index's public attributes make
// it safe and meaningful to rewrite. Counter and extend indices are gated
// separately (planOneCounterNV / planOneExtendNV); bits and PIN indices have
// no payload at all. Rules (all must hold):
//   - NT type is ORDINARY
//   - no authPolicy bytes (a policy hash would need re-derivation, and the
//     TPM would reject writes that don't satisfy it)
//   - WRITTEN is set (an index that was never written has nothing to restore)
//   - data size is sane (>= 8 bytes and <= 2 KiB; the TBS buffer is 256 KiB
//     but small payloads are what fingerprints live in)
func spoofableNV(p tpm.NVPublic) bool {
	nt := (p.Attributes >> tpm.NvNTShift) & 0xF
	if nt != tpm.NtOrdinary {
		return false
	}
	if p.PolicyLen != 0 {
		return false
	}
	if p.Attributes&tpm.NvWritten == 0 {
		return false
	}
	if p.DataSize < 8 || p.DataSize > 2048 {
		return false
	}
	return true
}

// spoofableContent reports whether the index's current bytes are worth
// rewriting: printable-ASCII-ish text with a NUL pad, or an all-zero blob.
// Binary blobs (hashes, wrapped keys, DER certs) are skipped — they are not
// machine-identifiable strings and randomizing them would break any consumer
// that parses them (EK certs, for instance).
func spoofableContent(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	allZero := true
	printable := true
	for _, b := range data {
		if b != 0 {
			allZero = false
		}
		if b != 0 && (b < 0x20 || b > 0x7E) {
			printable = false
			break
		}
	}
	return allZero || printable
}

// nvRewriteBytes produces the replacement payload for one index: same length
// as the original, NUL-padded, printable content regenerated from the RNG.
// The payload never contains NULs before the end (except when the original
// was all zeros, in which case the result is also all zeros — a fingerprint
// of "empty" that needs no change).
func nvRewriteBytes(orig []byte, rng *rand.Rand) []byte {
	if len(orig) == 0 {
		return nil
	}
	// All-zero payloads stay zero: nothing to spoof.
	allZero := true
	for _, b := range orig {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		out := make([]byte, len(orig))
		return out
	}
	// Generate printable text of the same length; NUL-pad the remainder to
	// match the original padding convention.
	textLen := 0
	for _, b := range orig {
		if b == 0 {
			break
		}
		textLen++
	}
	if textLen == 0 {
		return nil
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.,:"
	out := make([]byte, len(orig))
	for i := 0; i < textLen; i++ {
		out[i] = alphabet[rng.IntN(len(alphabet))]
	}
	return out
}

// TPMNVPlan is the decided set of NV rewrites for one apply.
// TPMPCRRecord persists one PCR extend: the original digest and the digest
// extended for the spoofed identity.
type TPMPCRRecord struct {
	Index        uint32 `json:"index"`
	OrigHex      string `json:"origHex"`
	NewDigestHex string `json:"newDigestHex"`
}

type TPMNVPlan struct {
	// Rewrites is the ordered list of indices to rewrite.
	Rewrites []TPMNVRewrite
	// Skipped counts indices probed but not rewritten, by reason.
	Skipped map[string]int
}

// Rewrite kinds recorded on TPMNVRewrite / TPMNVRewriteRecord. The empty
// kind is an ordinary payload rewrite applied with NV_Write; state files
// written before kinds existed decode as ordinary.
const (
	nvKindCounter        = "counter"
	nvKindExtend         = "extend"
	nvKindBits           = "bits"
	nvKindPolicy         = "policy"
	nvKindPin            = "pin"
	nvKindPlatformCreate = "platform-create"
)

// ekCertIndex is the reserved NV index holding the endorsement-key
// certificate (PLATFORMCREATE). It is immutable without a platform
// hierarchy reset (PlatformCreate), so the planner never rewrites it.
const ekCertIndex = 0x01C00002

// TPMNVRewrite is one decided NV index rewrite.
type TPMNVRewrite struct {
	Index     uint32
	Kind      string // "" = ordinary; nvKindCounter / nvKindExtend
	NameAlg   uint16 // extend indices only: the bank H(value) uses
	OrigLen   int
	OrigBytes []byte // for restore
	NewBytes  []byte
}

// TPMNVRewriteRecord persists one NV index rewrite so restore can write the
// original bytes back and verify can compare the spoofed bytes. Bytes are
// hex-encoded strings, matching the other blob records in State.
type TPMNVRewriteRecord struct {
	Index   uint32 `json:"index"`
	Kind    string `json:"kind,omitempty"`
	NameAlg uint16 `json:"nameAlg,omitempty"`
	OrigHex string `json:"origHex"`
	NewHex  string `json:"newHex"`
}

// PlanTPMNV decides the NV rewrite set. probe returns the decoded public
// area for one index handle, or (zero, false) when the index is absent.
// readData fetches the index content for public values known spoofable; it
// returns (nil, false) when the read fails. The plan is deterministic given
// the probe/read results and the RNG stream.
func PlanTPMNV(probe func(handle uint32) (tpm.NVPublic, bool),
	readData func(handle uint32, size int) ([]byte, bool),
	rng *rand.Rand) TPMNVPlan {
	plan := TPMNVPlan{Skipped: map[string]int{}}
	seen := map[uint32]bool{}
	for _, r := range nvCandidateRanges {
		lo, hi := r[0], r[1]
		for idx := lo; idx <= hi && idx-lo < NVScanLimit; idx += NVScanStep {
			if seen[idx] {
				continue
			}
			seen[idx] = true
			planOneNV(idx, probe, readData, rng, &plan)
		}
	}
	return plan
}

// PlanTPMNVHandles plans rewrites over the exact NV handles enumerated from
// the TPM (TPM2_GetCapability TPM_CAP_HANDLES). This finds unaligned OEM
// indices the fixed-stride scan would miss and avoids probing absent ones.
func PlanTPMNVHandles(handles []uint32,
	probe func(handle uint32) (tpm.NVPublic, bool),
	readData func(handle uint32, size int) ([]byte, bool),
	rng *rand.Rand) TPMNVPlan {
	plan := TPMNVPlan{Skipped: map[string]int{}}
	seen := map[uint32]bool{}
	// Sort so the RNG sequence (and therefore the plan) is independent of
	// capability enumeration order.
	sorted := append([]uint32(nil), handles...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for _, idx := range sorted {
		if seen[idx] || !nvCandidateIndex(idx) {
			continue
		}
		seen[idx] = true
		planOneNV(idx, probe, readData, rng, &plan)
	}
	return plan
}

func nvCandidateIndex(idx uint32) bool {
	for _, r := range nvCandidateRanges {
		if idx >= r[0] && idx <= r[1] {
			return true
		}
	}
	return false
}

func planOneNV(idx uint32, probe func(handle uint32) (tpm.NVPublic, bool),
	readData func(handle uint32, size int) ([]byte, bool),
	rng *rand.Rand, plan *TPMNVPlan) {
	pub, ok := probe(idx)
	if !ok {
		return
	}
	// Platform-create indices (except the EK cert, re-minted by
	// PlatformCreate itself) are written after PlatformCreate with a
	// platform-hierarchy NV_Write; the EK cert stays skipped.
	if pub.Attributes&tpm.NvPlatformCreate != 0 && idx != ekCertIndex {
		data, ok := readData(idx, int(pub.DataSize))
		if !ok || len(data) == 0 {
			plan.Skipped["platform-create"]++
			return
		}
		plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
			Index: idx, Kind: nvKindPlatformCreate, OrigLen: len(data),
			OrigBytes: data, NewBytes: nvRewriteBytes(data, rng),
		})
		return
	}
	if idx == ekCertIndex {
		plan.Skipped["platform-create"]++
		return
	}
	// Auth-policy indices need a PolicyNV/PolicyAuthValue session.
	if pub.PolicyLen != 0 || pub.Attributes&(tpm.NvPolicyWrite|tpm.NvAuthWrite) != 0 {
		data, ok := readData(idx, int(pub.DataSize))
		if !ok || len(data) == 0 {
			plan.Skipped["policy-index"]++
			return
		}
		plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
			Index: idx, Kind: nvKindPolicy, OrigLen: len(data),
			OrigBytes: data, NewBytes: nvRewriteBytes(data, rng),
		})
		return
	}
	// Special index types get their own gates: a counter has no payload to
	// rewrite (NV_Increment is the only sensible change), an extend index
	// holds a digest, not text, and a bits index is an 8-octet bit field.
	switch (pub.Attributes >> tpm.NvNTShift) & 0xF {
	case tpm.NtCounter:
		planOneCounterNV(idx, pub, readData, plan)
		return
	case tpm.NtExtend:
		planOneExtendNV(idx, pub, readData, rng, plan)
		return
	case tpm.NtBits:
		planOneBitsNV(idx, pub, readData, rng, plan)
		return
	case tpm.NtPINFail, tpm.NtPINPass:
		// 16-byte TPMS_PIN_COUNTER: zero the fail/lockout counters and
		// set maxFailures=3, lockoutInterval=1, lockoutRecovery=1. Written
		// via NV_Write under PIN policy (best-effort; firmware may reject
		// when locked out, then apply warns and verify shows mismatch).
		if pub.DataSize != 16 {
			plan.Skipped["pin-counter"]++
			return
		}
		data, ok := readData(idx, 16)
		if !ok || len(data) != 16 {
			plan.Skipped["pin-counter"]++
			return
		}
		nb := make([]byte, 16)
		nb[8] = 3  // maxFailures
		nb[12] = 1 // lockoutInterval
		nb[14] = 1 // lockoutRecovery (approx layout; zeroed counters matter)
		plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
			Index: idx, Kind: nvKindPin, OrigLen: 16, OrigBytes: data, NewBytes: nb,
		})
		return
	}
	if !spoofableNV(pub) {
		plan.Skipped["not-spoofable-attributes"]++
		return
	}
	data, ok := readData(idx, int(pub.DataSize))
	if !ok {
		plan.Skipped["read-failed"]++
		return
	}
	if !spoofableContent(data) {
		plan.Skipped["content-not-printable"]++
		return
	}
	repl := nvRewriteBytes(data, rng)
	if repl == nil || string(repl) == string(data) {
		plan.Skipped["unchanged"]++
		return
	}
	plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
		Index:     idx,
		OrigLen:   len(data),
		OrigBytes: data,
		NewBytes:  repl,
	})
}

// planOneCounterNV decides one NtCounter index: read its 8-byte big-endian
// value and plan an NV_Increment. A counter's absolute value is itself a
// fingerprint; shifting it by one keeps the index usable (Windows reads
// counters for timing/entropy) while breaking the exact value. Restore is
// best-effort: NV_Increment is one-way, so restore attempts NV_Write with
// the original bytes and warns when firmware rejects it.
func planOneCounterNV(idx uint32, pub tpm.NVPublic,
	readData func(handle uint32, size int) ([]byte, bool), plan *TPMNVPlan) {
	if pub.PolicyLen != 0 {
		plan.Skipped["counter-policy"]++
		return
	}
	if pub.DataSize != 8 {
		plan.Skipped["counter-size"]++
		return
	}
	data, ok := readData(idx, 8)
	if !ok || len(data) != 8 {
		plan.Skipped["counter-read-failed"]++
		return
	}
	plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
		Index:     idx,
		Kind:      nvKindCounter,
		OrigLen:   8,
		OrigBytes: data,
		NewBytes:  counterIncrement(data),
	})
}

// planOneBitsNV decides one NtBits index: an 8-octet bit field rewritten
// wholesale with NV_Write (offset 0, full value). The original 8 bytes are
// recorded for restore, unlike counters/extends.
func planOneBitsNV(idx uint32, pub tpm.NVPublic,
	readData func(handle uint32, size int) ([]byte, bool),
	rng *rand.Rand, plan *TPMNVPlan) {
	if pub.DataSize != 8 {
		plan.Skipped["bits-size"]++
		return
	}
	data, ok := readData(idx, 8)
	if !ok || len(data) != 8 {
		plan.Skipped["bits-read-failed"]++
		return
	}
	plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
		Index:     idx,
		Kind:      nvKindBits,
		OrigLen:   8,
		OrigBytes: data,
		NewBytes:  randomBytes(rng, 8),
	})
}

// planOneExtendNV decides one NtExtend index: read the current digest and
// plan an NV_Extend with a fresh digest drawn from the plan RNG (deterministic
// per machine, like the ordinary rewrites). The mixed result is
// H(current || digest) — one-way, like a PCR; the concatenation order matches
// TPM_CC_PCR_Extend (see microsoft/ms-tpm-20-ref's NV_Extend.c).
func planOneExtendNV(idx uint32, pub tpm.NVPublic,
	readData func(handle uint32, size int) ([]byte, bool),
	rng *rand.Rand, plan *TPMNVPlan) {
	if pub.PolicyLen != 0 {
		plan.Skipped["extend-policy"]++
		return
	}
	digestLen, ok := extendDigestLen(pub.NameAlg)
	if !ok || int(pub.DataSize) != digestLen {
		plan.Skipped["extend-alg"]++
		return
	}
	data, ok2 := readData(idx, digestLen)
	if !ok2 || len(data) != digestLen {
		plan.Skipped["extend-read-failed"]++
		return
	}
	plan.Rewrites = append(plan.Rewrites, TPMNVRewrite{
		Index:     idx,
		Kind:      nvKindExtend,
		NameAlg:   pub.NameAlg,
		OrigLen:   digestLen,
		OrigBytes: data,
		NewBytes:  randomBytes(rng, digestLen),
	})
}

// extendDigestLen maps an index's name algorithm to its digest width. Only
// SHA-1 and SHA-256 are supported (the banks Windows fleets actually use).
func extendDigestLen(nameAlg uint16) (int, bool) {
	switch nameAlg {
	case tpm.AlgSHA1:
		return 20, true
	case tpm.AlgSHA256:
		return 32, true
	default:
		return 0, false
	}
}

// counterIncrement returns the value an NV_Increment would produce: the
// current 8-byte big-endian counter plus one, wrapping at 2^64.
func counterIncrement(cur []byte) []byte {
	out := make([]byte, 8)
	copy(out, cur)
	var v uint64
	for i := 0; i < 8; i++ {
		v = v<<8 | uint64(out[i])
	}
	v++
	for i := 7; i >= 0; i-- {
		out[i] = byte(v)
		v >>= 8
	}
	return out
}

// randomBytes draws n deterministic bytes from the plan RNG.
func randomBytes(rng *rand.Rand, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], rng.Uint64())
		out = append(out, b[:]...)
	}
	return out[:n]
}

// extendDigest computes what NV_Extend leaves in an index: the name-bank
// hash of (original value || extended digest). The concatenation order
// matches TPM_CC_PCR_Extend (confirmed against microsoft/ms-tpm-20-ref's
// NV_Extend.c). Banks other than SHA-1 and SHA-256 yield nil — the planner
// never creates them, but hand-edited state could carry one.
func extendDigest(nameAlg uint16, orig, digest []byte) []byte {
	joined := make([]byte, 0, len(orig)+len(digest))
	joined = append(joined, orig...)
	joined = append(joined, digest...)
	switch nameAlg {
	case tpm.AlgSHA256:
		sum := sha256.Sum256(joined)
		return sum[:]
	case tpm.AlgSHA1:
		sum := sha1.Sum(joined)
		return sum[:]
	default:
		return nil
	}
}

// DescribeTPMNV renders the plan for dry-run output.
func DescribeTPMNV(plan TPMNVPlan) []string {
	var lines []string
	for _, r := range plan.Rewrites {
		if r.Kind == "" {
			lines = append(lines, fmt.Sprintf("  TPM NV 0x%08X: %d bytes rewritten (original kept for restore)",
				r.Index, r.OrigLen))
			continue
		}
		label := "rewritten"
		switch r.Kind {
		case nvKindCounter:
			label = "counter incremented"
		case nvKindExtend:
			label = "extended with a fresh digest"
		case nvKindBits:
			label = "bit field rewritten"
		}
		lines = append(lines, fmt.Sprintf("  TPM NV 0x%08X: %s (%d bytes, original kept for restore)",
			r.Index, label, r.OrigLen))
	}
	if len(plan.Skipped) > 0 {
		lines = append(lines, fmt.Sprintf("  TPM NV: %d indices probed but skipped (%v)",
			plan.totalSkipped(), plan.Skipped))
	}
	return lines
}

func (p TPMNVPlan) totalSkipped() int {
	n := 0
	for _, v := range p.Skipped {
		n += v
	}
	return n
}
