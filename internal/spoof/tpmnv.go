package spoof

import (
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
// platform strings) while leaving counters, bit fields, PCR-backed extend
// indices and anything policy-protected untouched: those either have no
// content to change or cannot be rewritten without the policy hash.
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

// spoofableNV reports whether an NV index's public attributes make it safe
// and meaningful to rewrite. Rules (all must hold):
//   - NT type is ORDINARY (counters/bits/extend/PIN have no general payload)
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

// TPMNVRewrite is one decided NV index rewrite.
type TPMNVRewrite struct {
	Index     uint32
	OrigLen   int
	OrigBytes []byte // for restore
	NewBytes  []byte
}

// TPMNVRewriteRecord persists one NV index rewrite so restore can write the
// original bytes back and verify can compare the spoofed bytes. Bytes are
// hex-encoded strings, matching the other blob records in State.
type TPMNVRewriteRecord struct {
	Index   uint32 `json:"index"`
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

// DescribeTPMNV renders the plan for dry-run output.
func DescribeTPMNV(plan TPMNVPlan) []string {
	var lines []string
	for _, r := range plan.Rewrites {
		lines = append(lines, fmt.Sprintf("  TPM NV 0x%08X: %d bytes rewritten (original kept for restore)",
			r.Index, r.OrigLen))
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
