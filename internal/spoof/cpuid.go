package spoof

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// CPUID leaf spoofing. Anti-cheat and fingerprinting tools read the CPU
// signature, brand string, and topology straight from the CPUID instruction,
// below every registry/WMI/SMBIOS surface the spoofer already rewrites. The
// kernel driver's hypervisor shim intercepts those CPUID executions and
// substitutes the planned register values, so the spoof holds for boot-time
// readers and for userland probes alike.
//
// The plan is deliberately conservative: only leaves whose spoofed value is
// derivable from the profile are carried. The brand-string leaves
// 0x80000002-0x80000004 are replaced when the profile changes the CPU model,
// and leaf 0x1 (processor signature) when the caption/revision strings parse
// into a coherent family/model/stepping. Everything else keeps reporting the
// real hardware.
const (
	cpuIdPlanMagic   = "SCPD"
	cpuIdPlanVersion = 1

	// cpuIdEntrySize is the fixed wire size of one leaf override:
	// leaf(4) + subleaf(4) + regMask(4) + reserved(4) + EAX..EDX(16).
	cpuIdEntrySize = 32
	// cpuIdMaxEntries bounds the section (the driver stores it fixed-size).
	// 32 covers every leaf the planner can emit at once: vendor + max-leaf +
	// extended max-leaf + 3 brand + hypervisor + merged leaf 1 (signature /
	// ProcessorId EDX / max-addressable-IDs EBX / feature ECX+EDX) + NC +
	// 2 SMT + leaf 7 feature registers + 0x80000001 ECX + clocks + 8 cache.
	cpuIdMaxEntries = 64

	cpuIdRegEax = 1 << 0
	cpuIdRegEbx = 1 << 1
	cpuIdRegEcx = 1 << 2
	cpuIdRegEdx = 1 << 3
)

// cpuIDNativeLeaf reads a real CPUID leaf directly from the chip, bypassing
// the shim. It is a package-level var so tests on the macOS host (which has
// no cpuidLeaf) can inject a fake; Windows init() in
// cpuid_amd64_windows.go / cpuid_other_windows.go wires it to cpuidLeaf.
// Zero-returning by default: with no native read the feature planner is a
// no-op, which is the safe state for a host that cannot read CPUID.
var cpuIDNativeLeaf func(leaf, sub uint32) (eax, ebx, ecx, edx uint32) = func(uint32, uint32) (uint32, uint32, uint32, uint32) { return 0, 0, 0, 0 }

// CpuIdLeafOverride is one CPUID leaf the hypervisor shim should answer with
// the given register values. Registers outside RegMask keep their real value.
type CpuIdLeafOverride struct {
	Leaf    uint32 `json:"leaf"`
	Subleaf uint32 `json:"subleaf"`
	RegMask uint32 `json:"regMask"`
	Eax     uint32 `json:"eax"`
	Ebx     uint32 `json:"ebx"`
	Ecx     uint32 `json:"ecx"`
	Edx     uint32 `json:"edx"`
}

// CpuIdSpoofRecord is the persisted CPUID plan. Verify re-executes each leaf
// in userland (the shim patches every CPUID execution, including ring 3) and
// compares the masked registers; restore clears the driver-side plan.
type CpuIdSpoofRecord struct {
	Leaves []CpuIdLeafOverride `json:"leaves"`
}

// CPUIDSpoofFor builds the SCPD section payload from a leaf plan. Returns nil
// for an empty plan so the section is skipped in the envelope.
func CPUIDSpoofFor(leaves []CpuIdLeafOverride) []byte {
	if len(leaves) == 0 {
		return nil
	}
	if len(leaves) > cpuIdMaxEntries {
		leaves = leaves[:cpuIdMaxEntries]
	}
	out := make([]byte, 0, 12+len(leaves)*cpuIdEntrySize)
	hdr := make([]byte, 12)
	copy(hdr[0:4], cpuIdPlanMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], cpuIdPlanVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(leaves)))
	out = append(out, hdr...)
	for _, l := range leaves {
		e := make([]byte, cpuIdEntrySize)
		binary.LittleEndian.PutUint32(e[0:4], l.Leaf)
		binary.LittleEndian.PutUint32(e[4:8], l.Subleaf)
		binary.LittleEndian.PutUint32(e[8:12], l.RegMask)
		// e[12:16] reserved, stays zero.
		binary.LittleEndian.PutUint32(e[16:20], l.Eax)
		binary.LittleEndian.PutUint32(e[20:24], l.Ebx)
		binary.LittleEndian.PutUint32(e[24:28], l.Ecx)
		binary.LittleEndian.PutUint32(e[28:32], l.Edx)
		out = append(out, e...)
	}
	return out
}

// ParseCPUIDSpoof decodes an SCPD section (used by tests and verify).
func ParseCPUIDSpoof(data []byte) ([]CpuIdLeafOverride, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("cpuid plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != cpuIdPlanMagic {
		return nil, fmt.Errorf("cpuid plan: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != cpuIdPlanVersion {
		return nil, fmt.Errorf("cpuid plan: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	var out []CpuIdLeafOverride
	off := 12
	for i := 0; i < count; i++ {
		if off+cpuIdEntrySize > len(data) {
			return nil, fmt.Errorf("cpuid plan: entry %d truncated", i)
		}
		out = append(out, CpuIdLeafOverride{
			Leaf:    binary.LittleEndian.Uint32(data[off : off+4]),
			Subleaf: binary.LittleEndian.Uint32(data[off+4 : off+8]),
			RegMask: binary.LittleEndian.Uint32(data[off+8 : off+12]),
			Eax:     binary.LittleEndian.Uint32(data[off+16 : off+20]),
			Ebx:     binary.LittleEndian.Uint32(data[off+20 : off+24]),
			Ecx:     binary.LittleEndian.Uint32(data[off+24 : off+28]),
			Edx:     binary.LittleEndian.Uint32(data[off+28 : off+32]),
		})
		off += cpuIdEntrySize
	}
	return out, nil
}

// cpuIDFeatureBit locates one ISA feature bit in a CPUID leaf/register.
type cpuIDFeatureBit struct {
	leaf uint32
	sub  uint32
	reg  uint32
	bit  uint
}

// cpuIDFeatureMap maps a normalized feature string (upper-cased, "_" -> "-")
// from model.CPU.Features to the CPUID bits it claims. Bit positions are
// pinned from Linux cpufeatures.h and the Intel SDM (2026-12-30). Leaf 7
// EBX is purely feature flags; "maximum addressable IDs" lives in leaf 1
// EBX[23:16], not leaf 7. Generic bundle names expand to their constituent
// bits. Unknown strings are skipped gracefully by the planner.
var cpuIDFeatureMap = map[string][]cpuIDFeatureBit{
	"VT-X":          {{1, 0, cpuIdRegEcx, 5}},
	"VMX":           {{1, 0, cpuIdRegEcx, 5}},
	"VTX":           {{1, 0, cpuIdRegEcx, 5}},
	"TXT":           {{1, 0, cpuIdRegEcx, 6}},
	"SMX":           {{1, 0, cpuIdRegEcx, 6}},
	"SSSE3":         {{1, 0, cpuIdRegEcx, 9}},
	"FMA3":          {{1, 0, cpuIdRegEcx, 12}},
	"FMA":           {{1, 0, cpuIdRegEcx, 12}},
	"PCID":          {{1, 0, cpuIdRegEcx, 17}},
	"SSE4.1":        {{1, 0, cpuIdRegEcx, 19}},
	"SSE4.2":        {{1, 0, cpuIdRegEcx, 20}},
	"X2APIC":        {{1, 0, cpuIdRegEcx, 21}},
	"POPCNT":        {{1, 0, cpuIdRegEcx, 23}},
	"TSC-DEADLINE":  {{1, 0, cpuIdRegEcx, 24}},
	"AES-NI":        {{1, 0, cpuIdRegEcx, 25}},
	"XSAVE":         {{1, 0, cpuIdRegEcx, 26}},
	"OSXSAVE":       {{1, 0, cpuIdRegEcx, 27}},
	"AVX":           {{1, 0, cpuIdRegEcx, 28}},
	"F16C":          {{1, 0, cpuIdRegEcx, 29}},
	"RDRAND":        {{1, 0, cpuIdRegEcx, 30}},
	"HYPERVISOR":    {{1, 0, cpuIdRegEcx, 31}},
	"MSR":           {{1, 0, cpuIdRegEdx, 5}},
	"CMOV":          {{1, 0, cpuIdRegEdx, 15}},
	"CLFLUSH":       {{1, 0, cpuIdRegEdx, 19}},
	"FSGSBASE":      {{7, 0, cpuIdRegEbx, 0}},
	"TSC-ADJUST":    {{7, 0, cpuIdRegEbx, 1}},
	"SGX":           {{7, 0, cpuIdRegEbx, 2}},
	"BMI1":          {{7, 0, cpuIdRegEbx, 3}},
	"HLE":           {{7, 0, cpuIdRegEbx, 4}},
	"AVX2":          {{7, 0, cpuIdRegEbx, 5}},
	"SMEP":          {{7, 0, cpuIdRegEbx, 7}},
	"BMI2":          {{7, 0, cpuIdRegEbx, 8}},
	"ERMS":          {{7, 0, cpuIdRegEbx, 9}},
	"INVPCID":       {{7, 0, cpuIdRegEbx, 10}},
	"RTM":           {{7, 0, cpuIdRegEbx, 11}},
	"CQM":           {{7, 0, cpuIdRegEbx, 12}},
	"MPX":           {{7, 0, cpuIdRegEbx, 14}},
	"RDT-A":         {{7, 0, cpuIdRegEbx, 15}},
	"AVX512":        {{7, 0, cpuIdRegEbx, 16}, {7, 0, cpuIdRegEbx, 17}, {7, 0, cpuIdRegEbx, 30}, {7, 0, cpuIdRegEbx, 31}},
	"AVX512F":       {{7, 0, cpuIdRegEbx, 16}},
	"AVX512DQ":      {{7, 0, cpuIdRegEbx, 17}},
	"RDSEED":        {{7, 0, cpuIdRegEbx, 18}},
	"ADX":           {{7, 0, cpuIdRegEbx, 19}},
	"SMAP":          {{7, 0, cpuIdRegEbx, 20}},
	"AVX512IFMA":    {{7, 0, cpuIdRegEbx, 21}},
	"CLFLUSHOPT":    {{7, 0, cpuIdRegEbx, 23}},
	"CLWB":          {{7, 0, cpuIdRegEbx, 24}},
	"INTEL-PT":      {{7, 0, cpuIdRegEbx, 25}},
	"AVX512PF":      {{7, 0, cpuIdRegEbx, 26}},
	"AVX512ER":      {{7, 0, cpuIdRegEbx, 27}},
	"AVX512CD":      {{7, 0, cpuIdRegEbx, 28}},
	"SHA-NI":        {{7, 0, cpuIdRegEbx, 29}},
	"AVX512BW":      {{7, 0, cpuIdRegEbx, 30}},
	"AVX512VL":      {{7, 0, cpuIdRegEbx, 31}},
	"UMIP":          {{7, 0, cpuIdRegEcx, 2}},
	"PKU":           {{7, 0, cpuIdRegEcx, 3}},
	"WAITPKG":       {{7, 0, cpuIdRegEcx, 5}},
	"SHSTK":         {{7, 0, cpuIdRegEcx, 7}},
	"GFNI":          {{7, 0, cpuIdRegEcx, 8}},
	"VAES":          {{7, 0, cpuIdRegEcx, 9}},
	"VPCLMULQDQ":    {{7, 0, cpuIdRegEcx, 10}},
	"TME":           {{7, 0, cpuIdRegEcx, 13}},
	"LA57":          {{7, 0, cpuIdRegEcx, 16}},
	"CLDEMOTE":      {{7, 0, cpuIdRegEcx, 25}},
	"MOVDIRI":       {{7, 0, cpuIdRegEcx, 27}},
	"MOVDIR64B":     {{7, 0, cpuIdRegEcx, 28}},
	"AVX-VNNI":      {{7, 1, cpuIdRegEax, 4}},
	"LASS":          {{7, 1, cpuIdRegEax, 6}},
	"FSRS":          {{7, 1, cpuIdRegEax, 11}},
	"AMX-FP16":      {{7, 1, cpuIdRegEax, 21}},
	"AMX-BF16":      {{7, 1, cpuIdRegEax, 22}},
	"SRBDS-CTRL":    {{7, 1, cpuIdRegEcx, 9}},
	"SERIALIZE":     {{7, 1, cpuIdRegEcx, 14}},
	"AMX":           {{7, 1, cpuIdRegEcx, 24}, {7, 1, cpuIdRegEcx, 25}},
	"AMX-TILE":      {{7, 1, cpuIdRegEcx, 24}},
	"AMX-INT8":      {{7, 1, cpuIdRegEcx, 25}},
	"FLUSH-L1D":     {{7, 1, cpuIdRegEcx, 28}},
	"LAHF-LM":       {{0x80000001, 0, cpuIdRegEcx, 0}},
	"SVM":           {{0x80000001, 0, cpuIdRegEcx, 2}},
	"ABM":           {{0x80000001, 0, cpuIdRegEcx, 5}},
	"SSE4A":         {{0x80000001, 0, cpuIdRegEcx, 6}},
	"MMXEXT":        {{0x80000001, 0, cpuIdRegEdx, 22}},
	"FXSR-OPT":      {{0x80000001, 0, cpuIdRegEdx, 25}},
	"RDTSCP":        {{0x80000001, 0, cpuIdRegEdx, 27}},
	"LM":            {{0x80000001, 0, cpuIdRegEdx, 29}},
	"SME":           {{0x8000001F, 0, cpuIdRegEcx, 0}},
	"SEV":           {{0x8000001F, 0, cpuIdRegEcx, 1}},
	"SEV-ES":        {{0x8000001F, 0, cpuIdRegEcx, 3}},
	"SSE3":          {{1, 0, cpuIdRegEcx, 0}},
	"DCA":           {{1, 0, cpuIdRegEcx, 18}},
	"PAE":           {{1, 0, cpuIdRegEdx, 6}},
	"MCE":           {{1, 0, cpuIdRegEdx, 7}},
	"CX8":           {{1, 0, cpuIdRegEdx, 8}},
	"APIC":          {{1, 0, cpuIdRegEdx, 9}},
	"SEP":           {{1, 0, cpuIdRegEdx, 11}},
	"MTRR":          {{1, 0, cpuIdRegEdx, 12}},
	"PGE":           {{1, 0, cpuIdRegEdx, 13}},
	"MCA":           {{1, 0, cpuIdRegEdx, 14}},
	"PAT":           {{1, 0, cpuIdRegEdx, 16}},
	"PSN":           {{1, 0, cpuIdRegEdx, 21}},
	"CNXT-ID":       {{1, 0, cpuIdRegEdx, 22}},
	"DS-CPL":        {{1, 0, cpuIdRegEdx, 23}},
	"SGX-LC":        {{7, 0, cpuIdRegEdx, 0}},
	"SGX-LC-ENCL":   {{7, 0, cpuIdRegEdx, 1}},
	"PRFCHW":        {{0x80000001, 0, cpuIdRegEcx, 8}},
	"OSVW":          {{0x80000001, 0, cpuIdRegEcx, 13}},
	"XOP":           {{0x80000001, 0, cpuIdRegEcx, 16}},
	"IBS":           {{0x80000001, 0, cpuIdRegEcx, 17}},
	"TBM":           {{0x80000001, 0, cpuIdRegEcx, 21}},
	"TOPOEXT":       {{0x80000001, 0, cpuIdRegEcx, 22}},
	"PERFCTR-CORE":  {{0x80000001, 0, cpuIdRegEcx, 24}},
	"PERFCTR-NB":    {{0x80000001, 0, cpuIdRegEcx, 25}},
	"DBX":           {{0x80000001, 0, cpuIdRegEcx, 26}},
	"PERFCTR-LLC":   {{0x80000001, 0, cpuIdRegEcx, 28}},
	"SYSCALL":       {{0x80000001, 0, cpuIdRegEdx, 11}},
	"NX":            {{0x80000001, 0, cpuIdRegEdx, 20}},
	"MMX":           {{0x80000001, 0, cpuIdRegEdx, 23}},
	"FXSR":          {{0x80000001, 0, cpuIdRegEdx, 24}},
	"PDPE1GB":       {{0x80000001, 0, cpuIdRegEdx, 26}},
	"INVARIANT-TSC": {{0x80000007, 0, cpuIdRegEdx, 8}},
	"3DNOW":         {{0x80000007, 0, cpuIdRegEdx, 31}},
	"3DNOW-EXT":     {{0x80000007, 0, cpuIdRegEdx, 30}},
	"CLZERO":        {{0x80000008, 0, cpuIdRegEdx, 0}},
	"RDPRU":         {{0x80000008, 0, cpuIdRegEdx, 3}},
	"WBNOINVD":      {{0x80000008, 0, cpuIdRegEdx, 9}},
	"IBPB":          {{0x80000008, 0, cpuIdRegEdx, 12}},
	"STIBP":         {{0x80000008, 0, cpuIdRegEdx, 15}},
}

// planCPUIDFeatures derives feature-bit overrides from the spoofed profile's
// feature strings, superset rule: emitted = desired & native. A bit the
// physical chip lacks is never set (setting it would #UD any guest that
// dispatches on it), and native-only bits are zeroed so a reader sees
// exactly the profile's ISA. Returns leaf -> subleaf -> override, grouped
// per (leaf, subleaf) with RegMask union. An entry is emitted only when
// emitted != 0 and emitted != native value.
func planCPUIDFeatures(features []string, vendor string, native func(leaf, sub uint32) (uint32, uint32, uint32, uint32)) map[uint32]map[uint32]CpuIdLeafOverride {
	if len(features) == 0 || native == nil {
		return nil
	}
	type key struct {
		leaf, sub uint32
	}
	type acc struct {
		desired [4]uint32
		present bool
	}
	accs := map[key]*acc{}
	isAMD := strings.Contains(strings.ToLower(vendor), "amd")
	for _, f := range features {
		norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(f), "_", "-"))
		// AMD reports BMI on leaf 0x80000001 ECX (29=BMI1, 22=BMI2), not
		// Intel leaf 7 EBX. Same profile strings, vendor-specific bits.
		if isAMD && (norm == "BMI1" || norm == "BMI2") {
			bit := uint32(29)
			if norm == "BMI2" {
				bit = 22
			}
			k := key{0x80000001, 0}
			a := accs[k]
			if a == nil {
				a = &acc{}
				accs[k] = a
			}
			a.desired[2] |= 1 << bit
			a.present = true
			continue
		}
		for _, b := range cpuIDFeatureMap[norm] {
			k := key{b.leaf, b.sub}
			a := accs[k]
			if a == nil {
				a = &acc{}
				accs[k] = a
			}
			regIdx := 0
			switch b.reg {
			case cpuIdRegEax:
				regIdx = 0
			case cpuIdRegEbx:
				regIdx = 1
			case cpuIdRegEcx:
				regIdx = 2
			case cpuIdRegEdx:
				regIdx = 3
			}
			a.desired[regIdx] |= 1 << b.bit
			a.present = true
		}
	}
	out := map[uint32]map[uint32]CpuIdLeafOverride{}
	for k, a := range accs {
		if !a.present {
			continue
		}
		vals := [4]uint32{}
		vals[0], vals[1], vals[2], vals[3] = native(k.leaf, k.sub)
		entry := CpuIdLeafOverride{Leaf: k.leaf, Subleaf: k.sub}
		for regIdx, mask := range []uint32{cpuIdRegEax, cpuIdRegEbx, cpuIdRegEcx, cpuIdRegEdx} {
			if a.desired[regIdx] == 0 {
				continue
			}
			emitted := a.desired[regIdx] & vals[regIdx]
			if emitted == 0 || emitted == vals[regIdx] {
				continue
			}
			entry.RegMask |= mask
			switch regIdx {
			case 0:
				entry.Eax = emitted
			case 1:
				entry.Ebx = emitted
			case 2:
				entry.Ecx = emitted
			case 3:
				entry.Edx = emitted
			}
		}
		if entry.RegMask == 0 {
			continue
		}
		if out[k.leaf] == nil {
			out[k.leaf] = map[uint32]CpuIdLeafOverride{}
		}
		out[k.leaf][k.sub] = entry
	}
	return out
}

// cpuidMaxLeafForVendor returns the conservative maximum basic/extended leaf
// for a spoofed vendor (Storm Peak 0x10 / 0x80000028, Haswell 0x0D /
// 0x80000008). Advertising a max leaf above the physical chip's is safe for
// the shim (unplanned leaves pass through), advertising a vendor max below
// the profile's leaves would hide them.
func cpuidMaxLeafForVendor(vendor string) (basic, extended uint32, ok bool) {
	v := strings.ToLower(strings.TrimSpace(vendor))
	switch {
	case strings.Contains(v, "intel"):
		return 0x0D, 0x80000008, true
	case strings.Contains(v, "amd"), strings.Contains(v, "authenticamd"):
		return 0x10, 0x80000028, true
	default:
		return 0, 0, false
	}
}

// planCPUIDSpoof derives the leaf overrides from a real/spoofed report pair.
// It is pure: the brand leaves come from the report strings, the signature
// leaf from parsing the caption/revision text. Returns nil when nothing is
// spoofable (auto profile keeps the real CPU, so every surface already agrees).
func planCPUIDSpoof(real, spoofed *model.Report) []CpuIdLeafOverride {
	if real == nil || spoofed == nil {
		return nil
	}
	var leaves []CpuIdLeafOverride

	feat := planCPUIDFeatures(spoofed.CPU.Features, spoofed.CPU.Vendor, cpuIDNativeLeaf)

	// Vendor leaf 0 (EBX, EDX, ECX spell the 12-byte vendor string). Patch
	// the vendor registers and, when the vendor changes, the EAX max basic
	// leaf for the spoofed vendor too — the driver matches first (leaf,
	// subleaf) and breaks, so leaf 0 and 0x80000000 are single merged
	// entries, never two.
	if realVendor, ok := cpuidVendorString(real.CPU.Vendor); ok {
		if spoofVendor, ok2 := cpuidVendorString(spoofed.CPU.Vendor); ok2 && spoofVendor != realVendor {
			leaf0 := CpuIdLeafOverride{
				Leaf:    0,
				RegMask: cpuIdRegEbx | cpuIdRegEcx | cpuIdRegEdx,
				Ebx:     binary.LittleEndian.Uint32([]byte(spoofVendor[0:4])),
				Edx:     binary.LittleEndian.Uint32([]byte(spoofVendor[4:8])),
				Ecx:     binary.LittleEndian.Uint32([]byte(spoofVendor[8:12])),
			}
			ext := CpuIdLeafOverride{Leaf: 0x80000000}
			if basic, extended, ok3 := cpuidMaxLeafForVendor(spoofed.CPU.Vendor); ok3 {
				leaf0.RegMask |= cpuIdRegEax
				leaf0.Eax = basic
				ext.RegMask |= cpuIdRegEax
				ext.Eax = extended
			}
			leaves = append(leaves, leaf0)
			if ext.RegMask != 0 {
				leaves = append(leaves, ext)
			}
		}
	}

	// Brand string leaves 0x80000002-0x80000004: 48 bytes of ASCII, split
	// four registers per 16-byte chunk, exactly as CPUID returns them.
	if real.CPU.Model != "" && spoofed.CPU.Model != "" &&
		!strings.EqualFold(strings.TrimSpace(real.CPU.Model), strings.TrimSpace(spoofed.CPU.Model)) {
		brand := padCPUIDBrand(spoofed.CPU.Model)
		for i := 0; i < 3; i++ {
			off := i * 16
			leaves = append(leaves, CpuIdLeafOverride{
				Leaf:    0x80000002 + uint32(i),
				RegMask: cpuIdRegEax | cpuIdRegEbx | cpuIdRegEcx | cpuIdRegEdx,
				Eax:     binary.LittleEndian.Uint32(brand[off : off+4]),
				Ebx:     binary.LittleEndian.Uint32(brand[off+4 : off+8]),
				Ecx:     binary.LittleEndian.Uint32(brand[off+8 : off+12]),
				Edx:     binary.LittleEndian.Uint32(brand[off+12 : off+16]),
			})
		}
	}

	// Leaf 0x1 EAX signature: only when the profile actually changes the CPU
	// identity — an auto profile keeps the real CPU, so every CPUID surface
	// already agrees and a patch would be noise. Patch when the brand leaves
	// above fired or the caption itself changed; only include when the
	// caption/revision strings parse into a coherent family/model/stepping
	// (fail-safe skip otherwise).
	// Leaf 0x40000000 (hypervisor signature): zero EBX/ECX/EDX so the shim
	// itself reads as bare metal — anti-cheat hypervisor-presence checks
	// (CPUID.40000000 signature != 0) see no hypervisor at all. Always
	// appended, even for auto profiles, so the driver's VMX entry itself
	// stays invisible.
	leaves = append(leaves, CpuIdLeafOverride{
		Leaf:    0x40000000,
		RegMask: cpuIdRegEax | cpuIdRegEbx | cpuIdRegEcx | cpuIdRegEdx,
	})

	// Topology: leaf 0x80000008 ECX (NC = logical processors - 1, low byte).
	// Max addressable IDs live in leaf 1 EBX[23:16] (merged into the single
	// leaf 1 entry below); leaf 7 EBX is purely feature flags and is left
	// to the feature planner, so no topology entry touches leaf 7.
	topologyChanged := real.CPU.LogicalProcessors > 0 && spoofed.CPU.LogicalProcessors > 0 &&
		spoofed.CPU.LogicalProcessors != real.CPU.LogicalProcessors
	if topologyChanged {
		threads := uint32(spoofed.CPU.LogicalProcessors - 1)
		leaves = append(leaves, CpuIdLeafOverride{
			Leaf: 0x80000008, RegMask: cpuIdRegEcx, Ecx: threads & 0xFF,
		})
	}

	// SMT width: leaf 0xB subleaf 0 EBX[15:0] is the logical processors at
	// the SMT level (threads per core) and subleaf 1 EBX[15:0] the cores at
	// the core level. Patching both keeps 0xB enumeration consistent with
	// the 0x80000008 ECX patch above; EDX (the executing CPU's x2APIC ID)
	// stays real — it is per-CPU, not an identity field.
	if real.CPU.ThreadsPerCore > 0 && spoofed.CPU.ThreadsPerCore > 0 &&
		spoofed.CPU.ThreadsPerCore != real.CPU.ThreadsPerCore {
		leaves = append(leaves, CpuIdLeafOverride{
			Leaf: 0xB, Subleaf: 0, RegMask: cpuIdRegEbx,
			Ebx: uint32(spoofed.CPU.ThreadsPerCore),
		})
	}
	if real.CPU.CoresPerSocket > 0 && spoofed.CPU.CoresPerSocket > 0 &&
		spoofed.CPU.CoresPerSocket != real.CPU.CoresPerSocket {
		leaves = append(leaves, CpuIdLeafOverride{
			Leaf: 0xB, Subleaf: 1, RegMask: cpuIdRegEbx,
			Ebx: uint32(spoofed.CPU.CoresPerSocket),
		})
	}

	// Cache geometry: leaves 4 and 0x8000001D mirror the SMBIOS Type 7
	// cache records (see planCacheLeaves). ISA feature bits (leaf 1 ECX,
	// leaf 7, 0x80000001 ECX, 0x8000001F ECX) come from the feature
	// planner below, superset rule: emitted = desired & native, so a bit
	// the physical chip lacks is never set.
	for _, c := range planCacheLeaves(real, spoofed) {
		leaves = append(leaves,
			CpuIdLeafOverride{Leaf: 0x4, Subleaf: c.sub, RegMask: c.mask, Eax: c.eax, Ebx: c.ebx, Ecx: c.ecx},
			CpuIdLeafOverride{Leaf: 0x8000001D, Subleaf: c.sub, RegMask: c.mask, Eax: c.eax, Ebx: c.ebx, Ecx: c.ecx},
		)
	}

	// Clocks: leaf 0x16 (base MHz in EAX, max MHz in EBX) when the profile
	// changes the clocks. Bus MHz (ECX) stays real. One entry only: the
	// hypervisor patches the first matching leaf and breaks.
	{
		clk := CpuIdLeafOverride{Leaf: 0x16}
		if real.CPU.BaseClockMHz > 0 && spoofed.CPU.BaseClockMHz > 0 &&
			spoofed.CPU.BaseClockMHz != real.CPU.BaseClockMHz {
			clk.RegMask |= cpuIdRegEax
			clk.Eax = uint32(math.Round(spoofed.CPU.BaseClockMHz))
		}
		if real.CPU.BoostClockMHz > 0 && spoofed.CPU.BoostClockMHz > 0 &&
			spoofed.CPU.BoostClockMHz != real.CPU.BoostClockMHz {
			clk.RegMask |= cpuIdRegEbx
			clk.Ebx = uint32(math.Round(spoofed.CPU.BoostClockMHz))
		}
		if clk.RegMask != 0 {
			leaves = append(leaves, clk)
		}
	}

	captionChanged := !strings.EqualFold(strings.TrimSpace(real.CPU.Processor), strings.TrimSpace(spoofed.CPU.Processor))
	brandChanged := real.CPU.Model != "" && spoofed.CPU.Model != "" &&
		!strings.EqualFold(strings.TrimSpace(real.CPU.Model), strings.TrimSpace(spoofed.CPU.Model))

	// Leaf 1: ONE merged entry. The driver matches first (leaf, subleaf)
	// and breaks, so signature, max-addressable-IDs, feature bits, and
	// the ProcessorId EDX must all live in a single entry. EBX preserves
	// native [15:0] (CLFLUSH/brand index) and [31:24] (APIC ID), EDX
	// preserves native low-8 bits; only bits 23:16 change on topology.
	leaf1 := CpuIdLeafOverride{Leaf: 0x1}
	if brandChanged || captionChanged {
		if sig, ok := cpuSignatureFromReport(spoofed.CPU); ok {
			leaf1.RegMask |= cpuIdRegEax
			leaf1.Eax = sig
		}
	}
	if topologyChanged {
		_, nativeEBX, _, _ := cpuIDNativeLeaf(1, 0)
		ebx := nativeEBX & 0xFF00FFFF
		if ebx&0xFFFF == 0 {
			ebx = 0x00000800
		}
		ebx |= (uint32(spoofed.CPU.LogicalProcessors-1) << 16) & 0x00FF0000
		leaf1.RegMask |= cpuIdRegEbx
		leaf1.Ebx = ebx
	}
	if fe, ok := feat[1][0]; ok {
		if fe.RegMask&cpuIdRegEcx != 0 {
			leaf1.RegMask |= cpuIdRegEcx
			leaf1.Ecx = fe.Ecx
		}
	}
	realEDX, okR := processorIDHighDword(real.CPU.Serial)
	spoofEDX, okS := processorIDHighDword(spoofed.CPU.Serial)
	if okR && okS && realEDX != spoofEDX {
		_, _, _, nativeEDX := cpuIDNativeLeaf(1, 0)
		leaf1.RegMask |= cpuIdRegEdx
		leaf1.Edx = (spoofEDX & 0xFFFFFF00) | (nativeEDX & 0xFF)
	}
	if leaf1.RegMask != 0 {
		leaves = append(leaves, leaf1)
	}

	// Feature leaves: every planned entry except leaf 1 (merged above),
	// in deterministic leaf order 0x7, 0x80000001, 0x8000001F.
	for _, leaf := range []uint32{0x7, 0x80000001, 0x8000001F} {
		subs, ok := feat[leaf]
		if !ok {
			continue
		}
		for _, sub := range []uint32{0, 1} {
			if e, ok := subs[sub]; ok {
				leaves = append(leaves, e)
			}
		}
	}

	// Leaf 0xD sub-leaf 0: XCR0 (xsave state components). Only when the
	// spoof drops AVX/AVX-512 relative to the real chip: clear YMM/ZMM
	// bits the target lacks; X87/SSE stay. Superset rule: never set
	// bits the chip lacks. Auto (identical features) emits nothing.
	hasFeat := func(fs []string, s string) bool {
		for _, f := range fs {
			if strings.EqualFold(f, s) {
				return true
			}
		}
		return false
	}
	dropAVX := (hasFeat(real.CPU.Features, "AVX") || hasFeat(real.CPU.Features, "AVX2")) &&
		!hasFeat(spoofed.CPU.Features, "AVX") && !hasFeat(spoofed.CPU.Features, "AVX2")
	drop512 := (hasFeat(real.CPU.Features, "AVX512F") || hasFeat(real.CPU.Features, "AVX512")) &&
		!hasFeat(spoofed.CPU.Features, "AVX512F") && !hasFeat(spoofed.CPU.Features, "AVX512")
	if dropAVX || drop512 {
		xcr0, _, _, _ := cpuIDNativeLeaf(0xD, 0)
		if xcr0 != 0 {
			mask := uint32(0x00000003) // X87 + SSE
			feats := spoofed.CPU.Features
			has := func(s string) bool {
				for _, f := range feats {
					if strings.EqualFold(f, s) {
						return true
					}
				}
				return false
			}
			if has("AVX") || has("AVX2") {
				mask |= 0x00000004 // YMM
			}
			if has("AVX512F") || has("AVX512") {
				mask |= 0x00000020 | 0x00000040 | 0x00200000 | 0x00400000 | 0x00800000
			}
			want := xcr0 & mask
			if want != xcr0 {
				leaves = append(leaves, CpuIdLeafOverride{
					Leaf: 0xD, Subleaf: 0, RegMask: cpuIdRegEax, Eax: want,
				})
			}
		}
	}
	// Unplanned leaves: zero every leaf the native chip reports above the
	// planned maxima so a probe of an unplanned leaf reads zeros, not the
	// real silicon. Vendor-change only.
	if _, ok := cpuidVendorString(spoofed.CPU.Vendor); ok && real.CPU.Vendor != "" &&
		!strings.EqualFold(strings.TrimSpace(real.CPU.Vendor), strings.TrimSpace(spoofed.CPU.Vendor)) {
		zeroLeaf := func(leaf uint32) {
			if len(leaves) < cpuIdMaxEntries {
				leaves = append(leaves, CpuIdLeafOverride{
					Leaf: leaf, RegMask: cpuIdRegEax | cpuIdRegEbx | cpuIdRegEcx | cpuIdRegEdx,
				})
			}
		}
		if basicMax, extMax, ok := cpuidMaxLeafForVendor(spoofed.CPU.Vendor); ok {
			if eax, _, _, _ := cpuIDNativeLeaf(0, 0); eax > basicMax {
				for l := basicMax + 1; l <= eax; l++ {
					zeroLeaf(l)
				}
			}
			if eax, _, _, _ := cpuIDNativeLeaf(0x80000000, 0); eax > extMax {
				for l := extMax + 1; l <= eax; l++ {
					zeroLeaf(l)
				}
			}
		}
	}
	return leaves
}

// cpuidVendorString maps a CPU vendor string (Win32_Processor Manufacturer /
// registry identifier) to the 12-byte CPUID leaf 0 vendor string.
func cpuidVendorString(vendor string) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(vendor))
	switch {
	case strings.Contains(v, "intel"):
		return "GenuineIntel", true
	case strings.Contains(v, "amd"), strings.Contains(v, "authenticamd"):
		return "AuthenticAMD", true
	default:
		return "", false
	}
}

// processorIDHighDword extracts the high 32 bits (EDX feature flags) from a
// 16-hex-digit WMI ProcessorId.
func processorIDHighDword(id string) (uint32, bool) {
	s := strings.TrimSpace(id)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s) != 16 {
		return 0, false
	}
	var v uint32
	for i := 0; i < 8; i++ {
		c := s[i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, false
		}
		v = v*16 + d
	}
	return v, true
}

// padCPUIDBrand renders a brand string the way CPUID leaves 0x80000002-4 do:
// ASCII, NUL-padded to exactly 48 bytes.
func padCPUIDBrand(model string) []byte {
	b := make([]byte, 48)
	s := sanitizeStorageStr(model, 48)
	copy(b, s)
	return b
}

// cpuSignatureFromReport derives the CPUID.1 EAX processor signature from the
// Win32_Processor caption ("Intel64 Family 6 Model 151 Stepping 2, ...") and
// falls back to the Version string (hex family-model-stepping encodings vary
// by vendor, so only parse what is unambiguous). ok=false when nothing parses.
//
// The caption carries DISPLAY family/model (the CPUID formula's output), so
// this reconstructs the raw EAX encoding: base family/model in bits 11:8/7:4,
// extended family in bits 27:20, extended model in bits 19:16. Patching EAX
// with only the base bits would silently change the reported CPU on any part
// whose display model exceeds 0xF (e.g. Family 6 Model 183).
func cpuSignatureFromReport(cpu model.CPU) (uint32, bool) {
	family, model_, stepping, ok := parseCPUIDText(cpu.Processor)
	if !ok {
		family, model_, stepping, ok = parseCPUIDText(cpu.Revision)
	}
	if !ok {
		return 0, false
	}
	// Sanity bounds: refuse nonsense so a malformed string can never poison
	// the signature the shim reports forever. Display family tops out at
	// 0xF + 0xFF; display model at (0xF << 4) | 0xF.
	if family > 0x10F || model_ > 0xFF || stepping > 0x0F {
		return 0, false
	}
	// Undo the display encoding. Extended family only applies when the base
	// family is 0xF; extended model only when the base family is 0x6 or 0xF.
	var baseFamily, extFamily, baseModel, extModel uint32
	if family >= 0x0F {
		baseFamily = 0x0F
		extFamily = family - 0x0F
	} else {
		baseFamily = family
	}
	switch baseFamily {
	case 0x06, 0x0F:
		baseModel = model_ & 0x0F
		extModel = model_ >> 4
	default:
		baseModel = model_
	}
	eax := (stepping & 0x0F) | ((baseModel & 0x0F) << 4) | ((baseFamily & 0x0F) << 8) |
		((extModel & 0xF) << 16) | ((extFamily & 0xFF) << 20)
	return eax, true
}

// parseCPUIDText extracts Family/Model/Stepping numbers from a caption-style
// string. Returns ok=false when the "Family N" anchor is missing.
func parseCPUIDText(s string) (family, model_, stepping uint32, ok bool) {
	fields := strings.Fields(s)
	for i, f := range fields {
		switch strings.ToLower(f) {
		case "family":
			if i+1 < len(fields) {
				n, err := parseUintField(fields[i+1])
				if err != nil {
					return 0, 0, 0, false
				}
				family = n
			}
		case "model":
			if i+1 < len(fields) {
				n, err := parseUintField(fields[i+1])
				if err != nil {
					return 0, 0, 0, false
				}
				model_ = n
			}
		case "stepping":
			if i+1 < len(fields) {
				n, err := parseUintField(fields[i+1])
				if err != nil {
					return 0, 0, 0, false
				}
				stepping = n
			}
		}
	}
	if family == 0 {
		return 0, 0, 0, false
	}
	return family, model_, stepping, true
}

// parseUintField parses a plain decimal token (rejects "151,", hex, signs).
func parseUintField(s string) (uint32, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	var n uint32
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad char %q in %q", c, s)
		}
		n = n*10 + uint32(c-'0')
		if n > 0xFFFF {
			return 0, fmt.Errorf("overflow")
		}
	}
	return n, nil
}

// cacheSubleaf is one derived cache entry for leaves 4 / 0x8000001D.
type cacheSubleaf struct {
	sub  uint32
	mask uint32
	eax  uint32
	ebx  uint32
	ecx  uint32
}

// planCacheLeaves derives cache geometry from the spoofed report, mirroring
// the SMBIOS Type 7 cache records so CPUID and SMBIOS agree:
//   - L1 uses the per-core figure smbiosL1CacheKB already computes for Type
//     7, emitted as separate data (type 1) and instruction (type 2)
//     subleaves at the conventional positions 0/1 — every x86 firmware
//     enumerates L1d/L1i in that order and the shim matches entries by
//     (leaf, subleaf).
//   - L2 (subleaf 2) and L3 (subleaf 3) use the level totals Type 7
//     reports, with the EAX sharing fields describing the whole socket.
//
// Geometry inside a level is derived, not measured: line size from the
// profile (CacheLineBytes, 64 when unset), 8 ways, no partitioning. The
// guest's size formula (sets+1)*(ways+1)*(partition+1)*(line+1) then
// reproduces the Type 7 figure exactly, because every size is a KB multiple
// and 8*64 = 512 divides it. Only levels that changed (or that the real
// report does not carry — Windows detection fills no L1/line data) are
// emitted; leaf 0x8000001D mirrors leaf 4 subleaf-for-subleaf.
func planCacheLeaves(real, spoofed *model.Report) []cacheSubleaf {
	if real == nil || spoofed == nil {
		return nil
	}
	line := spoofed.CPU.CacheLineBytes
	if line <= 0 || line > 4096 {
		line = 64
	}
	cores := spoofed.CPU.CoresPerSocket
	if cores < 1 {
		cores = 1
	}
	shareThreads := uint32(0)
	if spoofed.CPU.LogicalProcessors > 1 {
		shareThreads = uint32(spoofed.CPU.LogicalProcessors - 1)
	}
	shareCores := uint32(0)
	if cores > 1 {
		shareCores = uint32(cores - 1)
	}
	changed := func(spoofKB, realKB float64) bool {
		return spoofKB > 0 && (realKB <= 0 || realKB != spoofKB)
	}
	var out []cacheSubleaf
	if kb := smbiosL1CacheKB(spoofed); kb > 0 && changed(spoofed.CPU.L1CacheKB, real.CPU.L1CacheKB) {
		size := uint64(kb) * 1024
		out = append(out, cacheEntry(0, 1, 1, size, line, 0, 0)) // L1 data
		out = append(out, cacheEntry(1, 2, 1, size, line, 0, 0)) // L1 instruction
	}
	if changed(spoofed.CPU.L2CacheKB, real.CPU.L2CacheKB) {
		size := uint64(spoofed.CPU.L2CacheKB+0.5) * 1024
		out = append(out, cacheEntry(2, 1, 2, size, line, shareThreads, shareCores)) // L2
	}
	if changed(spoofed.CPU.L3CacheKB, real.CPU.L3CacheKB) {
		size := uint64(spoofed.CPU.L3CacheKB+0.5) * 1024
		out = append(out, cacheEntry(3, 3, 3, size, line, shareThreads, shareCores)) // L3
	}
	return out
}

// cacheEntry builds one cache subleaf at sub-leaf position sub. typ/level
// identify the cache (leaf 4 EAX bits 4:0 / 7:5); shareThreads/shareCores
// are the EAX "maximum threads (cores) sharing this cache" fields, already
// minus one. ways is fixed at 8 and partitioning off: the guest's size
// formula reproduces size exactly for any KB-multiple size with line 64.
func cacheEntry(sub, typ, level uint32, size uint64, line int, shareThreads, shareCores uint32) cacheSubleaf {
	const ways = uint64(8)
	sets := size / (ways * uint64(line))
	if sets < 1 {
		sets = 1
	}
	eax := typ | (level << 5) | (1 << 8)         // self-initializing
	eax |= (shareThreads & 0xFFF) << 14          // bits 25:14
	eax |= (shareCores & 0x3F) << 26             // bits 31:26
	ebx := uint32(line-1) | uint32((ways-1)<<22) // partition field = 0
	return cacheSubleaf{
		sub:  sub,
		mask: cpuIdRegEax | cpuIdRegEbx | cpuIdRegEcx,
		eax:  eax,
		ebx:  ebx,
		ecx:  uint32(sets - 1),
	}
}
