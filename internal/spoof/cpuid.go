package spoof

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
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
	cpuIdMaxEntries = 16

	cpuIdRegEax = 1 << 0
	cpuIdRegEbx = 1 << 1
	cpuIdRegEcx = 1 << 2
	cpuIdRegEdx = 1 << 3
)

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

// planCPUIDSpoof derives the leaf overrides from a real/spoofed report pair.
// It is pure: the brand leaves come from the report strings, the signature
// leaf from parsing the caption/revision text. Returns nil when nothing is
// spoofable (auto profile keeps the real CPU, so every surface already agrees).
func planCPUIDSpoof(real, spoofed *model.Report) []CpuIdLeafOverride {
	if real == nil || spoofed == nil {
		return nil
	}
	var leaves []CpuIdLeafOverride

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
		RegMask: cpuIdRegEbx | cpuIdRegEcx | cpuIdRegEdx,
	})

	// Topology: leaf 0x80000008 ECX (NC = logical processors - 1, low byte)
	// and leaf 7 subleaf 0 EBX bits 15:0 (max addressable IDs). Patching only
	// the count fields keeps every feature bit real.
	if real.CPU.LogicalProcessors > 0 && spoofed.CPU.LogicalProcessors > 0 &&
		spoofed.CPU.LogicalProcessors != real.CPU.LogicalProcessors {
		threads := uint32(spoofed.CPU.LogicalProcessors - 1)
		leaves = append(leaves, CpuIdLeafOverride{
			Leaf: 0x80000008, RegMask: cpuIdRegEcx, Ecx: threads & 0xFF,
		})
		leaves = append(leaves, CpuIdLeafOverride{
			Leaf: 0x7, RegMask: cpuIdRegEbx, Ebx: threads & 0xFFFF,
		})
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
	if brandChanged || captionChanged {
		if sig, ok := cpuSignatureFromReport(spoofed.CPU); ok {
			leaves = append(leaves, CpuIdLeafOverride{
				Leaf:    0x1,
				RegMask: cpuIdRegEax,
				Eax:     sig,
			})
		}
	}
	return leaves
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
