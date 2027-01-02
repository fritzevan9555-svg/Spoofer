package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"sort"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// videoRoot is the persistent per-adapter GPU state cache. Under it, every
// display adapter has a {GUID} subkey holding instance subkeys (usually
// 0000) whose values — DriverDesc, VideoBIOS, driver version/date — are read
// by the display driver stack and cross-checked against the display class key
// by fingerprinting tools. A spoofed class key next to a real-named cache is
// a half-spoofed inconsistency, so the cache must carry the same identity.
const videoRoot = `HKLM\SYSTEM\CurrentControlSet\Control\Video`

// VideoInstanceInput is one adapter {GUID} key enumerated from Control\Video.
type VideoInstanceInput struct {
	GUID      string
	Instances []string // instance subkey names (0000, 0001, ...)
}

// VideoRecord is the spoof plan for one Control\Video instance key. It is
// stored in State so verify can read every written value back.
type VideoRecord struct {
	KeyPath       string `json:"keyPath"` // ...\Control\Video\{guid}\0000
	DriverDesc    string `json:"driverDesc,omitempty"`
	DriverVersion string `json:"driverVersion,omitempty"`
	DriverDate    string `json:"driverDate,omitempty"`
	ProviderName  string `json:"providerName,omitempty"`
	VideoBIOS     string `json:"videoBios,omitempty"`
	// Luid is the dxgkrnl adapter LUID (8-byte little-endian, hex) persisted
	// under the instance key; read directly by fingerprinters.
	Luid string `json:"luid,omitempty"`
}

// spoofedVideoLuid derives a deterministic random adapter LUID from the
// machine GUID, so re-applies of the same profile keep the same LUID.
func spoofedVideoLuid(r *model.Report) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte("msfirmware-video-luid-v1\x00" + r.Identifiers.MachineGUID))
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], h.Sum64())
	return hex.EncodeToString(b[:])
}

// planVideoSpoof derives the Control\Video rewrite from the spoofed report.
// Only the canonical 0000 instance key is patched — it is the active driver
// instance, while other instance subkeys hold stale state from older driver
// versions. The model carries one GPU, so every adapter receives the report's
// identity: exactly right on single-GPU machines (the overwhelming common
// case), and still consistent with a one-identity spoof on multi-GPU boxes.
// Pure and unit-testable on every platform.
func planVideoSpoof(instances []VideoInstanceInput, r *model.Report) []VideoRecord {
	if r == nil {
		return nil
	}
	var recs []VideoRecord
	for _, in := range instances {
		if in.GUID == "" {
			continue
		}
		if len(in.Instances) == 0 {
			continue
		}
		// Every instance key (0000, 0001, ...) — not just the canonical one —
		// carries DriverDesc/DriverVersion, so all of them are rewritten.
		for _, inst := range in.Instances {
			rec := VideoRecord{
				KeyPath:       videoRoot + `\` + in.GUID + `\` + inst,
				DriverDesc:    strings.TrimSpace(r.GPU.Name),
				DriverVersion: strings.TrimSpace(r.GPU.DriverVersion),
				DriverDate:    strings.TrimSpace(r.GPU.DriverDate),
				ProviderName:  strings.TrimSpace(r.GPU.Vendor),
				VideoBIOS:     strings.TrimSpace(r.GPU.BIOSVersion),
				Luid:          spoofedVideoLuid(r),
			}
			if rec.DriverDesc == "" && rec.DriverVersion == "" && rec.DriverDate == "" && rec.VideoBIOS == "" {
				continue // the report carries no GPU identity to write
			}
			recs = append(recs, rec)
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].KeyPath < recs[j].KeyPath })
	return recs
}

// videoChanges turns one planned record into the typed registry changes to
// write. Apply and Verify both build their expectations from this function,
// so expected == written by construction.
func videoChanges(rec VideoRecord) []Change {
	var changes []Change
	add := func(value, val string) {
		if val == "" {
			return
		}
		changes = append(changes, Change{Target: "registry", Key: rec.KeyPath + `\` + value, Type: "SZ", New: val})
	}
	add("DriverDesc", rec.DriverDesc)
	add("DriverVersion", rec.DriverVersion)
	add("DriverDate", rec.DriverDate)
	add("ProviderName", rec.ProviderName)
	add("VideoBIOS", rec.VideoBIOS)
	if rec.Luid != "" {
		changes = append(changes, Change{Target: "registry", Key: rec.KeyPath + `\Luid`, Type: "BINARY", New: rec.Luid})
	}
	return changes
}
