package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// MountedDevices spoofing
// ---------------------------------------------------------------------------
//
// HKLM\SYSTEM\MountedDevices maps every mounted volume to a unique-id blob and
// carries the drive-letter and volume-GUID symbolic links the mount manager
// created:
//
//	\??\C:                 -> blob   (drive-letter link)
//	\DosDevices\C:         -> blob   (same link, second namespace)
//	\??\Volume{guid}       -> blob   (volume-GUID link)
//
// All three names of one volume share the same blob, and the mount manager
// matches entries BY BLOB, not by name. The blob layout is a packed union
// (ReactOS drivers/storage/partmgr/partmgr.h, BASIC_VOLUME_UNIQUE_ID):
//
//	MBR volume (12 bytes): DWORD disk-signature + QWORD partition-start-offset
//	GPT volume (24 bytes): "DMIO:ID:" (8 bytes) + GUID partition-guid
//
// Two consequences drive the design:
//
//   - Renaming \??\Volume{old} to \??\Volume{new} while keeping the blob
//     survives reboots: at boot partmgr recomputes the unique id from the disk
//     and the mount manager finds the renamed entry by blob, so the new volume
//     GUID name is kept.
//   - MBR blobs must ALSO be patched on disk (PhysicalDrive sector 0, offset
//     0x1B8): partmgr rebuilds the unique id from the disk's signature at every
//     boot, so a registry-only signature change is reverted at the next reboot
//     and the volume is treated as new. GPT blobs are patched in lockstep with
//     the on-disk GPT partition table (gpt.go) — partmgr rebuilds a GPT
//     volume's unique id from the partition GUID on disk, so disk and blob
//     must carry the same new GUID or the volume is treated as new at boot.

const (
	mountedDevicesRoot = `HKLM\SYSTEM\MountedDevices`

	mbrSigOff  = 0x1B8 // MBR disk signature offset in sector 0
	mbrSigSize = 4
)

// MountValueInput is one value enumerated from HKLM\SYSTEM\MountedDevices.
type MountValueInput struct {
	Name string // value name, e.g. `\??\Volume{...}` or `\??\C:`
	Data []byte // raw blob bytes
}

// MountRecord is the planned rewrite of one MountedDevices value. It is
// persisted in State so restore can put every value back and verify can read
// every written value back.
type MountRecord struct {
	Name    string `json:"name"`              // value name as written (after rename)
	OldName string `json:"oldName,omitempty"` // value name before rename ("" when not renamed)
	Type    string `json:"type"`              // registry value type (always BINARY here)
	Data    string `json:"data"`              // hex of the new blob
	OldData string `json:"oldData,omitempty"` // hex of the original blob
}

// DiskSigRecord is one on-disk MBR signature patch: physical-drive index N of
// \\.\PhysicalDriveN whose sector-0 signature at 0x1B8 was rewritten. It is
// persisted in State so restore can revert the on-disk writes.
type DiskSigRecord struct {
	DriveIndex int    `json:"driveIndex"` // N in \\.\PhysicalDriveN
	OldSig     string `json:"oldSig"`     // original signature, 8 hex chars
	NewSig     string `json:"newSig"`     // signature written, 8 hex chars
}

// mountKind classifies a MountedDevices value by its blob layout.
type mountKind int

const (
	mountUnknown mountKind = iota
	mountMBR
	mountGPT
)

// classifyMountBlob reports the blob layout. MBR blobs are 12 bytes; GPT and
// dynamic-disk blobs are 24 bytes starting with the "DMIO:ID:" signature.
func classifyMountBlob(blob []byte) mountKind {
	switch {
	case len(blob) == 12:
		return mountMBR
	case len(blob) == 24 && string(blob[:8]) == "DMIO:ID:":
		return mountGPT
	default:
		return mountUnknown
	}
}

// mbrSignature reads the 12-byte MBR blob's disk signature (LE DWORD).
func mbrSignature(blob []byte) uint32 {
	return binary.LittleEndian.Uint32(blob[0:4])
}

// setMBRSigOverwrite writes sig into a 12-byte MBR blob, keeping the
// partition-start offset (bytes 4..12) untouched.
func setMBRSigOverwrite(blob []byte, sig uint32) []byte {
	out := make([]byte, len(blob))
	copy(out, blob)
	binary.LittleEndian.PutUint32(out[0:4], sig)
	return out
}

// mountSigMap derives the distinct old->new MBR disk-signature map from the
// enumerated MountedDevices values. Each old signature (the DWORD at offset 0
// of a 12-byte MBR blob) maps to a new signature derived from it and the
// machine seed, so every volume of one disk keeps sharing one signature. GPT
// and unknown blobs contribute nothing. Pure and unit-testable.
func mountSigMap(vals []MountValueInput, seed string) map[uint32]uint32 {
	m := map[uint32]uint32{}
	for _, v := range vals {
		if classifyMountBlob(v.Data) != mountMBR {
			continue
		}
		old := mbrSignature(v.Data)
		if _, ok := m[old]; ok {
			continue
		}
		m[old] = deriveMBRSig(seed, old)
	}
	return m
}

// deriveMBRSig derives the spoofed MBR disk signature for old from the machine
// seed. SHA-256 of (seed, old), low 4 bytes little-endian. Deterministic: the
// same profile always yields the same signature for a given old signature.
func deriveMBRSig(seed string, old uint32) uint32 {
	h := sha256.Sum256([]byte("mountsig:" + seed + "|" + fmt.Sprint(old)))
	s := binary.LittleEndian.Uint32(h[0:4])
	if s == 0 {
		// A zero disk signature is treated by Windows as "no signature" and
		// regenerated at boot, which would revert the spoof. Force a nonzero
		// value (only reachable in the astronomically rare case SHA-256 of the
		// seed/old pair yields all-zero low bytes).
		return 1
	}
	return s
}

// planVolumeGUIDRenames is the BitLocker-safe subset of planMountedDevices:
// it renames \??\Volume{guid} links deterministically but leaves every blob's
// bytes untouched, so no on-disk MBR signature / GPT GUID needs to move (the
// mount manager still matches the renamed entry by the unchanged blob).
func planVolumeGUIDRenames(vals []MountValueInput, seed string) []MountRecord {
	var recs []MountRecord
	for _, v := range vals {
		name := strings.TrimSpace(v.Name)
		if !strings.HasPrefix(name, `\??\Volume{`) || !strings.HasSuffix(name, `}`) {
			continue
		}
		guid := name[len(`\??\Volume{`) : len(name)-1]
		if !isValidGUID(guid) {
			continue
		}
		newName := `\??\Volume{` + strings.ToUpper(deterministicGUID("volume:"+seed+"|"+strings.ToLower(guid))) + `}`
		if newName == name {
			continue
		}
		recs = append(recs, MountRecord{
			Name:    newName,
			OldName: name,
			Type:    "BINARY",
			Data:    hex.EncodeToString(v.Data),
			OldData: hex.EncodeToString(v.Data),
		})
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Name < recs[j].Name })
	return recs
}

// planMountedDevices derives the MountedDevices rewrite from the enumerated
// values. Volume-GUID links are renamed to a deterministic GUID derived from
// the old GUID and the machine seed; MBR blobs get a new disk signature derived
// the same way so every volume of one disk shares it; GPT blobs get their
// partition GUID rewritten to the same value the on-disk GPT table will carry
// (deriveGptPartGUID is the single source of truth for that mapping), so the
// boot-time blob match against the patched table succeeds.
//
// The rename and the blob patch are independent: a volume-GUID link is renamed
// even when its blob is GPT, and a drive-letter link is blob-patched without a
// rename. Pure and unit-testable on every platform.
func planMountedDevices(vals []MountValueInput, seed string) []MountRecord {
	sigMap := mountSigMap(vals, seed)
	partGUIDs := map[string]string{} // old GPT partition GUID -> new, cached per value

	var recs []MountRecord
	for _, v := range vals {
		name := strings.TrimSpace(v.Name)
		if name == "" {
			continue
		}
		kind := classifyMountBlob(v.Data)
		newName := name
		// Rename only volume-GUID links; drive-letter links keep their name.
		if strings.HasPrefix(name, `\??\Volume{`) && strings.HasSuffix(name, `}`) {
			guid := name[len(`\??\Volume{`) : len(name)-1]
			if isValidGUID(guid) {
				newGUID := strings.ToUpper(deterministicGUID("volume:" + seed + "|" + strings.ToLower(guid)))
				newName = `\??\Volume{` + newGUID + `}`
			}
		}
		// Patch blobs: MBR signatures via the disk map, GPT partition GUIDs via
		// the shared derivation; dynamic/unknown blobs stay untouched.
		newData := v.Data
		switch kind {
		case mountMBR:
			newData = setMBRSigOverwrite(v.Data, sigMap[mbrSignature(v.Data)])
		case mountGPT:
			old := gptMountGUID(v.Data)
			newGUID, ok := partGUIDs[old]
			if !ok {
				newGUID = deriveGptPartGUID(seed, old)
				partGUIDs[old] = newGUID
			}
			if patched := patchGPTMountBlob(v.Data, newGUID); patched != nil {
				newData = patched
			}
		}
		// Skip values that would not change at all.
		if newName == name && hex.EncodeToString(newData) == hex.EncodeToString(v.Data) {
			continue
		}
		rec := MountRecord{
			Name:    newName,
			Type:    "BINARY",
			Data:    hex.EncodeToString(newData),
			OldData: hex.EncodeToString(v.Data),
		}
		if newName != name {
			rec.OldName = name
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Name < recs[j].Name })
	return recs
}
