package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"strings"
)

// ---------------------------------------------------------------------------
// GPT partition-table spoofing
// ---------------------------------------------------------------------------
//
// A GPT disk carries two GUID fingerprints besides the MBR signature:
//
//   - the disk GUID (header offset 0x38), which ReactOS's partmgr embeds in
//     every GPT partition's PnP instance id (S<disk-GUID>_O<off>_L<len>), and
//   - the per-partition unique GUID (entry offset 0x10), which partmgr turns
//     into the volume's 24-byte "DMIO:ID:"+GUID unique id — the same blob the
//     mount manager caches in HKLM\SYSTEM\MountedDevices.
//
// Boot-time consistency requires both to move together: partmgr rebuilds the
// unique id FROM DISK at every boot and the mount manager matches the cached
// MountedDevices entry BY BLOB. So this wave rewrites the on-disk partition
// GUIDs (primary AND backup tables, plus both header copies for the disk GUID)
// and patches the 24-byte blobs to the very same new GUIDs, exactly like the
// MBR disk-signature wave does for its blobs.
//
// Layout pinned from the UEFI spec, gptfdisk's gpt.cc and ReactOS's partmgr:
//
//	GPT header (LBA 1, 512-byte sector):
//	  0x00 signature "EFI PART", 0x0C headerSize (usually 92),
//	  0x10 headerCRC32, 0x30 LastUsableLBA, 0x38 DiskGUID (16 bytes),
//	  0x48 PartitionEntriesLBA (usually 2), 0x50 NumPartitionEntries,
//	  0x54 SizeOfPartitionEntry (usually 128), 0x58 PartitionEntryCRC32
//	Partition entry (128 bytes):
//	  0x00 PartitionTypeGUID, 0x10 UniquePartitionGUID (the fingerprint),
//	  0x20 FirstLBA, 0x28 LastLBA, 0x30 Attributes, 0x38 Name (UTF-16LE)
//
// GUIDs are mixed-endian: the first three fields little-endian, the last eight
// bytes big-endian (same layout .NET's System.Guid serializes). The CRC-32 is
// the IEEE 802.3 polynomial with init/final 0xFFFFFFFF — Go's
// hash/crc32.ChecksumIEEE. The header CRC covers the first headerSize bytes
// with the headerCRC field itself zeroed; the entry CRC covers the whole
// table. The backup header sits at the last LBA of the disk and its entry
// table immediately before it — a stale backup is itself detectable, so both
// copies are rewritten.

const (
	gptSectorSize   = 512 // GPT structures always live in 512-byte LBAs, even on 4Kn disks
	gptHeaderSigOff = 0x00
	gptHeaderSize   = 92 // minimum header size per spec; real headers use exactly this

	gptHdrSigOff        = 0x00 // "EFI PART" (8 bytes)
	gptHdrHeaderSizeOff = 0x0C
	gptHdrCRCOff        = 0x10
	gptHdrMyLBAAOff     = 0x18
	gptHdrAltLBAAOff    = 0x20
	gptHdrFirstUsable   = 0x28
	gptHdrLastUsable    = 0x30
	gptHdrDiskGUIDOff   = 0x38 // 16 bytes
	gptHdrEntriesLBAOff = 0x48
	gptHdrNumEntriesOff = 0x50
	gptHdrEntrySizeOff  = 0x54
	gptHdrEntryCRCOff   = 0x58

	gptEntTypeGUIDOff = 0x00 // 16 bytes; all-zero entries are free slots
	gptEntUniqueOff   = 0x10 // 16 bytes — the fingerprint this wave rewrites
	gptEntFirstLBAOff = 0x20
	gptEntLastLBAOff  = 0x28
	gptEntAttrOff     = 0x30

	gptSigString = "EFI PART"
)

// gptHeaderInfo is the parsed subset of a GPT header the planner and writer
// need: where the entry table lives, how big it is, and the disk GUID.
type gptHeaderInfo struct {
	HeaderSize    uint32
	EntriesLBA    uint64
	NumEntries    uint32
	EntrySize     uint32
	DiskGUID      string // lowercase RFC 4122 form
	LastUsableLBA uint64
}

// parseGPTHeader validates a 512-byte sector as a GPT header and extracts the
// planning fields. It does not verify the header CRC (the writer recomputes it
// after patching and verify re-checks it), only the structural bounds.
func parseGPTHeader(sector []byte) (gptHeaderInfo, bool) {
	if len(sector) < gptHdrHeaderSizeOff+4 || string(sector[gptHdrSigOff:gptHdrSigOff+8]) != gptSigString {
		return gptHeaderInfo{}, false
	}
	hdrSize := binary.LittleEndian.Uint32(sector[gptHdrHeaderSizeOff : gptHdrHeaderSizeOff+4])
	if hdrSize < gptHeaderSize || int(hdrSize) > len(sector) {
		return gptHeaderInfo{}, false
	}
	num := binary.LittleEndian.Uint32(sector[gptHdrNumEntriesOff : gptHdrNumEntriesOff+4])
	esz := binary.LittleEndian.Uint32(sector[gptHdrEntrySizeOff : gptHdrEntrySizeOff+4])
	// Bound the table so a corrupt header cannot ask for an absurd allocation.
	// 128 entries x 128 bytes is the Windows maximum; 4096x128 leaves room for
	// larger tables while capping the buffer at 512 KiB.
	if num == 0 || esz < 128 || uint64(num)*uint64(esz) > 1<<19 {
		return gptHeaderInfo{}, false
	}
	if int(gptHdrLastUsable)+8 > len(sector) {
		return gptHeaderInfo{}, false
	}
	return gptHeaderInfo{
		HeaderSize:    hdrSize,
		EntriesLBA:    binary.LittleEndian.Uint64(sector[gptHdrEntriesLBAOff : gptHdrEntriesLBAOff+8]),
		NumEntries:    num,
		EntrySize:     esz,
		DiskGUID:      gptGUIDString(sector[gptHdrDiskGUIDOff : gptHdrDiskGUIDOff+16]),
		LastUsableLBA: binary.LittleEndian.Uint64(sector[gptHdrLastUsable : gptHdrLastUsable+8]),
	}, true
}

// gptGUIDBytes parses an RFC 4122 GUID string (braces optional, any case) into
// the 16-byte mixed-endian form GPT stores: Data1/Data2/Data3 little-endian,
// Data4 verbatim.
func gptGUIDBytes(s string) ([16]byte, bool) {
	var out [16]byte
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "{"), "}")
	if len(s) != 36 {
		return out, false
	}
	hexs := strings.NewReplacer("-", "").Replace(s)
	b, err := hex.DecodeString(hexs)
	if err != nil {
		return out, false
	}
	// b is in text order: b[0:4]=Data1, b[4:6]=Data2, b[6:8]=Data3, b[8:16]=Data4.
	out[0], out[1], out[2], out[3] = b[3], b[2], b[1], b[0]
	out[4], out[5] = b[5], b[4]
	out[6], out[7] = b[7], b[6]
	copy(out[8:], b[8:])
	return out, true
}

// gptGUIDString renders 16 mixed-endian GPT GUID bytes in lowercase RFC 4122
// form. Returns "" for the wrong length.
func gptGUIDString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// gptHeaderCRC computes the header checksum: CRC-32 (IEEE) over the first
// headerSize bytes of the sector with the headerCRC field itself zeroed, per
// the spec's "crc32 of the header with the checksum field set to zero".
func gptHeaderCRC(sector []byte) (uint32, bool) {
	if len(sector) < gptHdrHeaderSizeOff+4 {
		return 0, false
	}
	hdrSize := int(binary.LittleEndian.Uint32(sector[gptHdrHeaderSizeOff : gptHdrHeaderSizeOff+4]))
	if hdrSize < gptHeaderSize || hdrSize > len(sector) {
		return 0, false
	}
	buf := make([]byte, hdrSize)
	copy(buf, sector[:hdrSize])
	for i := gptHdrCRCOff; i < gptHdrCRCOff+4; i++ {
		buf[i] = 0
	}
	return crc32.ChecksumIEEE(buf), true
}

// gptEntryCRC computes the partition-entry-table checksum over the table bytes.
func gptEntryCRC(table []byte) uint32 { return crc32.ChecksumIEEE(table) }

// gptSetHeaderCRC writes a freshly computed header CRC into a header sector.
func gptSetHeaderCRC(sector []byte) {
	if crc, ok := gptHeaderCRC(sector); ok {
		binary.LittleEndian.PutUint32(sector[gptHdrCRCOff:gptHdrCRCOff+4], crc)
	}
}

// gptHeaderCRCOK reports whether a header sector's stored CRC matches its
// computed one. Used by verify.
func gptHeaderCRCOK(sector []byte) bool {
	stored := binary.LittleEndian.Uint32(sector[gptHdrCRCOff : gptHdrCRCOff+4])
	computed, ok := gptHeaderCRC(sector)
	return ok && stored == computed
}

// gptPartitionGUIDs lists the unique GUIDs of the USED entries (a slot with an
// all-zero PartitionTypeGUID is free and skipped) in table order.
func gptPartitionGUIDs(table []byte, numEntries, entrySize int) []string {
	var out []string
	for i := 0; i < numEntries; i++ {
		off := i * entrySize
		if off+gptEntTypeGUIDOff+16 > len(table) {
			break
		}
		if isAllZero(table[off+gptEntTypeGUIDOff : off+gptEntTypeGUIDOff+16]) {
			continue
		}
		out = append(out, gptGUIDString(table[off+gptEntUniqueOff:off+gptEntUniqueOff+16]))
	}
	return out
}

// gptPatchEntryGUIDs rewrites the UniquePartitionGUID of every used entry whose
// GUID appears in repl (keyed by lowercase RFC form) with the replacement
// GUID's mixed-endian bytes, and returns how many entries changed. Entries
// absent from repl — free slots and partitions with no mounted volume — keep
// their GUIDs, and the table is never mutated in place beyond those writes.
func gptPatchEntryGUIDs(table []byte, numEntries, entrySize int, repl map[string][16]byte) int {
	patched := 0
	for i := 0; i < numEntries; i++ {
		off := i * entrySize
		if off+gptEntUniqueOff+16 > len(table) {
			break
		}
		if isAllZero(table[off+gptEntTypeGUIDOff : off+gptEntTypeGUIDOff+16]) {
			continue
		}
		old := gptGUIDString(table[off+gptEntUniqueOff : off+gptEntUniqueOff+16])
		newB, ok := repl[strings.ToLower(old)]
		if !ok {
			continue
		}
		cur := table[off+gptEntUniqueOff : off+gptEntUniqueOff+16]
		if string(cur) == string(newB[:]) {
			continue
		}
		copy(cur, newB[:])
		patched++
	}
	return patched
}

// gptSetEntryGUID writes one entry's unique GUID by entry index.
func gptSetEntryGUID(table []byte, entryIndex, entrySize int, g [16]byte) bool {
	off := entryIndex * entrySize
	if off+gptEntUniqueOff+16 > len(table) {
		return false
	}
	copy(table[off+gptEntUniqueOff:off+gptEntUniqueOff+16], g[:])
	return true
}

// gptSetDiskGUID writes the disk GUID into a header sector at 0x38.
func gptSetDiskGUID(sector []byte, g [16]byte) {
	copy(sector[gptHdrDiskGUIDOff:gptHdrDiskGUIDOff+16], g[:])
}

// isAllZero reports whether b is entirely zero bytes.
func isAllZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// deriveGptPartGUID derives the spoofed GPT partition GUID for old (lowercase
// RFC form) from the machine seed: SHA-256 of (seed, old), v4-shaped, upper
// case for display. Deterministic — the same profile always yields the same
// partition GUID for a given old GUID. Shared by the on-disk table patch and
// the MountedDevices 24-byte blob patch so disk and registry can never drift.
func deriveGptPartGUID(seed string, old string) string {
	return strings.ToUpper(deterministicGUID("gptpart:" + seed + "|" + strings.ToLower(old)))
}

// deriveGptDiskGUID derives the spoofed GPT disk GUID the same way, under its
// own domain prefix so a partition GUID can never collide with its disk's.
func deriveGptDiskGUID(seed string, old string) string {
	return strings.ToUpper(deterministicGUID("gptdisk:" + seed + "|" + strings.ToLower(old)))
}

// GptPartRecord is one on-disk partition-entry GUID patch: entry i of
// PhysicalDriveN's GPT table moved from OldGUID to NewGUID. Persisted in
// State.GptSpoofed so restore can put every entry back by index.
type GptPartRecord struct {
	EntryIndex int    `json:"entryIndex"`
	OldGUID    string `json:"oldGUID"` // original partition GUID, uppercase RFC form
	NewGUID    string `json:"newGUID"` // spoofed partition GUID
}

// GptRecord is one physical drive's GPT spoof: the disk-GUID rewrite plus
// every partition-entry GUID patch on that drive. Restore rebuilds both the
// primary and backup tables and both header copies from these records, so the
// on-disk state returns to its exact pre-spoof condition.
type GptRecord struct {
	DriveIndex  int             `json:"driveIndex"`
	OldDiskGUID string          `json:"oldDiskGUID,omitempty"` // "" when the disk GUID did not change
	NewDiskGUID string          `json:"newDiskGUID,omitempty"`
	Parts       []GptPartRecord `json:"parts"`
}

// patchGPTMountBlob rewrites the partition GUID of a 24-byte "DMIO:ID:" blob.
// Returns nil when the blob is not a GPT blob or the GUID does not parse.
func patchGPTMountBlob(blob []byte, newGUID string) []byte {
	if len(blob) != 24 || string(blob[:8]) != "DMIO:ID:" {
		return nil
	}
	g, ok := gptGUIDBytes(newGUID)
	if !ok {
		return nil
	}
	out := make([]byte, 24)
	copy(out, blob[:8])
	copy(out[8:], g[:])
	return out
}

// gptMountGUID extracts the partition GUID (lowercase RFC form) from a 24-byte
// GPT blob, or "" when the blob is not one.
func gptMountGUID(blob []byte) string {
	if len(blob) != 24 || string(blob[:8]) != "DMIO:ID:" {
		return ""
	}
	return gptGUIDString(blob[8:])
}

// gptSectorCount rounds n bytes up to whole 512-byte sectors.
func gptSectorCount(n uint64) uint64 { return (n + gptSectorSize - 1) / gptSectorSize }
