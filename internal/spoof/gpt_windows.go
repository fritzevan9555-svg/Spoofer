//go:build windows

package spoof

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
)

// ---------------------------------------------------------------------------
// GPT partition-table spoofing — Windows disk I/O
// ---------------------------------------------------------------------------
//
// The pure planning logic lives in gpt.go; this file does the raw sector I/O
// against \\.\PhysicalDriveN and the apply/restore/verify wiring. Every GPT
// disk gets four write locations touched, or the disk becomes internally
// inconsistent (and a stale copy is itself a fingerprint):
//
//   - the primary header (LBA 1) and the backup header (last LBA of the disk),
//     both carrying the new disk GUID and recomputed header CRCs, and
//   - the primary partition-entry table (PartitionEntriesLBA) and the backup
//     table (the backup header's own PartitionEntriesLBA field), both carrying
//     the new partition GUIDs and a recomputed entry CRC.
//
// The 24-byte MountedDevices blobs are patched to the same new partition GUIDs
// by planMountedDevices (deriveGptPartGUID is the single source of truth), so
// the boot-time blob match against the patched table succeeds and the renamed
// volume-GUID links survive the reboot.

// readGPTSector reads one 512-byte LBA of a raw disk. ReadAt/WriteAt address
// an explicit offset instead of the handle's file pointer (see readBootSector).
func readGPTSector(f *os.File, lba uint64) ([]byte, error) {
	buf := make([]byte, gptSectorSize)
	if _, err := f.ReadAt(buf, int64(lba)*gptSectorSize); err != nil {
		return nil, fmt.Errorf("read LBA %d: %w", lba, err)
	}
	return buf, nil
}

// writeGPTSector writes one full 512-byte sector back and flushes it.
func writeGPTSector(f *os.File, lba uint64, sector []byte) error {
	if _, err := f.WriteAt(sector, int64(lba)*gptSectorSize); err != nil {
		return fmt.Errorf("write LBA %d: %w", lba, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("flush LBA %d: %w", lba, err)
	}
	return nil
}

// writeGPTTable writes a whole partition-entry table (which usually spans
// several 512-byte LBAs) starting at the given LBA and flushes it.
func writeGPTTable(f *os.File, lba uint64, table []byte) error {
	if _, err := f.WriteAt(table, int64(lba)*gptSectorSize); err != nil {
		return fmt.Errorf("write partition table at LBA %d: %w", lba, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("flush partition table at LBA %d: %w", lba, err)
	}
	return nil
}

// readGPTTable reads the whole partition-entry table (NumEntries x EntrySize
// bytes) starting at the header's PartitionEntriesLBA.
func readGPTTable(f *os.File, info gptHeaderInfo) ([]byte, error) {
	n := int64(info.NumEntries) * int64(info.EntrySize)
	table := make([]byte, n)
	if _, err := f.ReadAt(table, int64(info.EntriesLBA)*gptSectorSize); err != nil {
		return nil, fmt.Errorf("read partition table at LBA %d: %w", info.EntriesLBA, err)
	}
	return table, nil
}

// readBackupHeader reads and validates the backup GPT header at the last LBA
// of the disk, returning its parsed info, its LBA and the raw sector. Returns
// ok=false when the disk is too small for a backup or the sector is not a
// valid GPT header — a disk with no backup table is legal and simply gets its
// primary side patched.
func readBackupHeader(f *os.File, diskSize uint64) (gptHeaderInfo, uint64, []byte, bool) {
	if diskSize < 3*gptSectorSize {
		return gptHeaderInfo{}, 0, nil, false
	}
	backupLBA := diskSize/gptSectorSize - 1
	sector, err := readGPTSector(f, backupLBA)
	if err != nil {
		return gptHeaderInfo{}, 0, nil, false
	}
	info, ok := parseGPTHeader(sector)
	if !ok {
		return gptHeaderInfo{}, 0, nil, false
	}
	return info, backupLBA, sector, true
}

// gptChangeSummary renders one side of a GPT change for Change reporting.
func gptChangeSummary(diskGUID string, parts int) string {
	s := "disk " + diskGUID
	if parts > 0 {
		s += fmt.Sprintf(", %d partition GUIDs", parts)
	}
	return s
}

// patchGPTHeaderSector applies the disk-GUID rewrite (when diskGUID is
// non-nil) and the CRC bookkeeping to one header sector. The entry-CRC field
// lives INSIDE the header, so the table must already be patched when this
// runs, and the header CRC is computed last.
func patchGPTHeaderSector(sector []byte, diskGUID []byte, table []byte) {
	if diskGUID != nil {
		copy(sector[gptHdrDiskGUIDOff:gptHdrDiskGUIDOff+16], diskGUID)
	}
	binary.LittleEndian.PutUint32(sector[gptHdrEntryCRCOff:gptHdrEntryCRCOff+4], gptEntryCRC(table))
	gptSetHeaderCRC(sector)
}

// applyGPTSpoof rewrites the on-disk GPT of every physical disk that carries a
// valid GPT header: the disk GUID (both header copies) and every used
// partition's unique GUID (both entry tables), with both CRCs recomputed. The
// plan is persisted in st.GptSpoofed so restore can revert it byte-for-byte.
// Disks without a GPT header (MBR, no access) are skipped silently — physical
// drive numbers are dense, so a missing drive is normal.
func applyGPTSpoof(seed string, st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for n := 0; n < 64; n++ {
		f, err := openPhysicalDrive(n)
		if err != nil {
			continue // no such drive or no access
		}
		hdrSector, err := readGPTSector(f, 1)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
			continue
		}
		info, ok := parseGPTHeader(hdrSector)
		if !ok {
			f.Close()
			continue // MBR disk or protective MBR; applyDiskSigPatches owns those
		}
		table, err := readGPTTable(f, info)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
			continue
		}

		// Plan: new disk GUID + a replacement for every used partition GUID.
		newDiskGUID := deriveGptDiskGUID(seed, info.DiskGUID)
		newDiskBytes, diskOK := gptGUIDBytes(newDiskGUID)
		repl := map[string][16]byte{}
		var parts []GptPartRecord
		for i := 0; i < int(info.NumEntries); i++ {
			off := i * int(info.EntrySize)
			if off+gptEntTypeGUIDOff+16 > len(table) {
				break
			}
			if isAllZero(table[off+gptEntTypeGUIDOff : off+gptEntTypeGUIDOff+16]) {
				continue
			}
			old := gptGUIDString(table[off+gptEntUniqueOff : off+gptEntUniqueOff+16])
			newGUID := deriveGptPartGUID(seed, old)
			g, ok := gptGUIDBytes(newGUID)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d entry %d: derived GUID %q did not parse", n, i, newGUID))
				continue
			}
			repl[strings.ToLower(old)] = g
			if strings.ToLower(old) != strings.ToLower(newGUID) {
				parts = append(parts, GptPartRecord{EntryIndex: i, OldGUID: strings.ToUpper(old), NewGUID: newGUID})
			}
		}
		diskChanged := diskOK && strings.ToLower(info.DiskGUID) != strings.ToLower(newDiskGUID)

		if !diskChanged && len(parts) == 0 {
			f.Close()
			continue // nothing would change
		}

		// Patch the entry table first, then the header: the entry-CRC field
		// lives inside the header, so the header CRC must be computed last.
		gptPatchEntryGUIDs(table, int(info.NumEntries), int(info.EntrySize), repl)
		var diskBytes []byte
		if diskChanged {
			diskBytes = newDiskBytes[:]
		}
		patchGPTHeaderSector(hdrSector, diskBytes, table)

		if err := writeGPTSector(f, 1, hdrSector); err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
			continue
		}
		if err := writeGPTTable(f, info.EntriesLBA, table); err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
			continue
		}

		// Backup side: header at the disk's last LBA, table just before it.
		// The backup header's own PartitionEntriesLBA field is authoritative
		// for where its table lives.
		diskSize, err := f.Seek(0, io.SeekEnd)
		if err != nil {
			diskSize = 0
		}
		backupInfo, backupLBA, bhSector, hasBackup := readBackupHeader(f, uint64(diskSize))
		if hasBackup {
			patchGPTHeaderSector(bhSector, diskBytes, table)
			if err := writeGPTSector(f, backupLBA, bhSector); err != nil {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d backup header: %v", n, err))
			}
			if err := writeGPTTable(f, backupInfo.EntriesLBA, table); err != nil {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d backup table: %v", n, err))
			}
		}

		if st != nil {
			rec := GptRecord{DriveIndex: n, Parts: parts}
			if diskChanged {
				rec.OldDiskGUID = strings.ToUpper(info.DiskGUID)
				rec.NewDiskGUID = newDiskGUID
			}
			st.GptSpoofed = append(st.GptSpoofed, rec)
		}
		changes = append(changes, Change{
			Target: "gpt", Key: fmt.Sprintf("PhysicalDrive%d", n),
			Old: gptChangeSummary(strings.ToUpper(info.DiskGUID), len(parts)),
			New: gptChangeSummary(newDiskGUID, len(parts)),
		})
		f.Close()
	}
	return changes, warnings
}

// restoreGPTSpoof reverts the GPT rewrite from the persisted records: the old
// disk GUID and every old partition GUID go back into the primary and backup
// headers/tables, CRCs recomputed. Disks that cannot be opened are warnings,
// not failures.
func restoreGPTSpoof(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for _, rec := range st.GptSpoofed {
		f, err := openPhysicalDrive(rec.DriveIndex)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}
		hdrSector, err := readGPTSector(f, 1)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}
		info, ok := parseGPTHeader(hdrSector)
		if !ok {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: no GPT header to restore", rec.DriveIndex))
			continue
		}
		table, err := readGPTTable(f, info)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}

		// Put the old disk GUID back.
		var oldDiskBytes []byte
		if rec.OldDiskGUID != "" {
			if g, ok := gptGUIDBytes(rec.OldDiskGUID); ok {
				oldDiskBytes = g[:]
			} else {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: stored disk GUID %q did not parse", rec.DriveIndex, rec.OldDiskGUID))
			}
		}
		// Put every old partition GUID back, by entry index.
		for _, p := range rec.Parts {
			g, ok := gptGUIDBytes(p.OldGUID)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d entry %d: stored GUID %q did not parse", rec.DriveIndex, p.EntryIndex, p.OldGUID))
				continue
			}
			if !gptSetEntryGUID(table, p.EntryIndex, int(info.EntrySize), g) {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d entry %d: out of range", rec.DriveIndex, p.EntryIndex))
			}
		}

		patchGPTHeaderSector(hdrSector, oldDiskBytes, table)

		if err := writeGPTSector(f, 1, hdrSector); err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}
		if err := writeGPTTable(f, info.EntriesLBA, table); err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}

		// Backup side, if the disk has one.
		diskSize, err := f.Seek(0, io.SeekEnd)
		if err != nil {
			diskSize = 0
		}
		backupInfo, backupLBA, bhSector, hasBackup := readBackupHeader(f, uint64(diskSize))
		if hasBackup {
			patchGPTHeaderSector(bhSector, oldDiskBytes, table)
			if err := writeGPTSector(f, backupLBA, bhSector); err != nil {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d backup header: %v", rec.DriveIndex, err))
			}
			if err := writeGPTTable(f, backupInfo.EntriesLBA, table); err != nil {
				warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d backup table: %v", rec.DriveIndex, err))
			}
		}
		changes = append(changes, Change{Target: "gpt", Key: fmt.Sprintf("PhysicalDrive%d", rec.DriveIndex), New: "(restored)"})
		f.Close()
	}
	return changes, warnings
}

// verifyGPTSpoof reads the patched GPT structures back from disk and compares
// them with the persisted records: disk GUID, both CRCs, and every partition
// GUID by entry index. Drives that cannot be opened (admin required) are
// skipped, not failed.
func verifyGPTSpoof(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	for _, rec := range st.GptSpoofed {
		f, err := openPhysicalDrive(rec.DriveIndex)
		if err != nil {
			item := VerifyItem{Check: fmt.Sprintf("gpt PhysicalDrive%d", rec.DriveIndex)}
			item.Status = "skipped"
			item.Detail = "cannot open physical drive (administrator required?): " + err.Error()
			items = append(items, item)
			continue
		}
		hdrSector, err := readGPTSector(f, 1)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}
		info, ok := parseGPTHeader(hdrSector)
		if !ok {
			f.Close()
			item := VerifyItem{Check: fmt.Sprintf("gpt PhysicalDrive%d", rec.DriveIndex)}
			item.Status = "mismatch"
			item.Actual = "no GPT header"
			items = append(items, item)
			continue
		}
		table, err := readGPTTable(f, info)
		if err != nil {
			f.Close()
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", rec.DriveIndex, err))
			continue
		}

		// Disk GUID + header CRC.
		item := VerifyItem{Check: fmt.Sprintf("gpt PhysicalDrive%d header", rec.DriveIndex)}
		switch {
		case rec.NewDiskGUID != "" && !strings.EqualFold(info.DiskGUID, rec.NewDiskGUID):
			item.Status = "mismatch"
			item.Expected = rec.NewDiskGUID
			item.Actual = info.DiskGUID
		case !gptHeaderCRCOK(hdrSector):
			item.Status = "mismatch"
			item.Actual = "header CRC invalid"
			item.Detail = "stored header checksum does not match the computed one"
		default:
			item.Status = "ok"
			item.Detail = "disk GUID " + info.DiskGUID
		}
		items = append(items, item)

		// Entry CRC: the stored field must match the CRC of the table as it
		// lies on disk (internal consistency — a torn write is caught here).
		item = VerifyItem{Check: fmt.Sprintf("gpt PhysicalDrive%d entry CRC", rec.DriveIndex), Expected: fmt.Sprintf("%08X", gptEntryCRC(table))}
		stored := fmt.Sprintf("%08X", binary.LittleEndian.Uint32(hdrSector[gptHdrEntryCRCOff:gptHdrEntryCRCOff+4]))
		if stored != item.Expected {
			item.Status = "mismatch"
			item.Actual = stored
		} else {
			item.Status = "ok"
		}
		items = append(items, item)

		// Every patched partition GUID, by entry index.
		for _, p := range rec.Parts {
			item := VerifyItem{Check: fmt.Sprintf("gpt PhysicalDrive%d entry %d", rec.DriveIndex, p.EntryIndex), Expected: p.NewGUID}
			off := p.EntryIndex * int(info.EntrySize)
			if off+gptEntUniqueOff+16 > len(table) {
				item.Status = "skipped"
				item.Detail = "entry index out of range"
				items = append(items, item)
				continue
			}
			got := gptGUIDString(table[off+gptEntUniqueOff : off+gptEntUniqueOff+16])
			if !strings.EqualFold(got, p.NewGUID) {
				item.Status = "mismatch"
				item.Actual = got
				items = append(items, item)
				continue
			}
			item.Status = "ok"
			items = append(items, item)
		}
		f.Close()
	}
	return items, warnings
}

// dryRunGPT reports the GPT changes Apply would make, without writing: for
// every reachable GPT disk, the planned disk-GUID rewrite and partition count.
// Read-only, mirroring applyGPTSpoof's plan exactly.
func dryRunGPT(seed string) ([]Change, []string) {
	var changes []Change
	var warnings []string
	for n := 0; n < 64; n++ {
		f, err := openPhysicalDrive(n)
		if err != nil {
			continue
		}
		hdrSector, err := readGPTSector(f, 1)
		if err != nil {
			f.Close()
			continue
		}
		info, ok := parseGPTHeader(hdrSector)
		if !ok {
			f.Close()
			continue
		}
		table, err := readGPTTable(f, info)
		f.Close()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("PhysicalDrive%d: %v", n, err))
			continue
		}

		newDiskGUID := deriveGptDiskGUID(seed, info.DiskGUID)
		parts := 0
		for _, old := range gptPartitionGUIDs(table, int(info.NumEntries), int(info.EntrySize)) {
			if strings.ToLower(deriveGptPartGUID(seed, old)) != strings.ToLower(old) {
				parts++
			}
		}
		diskChanged := strings.ToLower(info.DiskGUID) != strings.ToLower(newDiskGUID)
		if !diskChanged && parts == 0 {
			continue
		}
		changes = append(changes, Change{
			Target: "gpt", Key: fmt.Sprintf("PhysicalDrive%d", n),
			Old: gptChangeSummary(strings.ToUpper(info.DiskGUID), parts),
			New: gptChangeSummary(newDiskGUID, parts),
		})
	}
	return changes, warnings
}
