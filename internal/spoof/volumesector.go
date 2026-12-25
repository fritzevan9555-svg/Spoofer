package spoof

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
)

// ---------------------------------------------------------------------------
// Volume serial patching
// ---------------------------------------------------------------------------
//
// The volume serial number that GetVolumeInformationW / Win32_LogicalDisk
// report lives in the filesystem's boot sector, not in the registry:
//
//	NTFS:     "NTFS" signature at 0x03, serial = 8-byte LE QWORD at 0x48
//	          (checksum DWORD at 0x50 — informational only: ReactOS ntfs,
//	          Tuxera's ntfs-3g and the kernel's ntfs3 all declare the field
//	          but never verify it at mount time, so patching the serial
//	          without recomputing the checksum is safe). The API value is
//	          the low 32 bits, reported verbatim (ReactOS ntfs volinfo.c
//	          truncates the 64-bit Vpb->SerialNumber to ULONG the same
//	          way).
//	FAT32:    "FAT32" signature at 0x52, serial = 4-byte LE DWORD at 0x43
//	          (drive/head/signature bytes at 0x40-0x42).
//	FAT12/16: "FAT12"/"FAT16" signature at 0x36, serial = 4-byte LE DWORD
//	          at 0x27.
//	exFAT:    "EXFAT   " signature at 0x03, serial = 4-byte LE DWORD at
//	          0x64. The boot region (12 logical sectors, sector size from
//	          the shift factor at 0x6C) ends with a checksum replicated
//	          across sector 11, so patching the serial invalidates it and
//	          the whole region must be recomputed (exfatWriteBootChecksum).
//
// All values are little-endian on disk and reported verbatim; no half
// exchange happens anywhere. Patching the boot sector takes effect
// immediately for newly opened volume handles; handles opened earlier keep
// the cached value until remounted.
// Offsets verified against ReactOS ntfs/fastfat and Wine kernelbase sources;
// exFAT layout and checksum verified against the Linux kernel's fs/exfat
// (exfat_raw.h, super.c, misc.c) and relan/exfat's mkfs/vbr.c.

const (
	ntfsSigOffset    = 0x03
	fat32SigOffset   = 0x52
	fat1216SigOffset = 0x36
	ntfsSerialOff    = 0x48
	ntfsSerialSize   = 8
	fat32SerialOff   = 0x43 // after drive/head/signature bytes at 0x40-0x42
	fatSerialSize    = 4
	fat1216SerialOff = 0x27
	bootSectorSize   = 512

	exfatSig         = "EXFAT   "
	exfatSigOffset   = 0x03
	exfatSerialOff   = 0x64
	exfatSectBitsOff = 0x6C // sector size = 1 << this byte (9-12 => 512-4096)
	exfatBootSectors = 12   // boot region = 12 logical sectors (ECMA-167)
	exfatMinSectBits = 9
	exfatMaxSectBits = 12
)

// bootSectorLayout describes where a filesystem keeps its serial number.
// All layouts report the on-disk little-endian value verbatim: ReactOS's
// ntfs driver truncates the 64-bit boot-sector QWORD to the 32-bit API
// value (volinfo.c: VolumeSerialNumber = Vpb->SerialNumber), its fastfat
// driver copies the 4-byte Id field straight through (fsctrl.c:
// CopyUchar4(&Vpb->SerialNumber, Id)), and Wine's kernelbase passes the
// driver's DWORD through unchanged. No implementation swaps halves.
type bootSectorLayout struct {
	sigOffset  int
	sig        string
	serialOffs int
	serialSize int
}

var bootSectorLayouts = []bootSectorLayout{
	{ntfsSigOffset, "NTFS", ntfsSerialOff, ntfsSerialSize},
	{fat32SigOffset, "FAT32", fat32SerialOff, fatSerialSize},
	{fat1216SigOffset, "FAT12", fat1216SerialOff, fatSerialSize},
	{fat1216SigOffset, "FAT16", fat1216SerialOff, fatSerialSize},
	{exfatSigOffset, exfatSig, exfatSerialOff, fatSerialSize},
}

// readBootSector reads the first sector of a volume.
//
// ReadAt/WriteAt address an explicit offset (OVERLAPPED on Windows) instead
// of the handle's file pointer: raw ReadFile/WriteFile calls with
// lpOverlapped=nil read/write at the current pointer position and leave it
// advanced, so a read of sector 0 followed by a write would land the write
// in sector 1 and the patched serial would never reach the boot sector.
func readBootSector(f *os.File) ([]byte, error) {
	buf := make([]byte, bootSectorSize)
	if _, err := f.ReadAt(buf, 0); err != nil {
		return nil, fmt.Errorf("read boot sector: %w", err)
	}
	return buf, nil
}

// writeBootSector writes a full sector back at offset 0 and flushes it.
// Sync is FlushFileBuffers on Windows, fsync elsewhere.
func writeBootSector(f *os.File, sector []byte) error {
	if _, err := f.WriteAt(sector, 0); err != nil {
		return fmt.Errorf("write boot sector: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("flush boot sector: %w", err)
	}
	return nil
}

// readBootRegion reads n bytes from the start of a volume. exFAT's boot
// region spans 12 logical sectors (up to 48 KiB at 4 KiB sector size), so
// the 512-byte boot-sector helpers do not cover it.
func readBootRegion(f *os.File, n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, 0); err != nil {
		return nil, fmt.Errorf("read boot region: %w", err)
	}
	return buf, nil
}

// writeBootRegion writes a boot region back at offset 0 and flushes it.
func writeBootRegion(f *os.File, region []byte) error {
	if _, err := f.WriteAt(region, 0); err != nil {
		return fmt.Errorf("write boot region: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("flush boot region: %w", err)
	}
	return nil
}

// exfatSectorSize returns the logical sector size of an exFAT volume from
// the sector-size shift factor at 0x6C (valid range 9-12, i.e. 512-4096).
// The boot-sector field offsets are absolute within sector 0 regardless of
// the sector size, so this is safe to call on a 512-byte read.
func exfatSectorSize(sector []byte) (int, bool) {
	if len(sector) <= exfatSectBitsOff {
		return 0, false
	}
	bits := int(sector[exfatSectBitsOff])
	if bits < exfatMinSectBits || bits > exfatMaxSectBits {
		return 0, false
	}
	return 1 << bits, true
}

// isExFatSector reports whether a boot sector carries the exFAT signature.
// Callers must check the signature before treating a sector as exFAT: the
// sector-size shift byte at 0x6C can hold 9-12 in any filesystem's boot
// sector, and the exFAT write path rewrites the 12-sector region (including
// the checksum-replicated sector 11), which would clobber fields past the
// first 512 bytes of a non-exFAT volume.
func isExFatSector(sector []byte) bool {
	return len(sector) >= exfatSigOffset+len(exfatSig) &&
		string(sector[exfatSigOffset:exfatSigOffset+len(exfatSig)]) == exfatSig
}

// exfatBootChecksum computes the exFAT boot-region checksum: a byte-wise
// rotate-and-add accumulation seeded at 0 over sectors 0 through 10, with
// the vol_flags (0x6A-0x6B) and percent_in_use (0x70) bytes excluded —
// Windows updates those at runtime without recomputing the checksum, which
// is exactly why the format exempts them. Mirrors the Linux kernel's
// exfat_calc_chksum32 (fs/exfat/misc.c) and relan/exfat's
// exfat_vbr_start_checksum/exfat_vbr_add_checksum. Sector 0 has no checksum
// field of its own (bytes 0x0B-0x3F must be zero), so sector 11 is the only
// storage location.
func exfatBootChecksum(region []byte, sectorSize int) (uint32, bool) {
	if sectorSize < bootSectorSize || len(region) < exfatBootSectors*sectorSize {
		return 0, false
	}
	var sum uint32
	for i := 0; i < (exfatBootSectors-1)*sectorSize; i++ {
		// The skipped offsets are absolute: sector 0 starts at 0 and is at
		// least 512 bytes, so 0x6A/0x6B/0x70 always fall inside it.
		if i == 0x6A || i == 0x6B || i == 0x70 {
			continue
		}
		sum = ((sum << 31) | (sum >> 1)) + uint32(region[i])
	}
	return sum, true
}

// exfatWriteBootChecksum recomputes the boot-region checksum after the
// region was modified and stores it: sector 11 holds the final value
// replicated as little-endian DWORDs across the whole sector.
func exfatWriteBootChecksum(region []byte, sectorSize int) error {
	sum, ok := exfatBootChecksum(region, sectorSize)
	if !ok {
		return fmt.Errorf("boot region too short for a %d-byte sector size", sectorSize)
	}
	for i := (exfatBootSectors - 1) * sectorSize; i+4 <= len(region); i += 4 {
		binary.LittleEndian.PutUint32(region[i:], sum)
	}
	return nil
}

// findBootSectorLayout reports the layout for a boot sector's magic bytes.
func findBootSectorLayout(sector []byte) (bootSectorLayout, bool) {
	for _, l := range bootSectorLayouts {
		if l.sigOffset+len(l.sig) <= len(sector) && string(sector[l.sigOffset:l.sigOffset+len(l.sig)]) == l.sig {
			return l, true
		}
	}
	return bootSectorLayout{}, false
}

// parseVolumeSerial reads the serial from a boot sector in the same
// representation GetVolumeInformationW reports: 8 uppercase hex characters.
// The on-disk little-endian value is reported verbatim; for NTFS the API
// value is the low 32 bits of the 64-bit boot-sector QWORD (ReactOS ntfs
// volinfo.c truncates Vpb->SerialNumber the same way).
func parseVolumeSerial(sector []byte) (string, bool) {
	l, ok := findBootSectorLayout(sector)
	if !ok {
		return "", false
	}
	if l.serialOffs+8 > len(sector) {
		return "", false
	}
	v := binary.LittleEndian.Uint64(sector[l.serialOffs : l.serialOffs+8])
	if l.serialSize == 4 {
		v &= 0xFFFFFFFF
	}
	return fmt.Sprintf("%08X", uint32(v)), true
}

// writeVolumeSerial writes an 8-hex-char serial (API representation) into a
// boot sector at the offset implied by the filesystem signature. For NTFS the
// low 4 bytes of the QWORD are replaced; the high 4 bytes are left untouched
// so restore only needs the 32-bit backup value.
func writeVolumeSerial(sector []byte, serial string) error {
	l, ok := findBootSectorLayout(sector)
	if !ok {
		return fmt.Errorf("unrecognized boot sector (not NTFS/FAT/exFAT)")
	}
	if len(serial) != 8 {
		return fmt.Errorf("serial %q is not 8 hex chars", serial)
	}
	v, err := strconv.ParseUint(serial, 16, 32)
	if err != nil {
		return fmt.Errorf("serial %q: %w", serial, err)
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	n := l.serialSize
	if n == 8 {
		// NTFS: replace only the low 4 bytes (what Windows reports); the
		// high 4 bytes stay untouched so restore needs just the 32-bit value.
		n = 4
	}
	copy(sector[l.serialOffs:l.serialOffs+n], b[:n])
	return nil
}
