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
//	          (checksum DWORD at 0x50). The API value is the low 32 bits,
//	          reported verbatim (ReactOS ntfs volinfo.c truncates the
//	          64-bit Vpb->SerialNumber to ULONG the same way).
//	FAT32:    "FAT32" signature at 0x52, serial = 4-byte LE DWORD at 0x43
//	          (drive/head/signature bytes at 0x40-0x42).
//	FAT12/16: "FAT12"/"FAT16" signature at 0x36, serial = 4-byte LE DWORD
//	          at 0x27.
//
// All values are little-endian on disk and reported verbatim; no half
// exchange happens anywhere. exFAT stores the serial in a directory entry
// and is skipped. Patching the boot sector takes effect immediately for
// newly opened volume handles; handles opened earlier keep the cached value
// until remounted.
// Offsets verified against ReactOS ntfs/fastfat and Wine kernelbase sources.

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
		return fmt.Errorf("unrecognized boot sector (not NTFS/FAT)")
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
