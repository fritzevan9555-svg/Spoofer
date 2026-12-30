package spoof

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// USB serial-descriptor spoofing. Every USB device with an iSerialNumber
// string descriptor exposes it to the whole stack: Device Manager, USBTreeView,
// and anti-cheat kernelside probes all read the same UTF-16LE bytes the
// hardware returns. The registry rewrites cannot reach it — the string lives
// in the device — so the kernel driver's USB filter intercepts
// GET_DESCRIPTOR(String) completions and substitutes the planned serial.
//
// Matching is content-based: the filter compares the returned descriptor
// bytes against the plan's original-serial bytes, exactly like the storage
// filter matches real drive identities. VID/PID ride along in the wire format
// for reporting and disambiguation.
const (
	usbPlanMagic   = "SUSB"
	usbPlanVersion = 1

	// usbSerialMaxRunes bounds one serial: a USB string descriptor caps at
	// bLength 254, so 126 UTF-16 code units plus the 2-byte header.
	usbSerialMaxRunes = 126
	// usbMaxEntries bounds the section.
	usbMaxEntries = 16
)

// UsbSerialOverride is one device's serial substitution. Orig/New are stored
// on the wire as UTF-16LE bytes (no NUL terminator); the filter rewrites the
// descriptor content and fixes bLength/Information when the length changes.
type UsbSerialOverride struct {
	Vid     uint16 `json:"vid"`
	Pid     uint16 `json:"pid"`
	Orig    string `json:"orig"`
	New     string `json:"new"`
	OrigHex string `json:"origHex,omitempty"` // UTF-16LE wire bytes, hex
	NewHex  string `json:"newHex,omitempty"`
}

// UsbSerialSpoofRecord is the persisted USB serial plan. Verify re-reads each
// device's string descriptor through the driver and compares; restore clears
// the driver-side plan.
type UsbSerialSpoofRecord struct {
	Overrides []UsbSerialOverride `json:"overrides"`
}

// USBSerialSpoofFor builds the SUSB section payload. Returns nil for an empty
// plan so the section is skipped in the envelope.
func USBSerialSpoofFor(overrides []UsbSerialOverride) []byte {
	if len(overrides) == 0 {
		return nil
	}
	if len(overrides) > usbMaxEntries {
		overrides = overrides[:usbMaxEntries]
	}
	out := make([]byte, 0, 12)
	hdr := make([]byte, 12)
	copy(hdr[0:4], usbPlanMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], usbPlanVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(overrides)))
	out = append(out, hdr...)
	for _, o := range overrides {
		orig := utf16Wire(o.Orig)
		new_ := utf16Wire(o.New)
		e := make([]byte, 8)
		binary.LittleEndian.PutUint16(e[0:2], o.Vid)
		binary.LittleEndian.PutUint16(e[2:4], o.Pid)
		binary.LittleEndian.PutUint16(e[4:6], uint16(len(orig)))
		binary.LittleEndian.PutUint16(e[6:8], uint16(len(new_)))
		out = append(out, e...)
		out = append(out, orig...)
		out = append(out, new_...)
	}
	return out
}

// ParseUSBSpoof decodes an SUSB section (used by tests and verify).
func ParseUSBSpoof(data []byte) ([]UsbSerialOverride, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("usb plan: truncated header (%d bytes)", len(data))
	}
	if string(data[0:4]) != usbPlanMagic {
		return nil, fmt.Errorf("usb plan: bad magic %q", string(data[0:4]))
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != usbPlanVersion {
		return nil, fmt.Errorf("usb plan: unsupported version %d", v)
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	var out []UsbSerialOverride
	off := 12
	for i := 0; i < count; i++ {
		if off+8 > len(data) {
			return nil, fmt.Errorf("usb plan: entry %d header truncated", i)
		}
		vid := binary.LittleEndian.Uint16(data[off : off+2])
		pid := binary.LittleEndian.Uint16(data[off+2 : off+4])
		origLen := int(binary.LittleEndian.Uint16(data[off+4 : off+6]))
		newLen := int(binary.LittleEndian.Uint16(data[off+6 : off+8]))
		off += 8
		if off+origLen+newLen > len(data) {
			return nil, fmt.Errorf("usb plan: entry %d payload truncated", i)
		}
		out = append(out, UsbSerialOverride{
			Vid:     vid,
			Pid:     pid,
			Orig:    utf16FromWire(data[off : off+origLen]),
			New:     utf16FromWire(data[off+origLen : off+origLen+newLen]),
			OrigHex: hex.EncodeToString(data[off : off+origLen]),
			NewHex:  hex.EncodeToString(data[off+origLen : off+origLen+newLen]),
		})
		off += origLen + newLen
	}
	return out, nil
}

// planUSBSerialSpoof derives the serial substitutions from a real/spoofed
// report pair. Pure. The profile replaces the USB list wholesale and the
// registry rewrites DriverDesc per instance position, so pairing works the
// same way: a real device first joins with a profile entry by VID/PID; a
// device the join cannot pair takes the serial of the first profile entry
// no earlier join claimed. A substitution is emitted only when both sides
// carry usable serials that differ. Generated instance-path tails
// (containing '&', e.g. "5&26A2E0B&0&4") are skipped — they are not
// string-descriptor content — and so are devices whose VID/PID cannot be
// parsed (the wire format reports the pair). Profile entries with no real
// counterpart are not emitted; real devices beyond the profile's list (or
// beyond the 16-entry wire cap) keep their real serials — a documented
// limit. Returns nil when nothing is spoofable.
func planUSBSerialSpoof(real, spoofed *model.Report) []UsbSerialOverride {
	if real == nil || spoofed == nil || len(real.USB) == 0 {
		return nil
	}
	type key struct{ vid, pid uint16 }
	byID := map[key]int{} // VID/PID -> profile index (last entry wins)
	for i, u := range spoofed.USB {
		vid, ok1 := parseHexU16(u.VendorID)
		pid, ok2 := parseHexU16(u.ProductID)
		if !ok1 || !ok2 {
			continue
		}
		byID[key{vid, pid}] = i
	}
	claimed := make([]bool, len(spoofed.USB))
	var out []UsbSerialOverride
	for _, u := range real.USB {
		orig := strings.TrimSpace(u.Serial)
		if orig == "" || strings.Contains(orig, "&") || len([]rune(orig)) > usbSerialMaxRunes {
			continue // generated instance tail or unusable serial
		}
		vid, ok1 := parseHexU16(u.VendorID)
		pid, ok2 := parseHexU16(u.ProductID)
		if !ok1 || !ok2 {
			continue
		}
		idx := -1
		if ci, hit := byID[key{vid, pid}]; hit {
			idx = ci
		} else {
			// Positional fallback: the first profile entry no earlier
			// join claimed.
			for j := range spoofed.USB {
				if !claimed[j] {
					idx = j
					break
				}
			}
		}
		if idx < 0 {
			continue // profile exhausted: the device keeps its real serial
		}
		newSerial := strings.TrimSpace(spoofed.USB[idx].Serial)
		if newSerial == "" || newSerial == orig || len([]rune(newSerial)) > usbSerialMaxRunes {
			continue
		}
		claimed[idx] = true
		out = append(out, UsbSerialOverride{
			Vid:     vid,
			Pid:     pid,
			Orig:    orig,
			New:     newSerial,
			OrigHex: hex.EncodeToString(utf16Wire(orig)),
			NewHex:  hex.EncodeToString(utf16Wire(newSerial)),
		})
	}
	return out
}

// utf16Wire renders a string the way a USB string descriptor carries it:
// UTF-16LE code units, no BOM, no NUL terminator.
func utf16Wire(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

// utf16FromWire decodes UTF-16LE wire bytes back to a string.
func utf16FromWire(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}
