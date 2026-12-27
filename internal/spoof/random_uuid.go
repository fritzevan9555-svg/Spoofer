// SPDX-License-Identifier: MIT
// Copyright (c) 2026 fritzevan9555-svg
//
// randSystemUUID and the SMBIOS identity plausibility helpers. Kept in their
// own file so the random-identity generators stay auditable: every value a
// strict observer could compare against "what real firmware emits" lives here.
package spoof

import (
	"fmt"
	mrand "math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// uuidEpochOffset is the number of 100ns ticks between the RFC 4122 epoch
// (1582-10-15 00:00:00) and the Unix epoch (1970-01-01 00:00:00 UTC).
const uuidEpochOffset int64 = 122192928000000000

// randSystemUUID generates a factory-plausible SMBIOS system UUID.
//
// Real firmware does not emit random hex: SMBIOS UUIDs are version-1 (DCE)
// UUIDs stamped at firmware-build time, with the node half copied from the
// primary LAN adapter's burned-in MAC. A bare random 32-hex string fails
// every one of those checks — 15 of 16 version nibbles and 12 of 16 variant
// prefixes never occur in the wild — so this helper reproduces the real
// construction:
//
//   - version nibble 1 (the form physical firmware and most VMs emit),
//   - DCE variant bits (top two bits of clock_seq are always 10),
//   - a timestamp no later than the BIOS release date (the UUID is stamped
//     when the firmware image is built, before the board ships),
//   - the node half equal to the primary adapter's universal/unicast MAC.
//
// The output is the canonical 8-4-4-4-12 lowercase form WMI and dmidecode
// print, so every read path (profile JSON, SMBIOS patch, WMI read-back)
// reports the same shape. biosDate uses the MM/DD/YYYY form randomBIOS
// produces; an empty or unparseable date falls back to a recent window.
func randSystemUUID(rng *mrand.Rand, biosDate, nodeMAC string) string {
	// Anchor the stamp window so it ends the day before the BIOS release:
	// a UUID newer than its own BIOS would be a contradiction.
	end := time.Date(2025, 6, 30, 0, 0, 0, 0, time.UTC)
	if d, err := time.Parse("01/02/2006", biosDate); err == nil {
		end = d.AddDate(0, 0, -1)
	}
	start := end.AddDate(-8, 0, 0) // no board ships with a decades-old UUID
	span := end.UnixNano() - start.UnixNano()
	if span <= 0 {
		span = int64(time.Hour)
	}
	ticks := start.UnixNano()/100 + rng.Int64N(span/100) + uuidEpochOffset

	// clock_seq: DCE variant (10xxxxxx) with 14 random bits. Real clock_seq
	// values drift with the machine's clock; uniform bits are indistinguishable.
	clockSeq := 0x8000 | rng.IntN(0x4000)

	node := randUUIDNode(rng, nodeMAC)
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		ticks&0xFFFFFFFF,
		(ticks>>32)&0xFFFF,
		0x1000|((ticks>>48)&0x0FFF), // version 1
		clockSeq,
		node)
}

// randMachineGUID generates the HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
// value. Windows creates it once during setup from random bytes and prints it
// in the canonical lowercase 8-4-4-4-12 form — every observed value has the
// dashes, and a bare 32-hex string is an instant tell. The version/variant
// nibbles carry no structure in the real value, so the bytes stay fully
// random here too.
func randMachineGUID(rng *mrand.Rand) string {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(rng.IntN(256))
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// productIDPrefixes are first-group codes observed in real Windows ProductIds
// (license-channel identifiers); the remaining groups are numeric.
var productIDPrefixes = []string{"00345", "00359", "00371", "00543"}

// randWindowsProductID generates a four-group Windows ProductId
// (NNNNN-OEM-NNNNN-NNNNN). The layout matters beyond looks: productIDValue
// only honors a profile-supplied ID when it carries three dashes, and the
// DPID blob embeds the same string — a two-group "00543-123456" would make
// the registry ProductId, the DPID string, and the IE Registration copy
// silently diverge into three different values.
func randWindowsProductID(rng *mrand.Rand) string {
	return fmt.Sprintf("%s-OEM-%05d-%05d",
		pick(rng, productIDPrefixes),
		rng.IntN(100000),
		rng.IntN(100000))
}

// randUUIDNode returns the 12-hex-digit node half of a UUID. When the
// primary adapter supplies a universally-administered unicast MAC (the form
// burned into real NICs), those six bytes become the node — exactly what
// firmware does. Otherwise a synthetic universal/unicast node is generated so
// the UUID never carries a locally-administered tell.
func randUUIDNode(rng *mrand.Rand, mac string) uint64 {
	if b, ok := parseMACBytes(mac); ok && b[0]&0x03 == 0 {
		var node uint64
		for _, v := range b {
			node = node<<8 | uint64(v)
		}
		return node
	}
	b := [6]byte{}
	for i := range b {
		b[i] = byte(rng.IntN(256))
	}
	b[0] = b[0] & 0xFC // universal, unicast
	var node uint64
	for _, v := range b {
		node = node<<8 | uint64(v)
	}
	return node
}

// parseMACBytes decodes "AA-BB-CC-DD-EE-FF" (any case, dashes optional) into
// six bytes. It rejects anything that is not exactly six hex pairs.
func parseMACBytes(mac string) ([6]byte, bool) {
	hexStr := strings.ReplaceAll(strings.ToUpper(mac), "-", "")
	if len(hexStr) != 12 {
		return [6]byte{}, false
	}
	var b [6]byte
	for i := 0; i < 6; i++ {
		v, err := strconv.ParseUint(hexStr[i*2:i*2+2], 16, 8)
		if err != nil {
			return [6]byte{}, false
		}
		b[i] = byte(v)
	}
	return b, true
}

// primaryNodeMAC picks the MAC a firmware UUID would copy its node from: the
// first adapter in profile order whose permanent (burned-in) MAC is
// universally administered and unicast. Adapters with a locally-administered
// override are skipped — firmware stamps the node from the burned-in address,
// not from a NetworkAddress override.
func primaryNodeMAC(adapters []model.Adapter) string {
	for _, a := range adapters {
		for _, mac := range []string{a.PermanentMAC, a.MAC} {
			if b, ok := parseMACBytes(mac); ok && b[0]&0x03 == 0 {
				return mac
			}
		}
	}
	return ""
}
