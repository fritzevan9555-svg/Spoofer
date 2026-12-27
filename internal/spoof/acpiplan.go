package spoof

// ACPI OEM identity plan (SPD2 section 8). The driver scans physical
// memory for the RSDP, walks the RSDT, and rewrites every table's OEM ID /
// OEM table ID (plus the RSDP's own OEM ID), recomputing each table's
// checksum byte. Payload: "ACPI" + u32 version + OEMID[6] + OEMTableID[8].
// OEM IDs are ASCII, space-padded (ACPI IDs are space-padded, not NUL).
const (
	acpiPlanMagic   = "ACPI"
	acpiPlanVersion = 1
)

func acpiPad(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	for len(s) < n {
		s += " "
	}
	return s
}

// ACPIPlanFor builds the section-8 payload. Returns nil when both IDs are
// empty so the section is skipped.
func ACPIPlanFor(oemID, oemTableID string) []byte {
	if oemID == "" && oemTableID == "" {
		return nil
	}
	out := make([]byte, 0, 12+14)
	out = append(out, acpiPlanMagic...)
	out = append(out, byte(acpiPlanVersion), 0, 0, 0)
	out = append(out, acpiPad(oemID, 6)...)
	out = append(out, acpiPad(oemTableID, 8)...)
	return out
}

// acpiOEMFor derives generic OEM IDs from the spoofed BIOS vendor so the
// ACPI tables agree with SMBIOS Type 0 instead of naming the real board.
func acpiOEMFor(vendor string) (string, string) {
	if vendor == "" {
		return "MSFT", "SPOOFER "
	}
	id := ""
	for _, r := range vendor {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			id += string(r)
		case r >= 'a' && r <= 'z':
			id += string(r - 'a' + 'A')
		}
	}
	if len(id) > 6 {
		id = id[:6]
	}
	if id == "" {
		id = "MSFT"
	}
	return id, "SPOOFER "
}
