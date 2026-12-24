package detect

import "testing"

func TestMatchVideoBIOS(t *testing.T) {
	entries := []VideoCacheEntry{
		{DriverDesc: "NVIDIA GeForce RTX 4090", VideoBIOS: "95.02.42.00.1b"},
		{DriverDesc: "  Real Integrated Graphics  ", VideoBIOS: "1.2.3"},
	}
	if got := matchVideoBIOS(entries, "NVIDIA GeForce RTX 4090"); got != "95.02.42.00.1b" {
		t.Errorf("match = %q", got)
	}
	// Case and surrounding whitespace must not defeat the join.
	if got := matchVideoBIOS(entries, " nvidia geforce rtx 4090 "); got != "95.02.42.00.1b" {
		t.Errorf("case/space-insensitive match = %q", got)
	}
	if got := matchVideoBIOS(entries, "Real Integrated Graphics"); got != "1.2.3" {
		t.Errorf("trimmed-cache match = %q", got)
	}
	if got := matchVideoBIOS(entries, "Some Other GPU"); got != "" {
		t.Errorf("unmatched = %q, want empty", got)
	}
	if got := matchVideoBIOS(entries, ""); got != "" {
		t.Errorf("empty name = %q, want empty", got)
	}
	if got := matchVideoBIOS(nil, "anything"); got != "" {
		t.Errorf("nil entries = %q, want empty", got)
	}
	// An entry without a BIOS string matches but contributes "".
	if got := matchVideoBIOS([]VideoCacheEntry{{DriverDesc: "X", VideoBIOS: ""}}, "X"); got != "" {
		t.Errorf("empty BIOS = %q, want empty", got)
	}
}
