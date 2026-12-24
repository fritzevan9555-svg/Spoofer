package detect

import "strings"

// VideoCacheEntry is one Control\Video\{guid}\0000 subkey read from the
// registry: the persistent per-adapter GPU identity cache.
type VideoCacheEntry struct {
	DriverDesc string
	VideoBIOS  string
}

// matchVideoBIOS returns the VideoBIOS string of the adapter whose cached
// DriverDesc matches name (case-insensitive, trimmed). The cache keys
// adapters by an opaque {GUID}, so the WMI-reported name is the join key;
// with no match or no BIOS string the result is "".
func matchVideoBIOS(entries []VideoCacheEntry, name string) string {
	want := strings.ToLower(strings.TrimSpace(name))
	if want == "" {
		return ""
	}
	for _, e := range entries {
		if strings.ToLower(strings.TrimSpace(e.DriverDesc)) == want {
			return strings.TrimSpace(e.VideoBIOS)
		}
	}
	return ""
}
