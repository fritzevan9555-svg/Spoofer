package spoof

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"time"
)

// NetworkList is the saved-network store at
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList: one subkey
// per previously connected network (SSID, category, first/last-connect
// timestamps) plus per-network SetId/NetworkId signature blobs under
// Signatures\Unmanaged (and Managed for domain networks). It lives under
// SOFTWARE, so it persists across reboots and boot-time drivers and EDR
// agents can read it — and the SSID/BSSID-derived signature blobs are a
// classic machine-fingerprint surface.
const networkListRoot = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList`

// NetProfileInput is one real NetworkList\Profiles subkey, as read by the
// Windows backend before spoofing.
type NetProfileInput struct {
	GUID        string // subkey name, e.g. {9de25d40-...}
	Description string // SSID as stored in Description
	Category    int    // 0 public, 1 private, 2 domain (kept as-is)
}

// NetSigInput is one real Signatures\{Unmanaged|Managed} subkey.
type NetSigInput struct {
	GUID         string
	FirstNetwork string // SSID the signature was created for
	Managed      bool   // true = Signatures\Managed
}

// NetListRecord is the spoof plan for one profile and its joined signature.
// It is stored in State so verify can read every written value back.
type NetListRecord struct {
	ProfilePath  string `json:"profilePath,omitempty"` // ...\Profiles\{guid}
	SigPath      string `json:"sigPath,omitempty"`     // ...\Signatures\{Unmanaged|Managed}\{guid}
	SSID         string `json:"ssid"`
	CreatedUnix  int64  `json:"createdUnix"`
	LastConnUnix int64  `json:"lastConnUnix"`
	SetIDHex     string `json:"setIdHex,omitempty"`
	NetworkIDHex string `json:"networkIdHex,omitempty"`
}

// planNetworkListSpoof deterministically derives spoofed NetworkList values
// from the real profile/signature lists. SSIDs come from a plausible-name
// catalog seeded by the machine identity, SetId/NetworkId blobs are derived
// from the spoofed SSID (so the same network always yields the same blobs),
// and connection timestamps are placed between the (possibly spoofed) OS
// install date and now. Pure and unit-testable on every platform.
func planNetworkListSpoof(profs []NetProfileInput, sigs []NetSigInput, seed string, installUnix int64) []NetListRecord {
	used := map[string]bool{}
	now := timeNowUnix()
	if installUnix <= 0 || installUnix >= now {
		installUnix = now - 400*24*3600 // ~16 months ago fallback
	}
	span := now - installUnix

	var recs []NetListRecord
	for _, p := range profs {
		rng := seededRNG(seed + "|profile|" + p.GUID)
		ssid := spoofSSID(rng, used)
		created := installUnix + int64(rng.IntN(int(span)))
		last := created + int64(rng.IntN(int(now-created)))
		if last > now {
			last = now
		}
		recs = append(recs, NetListRecord{
			ProfilePath:  networkListRoot + `\Profiles\` + p.GUID,
			SSID:         ssid,
			CreatedUnix:  created,
			LastConnUnix: last,
		})
	}
	// Join signatures to profiles by their real SSID; unmatched signatures
	// (or profiles without a signature) still get spoofed values.
	bySSID := map[string][]int{}
	for i, p := range profs {
		bySSID[p.Description] = append(bySSID[p.Description], i)
	}
	taken := map[int]bool{}
	for _, s := range sigs {
		matched := -1
		for _, i := range bySSID[s.FirstNetwork] {
			if !taken[i] {
				matched = i
				taken[i] = true
				break
			}
		}
		sub := "Unmanaged"
		if s.Managed {
			sub = "Managed"
		}
		sigPath := networkListRoot + `\Signatures\` + sub + `\` + s.GUID
		if matched >= 0 {
			r := &recs[matched]
			r.SigPath = sigPath
			r.SetIDHex = sigBlobHex("setid:", r.SSID)
			r.NetworkIDHex = sigBlobHex("netid:", r.SSID+"|"+guidOf(r.ProfilePath))
			continue
		}
		// Signature with no profile: spoof it standalone. The blobs derive from
		// the spoofed SSID, not the real one, so FirstNetwork and the signature
		// stay self-consistent.
		rng := seededRNG(seed + "|sig|" + s.GUID)
		rec := NetListRecord{
			SigPath: sigPath,
			SSID:    spoofSSID(rng, used),
		}
		rec.SetIDHex = sigBlobHex("setid:", rec.SSID)
		rec.NetworkIDHex = sigBlobHex("netid:", rec.SSID+"|"+guidOf(sigPath))
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].ProfilePath+recs[i].SigPath < recs[j].ProfilePath+recs[j].SigPath })
	return recs
}

// networkListChanges turns a spoof plan into the registry changes to write.
// Apply and Verify both build their expectations from this function, so
// expected == written by construction.
func networkListChanges(rec NetListRecord) []Change {
	var changes []Change
	add := func(key, typ, val string) {
		changes = append(changes, Change{Target: "registry", Key: key, Type: typ, New: val})
	}
	if rec.ProfilePath != "" {
		add(rec.ProfilePath+`\Description`, "SZ", rec.SSID)
		add(rec.ProfilePath+`\ProfileName`, "SZ", rec.SSID)
		add(rec.ProfilePath+`\DateCreated`, "BINARY", hex.EncodeToString(unixToFiletime(rec.CreatedUnix)))
		add(rec.ProfilePath+`\DateLastConnected`, "BINARY", hex.EncodeToString(unixToFiletime(rec.LastConnUnix)))
	}
	if rec.SigPath != "" {
		add(rec.SigPath+`\FirstNetwork`, "SZ", rec.SSID)
		if rec.SetIDHex != "" {
			add(rec.SigPath+`\SetId`, "BINARY", rec.SetIDHex)
		}
		if rec.NetworkIDHex != "" {
			add(rec.SigPath+`\NetworkId`, "BINARY", rec.NetworkIDHex)
		}
	}
	return changes
}

// sigBlobHex derives a 16-byte signature blob from a domain-separated string.
func sigBlobHex(prefix, input string) string {
	h := sha256.Sum256([]byte(prefix + input))
	return hex.EncodeToString(h[:16])
}

func guidOf(path string) string {
	if i := strings.LastIndex(path, `\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func seededRNG(seed string) *rand.Rand {
	h := sha256.Sum256([]byte("networklist:" + seed))
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
}

// ssidWords and routerBrands feed plausible generated SSIDs. Real networks
// carry names like "StormNet42", "PeakWiFi5G" or "ASUS_9F2C"; keeping the
// real SSIDs would tie the machine to whoever it has ever connected to.
var ssidWords = []string{
	"Home", "Fast", "Storm", "Peak", "Nova", "Echo", "Alpha", "Delta",
	"Vertex", "Orbit", "Sky", "Wave", "Turbo", "Core", "Apex", "Zen",
	"Falcon", "Comet", "Luna", "Solar", "Aero", "Ion", "Neo", "Pixel",
}

var routerBrands = []string{
	"ASUS", "TP-Link", "NETGEAR", "Linksys", "D-Link", "Tenda", "Zyxel",
	"MikroTik", "UniFi", "Xfinity", "Spectrum", "Cox", "Verizon",
	"Vodafone", "Plusnet", "Telstra", "Fritz", "Aviya",
}

// spoofSSID generates a plausible, unique SSID from the catalog.
func spoofSSID(rng *rand.Rand, used map[string]bool) string {
	base := func() string {
		switch rng.IntN(4) {
		case 0:
			return pick(rng, ssidWords) + "Net" + fmt.Sprintf("%02d", 10+rng.IntN(90))
		case 1:
			return pick(rng, ssidWords) + "WiFi" + pick(rng, []string{"", "5G", "6G"})
		case 2:
			return pick(rng, routerBrands) + "_" + randHex(rng, 4)
		default:
			return pick(rng, ssidWords) + "-" + pick(rng, []string{"Guest", "5G", "IoT", "24G"})
		}
	}
	s := base()
	for i := 2; used[s]; i++ {
		s = fmt.Sprintf("%s%02d", base(), i)
	}
	used[s] = true
	return s
}

// timeNowUnix is a var so tests can pin the clock.
var timeNowUnix = func() int64 { return time.Now().Unix() }

// unixToFiletime converts Unix seconds to an 8-byte little-endian Windows
// FILETIME (100ns intervals since 1601-01-01 UTC), the encoding NetworkList
// uses for DateCreated/DateLastConnected.
func unixToFiletime(unix int64) []byte {
	const between1601And1970 = 11644473600
	ft := unix*10000000 + between1601And1970*10000000
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(ft))
	return b[:]
}

// filetimeToUnix is the inverse, used by tests.
func filetimeToUnix(b []byte) int64 {
	if len(b) != 8 {
		return 0
	}
	const between1601And1970 = 11644473600
	return int64(binary.LittleEndian.Uint64(b))/10000000 - between1601And1970
}
