package spoof

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

// RandomOptions controls what RandomProfile generates.
type RandomOptions struct {
	Seed        int64
	Style       string // "gaming", "workstation", "budget", "server", "laptop", "home-lab"
	Hostname    string
	IncludeNPU  bool
	IncludeTPM  bool
	IncludeBatt bool
}

func newRNG(seed int64) *mrand.Rand {
	if seed != 0 {
		return mrand.New(mrand.NewPCG(uint64(seed), 0))
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return mrand.New(mrand.NewPCG(0, 0))
	}
	v := new(big.Int).SetBytes(b[:])
	return mrand.New(mrand.NewPCG(v.Uint64(), uint64(mrand.Int64())))
}

// RandomProfile generates a complete, internally-consistent fake hardware profile.
func RandomProfile(opts RandomOptions) (*Profile, error) {
	rng := newRNG(opts.Seed)
	if opts.Style == "" {
		styles := []string{"gaming", "workstation", "budget", "server", "laptop", "home-lab"}
		opts.Style = styles[rng.IntN(len(styles))]
	}

	p := &Profile{
		Name:        "random-" + opts.Style,
		Enabled:     true,
		Description: fmt.Sprintf("Randomly generated %s hardware profile", opts.Style),
	}

	p.CPU = randomCPU(rng, opts.Style)
	p.GPU = randomGPU(rng, opts.Style, p.CPU)
	p.RAM = randomRAM(rng, opts.Style)
	if opts.IncludeNPU || rng.IntN(2) == 0 {
		p.NPU = randomNPU(rng)
	}
	p.Storage = randomStorage(rng, opts.Style)
	// BIOS first: the board UUID's timestamp window is anchored to the BIOS
	// release date, so the board cannot be "older" than its own firmware.
	p.BIOS = randomBIOS(rng)
	p.Motherboard = randomMotherboard(rng, opts.Style, p.BIOS.Date)
	if opts.IncludeTPM || rng.IntN(3) != 0 {
		p.TPM = randomTPM(rng)
	}
	p.PCIe = randomPCIe(rng, p.GPU)
	p.Power = randomPower(rng, opts.Style, p.GPU, p.CPU)
	p.Cooling = randomCooling(rng, opts.Style)
	if opts.IncludeBatt || opts.Style == "laptop" {
		p.Batteries = []model.Battery{randomBattery(rng)}
	}
	p.Network = randomNetwork(rng, opts.Style)
	p.Displays = randomDisplays(rng)
	p.Audio = randomAudio(rng)
	p.Webcams = randomWebcams(rng)
	p.USB = randomUSB(rng)
	p.Peripherals = randomPeripherals(rng, opts.Style)
	// Machine identity is derived from the generated firmware (BIOS date and
	// serial) and network (MAC node) so every read path agrees — see
	// random_uuid.go and randomIdentifiers' field policy.
	p.Identifiers = randomIdentifiers(rng, opts.Hostname, p.BIOS, p.Network.Adapters)
	p.Sensors = randomSensors(rng, p.CPU, p.GPU)
	p.Health = randomHealth(rng)
	return p, nil
}

func pick[T any](rng *mrand.Rand, items []T) T {
	return items[rng.IntN(len(items))]
}

func randHex(rng *mrand.Rand, n int) string {
	b := make([]byte, (n+1)/2)
	for i := range b {
		b[i] = byte(rng.IntN(256))
	}
	return strings.ToUpper(hex.EncodeToString(b))[:n]
}

func randMAC(rng *mrand.Rand) string {
	m := make([]byte, 6)
	for i := range m {
		m[i] = byte(rng.IntN(256))
	}
	// locally administered, unicast
	m[0] = (m[0] | 0x02) & 0xFE
	parts := make([]string, 6)
	for i := 0; i < 6; i++ {
		parts[i] = fmt.Sprintf("%02X", m[i])
	}
	return strings.Join(parts, "-")
}

// vendorOUIs maps a network-device manufacturer to IEEE-registered OUI
// prefixes. Every entry was verified against the IEEE MA-L registry
// (standards-oui.ieee.org) and all are universally administered (burned-in
// look: low bit of the first octet clear). Kernel anti-cheats can correlate a
// MAC prefix with the adapter's DriverDesc/Manufacturer, and fully random MAC
// bytes — especially ones with the locally-administered bit forced on — are a
// strong spoofing signal; a vendor-plausible prefix removes it.
var vendorOUIs = map[string][]string{
	"Intel":    {"DC-53-60", "A4-4E-31", "34-41-5D", "F8-16-54", "60-67-20", "00-21-5C"},
	"Realtek":  {"00-E0-4C", "FC-93-4E"},
	"Killer":   {"9C-B6-D0"}, // Rivet Networks (Killer's registered name)
	"MediaTek": {"00-17-A5", "00-0C-43", "00-0C-E7", "00-0A-00"},
	"Qualcomm": {"88-12-4E", "A0-BD-71", "64-9C-81", "8C-FD-F0", "00-03-7F", "00-13-74"},
	"Atheros":  {"00-03-7F", "00-13-74", "00-B0-52"},
	"Broadcom": {"00-62-0B", "5C-6F-69", "BC-97-E1", "00-1B-E9"},
	"NVIDIA":   {"48-B0-2D", "4C-BB-47", "AC-3A-E2", "00-04-4B"},
}

// randMACFor generates a MAC address with a vendor-plausible OUI prefix when
// the manufacturer is known, falling back to a random locally-administered
// MAC otherwise. The last three octets are always random.
func randMACFor(rng *mrand.Rand, manufacturer string) string {
	mac, _ := randMACPairFor(rng, manufacturer)
	return mac
}

// randMACPairFor generates an adapter's current and permanent (burned-in) MAC
// addresses. Both share one OUI prefix: they belong to the same physical chip,
// and only the suffix can differ when an override (e.g. a NetworkAddress
// registry value) replaced the current address. Kernel anti-cheats compare
// both fields, so mismatched vendor prefixes between them are a tell.
func randMACPairFor(rng *mrand.Rand, manufacturer string) (string, string) {
	var prefix string
	if ouis, ok := vendorOUIs[manufacturer]; ok {
		prefix = pick(rng, ouis)
	}
	gen := func() string {
		if prefix != "" {
			suffix := randHex(rng, 6)
			return prefix + "-" + suffix[0:2] + "-" + suffix[2:4] + "-" + suffix[4:6]
		}
		return randMAC(rng)
	}
	return gen(), gen()
}

func randSerial(rng *mrand.Rand, prefix string) string {
	return prefix + randHex(rng, 10)
}
