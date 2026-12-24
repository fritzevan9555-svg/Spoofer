package spoof

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"strings"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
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
	p.Motherboard = randomMotherboard(rng, opts.Style)
	p.BIOS = randomBIOS(rng)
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
	p.Identifiers = randomIdentifiers(rng, opts.Hostname)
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

func randSerial(rng *mrand.Rand, prefix string) string {
	return prefix + randHex(rng, 10)
}
