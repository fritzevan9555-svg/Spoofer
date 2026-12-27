package spoof

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestApplyOverridesOnlyNonEmpty(t *testing.T) {
	real := &model.Report{
		CPU: model.CPU{Model: "Real CPU", Vendor: "RealVendor", LogicalProcessors: 4},
		GPU: model.GPU{Name: "Real GPU", MemoryMB: 1024},
		RAM: model.RAM{TotalGB: 16},
	}
	p := &Profile{
		Name: "test",
		CPU:  &model.CPU{Model: "Fake CPU"}, // only Model set
	}
	out := Apply(real, p)
	if out.CPU.Model != "Fake CPU" {
		t.Errorf("CPU.Model = %q, want %q", out.CPU.Model, "Fake CPU")
	}
	if out.CPU.Vendor != "RealVendor" {
		t.Errorf("CPU.Vendor should be preserved, got %q", out.CPU.Vendor)
	}
	if out.CPU.LogicalProcessors != 4 {
		t.Errorf("CPU.LogicalProcessors should be preserved, got %d", out.CPU.LogicalProcessors)
	}
	if out.GPU.Name != "Real GPU" {
		t.Errorf("GPU should be untouched, got %q", out.GPU.Name)
	}
	if out.Host.Source != "spoofed" || out.Host.ProfileName != "test" {
		t.Errorf("Host metadata not set: %+v", out.Host)
	}
	// real report must not be mutated.
	if real.CPU.Model != "Real CPU" {
		t.Errorf("Apply mutated the input report: %q", real.CPU.Model)
	}
}

func TestApplyNilProfileReturnsReal(t *testing.T) {
	real := &model.Report{CPU: model.CPU{Model: "X"}}
	if got := Apply(real, nil); got != real {
		t.Errorf("Apply(nil) should return the same pointer")
	}
}

func TestRandomProfileDeterministicWithSeed(t *testing.T) {
	a, err := RandomProfile(RandomOptions{Seed: 42, Style: "gaming"})
	if err != nil {
		t.Fatalf("RandomProfile: %v", err)
	}
	b, err := RandomProfile(RandomOptions{Seed: 42, Style: "gaming"})
	if err != nil {
		t.Fatalf("RandomProfile: %v", err)
	}
	if a.CPU.Model != b.CPU.Model || a.GPU.Name != b.GPU.Name || a.RAM.TotalGB != b.RAM.TotalGB {
		t.Errorf("same seed produced different profiles:\n  a=%+v\n  b=%+v", a.CPU, b.CPU)
	}
}

func TestRandomProfileComplete(t *testing.T) {
	p, err := RandomProfile(RandomOptions{Seed: 7})
	if err != nil {
		t.Fatalf("RandomProfile: %v", err)
	}
	if !p.Enabled {
		t.Error("random profile should be enabled")
	}
	if p.CPU == nil || p.CPU.Model == "" {
		t.Error("random profile missing CPU model")
	}
	if p.GPU == nil || p.GPU.Name == "" {
		t.Error("random profile missing GPU name")
	}
	if p.RAM == nil || p.RAM.TotalGB <= 0 {
		t.Error("random profile missing RAM")
	}
	if p.Storage == nil || len(p.Storage.Drives) == 0 {
		t.Error("random profile missing storage drives")
	}
	if p.Network == nil || len(p.Network.Adapters) == 0 {
		t.Error("random profile missing network adapters")
	}
	if p.Identifiers == nil || p.Identifiers.MachineGUID == "" {
		t.Error("random profile missing identifiers")
	}
}

func TestRandomStylesAllGenerate(t *testing.T) {
	for _, style := range []string{"gaming", "workstation", "budget", "server", "laptop", "home-lab"} {
		p, err := RandomProfile(RandomOptions{Seed: 1, Style: style})
		if err != nil {
			t.Fatalf("style %s: %v", style, err)
		}
		if p.CPU == nil {
			t.Errorf("style %s produced no CPU", style)
		}
	}
}

func TestLaptopStyleHasBattery(t *testing.T) {
	p, err := RandomProfile(RandomOptions{Seed: 3, Style: "laptop"})
	if err != nil {
		t.Fatalf("RandomProfile: %v", err)
	}
	if len(p.Batteries) == 0 {
		t.Error("laptop style should include a battery")
	}
}

func TestSaveLoadProfileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "profile.json")
	in := &Profile{Name: "round", Enabled: true, CPU: &model.CPU{Model: "RoundTrip"}}
	if err := SaveProfile(path, in); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("profile file not created: %v", err)
	}
	out, err := LoadProfile(path)
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	if out.Name != in.Name || out.CPU == nil || out.CPU.Model != "RoundTrip" {
		t.Errorf("round-trip mismatch: %+v", out)
	}
}

func TestLoadProfileMissingFile(t *testing.T) {
	if _, err := LoadProfile("/nonexistent/profile.json"); err == nil {
		t.Error("expected error loading missing file")
	}
}

func TestRandomMACFormat(t *testing.T) {
	rng := newRNG(99)
	for i := 0; i < 20; i++ {
		mac := randMAC(rng)
		if len(mac) != 17 {
			t.Fatalf("MAC length = %d (%q)", len(mac), mac)
		}
		b, err := hex.DecodeString(strings.ReplaceAll(mac[0:2], "", ""))
		if err != nil || len(b) == 0 {
			t.Fatalf("MAC prefix not hex: %q (%v)", mac[0:2], err)
		}
		first := b[0]
		// locally administered bit set, unicast clear
		if first&0x02 == 0 {
			t.Errorf("MAC %q not locally administered", mac)
		}
		if first&0x01 != 0 {
			t.Errorf("MAC %q is multicast", mac)
		}
	}
}

func TestRandomMACVendorOUI(t *testing.T) {
	rng := newRNG(1234)
	for mfr, ouis := range vendorOUIs {
		for i := 0; i < 10; i++ {
			mac := randMACFor(rng, mfr)
			prefix := mac[0:8] // "XX-XX-XX"
			found := false
			for _, oui := range ouis {
				if prefix == oui {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s MAC %q does not start with a registered OUI %v", mfr, mac, ouis)
			}
			// burned-in look: universally administered, unicast
			first, err := hex.DecodeString(mac[0:2])
			if err != nil || len(first) == 0 {
				t.Fatalf("bad MAC prefix %q: %v", mac[0:2], err)
			}
			if first[0]&0x02 != 0 {
				t.Errorf("%s MAC %q is locally administered, expected burned-in OUI", mfr, mac)
			}
			if first[0]&0x01 != 0 {
				t.Errorf("%s MAC %q is multicast", mfr, mac)
			}
		}
	}
}

func TestRandomMACUnknownVendorFallsBack(t *testing.T) {
	rng := newRNG(7)
	mac := randMACFor(rng, "NoSuchVendor")
	if len(mac) != 17 {
		t.Fatalf("MAC length = %d (%q)", len(mac), mac)
	}
	first, _ := hex.DecodeString(mac[0:2])
	if len(first) == 0 || first[0]&0x02 == 0 {
		t.Errorf("unknown-vendor MAC %q should fall back to locally administered", mac)
	}
}

func TestRandomProfileAdaptersShareVendorOUI(t *testing.T) {
	p, err := RandomProfile(RandomOptions{Seed: 55})
	if err != nil {
		t.Fatalf("RandomProfile: %v", err)
	}
	for _, a := range p.Network.Adapters {
		oui, ok := vendorOUIs[a.Manufacturer]
		if !ok {
			continue // fallback vendor, nothing to check
		}
		if a.MAC == "" || a.PermanentMAC == "" {
			t.Fatalf("adapter %q missing MAC fields: %+v", a.Name, a)
		}
		// MAC and PermanentMAC come from the same physical chip vendor, so
		// their OUI prefixes must match (kernel ACs compare both).
		if a.MAC[0:8] != a.PermanentMAC[0:8] {
			t.Errorf("adapter %q: MAC %q and PermanentMAC %q have different OUI prefixes",
				a.Name, a.MAC, a.PermanentMAC)
		}
		match := false
		for _, o := range oui {
			if a.MAC[0:8] == o {
				match = true
				break
			}
		}
		if !match {
			t.Errorf("adapter %q (%s) MAC %q prefix not in registered OUIs %v", a.Name, a.Manufacturer, a.MAC, oui)
		}
	}
}
