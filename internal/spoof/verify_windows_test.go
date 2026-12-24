//go:build windows

package spoof

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

// TestVerifyRegistryChangeRoundTrip exercises the read-back core that
// windowsBackend.Verify runs for every registry target: write through the
// same path apply uses, confirm verify reports ok, then corrupt and delete
// the value and confirm mismatch / missing are reported. Runs on the
// windows CI job, where the registry is real.
func TestVerifyRegistryChangeRoundTrip(t *testing.T) {
	const key = `HKLM\SOFTWARE\Spoofer\VerifyRoundTripTest\Value`
	t.Cleanup(func() {
		registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\Spoofer\VerifyRoundTripTest`)
	})

	st := &State{}
	write := func(val, typ string) {
		t.Helper()
		if err := setRegistryChange(Change{Target: "registry", Key: key, Type: typ, New: val}, st); err != nil {
			t.Fatalf("setRegistryChange(%q): %v", val, err)
		}
	}
	check := func(wantVal, wantTyp, wantStatus string) VerifyItem {
		t.Helper()
		item := verifyRegistryChange(Change{Target: "registry", Key: key, Type: wantTyp, New: wantVal})
		if item.Status != wantStatus {
			t.Errorf("verifyRegistryChange(%q, %s) = %q (detail %q), want %q",
				wantVal, wantTyp, item.Status, item.Detail, wantStatus)
		}
		return item
	}

	write("spoofed", "SZ")
	check("spoofed", "SZ", "ok")
	check("different", "SZ", "mismatch")
	check("spoofed", "BINARY", "mismatch") // wrong type: REG_SZ present, BINARY expected

	// A BINARY value round-trips through its hex encoding.
	write("AABBCCDD", "BINARY")
	check("AABBCCDD", "BINARY", "ok")
	check("aabbccdd", "BINARY", "ok") // hex case-insensitive

	if err := deleteRegistryValue(key); err != nil {
		t.Fatalf("deleteRegistryValue: %v", err)
	}
	item := check("spoofed", "SZ", "missing")
	if item.Detail == "" {
		t.Error("missing item should carry a detail explaining the read failure")
	}
}
