//go:build !windows

package spoof

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileBackendVerify(t *testing.T) {
	dir := t.TempDir()
	b := &fileBackend{stateDir: dir}
	st := &State{EnvVars: map[string]string{
		"SPOOF_CPU_MODEL":     "Fake CPU 9000",
		"SPOOF_COMPUTER_NAME": "DESKTOP-VERIFY",
	}}

	// No env.sh yet -> a single missing item.
	items, _ := b.Verify(st)
	if len(items) != 1 || items[0].Status != "missing" {
		t.Fatalf("items = %+v, want a single missing item", items)
	}

	// Write the env file and verify again.
	if err := b.rewriteEnvSh(st.EnvVars); err != nil {
		t.Fatal(err)
	}
	items, _ = b.Verify(st)
	for _, it := range items {
		if it.Status != "ok" {
			t.Errorf("item %+v: status = %q, want ok", it, it.Status)
		}
	}

	// Corrupt one value -> that check must report a mismatch with the actual.
	path := filepath.Join(dir, "env.sh")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "Fake CPU 9000", "Corrupted", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	items, _ = b.Verify(st)
	var found bool
	for _, it := range items {
		if it.Check == "env SPOOF_CPU_MODEL" {
			found = true
			if it.Status != "mismatch" || !strings.Contains(it.Actual, "Corrupted") {
				t.Errorf("corrupted var: %+v, want mismatch with actual", it)
			}
		}
	}
	if !found {
		t.Error("no check for SPOOF_CPU_MODEL")
	}

	// Remove the file entirely -> missing.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	items, _ = b.Verify(st)
	if len(items) != 1 || items[0].Status != "missing" {
		t.Errorf("items = %+v, want a single missing item", items)
	}
}
