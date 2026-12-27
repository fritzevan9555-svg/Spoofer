package spoof

import (
	"bytes"
	"testing"
)

func TestStateObfuscationRoundTrip(t *testing.T) {
	plain := []byte(`{"profile":{"name":"auto"}}`)
	enc := obfuscateState(plain)
	if bytes.Contains(enc, []byte("auto")) {
		t.Errorf("obfuscated state leaks plaintext: %q", enc)
	}
	if got := unobfuscateState(enc); !bytes.Equal(got, plain) {
		t.Errorf("round trip = %q, want %q", got, plain)
	}
	// Legacy plain JSON must pass through untouched.
	if got := unobfuscateState(plain); !bytes.Equal(got, plain) {
		t.Errorf("legacy plain state altered: %q", got)
	}
}
