//go:build windows

package spoof

import (
	"crypto/x509"
	"testing"
)

func TestBuildEKCertDER(t *testing.T) {
	der := buildEKCertDER([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9}, 42)
	if len(der) < 100 {
		t.Fatalf("DER too short: %d", len(der))
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cert.Subject.CommonName != "EK Spoof" {
		t.Errorf("CN = %q", cert.Subject.CommonName)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Errorf("self-signature invalid: %v", err)
	}
}
