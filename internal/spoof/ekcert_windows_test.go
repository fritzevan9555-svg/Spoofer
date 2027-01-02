//go:build windows

package spoof

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestBuildEKCertDER(t *testing.T) {
	blob := buildEKCertDER([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9}, 42)
	if len(blob) < 200 {
		t.Fatalf("blob too short: %d", len(blob))
	}
	var leafRaw asn1.RawValue
	rest, err := asn1.Unmarshal(blob, &leafRaw)
	if err != nil {
		t.Fatalf("leaf asn1: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafRaw.FullBytes)
	if err != nil {
		t.Fatalf("leaf parse: %v", err)
	}
	if leafCert.Subject.CommonName != "EK Spoof" {
		t.Errorf("CN = %q", leafCert.Subject.CommonName)
	}
	if leafCert.Issuer.CommonName != "EK Intermediate" {
		t.Errorf("issuer CN = %q (want EK Intermediate chain)", leafCert.Issuer.CommonName)
	}
	caCert, err := x509.ParseCertificate(rest)
	if err != nil {
		t.Fatalf("intermediate parse: %v", err)
	}
	if err := leafCert.CheckSignatureFrom(caCert); err != nil {
		t.Errorf("leaf signature from intermediate invalid: %v", err)
	}
}
