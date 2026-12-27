package spoof

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPlanPKKEK(t *testing.T) {
	pk := planPK("11111111-2222-3333-4444-555555555555")
	if len(pk) != 24+256 {
		t.Fatalf("planPK len = %d, want %d", len(pk), 24+256)
	}
	if binary.LittleEndian.Uint32(pk[16:20]) != efiCertTypeX509 {
		t.Errorf("PK SignatureType = %d, want X509", binary.LittleEndian.Uint32(pk[16:20]))
	}
	if binary.LittleEndian.Uint32(pk[20:24]) != 256 {
		t.Errorf("PK Size = %d, want 256", binary.LittleEndian.Uint32(pk[20:24]))
	}
	if pk[24] != 0x30 || pk[25] != 0x82 {
		t.Errorf("PK cert should start with a DER SEQUENCE header, got %X", pk[24:28])
	}
	if string(pk[:16]) != string(globalVariableGUID[:]) {
		t.Errorf("PK SignatureOwner = %X", pk[:16])
	}
	kek := planKEK("11111111-2222-3333-4444-555555555555")
	if len(kek) != 20+(24+256)+(24+256) {
		t.Fatalf("planKEK len = %d", len(kek))
	}
	if binary.LittleEndian.Uint32(kek[16:20]) != 24+256 {
		t.Errorf("KEK AuthInfoSize = %d", binary.LittleEndian.Uint32(kek[16:20]))
	}
	if !bytes.Equal(kek[20:44], pk[:24]) {
		t.Errorf("KEK AuthInfo header should match PK signature DB header")
	}
	if planPK("11111111-2222-3333-4444-555555555555") == nil || planPK("11111111-2222-3333-4444-555555555555")[24] != pk[24] {
		t.Error("planPK not deterministic")
	}
	if bytes.Equal(planPK("99999999-8888-7777-6666-555555555555"), pk) {
		t.Error("planPK ignores the seed")
	}
}
