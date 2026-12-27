package spoof

import (
	"crypto/sha256"
	"encoding/binary"
)

// UEFI PK / KEK identity. PK and KEK are EFI signature databases whose
// cert blobs name the platform's trust roots; replacing them with a
// deterministic fake (derived from the profile seed) makes direct
// firmware reads see a different trust root than the real board's.
//
// Honest scope: this swaps the stored certificate bytes. A firmware
// that re-measures PK/KEK into PCR7 at boot will see a changed PCR7
// (BitLocker skip covers that), and a *validating* firmware will reject
// the fake cert — the value is an identity, not a trust anchor.

const (
	// efiCertTypeX509 is the EFI_CERT_TYPE_X509 signature type.
	efiCertTypeX509 = 0x0001
)

// globalVariableGUID is the SignatureOwner for PK/KEK databases.
var globalVariableGUID = [16]byte{0x61, 0xDF, 0xE4, 0x8B, 0x93, 0xCA, 0xD2, 0x11,
	0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}

// fakeCert returns a deterministic 256-byte certificate-shaped blob.
// It is a DER SEQUENCE header followed by a sha256 keystream, so it has
// the right shape and length for a signature-database entry.
func fakeCert(seed string) []byte {
	out := make([]byte, 0, 256)
	out = append(out, 0x30, 0x82, 0x00, 0xF0) // SEQUENCE, 240 bytes body
	for len(out) < 256 {
		h := sha256.Sum256([]byte(seed + ":" + string(rune(len(out)))))
		out = append(out, h[:]...)
	}
	return out[:256]
}

// signatureDB wraps a cert blob in an EFI signature-database header:
// SignatureOwner (16), SignatureType (u32), Size (u32), cert bytes.
func signatureDB(cert []byte) []byte {
	out := make([]byte, 0, 24+len(cert))
	out = append(out, globalVariableGUID[:]...)
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], efiCertTypeX509)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(cert)))
	out = append(out, hdr[:]...)
	out = append(out, cert...)
	return out
}

// planPK returns the PK variable value: a signature database holding
// the planned fake certificate.
func planPK(machineGUID string) []byte {
	return signatureDB(fakeCert("pk:" + machineGUID))
}

// planKEK returns the KEK variable value: an EFI_AUTHENTICATED_VARIABLE
// (16-byte Time, u32 AuthInfoSize, AuthInfo) followed by a signature
// database holding the planned fake certificate.
func planKEK(machineGUID string) []byte {
	cert := fakeCert("kek:" + machineGUID)
	authInfo := signatureDB(cert)
	out := make([]byte, 0, 20+len(authInfo)+len(cert)+24)
	out = append(out, make([]byte, 16)...) // Time: zeroed (epoch)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(authInfo)))
	out = append(out, sz[:]...)
	out = append(out, authInfo...)
	out = append(out, signatureDB(cert)...)
	return out
}
