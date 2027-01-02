//go:build windows

package spoof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha1"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/big"
	"math/rand/v2"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"github.com/fritzevan9555-svg/msfirmware/internal/tpm"
)

// Windows TPM NV spoof: the syscall layer over internal/tpm's TBS client.
// One TBS context backs the whole scan+apply+verify cycle so the ~1000
// NV_ReadPublic probes cost a single context creation, not one per index.

// tpmSession is one open TBS context with the operations the NV planner
// needs. Not safe for concurrent use; the spoofer drives it from one
// goroutine.
type tpmSession struct {
	client *tpm.Client
}

func openTPMSession() (*tpmSession, error) {
	client, err := tpm.Open()
	if err != nil {
		return nil, err
	}
	return &tpmSession{client: client}, nil
}

func (s *tpmSession) close() { s.client.Close() }

// listNVHandles enumerates defined NV index handles via
// TPM2_GetCapability(TPM_CAP_HANDLES), paging until moreData is false.
func (s *tpmSession) listNVHandles() []uint32 {
	var out []uint32
	first := uint32(tpm.HtNVIndex)
	for page := 0; page < 64 && first < 0x02000000; page++ {
		cmd := tpm.BuildGetCapabilityHandles(tpm.CapHandles, first, 64)
		resp, err := s.client.Submit(cmd)
		if err != nil {
			return out
		}
		code, off, plen, herr := tpm.ParseHeader(resp)
		if herr != nil {
			return out
		}
		if code == tpm.RcInitialize {
			if e := s.client.EnsureStarted(); e != nil {
				return out
			}
			resp, err = s.client.Submit(cmd)
			if err != nil {
				return out
			}
			code, off, plen, herr = tpm.ParseHeader(resp)
			if herr != nil {
				return out
			}
		}
		if code != tpm.RcSuccess || off+plen > len(resp) {
			break
		}
		hs, more, perr := tpm.ParseCapabilityHandles(resp[off : off+plen])
		if perr != nil {
			break
		}
		for _, h := range hs {
			if h >= tpm.HtNVIndex && h < 0x02000000 {
				out = append(out, h)
			}
		}
		if !more || len(hs) == 0 {
			break
		}
		next := hs[len(hs)-1] + 1
		if next <= first {
			break
		}
		first = next
	}
	return out
}

// authHandles lists the handles that may authorize an NV access: the NV index
// itself (AUTHREAD/AUTHWRITE with its authValue, usually empty) and the owner
// / platform hierarchies (OWNERREAD/WRITE or PPREAD/WRITE with empty auth).
func authHandles(handle uint32) []uint32 {
	out := []uint32{handle, tpm.RhOwner}
	if tpm.RhPlatform != tpm.RhOwner && tpm.RhPlatform != handle {
		out = append(out, tpm.RhPlatform)
	}
	return out
}

// probe decodes one NV index's public area; false when the index does not
// exist.
func (s *tpmSession) probe(handle uint32) (tpm.NVPublic, bool) {
	resp, err := s.client.Submit(tpm.BuildNVReadPublic(handle))
	if err != nil {
		return tpm.NVPublic{}, false
	}
	code, off, _, herr := tpm.ParseHeader(resp)
	if herr != nil {
		return tpm.NVPublic{}, false
	}
	if code == tpm.RcInitialize {
		if e := s.client.EnsureStarted(); e != nil {
			return tpm.NVPublic{}, false
		}
		resp, err = s.client.Submit(tpm.BuildNVReadPublic(handle))
		if err != nil {
			return tpm.NVPublic{}, false
		}
		code, off, _, herr = tpm.ParseHeader(resp)
		if herr != nil {
			return tpm.NVPublic{}, false
		}
	}
	if code != tpm.RcSuccess {
		return tpm.NVPublic{}, false
	}
	p, perr := tpm.ParseNVPublic(resp[off:])
	if perr != nil {
		return tpm.NVPublic{}, false
	}
	return p, true
}

// read fetches an index's content, trying every plausible auth handle with
// and without an empty-password session. The first successful response wins.
func (s *tpmSession) read(handle uint32, size int) ([]byte, bool) {
	if size <= 0 || size > 2048 {
		return nil, false
	}
	for _, auth := range authHandles(handle) {
		for _, build := range []func(uint32, uint32, uint32, uint16) []byte{
			tpm.BuildNVRead,
			tpm.BuildNVReadAuth,
		} {
			cmd := build(auth, handle, uint32(size), 0)
			resp, err := s.client.Submit(cmd)
			if err != nil {
				continue
			}
			code, off, _, herr := tpm.ParseHeader(resp)
			if herr != nil {
				continue
			}
			if code == tpm.RcInitialize {
				if e := s.client.EnsureStarted(); e != nil {
					continue
				}
				resp, err = s.client.Submit(cmd)
				if err != nil {
					continue
				}
				code, off, _, herr = tpm.ParseHeader(resp)
				if herr != nil {
					continue
				}
			}
			if code != tpm.RcSuccess {
				continue
			}
			data, derr := tpm.ParseNVReadBody(resp[off:])
			if derr != nil {
				continue
			}
			return data, true
		}
	}
	return nil, false
}

// write rewrites an index, trying every auth handle and session form. The
// second return is false when every form was rejected (the index keeps its
// old content); a transport error returns an error.
func (s *tpmSession) write(handle uint32, data []byte) (bool, error) {
	var lastErr error
	for _, auth := range authHandles(handle) {
		for _, build := range []func(uint32, uint32, []byte, uint16) []byte{
			tpm.BuildNVWrite,
			tpm.BuildNVWriteAuth,
		} {
			cmd := build(auth, handle, data, 0)
			resp, err := s.client.Submit(cmd)
			if err != nil {
				lastErr = err
				continue
			}
			code, _, _, herr := tpm.ParseHeader(resp)
			if herr != nil {
				lastErr = herr
				continue
			}
			if code == tpm.RcInitialize {
				if e := s.client.EnsureStarted(); e != nil {
					return false, e
				}
				resp, err = s.client.Submit(cmd)
				if err != nil {
					lastErr = err
					continue
				}
				code, _, _, herr = tpm.ParseHeader(resp)
				if herr != nil {
					lastErr = herr
					continue
				}
			}
			if code == tpm.RcSuccess {
				return true, nil
			}
			lastErr = &tpm.Error{Code: code, Msg: fmt.Sprintf("NV 0x%08X write", handle)}
		}
	}
	return false, lastErr
}

// nvExtend mixes a digest into one extend index (NV_Extend). The index's
// value afterwards is H(current || digest) under its name bank — one-way,
// like a PCR; the order matches TPM_CC_PCR_Extend (see
// microsoft/ms-tpm-20-ref's NV_Extend.c).
func (s *tpmSession) nvExtend(handle uint32, digest []byte) (bool, error) {
	var lastErr error
	for _, auth := range authHandles(handle) {
		for _, build := range []func(uint32, uint32, []byte) []byte{
			tpm.BuildNVExtend,
			tpm.BuildNVExtendAuth,
		} {
			cmd := build(auth, handle, digest)
			resp, err := s.client.Submit(cmd)
			if err != nil {
				lastErr = err
				continue
			}
			code, _, _, herr := tpm.ParseHeader(resp)
			if herr != nil {
				lastErr = herr
				continue
			}
			if code == tpm.RcInitialize {
				if e := s.client.EnsureStarted(); e != nil {
					return false, e
				}
				resp, err = s.client.Submit(cmd)
				if err != nil {
					lastErr = err
					continue
				}
				code, _, _, herr = tpm.ParseHeader(resp)
				if herr != nil {
					lastErr = herr
					continue
				}
			}
			if code == tpm.RcSuccess {
				return true, nil
			}
			lastErr = &tpm.Error{Code: code, Msg: fmt.Sprintf("NV 0x%08X extend", handle)}
		}
	}
	return false, lastErr
}

// nvIncrement shifts one counter index by one (NV_Increment is a pure +1:
// no data parameter). The caller verifies by reading the new value back.
func (s *tpmSession) nvIncrement(handle uint32) (bool, error) {
	var lastErr error
	for _, auth := range authHandles(handle) {
		for _, build := range []func(uint32, uint32) []byte{
			tpm.BuildNVIncrement,
			tpm.BuildNVIncrementAuth,
		} {
			cmd := build(auth, handle)
			resp, err := s.client.Submit(cmd)
			if err != nil {
				lastErr = err
				continue
			}
			code, _, _, herr := tpm.ParseHeader(resp)
			if herr != nil {
				lastErr = herr
				continue
			}
			if code == tpm.RcInitialize {
				if e := s.client.EnsureStarted(); e != nil {
					return false, e
				}
				resp, err = s.client.Submit(cmd)
				if err != nil {
					lastErr = err
					continue
				}
				code, _, _, herr = tpm.ParseHeader(resp)
				if herr != nil {
					lastErr = herr
					continue
				}
			}
			if code == tpm.RcSuccess {
				return true, nil
			}
			lastErr = &tpm.Error{Code: code, Msg: fmt.Sprintf("NV 0x%08X increment", handle)}
		}
	}
	return false, lastErr
}

// ekUnique reads the endorsement key's public unique buffer via
// TPM2_ReadPublic(RH_ENDORSEMENT). The EK itself is immutable without a
// platform hierarchy reset, so this records the real key; the PCR extends
// below are the part that actually changes.
func (s *tpmSession) ekUnique() ([]byte, bool) {
	resp, err := s.client.Submit(tpm.BuildReadPublic(tpm.RhEK))
	if err != nil {
		return nil, false
	}
	code, off, _, herr := tpm.ParseHeader(resp)
	if herr != nil || code != tpm.RcSuccess {
		return nil, false
	}
	u, err := tpm.ParsePublicUnique(resp[off:])
	if err != nil {
		return nil, false
	}
	return u, true
}

// policyWrite rewrites a POLICYWRITE index under a trial policy session:
// StartAuthSession -> PolicyNV -> PolicyAuthValue -> NV_Write (auth session).
// Best-effort: any step failing returns false.
func (s *tpmSession) policyWrite(handle uint32, data []byte) (bool, error) {
	resp, err := s.client.Submit(tpm.BuildStartAuthSession())
	if err != nil {
		return false, err
	}
	code, off, _, herr := tpm.ParseHeader(resp)
	if herr != nil || code != tpm.RcSuccess {
		return false, &tpm.Error{Code: code, Msg: "start-auth-session"}
	}
	sh, perr := tpm.ParseStartAuthSession(resp[off:])
	if perr != nil {
		return false, perr
	}
	defer s.submitOK(tpm.BuildFlushContext(sh))
	if !s.submitOK(tpm.BuildPolicyNV(sh, handle, nil)) {
		return false, nil
	}
	if !s.submitOK(tpm.BuildPolicyAuthValue(sh)) {
		return false, nil
	}
	// NV_Write with the policy session as auth handle.
	ok, werr := s.writeWithSession(sh, handle, data)
	return ok, werr
}

// writeAt writes data at an offset inside one NV index (multi-chunk certs).
func (s *tpmSession) writeAt(handle uint32, data []byte, offset uint16) (bool, error) {
	for _, auth := range authHandles(handle) {
		for _, build := range []func(uint32, uint32, []byte, uint16) []byte{
			tpm.BuildNVWrite, tpm.BuildNVWriteAuth,
		} {
			resp, err := s.client.Submit(build(auth, handle, data, offset))
			if err == nil {
				if code, _, _, herr := tpm.ParseHeader(resp); herr == nil && code == tpm.RcSuccess {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// buildEKCertDER makes a self-signed X.509 cert over the new EK: the
// factory OEM signature is replaced by a spoofed CA whose public key is the
// EK unique itself. Not OEM-signed (that needs the factory key), but the
// cert's subject/issuer/serial no longer fingerprint the original chip.
// pcgReader adapts math/rand/v2 to io.Reader for deterministic keys.
type pcgReader struct{ r *rand.Rand }

func (p *pcgReader) Read(b []byte) (int, error) {
	for i := 0; i+8 <= len(b); i += 8 {
		binary.LittleEndian.PutUint64(b[i:i+8], p.r.Uint64())
	}
	if rem := len(b) % 8; rem != 0 {
		binary.LittleEndian.PutUint64(b[len(b)-8:], p.r.Uint64())
	}
	return len(b), nil
}

// skidOf computes a certificate SubjectKeyId (SHA-1 of the public key).
func skidOf(pub any) []byte {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	h := sha1.Sum(spki)
	return h[:]
}

func buildEKCertDER(ekUnique []byte, seed uint64) []byte {
	_ = skidOf
	key, err := ecdsa.GenerateKey(elliptic.P256(), &pcgReader{rand.New(rand.NewPCG(seed, seed^0x9E3779B97F4A7C15))})
	if err != nil {
		return nil
	}
	serial := new(big.Int).SetUint64(seed ^ 0x5A17C33D9E0B1A47)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "EK Spoof",
			Organization: []string{"Spoofer"},
		},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skidOf(&key.PublicKey),
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 27, 4, 2},
			Value:    ekUnique,
			Critical: false,
		}},
	}
	// Chain: fresh intermediate CA issues the EK leaf; NV blob holds
	// leaf||intermediate so verifiers can walk the chain. Still self-signed
	// (no OEM key), but issuer != subject.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), &pcgReader{rand.New(rand.NewPCG(seed^0xA5A5A5A5, seed))})
	if err != nil {
		return nil
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetUint64(seed ^ 0x1A2B3C4D5E6F7788),
		Subject:               pkix.Name{CommonName: "EK Intermediate", Organization: []string{"Spoofer"}},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skidOf(&caKey.PublicKey),
	}
	caDER, err := x509.CreateCertificate(crand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil
	}
	if len(ekUnique) >= 8 {
		serial.SetBytes(ekUnique[:8])
	}
	leafDER, err := x509.CreateCertificate(crand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil
	}
	return append(leafDER, caDER...)
}

func (s *tpmSession) writeWithSession(sh, handle uint32, data []byte) (bool, error) {
	cmd := tpm.BuildNVWriteAuth(sh, handle, data, 0)
	resp, err := s.client.Submit(cmd)
	if err != nil {
		return false, err
	}
	code, _, _, herr := tpm.ParseHeader(resp)
	return herr == nil && code == tpm.RcSuccess, herr
}

// submitOK reports whether one TPM command returned RcSuccess.
func (s *tpmSession) submitOK(cmd []byte) bool {
	resp, err := s.client.Submit(cmd)
	if err != nil {
		return false
	}
	code, _, _, herr := tpm.ParseHeader(resp)
	return herr == nil && code == tpm.RcSuccess
}

// platformCreate re-mints the EK (and its cert at NV 0x01C00002). When
// the EK handle already exists PlatformCreate fails, so flush it first
// and retry: the EK is then re-derived from the rotated seed.
func (s *tpmSession) platformCreate() bool {
	if s.submitOK(tpm.BuildPlatformCreate(tpm.RhOwner, tpm.RhShandle, 0x00000107)) {
		return true
	}
	s.submitOK(tpm.BuildFlushContext(tpm.RhEK))
	return s.submitOK(tpm.BuildPlatformCreate(tpm.RhOwner, tpm.RhShandle, 0x00000107))
}

// changeEPS rotates the endorsement primary seed (password session
// 0x02000000) so PlatformCreate mints an EK from spoofed seed material.
func (s *tpmSession) changeEPS(seed uint64) bool {
	eps := make([]byte, 32)
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(eps[i*8:], seed^uint64(i)*0x9E3779B97F4A7C15)
	}
	return s.submitOK(tpm.BuildChangeEPS(0x02000000, eps))
}

// fixedProps reads GetCapability(TPM_PROPERTIES) manufacturer (0x101) and
// firmware version (0x102). Only a TPM device filter can spoof these; the
// apply path records them so verify can show the residual honestly.
func (s *tpmSession) fixedProps() (manufacturer, firmware uint32, ok bool) {
	resp, err := s.client.Submit(tpm.BuildGetCapabilityFixed())
	if err != nil {
		return 0, 0, false
	}
	code, off, _, herr := tpm.ParseHeader(resp)
	if herr != nil || code != tpm.RcSuccess {
		return 0, 0, false
	}
	props, err := tpm.ParseFixedProps(resp[off:])
	if err != nil {
		return 0, 0, false
	}
	return props[0x101], props[0x102], true
}

// pcrRead reads one PCR's SHA-256 digest.
func (s *tpmSession) pcrRead(index uint32) ([]byte, bool) {
	resp, err := s.client.Submit(tpm.BuildPCRRead(index))
	if err != nil {
		return nil, false
	}
	code, off, _, herr := tpm.ParseHeader(resp)
	if herr != nil || code != tpm.RcSuccess {
		return nil, false
	}
	d, err := tpm.ParsePCRRead(resp[off:])
	if err != nil {
		return nil, false
	}
	return d, true
}

// pcrExtend extends one PCR with a digest. Extending is one-way: the PCR
// can never return to its original value, only be extended again.
func (s *tpmSession) pcrExtend(index uint32, digest []byte) bool {
	resp, err := s.client.Submit(tpm.BuildPCRExtend(index, digest))
	if err != nil {
		return false
	}
	code, _, _, herr := tpm.ParseHeader(resp)
	return herr == nil && code == tpm.RcSuccess
}

// tpmPCRIndexes are the PCRs the shim extends: the whole 0..23 range, so no
// reader — Vanguard included — finds a PCR still holding the OEM's boot-time
// values. 0/2/4/7 are the SecureBoot/boot-chain PCRs Windows itself checks;
// the rest carry boot events and dynamic-APC state that fingerprint just as
// clearly. PCR 23 is included too: it is a dynamic PCR (APC-measured) and
// any reader that enumerates the full 24-PCR set would otherwise find one
// un-extended value.
var tpmPCRIndexes = func() []uint32 {
	out := make([]uint32, 0, 24)
	for i := uint32(0); i <= 23; i++ {
		out = append(out, i)
	}
	return out
}()

// tpmPCRSeed derives the extend digest seed from the machine GUID.
func tpmPCRSeed(r *model.Report) uint64 {
	h := fnv.New64a()
	h.Write([]byte("msfirmware-tpm-pcr-v1"))
	if r != nil {
		h.Write([]byte(r.Identifiers.MachineGUID))
	}
	return h.Sum64()
}

// tpmPCRDigest returns the deterministic random SHA-256 digest used to
// extend one PCR for the spoofed identity.
func tpmPCRDigest(seed uint64, index uint32) []byte {
	rng := rand.New(rand.NewPCG(seed, seed^0x9E3779B97F4A7C15+uint64(index)))
	d := make([]byte, 32)
	for i := 0; i < len(d); i += 8 {
		binary.BigEndian.PutUint64(d[i:], rng.Uint64())
	}
	sum := sha256.Sum256(d)
	return sum[:]
}

// applyTPMIdentity records the EK public key and extends every PCR in
// tpmPCRIndexes (0..23) with deterministic random digests. Extending is
// irreversible; restore re-extends with the original digest (it cannot
// un-extend) and says so.
func applyTPMIdentity(r *model.Report, st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !r.TPM.Present {
		return changes, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return changes, append(warnings, "TPM identity: "+err.Error())
	}
	defer s.close()
	var oldEK []byte
	if u, ok := s.ekUnique(); ok {
		oldEK = u
	}
	// EK apply path: ChangeEPS rotates the endorsement seed, then
	// PlatformCreate re-mints the EK, then NV_Write the cert index
	// 0x01C00002 with fresh bytes (the factory cert is the only proof
	// tying the EK to this chip).
	if s.changeEPS(tpmPCRSeed(r)) {
		st.TPMChangeEPSApplied = true
	} else {
		warnings = append(warnings, "TPM ChangeEPS rejected: EK seed stays factory")
	}
	if s.platformCreate() {
		// Re-read: the re-mint only counts if the EK actually changed.
		if u, ok := s.ekUnique(); ok && len(u) > 0 {
			st.TPMEKHex = hex.EncodeToString(u)
			changes = append(changes, Change{
				Target: "tpm", Key: "EK", Old: "(factory endorsement key)",
				New: hex.EncodeToString(u[:min(8, len(u))]) + "...",
			})
			if len(oldEK) > 0 && string(u) == string(oldEK) {
				warnings = append(warnings, "TPM PlatformCreate: EK unchanged (seed rotation did not re-mint)")
			}
			// EK cert NV: self-signed DER over the new EK, chunked.
			cert := buildEKCertDER(u, tpmPCRSeed(r))
			ok, werr := true, error(nil)
			if len(cert) == 0 {
				ok = false
			}
			for off := 0; ok && off < len(cert); off += 256 {
				end := min(off+256, len(cert))
				if ok, _ := s.writeAt(0x01C00002, cert[off:end], uint16(off)); !ok {
					ok = false
				}
			}
			if ok {
				st.TPMEKCertWritten = true
				changes = append(changes, Change{
					Target: "tpm", Key: "EK cert NV 0x01C00002",
					Old: "(factory EK cert)", New: hex.EncodeToString(cert[:8]) + "...",
				})
			} else {
				warnings = append(warnings, fmt.Sprintf("TPM EK cert NV 0x01C00002: write rejected (%v)", werr))
			}
		} else {
			warnings = append(warnings, "TPM PlatformCreate: EK re-read failed")
		}
	} else {
		warnings = append(warnings, "TPM PlatformCreate rejected: EK stays factory")
	}
	if mfr, fw, ok := s.fixedProps(); ok {
		st.TPMFirmwareVersion = fw
		warnings = append(warnings, fmt.Sprintf(
			"TPM GetCapability: manufacturer 0x%04X firmware 0x%08X is real (only a TPM device filter can spoof it)",
			mfr, fw))
	}
	seed := tpmPCRSeed(r)
	for _, idx := range tpmPCRIndexes {
		orig, ok := s.pcrRead(idx)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("TPM PCR %d: unreadable", idx))
			continue
		}
		digest := tpmPCRDigest(seed, idx)
		if !s.pcrExtend(idx, digest) {
			warnings = append(warnings, fmt.Sprintf("TPM PCR %d: extend rejected", idx))
			continue
		}
		st.TPMPCRs = append(st.TPMPCRs, TPMPCRRecord{
			Index: idx, OrigHex: hex.EncodeToString(orig), NewDigestHex: hex.EncodeToString(digest),
		})
		changes = append(changes, Change{
			Target: "tpm", Key: fmt.Sprintf("PCR %d", idx),
			Old: hex.EncodeToString(orig), New: "(extended)",
		})
	}
	return changes, warnings
}

// dryRunTPMIdentity reports the PCR extends Apply would perform.
func dryRunTPMIdentity(r *model.Report) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !r.TPM.Present {
		return changes, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return changes, append(warnings, "TPM identity: "+err.Error())
	}
	defer s.close()
	seed := tpmPCRSeed(r)
	for _, idx := range tpmPCRIndexes {
		orig, ok := s.pcrRead(idx)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("TPM PCR %d: unreadable", idx))
			continue
		}
		changes = append(changes, Change{
			Target: "tpm", Key: fmt.Sprintf("PCR %d", idx),
			Old: hex.EncodeToString(orig), New: "(would extend)",
		})
		_ = seed
	}
	return changes, warnings
}

// restoreTPMPCRs re-extends each PCR with its original digest. PCRs cannot be
// un-extended, so this only mixes the original value back in.
func restoreTPMPCRs(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if len(st.TPMPCRs) == 0 {
		return changes, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return changes, append(warnings, "TPM PCR restore: "+err.Error())
	}
	defer s.close()
	for _, rec := range st.TPMPCRs {
		orig, derr := hex.DecodeString(rec.OrigHex)
		if derr != nil || len(orig) != 32 {
			warnings = append(warnings, fmt.Sprintf("TPM PCR %d: bad stored digest", rec.Index))
			continue
		}
		if !s.pcrExtend(rec.Index, orig) {
			warnings = append(warnings, fmt.Sprintf("TPM PCR %d: restore extend rejected", rec.Index))
			continue
		}
		changes = append(changes, Change{Target: "tpm", Key: fmt.Sprintf("PCR %d", rec.Index), New: "(re-extended)"})
	}
	return changes, warnings
}

// verifyTPMIdentity checks each recorded PCR now differs from its original.
func verifyTPMIdentity(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	if len(st.TPMPCRs) == 0 {
		return items, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return items, append(warnings, "TPM PCR verify: "+err.Error())
	}
	defer s.close()
	for _, rec := range st.TPMPCRs {
		item := VerifyItem{Check: fmt.Sprintf("tpm PCR %d", rec.Index)}
		got, ok := s.pcrRead(rec.Index)
		switch {
		case !ok:
			item.Status = "skipped"
			item.Detail = "PCR unreadable"
		case hex.EncodeToString(got) == rec.OrigHex:
			item.Status = "mismatch"
			item.Detail = "PCR still holds original digest"
		default:
			item.Status = "ok"
		}
		items = append(items, item)
	}
	return items, warnings
}

// tpmNVSeed derives the RNG seed from the machine GUID so a dry run and the
// apply that follows it produce byte-identical rewrites, and so re-applying
// on an already-spoofed machine reproduces the same plan.
func tpmNVSeed(r *model.Report) uint64 {
	h := fnv.New64a()
	h.Write([]byte("msfirmware-tpmnv-v1"))
	if r != nil {
		h.Write([]byte(r.Identifiers.MachineGUID))
	}
	return h.Sum64()
}

func tpmNVPlanFor(r *model.Report, s *tpmSession) (TPMNVPlan, error) {
	rng := rand.New(rand.NewPCG(tpmNVSeed(r), tpmNVSeed(r)^0x9E3779B97F4A7C15))
	if handles := s.listNVHandles(); len(handles) > 0 {
		return PlanTPMNVHandles(handles, s.probe, s.read, rng), nil
	}
	return PlanTPMNV(s.probe, s.read, rng), nil
}

// applyTPMNVSpoof scans the TPM's NV space, rewrites every spoofable index,
// verifies each write by reading it back, and records the originals in st.
// A machine without a spoofable TPM is not an error: the module reports
// nothing and says why.
func applyTPMNVSpoof(r *model.Report, st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !r.TPM.Present {
		return changes, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return changes, append(warnings, "TPM NV: "+err.Error())
	}
	defer s.close()
	plan, perr := tpmNVPlanFor(r, s)
	if perr != nil {
		return changes, append(warnings, "TPM NV: "+perr.Error())
	}
	if len(plan.Rewrites) == 0 {
		return changes, warnings
	}
	for _, rec := range plan.Rewrites {
		var ok bool
		var werr error
		switch rec.Kind {
		case nvKindCounter:
			ok, werr = s.nvIncrement(rec.Index)
		case nvKindExtend:
			ok, werr = s.nvExtend(rec.Index, rec.NewBytes)
		case nvKindPolicy:
			ok, werr = s.policyWrite(rec.Index, rec.NewBytes)
		default:
			// pin / platform-create / ordinary: plain NV_Write under
			// owner/platform auth handles.
			ok, werr = s.write(rec.Index, rec.NewBytes)
		}
		if werr != nil {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: %v", rec.Index, werr))
			continue
		}
		if !ok {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: operation rejected by every auth form", rec.Index))
			continue
		}
		// Read-back: ordinary and counter indices store the planned bytes
		// exactly; an extend index stores H(original || digest), which
		// verifyTPMNVSpoof recomputes from the stored name algorithm, so
		// here only the width is checked.
		if rec.Kind == nvKindExtend {
			if back, okRead := s.read(rec.Index, rec.OrigLen); !okRead || len(back) != rec.OrigLen {
				warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: read-back mismatch after extend", rec.Index))
				continue
			}
		} else {
			back, okRead := s.read(rec.Index, len(rec.NewBytes))
			if !okRead || string(back) != string(rec.NewBytes) {
				warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: read-back mismatch after write", rec.Index))
				continue
			}
		}
		changes = append(changes, Change{
			Target: "tpmnv",
			Key:    fmt.Sprintf("0x%08X", rec.Index),
			Old:    hex.EncodeToString(rec.OrigBytes),
			New:    hex.EncodeToString(rec.NewBytes),
		})
		st.TPMNVSpoofed = append(st.TPMNVSpoofed, TPMNVRewriteRecord{
			Index:   rec.Index,
			Kind:    rec.Kind,
			NameAlg: rec.NameAlg,
			OrigHex: hex.EncodeToString(rec.OrigBytes),
			NewHex:  hex.EncodeToString(rec.NewBytes),
		})
	}
	return changes, warnings
}

// dryRunTPMNV reports the NV rewrites Apply would make. The scan is the same
// code path with the same seed, so the reported bytes match what apply writes.
func dryRunTPMNV(r *model.Report) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if !r.TPM.Present {
		return changes, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return changes, append(warnings, "TPM NV: "+err.Error())
	}
	defer s.close()
	plan, perr := tpmNVPlanFor(r, s)
	if perr != nil {
		return changes, append(warnings, "TPM NV: "+perr.Error())
	}
	for _, rec := range plan.Rewrites {
		changes = append(changes, Change{
			Target: "tpmnv",
			Key:    fmt.Sprintf("0x%08X", rec.Index),
			Old:    hex.EncodeToString(rec.OrigBytes),
			New:    hex.EncodeToString(rec.NewBytes),
		})
	}
	if len(plan.Rewrites) == 0 && len(plan.Skipped) > 0 {
		warnings = append(warnings, fmt.Sprintf("TPM NV: %d indices probed, none spoofable (%v)",
			plan.totalSkipped(), plan.Skipped))
	}
	return changes, warnings
}

// restoreTPMNVSpoof writes the backed-up original bytes back to their
// indices. Counter and extend restores are best-effort: NV_Increment and
// NV_Extend are one-way, so the original value is only recoverable when
// firmware accepts a plain NV_Write on a counter (counter) or when the
// original digest is mixed back in (extend — the index ends at
// H(current || original), never the original itself). Both cases warn.
func restoreTPMNVSpoof(st *State) ([]Change, []string) {
	var changes []Change
	var warnings []string
	if len(st.TPMNVSpoofed) == 0 {
		return changes, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return changes, append(warnings, "TPM NV restore: "+err.Error())
	}
	defer s.close()
	for _, rec := range st.TPMNVSpoofed {
		orig, derr := hex.DecodeString(rec.OrigHex)
		if derr != nil {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: bad stored hex", rec.Index))
			continue
		}
		var ok bool
		var werr error
		oneWay := false
		switch rec.Kind {
		case nvKindCounter:
			// NV_Increment is one-way; the only route back is NV_Write.
			ok, werr = s.write(rec.Index, orig)
		case nvKindExtend:
			// Re-extend with the original digest (one-way, like a PCR).
			ok, werr = s.nvExtend(rec.Index, orig)
			oneWay = true
		default:
			ok, werr = s.write(rec.Index, orig)
		}
		if werr != nil {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X restore: %v", rec.Index, werr))
			continue
		}
		if !ok {
			detail := "operation rejected by every auth form"
			if rec.Kind == nvKindCounter {
				detail = "NV_Write rejected (counter restore needs it; NV_Increment is one-way)"
			}
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X restore: %s", rec.Index, detail))
			continue
		}
		newText := "(restored)"
		if oneWay {
			newText = "(re-extended)"
			warnings = append(warnings, fmt.Sprintf(
				"TPM NV 0x%08X restore: extend is one-way — re-extended with the original digest, value is H(current || digest)", rec.Index))
		}
		changes = append(changes, Change{
			Target: "tpmnv",
			Key:    fmt.Sprintf("0x%08X", rec.Index),
			New:    newText,
		})
	}
	return changes, warnings
}

// verifyTPMNVSpoof reads every recorded index back and compares with the
// spoofed bytes the apply persisted. Extend indices store H(original ||
// digest) under their name bank, which is recomputed here (ms-tpm-20-ref's
// NV_Extend.c confirms the concatenation order).
func verifyTPMNVSpoof(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	if len(st.TPMNVSpoofed) == 0 {
		return items, warnings
	}
	s, err := openTPMSession()
	if err != nil {
		return items, append(warnings, "TPM NV verify: "+err.Error())
	}
	defer s.close()
	for _, rec := range st.TPMNVSpoofed {
		item := VerifyItem{
			Check:    fmt.Sprintf("tpm nv 0x%08X", rec.Index),
			Expected: rec.NewHex,
		}
		want, derr := hex.DecodeString(rec.NewHex)
		orig, oerr := hex.DecodeString(rec.OrigHex)
		if derr != nil || (rec.Kind == nvKindExtend && oerr != nil) {
			item.Status = "mismatch"
			item.Detail = "bad stored hex"
			items = append(items, item)
			continue
		}
		if rec.Kind == nvKindExtend {
			mixed := extendDigest(rec.NameAlg, orig, want)
			if mixed == nil {
				item.Status = "skipped"
				item.Detail = "unsupported name algorithm"
				items = append(items, item)
				continue
			}
			want = mixed
			item.Expected = hex.EncodeToString(want)
		}
		got, ok := s.read(rec.Index, len(want))
		switch {
		case !ok:
			item.Status = "skipped"
			item.Detail = "index unreadable (auth or size policy)"
		case string(got) != string(want):
			item.Status = "mismatch"
			item.Actual = hex.EncodeToString(got)
		default:
			item.Status = "ok"
		}
		items = append(items, item)
	}
	return items, warnings
}
