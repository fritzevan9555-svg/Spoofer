//go:build windows

package spoof

import (
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/rand/v2"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
	"github.com/fritzevan9555-svg/spoofer/internal/tpm"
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

// probe decodes one NV index's public area; false when the index does not
// exist. A not-started TPM is started once (CLEAR) and the probe retried.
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

// read fetches an index's content, trying the no-auth form first and the
// empty-password session as fallback (indices with AUTHREAD but no policy).
func (s *tpmSession) read(handle uint32, size int) ([]byte, bool) {
	if size <= 0 || size > 2048 {
		return nil, false
	}
	for _, build := range []func(uint32, uint32, uint32, uint16) []byte{
		tpm.BuildNVRead,
		tpm.BuildNVReadAuth,
	} {
		resp, err := s.client.Submit(build(tpm.RhOwner, handle, uint32(size), 0))
		if err != nil {
			return nil, false
		}
		code, off, _, herr := tpm.ParseHeader(resp)
		if herr != nil {
			return nil, false
		}
		if code == tpm.RcInitialize {
			if e := s.client.EnsureStarted(); e == nil {
				resp, err = s.client.Submit(build(tpm.RhOwner, handle, uint32(size), 0))
				if err != nil {
					return nil, false
				}
				code, off, _, herr = tpm.ParseHeader(resp)
				if herr != nil {
					return nil, false
				}
			}
		}
		if code != tpm.RcSuccess {
			continue
		}
		data, derr := tpm.ParseNVReadBody(resp[off:])
		if derr != nil {
			return nil, false
		}
		return data, true
	}
	return nil, false
}

// write rewrites an index, trying no-auth then the password session. The
// second return is false when every auth form was rejected (the index keeps
// its old content); a hard failure returns an error.
func (s *tpmSession) write(handle uint32, data []byte) (bool, error) {
	for _, build := range []func(uint32, uint32, []byte, uint16) []byte{
		tpm.BuildNVWrite,
		tpm.BuildNVWriteAuth,
	} {
		resp, err := s.client.Submit(build(tpm.RhOwner, handle, data, 0))
		if err != nil {
			return false, err
		}
		code, _, _, herr := tpm.ParseHeader(resp)
		if herr != nil {
			return false, herr
		}
		switch code {
		case tpm.RcSuccess:
			return true, nil
		case tpm.RcInitialize:
			if e := s.client.EnsureStarted(); e != nil {
				return false, e
			}
			resp, err = s.client.Submit(build(tpm.RhOwner, handle, data, 0))
			if err != nil {
				return false, err
			}
			code, _, _, herr = tpm.ParseHeader(resp)
			if herr != nil {
				return false, herr
			}
			if code == tpm.RcSuccess {
				return true, nil
			}
		case tpm.RcAttributes:
			continue // wrong auth form; try the next one
		default:
			return false, &tpm.Error{Code: code, Msg: fmt.Sprintf("NV 0x%08X write", handle)}
		}
	}
	return false, nil
}

// tpmNVSeed derives the RNG seed from the machine GUID so a dry run and the
// apply that follows it produce byte-identical rewrites, and so re-applying
// on an already-spoofed machine reproduces the same plan.
func tpmNVSeed(r *model.Report) uint64 {
	h := fnv.New64a()
	h.Write([]byte("spoofer-tpmnv-v1"))
	if r != nil {
		h.Write([]byte(r.Identifiers.MachineGUID))
	}
	return h.Sum64()
}

func tpmNVPlanFor(r *model.Report, s *tpmSession) (TPMNVPlan, error) {
	rng := rand.New(rand.NewPCG(tpmNVSeed(r), tpmNVSeed(r)^0x9E3779B97F4A7C15))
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
		ok, werr := s.write(rec.Index, rec.NewBytes)
		if werr != nil {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: %v", rec.Index, werr))
			continue
		}
		if !ok {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: write rejected by every auth form", rec.Index))
			continue
		}
		back, okRead := s.read(rec.Index, len(rec.NewBytes))
		if !okRead || string(back) != string(rec.NewBytes) {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X: read-back mismatch after write", rec.Index))
			continue
		}
		changes = append(changes, Change{
			Target: "tpmnv",
			Key:    fmt.Sprintf("0x%08X", rec.Index),
			Old:    hex.EncodeToString(rec.OrigBytes),
			New:    hex.EncodeToString(rec.NewBytes),
		})
		st.TPMNVSpoofed = append(st.TPMNVSpoofed, TPMNVRewriteRecord{
			Index:   rec.Index,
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

// restoreTPMNVSpoof writes the backed-up original bytes back to their indices.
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
		ok, werr := s.write(rec.Index, orig)
		if werr != nil {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X restore: %v", rec.Index, werr))
			continue
		}
		if !ok {
			warnings = append(warnings, fmt.Sprintf("TPM NV 0x%08X restore: write rejected", rec.Index))
			continue
		}
		changes = append(changes, Change{
			Target: "tpmnv",
			Key:    fmt.Sprintf("0x%08X", rec.Index),
			New:    "(restored)",
		})
	}
	return changes, warnings
}

// verifyTPMNVSpoof reads every recorded index back and compares with the
// spoofed bytes the apply persisted.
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
		if derr != nil {
			item.Status = "mismatch"
			item.Detail = "bad stored hex"
			items = append(items, item)
			continue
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
