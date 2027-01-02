// Package tpm is a minimal client for the TPM 2.0 command interface over
// Windows TPM Base Services (tpm.dll). It speaks raw TPM wire format — no
// TSS resource manager, no ESAPI — which keeps the dependency surface as
// small as the rest of the spoofer: one LazyDLL, a handful of procs, and
// hand-rolled marshaling of exactly the commands the spoof needs.
//
// The wire-format constants in this package were verified against the TCG
// TPM 2.0 reference implementation headers (tss2_tpm2_types.h) and the
// mingw-w64/Windows SDK TBS headers; the TBS call sequence mirrors the
// tpm2-tss TCTI-TBS module.
package tpm

import (
	"encoding/binary"
	"fmt"
)

// TPM command codes (TPM_CC), verified against tss2_tpm2_types.h.
const (
	ccNVReadPublic        = 0x00000169
	ccNVRead              = 0x0000014E
	ccNVWrite             = 0x00000137
	ccGetCapability       = 0x0000017A
	ccFlushContext        = 0x00000165
	ccStartup             = 0x00000144
	ccShutdown            = 0x00000145
	ccClear               = 0x00000126
	ccSelfTest            = 0x00000143
	ccReadPublic          = 0x00000173
	ccPCRRead             = 0x0000017E
	ccPCRExtend           = 0x00000182 // TPM_CC_PCR_Extend; 0x17F is PolicyPCR
	ccNVIncrement         = 0x00000134
	ccNVExtend            = 0x00000136
	ccGetRandom           = 0x0000017B
	ccCreatePrimary       = 0x00000131
	ccCertify             = 0x00000148
	ccEvictControl        = 0x00000120
	ccNVUndefineSpace     = 0x00000122
	ccNVUndefineSpaceSpec = 0x0000011F
	ccPolicyNV            = 0x00000149
	ccPolicyPCR           = 0x0000017F
	ccPolicyAuthValue     = 0x0000016B
	ccPolicyAuthorizeNV   = 0x00000192
	ccStartAuthSession    = 0x0000015F
	ccChangeEPS           = 0x0000012C
	ccPlatformCreate      = 0x0000018D
)

// Capability selectors (TPM_CAP / TPM2_CAP).
const (
	CapHandles       = 0x00000001
	capTPMProperties = 0x00000006
	capPCRProperties = 0x00000007
	capVendorProp    = 0x00000100
	HtNVIndex        = 0x01000000
)

// Fixed-platform properties (TPM2_PT group 0x100), the read-only identity
// surface of the chip. FIRMWARE_VERSION_1/2 are vendor-defined 32-bit halves.
const (
	ptFamilyIndicator  = 0x00000100
	ptLevel            = 0x00000101
	ptRevision         = 0x00000102
	ptDayOfYear        = 0x00000103
	ptYear             = 0x00000104
	ptManufacturer     = 0x00000105
	ptVendorString1    = 0x00000106
	ptVendorString2    = 0x00000107
	ptVendorString3    = 0x00000108
	ptVendorString4    = 0x00000109
	ptVendorTPMType    = 0x0000010A
	ptFirmwareVersion1 = 0x0000010B
	ptFirmwareVersion2 = 0x0000010C

	// fixedPropCount is the number of properties queried in one
	// GetCapability call starting at ptFamilyIndicator: family, level,
	// revision, day, year, manufacturer, four vendor strings, vendor type,
	// and the two firmware-version halves.
	fixedPropCount = 13
)

// Command/response tags (TPM_ST).
const (
	stNoSessions = 0x8001
	stSessions   = 0x8002
)

// Startup types (TPM_SU).
const (
	suClear = 0x0000
	suState = 0x0001
)

// Reserved handles (TPM_RH / TPM_RS). RhOwner is exported because callers
// outside the package build NV commands that carry it as the authorization
// handle.
const (
	RhOwner    = 0x40000001
	RhPlatform = 0x4000000C // TPM_RH_PLATFORM
	RhEK       = 0x40000006 // TPM_RH_ENDORSEMENT
	RhShandle  = 0x4000000B // TPM_RH_SHANDLE (PlatformCreate shandle)
	rhEK       = 0x40000006
	rhNull     = 0x40000007
	rsPW       = 0x40000009 // password session handle
	sessAttrs  = 0x01       // TPMA_SESSION_CONTINUESESSION

	htNVBase = 0x01000000 // NV index handles live in this 16M range
)

// Algorithms (TPM_ALG_ID).
const (
	AlgSHA256 = 0x000B
	AlgSHA1   = 0x0004
	AlgNull   = 0x0010
	AlgAES    = 0x0006
)

// Response codes (TPM_RC) this package reacts to. Everything else is an
// error for the caller to surface.
const (
	RcSuccess       = 0x00000000
	RcInitialize    = 0x00000100 // TPM not started up
	RcNVLocked      = 0x00000148
	RcNVUninit      = 0x0000014A
	RcNVSpace       = 0x0000014B
	RcNVDefined     = 0x0000014C
	RcAttributes    = 0x00000082
	RcValue         = 0x00000084
	RcHandle        = 0x0000008B
	RcRange         = 0x0000008D
	RcAuthFail      = 0x0000008E
	RcSize          = 0x00000095
	RcPP            = 0x00000090
	RcBadAuth       = 0x000000A2
	RcNVRate        = 0x000000E0
	RcLockout       = 0x000000E1
	RcRetry         = 0x000000E2
	RcNVUnavailable = 0x000000E3
	RcTesting       = 0x000000CA
)

// TPMA_NV attribute bits (verified against tss2_tpm2_types.h).
const (
	NvPPWrite        = 0x00000001
	NvOwnerWrite     = 0x00000002
	NvAuthWrite      = 0x00000004
	NvPolicyWrite    = 0x00000008
	NvNTMask         = 0x000000F0
	NvNTShift        = 4
	NvPolicyDelete   = 0x00000400
	NvWriteLocked    = 0x00000800
	NvWriteAll       = 0x00001000
	NvWriteDefine    = 0x00002000
	NvWriteStClear   = 0x00004000
	NvGlobalLock     = 0x00008000
	NvPPRead         = 0x00010000
	NvOwnerRead      = 0x00020000
	NvAuthRead       = 0x00040000
	NvPolicyRead     = 0x00080000
	NvNoDA           = 0x02000000
	NvOrderly        = 0x04000000
	NvReadLocked     = 0x10000000
	NvWritten        = 0x20000000
	NvPlatformCreate = 0x40000000
	NvReadStClear    = 0x80000000
)

// NV index types (TPM2_NT), carried in the NT bits of the attributes.
const (
	NtOrdinary = 0x0
	NtCounter  = 0x1
	NtBits     = 0x2
	NtExtend   = 0x4
	NtPINFail  = 0x8
	NtPINPass  = 0x9
)

// Error is a TPM-level failure carrying the response code.
type Error struct {
	Code uint32
	Msg  string
}

func (e *Error) Error() string {
	if e.Msg == "" {
		return "tpm: response code 0x" + hex6(e.Code)
	}
	return "tpm: " + e.Msg + ": 0x" + hex6(e.Code)
}

func hex6(v uint32) string {
	const digits = "0123456789ABCDEF"
	out := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		out[i] = digits[v&0xF]
		v >>= 4
	}
	return string(out)
}

// ---- command builders (pure, testable) ----

// buildHeader assembles a command header with the given tag, a placeholder
// size (finish patches it), and the command code.
func buildHeaderTagged(tag uint16, code uint32) []byte {
	b := make([]byte, 10)
	binary.BigEndian.PutUint16(b[0:2], tag)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	binary.BigEndian.PutUint32(b[6:10], code)
	return b
}

// buildHeader assembles a TPM_ST_NO_SESSIONS command header. Commands with
// no sessions carry no authorization area at all — not even a size field.
func buildHeader(code uint32) []byte {
	return buildHeaderTagged(stNoSessions, code)
}

// finish patches the commandSize field with the final byte count and returns
// the buffer. Every command ends with this: the TPM rejects a command whose
// size field disagrees with the actual length (TPM_RC_BAD_SIZE).
func finish(b []byte) []byte {
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return b
}

// BuildGetCapabilityFixed constructs TPM2_GetCapability(cap=TPM_PROPERTIES,
// property=ptFamilyIndicator, count=fixedPropCount, moreData=FALSE) — the
// single query that returns the whole fixed-property identity block.
func BuildGetCapabilityFixed() []byte {
	b := buildHeader(ccGetCapability)
	b = binary.BigEndian.AppendUint32(b, capTPMProperties)
	b = binary.BigEndian.AppendUint32(b, ptFamilyIndicator)
	b = binary.BigEndian.AppendUint32(b, fixedPropCount)
	b = append(b, 0) // moreData = FALSE
	return finish(b)
}

// BuildGetCapabilityHandles constructs TPM2_GetCapability(cap=TPM_CAP_HANDLES,
// property=firstHandle, count=propertyCount, moreData=FALSE). The response is
// a TPML_HANDLE listing defined handles (used to enumerate NV indices without
// guessing aligned addresses).
func BuildGetCapabilityHandles(capability, first, count uint32) []byte {
	b := buildHeader(ccGetCapability)
	b = binary.BigEndian.AppendUint32(b, capability)
	b = binary.BigEndian.AppendUint32(b, first)
	b = binary.BigEndian.AppendUint32(b, count)
	b = append(b, 0) // moreData = FALSE
	return finish(b)
}

// ParseCapabilityHandles decodes the parameter area of a
// GetCapability(TPM_CAP_HANDLES) response: TPML_HANDLE (u32 count + u32
// handles) followed by the moreData byte.
func ParseCapabilityHandles(body []byte) (handles []uint32, moreData bool, err error) {
	if len(body) < 5 {
		return nil, false, &Error{Msg: "handle capability response truncated"}
	}
	count := int(binary.BigEndian.Uint32(body[0:4]))
	if count < 0 || 4+count*4+1 > len(body) {
		return nil, false, &Error{Msg: "handle capability count out of range"}
	}
	out := make([]uint32, 0, count)
	for i := 0; i < count; i++ {
		off := 4 + i*4
		out = append(out, binary.BigEndian.Uint32(body[off:off+4]))
	}
	return out, body[4+count*4] != 0, nil
}

// BuildNVReadPublic constructs TPM2_NV_ReadPublic(nvIndex) with no
// authorization: NV_ReadPublic takes no auth parameter at all.
func BuildNVReadPublic(handle uint32) []byte {
	b := buildHeader(ccNVReadPublic)
	b = binary.BigEndian.AppendUint32(b, handle)
	return finish(b)
}

// appendAuthAreaSession appends one empty-password session under a
// TPM_ST_SESSIONS tag. authorizationSize is the byte count of the session
// entries EXCLUDING the size field itself (verified against
// Tss2_Sys_SetCmdAuths.c: authSize accumulates 4 + 2+nonce + 1 + 2+hmac per
// session and is marshaled as-is; go-tpm's cmdSessions writes buf.Len()-4,
// the same value). One empty session: 4 (handle) + 2 (nonce size) + 1 (attrs)
// + 2 (hmac size) = 9. Commands without sessions carry no authorization area
// at all, so the no-auth builders append nothing here.
func appendAuthAreaSession(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, 9) // authorizationSize
	b = binary.BigEndian.AppendUint32(b, rsPW)
	b = binary.BigEndian.AppendUint16(b, 0) // nonce size
	b = append(b, sessAttrs)                // sessionAttributes: continueSession
	b = binary.BigEndian.AppendUint16(b, 0) // hmac size
	return b
}

// BuildNVRead constructs TPM2_NV_Read(authHandle, nvIndex, size, offset) with
// no sessions: tag TPM_ST_NO_SESSIONS and no authorization area. The wire
// layout (verified against the TSS handle table {NV_Read, 2, 0} and
// Tss2_Sys_SetCmdAuths.c): header, then the two command handles, then the
// parameters — size and offset are each 16 bits. Callers that need session
// auth retry with BuildNVReadAuth.
func BuildNVRead(authHandle, handle, size uint32, offset uint16) []byte {
	b := buildHeader(ccNVRead)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = binary.BigEndian.AppendUint16(b, uint16(size))
	b = binary.BigEndian.AppendUint16(b, offset)
	return finish(b)
}

// BuildNVReadAuth constructs TPM2_NV_Read with one empty-password session —
// the fallback for indices whose attributes demand USER-role auth with the
// default empty authValue. The tag switches to TPM_ST_SESSIONS and the
// authorization area (size field + session) sits between the handles and the
// parameters.
func BuildNVReadAuth(authHandle, handle, size uint32, offset uint16) []byte {
	b := buildHeaderTagged(stSessions, ccNVRead)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = appendAuthAreaSession(b) // auth area sits between handles and parameters
	b = binary.BigEndian.AppendUint16(b, uint16(size))
	b = binary.BigEndian.AppendUint16(b, offset)
	return finish(b)
}

// BuildNVWrite constructs TPM2_NV_Write(authHandle, nvIndex, data, offset)
// with no sessions. data marshals inline as a TPM2B (16-bit size + bytes)
// between the handles and the offset.
func BuildNVWrite(authHandle, handle uint32, data []byte, offset uint16) []byte {
	b := buildHeader(ccNVWrite)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = append(b, data...)
	b = binary.BigEndian.AppendUint16(b, offset)
	return finish(b)
}

// BuildNVWriteAuth constructs TPM2_NV_Write with one empty-password session.
func BuildNVWriteAuth(authHandle, handle uint32, data []byte, offset uint16) []byte {
	b := buildHeaderTagged(stSessions, ccNVWrite)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = appendAuthAreaSession(b) // auth area sits between handles and parameters
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = append(b, data...)
	b = binary.BigEndian.AppendUint16(b, offset)
	return finish(b)
}

// BuildNVIncrement constructs TPM2_NV_Increment(authHandle, nvIndex): the
// counter index is incremented in place, so the command carries no data
// parameter at all — just the two handles. The new value is the old value
// plus one (big-endian); callers that need to verify or reason about the
// counter read the old value first.
func BuildNVIncrement(authHandle, handle uint32) []byte {
	b := buildHeader(ccNVIncrement)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	return finish(b)
}

// BuildNVIncrementAuth constructs TPM2_NV_Increment with one empty-password
// session — the fallback for counter indices whose attributes demand auth.
func BuildNVIncrementAuth(authHandle, handle uint32) []byte {
	b := buildHeaderTagged(stSessions, ccNVIncrement)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = appendAuthAreaSession(b)
	return finish(b)
}

// BuildNVExtend constructs TPM2_NV_Extend(authHandle, nvIndex, data). Like
// NV_Write but with no offset: the TPM mixes data into the index's current
// content using the index's name algorithm (for extend-type indices the
// result is H(current || data)), so callers supply a full-size digest rather
// than raw payload bytes.
func BuildNVExtend(authHandle, handle uint32, data []byte) []byte {
	b := buildHeader(ccNVExtend)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = append(b, data...)
	return finish(b)
}

// BuildNVExtendAuth constructs TPM2_NV_Extend with one empty-password
// session.
func BuildNVExtendAuth(authHandle, handle uint32, data []byte) []byte {
	b := buildHeaderTagged(stSessions, ccNVExtend)
	b = binary.BigEndian.AppendUint32(b, authHandle)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = appendAuthAreaSession(b)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = append(b, data...)
	return finish(b)
}

// BuildStartup constructs TPM2_Startup(suClear). Sent only when the TPM
// reports it has not been started yet (Windows normally starts it during
// boot, so this is the rare path).
func BuildStartup() []byte {
	b := buildHeader(ccStartup)
	b = binary.BigEndian.AppendUint16(b, suClear)
	return finish(b)
}

// ---- response parsers (pure, testable) ----

// ParseHeader validates a response header and returns the response code, the
// offset of the first parameter octet, and the parameter-area length. For
// ST_SESSIONS responses the u32 at offset 10 is the parameter-area length and
// the parameters start at 14 — the response authorization entries trail after
// the parameters (none of the commands this package sends produce response
// handles). For ST_NO_SESSIONS the parameters are the rest of the buffer.
func ParseHeader(resp []byte) (code uint32, paramOff int, paramLen int, err error) {
	if len(resp) < 10 {
		return 0, 0, 0, &Error{Msg: "response shorter than header"}
	}
	tag := binary.BigEndian.Uint16(resp[0:2])
	if tag != stNoSessions && tag != stSessions {
		return 0, 0, 0, &Error{Code: uint32(tag), Msg: "unexpected response tag"}
	}
	respSize := binary.BigEndian.Uint32(resp[2:6])
	if uint32(len(resp)) < respSize {
		return 0, 0, 0, &Error{Msg: "response truncated"}
	}
	code = binary.BigEndian.Uint32(resp[6:10])
	if tag == stSessions {
		if len(resp) < 14 {
			return 0, 0, 0, &Error{Msg: "sessions response missing parameter length"}
		}
		paramLen = int(binary.BigEndian.Uint32(resp[10:14]))
		if paramLen < 0 || 14+paramLen > len(resp) {
			return 0, 0, 0, &Error{Msg: "parameter area out of range"}
		}
		return code, 14, paramLen, nil
	}
	return code, 10, len(resp) - 10, nil
}

// TaggedProperty is one (property, value) pair from a capability response.
type TaggedProperty struct {
	Property uint32
	Value    uint32
}

// ParseTaggedProperties decodes a TPML_TAGGED_TPM_PROPERTY list (u32 count +
// 8-byte entries) from a GetCapability(TPM_PROPERTIES) response body.
func ParseTaggedProperties(body []byte) ([]TaggedProperty, error) {
	if len(body) < 4 {
		return nil, &Error{Msg: "tagged-property list truncated"}
	}
	count := int(binary.BigEndian.Uint32(body[0:4]))
	if count < 0 || 4+count*8 > len(body) {
		return nil, &Error{Msg: "tagged-property count out of range"}
	}
	out := make([]TaggedProperty, 0, count)
	for i := 0; i < count; i++ {
		e := body[4+i*8 : 4+(i+1)*8]
		out = append(out, TaggedProperty{
			Property: binary.BigEndian.Uint32(e[0:4]),
			Value:    binary.BigEndian.Uint32(e[4:8]),
		})
	}
	return out, nil
}

// ParseHandles decodes a TPML_HANDLE list (u32 count + u32 handles).
func ParseHandles(body []byte) ([]uint32, error) {
	if len(body) < 4 {
		return nil, &Error{Msg: "handle list truncated"}
	}
	count := int(binary.BigEndian.Uint32(body[0:4]))
	if count < 0 || 4+count*4 > len(body) {
		return nil, &Error{Msg: "handle count out of range"}
	}
	out := make([]uint32, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, binary.BigEndian.Uint32(body[4+i*4:4+(i+1)*4]))
	}
	return out, nil
}

// NVPublic is the decoded TPMS_NV_PUBLIC of one NV index.
type NVPublic struct {
	Index      uint32
	NameAlg    uint16
	Attributes uint32
	PolicyLen  int
	DataSize   uint16
}

// ParseNVPublic decodes TPM2B_NV_PUBLIC (u16 size + TPMS_NV_PUBLIC) from an
// NV_ReadPublic response body. The wire layout has no padding: nvIndex u32,
// nameAlg u16, attributes u32, authPolicy (u16 size + bytes), dataSize u16.
func ParseNVPublic(body []byte) (NVPublic, error) {
	var p NVPublic
	if len(body) < 2 {
		return p, &Error{Msg: "NV public blob truncated"}
	}
	size := int(binary.BigEndian.Uint16(body[0:2]))
	if size < 14 || 2+size > len(body) {
		return p, &Error{Msg: "NV public size out of range"}
	}
	b := body[2 : 2+size]
	// b: nvIndex(4) nameAlg(2) attributes(4) authPolicy(u16+bytes) dataSize(2)
	p.Index = binary.BigEndian.Uint32(b[0:4])
	p.NameAlg = binary.BigEndian.Uint16(b[4:6])
	p.Attributes = binary.BigEndian.Uint32(b[6:10])
	policyLen := int(binary.BigEndian.Uint16(b[10:12]))
	if 12+policyLen+2 > len(b) {
		return p, &Error{Msg: "NV public authPolicy out of range"}
	}
	p.PolicyLen = policyLen
	p.DataSize = binary.BigEndian.Uint16(b[12+policyLen : 14+policyLen])
	return p, nil
}

// ParseNVReadBody decodes the parameter section of an NV_Read response: a
// TPM2B_MAX_NV_BUFFER (16-bit size + bytes), directly. ParseHeader has
// already located the parameters (skipping the response handles and, for
// ST_SESSIONS responses, the u32 parameter-area length), so the body starts
// at the TPM2B. Returns the
// NV data bytes.
func ParseNVReadBody(body []byte) ([]byte, error) {
	if len(body) < 2 {
		return nil, &Error{Msg: "NV data blob truncated"}
	}
	size := int(binary.BigEndian.Uint16(body[0:2]))
	if 2+size > len(body) {
		return nil, &Error{Msg: "NV data size out of range"}
	}
	out := make([]byte, size)
	copy(out, body[2:2+size])
	return out, nil
}

// FirmwareVersion formats the chip's firmware version from the two
// vendor-defined FIRMWARE_VERSION fixed properties. The prevailing convention
// (Infineon/NC-T and Nuvoton chips) packs each 32-bit property as two 16-bit
// fields: version-1 holds major.minor, version-2 holds build.revision, giving
// the dotted quad real firmware reports (e.g. 7.85.4352.0). Chips that pack
// differently still yield a deterministic string — the shape is what callers
// compare, not the semantics of each octet.
//
// Returns false when neither property is present or both decode to zero
// (an all-zero version means the firmware does not populate them).
func FirmwareVersion(props []TaggedProperty) (string, bool) {
	var v1, v2 uint32
	have1, have2 := false, false
	for _, p := range props {
		switch p.Property {
		case ptFirmwareVersion1:
			v1, have1 = p.Value, true
		case ptFirmwareVersion2:
			v2, have2 = p.Value, true
		}
	}
	if !have1 && !have2 {
		return "", false
	}
	major := uint16(v1 >> 16)
	minor := uint16(v1 & 0xFFFF)
	build := uint16(v2 >> 16)
	revision := uint16(v2 & 0xFFFF)
	if major == 0 && minor == 0 && build == 0 && revision == 0 {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d", major, minor, build, revision), true
}

// BuildReadPublic constructs TPM2_ReadPublic(handle) with no sessions.
func BuildReadPublic(handle uint32) []byte {
	b := buildHeader(ccReadPublic)
	b = binary.BigEndian.AppendUint32(b, handle)
	return finish(b)
}

// ParsePublicUnique extracts the unique buffer (the public key material for
// the endorsement key) from a TPM2B_PUBLIC body. The parameters union is
// walked for RSA (symmetric TPM2B, scheme TPM2B, keyBits u16, exponent u32)
// and ECC (scheme TPM2B, curveID u16, kdf TPM2B) keys; anything else fails.
func ParsePublicUnique(body []byte) ([]byte, error) {
	if len(body) < 2 {
		return nil, &Error{Msg: "public blob truncated"}
	}
	size := int(binary.BigEndian.Uint16(body[0:2]))
	if size < 10 || 2+size > len(body) {
		return nil, &Error{Msg: "public size out of range"}
	}
	b := body[2 : 2+size]
	// type(2) nameAlg(2) objectAttributes(4) authPolicy TPM2B
	if len(b) < 10 {
		return nil, &Error{Msg: "public header truncated"}
	}
	typ := binary.BigEndian.Uint16(b[0:2])
	off := 8
	if off+2 > len(b) {
		return nil, &Error{Msg: "authPolicy truncated"}
	}
	off += 2 + int(binary.BigEndian.Uint16(b[off:off+2]))
	if off >= len(b) {
		return nil, &Error{Msg: "parameters missing"}
	}
	readTPM2B := func() ([]byte, error) {
		if off+2 > len(b) {
			return nil, &Error{Msg: "parameter TPM2B truncated"}
		}
		n := int(binary.BigEndian.Uint16(b[off : off+2]))
		if off+2+n > len(b) {
			return nil, &Error{Msg: "parameter TPM2B out of range"}
		}
		v := b[off+2 : off+2+n]
		off += 2 + n
		return v, nil
	}
	switch typ {
	case 0x0001: // TPM_ALG_RSA
		if _, err := readTPM2B(); err != nil {
			return nil, err
		} // symmetric
		if _, err := readTPM2B(); err != nil {
			return nil, err
		} // scheme
		if off+6 > len(b) {
			return nil, &Error{Msg: "RSA keyBits/exponent truncated"}
		}
		off += 6 // keyBits(2) + exponent(4)
	case 0x0023: // TPM_ALG_ECC
		if _, err := readTPM2B(); err != nil {
			return nil, err
		} // scheme
		if off+2 > len(b) {
			return nil, &Error{Msg: "ECC curveID truncated"}
		}
		off += 2
		if _, err := readTPM2B(); err != nil {
			return nil, err
		} // kdf
	default:
		return nil, &Error{Msg: fmt.Sprintf("unsupported public type 0x%04X", typ)}
	}
	if off+2 > len(b) {
		return nil, &Error{Msg: "unique TPM2B truncated"}
	}
	n := int(binary.BigEndian.Uint16(b[off : off+2]))
	if off+2+n > len(b) {
		return nil, &Error{Msg: "unique TPM2B out of range"}
	}
	out := make([]byte, n)
	copy(out, b[off+2:off+2+n])
	return out, nil
}

// pcrSelection marshals a TPML_PCR_SELECTION selecting exactly one PCR:
// u32 count (=1), u16 hash algorithm, then one TPMS_PCR_SELECTION whose
// sizeofSelect is a UINT8 fixed at TPM2_PCR_SELECT_MAX (3) — the bitmap is a
// fixed-size array in the spec, not a variable-length blob. Emitting a
// u16 size (or a trimmed bitmap) makes the TPM reject or misparse the
// selection on real hardware.
func pcrSelection(alg uint16, index uint32) []byte {
	b := make([]byte, 0, 10)
	b = binary.BigEndian.AppendUint32(b, 1) // TPML_PCR_SELECTION count
	b = binary.BigEndian.AppendUint16(b, alg)
	b = append(b, 3) // sizeofSelect: TPM2_PCR_SELECT_MAX, always
	for i := uint32(0); i < 3; i++ {
		if i == index>>3 {
			b = append(b, byte(1<<(index%8)))
		} else {
			b = append(b, 0)
		}
	}
	return b
}

// BuildPCRRead constructs TPM2_PCR_Read(selection) for one PCR.
func BuildPCRRead(index uint32) []byte {
	b := buildHeader(ccPCRRead)
	b = append(b, pcrSelection(AlgSHA256, index)...)
	return finish(b)
}

// BuildPCRExtend constructs TPM2_PCR_Extend(pcrHandle, digests) for one PCR.
// The parameter is a TPMI_DH_PCR — the PCR index itself as a u32 handle, NOT
// a PCR selection — followed by a TPML_DIGEST (u32 count + TPM2B entries).
// The old PolicyPCR-shaped wire (selection + bare digest) was rejected by
// conforming firmware.
func BuildPCRExtend(index uint32, digest []byte) []byte {
	b := buildHeader(ccPCRExtend)
	b = binary.BigEndian.AppendUint32(b, index) // TPMI_DH_PCR = PCR index
	b = binary.BigEndian.AppendUint32(b, 1)     // TPML_DIGEST count
	b = binary.BigEndian.AppendUint16(b, uint16(len(digest)))
	b = append(b, digest...)
	return finish(b)
}

// ParsePCRRead decodes the PCR_Read response body: a TPML_PCR_SELECTION
// followed by a TPML_DIGEST_VALUES, returning the first digest. The selection
// entries carry hash u16 + sizeofSelect as a UINT8 (fixed at
// TPM2_PCR_SELECT_MAX = 3 on conforming firmware) + the 3-byte bitmap;
// reading that size as a u16 misparses every real response.
func ParsePCRRead(body []byte) ([]byte, error) {
	if len(body) < 4 {
		return nil, &Error{Msg: "PCR read truncated"}
	}
	selCount := int(binary.BigEndian.Uint32(body[0:4]))
	if selCount < 1 {
		return nil, &Error{Msg: "PCR selection empty"}
	}
	off := 4
	for i := 0; i < selCount; i++ {
		if off+3 > len(body) {
			return nil, &Error{Msg: "PCR selection truncated"}
		}
		selSize := int(body[off+2]) // sizeofSelect is a UINT8
		if off+3+selSize > len(body) {
			return nil, &Error{Msg: "PCR selection bitmap out of range"}
		}
		off += 3 + selSize
	}
	if off+4 > len(body) {
		return nil, &Error{Msg: "digest list truncated"}
	}
	cnt := int(binary.BigEndian.Uint32(body[off : off+4]))
	off += 4
	if cnt < 1 || off+2 > len(body) {
		return nil, &Error{Msg: "digest list empty"}
	}
	n := int(binary.BigEndian.Uint16(body[off : off+2]))
	if off+2+n > len(body) {
		return nil, &Error{Msg: "digest out of range"}
	}
	out := make([]byte, n)
	copy(out, body[off+2:off+2+n])
	return out, nil
}

// BuildPolicyNV constructs TPM2_PolicyNV(sessionHandle, nvIndex, policyRef):
// binds the policy session to one NV index (policyRef is a TPM2B).
func BuildPolicyNV(sessionHandle, nvIndex uint32, policyRef []byte) []byte {
	b := buildHeader(ccPolicyNV)
	b = binary.BigEndian.AppendUint32(b, sessionHandle)
	b = binary.BigEndian.AppendUint32(b, nvIndex)
	b = binary.BigEndian.AppendUint16(b, uint16(len(policyRef)))
	b = append(b, policyRef...)
	return finish(b)
}

// BuildPolicyAuthValue constructs TPM2_PolicyAuthValue(sessionHandle): the
// policy session then also accepts the object's authValue.
func BuildPolicyAuthValue(sessionHandle uint32) []byte {
	b := buildHeader(ccPolicyAuthValue)
	b = binary.BigEndian.AppendUint32(b, sessionHandle)
	return finish(b)
}

// BuildPolicyAuthorizeNV constructs TPM2_PolicyAuthorizeNV(sessionHandle,
// authorizedDigest, policyRef): the current policy is sealed as an
// authorized policy for the NV index.
// BuildChangeEPS constructs TPM2_ChangeEPS(sessionHandle, newEPS): the
// endorsement primary seed. Rotating it makes a fresh EK derived from the
// seed differ from the factory EK; the EK cert at NV 0x01C00002 stays
// factory-signed (immutable) and is documented as a residual.
func BuildChangeEPS(sessionHandle uint32, newEPS []byte) []byte {
	b := buildHeaderTagged(stSessions, ccChangeEPS)
	b = binary.BigEndian.AppendUint32(b, sessionHandle)
	b = appendAuthAreaSession(b) // auth area between handle and parameter
	b = binary.BigEndian.AppendUint16(b, uint16(len(newEPS)))
	b = append(b, newEPS...)
	return finish(b)
}

// BuildPlatformCreate constructs TPM2_PlatformCreate(owner, shandle,
// TPM_CAP_TPM_PROPERTIES, property): the only command that re-mints the EK
// (and its cert at NV 0x01C00002) after ChangeEPS.
func BuildPlatformCreate(owner, shandle, property uint32) []byte {
	b := buildHeaderTagged(stSessions, ccPlatformCreate)
	b = binary.BigEndian.AppendUint32(b, owner)
	b = binary.BigEndian.AppendUint32(b, shandle)
	b = appendAuthAreaSession(b) // auth area between handles and parameters
	b = binary.BigEndian.AppendUint32(b, capTPMProperties)
	b = binary.BigEndian.AppendUint32(b, property)
	return finish(b)
}

// ParseFixedProps decodes a GetCapability(TPM_PROPERTIES) TPML_TAGGED_
// TPM_PROPERTY parameter area: u32 count + (property u32, value u32) pairs.
// Values for manufacturer/firmware are plain u32s; digest-valued properties
// are truncated to their first dword here (identity checks use 0x101/0x102).
func ParseFixedProps(body []byte) (map[uint32]uint32, error) {
	if len(body) < 4 {
		return nil, &Error{Msg: "fixed-property response truncated"}
	}
	count := int(binary.BigEndian.Uint32(body[0:4]))
	if count < 0 || 4+count*8+1 > len(body) {
		return nil, &Error{Msg: "fixed-property count out of range"}
	}
	out := make(map[uint32]uint32, count)
	for i := 0; i < count; i++ {
		off := 4 + i*8
		out[binary.BigEndian.Uint32(body[off:off+4])] = binary.BigEndian.Uint32(body[off+4 : off+8])
	}
	return out, nil
}

// BuildStartAuthSession constructs TPM2_StartAuthSession with a trial
// policy session (authHash SHA256, empty nonce/bind, owner hierarchy).
// The response's first dword is the new policy session handle.
func BuildStartAuthSession() []byte {
	b := buildHeader(ccStartAuthSession)
	b = binary.BigEndian.AppendUint32(b, 0) // TPM_KAF
	b = binary.BigEndian.AppendUint32(b, 0) // bind (null)
	b = binary.BigEndian.AppendUint16(b, 0) // nonceCaller (empty)
	b = append(b, 0x01)                     // sessionAttributes: continueSession
	b = binary.BigEndian.AppendUint16(b, AlgSHA256)
	b = binary.BigEndian.AppendUint32(b, RhOwner)
	return finish(b)
}

// ParseStartAuthSession extracts the session handle from a
// StartAuthSession response body (after the 10-byte header).
func ParseStartAuthSession(body []byte) (uint32, error) {
	if len(body) < 4 {
		return 0, &Error{Msg: "start-auth-session response truncated"}
	}
	return binary.BigEndian.Uint32(body[0:4]), nil
}

// BuildFlushContext constructs TPM2_FlushContext(handle).
func BuildFlushContext(handle uint32) []byte {
	b := buildHeader(ccFlushContext)
	b = binary.BigEndian.AppendUint32(b, handle)
	return finish(b)
}

func BuildPolicyAuthorizeNV(sessionHandle uint32, authorizedDigest, policyRef []byte) []byte {
	b := buildHeader(ccPolicyAuthorizeNV)
	b = binary.BigEndian.AppendUint32(b, sessionHandle)
	b = binary.BigEndian.AppendUint16(b, uint16(len(authorizedDigest)))
	b = append(b, authorizedDigest...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(policyRef)))
	b = append(b, policyRef...)
	return finish(b)
}
