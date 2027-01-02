package tpm

import (
	"encoding/binary"
	"testing"
)

func TestBuildGetCapabilityFixed(t *testing.T) {
	cmd := BuildGetCapabilityFixed()
	// header 10 + cap 4 + property 4 + count 4 + moreData 1 = 23.
	if len(cmd) != 23 {
		t.Fatalf("command length %d, want 23", len(cmd))
	}
	if got := binary.BigEndian.Uint16(cmd[0:2]); got != stNoSessions {
		t.Fatalf("tag %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[2:6]); got != uint32(len(cmd)) {
		t.Fatalf("size field %d != actual %d", got, len(cmd))
	}
	if got := binary.BigEndian.Uint32(cmd[6:10]); got != ccGetCapability {
		t.Fatalf("code %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != capTPMProperties {
		t.Fatalf("capability %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[14:18]); got != ptFamilyIndicator {
		t.Fatalf("property %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[18:22]); got != fixedPropCount {
		t.Fatalf("count %d", got)
	}
	if cmd[22] != 0 {
		t.Fatalf("moreData should be 0")
	}
}

func TestParseHeaderNoSessions(t *testing.T) {
	resp := []byte{
		0x80, 0x01, // tag
		0x00, 0x00, 0x00, 0x0A, // size
		0x00, 0x00, 0x00, 0x00, // RC_SUCCESS
	}
	code, off, _, err := ParseHeader(resp)
	if err != nil {
		t.Fatal(err)
	}
	if code != RcSuccess || off != 10 {
		t.Fatalf("code=%#x off=%d", code, off)
	}
}

func TestParseHeaderSessions(t *testing.T) {
	// ST_SESSIONS response: u32 parameter-area length at offset 10 (our
	// commands produce no response handles), then the parameters, then any
	// trailing auth-response entries.
	resp := []byte{
		0x80, 0x02,
		0x00, 0x00, 0x00, 0x14,
		0x00, 0x00, 0x00, 0x00, // RC
		0x00, 0x00, 0x00, 0x04, // parameter-area length
		0xAA, 0xBB, 0xCC, 0xDD, // params
		0x00, 0x00, // trailing auth response (callers ignore it)
	}
	code, off, paramLen, err := ParseHeader(resp)
	if err != nil {
		t.Fatal(err)
	}
	if code != RcSuccess || off != 14 || paramLen != 4 {
		t.Fatalf("code=%#x off=%d paramLen=%d", code, off, paramLen)
	}
	if resp[off] != 0xAA {
		t.Fatal("payload not found at expected offset")
	}
	// Out-of-range parameter length errors.
	bad := []byte{
		0x80, 0x02,
		0x00, 0x00, 0x00, 0x0E,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0xFF, 0xFF, // length 65535 > buffer
		0xAA,
	}
	if _, _, _, err := ParseHeader(bad); err == nil {
		t.Fatal("out-of-range parameter length should error")
	}
}

func TestParseHeaderTruncated(t *testing.T) {
	if _, _, _, err := ParseHeader([]byte{0x80, 0x01}); err == nil {
		t.Fatal("short header should error")
	}
	bad := []byte{0x12, 0x34, 0, 0, 0, 10, 0, 0, 0, 0}
	if _, _, _, err := ParseHeader(bad); err == nil {
		t.Fatal("bad tag should error")
	}
}

func TestParseTaggedProperties(t *testing.T) {
	// count=2, two entries.
	body := []byte{
		0x00, 0x00, 0x00, 0x02,
		0x00, 0x00, 0x01, 0x0B, 0x07, 0x02, 0x00, 0x1E, // 0x10B = 0x0702001E
		0x00, 0x00, 0x01, 0x0C, 0x00, 0x00, 0x00, 0x05, // 0x10C = 5
	}
	props, err := ParseTaggedProperties(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(props) != 2 {
		t.Fatalf("count %d", len(props))
	}
	if props[0].Property != ptFirmwareVersion1 || props[0].Value != 0x0702001E {
		t.Fatalf("first prop %#x/%#x", props[0].Property, props[0].Value)
	}
	if props[1].Property != ptFirmwareVersion2 || props[1].Value != 5 {
		t.Fatalf("second prop %#x/%#x", props[1].Property, props[1].Value)
	}
	if _, err := ParseTaggedProperties([]byte{0, 0, 0, 9}); err == nil {
		t.Fatal("count out of range should error")
	}
}

func TestParseNVPublic(t *testing.T) {
	// TPMS_NV_PUBLIC: index 0x01400000, sha256, attrs, no policy, size 16.
	public := []byte{
		0x01, 0x40, 0x00, 0x00, // nvIndex
		0x00, 0x0B, // nameAlg sha256
		0x20, 0x00, 0x00, 0x72, // attributes: WRITTEN + ownerwrite/ppread...
		0x00, 0x00, // authPolicy size 0
		0x00, 0x10, // dataSize 16
	}
	blob := append([]byte{0x00, byte(len(public))}, public...)
	p, err := ParseNVPublic(blob)
	if err != nil {
		t.Fatal(err)
	}
	if p.Index != 0x01400000 || p.NameAlg != AlgSHA256 || p.DataSize != 16 || p.PolicyLen != 0 {
		t.Fatalf("decoded %#v", p)
	}
	if p.Attributes&NvWritten == 0 {
		t.Fatal("WRITTEN bit not decoded")
	}
	// With a policy.
	public2 := []byte{
		0x01, 0x40, 0x00, 0x01,
		0x00, 0x0B,
		0x20, 0x00, 0x00, 0x72,
		0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, // policy len 4
		0x00, 0x08,
	}
	blob2 := append([]byte{0x00, byte(len(public2))}, public2...)
	p2, err := ParseNVPublic(blob2)
	if err != nil {
		t.Fatal(err)
	}
	if p2.PolicyLen != 4 || p2.DataSize != 8 {
		t.Fatalf("policy decode %#v", p2)
	}
	// Truncated.
	if _, err := ParseNVPublic([]byte{0x00, 0x20, 0x01}); err == nil {
		t.Fatal("truncated blob should error")
	}
}

func TestParseNVReadBody(t *testing.T) {
	// ParseHeader has already skipped the response auth area, so the body
	// is the bare TPM2B: size 3 + "ABC".
	body := []byte{
		0x00, 0x03, 0x41, 0x42, 0x43,
	}
	data, err := ParseNVReadBody(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "ABC" {
		t.Fatalf("data %q", data)
	}
	// Single byte.
	body2 := []byte{
		0x00, 0x01, 0xFF,
	}
	data2, err := ParseNVReadBody(body2)
	if err != nil {
		t.Fatal(err)
	}
	if len(data2) != 1 || data2[0] != 0xFF {
		t.Fatalf("data2 %v", data2)
	}
	// Empty blob.
	data3, err := ParseNVReadBody([]byte{0x00, 0x00})
	if err != nil || len(data3) != 0 {
		t.Fatalf("empty blob: %v %v", data3, err)
	}
	// Truncated and over-long sizes error.
	if _, err := ParseNVReadBody([]byte{0x00, 0x05, 0x01}); err == nil {
		t.Fatal("truncated blob should error")
	}
	if _, err := ParseNVReadBody([]byte{0x00}); err == nil {
		t.Fatal("missing size field should error")
	}
}

func TestBuildNVWriteAuthLayout(t *testing.T) {
	cmd := BuildNVWriteAuth(RhOwner, 0x01400000, []byte{1, 2, 3}, 0)
	// header 10 + authHandle 4 + nvIndex 4 + authorization area 4+9 +
	// data TPM2B (2+3) + offset 2 = 38. The auth area precedes parameters.
	if len(cmd) != 38 {
		t.Fatalf("len %d, want 38", len(cmd))
	}
	if got := binary.BigEndian.Uint16(cmd[0:2]); got != stSessions {
		t.Fatalf("tag %#x, want TPM_ST_SESSIONS", got)
	}
	if got := binary.BigEndian.Uint32(cmd[2:6]); got != uint32(len(cmd)) {
		t.Fatalf("size field %d != actual %d", got, len(cmd))
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != RhOwner {
		t.Fatalf("auth handle %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[14:18]); got != 0x01400000 {
		t.Fatalf("nv index %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[18:22]); got != 9 {
		t.Fatalf("auth area size %d, want 9 (session entries only)", got)
	}
	if got := binary.BigEndian.Uint32(cmd[22:26]); got != rsPW {
		t.Fatalf("session handle %#x", got)
	}
	if got := binary.BigEndian.Uint16(cmd[26:28]); got != 0 {
		t.Fatalf("nonce size %d", got)
	}
	if cmd[28] != sessAttrs {
		t.Fatalf("session attrs %#x", cmd[28])
	}
	if got := binary.BigEndian.Uint16(cmd[29:31]); got != 0 {
		t.Fatalf("hmac size %d", got)
	}
	if got := binary.BigEndian.Uint16(cmd[31:33]); got != 3 {
		t.Fatalf("data size %d", got)
	}
	if string(cmd[33:36]) != "\x01\x02\x03" {
		t.Fatalf("data %v", cmd[33:36])
	}
	if got := binary.BigEndian.Uint16(cmd[36:38]); got != 0 {
		t.Fatalf("offset %d", got)
	}
	// No-auth variant: no authorization area at all — the parameters end the
	// command and the tag stays TPM_ST_NO_SESSIONS.
	cmd2 := BuildNVWrite(RhOwner, 0x01400000, []byte{1, 2, 3}, 0)
	if len(cmd2) != 25 {
		t.Fatalf("no-auth len %d, want 25", len(cmd2))
	}
	if got := binary.BigEndian.Uint16(cmd2[0:2]); got != stNoSessions {
		t.Fatalf("no-auth tag %#x, want TPM_ST_NO_SESSIONS", got)
	}
	if got := binary.BigEndian.Uint32(cmd2[2:6]); got != uint32(len(cmd2)) {
		t.Fatalf("no-auth size field %d != actual %d", got, len(cmd2))
	}
	if got := binary.BigEndian.Uint16(cmd2[23:25]); got != 0 {
		t.Fatalf("no-auth offset %d", got)
	}
}

func TestBuildNVReadLayout(t *testing.T) {
	cmd := BuildNVRead(RhOwner, 0x01400000, 16, 0)
	// header 10 + authHandle 4 + nvIndex 4 + size 2 + offset 2 = 22, no
	// authorization area under TPM_ST_NO_SESSIONS.
	if len(cmd) != 22 {
		t.Fatalf("len %d, want 22", len(cmd))
	}
	if got := binary.BigEndian.Uint16(cmd[0:2]); got != stNoSessions {
		t.Fatalf("tag %#x, want TPM_ST_NO_SESSIONS", got)
	}
	if got := binary.BigEndian.Uint32(cmd[2:6]); got != uint32(len(cmd)) {
		t.Fatalf("size field %d != actual %d", got, len(cmd))
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != RhOwner {
		t.Fatalf("auth handle %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[14:18]); got != 0x01400000 {
		t.Fatalf("nv index %#x", got)
	}
	if got := binary.BigEndian.Uint16(cmd[18:20]); got != 16 {
		t.Fatalf("size %d", got)
	}
	if got := binary.BigEndian.Uint16(cmd[20:22]); got != 0 {
		t.Fatalf("offset %d", got)
	}
	// Session variant: 35 bytes — auth area (4+9) between handles and
	// parameters under TPM_ST_SESSIONS.
	cmd2 := BuildNVReadAuth(RhOwner, 0x01400000, 16, 0)
	if len(cmd2) != 35 {
		t.Fatalf("auth len %d, want 35", len(cmd2))
	}
	if got := binary.BigEndian.Uint16(cmd2[0:2]); got != stSessions {
		t.Fatalf("auth tag %#x, want TPM_ST_SESSIONS", got)
	}
	if got := binary.BigEndian.Uint32(cmd2[2:6]); got != uint32(len(cmd2)) {
		t.Fatalf("auth size field %d != actual %d", got, len(cmd2))
	}
	if got := binary.BigEndian.Uint32(cmd2[18:22]); got != 9 {
		t.Fatalf("auth area size %d, want 9 (session entries only)", got)
	}
	if got := binary.BigEndian.Uint32(cmd2[22:26]); got != rsPW {
		t.Fatalf("session handle %#x", got)
	}
	if cmd2[28] != sessAttrs {
		t.Fatalf("session attrs %#x", cmd2[28])
	}
	if got := binary.BigEndian.Uint16(cmd2[31:33]); got != 16 {
		t.Fatalf("size %d", got)
	}
	if got := binary.BigEndian.Uint16(cmd2[33:35]); got != 0 {
		t.Fatalf("offset %d", got)
	}
}

func TestBuildNVIncrementLayout(t *testing.T) {
	cmd := BuildNVIncrement(RhOwner, 0x01402000)
	// header 10 + authHandle 4 + nvIndex 4 = 18; a counter carries no data
	// parameter at all (NV_Increment is pure +1).
	if len(cmd) != 18 {
		t.Fatalf("len %d, want 18", len(cmd))
	}
	if got := binary.BigEndian.Uint16(cmd[0:2]); got != stNoSessions {
		t.Fatalf("tag %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[2:6]); got != uint32(len(cmd)) {
		t.Fatalf("size field %d != actual %d", got, len(cmd))
	}
	if got := binary.BigEndian.Uint32(cmd[6:10]); got != ccNVIncrement {
		t.Fatalf("code %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != RhOwner {
		t.Fatalf("auth handle %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[14:18]); got != 0x01402000 {
		t.Fatalf("nv index %#x", got)
	}
	// Auth variant: +13-byte authorization area = 31.
	cmd2 := BuildNVIncrementAuth(RhOwner, 0x01402000)
	if len(cmd2) != 31 {
		t.Fatalf("auth len %d, want 31", len(cmd2))
	}
	if got := binary.BigEndian.Uint16(cmd2[0:2]); got != stSessions {
		t.Fatalf("auth tag %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd2[18:22]); got != 9 {
		t.Fatalf("auth area size %d, want 9 (session entries only)", got)
	}
}

func TestBuildPolicyLayouts(t *testing.T) {
	cmd := BuildPolicyNV(0x02000001, 0x01401000, []byte{9})
	if len(cmd) != 10+4+4+2+1 || binary.BigEndian.Uint32(cmd[6:10]) != ccPolicyNV {
		t.Fatalf("PolicyNV len/code %d/%#x", len(cmd), binary.BigEndian.Uint32(cmd[6:10]))
	}
	cmd = BuildPolicyAuthValue(0x02000001)
	if len(cmd) != 14 || binary.BigEndian.Uint32(cmd[6:10]) != ccPolicyAuthValue {
		t.Fatalf("PolicyAuthValue len/code %d", len(cmd))
	}
	cmd = BuildPolicyAuthorizeNV(0x02000001, []byte{1, 2}, []byte{3})
	if len(cmd) != 10+4+2+2+2+1 || binary.BigEndian.Uint32(cmd[6:10]) != ccPolicyAuthorizeNV {
		t.Fatalf("PolicyAuthorizeNV len %d", len(cmd))
	}
}

func TestBuildChangeEPSLayout(t *testing.T) {
	eps := make([]byte, 32)
	for i := range eps {
		eps[i] = byte(i)
	}
	cmd := BuildChangeEPS(0x02000001, eps)
	if len(cmd) != 10+4+13+2+32 || binary.BigEndian.Uint32(cmd[6:10]) != ccChangeEPS {
		t.Fatalf("ChangeEPS len/code %d/%#x", len(cmd), binary.BigEndian.Uint32(cmd[6:10]))
	}
	if binary.BigEndian.Uint16(cmd[27:29]) != 32 || cmd[29] != 0 || cmd[60] != 31 {
		t.Fatalf("ChangeEPS body wrong")
	}
}

func TestBuildPlatformCreateLayout(t *testing.T) {
	cmd := BuildPlatformCreate(0x40000001, 0x02000001, 0x00000107)
	if len(cmd) != 10+8+13+8 || binary.BigEndian.Uint32(cmd[6:10]) != ccPlatformCreate {
		t.Fatalf("PlatformCreate len/code %d/%#x", len(cmd), binary.BigEndian.Uint32(cmd[6:10]))
	}
	if binary.BigEndian.Uint32(cmd[31:35]) != capTPMProperties || binary.BigEndian.Uint32(cmd[35:39]) != 0x107 {
		t.Fatalf("PlatformCreate cap/property wrong")
	}
}

func TestParseFixedProps(t *testing.T) {
	body := []byte{0, 0, 0, 2, 0, 0, 1, 0x01, 0, 0, 0x12, 0x34, 0, 0, 1, 0x02, 0, 0, 0x5, 0x67, 0}
	props, err := ParseFixedProps(body)
	if err != nil || props[0x101] != 0x1234 || props[0x102] != 0x567 {
		t.Fatalf("ParseFixedProps %v %v", props, err)
	}
	if _, err := ParseFixedProps([]byte{0, 0, 0, 9}); err == nil {
		t.Fatal("expected count-out-of-range error")
	}
}

func TestBuildNVExtendLayout(t *testing.T) {
	data := []byte{1, 2, 3}
	cmd := BuildNVExtend(RhOwner, 0x01401000, data)
	// header 10 + authHandle 4 + nvIndex 4 + TPM2B (2+3) = 23; unlike
	// NV_Write there is no offset parameter.
	if len(cmd) != 23 {
		t.Fatalf("len %d, want 23", len(cmd))
	}
	if got := binary.BigEndian.Uint16(cmd[0:2]); got != stNoSessions {
		t.Fatalf("tag %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[6:10]); got != ccNVExtend {
		t.Fatalf("code %#x", got)
	}
	if got := binary.BigEndian.Uint16(cmd[18:20]); got != 3 {
		t.Fatalf("data size %d", got)
	}
	if string(cmd[20:23]) != string(data) {
		t.Fatal("data mismatch")
	}
	// Auth variant: 36 bytes, auth area between handles and the TPM2B.
	cmd2 := BuildNVExtendAuth(RhOwner, 0x01401000, data)
	if len(cmd2) != 36 {
		t.Fatalf("auth len %d, want 36", len(cmd2))
	}
	if got := binary.BigEndian.Uint32(cmd2[18:22]); got != 9 {
		t.Fatalf("auth area size %d, want 9 (session entries only)", got)
	}
	if got := binary.BigEndian.Uint16(cmd2[31:33]); got != 3 {
		t.Fatalf("data size after auth area %d", got)
	}
	if string(cmd2[33:36]) != string(data) {
		t.Fatal("data mismatch after auth area")
	}
}

func TestFirmwareVersion(t *testing.T) {
	// 7.85.4352.0: v1 = (7<<16)|85, v2 = (4352<<16)|0.
	props := []TaggedProperty{
		{Property: ptFirmwareVersion1, Value: 0x00070055},
		{Property: ptFirmwareVersion2, Value: 0x11000000},
	}
	got, ok := FirmwareVersion(props)
	if !ok {
		t.Fatal("expected a version")
	}
	if got != "7.85.4352.0" {
		t.Fatalf("got %q", got)
	}
	// Only v1 present still formats.
	got, ok = FirmwareVersion([]TaggedProperty{{Property: ptFirmwareVersion1, Value: 0x00020003}})
	if !ok || got != "2.3.0.0" {
		t.Fatalf("got %q ok=%v", got, ok)
	}
	// Both zero -> false.
	if _, ok := FirmwareVersion([]TaggedProperty{
		{Property: ptFirmwareVersion1, Value: 0},
		{Property: ptFirmwareVersion2, Value: 0},
	}); ok {
		t.Fatal("all-zero version should report false")
	}
	// Absent -> false.
	if _, ok := FirmwareVersion(nil); ok {
		t.Fatal("absent version should report false")
	}
	// Unrelated properties ignored.
	if _, ok := FirmwareVersion([]TaggedProperty{{Property: ptLevel, Value: 0}}); ok {
		t.Fatal("unrelated props should report false")
	}
}

func TestCapabilityHandlesRoundTrip(t *testing.T) {
	cmd := BuildGetCapabilityHandles(CapHandles, HtNVIndex, 64)
	if len(cmd) != 23 {
		t.Fatalf("len = %d, want 23", len(cmd))
	}
	if got := binary.BigEndian.Uint16(cmd[0:2]); got != stNoSessions {
		t.Fatalf("tag = %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != CapHandles {
		t.Fatalf("cap = %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[14:18]); got != HtNVIndex {
		t.Fatalf("property = %#x", got)
	}
	if got := binary.BigEndian.Uint32(cmd[18:22]); got != 64 {
		t.Fatalf("count = %d", got)
	}
	if cmd[22] != 0 {
		t.Fatal("moreData must be FALSE")
	}
	// Response body: count=2, handles, moreData=TRUE.
	body := make([]byte, 4+2*4+1)
	binary.BigEndian.PutUint32(body[0:4], 2)
	binary.BigEndian.PutUint32(body[4:8], 0x01400001)
	binary.BigEndian.PutUint32(body[8:12], 0x0140ABCD)
	body[12] = 1
	hs, more, err := ParseCapabilityHandles(body)
	if err != nil {
		t.Fatal(err)
	}
	if !more || len(hs) != 2 || hs[0] != 0x01400001 || hs[1] != 0x0140ABCD {
		t.Fatalf("handles = %#v more=%v", hs, more)
	}
	if _, _, err := ParseCapabilityHandles(body[:10]); err == nil {
		t.Fatal("truncated response should error")
	}
}

func TestBuildReadPublic(t *testing.T) {
	cmd := BuildReadPublic(RhEK)
	if len(cmd) != 14 || binary.BigEndian.Uint32(cmd[2:6]) != 14 {
		t.Fatalf("len=%d size=%d, want 14", len(cmd), binary.BigEndian.Uint32(cmd[2:6]))
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != RhEK {
		t.Fatalf("handle %#x, want %#x", got, RhEK)
	}
}

func TestBuildPCRReadLayout(t *testing.T) {
	cmd := BuildPCRRead(7)
	// header 10 + TPML_PCR_SELECTION: count 4 + alg 2 + sizeofSelect 1
	// (a UINT8 fixed at TPM2_PCR_SELECT_MAX) + 3-byte bitmap = 20.
	if len(cmd) != 20 || binary.BigEndian.Uint32(cmd[2:6]) != 20 {
		t.Fatalf("len=%d size=%d, want 20", len(cmd), binary.BigEndian.Uint32(cmd[2:6]))
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != 1 {
		t.Fatalf("selection count %d, want 1", got)
	}
	if got := binary.BigEndian.Uint16(cmd[14:16]); got != AlgSHA256 {
		t.Fatalf("alg %#x, want SHA-256", got)
	}
	if cmd[16] != 3 {
		t.Fatalf("sizeofSelect %#x, want 3 (TPM2_PCR_SELECT_MAX)", cmd[16])
	}
	if cmd[17] != 0x80 || cmd[18] != 0x00 || cmd[19] != 0x00 {
		t.Fatalf("pcr 7 bitmap %v, want 80 00 00", cmd[17:20])
	}
	// PCR 8 sets the second bitmap byte; PCR 0 the first.
	if cmd8 := BuildPCRRead(8); cmd8[17] != 0x00 || cmd8[18] != 0x01 || cmd8[19] != 0x00 {
		t.Fatalf("pcr 8 bitmap %v", cmd8[17:20])
	}
	if cmd0 := BuildPCRRead(0); cmd0[17] != 0x01 {
		t.Fatalf("pcr 0 bitmap %v", cmd0[17:20])
	}
}

func TestBuildPCRExtendLayout(t *testing.T) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}
	cmd := BuildPCRExtend(7, digest)
	// TPM2_PCR_Extend: header 10 + TPMI_DH_PCR (the PCR index itself as a
	// u32 handle) 4 + TPML_DIGEST count 4 + TPM2B (2+32) = 52.
	if len(cmd) != 10+4+4+2+32 {
		t.Fatalf("len=%d, want 52", len(cmd))
	}
	if got := binary.BigEndian.Uint32(cmd[6:10]); got != ccPCRExtend {
		t.Fatalf("code %#x, want TPM_CC_PCR_Extend", got)
	}
	if got := binary.BigEndian.Uint32(cmd[10:14]); got != 7 {
		t.Fatalf("pcr handle %d, want 7", got)
	}
	if got := binary.BigEndian.Uint32(cmd[14:18]); got != 1 {
		t.Fatalf("digest count %d, want 1", got)
	}
	if got := binary.BigEndian.Uint16(cmd[18:20]); got != 32 {
		t.Fatalf("digest size %d, want 32", got)
	}
	if string(cmd[20:52]) != string(digest) {
		t.Fatal("digest bytes mismatch")
	}
	if binary.BigEndian.Uint32(cmd[2:6]) != uint32(len(cmd)) {
		t.Fatal("size field mismatch")
	}
}

func TestParsePCRRead(t *testing.T) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = 0xAB
	}
	// Conforming response: TPML_PCR_SELECTION (count, alg, sizeofSelect u8,
	// 3-byte bitmap) + TPML_DIGEST_VALUES.
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 1) // selection count
	body = binary.BigEndian.AppendUint16(body, AlgSHA256)
	body = append(body, 3)                        // sizeofSelect (u8, fixed)
	body = append(body, 0x80, 0x00, 0x00)         // PCR 7 bitmap
	body = binary.BigEndian.AppendUint32(body, 1) // digest count
	body = binary.BigEndian.AppendUint16(body, 32)
	body = append(body, digest...)
	got, err := ParsePCRRead(body)
	if err != nil || len(got) != 32 || got[0] != 0xAB {
		t.Fatalf("got %v err=%v", got, err)
	}
	// Truncated selection errors instead of misparsing.
	if _, err := ParsePCRRead(body[:6]); err == nil {
		t.Fatal("truncated selection should error")
	}
	if _, err := ParsePCRRead([]byte{0, 0, 0, 0}); err == nil {
		t.Fatal("empty selection should error")
	}
}

func TestParsePublicUniqueRSA(t *testing.T) {
	// TPM2B_PUBLIC body (after the outer size): type RSA, nameAlg SHA256,
	// attrs, authPolicy TPM2B(0), symmetric TPM2B(0), scheme TPM2B(0),
	// keyBits 2048, exponent 0, unique TPM2B(4) = DE AD BE EF.
	var b []byte
	b = binary.BigEndian.AppendUint16(b, 0x0001) // TPM_ALG_RSA
	b = binary.BigEndian.AppendUint16(b, AlgSHA256)
	b = binary.BigEndian.AppendUint32(b, 0) // objectAttributes
	b = binary.BigEndian.AppendUint16(b, 0) // authPolicy
	b = binary.BigEndian.AppendUint16(b, 0) // symmetric
	b = binary.BigEndian.AppendUint16(b, 0) // scheme
	b = binary.BigEndian.AppendUint16(b, 2048)
	b = binary.BigEndian.AppendUint32(b, 0) // exponent
	b = binary.BigEndian.AppendUint16(b, 4)
	b = append(b, 0xDE, 0xAD, 0xBE, 0xEF)
	var body []byte
	body = binary.BigEndian.AppendUint16(body, uint16(len(b)))
	body = append(body, b...)
	got, err := ParsePublicUnique(body)
	if err != nil || len(got) != 4 || got[0] != 0xDE || got[3] != 0xEF {
		t.Fatalf("got %v err=%v", got, err)
	}
}

func TestParsePublicUniqueECC(t *testing.T) {
	// ECC: type, nameAlg, attrs, authPolicy(0), scheme(0), curveID, kdf(0),
	// unique TPM2B(2) = 01 02.
	var b []byte
	b = binary.BigEndian.AppendUint16(b, 0x0023) // TPM_ALG_ECC
	b = binary.BigEndian.AppendUint16(b, AlgSHA256)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)      // authPolicy
	b = binary.BigEndian.AppendUint16(b, 0)      // scheme
	b = binary.BigEndian.AppendUint16(b, 0x0003) // curveID
	b = binary.BigEndian.AppendUint16(b, 0)      // kdf
	b = binary.BigEndian.AppendUint16(b, 2)
	b = append(b, 0x01, 0x02)
	var body []byte
	body = binary.BigEndian.AppendUint16(body, uint16(len(b)))
	body = append(body, b...)
	got, err := ParsePublicUnique(body)
	if err != nil || len(got) != 2 || got[0] != 0x01 || got[1] != 0x02 {
		t.Fatalf("got %v err=%v", got, err)
	}
}
