//go:build windows

package tpm

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Windows TPM Base Services (tpm.dll) bindings. The call sequence mirrors the
// tpm2-tss TCTI-TBS module: create a context, gate on TPM_VERSION_20 via
// Tbsi_GetDeviceInfo, submit raw command buffers with Tbsip_Submit_Command,
// close with Tbsip_Context_Close.
var (
	tpmDLL                 = syscall.NewLazyDLL("tpm.dll")
	procTbsiContextCreate  = tpmDLL.NewProc("Tbsi_Context_Create")
	procTbsipSubmitCommand = tpmDLL.NewProc("Tbsip_Submit_Command")
	procTbsiGetDeviceInfo  = tpmDLL.NewProc("Tbsi_GetDeviceInfo")
	procTbsipContextClose  = tpmDLL.NewProc("Tbsip_Context_Close")
	procTbsiContextClose2  = tpmDLL.NewProc("Tbsi_Context_Close")
)

// TBS result codes and constants (tbs.h / tbscmd.h).
const (
	tbsSuccess             = 0
	tbsEInsufficientBuffer = 1
	tbsEInvalidContext     = 3
	tbsEInvalidParam       = 4

	tbsContextVersionOne = 1
	tbsContextVersionTwo = 2
	tbsContextFlagTPM20  = 1 // version-one union: tpm20 bit
	tbsContextFlagRaw    = 1 // version-two union: requestRaw bit
	tbsContextFlagInc20  = 4 // version-two union: includeTpm20 bit

	tbsLocalityZero = 0
	tbsPrioNormal   = 200

	tbsBufMax = 256 * 1024 // TBS_IN_OUT_BUF_SIZE_MAX

	tpmVersion20 = 2 // TPM_VERSION_20
)

// tbsContextParams matches the SDK TBS_CONTEXT_PARAMS / _PARAMS2 layout:
// version u32 followed by a union u32.
type tbsContextParams struct {
	version uint32
	flags   uint32
}

// tpmDeviceInfo matches TPM_DEVICE_INFO.
type tpmDeviceInfo struct {
	structVersion   uint32
	tpmVersion      uint32
	tpmInterfaceTyp uint32
	tpmImpRevision  uint32
}

// Client is one TBS context. It is not safe for concurrent use; the spoofer
// drives it from a single goroutine. Close releases the context.
type Client struct {
	handle uintptr
	closed bool
}

// Open creates a TBS context and verifies a TPM 2.0 device backs it. On
// systems without a TPM (or with only a 1.2 chip) it returns an error the
// caller treats as "no spoofable TPM".
func Open() (c *Client, err error) {
	defer func() {
		if r := recover(); r != nil {
			c, err = nil, fmt.Errorf("tpm: load tpm.dll: %v", r)
		}
	}()
	_ = tpmDLL.Handle() // panics when tpm.dll is absent; recovered above
	// Prefer the version-two context (explicit TPM 2.0 selection); fall back
	// to the version-one context on stacks that reject it.
	for _, p := range []tbsContextParams{
		{version: tbsContextVersionTwo, flags: tbsContextFlagInc20},
		{version: tbsContextVersionOne, flags: tbsContextFlagTPM20},
	} {
		var h uintptr
		r1, _, _ := procTbsiContextCreate.Call(
			uintptr(unsafe.Pointer(&p)),
			uintptr(unsafe.Pointer(&h)),
		)
		if r1 == tbsSuccess && h != 0 {
			c := &Client{handle: h}
			if err := c.verifyTPM2(); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		}
	}
	return nil, fmt.Errorf("tpm: Tbsi_Context_Create failed (no TPM base services context)")
}

func (c *Client) verifyTPM2() error {
	var info tpmDeviceInfo
	r1, _, _ := procTbsiGetDeviceInfo.Call(
		uintptr(unsafe.Sizeof(info)),
		uintptr(unsafe.Pointer(&info)),
	)
	if r1 != tbsSuccess {
		return fmt.Errorf("tpm: Tbsi_GetDeviceInfo failed (TBS 0x%X)", r1)
	}
	if info.tpmVersion != tpmVersion20 {
		return fmt.Errorf("tpm: device is not TPM 2.0 (version %d)", info.tpmVersion)
	}
	return nil
}

// Submit sends one raw TPM command and returns the full response buffer
// (header included). The buffer is at most tbsBufMax bytes; commands whose
// response would exceed it fail with an insufficient-buffer error.
func (c *Client) Submit(command []byte) ([]byte, error) {
	if c.closed {
		return nil, &Error{Msg: "context closed"}
	}
	if len(command) == 0 || len(command) > tbsBufMax {
		return nil, &Error{Msg: "command size out of range"}
	}
	response := make([]byte, tbsBufMax)
	var received uint32
	r1, _, _ := procTbsipSubmitCommand.Call(
		c.handle,
		tbsLocalityZero,
		tbsPrioNormal,
		uintptr(unsafe.Pointer(&command[0])),
		uintptr(len(command)),
		uintptr(unsafe.Pointer(&response[0])),
		uintptr(len(response)),
		uintptr(unsafe.Pointer(&received)),
	)
	switch r1 {
	case tbsSuccess:
		if received < 10 {
			return nil, &Error{Msg: "response shorter than header"}
		}
		return response[:received], nil
	case tbsEInsufficientBuffer:
		return nil, &Error{Msg: fmt.Sprintf("response needs %d bytes, buffer is %d", received, len(response))}
	default:
		return nil, &Error{Msg: fmt.Sprintf("Tbsip_Submit_Command failed (TBS 0x%X)", r1)}
	}
}

// Close releases the TBS context. Both export spellings are tried because
// SDK headers and the import library have disagreed across Windows versions;
// closing is best-effort and errors are ignored (the process is going away).
func (c *Client) Close() {
	if c.closed || c.handle == 0 {
		return
	}
	c.closed = true
	for _, proc := range []uintptr{
		procTbsipContextClose.Addr(),
		procTbsiContextClose2.Addr(),
	} {
		if proc == 0 {
			continue
		}
		syscall.SyscallN(proc, c.handle)
		break
	}
}

// EnsureStarted sends TPM2_Startup(CLEAR) once when a command reports the
// TPM has not been started (rare on Windows — the base services start it at
// boot — but possible on freshly provisioned firmware or after a clear).
func (c *Client) EnsureStarted() error {
	resp, err := c.Submit(BuildStartup())
	if err != nil {
		return err
	}
	code, _, _, herr := ParseHeader(resp)
	if herr != nil {
		return herr
	}
	if code != RcSuccess && code != RcInitialize {
		return &Error{Code: code, Msg: "TPM2_Startup"}
	}
	return nil
}
