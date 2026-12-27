//go:build windows

package detect

import (
	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"github.com/fritzevan9555-svg/msfirmware/internal/tpm"
)

// fillTPMFirmwareVersion completes the TPM identity with the chip's firmware
// version, which WMI's Win32_Tpm does not expose. It reads the two vendor
// FIRMWARE_VERSION fixed properties through TPM Base Services — a read-only
// TBS query, no TPM state is changed — and formats them the way the field
// convention packs them (see tpm.FirmwareVersion). Machines without a TPM 2.0
// (or without TBS access, e.g. a non-elevated scan on a locked-down host)
// simply keep an empty FirmwareVersion; detect never fails over this.
func fillTPMFirmwareVersion(r *model.Report) {
	if !r.TPM.Present {
		return
	}
	client, err := tpm.Open()
	if err != nil {
		return // no TPM 2.0 base services context; WMI data stands alone
	}
	defer client.Close()
	resp, err := client.Submit(tpm.BuildGetCapabilityFixed())
	if err != nil {
		return
	}
	code, off, _, herr := tpm.ParseHeader(resp)
	if herr != nil || code != 0 {
		return
	}
	props, perr := tpm.ParseTaggedProperties(resp[off:])
	if perr != nil {
		return
	}
	if v, ok := tpm.FirmwareVersion(props); ok {
		r.TPM.FirmwareVersion = v
	}
}
