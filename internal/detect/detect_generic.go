//go:build !windows && !darwin && !linux

package detect

import (
	"os"
	"runtime"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

type genericDetector struct{}

func newDetector() Detector             { return &genericDetector{} }
func (d *genericDetector) Name() string { return "generic" }

func (d *genericDetector) Detect() (*model.Report, error) {
	r := baseReport()
	r.Host.Arch = runtime.GOARCH
	hostname, _ := os.Hostname()
	r.Identifiers.ComputerName = hostname
	r.Identifiers.MachineGUID = hostname
	r.CPU.Model = "Unknown CPU (" + runtime.GOARCH + ")"
	r.CPU.Vendor = "Unknown"
	r.GPU.Name = "Unknown GPU"
	r.RAM.TotalGB = 0
	r.BIOS.Vendor = "Unknown"
	r.BIOS.FirmwareType = "Unknown"
	r.TPM.Present = false
	r.NPU.Present = false
	return r, nil
}
