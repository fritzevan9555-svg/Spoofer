// Spoofer — universal hardware spoofer.
//
// Scans all imaginable hardware (CPU, GPU, RAM, NPU, storage, motherboard,
// BIOS/TPM, PCIe, PSU, fans, battery, network, monitors, audio, webcams,
// USB, peripherals, identifiers, sensors, health), generates or loads a spoof
// profile, and applies it to the system with a single command.
package main

import (
	"os"

	"github.com/fritzevan9555-svg/msfirmware/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args, os.Stdout, os.Stderr))
}
