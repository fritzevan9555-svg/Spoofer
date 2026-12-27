// Package detect inventories real hardware from the running system.
package detect

import "github.com/fritzevan9555-svg/msfirmware/internal/model"

// Detector inventories the hardware of the machine it runs on.
type Detector interface {
	// Detect returns a full hardware report.
	Detect() (*model.Report, error)
	// Name returns the detector implementation name.
	Name() string
}

var detector Detector = newDetector()

// Current returns the platform detector.
func Current() Detector { return detector }

// Report inventories the current machine's hardware.
func Report() (*model.Report, error) { return detector.Detect() }
