package spoof

import "github.com/fritzevan9555-svg/spoofer/internal/model"

// Backend performs platform-specific spoofing work (registry writes on
// Windows, no-ops elsewhere). Changes are recorded in State for restore.
type Backend interface {
	// Apply writes the spoofed report to the platform and records backups in st.
	Apply(report *model.Report, st *State) ([]Change, error)
	// Restore reverts all changes recorded in st.
	Restore(st *State) ([]Change, error)
	// SetEnv applies environment variable changes. A change with an empty
	// New value means "remove this variable". When st is non-nil the vars
	// are also recorded there for persistence.
	SetEnv(changes []Change, st *State) error
}
