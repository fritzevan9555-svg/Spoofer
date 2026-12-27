package spoof

import "github.com/fritzevan9555-svg/msfirmware/internal/model"

// Backend performs platform-specific spoofing work (registry writes on
// Windows, no-ops elsewhere). Changes are recorded in State for restore.
// Non-fatal problems are returned in the warnings slice instead of an error
// so a single unsupported target can never fail the whole operation.
type Backend interface {
	// Apply writes the spoofed report to the platform and records backups in st.
	Apply(report *model.Report, st *State) ([]Change, []string, error)
	// DryRun reports the changes Apply would make — including the current
	// values as Old — without writing anything or recording backups. It is
	// strictly read-only, so it is safe to run any time.
	DryRun(report *model.Report) ([]Change, []string)
	// Restore reverts all changes recorded in st.
	Restore(st *State) ([]Change, []string, error)
	// SetEnv applies environment variable changes. A change with an empty
	// New value means "remove this variable". When st is non-nil the vars
	// are also recorded there for persistence.
	SetEnv(changes []Change, st *State) error
}
