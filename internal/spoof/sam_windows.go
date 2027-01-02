package spoof

import (
	"encoding/hex"
	"fmt"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"golang.org/x/sys/windows/registry"
)

// applySAMMachineSID patches the binary machine SID in the SAM hive
// (HKLM\SAM\SAM\Domains\Account\F). Requires admin; failures are warnings —
// the Windows Update AccountDomainSid copy is still rewritten.
func applySAMMachineSID(r *model.Report, st *State) ([]Change, []string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SAM\SAM\Domains\Account`, registry.QUERY_VALUE)
	if err != nil {
		return nil, []string{fmt.Sprintf("SAM Machine SID: open: %v", err)}
	}
	current, _, err := k.GetBinaryValue("F")
	k.Close()
	if err != nil {
		return nil, []string{fmt.Sprintf("SAM Machine SID: read F: %v", err)}
	}
	next := planSAMMachineSID(current, r)
	if next == nil {
		return nil, []string{"SAM Machine SID: F value is not a machine SID"}
	}
	if bytesEqual(next, current) {
		return nil, nil
	}
	c := Change{Target: "registry", Key: `HKLM\SAM\SAM\Domains\Account\F`, Type: "BINARY", New: hex.EncodeToString(next)}
	if err := setRegistryChange(c, st); err != nil {
		return nil, []string{fmt.Sprintf("SAM Machine SID: write F: %v", err)}
	}
	return []Change{c}, nil
}
