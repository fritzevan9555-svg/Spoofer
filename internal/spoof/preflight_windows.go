package spoof

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Preflight reports what blocks the kernel driver before it is installed.
// A self-signed driver only loads with Secure Boot + HVCI off, and the VMX
// shim only launches when no other hypervisor owns VMX. These are facts
// about the machine, so detect them instead of discovering them at load.
type Preflight struct {
	HypervisorPresent bool
	VBSEnabled        bool
	SecureBootEnabled bool
	HVCIEnabled       bool
	// RebootRequired is set when prepareKernelLoad changed a boot-time
	// setting (testsigning / hypervisorlaunchtype); those only take effect
	// at the next boot.
	RebootRequired bool
}

func regDWORD(key, name string) (uint32, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func preflight() Preflight {
	var p Preflight
	if v, ok := regDWORD(`SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SystemGuard`, "Enabled"); ok && v != 0 {
		p.VBSEnabled = true
	}
	if v, ok := regDWORD(`SYSTEM\CurrentControlSet\Control\DeviceGuard`, "EnableVirtualizationBasedSecurity"); ok && v != 0 {
		p.VBSEnabled = true
	}
	if v, ok := regDWORD(`SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorProtectedCode`, "Enabled"); ok && v != 0 {
		p.HVCIEnabled = true
	}
	if v, ok := regDWORD(`SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"); ok && v != 0 {
		p.SecureBootEnabled = true
	}
	// HypervisorPresent registry key is set by the kernel when a
	// hypervisor (Hyper-V / VBS) already owns VMX.
	if _, ok := regDWORD(`SYSTEM\CurrentControlSet\Control`, "HypervisorPresent"); ok {
		p.HypervisorPresent = true
	}
	if p.VBSEnabled {
		p.HypervisorPresent = true
	}
	return p
}

// prepareKernelLoad turns on test-signing and disables the hypervisor so the
// self-signed driver loads and the VMX shim can launch. Both are boot-time
// settings: returns RebootRequired=true and the caller should reboot.
// Secure Boot / HVCI themselves are firmware/policy and only warned about.
func prepareKernelLoad(p Preflight) ([]Change, []string) {
	var changes []Change
	var warnings []string
	run := func(args ...string) bool {
		cmd := exec.Command("bcdedit", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("bcdedit %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out))))
			return false
		}
		return true
	}
	if run("/set", "testsigning", "on") {
		changes = append(changes, Change{Target: "boot", Key: "testsigning", New: "on"})
		p.RebootRequired = true
	}
	if p.HypervisorPresent && run("/set", "hypervisorlaunchtype", "off") {
		changes = append(changes, Change{Target: "boot", Key: "hypervisorlaunchtype", New: "off"})
		p.RebootRequired = true
	}
	if p.SecureBootEnabled {
		warnings = append(warnings, "Secure Boot is on: a self-signed driver needs Secure Boot off (firmware) or a Microsoft-signed driver")
	}
	if p.HVCIEnabled {
		warnings = append(warnings, "HVCI (Memory Integrity) is on: disable it in Windows Security or the self-signed driver is rejected")
	}
	if p.RebootRequired {
		warnings = append(warnings, "boot settings changed (testsigning/hypervisorlaunchtype): reboot before the driver loads and the VMX shim launches")
	}
	return changes, warnings
}

// dropTestSigning turns test-signing back off once the driver has loaded
// this boot: the setting only takes effect at the next boot, so the loaded
// image is unaffected, and a Vanguard scan after reboot sees no testsigning
// tell. Callers must only call this after a successful APPLY.
func dropTestSigning() ([]Change, []string) {
	cmd := exec.Command("bcdedit", "/set", "testsigning", "off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, []string{fmt.Sprintf("bcdedit /set testsigning off: %v: %s", err, strings.TrimSpace(string(out)))}
	}
	return []Change{{Target: "boot", Key: "testsigning", New: "off"}}, nil
}

// preflightWarnings is the read-only (dry-run) view.
func preflightWarnings() []string {
	p := preflight()
	var w []string
	if p.HypervisorPresent {
		w = append(w, "a hypervisor already owns VMX: CPUID/PCI-config shim will fall back to registry-only until hypervisorlaunchtype is off and the machine reboots")
	}
	if p.SecureBootEnabled {
		w = append(w, "Secure Boot is on: self-signed driver needs Secure Boot off or test-signing + reboot")
	}
	if p.HVCIEnabled {
		w = append(w, "HVCI is on: self-signed driver needs HVCI off")
	}
	return w
}

// RebootNow schedules an immediate restart (Windows only).
func RebootNow() error {
	cmd := exec.Command("shutdown", "/r", "/t", "5", "/c", "spoofer: reboot after apply")
	return cmd.Run()
}
