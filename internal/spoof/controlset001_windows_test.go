//go:build windows

package spoof

import "testing"

func TestControlSet001Path(t *testing.T) {
	got, ok := controlSet001Path(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\NodeType`)
	if !ok || got != `HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters\NodeType` {
		t.Errorf("mirror = (%q, %v)", got, ok)
	}
	if _, ok := controlSet001Path(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`); ok {
		t.Error("SOFTWARE path must not mirror")
	}
	if _, ok := controlSet001Path(`HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters`); ok {
		t.Error("ControlSet001 path must not re-mirror")
	}
}
