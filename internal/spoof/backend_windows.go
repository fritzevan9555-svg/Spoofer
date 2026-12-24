//go:build windows

package spoof

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
)

const (
	netClassGUID  = `{4d36e972-e325-11ce-bfc1-08002be10318}`
	displayClass  = `{4d36e968-e325-11ce-bfc1-08002be10318}`
	diskClassGUID = `{4d36e967-e325-11ce-bfc1-08002be10318}`
	hklmEnvPath   = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
)

var (
	user32                 = syscall.NewLazyDLL("user32.dll")
	procSendMessageTimeout = user32.NewProc("SendMessageTimeoutW")
)

const (
	hWndBroadcast    = uintptr(0xffff)
	WM_SETTINGCHANGE = 0x001A
	SMTO_ABORTIFHUNG = 0x0002
)

// windowsBackend writes spoofed values into the registry and broadcasts
// environment changes to running processes.
type windowsBackend struct{}

func newBackend() (Backend, error) { return &windowsBackend{}, nil }

func broadcastEnvChange() {
	msg, _ := syscall.UTF16PtrFromString("Environment")
	var result uint32
	procSendMessageTimeout.Call(
		hWndBroadcast,
		WM_SETTINGCHANGE,
		0,
		uintptr(unsafe.Pointer(msg)),
		SMTO_ABORTIFHUNG,
		5000,
		uintptr(unsafe.Pointer(&result)),
	)
}

// Apply writes registry changes derived from the spoofed report.
func (b *windowsBackend) Apply(report *model.Report, st *State) ([]Change, error) {
	changes := RegistryChanges(report)
	changes = resolveDeviceClassKeys(changes)
	for _, c := range changes {
		if err := setRegistryValue(c.Key, c.New, st); err != nil {
			return nil, err
		}
	}
	broadcastEnvChange()
	return changes, nil
}

// Restore reverts registry changes from backups.
func (b *windowsBackend) Restore(st *State) ([]Change, error) {
	var changes []Change
	keys := make([]string, 0, len(st.Backups))
	for k := range st.Backups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		old := st.Backups[k]
		if old == "\x00DELETED" {
			if err := deleteRegistryValue(k); err != nil {
				return nil, err
			}
			changes = append(changes, Change{Target: "registry", Key: k, New: "(removed)"})
			continue
		}
		kind, val := splitBackup(old)
		if err := writeRegistryValue(k, kind, val); err != nil {
			return nil, err
		}
		changes = append(changes, Change{Target: "registry", Key: k, New: "(restored)"})
	}
	broadcastEnvChange()
	return changes, nil
}

// SetEnv writes machine-level environment variables and notifies processes.
func (b *windowsBackend) SetEnv(changes []Change, st *State) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, hklmEnvPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for _, c := range changes {
		if c.New == "" {
			if err := k.DeleteValue(c.Key); err != nil && err != registry.ErrNotExist {
				return err
			}
			syscall.Unsetenv(c.Key)
			continue
		}
		if err := k.SetStringValue(c.Key, c.New); err != nil {
			return err
		}
		syscall.Setenv(c.Key, c.New)
	}
	broadcastEnvChange()
	return nil
}

// resolveDeviceClassKeys rewrites template device-class keys (which use a
// synthetic 0-based index) to real subkey names (0000, 0001, ...) that exist
// on this machine, matched by position. Keys with no real counterpart are dropped.
func resolveDeviceClassKeys(changes []Change) []Change {
	classSubkeys := map[string][]string{
		netClassGUID:  listClassSubkeys(netClassGUID),
		displayClass:  listClassSubkeys(displayClass),
		diskClassGUID: listClassSubkeys(diskClassGUID),
	}
	var out []Change
	for _, c := range changes {
		rewritten, ok := rewriteKey(c.Key, classSubkeys)
		if !ok {
			out = append(out, c)
			continue
		}
		if rewritten == "" {
			continue // no real device at that index; skip
		}
		c.Key = rewritten
		out = append(out, c)
	}
	return out
}

func rewriteKey(key string, classSubkeys map[string][]string) (string, bool) {
	for guid, subs := range classSubkeys {
		marker := `\Control\Class\` + guid + `\`
		idx := strings.Index(key, marker)
		if idx < 0 {
			continue
		}
		rest := key[idx+len(marker):]
		numStr := rest
		suffix := ""
		if slash := strings.Index(rest, `\`); slash >= 0 {
			numStr = rest[:slash]
			suffix = rest[slash:]
		}
		n, err := strconv.Atoi(numStr)
		if err != nil {
			return key, true
		}
		if n >= len(subs) {
			return "", true // drop: machine has fewer devices
		}
		return key[:idx] + marker + subs[n] + suffix, true
	}
	return key, false
}

func listClassSubkeys(guid string) []string {
	path := `SYSTEM\CurrentControlSet\Control\Class\` + guid
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var subs []string
	for _, n := range names {
		if len(n) == 4 && strings.HasPrefix(n, "0") {
			subs = append(subs, n)
		}
	}
	sort.Strings(subs)
	return subs
}

// splitRegistryPath splits "HKLM\A\B\Value" into an open key and value name.
func splitRegistryPath(full string) (registry.Key, string, error) {
	full = strings.TrimPrefix(full, "HKLM\\")
	full = strings.TrimPrefix(full, "HKEY_LOCAL_MACHINE\\")
	idx := strings.LastIndex(full, "\\")
	if idx < 0 {
		return 0, "", fmt.Errorf("invalid registry path %q", full)
	}
	keyPath := full[:idx]
	valueName := full[idx+1:]
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		k2, _, err2 := registry.CreateKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE)
		if err2 != nil {
			return 0, "", fmt.Errorf("open/create %s: %w", keyPath, err)
		}
		return k2, valueName, nil
	}
	return k, valueName, nil
}

func setRegistryValue(fullPath, value string, st *State) error {
	k, valueName, err := splitRegistryPath(fullPath)
	if err != nil {
		return err
	}
	defer k.Close()

	if st != nil {
		if _, exists := st.Backups[fullPath]; !exists {
			old, kind, err := readRegistryValue(k, valueName)
			if err != nil {
				st.Backups[fullPath] = "\x00DELETED"
			} else {
				st.Backups[fullPath] = kind + ":" + old
			}
		}
	}
	return writeRegistryValueKV(k, valueName, value)
}

func writeRegistryValue(fullPath, kind, value string) error {
	k, valueName, err := splitRegistryPath(fullPath)
	if err != nil {
		return err
	}
	defer k.Close()
	switch kind {
	case "DWORD":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return err
		}
		return k.SetDWordValue(valueName, uint32(n))
	case "MULTI":
		return k.SetStringsValue(valueName, strings.Split(value, "\n"))
	default:
		return k.SetStringValue(valueName, value)
	}
}

func splitBackup(s string) (string, string) {
	if i := strings.Index(s, ":"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "SZ", s
}

func writeRegistryValueKV(k registry.Key, valueName, value string) error {
	// ~MHz is historically a DWORD; keep it a DWORD.
	if valueName == "~MHz" {
		if n, err := strconv.ParseUint(value, 10, 32); err == nil {
			return k.SetDWordValue(valueName, uint32(n))
		}
	}
	if strings.Contains(value, "\n") {
		return k.SetStringsValue(valueName, strings.Split(value, "\n"))
	}
	return k.SetStringValue(valueName, value)
}

func readRegistryValue(k registry.Key, valueName string) (string, string, error) {
	v, _, err := k.GetStringValue(valueName)
	if err == nil {
		return v, "SZ", nil
	}
	d, _, err2 := k.GetIntegerValue(valueName)
	if err2 == nil {
		return strconv.FormatUint(d, 10), "DWORD", nil
	}
	multi, _, err3 := k.GetStringsValue(valueName)
	if err3 == nil {
		return strings.Join(multi, "\n"), "MULTI", nil
	}
	return "", "", fmt.Errorf("no value %s: %w", valueName, err)
}

func deleteRegistryValue(fullPath string) error {
	k, valueName, err := splitRegistryPath(fullPath)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(valueName); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}
