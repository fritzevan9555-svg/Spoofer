//go:build windows

package spoof

import (
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"github.com/fritzevan9555-svg/msfirmware/internal/smbios"
)

// smbiosDrvSys is the production kernel driver (msfirmware.sys), built by
// scripts/builddrv.sh (zig-cc pipeline + cmd/fiximport) and committed so a
// plain `go build` always has it. It is installed to
// %SystemRoot%\System32\drivers\msfirmware.sys on demand by planSmbios.
//
// The old name (mssmbios) collided with Microsoft's stock SMBIOS driver at
// the same path; msfirmware is a non-stock, Microsoft-style name, so the tool
// never overwrites a Windows system file. The exe and state dir may say
// Spoofer; the installed kernel components do not.
//
//go:embed embed/drv.sys
var smbiosDrvSys []byte

var driverPlanVal = "DriverData"

// Driver identity is per-install (see driverNameForSeed): the service name,
// device symlink, service key and driver file path all follow the name set
// by setDriverName. Defaults to "msfirmware" for legacy state files.
var (
	driverSvcName   = "msfirmware"
	driverLink      = `\\.\msfirmware`
	driverSvcKey    = `SYSTEM\CurrentControlSet\Services\msfirmware`
	driverSysRel    = `System32\drivers\msfirmware.sys`
	driverImagePath = `\SystemRoot\` + driverSysRel
	// driverTag is randomized per install in setDriverName (Tag=1 is a tell).
	driverTag = 1
)

// setDriverName installs a per-install driver identity (service name,
// symlink, registry key, driver file). Empty restores the legacy default.
func setDriverName(name string) {
	if name == "" {
		name = "msfirmware"
	}
	driverSvcName = name
	driverLink = `\\.\` + name
	driverSvcKey = `SYSTEM\CurrentControlSet\Services\` + name
	driverSysRel = `System32\drivers\` + name + `.sys`
	driverImagePath = `\SystemRoot\` + driverSysRel
	driverPlanVal = planNameForDriverName(name)
	// Randomize the SCM Tag (1-250) per install: Tag=1 is a tell.
	h := fnv.New64a()
	_, _ = h.Write([]byte("spoofer-tag\x00" + name))
	driverTag = int(h.Sum64()%250) + 1
}

const (
	// driverGroup/Tag place the driver early in boot so its SMBIOS patch and
	// filter attachment are in place before late-starting anti-cheat drivers.
	driverGroup = "Boot Bus Extender"
	// driverCertSubject is deliberately boring (no "Spoofer") so a signature
	// glance does not advertise the tool.
	driverCertSubject = "Microsoft Windows Hardware Compatibility Publisher"
	// smbiosStatusMagic is 'SSTS' little-endian (driver/spoofdrv.c).
	smbiosStatusMagic = 0x53545353
	// smbiosDrvVersion must match SPOOF_DRIVER_VERSION in the driver.
	smbiosDrvVersion = 3
	// DiskDrive class GUID: the storage filter is registered as an upper
	// filter of this class (HKLM\...\Control\Class\<guid>\UpperFilters).
	diskClassGUID = `{4d36e967-e325-11ce-bfc1-08002be10318}`
	diskClassKey  = `SYSTEM\CurrentControlSet\Control\Class\` + diskClassGUID
	// legacy names from the mssmbios-based release, cleaned up on apply.
	legacySvcName  = "mssmbios"
	legacySvcKey   = `SYSTEM\CurrentControlSet\Services\mssmbios`
	legacyPlanVal  = "PatchPlan"
	legacySysRel   = `System32\drivers\mssmbios.sys`
	legacyCertSubj = "Spoofer Driver Signing"
)

// IOCTL codes: CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, func, METHOD_BUFFERED=0,
// FILE_ANY_ACCESS=0) = (0x22<<16) | (func<<2). Mirrors driver/spoofdrv.c.
const (
	ioctlSmbiosStatus    = 0x00222000 // 0x800
	ioctlSmbiosReadTable = 0x00222004 // 0x801
	ioctlSmbiosApply     = 0x00222008 // 0x802
	ioctlSmbiosRestore   = 0x0022200C // 0x803
	ioctlSmbiosPciConfig = 0x00222010 // 0x804
	ioctlSmbiosHide      = 0x00222014 // 0x805
)

// Service-control constants (winnt.h).
const (
	scManagerConnect       = 0x00000001
	scManagerCreateService = 0x00000002
	serviceAllAccess       = 0x000F01FF
	serviceQueryStatus     = 0x00000004
	serviceStart           = 0x00000010
	serviceStop            = 0x00000020
	serviceDelete          = 0x00010000
	serviceControlStop     = 0x00000001
	serviceStopped         = 0x00000001
	serviceStartPending    = 0x00000002
	serviceStopPending     = 0x00000003
	serviceRunning         = 0x00000004
	errServiceAlreadyRun   = 1056 // ERROR_SERVICE_ALREADY_RUNNING
	errInsufficientBuffer  = 122  // ERROR_INSUFFICIENT_BUFFER
	errSharingViolation    = 32   // ERROR_SHARING_VIOLATION
	errAccessDenied        = 5    // ERROR_ACCESS_DENIED
	smbiosTableMaxFallback = 1 << 20
)

var (
	advapi32                         = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerW               = advapi32.NewProc("OpenSCManagerW")
	procOpenServiceW                 = advapi32.NewProc("OpenServiceW")
	procCreateServiceW               = advapi32.NewProc("CreateServiceW")
	procStartService                 = advapi32.NewProc("StartServiceW")
	procControlService               = advapi32.NewProc("ControlService")
	procQueryServiceStatus           = advapi32.NewProc("QueryServiceStatus")
	procCloseServiceHandle           = advapi32.NewProc("CloseServiceHandle")
	procDeleteService                = advapi32.NewProc("DeleteService")
	procNtUnloadDriver               = ntdll.NewProc("ZwUnloadDriver")
	procOpenProcessToken             = advapi32.NewProc("OpenProcessToken")
	procLookupPrivilegeValueW        = advapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges        = advapi32.NewProc("AdjustTokenPrivileges")
	procGetTokenInformation          = advapi32.NewProc("GetTokenInformation")
	procGetCurrentProcess            = kernel32.NewProc("GetCurrentProcess")
	procNtClose                      = ntdll.NewProc("NtClose")
	procNtOpenDirectoryObject        = ntdll.NewProc("NtOpenDirectoryObject")
	procNtQueryDirectoryObject       = ntdll.NewProc("ZwQueryDirectoryObject")
	setupapi                         = syscall.NewLazyDLL("setupapi.dll")
	procSetupDiGetClassDevsW         = setupapi.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumDeviceInfo        = setupapi.NewProc("SetupDiEnumDeviceInfo")
	procSetupDiDestroyDeviceInfoList = setupapi.NewProc("SetupDiDestroyDeviceInfoList")
	procSetupDiGetDeviceInstanceIdW  = setupapi.NewProc("SetupDiGetDeviceInstanceIdW")
	cfgmgr32                         = syscall.NewLazyDLL("cfgmgr32.dll")
	procCMLocateDevNodeW             = cfgmgr32.NewProc("CM_Locate_DevNodeW")
	procCMCreateDevNodeW             = cfgmgr32.NewProc("CM_Create_DevNodeW")
	// kernel32 is the same lazy DLL backend_windows.go uses for CreateFileW.
	procDeviceIoControl = kernel32.NewProc("DeviceIoControl")
	procGetLastError    = kernel32.NewProc("GetLastError")
	procMoveFileEx      = kernel32.NewProc("MoveFileExW")
)

// smbiosDrvStatus mirrors SPOOF_SMBIOS_STATUS from driver/spoofdrv.c (all
// fields ULONG, little-endian).
type smbiosDrvStatus struct {
	Magic         uint32
	Version       uint32
	Patched       uint32
	PatchCount    uint32
	TableLength   uint32
	EntryVersion  uint32
	TablePhysLow  uint32
	TablePhysHigh uint32
	LastError     uint32
	Reserved      uint32
	// v3 fields appended by driver/spoofdrv.c (SPOOF_SMBIOS_STATUS).
	HvSupported  uint32
	HvVmlaunched uint32
	HvCpuIdCount uint32
	HvPciCount   uint32
	HvReason     uint32
	HvReserved   uint32
	UsbCount     uint32
	GpuCount     uint32
	Reserved2    uint32
	Reserved3    uint32
	// Runtime-trap proof appended by driver/spoofdrv.c.
	HvMsrTrapped   uint32
	HvCrTrapped    uint32
	HvRdtscTrapped uint32
	HvEptEnabled   uint32
	HvEptDegrades  uint32
}

func (s *smbiosDrvStatus) String() string {
	return fmt.Sprintf("driver v%d: patched=%v patches=%d tableLen=%d entry=0x%04x lastError=0x%08X hv=%v/%v leaves=%d pci=%d usb=%d gpu=%d hvReason=0x%08X msr=%v cr=%v rdtsc=%v ept=%v/%d",
		s.Version, s.Patched != 0, s.PatchCount, s.TableLength, s.EntryVersion, s.LastError,
		s.HvSupported != 0, s.HvVmlaunched != 0, s.HvCpuIdCount, s.HvPciCount,
		s.UsbCount, s.GpuCount, s.HvReason,
		s.HvMsrTrapped != 0, s.HvCrTrapped != 0, s.HvRdtscTrapped != 0, s.HvEptEnabled != 0, s.HvEptDegrades)
}

// openSmbiosDriver opens the driver's device symlink. Returns an error when
// the driver is not loaded (the symlink does not exist yet).
func openSmbiosDriver() (*os.File, error) {
	namePtr, err := syscall.UTF16PtrFromString(driverLink)
	if err != nil {
		return nil, err
	}
	h, _, errr := procCreateFile.Call(
		uintptr(unsafe.Pointer(namePtr)),
		genericRead|genericWrite,
		fileShareRead|fileShareWrite,
		0,
		openExisting,
		fileAttrNormal,
		0,
	)
	if h == ^uintptr(0) || h == 0 {
		return nil, fmt.Errorf("open %s: %w", driverLink, errr)
	}
	return os.NewFile(h, driverLink), nil
}

// smbiosIoctl runs one DeviceIoControl against the driver device. It is a raw
// call rather than x/sys's wrapper so lpBytesReturned survives the
// ERROR_INSUFFICIENT_BUFFER path (the READTABLE two-pass protocol needs it).
func smbiosIoctl(f *os.File, code uint32, in, out []byte) (uint32, error) {
	var inPtr, outPtr *byte
	if len(in) > 0 {
		inPtr = &in[0]
	}
	if len(out) > 0 {
		outPtr = &out[0]
	}
	var returned uint32
	r1, _, errr := procDeviceIoControl.Call(
		uintptr(f.Fd()),
		uintptr(code),
		uintptr(unsafe.Pointer(inPtr)), uintptr(uint32(len(in))),
		uintptr(unsafe.Pointer(outPtr)), uintptr(uint32(len(out))),
		uintptr(unsafe.Pointer(&returned)),
		0, // lpOverlapped: synchronous
	)
	if r1 == 0 {
		return returned, errr
	}
	return returned, nil
}

// DriverStatusLine returns the live driver STATUS (incl. msr/cr/rdtsc/ept
// trap proof) for `spoofer status`, or "" when the driver is not loaded.
func DriverStatusLine() string {
	f, err := openSmbiosDriver()
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := smbiosDriverStatus(f)
	if err != nil {
		return ""
	}
	return st.String()
}

// smbiosDriverStatus queries the driver state.
func smbiosDriverStatus(f *os.File) (*smbiosDrvStatus, error) {
	buf := make([]byte, 100) // 25 x ULONG (SPOOF_SMBIOS_STATUS v3 + trap proof)
	if _, err := smbiosIoctl(f, ioctlSmbiosStatus, nil, buf); err != nil {
		return nil, err
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(buf[i*4:]) }
	st := &smbiosDrvStatus{
		Magic: u(0), Version: u(1), Patched: u(2), PatchCount: u(3),
		TableLength: u(4), EntryVersion: u(5),
		TablePhysLow: u(6), TablePhysHigh: u(7), LastError: u(8),
		Reserved:    u(9),
		HvSupported: u(10), HvVmlaunched: u(11), HvCpuIdCount: u(12), HvPciCount: u(13),
		HvReason: u(14), HvReserved: u(15), UsbCount: u(16), GpuCount: u(17),
		Reserved2: u(18), Reserved3: u(19),
		HvMsrTrapped: u(20), HvCrTrapped: u(21), HvRdtscTrapped: u(22),
		HvEptEnabled: u(23), HvEptDegrades: u(24),
	}
	if st.Magic != smbiosStatusMagic {
		return nil, fmt.Errorf("driver status magic = %08X, want %08X", st.Magic, smbiosStatusMagic)
	}
	if st.Version != smbiosDrvVersion {
		return nil, fmt.Errorf("driver version %d, want %d (rebuild or reinstall the driver)", st.Version, smbiosDrvVersion)
	}
	return st, nil
}

// smbiosDriverPciRead reads one PCI config DWORD through the driver's 0x804
// IOCTL. addr uses the SCFG packing; wildcard bus/dev/fn resolves the GPU.
func smbiosDriverPciRead(f *os.File, addr uint32) (uint32, error) {
	req := make([]byte, 16) // SPOOF_PCI_CONFIG_REQ
	binary.LittleEndian.PutUint32(req[0:4], addr)
	binary.LittleEndian.PutUint32(req[12:16], 0) // Write = 0
	if _, err := smbiosIoctl(f, ioctlSmbiosPciConfig, req, req); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(req[4:8]), nil
}

// smbiosDriverReadTable returns the mapped SMBIOS table through the driver
// (two-pass BUFFER_TOO_SMALL protocol). This is the authoritative table: the
// same bytes the driver patches in place.
func smbiosDriverReadTable(f *os.File) ([]byte, error) {
	probe := make([]byte, 16)
	returned, err := smbiosIoctl(f, ioctlSmbiosReadTable, nil, probe)
	if err == nil {
		return probe[:returned], nil
	}
	// The two-pass protocol: ERROR_INSUFFICIENT_BUFFER carries the needed size
	// in lpBytesReturned (the driver sets Information = TableLength). Any
	// other error is real.
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != errInsufficientBuffer {
		return nil, err
	}
	size := int(returned)
	if size <= 0 || size > 64<<20 {
		size = smbiosTableMaxFallback
	}
	buf := make([]byte, size)
	returned, err = smbiosIoctl(f, ioctlSmbiosReadTable, nil, buf)
	if err != nil {
		return nil, err
	}
	return buf[:returned], nil
}

// smbiosDriverApply sends a serialized plan to the driver.
func smbiosDriverApply(f *os.File, plan []byte) error {
	_, err := smbiosIoctl(f, ioctlSmbiosApply, plan, make([]byte, 16))
	return err
}

// smbiosDriverHide unlinks the driver from PsLoadedModuleList so module
// enumeration no longer sees it. Best-effort: hiding is stealth only.
func smbiosDriverHide(f *os.File) error {
	_, err := smbiosIoctl(f, ioctlSmbiosHide, nil, nil)
	return err
}

// smbiosDriverRestore reverts the driver's in-memory table to its pre-patch
// snapshot.
func smbiosDriverRestore(f *os.File) error {
	_, err := smbiosIoctl(f, ioctlSmbiosRestore, nil, nil)
	return err
}

// smbiosFirmwareTable returns the raw SMBIOS table via the firmware-table API
// (GetSystemFirmwareTable 'RSMB'), the driver-free path every Windows version
// since 8 has. Used for dry-run planning (no install) and as a fallback when
// the driver is not loaded.
func smbiosFirmwareTable() ([]byte, error) {
	const rsmb = 0x52534D42 // 'RSMB'
	fn := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")
	// Pass 1: size.
	r1, _, err1 := fn.Call(rsmb, 0, 0, 0)
	if r1 == 0 {
		return nil, fmt.Errorf("GetSystemFirmwareTable(size): %w", err1)
	}
	size := int(r1)
	if size < 64 || size > 64<<20 {
		return nil, fmt.Errorf("firmware table size %d implausible", size)
	}
	buf := make([]byte, size)
	r2, _, err2 := fn.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(size))
	if r2 == 0 {
		return nil, fmt.Errorf("GetSystemFirmwareTable(data): %w", err2)
	}
	return buf[:r2], nil
}

// ensureSmbiosDriver makes the driver available: installed (file + service
// key + signature) and loaded. Returns the open device or an error; callers
// treat the error as advisory and fall back to registry-only spoofing.
func ensureSmbiosDriver() (*os.File, error) {
	if f, err := openSmbiosDriver(); err == nil {
		return f, nil
	}
	if err := installSmbiosDriver(); err != nil {
		return nil, err
	}
	return openSmbiosDriver()
}

// installSmbiosDriver writes the driver file, creates the service registry
// key (boot-start, low tag so the SCM loads us before late-starting
// anti-cheat drivers like vgk), signs the file, and starts the service.
// Idempotent.
func installSmbiosDriver() error {
	// A previous restore may have scheduled the (then locked) image for
	// deletion at next boot; re-applying before that boot must cancel it.
	clearPendingFileDelete()

	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sysPath := filepath.Join(sysRoot, driverSysRel)

	// 1. Driver file. Writing over a LOADED driver image fails (the image
	//    section holds the file); stop the service first in that case.
	if existing, err := os.ReadFile(sysPath); err != nil || !equalBytes(existing, smbiosDrvSys) {
		if err := writeDriverFile(sysPath); err != nil {
			return err
		}
	}

	// 2. Service key: boot-start (Start=0) + Tag=1 so the SCM loads us before
	//    late-starting anti-cheat drivers (vgk defaults to a much higher tag).
	if err := writeServiceKey(); err != nil {
		return err
	}
	// Register with the SCM via CreateServiceW: a registry key alone is not
	// visible to OpenService (ERROR_SERVICE_DOES_NOT_EXIST, 1060) until the
	// SCM rescans, so StartService would fail on a fresh install.
	if err := createDriverService(); err != nil {
		return err
	}

	// 3. Signature. x64 kernel loaders reject unsigned drivers (DSE); a
	//    self-signed cert trusted via the machine Root store loads without
	//    test-signing. A signing failure is not fatal here: the file may
	//    already be trusted from a previous run, and the caller turns a
	//    subsequent load failure into a warning.
	_ = signDriverFile(sysPath)

	// 4. Start (or restart) the service.
	return startDriverService()
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// writeDriverFile writes the embedded driver image, working around the
// loaded-image sharing violation by stopping the service first.
func writeDriverFile(sysPath string) error {
	if err := os.MkdirAll(filepath.Dir(sysPath), 0o755); err != nil {
		return fmt.Errorf("create drivers dir: %w", err)
	}
	err := os.WriteFile(sysPath, smbiosDrvSys, 0o644)
	if err == nil {
		backdateDriverFile(sysPath)
		return nil
	}
	// A loaded driver image cannot be overwritten in place. Stop the service,
	// write, and let the caller start it again.
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == errAccessDenied || errno == errSharingViolation) {
		stopDriverService()
		if err2 := os.WriteFile(sysPath, smbiosDrvSys, 0o644); err2 == nil {
			backdateDriverFile(sysPath)
			return nil
		} else {
			err = err2
		}
	}
	return fmt.Errorf("write %s: %w", sysPath, err)
}

// backdateDriverFile stamps the driver file with a fixed 2020 date so its
// mtime doesn't advertise the install moment.
func backdateDriverFile(sysPath string) {
	t := time.Unix(1600000000, 0) // 2020-09-13T12:26:40Z
	_ = os.Chtimes(sysPath, t, t)
}

// maskDriverTraces removes the obvious self-detection fingerprints of the
// driver after apply: an empty Description and a deleted Enum subkey on the
// service key. The service key itself and UpperFilters must stay (the
// driver loads and attaches through them), but they carry no name beyond the
// random per-install driver name. Best-effort; warnings only.
func maskDriverTraces() {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, driverSvcKey, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.DeleteValue("Description")
	if ek, err := registry.OpenKey(k, "Enum", registry.SET_VALUE); err == nil {
		ek.Close()
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, driverSvcKey+`\Enum`)
	}
}

// serviceValue is one value to write into the service registry key.
type serviceValue struct {
	name  string
	kind  uint32
	dword uint32
	str   string
}

// writeServiceKey creates/refreshes the service registry key. Values that
// already match are skipped: a loaded boot-start driver's key is read-only in
// practice, and matching writes avoid the churn (and the change timestamps).
func writeServiceKey() error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, driverSvcKey,
		registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("create service key: %w", err)
	}
	defer k.Close()
	vals := []serviceValue{
		{name: "Type", kind: registry.DWORD, dword: 1}, // SERVICE_KERNEL_DRIVER
		{name: "ErrorControl", kind: registry.DWORD, dword: 1},
		{name: "Start", kind: registry.DWORD, dword: 0}, // SERVICE_BOOT_START
		{name: "Tag", kind: registry.DWORD, dword: uint32(driverTag)},
		// Boring Microsoft-style strings: the service key is enumerated at
		// boot, and anything with "Spoofer" in it would advertise the whole
		// operation in one glance.
		{name: "Group", kind: registry.SZ, str: driverGroup},
		{name: "DisplayName", kind: registry.SZ, str: displayNameForDriver(driverSvcName)},
		{name: "Description", kind: registry.SZ, str: "Provides firmware and storage identity services for the system."},
		{name: "ImagePath", kind: registry.SZ, str: driverImagePath},
	}
	for _, v := range vals {
		switch v.kind {
		case registry.DWORD:
			if cur, _, err := k.GetIntegerValue(v.name); err == nil && uint32(cur) == v.dword {
				continue
			}
			if err := k.SetDWordValue(v.name, v.dword); err != nil {
				return fmt.Errorf("set %s: %w", v.name, err)
			}
		case registry.SZ:
			if cur, _, err := k.GetStringValue(v.name); err == nil && cur == v.str {
				continue
			}
			if err := k.SetStringValue(v.name, v.str); err != nil {
				return fmt.Errorf("set %s: %w", v.name, err)
			}
		}
	}
	return nil
}

// createDriverService registers the driver with the SCM via CreateServiceW
// (idempotent: ERROR_SERVICE_EXISTS means the registry key already
// registered it). The registry key written by writeServiceKey carries the
// boot-start/Tag settings; CreateServiceW only makes OpenService work.
func createDriverService() error {
	scm, err := openSCMCreate()
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(scm))
	namePtr, _ := syscall.UTF16PtrFromString(driverSvcName)
	dispPtr, _ := syscall.UTF16PtrFromString(displayNameForDriver(driverSvcName))
	binPtr, _ := syscall.UTF16PtrFromString(driverImagePath)
	grpPtr, _ := syscall.UTF16PtrFromString(driverGroup)
	h, _, callErr := procCreateServiceW.Call(
		uintptr(scm), uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(dispPtr)), uintptr(serviceAllAccess),
		1, // SERVICE_KERNEL_DRIVER
		0, // SERVICE_BOOT_START
		1, // SERVICE_ERROR_NORMAL
		uintptr(unsafe.Pointer(binPtr)), uintptr(unsafe.Pointer(grpPtr)),
		0, 0, 0, 0)
	if h == 0 {
		var errno syscall.Errno
		if errors.As(callErr, &errno) && errno == 1073 { // ERROR_SERVICE_EXISTS
			return nil
		}
		return fmt.Errorf("CreateService(%s): %w", driverSvcName, callErr)
	}
	procCloseServiceHandle.Call(h)
	return nil
}

func openSCMCreate() (syscall.Handle, error) {
	h, _, err := procOpenSCManagerW.Call(0, 0, scManagerConnect|scManagerCreateService)
	if h == 0 {
		return 0, fmt.Errorf("OpenSCManager(create): %w", err)
	}
	return syscall.Handle(h), nil
}

// setDriverPlanValue stores the serialized, obfuscated boot plan in the
// service key so the driver re-applies it at every boot (DriverEntry reads the
// "DriverData" value during kernel init — before vgk and other early drivers
// read firmware/storage identity).
func setDriverPlanValue(plan []byte) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, driverSvcKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open service key: %w", err)
	}
	defer k.Close()
	if err := k.SetBinaryValue(driverPlanVal, plan); err != nil {
		return fmt.Errorf("set %s: %w", driverPlanVal, err)
	}
	// Tell the driver which value name holds the plan (it reads this REG_SZ
	// from its own service key at DriverEntry).
	_ = k.SetStringValue("PlanName", driverPlanVal)
	return nil
}

// deleteDriverPlanValue removes the boot-time plan (restore path).
func deleteDriverPlanValue() {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, driverSvcKey, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.DeleteValue(driverPlanVal)
	_ = k.DeleteValue("DriverData") // legacy value name
	_ = k.DeleteValue("PlanName")
}

// openSCM opens the service control manager.
func openSCM() (syscall.Handle, error) {
	h, _, err := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if h == 0 {
		return 0, fmt.Errorf("OpenSCManager: %w", err)
	}
	return syscall.Handle(h), nil
}

// openService opens a service handle with the given access rights.
func openService(scm syscall.Handle, access uint32) (syscall.Handle, error) {
	return openServiceNamed(scm, driverSvcName, access)
}

// openServiceNamed opens any service handle with the given access rights.
func openServiceNamed(scm syscall.Handle, name string, access uint32) (syscall.Handle, error) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	h, _, err := procOpenServiceW.Call(
		uintptr(scm),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(access),
	)
	if h == 0 {
		return 0, fmt.Errorf("OpenService(%s): %w", name, err)
	}
	return syscall.Handle(h), nil
}

// startDriverService starts the msfirmware service. Already-running is
// success; the service was just created, so no arguments are passed.
func startDriverService() error {
	scm, err := openSCM()
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(scm))
	svc, err := openService(scm, serviceStart|serviceQueryStatus)
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(svc))

	r1, _, err1 := procStartService.Call(uintptr(svc), 0, 0)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+driverSvcName, registry.QUERY_VALUE); err == nil {
		if stage, _, err := k.GetIntegerValue("DriverEntryStage"); err == nil {
			if status, _, err := k.GetIntegerValue("DriverEntryStatus"); err == nil {
				fmt.Fprintf(os.Stderr, "uninstall: DriverEntry stage=%d status=0x%X\n", stage, status)
			}
		}
		k.Close()
	}
	if r1 == 0 {
		var errno syscall.Errno
		if errors.As(err1, &errno) && errno == errServiceAlreadyRun {
			return nil
		}
		return fmt.Errorf("StartService(%s): %w", driverSvcName, err1)
	}
	return nil
}

// stopDriverService sends SERVICE_CONTROL_STOP and waits (bounded) for the
// service to reach STOPPED. Returns an error only when the service could not
// be stopped at all; "not running" and "not installed" are success.
func stopDriverService() error {
	return stopServiceNamed(driverSvcName)
}

func stopServiceNamed(name string) error {
	scm, err := openSCM()
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(scm))
	svc, err := openServiceNamed(scm, name, serviceStop|serviceQueryStatus)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == 1060 { // ERROR_SERVICE_DOES_NOT_EXIST
			return nil
		}
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(svc))

	status := make([]byte, 28) // SERVICE_STATUS; ControlService updates it
	r1, _, err1 := procControlService.Call(uintptr(svc), serviceControlStop, uintptr(unsafe.Pointer(&status[0])))
	if r1 == 0 {
		var errno syscall.Errno
		if errors.As(err1, &errno) && (errno == errServiceAlreadyRun || errno == 1062) {
			// 1056 ERROR_SERVICE_ALREADY_RUNNING / 1062 ERROR_SERVICE_NOT_ACTIVE:
			// nothing to stop.
			return nil
		}
		return fmt.Errorf("ControlService(STOP, %s): %w", name, err1)
	}
	// Wait for STOPPED. Boot-start drivers unload fast; 5s is generous.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		state, err := serviceState(svc)
		if err != nil {
			return nil // status query failed; the stop was accepted
		}
		if state == serviceStopped {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("service %s did not stop in time", name)
}

// serviceState reads dwCurrentState via QueryServiceStatusEx.
func serviceState(svc syscall.Handle) (uint32, error) {
	// SERVICE_STATUS: 7 DWORDs; dwCurrentState at offset 4.
	buf := make([]byte, 28)
	r1, _, err1 := procQueryServiceStatus.Call(
		uintptr(svc),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("QueryServiceStatus: %w", err1)
	}
	return binary.LittleEndian.Uint32(buf[4:8]), nil // dwCurrentState
}

// uninstallDriverService removes the service registration and driver file.
// The driver doubles as a DiskDrive class filter, and the boot-start image
// cannot be unloaded while disk filter devices are still attached; so the
// stop is best-effort, and a locked image is scheduled for deletion on the
// next reboot (MoveFileEx DELAY_UNTIL_REBOOT). The service key and UpperFilters
// entry are removed immediately, so the next boot starts without it.
// deleteServiceNamed removes the service registration via DeleteService.
// Registry DeleteKey alone fails while SCM holds the key for a running
// service; DeleteService marks it for removal and unregisters it.
func deleteServiceNamed(name string) error {
	scm, err := openSCM()
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(scm))
	svc, err := openServiceNamed(scm, name, serviceDelete)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == 1060 { // ERROR_SERVICE_DOES_NOT_EXIST
			return nil
		}
		return err
	}
	defer procCloseServiceHandle.Call(uintptr(svc))
	if r1, _, err1 := procDeleteService.Call(uintptr(svc)); r1 == 0 {
		return fmt.Errorf("DeleteService(%s): %w", name, err1)
	}
	return nil
}

// demoteServiceStart rewrites Start to DEMAND_START (3). Boot-start (0) and
// system-start (1) kernel drivers cannot be stopped via SCM (1052), so
// uninstall must demote first or DriverUnload never runs.
func demoteServiceStart(name string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name,
		registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetDWordValue("Start", 3)
}

// driverServiceRunning reports whether the named service is RUNNING.
func driverServiceRunning(name string) bool {
	scm, err := openSCM()
	if err != nil {
		return false
	}
	defer procCloseServiceHandle.Call(uintptr(scm))
	svc, err := openServiceNamed(scm, name, serviceQueryStatus)
	if err != nil {
		return false
	}
	defer procCloseServiceHandle.Call(uintptr(svc))
	state, err := serviceState(svc)
	fmt.Fprintf(os.Stderr, "uninstall: driverServiceRunning(%s): state=%d err=%v\n", name, state, err)
	return err == nil && state == serviceRunning
}

// callClassInstaller resolves SetupDiCallClassInstaller by trying the
// W/A/unsuffixed exports, then calls it with DIF_PROPERTYCHANGE (restart).
// DIF_PROPERTYCHANGE requires pData to point to a PROPERTYCHANGE_PARAMS;
// passing NULL makes the class installer fail (return 0).
var callClassInstallerProc *syscall.LazyProc

func callClassInstaller(h uintptr, info uintptr) {
	if callClassInstallerProc == nil {
		for _, name := range []string{"SetupDiCallClassInstallerW", "SetupDiCallClassInstallerA", "SetupDiCallClassInstaller"} {
			p := setupapi.NewProc(name)
			if ferr := p.Find(); ferr == nil {
				fmt.Fprintf(os.Stderr, "uninstall: SetupDiCallClassInstaller resolved: %s\n", name)
				callClassInstallerProc = p
				break
			} else {
				fmt.Fprintf(os.Stderr, "uninstall: Find(%s) failed: %v\n", name, ferr)
			}
		}
		if callClassInstallerProc == nil {
			fmt.Fprintf(os.Stderr, "uninstall: no SetupDiCallClassInstaller export found\n")
			return
		}
	}
	// Sweep 4 combinations: 7-arg/6-arg x CONFIGSPECIFIC/GLOBAL scope.
	// PROPERTYCHANGE_PARAMS: cbSize, StateChange=DICS_PROPCHANGE, Scope,
	// OnlyInstalled. Stop at the first combination that returns TRUE.
	for _, combo := range []struct {
		sevenArg bool
		scope    uint32
		onlyInst byte
		label    string
	}{
		{true, 0x00000001, 1, "7arg CONFIGSPECIFIC onlyInst=T"},
		{true, 0x00000002, 0, "7arg GLOBAL onlyInst=F"},
		{false, 0x00000001, 1, "6arg CONFIGSPECIFIC onlyInst=T"},
		{false, 0x00000002, 0, "6arg GLOBAL onlyInst=F"},
	} {
		params := struct {
			CbSize        uint32
			StateChange   uint32
			Scope         uint32
			OnlyInstalled byte
		}{16, 0x00000001, combo.scope, combo.onlyInst}
		var r1 uintptr
		if combo.sevenArg {
			r1, _, _ = callClassInstallerProc.Call(h, info, 0x12, 0, 0, uintptr(unsafe.Pointer(&params)), 0)
		} else {
			r1, _, _ = callClassInstallerProc.Call(h, info, 0x12, 0, uintptr(unsafe.Pointer(&params)), 0)
		}
		le, _, _ := procGetLastError.Call()
		fmt.Fprintf(os.Stderr, "uninstall: SetupDiCallClassInstaller(%s) -> %d lastErr=%d\n", combo.label, r1, le)
		if r1 != 0 {
			return
		}
	}
}

// restartDeviceStacks rebuilds the device stacks in each class so an
// UpperFilter unbinds (pnputil /scan-devices does not rebuild class stacks).
// SetupDiCallClassInstaller(DIF_PROPERTYCHANGE) returned 0/lastErr 0 for
// every device on the runner, so restart via pnputil /restart-devices
// <instanceId> instead.
func restartDeviceStacks(classKeys []string) {
	// Per-class enumeration missed stacks (the filter may be bound through a
	// class with no direct devices). Reenumerate every present device and
	// its parent; CM_Reenumerate_DevNode(REINSTALL) rebuilds each stack.
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004) // PRESENT | ALLCLASSES
	fmt.Fprintf(os.Stderr, "uninstall: restart all present devices h=%x\n", h)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	// Collect DevInsts first: SetupDiEnumDeviceInfo by index goes stale
	// after each reenumeration, so restarting during enumeration skips
	// devices.
	type devEnt struct {
		devInst uint32
		id      string
	}
	var devs []devEnt
	for idx := uint32(0); ; idx++ {
		var info [32]byte                            // sizeof(SP_DEVINFO_DATA)
		binary.LittleEndian.PutUint32(info[0:4], 32) // cbSize
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			fmt.Fprintf(os.Stderr, "uninstall: restart collected %d devices\n", idx)
			break
		}
		devInst := binary.LittleEndian.Uint32(info[20:24])
		if devInst == 0 {
			continue
		}
		devs = append(devs, devEnt{devInst, deviceInstanceID(h, uintptr(unsafe.Pointer(&info[0])))})
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	reenum := cfgmgr32.NewProc("CM_Reenumerate_DevNode")
	for _, d := range devs {
		r2, _, _ := reenum.Call(uintptr(d.devInst), 1) // CM_REENUMERATE_REINSTALL
		fmt.Fprintf(os.Stderr, "uninstall: CM_Reenumerate_DevNode(%s devInst=%d REINSTALL) -> 0x%X\n", d.id, d.devInst, r2)
		var parent uint32
		if rp, _, _ := cfgmgr32.NewProc("CM_Get_Parent").Call(uintptr(unsafe.Pointer(&parent)), uintptr(d.devInst), 0); rp == 0 && parent != 0 {
			rp2, _, _ := reenum.Call(uintptr(parent), 1)
			fmt.Fprintf(os.Stderr, "uninstall: CM_Reenumerate_DevNode(parent=%d REINSTALL) -> 0x%X\n", parent, rp2)
		}
	}
	_ = classKeys
}

// removeAllDevices removes every present device subtree via
// CM_Query_And_Remove_SubTree(bReinstall=FALSE), unbinding all filters.
func removeAllDevices() {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004) // PRESENT | ALLCLASSES
	if h == 0 || h == ^uintptr(0) {
		return
	}
	var remove *syscall.LazyProc
	for _, name := range []string{"CM_Query_And_Remove_SubTreeW", "CM_Query_And_Remove_SubTreeA", "CM_Query_And_Remove_SubTree"} {
		p := cfgmgr32.NewProc(name)
		if p.Find() == nil {
			remove = p
			break
		}
	}
	if remove == nil {
		return
	}
	n := 0
	for idx := uint32(0); ; idx++ {
		var info [32]byte                            // sizeof(SP_DEVINFO_DATA)
		binary.LittleEndian.PutUint32(info[0:4], 32) // cbSize
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		devInst := binary.LittleEndian.Uint32(info[20:24])
		if devInst == 0 {
			continue
		}
		var reinstall uint32 = 0
		r2, _, _ := remove.Call(uintptr(devInst), uintptr(unsafe.Pointer(&reinstall)), 0)
		fmt.Fprintf(os.Stderr, "uninstall: CM_Query_And_Remove_SubTree(devInst=%d) -> 0x%X\n", devInst, r2)
		if r2 == 0 {
			n++
		}
		var parent uint32
		if rp, _, _ := cfgmgr32.NewProc("CM_Get_Parent").Call(uintptr(unsafe.Pointer(&parent)), uintptr(devInst), 0); rp == 0 && parent != 0 {
			remove.Call(uintptr(parent), uintptr(unsafe.Pointer(&reinstall)), 0)
		}
	}
	fmt.Fprintf(os.Stderr, "uninstall: CM_Query_And_Remove_SubTree removed %d devices\n", n)
	procSetupDiDestroyDeviceInfoList.Call(h)
}

// restartDiskDevices reenumerates every present DiskDrive-class device.
func restartDiskDevices() {
	guid, ok := parseClassGUID(diskClassKey)
	if !ok {
		return
	}
	h, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&guid)), 0, 0, 0x00000002) // PRESENT
	if h == 0 || h == ^uintptr(0) {
		return
	}
	var devs []uint32
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		if d := binary.LittleEndian.Uint32(info[20:24]); d != 0 {
			devs = append(devs, d)
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	reenum := cfgmgr32.NewProc("CM_Reenumerate_DevNode")
	for _, d := range devs {
		r2, _, _ := reenum.Call(uintptr(d), 1) // CM_REENUMERATE_REINSTALL
		fmt.Fprintf(os.Stderr, "uninstall: CM_Reenumerate_DevNode(disk devInst=%d REINSTALL) -> 0x%X\n", d, r2)
	}
}

// removeDiskDevices removes and reinstalls every present DiskDrive-class
// device via CM_Query_And_Remove_SubTree(bReinstall=TRUE).
func removeDiskDevices() {
	guid, ok := parseClassGUID(diskClassKey)
	if !ok {
		return
	}
	h, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&guid)), 0, 0, 0x00000002) // PRESENT
	if h == 0 || h == ^uintptr(0) {
		return
	}
	var devs []uint32
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		if d := binary.LittleEndian.Uint32(info[20:24]); d != 0 {
			devs = append(devs, d)
			fmt.Fprintf(os.Stderr, "uninstall: disk device %s devInst=%d\n", deviceInstanceID(h, uintptr(unsafe.Pointer(&info[0]))), d)
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	var remove *syscall.LazyProc
	for _, name := range []string{"CM_Query_And_Remove_SubTreeW", "CM_Query_And_Remove_SubTreeA", "CM_Query_And_Remove_SubTree"} {
		p := cfgmgr32.NewProc(name)
		if p.Find() == nil {
			remove = p
			break
		}
	}
	if remove == nil {
		return
	}
	for _, d := range devs {
		var reinstall uint32 = 1
		r2, _, _ := remove.Call(uintptr(d), uintptr(unsafe.Pointer(&reinstall)), 1) // CM_REMOVE_NO_RESTART
		fmt.Fprintf(os.Stderr, "uninstall: CM_Query_And_Remove_SubTree(disk devInst=%d reinstall=T NO_RESTART) -> 0x%X\n", d, r2)
		var parent uint32
		if rp, _, _ := cfgmgr32.NewProc("CM_Get_Parent").Call(uintptr(unsafe.Pointer(&parent)), uintptr(d), 0); rp == 0 && parent != 0 {
			rp2, _, _ := remove.Call(uintptr(parent), uintptr(unsafe.Pointer(&reinstall)), 1)
			fmt.Fprintf(os.Stderr, "uninstall: CM_Query_And_Remove_SubTree(parent=%d reinstall=T NO_RESTART) -> 0x%X\n", parent, rp2)
		}
	}
}

// dumpDeviceServices prints every present device whose registry
// Device Parameters\Services still lists the driver (i.e. the filter is
// still recorded in its stack).
func dumpDeviceServices() {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	n := 0
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		id := deviceInstanceID(h, uintptr(unsafe.Pointer(&info[0])))
		if id == "" {
			continue
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+id+`\Device Parameters`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		svcs, _, serr := k.GetStringsValue("Services")
		k.Close()
		fmt.Fprintf(os.Stderr, "uninstall: dump %s Services=%v err=%v\n", id, svcs, serr)
		for _, s := range svcs {
			if strings.EqualFold(s, driverSvcName) {
				fmt.Fprintf(os.Stderr, "uninstall: device %s still lists driver in Services: %v\n", id, svcs)
				n++
			}
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	fmt.Fprintf(os.Stderr, "uninstall: dumpDeviceServices: %d devices still list driver\n", n)
}

// probeClassInstaller tries SetupDiCallClassInstaller(DIF_PROPERTYCHANGE)
// on the first present device of each class, printing return + lastErr.
func probeClassInstaller() {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	proc := setupapi.NewProc("SetupDiCallClassInstaller")
	if ferr := proc.Find(); ferr != nil {
		fmt.Fprintf(os.Stderr, "uninstall: SetupDiCallClassInstaller Find: %v\n", ferr)
		return
	}
	seen := map[[16]byte]bool{}
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		var g [16]byte
		copy(g[:], info[4:20])
		if seen[g] {
			continue
		}
		seen[g] = true
		hc, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&g)), 0, 0, 0x00000002)
		if hc == 0 || hc == ^uintptr(0) {
			continue
		}
		var ci [32]byte
		binary.LittleEndian.PutUint32(ci[0:4], 32)
		if rr, _, _ := procSetupDiEnumDeviceInfo.Call(hc, 0, uintptr(unsafe.Pointer(&ci[0]))); rr == 0 {
			procSetupDiDestroyDeviceInfoList.Call(hc)
			continue
		}
		params := struct {
			CbSize        uint32
			StateChange   uint32
			Scope         uint32
			OnlyInstalled uint32
		}{16, 0x00000001, 0x00000001, 1}
		r, _, _ := proc.Call(hc, uintptr(unsafe.Pointer(&ci[0])), 0x12, 0, uintptr(unsafe.Pointer(&params)), 0)
		le, _, _ := procGetLastError.Call()
		fmt.Fprintf(os.Stderr, "uninstall: probe DIF_PROPERTYCHANGE devInst=%d -> %d lastErr=%d\n", binary.LittleEndian.Uint32(ci[20:24]), r, le)
		procSetupDiDestroyDeviceInfoList.Call(hc)
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
}

// removeDisksNoReinstall removes every present DiskDrive device via
// CM_Query_And_Remove_SubTree(bReinstall=FALSE, ulFlags=0).
func removeDisksNoReinstall() {
	guid, ok := parseClassGUID(diskClassKey)
	if !ok {
		return
	}
	h, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&guid)), 0, 0, 0x00000002)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	var devs []uint32
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		if d := binary.LittleEndian.Uint32(info[20:24]); d != 0 {
			devs = append(devs, d)
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	var remove *syscall.LazyProc
	for _, nm := range []string{"CM_Query_And_Remove_SubTreeW", "CM_Query_And_Remove_SubTreeA", "CM_Query_And_Remove_SubTree"} {
		p := cfgmgr32.NewProc(nm)
		if p.Find() == nil {
			remove = p
			break
		}
	}
	if remove == nil {
		return
	}
	for _, d := range devs {
		var parent uint32
		if rp, _, _ := cfgmgr32.NewProc("CM_Get_Parent").Call(uintptr(unsafe.Pointer(&parent)), uintptr(d), 0); rp == 0 && parent != 0 {
			var reinstall uint32 = 1
			r2, _, _ := remove.Call(uintptr(parent), uintptr(unsafe.Pointer(&reinstall)), 1) // CM_REMOVE_NO_RESTART
			fmt.Fprintf(os.Stderr, "uninstall: CM_Query_And_Remove_SubTree(parent=%d of disk %d reinstall=T NO_RESTART) -> 0x%X\n", parent, d, r2)
		}
	}
}

// disableAndRemoveDisks disables then removes every present DiskDrive
// device via CM_Disable_DevNode + CM_Query_And_Remove_SubTree.
func disableAndRemoveDisks() {
	guid, ok := parseClassGUID(diskClassKey)
	if !ok {
		return
	}
	h, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&guid)), 0, 0, 0x00000002)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	var devs []uint32
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		if d := binary.LittleEndian.Uint32(info[20:24]); d != 0 {
			devs = append(devs, d)
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	disable := cfgmgr32.NewProc("CM_Disable_DevNode")
	var remove *syscall.LazyProc
	for _, nm := range []string{"CM_Query_And_Remove_SubTreeW", "CM_Query_And_Remove_SubTreeA", "CM_Query_And_Remove_SubTree"} {
		p := cfgmgr32.NewProc(nm)
		if p.Find() == nil {
			remove = p
			break
		}
	}
	if remove == nil {
		return
	}
	for _, d := range devs {
		rd, _, _ := disable.Call(uintptr(d), 0)
		fmt.Fprintf(os.Stderr, "uninstall: CM_Disable_DevNode(disk devInst=%d) -> 0x%X\n", d, rd)
		var reinstall uint32 = 1
		r2, _, _ := remove.Call(uintptr(d), uintptr(unsafe.Pointer(&reinstall)), 1) // CM_REMOVE_NO_RESTART
		fmt.Fprintf(os.Stderr, "uninstall: CM_Query_And_Remove_SubTree(disk devInst=%d reinstall=T NO_RESTART) -> 0x%X\n", d, r2)
	}
}

// removeAllDevNodes removes every present device (devInst >= 5) via
// SetupDiRemoveDevice, children first (reverse enumeration order),
// unbinding all filters.
func removeAllDevNodes() {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	type devEnt struct {
		devInst uint32
		guid    [16]byte
	}
	var devs []devEnt
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		if d := binary.LittleEndian.Uint32(info[20:24]); d >= 5 {
			var g [16]byte
			copy(g[:], info[4:20])
			devs = append(devs, devEnt{d, g})
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	remove := setupapi.NewProc("SetupDiRemoveDevice")
	n := 0
	for i := len(devs) - 1; i >= 0; i-- {
		hc, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&devs[i].guid)), 0, 0, 0x00000002)
		if hc == 0 || hc == ^uintptr(0) {
			continue
		}
		for j := uint32(0); ; j++ {
			var ci [32]byte
			binary.LittleEndian.PutUint32(ci[0:4], 32)
			if rr, _, _ := procSetupDiEnumDeviceInfo.Call(hc, uintptr(j), uintptr(unsafe.Pointer(&ci[0]))); rr == 0 {
				break
			}
			if binary.LittleEndian.Uint32(ci[20:24]) != devs[i].devInst {
				continue
			}
			if r, _, _ := remove.Call(hc, uintptr(unsafe.Pointer(&ci[0])), 0, 0, 0); r != 0 {
				n++
			}
			break
		}
		procSetupDiDestroyDeviceInfoList.Call(hc)
	}
	fmt.Fprintf(os.Stderr, "uninstall: SetupDiRemoveDevice removed %d devices\n", n)
}

// reenumerateAll reenumerates every present device and its parent with
// the given CM_REENUMERATE flag.
func reenumerateAll(flag uintptr) {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004)
	if h == 0 || h == ^uintptr(0) {
		return
	}
	var devs []uint32
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		if d := binary.LittleEndian.Uint32(info[20:24]); d != 0 {
			devs = append(devs, d)
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	reenum := cfgmgr32.NewProc("CM_Reenumerate_DevNode")
	for _, d := range devs {
		r2, _, _ := reenum.Call(uintptr(d), flag)
		fmt.Fprintf(os.Stderr, "uninstall: CM_Reenumerate_DevNode(devInst=%d flag=%d) -> 0x%X\n", d, flag, r2)
		var parent uint32
		if rp, _, _ := cfgmgr32.NewProc("CM_Get_Parent").Call(uintptr(unsafe.Pointer(&parent)), uintptr(d), 0); rp == 0 && parent != 0 {
			reenum.Call(uintptr(parent), flag)
		}
	}
}

// removeDevicesDIF removes every present device (devInst >= 5, skipping
// root system nodes) via SetupDiCallClassInstaller(DIF_REMOVE), unbinding
// all filters. SP_REMOVEDEVICE_PARAMS is 2 DWORDs (cbSize, Scope).
func removeDevicesDIF() {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004) // PRESENT | ALLCLASSES
	if h == 0 || h == ^uintptr(0) {
		return
	}
	type devEnt struct {
		devInst uint32
		guid    [16]byte
	}
	var devs []devEnt
	for idx := uint32(0); ; idx++ {
		var info [32]byte
		binary.LittleEndian.PutUint32(info[0:4], 32)
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		d := binary.LittleEndian.Uint32(info[20:24])
		if d >= 5 {
			var g [16]byte
			copy(g[:], info[4:20])
			devs = append(devs, devEnt{d, g})
		}
	}
	procSetupDiDestroyDeviceInfoList.Call(h)
	proc := setupapi.NewProc("SetupDiCallClassInstallerW")
	if proc.Find() != nil {
		proc = setupapi.NewProc("SetupDiCallClassInstaller")
	}
	n := 0
	for _, d := range devs {
		hc, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&d.guid)), 0, 0, 0x00000002)
		if hc == 0 || hc == ^uintptr(0) {
			continue
		}
		for j := uint32(0); ; j++ {
			var ci [32]byte
			binary.LittleEndian.PutUint32(ci[0:4], 32)
			if rr, _, _ := procSetupDiEnumDeviceInfo.Call(hc, uintptr(j), uintptr(unsafe.Pointer(&ci[0]))); rr == 0 {
				break
			}
			if binary.LittleEndian.Uint32(ci[20:24]) != d.devInst {
				continue
			}
			params := struct {
				CbSize uint32
				Scope  uint32
			}{8, 0x00000001} // DICS_FLAG_CONFIGSPECIFIC
			if r, _, _ := proc.Call(hc, uintptr(unsafe.Pointer(&ci[0])), 0x0A, 0, uintptr(unsafe.Pointer(&params)), 0); r != 0 {
				n++
			}
			break
		}
		procSetupDiDestroyDeviceInfoList.Call(hc)
	}
	fmt.Fprintf(os.Stderr, "uninstall: DIF_REMOVE succeeded on %d devices\n", n)
}

// propertyChangeAllDevices restarts every present device via
// SetupDiCallClassInstaller(DIF_PROPERTYCHANGE). SP_PROPERTYCHANGE_PARAMS
// is 4 DWORDs (16 bytes); OnlyInstalled must be uint32, not byte.
func propertyChangeAllDevices() {
	h, _, _ := procSetupDiGetClassDevsW.Call(0, 0, 0, 0x00000002|0x00000004) // PRESENT | ALLCLASSES
	if h == 0 || h == ^uintptr(0) {
		return
	}
	proc := setupapi.NewProc("SetupDiCallClassInstallerW")
	if ferr := proc.Find(); ferr != nil {
		fmt.Fprintf(os.Stderr, "uninstall: SetupDiCallClassInstallerW Find: %v\n", ferr)
		proc = setupapi.NewProc("SetupDiCallClassInstaller")
		if ferr2 := proc.Find(); ferr2 != nil {
			fmt.Fprintf(os.Stderr, "uninstall: SetupDiCallClassInstaller Find: %v\n", ferr2)
		}
	}
	n := 0
	for idx := uint32(0); ; idx++ {
		var info [32]byte                            // sizeof(SP_DEVINFO_DATA)
		binary.LittleEndian.PutUint32(info[0:4], 32) // cbSize
		r1, _, _ := procSetupDiEnumDeviceInfo.Call(h, uintptr(idx), uintptr(unsafe.Pointer(&info[0])))
		if r1 == 0 {
			break
		}
		params := struct {
			CbSize        uint32
			StateChange   uint32
			Scope         uint32
			OnlyInstalled uint32
		}{16, 0x00000001, 0x00000002, 1} // DICS_PROPCHANGE, GLOBAL
		// SetupDiCallClassInstaller wants an HDEVINFO created for the
		// device's own class; the ALLCLASSES set may not suffice.
		var guid [16]byte
		copy(guid[:], info[4:20])
		wantDevInst := binary.LittleEndian.Uint32(info[20:24])
		hc, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(&guid)), 0, 0, 0x00000002)
		r := uintptr(0)
		if hc != 0 && hc != ^uintptr(0) {
			for j := uint32(0); ; j++ {
				var ci [32]byte
				binary.LittleEndian.PutUint32(ci[0:4], 32)
				if rr, _, _ := procSetupDiEnumDeviceInfo.Call(hc, uintptr(j), uintptr(unsafe.Pointer(&ci[0]))); rr == 0 {
					break
				}
				if binary.LittleEndian.Uint32(ci[20:24]) == wantDevInst {
					r, _, _ = proc.Call(hc, uintptr(unsafe.Pointer(&ci[0])), 0x12, 0, uintptr(unsafe.Pointer(&params)), 0)
					break
				}
			}
			procSetupDiDestroyDeviceInfoList.Call(hc)
		}
		if idx < 3 {
			le, _, _ := procGetLastError.Call()
			fmt.Fprintf(os.Stderr, "uninstall: DIF_PROPERTYCHANGE idx=%d -> %d lastErr=%d cbSize=%d DevInst=%d\n", idx, r, le, binary.LittleEndian.Uint32(info[0:4]), binary.LittleEndian.Uint32(info[20:24]))
		}
		if r != 0 {
			n++
		}
	}
	fmt.Fprintf(os.Stderr, "uninstall: DIF_PROPERTYCHANGE succeeded on %d devices\n", n)
	procSetupDiDestroyDeviceInfoList.Call(h)
}

// restartDeviceByInstanceID removes and recreates the device node, which
// rebuilds its driver stack and unbinds any UpperFilter.
func restartDeviceByInstanceID(id string) {
	idPtr, _ := syscall.UTF16PtrFromString(id)
	var devInst uint32
	r1, _, _ := procCMLocateDevNodeW.Call(uintptr(unsafe.Pointer(&devInst)), uintptr(unsafe.Pointer(idPtr)), 0)
	fmt.Fprintf(os.Stderr, "uninstall: CM_Locate_DevNode(%s) -> 0x%X devInst=%d\n", id, r1, devInst)
	if r1 != 0 {
		return
	}
	var status, problem uint32
	r0, _, _ := cfgmgr32.NewProc("CM_Get_DevNode_Status").Call(uintptr(unsafe.Pointer(&status)), uintptr(unsafe.Pointer(&problem)), uintptr(devInst), 0)
	fmt.Fprintf(os.Stderr, "uninstall: CM_Get_DevNode_Status(devInst=%d) -> 0x%X status=0x%X problem=%d\n", devInst, r0, status, problem)
	var procCMQueryAndRemove *syscall.LazyProc
	for _, name := range []string{"CM_Query_And_Remove_SubTreeW", "CM_Query_And_Remove_SubTreeA", "CM_Query_And_Remove_SubTree"} {
		p := cfgmgr32.NewProc(name)
		if p.Find() == nil {
			procCMQueryAndRemove = p
			break
		}
	}
	if procCMQueryAndRemove == nil {
		fmt.Fprintf(os.Stderr, "uninstall: no CM_Query_And_Remove_SubTree export\n")
		return
	}
	// CM_Query_And_Remove_SubTree returns CR_REGISTRY_ERROR (0x17) for disks
	// and all parents. CM_Reenumerate_DevNode(REINSTALL) removes and
	// rebinds the device in one call, rebuilding its stack.
	reenum := cfgmgr32.NewProc("CM_Reenumerate_DevNode")
	r2, _, _ := reenum.Call(uintptr(devInst), 1) // CM_REENUMERATE_REINSTALL
	fmt.Fprintf(os.Stderr, "uninstall: CM_Reenumerate_DevNode(%s devInst=%d REINSTALL) -> 0x%X\n", id, devInst, r2)
	// The boot disk itself may refuse; reenumerate its parent (NVMe
	// controller) so the whole subtree unbinds.
	var parent uint32
	if rp, _, _ := cfgmgr32.NewProc("CM_Get_Parent").Call(uintptr(unsafe.Pointer(&parent)), uintptr(devInst), 0); rp == 0 {
		fmt.Fprintf(os.Stderr, "uninstall: CM_Get_Parent(%s devInst=%d) -> parent=%d\n", id, devInst, parent)
		rp2, _, _ := reenum.Call(uintptr(parent), 1)
		fmt.Fprintf(os.Stderr, "uninstall: CM_Reenumerate_DevNode(parent=%d REINSTALL) -> 0x%X\n", parent, rp2)
	}
}

// deviceInstanceID reads the hardware instance ID (e.g. PCI\VEN_...&0)
// for a device info entry via SetupDiGetDeviceInstanceIdW.
func deviceInstanceID(h, info uintptr) string {
	var needed uint32
	buf := make([]uint16, 256)
	r1, _, _ := procSetupDiGetDeviceInstanceIdW.Call(h, info, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&needed)))
	if r1 == 0 {
		fmt.Fprintf(os.Stderr, "uninstall: SetupDiGetDeviceInstanceIdW -> 0 needed=%d\n", needed)
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func parseClassGUID(classKey string) ([16]byte, bool) {
	var guid [16]byte
	start := strings.Index(classKey, "{")
	end := strings.Index(classKey, "}")
	if start < 0 || end < 0 || end-start < 2 {
		return guid, false
	}
	parts := strings.Split(classKey[start+1:end], "-")
	if len(parts) != 5 {
		return guid, false
	}
	vals := []string{parts[0], parts[1], parts[2], parts[3], parts[4]}
	sizes := []int{4, 2, 2, 2, 6}
	off := 0
	for i, v := range vals {
		n, err := strconv.ParseUint(v, 16, 64)
		if err != nil {
			return guid, false
		}
		// little-endian for the first three fields, big-endian for the last two
		if i < 3 {
			for j := 0; j < sizes[i]; j++ {
				guid[off+j] = byte(n >> (8 * j))
			}
		} else {
			for j := 0; j < sizes[i]; j++ {
				guid[off+j] = byte(n >> (8 * (sizes[i] - 1 - j)))
			}
		}
		off += sizes[i]
	}
	return guid, true
}

// dumpDriverObjects lists every object in the \Driver directory (the true
// driver-object names ZwUnloadDriver matches on).
// dumpSystemDrivers lists drivers via NtQuerySystemInformation
// SystemDriverInformation (class 16); names/paths live in the user buffer.
func dumpSystemDrivers() {
	procQSI := ntdll.NewProc("NtQuerySystemInformation")
	var needed uintptr
	var buf []byte
	var r1 uintptr
	for size := uintptr(65536); ; size *= 2 {
		buf = make([]byte, size)
		r1, _, _ = procQSI.Call(16, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)))
		if r1 != 0xC0000004 || size > 1<<20 {
			break
		}
	}
	if r1 != 0 {
		fmt.Fprintf(os.Stderr, "uninstall: NtQuerySystemInformation(16) -> 0x%X\n", r1)
		return
	}
	// Strings are stored inline after the fixed array; Buffer fields point
	// to kernel memory, so scan the buffer for UTF-16 "drv" strings.
	fmt.Fprintf(os.Stderr, "uninstall: SystemDriver first8=%08x needed=%d\n", binary.LittleEndian.Uint32(buf[0:4]), needed)
	pat := []uint16{'d', 'r', 'v'}
	for i := 0; i+6 <= len(buf); i += 2 {
		if binary.LittleEndian.Uint16(buf[i:i+2]) == pat[0] && binary.LittleEndian.Uint16(buf[i+2:i+4]) == pat[1] && binary.LittleEndian.Uint16(buf[i+4:i+6]) == pat[2] {
			// extract surrounding UTF-16 string
			s := i
			for s >= 2 && binary.LittleEndian.Uint16(buf[s-2:s]) != 0 {
				s -= 2
			}
			e := i
			for e+2 <= len(buf) && binary.LittleEndian.Uint16(buf[e:e+2]) != 0 {
				e += 2
			}
			chars := make([]uint16, (e-s)/2)
			for j := range chars {
				chars[j] = binary.LittleEndian.Uint16(buf[s+j*2 : s+j*2+2])
			}
			fmt.Fprintf(os.Stderr, "uninstall: SD string@%d %q\n", s, syscall.UTF16ToString(chars))
		}
	}
}

// dumpDriverObjects lists every object in the \Driver directory (the true
// driver-object names ZwUnloadDriver matches on).
func dumpDriverObjects() {
	var handle uintptr
	nameUS := make([]uint16, 0, 8)
	for _, r := range `\Driver` {
		nameUS = append(nameUS, uint16(r))
	}
	nameUS = append(nameUS, 0)
	nameHdr := struct {
		Length        uint16
		MaximumLength uint16
		Buffer        *uint16
	}{uint16((len(nameUS) - 1) * 2), uint16(len(nameUS) * 2), &nameUS[0]}
	attrs := struct {
		Length        uint32
		RootDirectory uintptr
		ObjectName    *struct {
			Length        uint16
			MaximumLength uint16
			Buffer        *uint16
		}
		Attributes               uint32
		SecurityDescriptor       uintptr
		SecurityQualityOfService uintptr
	}{Length: 48, ObjectName: &nameHdr}
	r1, _, _ := procNtOpenDirectoryObject.Call(uintptr(unsafe.Pointer(&handle)), 0x3, uintptr(unsafe.Pointer(&attrs)))
	if r1 != 0 {
		fmt.Fprintf(os.Stderr, "uninstall: NtOpenDirectoryObject(\\Driver) -> 0x%X\n", r1)
		return
	}
	defer procNtClose.Call(handle)
	fmt.Fprintf(os.Stderr, "uninstall: NtOpenDirectoryObject handle=0x%X\n", handle)
	fmt.Fprintf(os.Stderr, "uninstall: procNtOpenDirectoryObject=0x%X procNtQueryDirectoryObject=0x%X\n", procNtOpenDirectoryObject.Find(), procNtQueryDirectoryObject.Find())
	procQO := ntdll.NewProc("NtQueryObject")
	var qbuf [256]byte
	var qret uint32
	rq, _, _ := procQO.Call(handle, 1, uintptr(unsafe.Pointer(&qbuf[0])), uintptr(len(qbuf)), uintptr(unsafe.Pointer(&qret)))
	fmt.Fprintf(os.Stderr, "uninstall: NtQueryObject(handle=0x%X) -> 0x%X ret=%d\n", handle, rq, qret)
	buf := make([]byte, 4096)
	var retLen uint32
	fmt.Fprintf(os.Stderr, "uninstall: dump buf=0x%X retLen=0x%X\n", uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&retLen)))
	fmt.Fprintf(os.Stderr, "uninstall: Find NtOpen=%v Find NtQueryDir=%v\n", procNtOpenDirectoryObject.Find(), procNtQueryDirectoryObject.Find())
	var index uint32
	restart := uintptr(1)
	for {
		r1, _, _ := procNtQueryDirectoryObject.Call(handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 1, restart, uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(&retLen)))
		restart = 0
		fmt.Fprintf(os.Stderr, "uninstall: NtQueryDirectoryObject -> 0x%X retLen=%d buf[0:32]=% x\n", r1, retLen, buf[:32])
		if r1 != 0 {
			break
		}
		// OBJECT_DIRECTORY_INFORMATION: UNICODE_STRING ObjectName at 0
		// (Length at 0, Buffer pointer at 8). Name data lives in the
		// same supplied buffer, pointed to by Buffer.
		nlen := binary.LittleEndian.Uint16(buf[0:2])
		nbuf := binary.LittleEndian.Uint64(buf[8:16])
		if nlen == 0 || nbuf == 0 || int(nlen)%2 != 0 {
			break
		}
		off := int64(nbuf) - int64(uintptr(unsafe.Pointer(&buf[0])))
		if off < 0 || off+int64(nlen) > int64(len(buf)) {
			break
		}
		chars := make([]uint16, nlen/2)
		for i := range chars {
			chars[i] = binary.LittleEndian.Uint16(buf[off+int64(i)*2 : off+int64(i)*2+2])
		}
		name := syscall.UTF16ToString(chars)
		fmt.Fprintf(os.Stderr, "uninstall: \\Driver\\%q (nlen=%d off=%d buf[32:64]=% x)\n", name, nlen, off, buf[32:64])
		if strings.Contains(strings.ToLower(name), "drv") || strings.Contains(strings.ToLower(name), "msfirmware") {
			fmt.Fprintf(os.Stderr, "uninstall: \\Driver\\%s\n", name)
		}
	}
}

// enableLoadDriverPrivilege enables SeLoadDriverPrivilege in the current
// process token. IopUnloadDriver (Nt/ZwUnloadDriver) checks
// SeSinglePrivilegeCheck(SeLoadDriverPrivilege) first and returns
// 0xC0000061 (STATUS_PRIVILEGE_NOT_HELD) if it is not enabled, even for
// administrators, so every NtUnloadDriver call must follow this.
func enableLoadDriverPrivilege() {
	h, _, _ := procGetCurrentProcess.Call()
	var token uintptr
	r1, _, _ := procOpenProcessToken.Call(h, 0x00000028, uintptr(unsafe.Pointer(&token)))
	fmt.Fprintf(os.Stderr, "uninstall: OpenProcessToken -> %d token=0x%X\n", r1, token)
	if r1 == 0 || token == 0 {
		return
	}
	defer func() { _, _, _ = procNtClose.Call(token) }()
	var luid [8]byte
	name, _ := syscall.UTF16FromString("SeLoadDriverPrivilege")
	r1, _, _ = procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&luid[0])))
	fmt.Fprintf(os.Stderr, "uninstall: LookupPrivilegeValueW -> %d luid=%x\n", r1, luid)
	if r1 == 0 {
		return
	}
	var attrs [16]byte
	copy(attrs[0:8], luid[:])
	binary.LittleEndian.PutUint32(attrs[8:12], 0x00000002)
	fmt.Fprintf(os.Stderr, "uninstall: AdjustTokenPrivileges attrs=%x\n", attrs)
	r1, _, _ = procAdjustTokenPrivileges.Call(token, 0, uintptr(unsafe.Pointer(&attrs[0])), 16, 0, 0)
	le, _, _ := procGetLastError.Call()
	fmt.Fprintf(os.Stderr, "uninstall: AdjustTokenPrivileges -> %d lastErr=%d\n", r1, le)
	// Dump TokenPrivileges (class 3) to prove SeLoadDriverPrivilege is enabled.
	var privBuf [4096]byte
	var retLen uintptr
	r2, _, _ := procGetTokenInformation.Call(token, 3, uintptr(unsafe.Pointer(&privBuf[0])), uintptr(len(privBuf)), uintptr(unsafe.Pointer(&retLen)))
	fmt.Fprintf(os.Stderr, "uninstall: GetTokenInformation(TokenPrivileges) -> %d retLen=%d\n", r2, retLen)
	if r2 != 0 && retLen >= 8 {
		cnt := binary.LittleEndian.Uint32(privBuf[0:4])
		fmt.Fprintf(os.Stderr, "uninstall: token privilege count=%d\n", cnt)
		for i := uint32(0); i < cnt && int(8+i*16) < len(privBuf); i++ {
			off := 4 + int(i)*16
			fmt.Fprintf(os.Stderr, "uninstall: priv[%d] LuidLow=0x%08X LuidHigh=0x%08X Attr=0x%08X\n", i, binary.LittleEndian.Uint32(privBuf[off:off+4]), binary.LittleEndian.Uint32(privBuf[off+4:off+8]), binary.LittleEndian.Uint32(privBuf[off+8:off+12]))
		}
	}
	if out, err := exec.Command("whoami", "/priv").CombinedOutput(); err == nil {
		fmt.Fprintf(os.Stderr, "uninstall: whoami /priv:\n%s\n", out)
	}
}

// unloadDriverByName calls NtUnloadDriver, which unloads a boot-start
// driver instance SCM refuses to stop (1052).
func unloadDriverByName(name string) {
	enableLoadDriverPrivilege()
	us := make([]uint16, 0, len(name)+1)
	for _, r := range name {
		us = append(us, uint16(r))
	}
	us = append(us, 0)
	hdr := struct {
		Length        uint16
		MaximumLength uint16
		Buffer        *uint16
	}{uint16((len(us) - 1) * 2), uint16(len(us) * 2), &us[0]}
	r1, _, _ := procNtUnloadDriver.Call(uintptr(unsafe.Pointer(&hdr)))
	fmt.Fprintf(os.Stderr, "uninstall: NtUnloadDriver(%s) -> 0x%X\n", name, r1)
}

func uninstallDriverService(classKeys []string) error {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\\CurrentControlSet\\Services\\`+driverSvcName, registry.QUERY_VALUE); err == nil {
		stage, _, e1 := k.GetIntegerValue("DriverEntryStage")
		status, _, e2 := k.GetIntegerValue("DriverEntryStatus")
		fmt.Fprintf(os.Stderr, "uninstall: DriverEntry stage=%d status=0x%X e1=%v e2=%v name=%s\n", stage, status, e1, e2, driverSvcName)
		k.Close()
	} else {
		fmt.Fprintf(os.Stderr, "uninstall: DriverEntry readback OpenKey err=%v name=%s\n", err, driverSvcName)
	}
	demoteServiceStart(driverSvcName)
	fmt.Fprintf(os.Stderr, "uninstall: stop1: %v running=%v\n", stopDriverService(), driverServiceRunning(driverSvcName))
	if out, err := exec.Command("sc.exe", "query", "type=", "driver", "state=", "all").Output(); err == nil {
		fmt.Fprintf(os.Stderr, "uninstall: sc query type=driver state=all:\n%s\n", out)
	}
	if out, err := exec.Command("sc.exe", "qc", driverSvcName).Output(); err == nil {
		fmt.Fprintf(os.Stderr, "uninstall: sc qc:\n%s\n", out)
	}
	if out, err := exec.Command("sc.exe", "start", "freshdrv").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "uninstall: sc start freshdrv err=%v: %s\n", err, out)
	} else {
		fmt.Fprintf(os.Stderr, "uninstall: sc start freshdrv: %s\n", out)
	}
	dumpDriverObjects()
	unloadDriverByName("freshdrv")
	unloadDriverByName(driverSvcName)
	unloadDriverByName(`\Driver\` + driverSvcName)
	unloadDriverByName(`\Registry\Machine\System\CurrentControlSet\Services\` + driverSvcName)
	fmt.Fprintf(os.Stderr, "uninstall: after ImagePath fix running=%v\n", driverServiceRunning(driverSvcName))
	fmt.Fprintf(os.Stderr, "uninstall: early unload running=%v\n", driverServiceRunning(driverSvcName))
	if driverServiceRunning(driverSvcName) {
		restartDeviceStacks(classKeys)
		// Reenumeration is asynchronous on this runner; give PNP time to
		// rebuild stacks before polling the service state.
		start := time.Now()
		for i := 0; i < 10 && driverServiceRunning(driverSvcName); i++ {
			time.Sleep(2 * time.Second)
			fmt.Fprintf(os.Stderr, "uninstall: restart poll %d elapsed=%v stop: %v running=%v\n", i, time.Since(start).Round(time.Millisecond), stopDriverService(), driverServiceRunning(driverSvcName))
		}
	}
	if driverServiceRunning(driverSvcName) {
		removeDisksNoReinstall()
		time.Sleep(3 * time.Second)
		unloadDriverByName(driverSvcName)
		fmt.Fprintf(os.Stderr, "uninstall: unload done running=%v\n", driverServiceRunning(driverSvcName))
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\\CurrentControlSet\\Services\\`+driverSvcName, registry.QUERY_VALUE); err == nil {
		stage, _, e1 := k.GetIntegerValue("DriverEntryStage")
		status, _, e2 := k.GetIntegerValue("DriverEntryStatus")
		fmt.Fprintf(os.Stderr, "uninstall: DriverEntry stage=%d status=0x%X e1=%v e2=%v name=%s\n", stage, status, e1, e2, driverSvcName)
		k.Close()
	} else {
		fmt.Fprintf(os.Stderr, "uninstall: DriverEntry readback OpenKey err=%v name=%s\n", err, driverSvcName)
	}
	deleteDriverPlanValue()
	_ = deleteServiceNamed(driverSvcName)

	// Delete the service key itself (registry.DeleteKey removes the named
	// subkey under the receiver; the key has no subkeys of its own).
	pk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`,
		registry.QUERY_VALUE|registry.SET_VALUE|0x00010000) // KEY_DELETE
	if err == nil {
		if err := registry.DeleteKey(pk, driverSvcName); err != nil && err != registry.ErrNotExist {
			pk.Close()
			return fmt.Errorf("delete service key: %w", err)
		}
		pk.Close()
	}

	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sysPath := filepath.Join(sysRoot, driverSysRel)
	if err := os.Remove(sysPath); err != nil && !os.IsNotExist(err) {
		if serr := scheduleFileDeleteOnReboot(sysPath); serr != nil {
			return fmt.Errorf("remove %s: %w (reboot-delete schedule: %v)", sysPath, err, serr)
		}
	}
	return nil
}

// scheduleFileDeleteOnReboot calls MoveFileExW(path, NULL,
// MOVEFILE_DELAY_UNTIL_REBOOT) so a locked driver image is removed at the
// next boot.
func scheduleFileDeleteOnReboot(path string) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r1, _, errr := procMoveFileEx.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(0x00000004)) // MOVEFILE_DELAY_UNTIL_REBOOT
	if r1 == 0 {
		return fmt.Errorf("MoveFileExW: %w", errr)
	}
	return nil
}

// clearPendingFileDelete removes any MOVEFILE_DELAY_UNTIL_REBOOT entry for
// msfirmware.sys from PendingFileRenameOperations. Pending entries are pairs
// (source, destination); a scheduled delete has an empty destination.
func clearPendingFileDelete() {
	const smKey = `SYSTEM\CurrentControlSet\Control\Session Manager`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, smKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	vals, _, err := k.GetStringsValue("PendingFileRenameOperations")
	if err != nil || len(vals) < 2 {
		return
	}
	suffix := strings.ToLower(`\` + driverSvcName + `.sys`)
	var keep []string
	removed := false
	i := 0
	for i+1 < len(vals) {
		src, dst := vals[i], vals[i+1]
		i += 2
		if dst == "" && strings.HasSuffix(strings.ToLower(src), suffix) {
			removed = true
			continue
		}
		keep = append(keep, src, dst)
	}
	for ; i < len(vals); i++ {
		keep = append(keep, vals[i])
	}
	if !removed {
		return
	}
	if len(keep) == 0 {
		_ = k.DeleteValue("PendingFileRenameOperations")
		return
	}
	_ = k.SetStringsValue("PendingFileRenameOperations", keep)
}

// cleanupLegacyDriver removes the previous release's mssmbios driver if it is
// still installed. Only a service key carrying our old PatchPlan value is
// touched — Microsoft's stock mssmbios service has no such value. Also removes
// the old "Spoofer Driver Signing" certificate. Best-effort.
func cleanupLegacyDriver() {
	// Stale drv*.sys images from older random-name installs: schedule them
	// for deletion at next boot (a locked loaded image cannot be removed
	// now); the current driver file is never touched.
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		if entries, err := os.ReadDir(filepath.Join(sysRoot, `System32\drivers`)); err == nil {
			for _, e := range entries {
				name := e.Name()
				if !strings.HasPrefix(strings.ToLower(name), "drv") || !strings.HasSuffix(strings.ToLower(name), ".sys") {
					continue
				}
				if strings.EqualFold(name, filepath.Base(driverSysRel)) {
					continue
				}
				p := filepath.Join(sysRoot, `System32\drivers`, name)
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					_ = scheduleFileDeleteOnReboot(p)
				}
			}
		}
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, legacySvcKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	_, _, planErr := k.GetBinaryValue(legacyPlanVal)
	k.Close()
	if planErr != nil {
		return // stock service or not ours
	}
	_ = stopServiceNamed(legacySvcName)
	pk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err == nil {
		_ = registry.DeleteKey(pk, legacySvcName)
		pk.Close()
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	_ = os.Remove(filepath.Join(sysRoot, legacySysRel))
	removeCertsBySubject(legacyCertSubj)
}

// extraFilterClasses are the non-disk class keys where the filter also
// attaches. The USB hub class delivers GET_DESCRIPTOR IOCTLs; HID/Image/Media
// cover USB device classes that expose serial descriptors; Display/Monitor
// carry the GPU/monitor PnP identities.
var extraFilterClasses = []string{
	diskClassKey,
	`SYSTEM\CurrentControlSet\Control\Class\{36fc9e60-c465-11cf-8056-444553540000}`, // USB
	`SYSTEM\CurrentControlSet\Control\Class\{745a17a0-74d3-11d0-b6fe-00a0c90f57da}`, // HIDClass
	`SYSTEM\CurrentControlSet\Control\Class\{6bdd1fc6-810f-11d0-bec7-08002be2092f}`, // Image
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}`, // Display
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e96e-e325-11ce-bfc1-08002be10318}`, // Monitor
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e96c-e325-11ce-bfc1-08002be10318}`, // MEDIA
	// TPM class: filter attach only; GetCapability still reads the real
	// chip via TBS (only a TPM IOCTL filter can spoof it).
	`SYSTEM\CurrentControlSet\Control\Class\{5c4c3330-7b5a-4fbd-f21d-29f160d30afd}`, // TPM
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}`, // Keyboard (placeholder fixed below)
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}`, // Mouse
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e97b-e325-11ce-bfc1-08002be10318}`, // PnPDevice
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e978-e325-11ce-bfc1-08002be10318}`, // USBDevice
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e6d1-e325-11ce-bfc1-08002be10318}`, // Bluetooth
	`SYSTEM\CurrentControlSet\Control\Class\{50dd5230-ba16-1067-bdab-00dd01000502}`, // SmartCard
	`SYSTEM\CurrentControlSet\Control\Class\{eec5d02e-ddec-11d2-9c5c-00c04fb94f10}`, // WPD
	`SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}`, // Net (NIC OID filter)
}

// installUpperFilter adds driverSvcName to one class key's UpperFilters
// REG_MULTI_SZ, returning the prior list (without our name) for restore.
func installUpperFilter(classKey string) (backup []string, existed bool, err error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, classKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, false, fmt.Errorf("open class key %s: %w", classKey, err)
	}
	defer k.Close()
	if cur, _, gerr := k.GetStringsValue("UpperFilters"); gerr == nil {
		existed = true
		for _, s := range cur {
			if !strings.EqualFold(s, driverSvcName) {
				backup = append(backup, s)
			}
		}
	} else if gerr != registry.ErrNotExist {
		return nil, false, fmt.Errorf("read UpperFilters: %w", gerr)
	}
	next := append(append([]string(nil), backup...), driverSvcName)
	if err := k.SetStringsValue("UpperFilters", next); err != nil {
		return nil, false, fmt.Errorf("write UpperFilters: %w", err)
	}
	return backup, existed, nil
}

// restoreUpperFilter puts one class key's UpperFilters back to its recorded
// pre-install state.
func restoreUpperFilter(classKey string, backup []string, existed bool) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, classKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open class key %s: %w", classKey, err)
	}
	defer k.Close()
	if !existed {
		cur, _, gerr := k.GetStringsValue("UpperFilters")
		var keep []string
		if gerr == nil {
			for _, s := range cur {
				if !strings.EqualFold(s, driverSvcName) {
					keep = append(keep, s)
				}
			}
		}
		if len(keep) == 0 {
			if err := k.DeleteValue("UpperFilters"); err != nil && err != registry.ErrNotExist {
				return err
			}
			return nil
		}
		return k.SetStringsValue("UpperFilters", keep)
	}
	return k.SetStringsValue("UpperFilters", backup)
}

// installDiskUpperFilter adds driverSvcName to the DiskDrive class UpperFilters
// REG_MULTI_SZ so the driver's filter attaches above every disk FDO at boot.
// Returns the original value (if any) so restore can put the class list back.
func installDiskUpperFilter() (backup []string, existed bool, err error) {
	return installUpperFilter(diskClassKey)
}

// restoreDiskUpperFilter puts the DiskDrive class UpperFilters value back to
// its pre-install state (recorded on the driver record).
func restoreDiskUpperFilter(rec *SmbiosDriverRecord) error {
	if rec == nil || !rec.FilterInstalled {
		return nil
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, diskClassKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open DiskDrive class key: %w", err)
	}
	defer k.Close()
	if !rec.FilterExisted {
		// The value did not exist before we wrote it; removing it restores
		// the original state. If other entries were added since, keep those.
		cur, _, gerr := k.GetStringsValue("UpperFilters")
		var keep []string
		if gerr == nil {
			for _, s := range cur {
				if !strings.EqualFold(s, driverSvcName) {
					keep = append(keep, s)
				}
			}
		}
		if len(keep) == 0 {
			if err := k.DeleteValue("UpperFilters"); err != nil && err != registry.ErrNotExist {
				return err
			}
			return nil
		}
		return k.SetStringsValue("UpperFilters", keep)
	}
	if err := k.SetStringsValue("UpperFilters", rec.FilterBackup); err != nil {
		return err
	}
	return nil
}

// removeCertsBySubject deletes every certificate in the machine My, Root and
// TrustedPublisher stores whose subject contains subj. Best-effort (PowerShell
// absence or store errors are ignored).
func removeCertsBySubject(subj string) {
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		return
	}
	script := `
$ErrorActionPreference = 'SilentlyContinue'
$subj = $env:MSFIRMWARE_CERT_SUBJ
foreach ($storeName in @('My','Root','TrustedPublisher')) {
    $store = New-Object Security.Cryptography.X509Certificates.X509Store $storeName, ([Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $hits = @($store.Certificates | Where-Object { $_.Subject -eq $subj -and $_.Issuer -eq $subj })
    foreach ($c in $hits) { $store.Remove($c) }
    $store.Close()
}
`
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "MSFIRMWARE_CERT_SUBJ=CN="+subj)
	_ = cmd.Run()
}

// signDriverFile ensures the driver file carries a trusted Authenticode
// signature. x64 kernel loaders apply DSE: an unsigned or untrusted driver is
// rejected at load (unless test-signing is on). Strategy:
//
//   - If the file is already signed by our certificate, do nothing.
//   - Otherwise ensure a self-signed "CN=Microsoft Windows Hardware
//     Compatibility Publisher" certificate exists in the machine's personal
//     store (created on first use) and is trusted via the Root and
//     TrustedPublisher stores. The subject is deliberately generic: nothing
//     in the certificate says "Spoofer".
//   - Sign with signtool when a Windows SDK is present (it also refreshes the
//     PE checksum); fall back to PowerShell's Set-AuthenticodeSignature.
//
// Everything runs through one PowerShell invocation so the cost is one process
// start and the logic stays auditable.
func signDriverFile(sysPath string) error {
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		return fmt.Errorf("powershell not found: %w", err)
	}
	// The script is passed as a single -Command string; keep it in one raw
	// string so quoting stays simple.
	script := `
$ErrorActionPreference = 'Stop'
$path = $env:MSFIRMWARE_SIGN_PATH
$subject = 'CN=Microsoft Windows Hardware Compatibility Publisher'

# Already signed by our cert? Skip — but first re-trust the embedded signing
# certificate if a previous restore removed it from the machine stores while
# the loaded image was still locked.
$sig = Get-AuthenticodeSignature -FilePath $path
if ($sig.SignerCertificate -and $sig.SignerCertificate.Subject -eq $subject -and $sig.SignerCertificate.Issuer -eq $subject) {
    foreach ($storeName in @('Root', 'TrustedPublisher')) {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store $storeName, ([Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        if (-not ($store.Certificates | Where-Object { $_.Thumbprint -eq $sig.SignerCertificate.Thumbprint })) {
            $store.Add($sig.SignerCertificate)
        }
        $store.Close()
    }
    $sig = Get-AuthenticodeSignature -FilePath $path
    if ($sig.Status -eq 'Valid') { exit 0 }
}

# Find (or create) the signing certificate in the machine store. The code
# signing EKU and CA=false constraint are what DSE looks for.
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $subject -and $_.Issuer -eq $subject -and $_.HasPrivateKey } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Subject $subject -CertStoreLocation 'Cert:\LocalMachine\My' -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage DigitalSignature -FriendlyName 'Windows Hardware Compatibility Publisher' -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3','2.5.29.19={text}false') -NotAfter (Get-Date).AddYears(10)
}

# Trust the public half machine-wide (admin context assumed).
foreach ($storeName in @('Root', 'TrustedPublisher')) {
    $store = New-Object Security.Cryptography.X509Certificates.X509Store $storeName, ([Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    if (-not ($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })) {
        $store.Add($cert)
    }
    $store.Close()
}

# Prefer signtool (refreshes the PE checksum); fall back to the .NET signer.
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter 'signtool.exe' -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if ($signtool) {
    & $signtool sign /sha1 $cert.Thumbprint /fd SHA256 $path
    if ($LASTEXITCODE -eq 0) { exit 0 }
}
Set-AuthenticodeSignature -FilePath $path -Certificate $cert | Out-Null
exit 0
`
	// Bound the whole PowerShell signing script: a hung signtool /
	// cert-store call must not block installSmbiosDriver forever (CI saw
	// a 9-minute WaitForSingleObject(INFINITE) here).
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "MSFIRMWARE_SIGN_PATH="+sysPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sign %s: %w: %s", filepath.Base(sysPath), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// planSmbios implements smbiosPlanner: it installs the kernel driver and ships
// one unified boot plan covering SMBIOS table patches, the storage identity
// table (disk filter) and the CPU registry values. WMI, GetSystemFirmwareTable,
// storage IOCTLs, PnP IDs and boot-time kernel anti-cheat readers then see the
// spoofed identity.
//
// With write=true the driver (boot-start service + DiskDrive class upper
// filter) is installed/started on demand, the obfuscated plan is persisted as
// the service key's DriverData value (re-applied at every boot), the APPLY
// IOCTL applies it live, and st.SmbiosDriver records everything for
// verify/restore. With write=false nothing is installed or written: the table
// is read through the firmware-table API and the plan is reported read-only.
func (b *windowsBackend) planSmbios(real, spoofed *model.Report, st *State, write bool) ([]Change, []string) {
	if spoofed != nil {
		setDriverName(driverNameForSeed(spoofed.Identifiers.MachineGUID))
	}
	values := smbiosValues(spoofed)
	storageEntries := storagePlanEntries(real, spoofed)
	var cpuPlan []byte
	var biosPlan []byte
	var gpuUUIDPlan []byte
	if spoofed != nil {
		cpuPlan = CPUPlanFor(spoofed.CPU)
		biosPlan = BIOSPlanFor(spoofed.BIOS)
		if insts := enumerateVideoInstances(); len(insts) > 0 {
			gpuUUIDPlan = GPUUUIDPlanFor(planGPUUUID(spoofed), insts)
		}
	}
	// Tier 2 sections: CPUID leaves, PCI config overrides, USB serials, and
	// GPU identity (subsystem IDs + cable EDID). All pure planners; the GPU
	// section also needs the enumerated EDID registry values, which is why
	// this lives in the Windows file.
	var cpuIDPlan, pciPlan, usbPlan, gpuPlan, acpiPlan, msdmPlan, monPlan []byte
	var cpuIDRec *CpuIdSpoofRecord
	var pciRec *PciConfigSpoofRecord
	var usbRec *UsbSerialSpoofRecord
	var gpuRec *GpuIdentitySpoofRecord
	if real != nil && spoofed != nil {
		if leaves := planCPUIDSpoof(real, spoofed); len(leaves) > 0 {
			cpuIDPlan = CPUIDSpoofFor(leaves)
			cpuIDRec = &CpuIdSpoofRecord{Leaves: leaves}
		}
		if cfgs := planPCIConfigSpoof(real, spoofed); len(cfgs) > 0 {
			pciPlan = PCIConfigSpoofFor(cfgs)
			pciRec = &PciConfigSpoofRecord{Overrides: cfgs}
		}
		if usbs := planUSBSerialSpoof(real, spoofed); len(usbs) > 0 {
			usbPlan = USBSerialSpoofFor(usbs)
			usbRec = &UsbSerialSpoofRecord{Overrides: usbs}
		}
		monPlan = MonitorPlanFor(enumerateEDIDValues(), spoofed.Displays)
		if g := planGPUIdentitySpoof(real, spoofed, enumerateEDIDValues()); g != nil {
			gpuPlan = GPUIdentitySpoofFor(g)
			gpuRec = g
		}
		if spoofed.BIOS.Vendor != "" {
			oemID, oemTableID := acpiOEMFor(spoofed.BIOS.Vendor)
			acpiPlan = ACPIPlanFor(oemID, oemTableID)
		}
		msdmPlan = MsdmPlanFor(spoofed)
	}
	if values.IsZero() && len(storageEntries) == 0 && len(cpuPlan) <= 12 &&
		cpuIDPlan == nil && pciPlan == nil && usbPlan == nil && gpuPlan == nil && acpiPlan == nil && msdmPlan == nil {
		return nil, nil // nothing driver-related to spoof
	}

	// Read the table the patches will land in. With the driver loaded that is
	// the driver's mapped copy (authoritative); without it (dry-run, or a
	// host where install failed) fall back to the firmware-table API.
	var (
		table    []byte
		warnings []string
		f        *os.File
	)
	if write {
		cleanupLegacyDriver()
		// Boot-time prerequisites first: test-signing + hypervisor off so
		// the self-signed driver loads and the VMX shim can launch. Changes
		// need a reboot; the warning says so instead of hiding it.
		if pc, pw := prepareKernelLoad(preflight()); len(pc) > 0 || len(pw) > 0 {
			warnings = append(warnings, pw...)
		}
		var err error
		if ierr := installSmbiosDriver(); ierr != nil {
			warnings = append(warnings, fmt.Sprintf("kernel driver: install: %v", ierr))
		}
		f, err = openSmbiosDriver()
		if err != nil {
			// DSE may block the load until reboot; still persist the boot
			// plan and record the driver so state/verify/CI can find it.
			warnings = append(warnings, fmt.Sprintf(
				"kernel driver unavailable (%v); firmware/storage identity stays unpatched — registry spoofing still applies", err))
		} else {
			defer f.Close()
			if !values.IsZero() {
				table, err = smbiosDriverReadTable(f)
				if err != nil {
					return nil, []string{fmt.Sprintf("kernel driver: read SMBIOS table: %v", err)}
				}
			}
		}
	} else {
		warnings = append(warnings, preflightWarnings()...)
	}
	if !write && !values.IsZero() {
		var err error
		table, err = smbiosFirmwareTable()
		if err != nil {
			return nil, []string{fmt.Sprintf("smbios: read firmware table: %v", err)}
		}
	}

	var (
		plan    *smbios.Plan
		current smbios.Values
	)
	if !values.IsZero() && len(table) > 0 {
		var err error
		// What the tables carry now, so changes report real old→new diffs.
		current, err = smbios.CurrentValues(table)
		if err != nil {
			return nil, []string{fmt.Sprintf("smbios: parse table: %v", err)}
		}
		plan, err = smbios.PlanPatches(table, values)
		if err != nil {
			return nil, []string{fmt.Sprintf("smbios: plan: %v", err)}
		}
		for _, sk := range plan.Skipped {
			warnings = append(warnings, fmt.Sprintf(
				"smbios: %s not written (%s → %s: %s)", sk.Description, sk.OldValue, sk.NewValue, sk.Reason))
		}
	}
	// Effective values: what the table carries after every applicable patch
	// (a field whose slot was absent or too small keeps its original value).
	// Storing these in state keeps verify from reporting a mismatch for a
	// field the planner already warned it could not write.
	effectiveValues := values
	if plan != nil && len(table) > 0 {
		work := append([]byte(nil), table...)
		if _, aerr := smbios.ApplyPatches(work, plan.Patches); aerr == nil {
			if ev, cerr := smbios.CurrentValues(work); cerr == nil {
				effectiveValues = ev
			}
		}
	}

	// Per-field changes for anything the plan actually touches, plus the
	// storage/CPU rewrites carried in the same boot plan.
	var changes []Change
	for _, desc := range firmwareFieldsWithDiff(current, values) {
		changes = append(changes, Change{
			Target: "driver",
			Key:    desc.name,
			Type:   "SMBIOS",
			Old:    desc.old,
			New:    desc.new,
		})
	}
	for i, e := range storageEntries {
		changes = append(changes, Change{
			Target: "driver",
			Key:    fmt.Sprintf("disk[%d]", i),
			Type:   "storage",
			Old:    strings.TrimSpace(e.OldModel + " " + e.OldSerial),
			New:    strings.TrimSpace(e.NewModel + " " + e.NewSerial),
		})
	}
	if len(cpuPlan) > 12 && spoofed != nil {
		changes = append(changes, Change{
			Target: "driver",
			Key:    "cpu",
			Type:   "registry",
			Old:    "(rebuilt from CPUID each boot)",
			New:    strings.TrimSpace(spoofed.CPU.Model + " " + spoofed.CPU.Vendor),
		})
	}
	if cpuIDRec != nil {
		changes = append(changes, Change{
			Target: "driver",
			Key:    "cpuid",
			Type:   "hypervisor",
			Old:    "(real CPUID)",
			New:    fmt.Sprintf("%d leaf override(s)", len(cpuIDRec.Leaves)),
		})
	}
	if pciRec != nil {
		changes = append(changes, Change{
			Target: "driver",
			Key:    "pci-config",
			Type:   "hypervisor",
			Old:    "(real config space)",
			New:    fmt.Sprintf("%d register override(s)", len(pciRec.Overrides)),
		})
	}
	if usbRec != nil {
		changes = append(changes, Change{
			Target: "driver",
			Key:    "usb-serial",
			Type:   "filter",
			Old:    "(real string descriptors)",
			New:    fmt.Sprintf("%d serial substitution(s)", len(usbRec.Overrides)),
		})
	}
	if gpuRec != nil {
		changes = append(changes, Change{
			Target: "driver",
			Key:    "gpu-identity",
			Type:   "filter",
			Old:    "(real subsystem IDs / cable EDID)",
			New:    fmt.Sprintf("subsys %04X:%04X, %d EDID block(s)", gpuRec.SubSysVid, gpuRec.SubSysDid, len(gpuRec.EdidBlocks)),
		})
	}

	if !write {
		return changes, warnings
	}

	var smbiosBlob, storageBlob []byte
	if plan != nil {
		blob, err := smbios.SerializePlan(plan)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("smbios: serialize plan: %v", err))
			return changes, warnings
		}
		smbiosBlob = blob
	}
	if len(storageEntries) > 0 {
		storageBlob = EncodeStoragePlan(storageEntries)
	}
	plain := BuildDriverData(smbiosBlob, storageBlob, cpuPlan, cpuIDPlan, pciPlan, usbPlan, gpuPlan, acpiPlan, msdmPlan, monPlan, biosPlan, gpuUUIDPlan)
	stored := ObfuscateDriverData(plain)

	// Persist the boot plan first: an APPLY failure still leaves a plan the
	// next boot can apply.
	planPersisted := true
	if err := setDriverPlanValue(stored); err != nil {
		planPersisted = false
		warnings = append(warnings, fmt.Sprintf("kernel driver: persist boot plan: %v", err))
	}

	// Register the DiskDrive class upper filter (attaches at next boot).
	filterBackup, filterExisted, filterErr := installDiskUpperFilter()
	filterInstalled := filterErr == nil
	if filterErr != nil {
		warnings = append(warnings, fmt.Sprintf("disk filter: %v", filterErr))
	}
	// Register the same image on the USB/HID/Image/Display/Monitor/Media class
	// stacks so its USB descriptor + QUERY_ID hooks attach there as well.
	var extraFilters []ClassFilterRecord
	for _, classKey := range extraFilterClasses {
		if classKey == diskClassKey {
			continue
		}
		backup, existed, err := installUpperFilter(classKey)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("filter %s: %v", classKey, err))
			continue
		}
		extraFilters = append(extraFilters, ClassFilterRecord{
			ClassKey: classKey, Installed: true, Existed: existed, Backup: backup,
		})
	}

	patched := true
	hidden := false
	hvFallback := false
	if f == nil {
		patched = false
	} else if err := smbiosDriverApply(f, plain); err != nil {
		patched = false
		warnings = append(warnings, fmt.Sprintf("kernel driver: apply: %v", err))
	} else if herr := smbiosDriverHide(f); herr != nil {
		warnings = append(warnings, fmt.Sprintf("kernel driver: hide: %v", herr))
	} else {
		hidden = true
	}
	if patched {
		// VMX shim unavailable (Hyper-V/VBS already owns VMX, or VMX
		// disabled): CPUID leaves read native. The SCPU registry plan is
		// the fallback — the driver still rebuilds the CPU identity registry
		// subtree from it at boot, so registry-based readers see the spoof.
		if status, serr := smbiosDriverStatus(f); serr == nil && status.HvSupported == 0 {
			hvFallback = true
			warnings = append(warnings, fmt.Sprintf(
				"VMX shim unavailable (reason 0x%08X): CPUID reads the real CPU; registry CPU identity fallback only",
				status.HvReason))
		}
	}

	// PnP disk instance keys whose names embed the real serial (USBSTOR, ...)
	// move to the spoofed serial so the boot-time query-id rewrite finds the
	// same instance key instead of creating a duplicate.
	if patched && len(storageEntries) > 0 {
		enumChanges, enumWarnings := applyEnumDiskSerialRenames(storageEntries, st)
		changes = append(changes, enumChanges...)
		warnings = append(warnings, enumWarnings...)
	}
	if patched {
		scsiChanges, scsiWarnings := applyEnumSCSIRenames(st)
		changes = append(changes, scsiChanges...)
		warnings = append(warnings, scsiWarnings...)
	}

	// Record whatever happened: even a failed APPLY must be recorded so
	// restore deletes a boot plan that made it into the registry (and verify
	// can report the divergence instead of going silent).
	if planPersisted || patched || filterInstalled {
		patchCount := 0
		var skipped []smbios.Skip
		if plan != nil {
			patchCount = len(plan.Patches)
			skipped = plan.Skipped
		}
		if patched {
			maskDriverTraces()
			// Driver is loaded this boot; drop the testsigning tell so the
			// next boot (when the driver re-applies from DriverData) is clean.
			if dc, dw := dropTestSigning(); len(dc) > 0 || len(dw) > 0 {
				changes = append(changes, dc...)
				warnings = append(warnings, dw...)
			}
		}
		st.SmbiosDriver = &SmbiosDriverRecord{
			Patched:         patched,
			PatchCount:      patchCount,
			TableLen:        len(table),
			Values:          effectiveValues,
			Skipped:         skipped,
			StorageEntries:  storageEntries,
			FilterInstalled: filterInstalled,
			FilterExisted:   filterExisted,
			FilterBackup:    filterBackup,
			DriverName:      driverSvcName,
			DriverHidden:    hidden,
			HvFallback:      hvFallback,
			ExtraFilters:    extraFilters,
		}
	}
	// Tier 2 records ride the same envelope; record them independently of the
	// SMBIOS record so verify can report each surface's state.
	st.CpuIdSpoofed = cpuIDRec
	st.PciConfigSpoofed = pciRec
	st.UsbSerialSpoofed = usbRec
	st.GpuIdentitySpoofed = gpuRec
	if len(changes) == 0 {
		// Values already matched (re-apply): still report the driver activity
		// so the change list is never silently empty.
		patchCount := 0
		if plan != nil {
			patchCount = len(plan.Patches)
		}
		changes = append(changes, Change{
			Target: "driver",
			Key:    driverSvcName,
			Type:   "SMBIOS",
			New:    fmt.Sprintf("%d patches (identity already current)", patchCount),
		})
	}
	return changes, warnings
}

// firmwareField describes one identity field that differs between the current
// tables and the spoofed values.
type firmwareField struct {
	name     string
	old, new string
}

// smbiosFieldPairs flattens two Values into (name, cur, tgt) triples. Every
// spoofable field appears, including per-module Type 17 fields; cur and tgt
// are strings so numeric fields compare uniformly. The per-module list is
// bounded by tgt (the values a plan asked to write); missing cur modules read
// as empty.
func smbiosFieldPairs(cur, tgt smbios.Values) []struct{ name, cur, tgt string } {
	str := func(n int) string {
		if n == 0 {
			return ""
		}
		return fmt.Sprint(n)
	}
	fs := func(v float64) string {
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("%.1f", v)
	}
	p := []struct{ name, cur, tgt string }{
		{"Type1 Manufacturer", cur.SystemManufacturer, tgt.SystemManufacturer},
		{"Type1 Product", cur.SystemProduct, tgt.SystemProduct},
		{"Type1 Version", cur.SystemVersion, tgt.SystemVersion},
		{"Type1 Serial", cur.SystemSerial, tgt.SystemSerial},
		{"Type1 UUID", cur.SystemUUID, tgt.SystemUUID},
		{"Type1 SKU", cur.SystemSKU, tgt.SystemSKU},
		{"Type1 Family", cur.SystemFamily, tgt.SystemFamily},
		{"Type2 Manufacturer", cur.BoardManufacturer, tgt.BoardManufacturer},
		{"Type2 Product", cur.BoardProduct, tgt.BoardProduct},
		{"Type2 Version", cur.BoardVersion, tgt.BoardVersion},
		{"Type2 Serial", cur.BoardSerial, tgt.BoardSerial},
		{"Type2 AssetTag", cur.BoardAssetTag, tgt.BoardAssetTag},
		{"Type0 Vendor", cur.BIOSVendor, tgt.BIOSVendor},
		{"Type0 Version", cur.BIOSVersion, tgt.BIOSVersion},
		{"Type0 ReleaseDate", cur.BIOSReleaseDate, tgt.BIOSReleaseDate},
		{"Type3 Manufacturer", cur.ChassisManufacturer, tgt.ChassisManufacturer},
		{"Type3 Version", cur.ChassisVersion, tgt.ChassisVersion},
		{"Type3 Serial", cur.ChassisSerial, tgt.ChassisSerial},
		{"Type3 AssetTag", cur.ChassisAssetTag, tgt.ChassisAssetTag},
		{"Type3 ChassisType", str(cur.ChassisType), str(tgt.ChassisType)},
		{"Type4 Manufacturer", cur.ProcessorManufacturer, tgt.ProcessorManufacturer},
		{"Type4 Version", cur.ProcessorVersion, tgt.ProcessorVersion},
		{"Type4 Serial", cur.ProcessorSerial, tgt.ProcessorSerial},
		{"Type4 AssetTag", cur.ProcessorAssetTag, tgt.ProcessorAssetTag},
		{"Type4 PartNumber", cur.ProcessorPartNumber, tgt.ProcessorPartNumber},
		{"Type4 ProcessorID", cur.ProcessorID, tgt.ProcessorID},
		{"Type4 Family", str(cur.ProcessorFamily), str(tgt.ProcessorFamily)},
		{"Type4 Voltage", fs(cur.ProcessorVoltage), fs(tgt.ProcessorVoltage)},
		{"Type4 MaxSpeed", str(cur.ProcessorMaxSpeedMHz), str(tgt.ProcessorMaxSpeedMHz)},
		{"Type4 CurrentSpeed", str(cur.ProcessorSpeedMHz), str(tgt.ProcessorSpeedMHz)},
		{"Type4 CoreCount", str(cur.ProcessorCoreCount), str(tgt.ProcessorCoreCount)},
		{"Type4 ThreadCount", str(cur.ProcessorThreadCount), str(tgt.ProcessorThreadCount)},
		{"Type7 L1CacheKB", str(cur.CacheL1KB), str(tgt.CacheL1KB)},
		{"Type7 L2CacheKB", str(cur.CacheL2KB), str(tgt.CacheL2KB)},
		{"Type7 L3CacheKB", str(cur.CacheL3KB), str(tgt.CacheL3KB)},
		{"Type43 VendorID", cur.TPMVendorID, tgt.TPMVendorID},
		{"Type43 SpecMajor", str(cur.TPMSpecMajor), str(tgt.TPMSpecMajor)},
		{"Type43 SpecMinor", str(cur.TPMSpecMinor), str(tgt.TPMSpecMinor)},
		{"Type43 Firmware", cur.TPMFirmwareVersion, tgt.TPMFirmwareVersion},
		{"Type43 Description", cur.TPMDescription, tgt.TPMDescription},
	}
	for i, m := range tgt.MemoryDevices {
		var c smbios.MemoryDevice
		if i < len(cur.MemoryDevices) {
			c = cur.MemoryDevices[i]
		}
		prefix := fmt.Sprintf("Type17[%d] ", i)
		p = append(p,
			struct{ name, cur, tgt string }{prefix + "Manufacturer", c.Manufacturer, m.Manufacturer},
			struct{ name, cur, tgt string }{prefix + "Serial", c.Serial, m.Serial},
			struct{ name, cur, tgt string }{prefix + "AssetTag", c.AssetTag, m.AssetTag},
			struct{ name, cur, tgt string }{prefix + "PartNumber", c.PartNumber, m.PartNumber},
			struct{ name, cur, tgt string }{prefix + "SizeMB", str(c.SizeMB), str(m.SizeMB)},
			struct{ name, cur, tgt string }{prefix + "Speed", str(c.SpeedMHz), str(m.SpeedMHz)},
			struct{ name, cur, tgt string }{prefix + "ConfiguredSpeed", str(c.ConfiguredMHz), str(m.ConfiguredMHz)},
			struct{ name, cur, tgt string }{prefix + "ConfiguredVoltage", str(c.ConfiguredVoltageMilliV), str(m.ConfiguredVoltageMilliV)},
		)
	}
	return p
}

// firmwareFieldsWithDiff lists the identity fields whose target value differs
// from what the tables currently carry (empty target values are not changes).
func firmwareFieldsWithDiff(current, target smbios.Values) []firmwareField {
	var out []firmwareField
	for _, p := range smbiosFieldPairs(current, target) {
		if p.tgt != "" && p.tgt != p.cur {
			out = append(out, firmwareField{name: p.name, old: p.cur, new: p.tgt})
		}
	}
	return out
}

// verifySmbiosDriver reads the live tables back through the driver and checks
// every spoofed firmware field, plus the boot-plan persistence. Called from
// windowsBackend.Verify when st.SmbiosDriver is set.
func verifySmbiosDriver(st *State) ([]VerifyItem, []string) {
	var items []VerifyItem
	var warnings []string
	if st.SmbiosDriver != nil {
		setDriverName(st.SmbiosDriver.DriverName)
	}
	rec := st.SmbiosDriver
	if rec == nil {
		return items, warnings
	}
	add := func(check, status, expected, actual, detail string) {
		items = append(items, VerifyItem{Check: check, Status: status, Expected: expected, Actual: actual, Detail: detail})
	}
	hasTier2 := st.CpuIdSpoofed != nil || st.PciConfigSpoofed != nil ||
		st.UsbSerialSpoofed != nil || st.GpuIdentitySpoofed != nil
	hasSmbios := !rec.Values.IsZero()

	// Boot-plan persistence is checked on every path: the driver re-applies
	// DriverData at every boot, so a missing value means the next boot will
	// come up unpatched no matter what the live tables say.
	items = append(items, verifyDriverPlan(st))

	if !rec.Patched && (hasSmbios || hasTier2) {
		add("driver smbios", "skipped", "tables patched", "live apply failed",
			"the driver installed but the APPLY IOCTL was rejected; re-apply to patch the live tables")
		return items, warnings
	}
	if !hasSmbios && !hasTier2 {
		return items, warnings
	}

	f, err := openSmbiosDriver()
	if err != nil {
		add("driver smbios", "missing", "driver loaded and patched", "driver not loaded",
			"the msfirmware service is not running; re-apply or start it")
		return items, warnings
	}
	defer f.Close()

	status, err := smbiosDriverStatus(f)
	if err != nil {
		add("driver smbios", "missing", "driver status", "unavailable", err.Error())
		return items, warnings
	}
	if hasSmbios {
		if status.Patched == 0 {
			add("driver smbios", "mismatch", "patched", "unpatched",
				fmt.Sprintf("driver reports no patches (%s); the boot plan may have been rejected", status))
		} else {
			add("driver smbios", "ok", "patched", status.String(), "")
		}
	}
	verifyTier2Driver(f, st, status, add)
	items = append(items, verifyDXGI(st)...)
	if !hasSmbios {
		return items, warnings
	}

	// Field-level read-back: parse the live table and compare every spoofed
	// value. This is the check that proves the tables — not just the registry —
	// carry the spoof.
	table, err := smbiosDriverReadTable(f)
	if err != nil {
		add("driver smbios table", "missing", fmt.Sprintf("%d bytes", rec.TableLen), "unavailable", err.Error())
		return items, warnings
	}
	if rec.TableLen > 0 && len(table) != rec.TableLen {
		warnings = append(warnings, fmt.Sprintf(
			"smbios: table length changed since apply (%d → %d bytes); firmware may have been updated", rec.TableLen, len(table)))
	}
	current, err := smbios.CurrentValues(table)
	if err != nil {
		add("driver smbios table", "mismatch", "parseable table", err.Error(), "")
		return items, warnings
	}
	for _, d := range smbiosFieldDiffs(rec.Values, current) {
		add("smbios "+d.name, "mismatch", d.want, d.got, "")
	}
	// One aggregate ok item when fields matched, so the verify output shows
	// the table surface was actually exercised.
	nonEmpty := 0
	for _, p := range smbiosFieldPairs(current, rec.Values) {
		if p.tgt != "" {
			nonEmpty++
		}
	}
	if diffs := len(smbiosFieldDiffs(rec.Values, current)); nonEmpty-diffs > 0 {
		add("smbios fields", "ok", fmt.Sprintf("%d fields", nonEmpty),
			fmt.Sprintf("%d match, %d differ", nonEmpty-diffs, diffs), "")
	}
	return items, warnings
}

// verifyTier2Driver checks the v3 surfaces carried in the same boot plan:
// CPUID leaf overrides (executed in userland so the VMX shim's effect is
// observed), PCI config overrides (read back through the 0x804 IOCTL), USB
// serial and GPU identity plan counts. Status-only mismatches are reported as
// mismatches; an unavailable VMX/PCI surface reports skipped with the reason.
func verifyTier2Driver(f *os.File, st *State, status *smbiosDrvStatus, add func(check, st, expected, actual, detail string)) {
	// Runtime trap proof from the STATUS IOCTL (not source invariants):
	// a launched shim reports msr/cr/rdtsc/ept traps live.
	if status.HvVmlaunched != 0 {
		add("driver traps", "ok", "msr/cr/rdtsc/ept traps active",
			fmt.Sprintf("msr=%v cr=%v rdtsc=%v ept=%v degrades=%d",
				status.HvMsrTrapped != 0, status.HvCrTrapped != 0, status.HvRdtscTrapped != 0,
				status.HvEptEnabled != 0, status.HvEptDegrades), status.String())
	}
	if st.CpuIdSpoofed != nil {
		leaves := st.CpuIdSpoofed.Leaves
		switch {
		case status.HvSupported == 0:
			add("driver cpuid", "skipped", fmt.Sprintf("%d leaf overrides", len(leaves)),
				"VMX shim unavailable", fmt.Sprintf("reason 0x%08X (hypervisor present or VMX disabled); CPUID reports the real CPU", status.HvReason))
		case status.HvVmlaunched == 0:
			add("driver cpuid", "mismatch", "VMX guest launched", "not launched",
				fmt.Sprintf("reason 0x%08X", status.HvReason))
		case int(status.HvCpuIdCount) != len(leaves):
			add("driver cpuid", "mismatch", fmt.Sprintf("%d leaves", len(leaves)),
				fmt.Sprintf("%d leaves", status.HvCpuIdCount), "active driver plan differs from state")
		case cpuidSupported():
			var bad []string
			for _, l := range leaves {
				eax, ebx, ecx, edx := cpuidLeaf(l.Leaf, l.Subleaf)
				if l.Leaf == 0x7 && l.Subleaf != 0 {
					// subleaf must be supplied for topology leaves
				}
				if (l.RegMask&cpuIdRegEax != 0 && eax != l.Eax) ||
					(l.RegMask&cpuIdRegEbx != 0 && ebx != l.Ebx) ||
					(l.RegMask&cpuIdRegEcx != 0 && ecx != l.Ecx) ||
					(l.RegMask&cpuIdRegEdx != 0 && edx != l.Edx) {
					bad = append(bad, fmt.Sprintf("leaf %#x/%#x", l.Leaf, l.Subleaf))
				}
			}
			if len(bad) > 0 {
				add("driver cpuid", "mismatch", fmt.Sprintf("%d leaf values", len(leaves)),
					fmt.Sprintf("%d differ", len(bad)), strings.Join(bad, ", "))
			} else {
				add("driver cpuid", "ok", fmt.Sprintf("%d leaf overrides", len(leaves)),
					fmt.Sprintf("VMX guest active, %d/%d match", len(leaves), len(leaves)), status.String())
			}
		default:
			add("driver cpuid", "ok", fmt.Sprintf("%d leaf overrides", len(leaves)),
				"VMX guest active", status.String())
		}
	}
	if st.PciConfigSpoofed != nil {
		ovs := st.PciConfigSpoofed.Overrides
		if int(status.HvPciCount) != len(ovs) {
			add("driver pci-config", "mismatch", fmt.Sprintf("%d config overrides", len(ovs)),
				fmt.Sprintf("%d active", status.HvPciCount), "active driver plan differs from state")
		} else {
			var bad []string
			for _, o := range ovs {
				got, err := smbiosDriverPciRead(f, o.Addr)
				if err != nil {
					bad = append(bad, fmt.Sprintf("%#x read: %v", o.Addr, err))
					continue
				}
				if got&o.Mask != o.Value&o.Mask {
					bad = append(bad, fmt.Sprintf("%#x: %#x want %#x", o.Addr, got&o.Mask, o.Value&o.Mask))
				}
			}
			if len(bad) > 0 {
				add("driver pci-config", "mismatch",
					fmt.Sprintf("%d register overrides", len(ovs)),
					fmt.Sprintf("%d differ", len(bad)), strings.Join(bad, "; "))
			} else {
				add("driver pci-config", "ok", fmt.Sprintf("%d register overrides", len(ovs)),
					fmt.Sprintf("%d/%d match", len(ovs), len(ovs)), "")
			}
		}
	}
	if st.UsbSerialSpoofed != nil {
		want := len(st.UsbSerialSpoofed.Overrides)
		item := VerifyItem{Check: "driver usb-serial", Expected: fmt.Sprintf("%d substitutions", want)}
		if int(status.UsbCount) == want {
			item.Status = "ok"
			item.Actual = fmt.Sprintf("%d active", status.UsbCount)
		} else {
			item.Status = "mismatch"
			item.Actual = fmt.Sprintf("%d active", status.UsbCount)
			item.Detail = "active driver plan differs from state"
		}
		add(item.Check, item.Status, item.Expected, item.Actual, item.Detail)
	}
	if st.GpuIdentitySpoofed != nil {
		want := secGpuBlocks(st.GpuIdentitySpoofed)
		item := VerifyItem{Check: "driver gpu-identity", Expected: fmt.Sprintf("%d gpu entries", want)}
		if int(status.GpuCount) == want {
			item.Status = "ok"
			item.Actual = fmt.Sprintf("%d active", status.GpuCount)
		} else {
			item.Status = "mismatch"
			item.Actual = fmt.Sprintf("%d active", status.GpuCount)
			item.Detail = "active driver plan differs from state"
		}
		add(item.Check, item.Status, item.Expected, item.Actual, item.Detail)
	}
}

// verifyDriverPlan checks the persisted unified boot plan in the service key
// against what was recorded at apply time. The plan is what makes the spoof
// survive reboots (the driver re-applies it during kernel init), so it is
// verified on every path, including records whose live APPLY failed.
func verifyDriverPlan(st *State) VerifyItem {
	rec := st.SmbiosDriver
	check := "registry " + driverSvcKey + "\\" + driverPlanVal
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, driverSvcKey, registry.QUERY_VALUE)
	if err != nil {
		return VerifyItem{
			Check: "registry " + driverSvcKey, Status: "missing",
			Expected: "service key present", Actual: "absent", Detail: err.Error(),
		}
	}
	defer k.Close()
	blob, _, err := k.GetBinaryValue(driverPlanVal)
	if err != nil {
		return VerifyItem{
			Check: check, Status: "missing",
			Expected: "boot plan present", Actual: "absent",
			Detail: "the next boot will not re-apply the spoof",
		}
	}
	plain := ObfuscateDriverData(blob)
	secs, perr := ParseDriverData(plain)
	if perr != nil {
		return VerifyItem{Check: check, Status: "mismatch", Expected: "valid SPD2 boot plan", Actual: perr.Error()}
	}
	patchCount := 0
	if len(secs.Smbios) > 0 {
		p, err := smbios.ParsePlan(secs.Smbios)
		if err != nil {
			return VerifyItem{Check: check, Status: "mismatch", Expected: "valid SMBIOS plan", Actual: err.Error()}
		}
		patchCount = len(p.Patches)
	}
	if patchCount != rec.PatchCount {
		return VerifyItem{
			Check: check, Status: "mismatch",
			Expected: fmt.Sprintf("%d SMBIOS patches", rec.PatchCount),
			Actual:   fmt.Sprintf("%d SMBIOS patches", patchCount),
		}
	}
	diskCount := 0
	if len(secs.Storage) > 0 {
		entries, err := DecodeStoragePlan(secs.Storage)
		if err != nil {
			return VerifyItem{Check: check, Status: "mismatch", Expected: "valid storage plan", Actual: err.Error()}
		}
		diskCount = len(entries)
		if diskCount != len(rec.StorageEntries) {
			return VerifyItem{
				Check: check, Status: "mismatch",
				Expected: fmt.Sprintf("%d storage entries", len(rec.StorageEntries)),
				Actual:   fmt.Sprintf("%d storage entries", diskCount),
			}
		}
	}
	if len(rec.StorageEntries) > 0 && diskCount == 0 {
		return VerifyItem{
			Check: check, Status: "mismatch",
			Expected: fmt.Sprintf("%d storage entries", len(rec.StorageEntries)),
			Actual:   "none in boot plan",
		}
	}
	cpuOK := true
	if len(secs.CPU) > 0 {
		if entries, err := ParseCPUPlan(secs.CPU); err != nil {
			cpuOK = false
		} else if len(entries) == 0 && st.Report != nil && strings.TrimSpace(st.Report.CPU.Model) != "" {
			cpuOK = false
		}
	} else if st.Report != nil && strings.TrimSpace(st.Report.CPU.Model) != "" {
		cpuOK = false
	}
	if !cpuOK {
		return VerifyItem{
			Check: check, Status: "mismatch",
			Expected: "CPU registry section present",
			Actual:   fmt.Sprintf("cpu section bytes=%d", len(secs.CPU)),
		}
	}
	// Tier 2 sections: every recorded plan must be present in the persisted
	// envelope with the same entry count (the driver re-applies all of them at
	// boot, so a missing section means that surface reverts on reboot).
	tier2 := []struct {
		name     string
		section  []byte
		recorded bool
		want     int
		zero     string
	}{
		{"cpuid", secs.CPUID, st.CpuIdSpoofed != nil, len(secLeaves(st.CpuIdSpoofed)), "leaves"},
		{"pci-config", secs.PCI, st.PciConfigSpoofed != nil, len(secOverrides(st.PciConfigSpoofed)), "overrides"},
		{"usb-serial", secs.USB, st.UsbSerialSpoofed != nil, len(secUsb(st.UsbSerialSpoofed)), "substitutions"},
		{"gpu-identity", secs.GPU, st.GpuIdentitySpoofed != nil, secGpuBlocks(st.GpuIdentitySpoofed), "gpu entries"},
	}
	for _, t := range tier2 {
		if !t.recorded {
			continue // nothing recorded: the section is expected to be absent
		}
		got := -1
		if len(t.section) > 0 {
			switch t.name {
			case "cpuid":
				if leaves, err := ParseCPUIDSpoof(t.section); err == nil {
					got = len(leaves)
				}
			case "pci-config":
				if ov, err := ParsePCIConfigSpoof(t.section); err == nil {
					got = len(ov)
				}
			case "usb-serial":
				if ov, err := ParseUSBSpoof(t.section); err == nil {
					got = len(ov)
				}
			case "gpu-identity":
				if g, err := ParseGPUSpoof(t.section); err == nil {
					got = secGpuCount(g)
				}
			}
		}
		if got != t.want {
			return VerifyItem{
				Check: check, Status: "mismatch",
				Expected: fmt.Sprintf("%d %s", t.want, t.zero),
				Actual:   fmt.Sprintf("%s section: %s", t.name, secCountText(got)),
			}
		}
	}
	return VerifyItem{
		Check: check, Status: "ok",
		Expected: fmt.Sprintf("%d SMBIOS patches", rec.PatchCount),
		Actual: fmt.Sprintf("%d SMBIOS patches, %d storage entries, cpu=%v, cpuid=%d, pci=%d, usb=%d, gpu=%d",
			patchCount, diskCount, len(secs.CPU) > 0,
			len(secLeaves(st.CpuIdSpoofed)), len(secOverrides(st.PciConfigSpoofed)),
			len(secUsb(st.UsbSerialSpoofed)), secGpuBlocks(st.GpuIdentitySpoofed)),
	}
}

// secLeaves/secOverrides/secUsb count the entries of each Tier 2 state record
// (nil records count as zero).
func secLeaves(r *CpuIdSpoofRecord) []CpuIdLeafOverride {
	if r == nil {
		return nil
	}
	return r.Leaves
}

func secOverrides(r *PciConfigSpoofRecord) []PciCfgOverride {
	if r == nil {
		return nil
	}
	return r.Overrides
}

func secUsb(r *UsbSerialSpoofRecord) []UsbSerialOverride {
	if r == nil {
		return nil
	}
	return r.Overrides
}

// secGpuBlocks counts the entries a GPU record contributes to the boot plan:
// one per EDID block, plus one when the subsystem IDs are patched.
func secGpuBlocks(r *GpuIdentitySpoofRecord) int {
	if r == nil {
		return 0
	}
	n := len(r.EdidBlocks)
	if r.SubSysVid != 0 || r.SubSysDid != 0 {
		n++
	}
	return n
}

// secGpuCount mirrors secGpuBlocks for a parsed SGPU section.
func secGpuCount(g *GpuIdentitySpoofRecord) int {
	return secGpuBlocks(g)
}

func secCountText(got int) string {
	if got < 0 {
		return "absent"
	}
	return fmt.Sprintf("%d entries", got)
}

// smbiosFieldDiff is one field where the spoofed value and the live table disagree.
type smbiosFieldDiff struct {
	name string
	want string
	got  string
}

// smbiosFieldDiffs compares a recorded spoofed-values set against the values
// the live tables currently carry.
func smbiosFieldDiffs(want, got smbios.Values) []smbiosFieldDiff {
	var out []smbiosFieldDiff
	for _, p := range smbiosFieldPairs(got, want) {
		if p.tgt != "" && p.tgt != p.cur {
			out = append(out, smbiosFieldDiff{name: p.name, want: p.tgt, got: p.cur})
		}
	}
	return out
}

// restoreSmbiosDriver reverts the kernel-driver spoof: RESTORE the live tables,
// delete the boot plan, and (when uninstall) remove the driver entirely so a
// restored system carries no driver artifact. Called from windowsBackend.Restore
// when st.SmbiosDriver is set.
func restoreSmbiosDriver(st *State, uninstall bool) ([]Change, []string) {
	var changes []Change
	var warnings []string
	// Always sweep the previous release's mssmbios service/file/cert if it
	// is still around, even when this state file predates the new driver.
	cleanupLegacyDriver()
	if st.SmbiosDriver != nil {
		setDriverName(st.SmbiosDriver.DriverName)
	}
	rec := st.SmbiosDriver
	if rec == nil {
		return changes, warnings
	}

	// Revert the live tables only when the driver actually holds patches. A
	// record with Patched=false means APPLY failed at apply time (the boot
	// plan may still be persisted); the tables were never touched, so there
	// is nothing to revert and no "driver not loaded" noise to emit.
	if rec.Patched {
		if f, err := openSmbiosDriver(); err == nil {
			if err := smbiosDriverRestore(f); err != nil {
				warnings = append(warnings, fmt.Sprintf("smbios: restore table: %v", err))
			} else {
				changes = append(changes, Change{
					Target: "driver",
					Key:    driverSvcName,
					Type:   "SMBIOS",
					New:    fmt.Sprintf("reverted %d patches", rec.PatchCount),
				})
			}
			f.Close()
		} else {
			warnings = append(warnings, fmt.Sprintf("smbios: driver not loaded (%v); tables untouched", err))
		}
	}

	// The boot plan is deleted regardless: it may have been persisted even
	// when the live APPLY failed, and a stale plan would re-apply on the
	// next boot of an uninstalled driver.
	deleteDriverPlanValue()

	// Put the DiskDrive class UpperFilters list back exactly as it was.
	if rec.FilterInstalled {
		if err := restoreDiskUpperFilter(rec); err != nil {
			warnings = append(warnings, fmt.Sprintf("disk filter: restore UpperFilters: %v", err))
		} else {
			changes = append(changes, Change{
				Target: "driver",
				Key:    diskClassKey + `\UpperFilters`,
				Type:   "filter",
				New:    "(restored)",
			})
		}
	}
	for _, ef := range rec.ExtraFilters {
		if !ef.Installed {
			continue
		}
		if err := restoreUpperFilter(ef.ClassKey, ef.Backup, ef.Existed); err != nil {
			warnings = append(warnings, fmt.Sprintf("filter %s: restore UpperFilters: %v", ef.ClassKey, err))
		} else {
			changes = append(changes, Change{
				Target: "driver",
				Key:    ef.ClassKey + `\UpperFilters`,
				Type:   "filter",
				New:    "(restored)",
			})
		}
	}

	if uninstall {
		classKeys := []string{diskClassKey}
		for _, ef := range rec.ExtraFilters {
			classKeys = append(classKeys, ef.ClassKey)
		}
		if err := uninstallDriverService(classKeys); err != nil {
			warnings = append(warnings, fmt.Sprintf("driver: uninstall service: %v", err))
		} else {
			changes = append(changes, Change{
				Target: "driver",
				Key:    driverSvcName,
				Type:   "service",
				New:    "(uninstalled)",
			})
		}
		removeCertsBySubject(driverCertSubject)
	}
	return changes, warnings
}
