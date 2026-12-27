//go:build windows

// Command drvtest exercises the Spoofer kernel-driver pipeline end-to-end on
// real Windows: it installs a .sys as a demand-start service through the SCM,
// starts it, drives its IOCTLs through the device symbolic link, then stops,
// unloads and removes it again. Every stage must pass for exit code 0.
//
// This is the CI proof that the zig+clang WDK-less toolchain (driver/*.c +
// cmd/fiximport) produces a driver a real Windows loader accepts — the same
// stages the production SMBIOS driver will go through.
//
// Usage:
//
//	drvtest.exe -sys C:\path\to\spoofdrv-test.sys [-service SpooferDrvTest]
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IOCTL codes must match driver/spoofdrv_test.c:
// CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, fn, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
const (
	ioctlPing = (0x22 << 16) | (0x800 << 2)
	ioctlEcho = (0x22 << 16) | (0x801 << 2)
	ioctlInfo = (0x22 << 16) | (0x802 << 2)
	ioctlDump = (0x22 << 16) | (0x803 << 2)

	pingMagic = 0x50544947
	infoMagic = 0x494e464f
	dumpMagic = 0x504d5544 // "DUMP" case matched: dispatch + code + layout all fine
	dfltMagic = 0x4445464c // "DFLT" case: dispatch reached but switch fell through
)

// Mirror of the C structs in spoofdrv_test.c. All fields are 4-byte aligned
// with no trailing padding, so Go's layout matches C's exactly; the size
// checks in checkLayout() enforce that at runtime.
type pingBuf struct {
	Magic   uint32
	Counter uint32
}

type echoBuf struct {
	Length uint32
	Data   [64]byte
}

type infoBuf struct {
	Magic      uint32
	Version    uint32
	IOCTLCount uint32
	Name       [16]byte
}

// dumpBuf mirrors SPOOF_TEST_DUMP. Field offsets must match the C struct
// exactly (six ULONGs, then 8-byte-aligned pointers, then trailing ULONGs,
// then more pointers, then the two 80-byte raw-ISL captures). Total 264 bytes.
type dumpBuf struct {
	Magic         uint32
	ResolvedCode  uint32
	InLen         uint32
	OutLen        uint32
	MajorFn       uint32
	IrpType       uint32
	IslPtr        uint64
	MfDevCtrl     uint64
	IrpBase       uint64
	IrpSize       uint32
	IrpStackCount uint32
	IrpCurrentLoc uint32
	IrpFlags      uint32
	CslField      uint64
	ExpectedIsl   uint64
	IoStatus      uint32
	_padStatus    uint32
	IoInfo        uint64
	SysBuf        uint64
	RawIsl        [80]byte
	RawExpected   [80]byte
}

func main() {
	sysPath := flag.String("sys", "", "path to the .sys file to install and test")
	service := flag.String("service", "SpooferDrvTest", "SCM service name")
	flag.Parse()

	if *sysPath == "" {
		fmt.Fprintln(os.Stderr, "drvtest: -sys is required")
		os.Exit(2)
	}
	abs, err := filepath.Abs(*sysPath)
	if err != nil {
		fatalf("resolve -sys: %v", err)
	}
	if err := checkLayout(); err != nil {
		fatalf("%v", err)
	}
	if err := run(abs, *service); err != nil {
		fatalf("%v", err)
	}
	fmt.Println("drvtest: ALL STAGES PASSED")
}

// checkLayout verifies the Go struct mirrors of the C IOCTL buffers have the
// exact sizes the driver expects.
func checkLayout() error {
	if sz := unsafe.Sizeof(pingBuf{}); sz != 8 {
		return fmt.Errorf("pingBuf size = %d, want 8", sz)
	}
	if sz := unsafe.Sizeof(echoBuf{}); sz != 68 {
		return fmt.Errorf("echoBuf size = %d, want 68", sz)
	}
	if sz := unsafe.Sizeof(infoBuf{}); sz != 28 {
		return fmt.Errorf("infoBuf size = %d, want 28", sz)
	}
	if sz := unsafe.Sizeof(dumpBuf{}); sz != 264 {
		return fmt.Errorf("dumpBuf size = %d, want 264", sz)
	}
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "drvtest: "+format+"\n", args...)
	os.Exit(1)
}

func run(sysAbs, service string) error {
	// Stage 1: stage the driver where a real install would put it. If the
	// drivers dir is not writable (non-admin), fall back to the given path —
	// the SCM accepts absolute drive-letter ImagePaths either way.
	imagePath := sysAbs
	dst := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", service+".sys")
	if data, err := os.ReadFile(sysAbs); err == nil {
		if err := os.WriteFile(dst, data, 0o644); err == nil {
			imagePath = dst
			fmt.Printf("stage 1: staged %s -> %s\n", sysAbs, dst)
		} else {
			fmt.Printf("stage 1: cannot stage into %s (%v); using %s\n", dst, err, sysAbs)
		}
	} else {
		return fmt.Errorf("stage 1: read %s: %w", sysAbs, err)
	}

	// Stage 2: install the service.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ALL_ACCESS)
	if err != nil {
		return fmt.Errorf("stage 2: OpenSCManager: %w", err)
	}
	defer windows.CloseServiceHandle(scm)

	svc, err := windows.CreateService(
		scm,
		windows.StringToUTF16Ptr(service),
		windows.StringToUTF16Ptr(service+" (drvtest)"),
		windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_KERNEL_DRIVER,
		windows.SERVICE_DEMAND_START,
		windows.SERVICE_ERROR_NORMAL,
		windows.StringToUTF16Ptr(imagePath),
		nil, nil, nil, nil, nil)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == windows.ERROR_SERVICE_EXISTS {
			return fmt.Errorf("stage 2: CreateService(%s): service already exists — remove it first (sc delete %s)", service, service)
		}
		return fmt.Errorf("stage 2: CreateService(%s): %w", service, err)
	}
	fmt.Printf("stage 2: service %s created (kernel, demand-start)\n", service)

	// cleanup removes the service and staged file no matter how run() exits.
	cleaned := false
	cleanup := func() {
		if cleaned {
			return
		}
		cleaned = true
		windows.ControlService(svc, windows.SERVICE_CONTROL_STOP, nil)
		windows.CloseServiceHandle(svc)
		windows.DeleteService(svc)
		if imagePath == dst {
			os.Remove(dst)
		}
	}
	defer cleanup()

	// Stage 3: start the driver (runs DriverEntry) and wait for RUNNING.
	if err := windows.StartService(svc, 0, nil); err != nil {
		return fmt.Errorf("stage 3: StartService: %w (DriverEntry failed or image rejected)", err)
	}
	if err := waitServiceState(svc, windows.SERVICE_RUNNING, 15*time.Second); err != nil {
		return fmt.Errorf("stage 3: %w", err)
	}
	fmt.Println("stage 3: driver RUNNING (DriverEntry succeeded)")

	// Stage 4: open the device symbolic link the driver created.
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(`\\.\SpooferTest`),
		windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("stage 4: open \\\\.\\SpooferTest: %w", err)
	}
	defer windows.CloseHandle(h)
	fmt.Println("stage 4: device \\\\.\\SpooferTest opened")

	// Stage 4b: DUMP — runtime ground truth for the IRP/ISL layout. The request
	// carries a 264-byte output buffer; the driver's default case answers
	// SUCCESS (not an error) when it falls through, because the I/O manager only
	// copies the system buffer back to user mode on a non-error status. Three
	// outcomes, each pointing at a different fault:
	//   - magic "DUMP": dispatch reached, code matched, layout self-consistent.
	//   - magic "DFLT": dispatch reached but the switch fell through — the code
	//     the driver read (ResolvedCode/RawIsl below) differs from what we sent.
	//   - error:        dispatch never reached (wrong MajorFunction slot, or
	//     IopInvalidDeviceRequest answered the IRP before our driver).
	//
	// The decisive check after the KIRQL/ISL-union layout fix: IslPtr must equal
	// ExpectedIsl (IrpBase + 0xD0), delta must be 0xD0, and RawIsl must equal
	// RawExpected. If IslPtr==ExpectedIsl but RawIsl!=RawExpected, the slot was
	// never filled; if IslPtr!=ExpectedIsl, CurrentStackLocation points elsewhere.
	{
		var db dumpBuf
		var dret uint32
		err := ioctl(h, ioctlDump, 0, nil, unsafe.Sizeof(db), unsafe.Pointer(&db), &dret)
		if err != nil {
			fmt.Printf("stage 4b: DUMP failed: %v\n", err)
			fmt.Println("stage 4b:   => dispatch NEVER reached (MajorFunction slot or I/O-manager path)")
		} else {
			delta := int64(db.IslPtr) - int64(db.IrpBase)
			fmt.Printf("stage 4b: magic=0x%08X resolvedCode=0x%08X (want 0x%08X) inLen=%d outLen=%d majorFn=0x%04X irpType=%d\n",
				db.Magic, db.ResolvedCode, ioctlDump, db.InLen, db.OutLen, db.MajorFn, db.IrpType)
			fmt.Printf("stage 4b:   islPtr=0x%016X irpBase=0x%016X delta=%d (want 208=0xD0) mfDevCtrl=0x%016X\n",
				db.IslPtr, db.IrpBase, delta, db.MfDevCtrl)
			fmt.Printf("stage 4b:   irpSize=0x%X (want 0x118) stackCount=%d currentLocation=%d irpFlags=0x%X bytesReturned=%d\n",
				db.IrpSize, db.IrpStackCount, db.IrpCurrentLoc, db.IrpFlags, dret)
			fmt.Printf("stage 4b:   cslField=0x%016X expectedIsl=0x%016X islPtr==expectedIsl:%v sysBuf=0x%016X ioStatus=0x%08X ioInfo=%d\n",
				db.CslField, db.ExpectedIsl, db.IslPtr == db.ExpectedIsl, db.SysBuf, db.IoStatus, db.IoInfo)
			switch db.Magic {
			case dumpMagic:
				if db.ResolvedCode != ioctlDump {
					fmt.Printf("stage 4b:   WARNING matched DUMP but resolvedCode=0x%08X\n", db.ResolvedCode)
				}
			case dfltMagic:
				fmt.Println("stage 4b:   => dispatch reached; IoControlCode arrived corrupted (ISL not filled as expected)")
			default:
				fmt.Printf("stage 4b:   WARNING unexpected magic 0x%08X (want DUMP=0x%08X or DFLT=0x%08X)\n",
					db.Magic, dumpMagic, dfltMagic)
			}
		}
		fmt.Printf("stage 4b:   rawIsl    [0x00..0x2F]=%x\n", db.RawIsl[0:0x30])
		fmt.Printf("stage 4b:   rawIsl    [0x30..0x47]=%x\n", db.RawIsl[0x30:0x48])
		fmt.Printf("stage 4b:   rawExpect [0x00..0x2F]=%x\n", db.RawExpected[0:0x30])
		fmt.Printf("stage 4b:   rawExpect [0x30..0x47]=%x\n", db.RawExpected[0x30:0x48])
	}

	// Stage 5: PING — magic round-trip + monotonic counter, twice.
	for want := uint32(1); want <= 2; want++ {
		in := pingBuf{Magic: pingMagic}
		var out pingBuf
		var ret uint32
		if err := ioctl(h, ioctlPing, unsafe.Sizeof(in), unsafe.Pointer(&in),
			unsafe.Sizeof(out), unsafe.Pointer(&out), &ret); err != nil {
			return fmt.Errorf("stage 5: PING #%d: %w", want, err)
		}
		if out.Magic != pingMagic {
			return fmt.Errorf("stage 5: PING #%d: magic = 0x%08X, want 0x%08X", want, out.Magic, pingMagic)
		}
		if out.Counter != want {
			return fmt.Errorf("stage 5: PING #%d: counter = %d, want %d", want, out.Counter, want)
		}
		if ret != uint32(unsafe.Sizeof(out)) {
			return fmt.Errorf("stage 5: PING #%d: bytes returned = %d, want %d", want, ret, unsafe.Sizeof(out))
		}
	}
	fmt.Println("stage 5: PING x2 OK (dispatch + stateful counter)")

	// Stage 5b: PING with a bad magic must fail with ERROR_INVALID_PARAMETER.
	bad := pingBuf{Magic: 0xdeadbeef}
	var badOut pingBuf
	var badRet uint32
	err = ioctl(h, ioctlPing, unsafe.Sizeof(bad), unsafe.Pointer(&bad),
		unsafe.Sizeof(badOut), unsafe.Pointer(&badOut), &badRet)
	if err == nil {
		return fmt.Errorf("stage 5b: bad-magic PING unexpectedly succeeded")
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != windows.ERROR_INVALID_PARAMETER {
		return fmt.Errorf("stage 5b: bad-magic PING: error = %v, want ERROR_INVALID_PARAMETER", err)
	}
	fmt.Println("stage 5b: bad-magic PING rejected (error propagation)")

	// Stage 6: ECHO — buffered input must arrive intact; tail must be zeroed.
	in := echoBuf{Length: 32}
	for i := range in.Data {
		if i < 32 {
			in.Data[i] = byte('A' + i%26)
		}
	}
	var out echoBuf
	var ret uint32
	if err := ioctl(h, ioctlEcho, unsafe.Sizeof(in), unsafe.Pointer(&in),
		unsafe.Sizeof(out), unsafe.Pointer(&out), &ret); err != nil {
		return fmt.Errorf("stage 6: ECHO: %w", err)
	}
	if out.Length != 32 {
		return fmt.Errorf("stage 6: ECHO: length = %d, want 32", out.Length)
	}
	for i := 0; i < 32; i++ {
		if out.Data[i] != in.Data[i] {
			return fmt.Errorf("stage 6: ECHO: data[%d] = %q, want %q", i, out.Data[i], in.Data[i])
		}
	}
	for i := 32; i < 64; i++ {
		if out.Data[i] != 0 {
			return fmt.Errorf("stage 6: ECHO: data[%d] = %q, want 0 (zero-fill)", i, out.Data[i])
		}
	}
	fmt.Println("stage 6: ECHO OK (buffered I/O intact)")

	// Stage 7: INFO — identity struct; IOCTLCount must be 4 (2 PING + 1 bad
	// PING + 1 ECHO, all counted before this dispatch).
	var ib infoBuf
	var iret uint32
	if err := ioctl(h, ioctlInfo, 0, nil, unsafe.Sizeof(ib), unsafe.Pointer(&ib), &iret); err != nil {
		return fmt.Errorf("stage 7: INFO: %w", err)
	}
	if ib.Magic != infoMagic {
		return fmt.Errorf("stage 7: INFO: magic = 0x%08X, want 0x%08X", ib.Magic, infoMagic)
	}
	if ib.Version != 1 {
		return fmt.Errorf("stage 7: INFO: version = %d, want 1", ib.Version)
	}
	if ib.IOCTLCount != 4 {
		return fmt.Errorf("stage 7: INFO: IOCTLCount = %d, want 4", ib.IOCTLCount)
	}
	if name := strings.TrimRight(string(ib.Name[:]), "\x00"); name != "SpooferTest" {
		return fmt.Errorf("stage 7: INFO: name = %q, want %q", name, "SpooferTest")
	}
	fmt.Println("stage 7: INFO OK (identity + IOCTL accounting)")

	// Stage 8: stop the driver (DriverUnload), wait for STOPPED. Close the
	// device handle first: DriverUnload deletes the device, and stopping with
	// an open handle races the delete and surfaces as 0xC0000005 from
	// ControlService on some Windows builds.
	windows.CloseHandle(h)
	var stopErr error
	for attempt := 0; attempt < 3; attempt++ {
		if err := windows.ControlService(svc, windows.SERVICE_CONTROL_STOP, nil); err == nil {
			stopErr = nil
			break
		} else {
			stopErr = err
		}
		time.Sleep(time.Second)
	}
	if stopErr != nil {
		// SCM sometimes reports 0xC0000005 (STATUS_ACCESS_VIOLATION) from
		// ControlService even when the kernel driver unloaded cleanly.
		// Trust the service state over the call's error code.
		if err := waitServiceState(svc, windows.SERVICE_STOPPED, 15*time.Second); err == nil {
			fmt.Println("stage 8: ControlService reported error but service is STOPPED")
		} else {
			return fmt.Errorf("stage 8: ControlService(STOP): %w (state poll: %v)", stopErr, err)
		}
	}
	if err := waitServiceState(svc, windows.SERVICE_STOPPED, 15*time.Second); err != nil {
		return fmt.Errorf("stage 8: %w", err)
	}
	fmt.Println("stage 8: driver STOPPED (DriverUnload ran)")

	// Re-open must fail now: DriverUnload deleted the device + symlink.
	h2, err := windows.CreateFile(windows.StringToUTF16Ptr(`\\.\SpooferTest`),
		windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err == nil {
		windows.CloseHandle(h2)
		return fmt.Errorf("stage 8b: device still openable after unload")
	}
	fmt.Println("stage 8b: device gone after unload")

	cleanup()
	return nil
}

// ioctl is a thin DeviceIoControl wrapper returning the bytes-written count.
func ioctl(h windows.Handle, code uint32, inSize uintptr, in unsafe.Pointer,
	outSize uintptr, out unsafe.Pointer, ret *uint32) error {
	var returned uint32
	err := windows.DeviceIoControl(h, code,
		(*byte)(in), uint32(inSize),
		(*byte)(out), uint32(outSize),
		&returned, nil)
	if err != nil {
		return err
	}
	*ret = returned
	return nil
}

// waitServiceState polls the SCM until the service reaches state or timeout.
func waitServiceState(svc windows.Handle, state uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		var status windows.SERVICE_STATUS
		err := windows.QueryServiceStatus(svc, &status)
		if err != nil {
			return fmt.Errorf("QueryServiceStatus: %w", err)
		}
		if status.CurrentState == state {
			return nil
		}
		if status.CurrentState == windows.SERVICE_STOPPED && state != windows.SERVICE_STOPPED {
			return fmt.Errorf("service entered STOPPED (win32exitcode %d) before reaching %d",
				status.Win32ExitCode, state)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for state %d (still %d, exit %d)",
				state, status.CurrentState, status.Win32ExitCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
