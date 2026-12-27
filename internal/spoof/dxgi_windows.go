package spoof

import (
	"fmt"
	"syscall"
	"unsafe"
)

// DXGI verification: DXGI_ADAPTER_DESC.SubSysId comes from PCI config
// 0x2C/0x2E, so reading it through dxgi.dll proves the hypervisor's
// config-space patch — not the driver's own status counter. COM vtables
// are called directly; only the adapter enumeration path is used.
var (
	dxgiDLL                = syscall.NewLazyDLL("dxgi.dll")
	procCreateDXGIFactory1 = dxgiDLL.NewProc("CreateDXGIFactory1")
)

// callVtable calls vtable[idx] with the given args.
func callVtable(obj unsafe.Pointer, idx int, args ...uintptr) uintptr {
	if obj == nil {
		return 0
	}
	vt := *(*unsafe.Pointer)(obj)
	fn := *(*uintptr)(unsafe.Pointer(uintptr(vt) + uintptr(idx)*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{uintptr(obj)}, args...)...)
	return r
}

// dxgiSubSysIDs returns the SubSysId of every DXGI adapter (0 = none).
func dxgiSubSysIDs() ([]uint32, error) {
	var factory unsafe.Pointer
	r, _, err := procCreateDXGIFactory1.Call(uintptr(unsafe.Pointer(&factory)), uintptr(unsafe.Pointer(&syscall.GUID{Data1: 0x77, Data2: 0x6E, Data3: 0xEB, Data4: [8]byte{0x10, 0x96, 0xD1, 0x11, 0xA6, 0xE4, 0xF2, 0xED}})))
	_ = r
	if factory == nil || r != 0 {
		return nil, fmt.Errorf("CreateDXGIFactory1: %v", err)
	}
	defer callVtable(factory, 2) // Release
	var ids []uint32
	for i := uint32(0); ; i++ {
		var adapter unsafe.Pointer
		hr := callVtable(factory, 8, uintptr(i), uintptr(unsafe.Pointer(&adapter)), 0) // EnumAdapters1
		if hr != 0 || adapter == nil {
			break
		}
		// IDXGIAdapter1::GetDesc1(idx 5) fills DXGI_ADAPTER_DESC1 (272 bytes).
		desc := make([]byte, 272)
		hr = callVtable(adapter, 5, uintptr(unsafe.Pointer(&desc[0])))
		callVtable(adapter, 2) // Release
		if hr != 0 {
			continue
		}
		// Description[32] wchar (64 bytes), then VendorId, DeviceId,
		// SubSysId, Revision — SubSysId at offset 72.
		ids = append(ids, *(*uint32)(unsafe.Pointer(&desc[72])))
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no DXGI adapters enumerated")
	}
	return ids, nil
}

// verifyDXGI independently checks the planned GPU SubSysId via dxgi.dll.
// Only meaningful when a GPU identity plan with a non-zero SubSysDid exists.
func verifyDXGI(st *State) []VerifyItem {
	if st == nil || st.GpuIdentitySpoofed == nil || st.GpuIdentitySpoofed.SubSysDid == 0 {
		return nil
	}
	want := uint32(st.GpuIdentitySpoofed.SubSysDid)
	ids, err := dxgiSubSysIDs()
	if err != nil {
		return []VerifyItem{{Check: "dxgi subsys", Status: "missing", Expected: fmt.Sprintf("%04X", want), Actual: "dxgi unavailable", Detail: err.Error()}}
	}
	for _, id := range ids {
		if id == want {
			return []VerifyItem{{Check: "dxgi subsys", Status: "ok", Expected: fmt.Sprintf("%04X", want), Actual: fmt.Sprintf("%04X", id)}}
		}
	}
	return []VerifyItem{{Check: "dxgi subsys", Status: "mismatch", Expected: fmt.Sprintf("%04X", want), Actual: fmt.Sprintf("%v", ids), Detail: "DXGI still reports the real subsystem ID; VMX shim not active"}}
}
