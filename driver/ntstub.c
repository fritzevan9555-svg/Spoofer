// Stub ntoskrnl for link-time only: exports the kernel APIs the driver uses.
// Built with -nostdlib; the dummy entry exists so lld-link has an entry point.
// NOTE: names must match the real ntoskrnl.exe export names exactly.
typedef long NTSTATUS;
#define STATUS_SUCCESS ((NTSTATUS)0)

// --- memory/string intrinsics (ntoskrnl.exe exports these for kernel use) ---
extern void *__cdecl memset(void *Dst, int Ch, unsigned long Len);
void *__cdecl memset(void *Dst, int Ch, unsigned long Len) { return Dst; }

extern void *__cdecl memcpy(void *Dst, const void *Src, unsigned long Len);
void *__cdecl memcpy(void *Dst, const void *Src, unsigned long Len) { return Dst; }

extern void *__cdecl memmove(void *Dst, const void *Src, unsigned long Len);
void *__cdecl memmove(void *Dst, const void *Src, unsigned long Len) { return Dst; }

extern int __cdecl memcmp(const void *A, const void *B, unsigned long Len);
int __cdecl memcmp(const void *A, const void *B, unsigned long Len) { return 0; }

extern unsigned long __cdecl strlen(const char *S);
unsigned long __cdecl strlen(const char *S) { return 0; }

extern int __cdecl strcmp(const char *A, const char *B);
int __cdecl strcmp(const char *A, const char *B) { return 0; }

extern int __cdecl strncmp(const char *A, const char *B, unsigned long Len);
int __cdecl strncmp(const char *A, const char *B, unsigned long Len) { return 0; }

extern void *__cdecl memchr(const void *S, int Ch, unsigned long Len);
void *__cdecl memchr(const void *S, int Ch, unsigned long Len) { return 0; }

extern unsigned long __cdecl wcslen(const unsigned short *S);
unsigned long __cdecl wcslen(const unsigned short *S) { return 0; }

extern int __cdecl wcsncmp(const unsigned short *A, const unsigned short *B, unsigned long Len);
int __cdecl wcsncmp(const unsigned short *A, const unsigned short *B, unsigned long Len) { return 0; }

extern unsigned short *__cdecl wcsstr(const unsigned short *H, const unsigned short *N);
unsigned short *__cdecl wcsstr(const unsigned short *H, const unsigned short *N) { return 0; }

extern NTSTATUS __cdecl DbgPrintEx(int ComponentId, int Level, const char *Fmt, ...);
NTSTATUS __cdecl DbgPrintEx(int ComponentId, int Level, const char *Fmt, ...) { return 0; }

extern void *__cdecl ExAllocatePoolWithTag(int PoolType, unsigned long Size, unsigned long Tag);
void *__cdecl ExAllocatePoolWithTag(int PoolType, unsigned long Size, unsigned long Tag) { return 0; }

extern void __cdecl ExFreePoolWithTag(void *P, unsigned long Tag);
void __cdecl ExFreePoolWithTag(void *P, unsigned long Tag) {}

extern long __cdecl MmMapIoSpace(unsigned long long PhysBase, unsigned long long NumberOfBytes, int CacheType);
long __cdecl MmMapIoSpace(unsigned long long PhysBase, unsigned long long NumberOfBytes, int CacheType) { return 0; }

extern void __cdecl MmUnmapIoSpace(void *BaseAddress, unsigned long long NumberOfBytes);
void __cdecl MmUnmapIoSpace(void *BaseAddress, unsigned long long NumberOfBytes) {}

extern void *__cdecl MmGetSystemAddressForMdlSafe(void *Mdl, unsigned long Priority);
void *__cdecl MmGetSystemAddressForMdlSafe(void *Mdl, unsigned long Priority) { return 0; }

extern long __cdecl IoCreateDevice(void *DriverObject, unsigned long DeviceExtensionSize,
    const void *DeviceName, unsigned long DeviceType, unsigned long DeviceCharacteristics,
    unsigned long Exclusive, void **DeviceObject);
long __cdecl IoCreateDevice(void *DriverObject, unsigned long DeviceExtensionSize,
    const void *DeviceName, unsigned long DeviceType, unsigned long DeviceCharacteristics,
    unsigned long Exclusive, void **DeviceObject) { return 0; }

extern void __cdecl IoDeleteDevice(void *DeviceObject);
void __cdecl IoDeleteDevice(void *DeviceObject) {}

extern long __cdecl IoCreateSymbolicLink(const void *SymbolicLinkName, const void *DeviceName);
long __cdecl IoCreateSymbolicLink(const void *SymbolicLinkName, const void *DeviceName) { return 0; }

extern void __cdecl IoDeleteSymbolicLink(const void *SymbolicLinkName);
void __cdecl IoDeleteSymbolicLink(const void *SymbolicLinkName) {}

extern long __cdecl IoCompleteRequest(void *Irp, unsigned char PriorityBoost);
long __cdecl IoCompleteRequest(void *Irp, unsigned char PriorityBoost) { return 0; }

extern long __cdecl KeInitializeSpinLock(long *SpinLock);
long __cdecl KeInitializeSpinLock(long *SpinLock) { return 0; }

extern void __cdecl KeAcquireSpinLock(long *SpinLock, long *OldIrql);
void __cdecl KeAcquireSpinLock(long *SpinLock, long *OldIrql) {}

extern void __cdecl KeReleaseSpinLock(long *SpinLock, long NewIrql);
void __cdecl KeReleaseSpinLock(long *SpinLock, long NewIrql) {}

extern void __cdecl DbgPrint(const char *Fmt, ...);
void __cdecl DbgPrint(const char *Fmt, ...) {}

extern long __cdecl ZwSetValueKey(void *KeyHandle, const void *ValueName, unsigned long TitleIndex,
    unsigned long Type, void *Data, unsigned long DataSize);
long __cdecl ZwSetValueKey(void *KeyHandle, const void *ValueName, unsigned long TitleIndex,
    unsigned long Type, void *Data, unsigned long DataSize) { return 0; }

extern long __cdecl ZwQueryValueKey(void *KeyHandle, const void *ValueName, int KeyValueInformationClass,
    void *KeyValueInformation, unsigned long Length, unsigned long *ResultLength);
long __cdecl ZwQueryValueKey(void *KeyHandle, const void *ValueName, int KeyValueInformationClass,
    void *KeyValueInformation, unsigned long Length, unsigned long *ResultLength) { return 0; }

extern long __cdecl ZwOpenKey(void **KeyHandle, unsigned long DesiredAccess, void *ObjectAttributes);
long __cdecl ZwOpenKey(void **KeyHandle, unsigned long DesiredAccess, void *ObjectAttributes) { return 0; }

extern long __cdecl ZwCreateKey(void **KeyHandle, unsigned long DesiredAccess, void *ObjectAttributes,
    unsigned long TitleIndex, void *Class, unsigned long CreateOptions, void *Disposition);
long __cdecl ZwCreateKey(void **KeyHandle, unsigned long DesiredAccess, void *ObjectAttributes,
    unsigned long TitleIndex, void *Class, unsigned long CreateOptions, void *Disposition) { return 0; }

extern void __cdecl ZwClose(void *KeyHandle);
void __cdecl ZwClose(void *KeyHandle) {}

extern long __cdecl RtlInitUnicodeString(void *DestinationString, const unsigned short *SourceString);
long __cdecl RtlInitUnicodeString(void *DestinationString, const unsigned short *SourceString) { return 0; }

extern long __cdecl RtlUnicodeStringToAnsiString(void *DestinationString, const void *SourceString, int AllocateDestinationString);
long __cdecl RtlUnicodeStringToAnsiString(void *DestinationString, const void *SourceString, int AllocateDestinationString) { return 0; }

extern void __cdecl RtlFreeAnsiString(void *AnsiString);
void __cdecl RtlFreeAnsiString(void *AnsiString) {}

extern long __cdecl RtlCompareUnicodeString(const void *String1, const void *String2, int CaseInSensitive);
long __cdecl RtlCompareUnicodeString(const void *String1, const void *String2, int CaseInSensitive) { return 0; }

extern long __cdecl RtlAppendUnicodeToString(void *Destination, const unsigned short *Source);
long __cdecl RtlAppendUnicodeToString(void *Destination, const unsigned short *Source) { return 0; }

extern void *__cdecl RtlImageNtHeader(void *Base);
void *__cdecl RtlImageNtHeader(void *Base) { return 0; }

extern long __cdecl MmCopyVirtualMemory(void *SourceProcess, unsigned long long SourceAddress,
    void *TargetProcess, unsigned long long TargetAddress, unsigned long long BufferSize,
    int PreviousMode, unsigned long long *ReturnSize);
long __cdecl MmCopyVirtualMemory(void *SourceProcess, unsigned long long SourceAddress,
    void *TargetProcess, unsigned long long TargetAddress, unsigned long long BufferSize,
    int PreviousMode, unsigned long long *ReturnSize) { return 0; }

extern void __cdecl KeStallExecutionProcessor(unsigned long Microseconds);
void __cdecl KeStallExecutionProcessor(unsigned long Microseconds) {}

extern long __cdecl IoBuildDeviceIoControlRequest(unsigned long IoControlCode, void *DeviceObject,
    void *InputBuffer, unsigned long InputBufferLength, void *SystemBuffer, unsigned long SystemBufferLength,
    int InternalDeviceIoControl, void *Event, void **Irp);
long __cdecl IoBuildDeviceIoControlRequest(unsigned long IoControlCode, void *DeviceObject,
    void *InputBuffer, unsigned long InputBufferLength, void *SystemBuffer, unsigned long SystemBufferLength,
    int InternalDeviceIoControl, void *Event, void **Irp) { return 0; }

extern void *__cdecl IoAttachDeviceToDeviceStack(void *SourceDevice, void *TargetDevice);
void *__cdecl IoAttachDeviceToDeviceStack(void *SourceDevice, void *TargetDevice) { return 0; }

extern void __cdecl IoDetachDevice(void *TargetDevice);
void __cdecl IoDetachDevice(void *TargetDevice) {}

extern void __cdecl ExFreePool(void *P);
void __cdecl ExFreePool(void *P) {}

extern long __cdecl PoCallDriver(void *DeviceObject, void *Irp);
long __cdecl PoCallDriver(void *DeviceObject, void *Irp) { return 0; }

extern void __cdecl PoStartNextPowerIrp(void *Irp);
void __cdecl PoStartNextPowerIrp(void *Irp) {}

extern long __cdecl IoCallDriver(void *DeviceObject, void *Irp);
long __cdecl IoCallDriver(void *DeviceObject, void *Irp) { return 0; }

extern void *__cdecl IoAllocateMdl(void *VirtualAddress, unsigned long Length,
    int SecondaryBuffer, int ChargeQuota, void *Irp);
void *__cdecl IoAllocateMdl(void *VirtualAddress, unsigned long Length,
    int SecondaryBuffer, int ChargeQuota, void *Irp) { return 0; }

extern void __cdecl IoFreeMdl(void *Mdl);
void __cdecl IoFreeMdl(void *Mdl) {}

extern void __cdecl MmProbeAndLockPages(void *Mdl, unsigned char AccessMode, int Operation);
void __cdecl MmProbeAndLockPages(void *Mdl, unsigned char AccessMode, int Operation) {}

extern void __cdecl MmUnlockPages(void *Mdl);
void __cdecl MmUnlockPages(void *Mdl) {}

extern void *PsLoadedModuleList;
void *PsLoadedModuleList = 0;
extern void *MmSystemRangeStart;

/* --- hypervisor shim (driver v3) --- */
extern unsigned long __cdecl KeQueryActiveProcessorCountEx(unsigned short NumberGroup);
unsigned long __cdecl KeQueryActiveProcessorCountEx(unsigned short NumberGroup) { return 0; }

extern void __cdecl KeSetSystemAffinityThreadEx(unsigned long long AffinityMask);
void __cdecl KeSetSystemAffinityThreadEx(unsigned long long AffinityMask) {}

extern void __cdecl KeRevertToUserAffinityThreadEx(void);
void __cdecl KeRevertToUserAffinityThreadEx(void) {}

extern void *__cdecl MmGetSystemRoutineAddress(void *Name);
void *__cdecl MmGetSystemRoutineAddress(void *Name) { return 0; }

extern unsigned long long __cdecl MmGetPhysicalAddress(void *BaseAddress);
unsigned long long __cdecl MmGetPhysicalAddress(void *BaseAddress) { return 0; }

extern long __cdecl MmMapIoSpaceEx(unsigned long long PhysBase, unsigned long long NumberOfBytes, int CacheType, unsigned long Priority);
long __cdecl MmMapIoSpaceEx(unsigned long long PhysBase, unsigned long long NumberOfBytes, int CacheType, unsigned long Priority) { return 0; }

extern long __cdecl InterlockedIncrement(long *Addend);
long __cdecl InterlockedIncrement(long *Addend) { return 0; }

void __cdecl ___chkstk_ms(long Size) { (void)Size; }

void DummyEntryPoint(void) {}