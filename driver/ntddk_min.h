/*
 * ntddk_min.h — minimal WDM type definitions for building Spoofer kernel
 * drivers without the Windows DDK/WDK.
 *
 * Layouts transcribed from ReactOS (sdk/include/xdk/iotypes.h,
 * sdk/include/xdk/ketypes.h) and cross-checked against the x64 IRP/ISL
 * offsets documented by the reverse-engineering community. x64-only for
 * now; the static asserts below make any layout drift a compile error
 * instead of a silent runtime corruption.
 */
#ifndef NTDDK_MIN_H
#define NTDDK_MIN_H

/* ---- basic types (LLP64 on Windows x64) ---- */
typedef void VOID;
typedef long NTSTATUS;
typedef unsigned char BOOLEAN;
typedef unsigned char UCHAR;
typedef signed char CHAR;
typedef short CSHORT;
typedef unsigned short USHORT;
typedef signed char CCHAR;
typedef unsigned int UINT;
typedef long LONG;
typedef unsigned long ULONG;
typedef long long LONGLONG;
typedef unsigned long long ULONG64;
typedef unsigned long long ULONG_PTR;
typedef long long LONG_PTR;
typedef void *PVOID;
typedef const void *LPCVOID;
typedef char *PCHAR;
typedef unsigned char *PUCHAR;
typedef short *PSHORT;
typedef unsigned short *PUSHORT;
typedef long *PLONG;
typedef unsigned long *PULONG;
typedef float FLOAT;
typedef double DOUBLE;
typedef unsigned short WCHAR; /* 16-bit on Windows; L"" literals are UTF-16 */
typedef WCHAR *PWCHAR, *PWSTR;
typedef const WCHAR *LPCWSTR, *PCWSTR;
/* KIRQL is a UCHAR in the real WDK (wdm.h: `typedef UCHAR KIRQL`), NOT an int.
 * Declaring it as `int` inserted 3 bytes of alignment padding after IRP.Cancel,
 * shifting UserIosb/UserEvent/Overlay/CancelRoutine/UserBuffer/Tail — and
 * CurrentStackLocation with them — out of place, and inflating sizeof(IRP) from
 * the real 0xD0 to 0xD8. That mismatch is what corrupted every ISL read: the
 * driver dereferenced CurrentStackLocation at IRP+0xC0 while the kernel had it
 * at IRP+0xB8, and sized the IRP allocation with the wrong IoSizeOfIrp. */
typedef UCHAR KIRQL;
typedef UCHAR KPROCESSOR_MODE;

#define IN
#define OUT
#define INOUT
#define NTAPI __cdecl
#define APIENTRY __cdecl
#define DECLSPEC_ALIGN(x) __attribute__((aligned(x)))
#define DECLSPEC_NOINITALL
#define FORCE_INLINE inline
#define PAGE_SHIFT 12
#define FILE_DEVICE_UNKNOWN 0x00000022
#define MAXIMUM_PROCESSORS 64

/* ---- NTSTATUS codes ---- */
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#define STATUS_PENDING              ((NTSTATUS)0x00000103L)
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define STATUS_NO_SUCH_DEVICE       ((NTSTATUS)0xC000000EL)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define STATUS_BUFFER_TOO_SMALL     ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_IMPLEMENTED      ((NTSTATUS)0xC0000002L)
#define STATUS_DEVICE_DOES_NOT_EXIST ((NTSTATUS)0xC0000061L)
#define STATUS_UNSUCCESSFUL         ((NTSTATUS)0xC0000001L)
#define STATUS_NOT_SUPPORTED        ((NTSTATUS)0xC00000BBL)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#define STATUS_BUFFER_OVERFLOW      ((NTSTATUS)0x80000005L)

/* ---- IRP major function codes ---- */
#ifndef FALSE
#define FALSE 0
#endif
#ifndef TRUE
#define TRUE 1
#endif
#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CREATE_NAMED_PIPE        0x01
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_READ                     0x03
#define IRP_MJ_WRITE                    0x04
#define IRP_MJ_QUERY_INFORMATION        0x05
#define IRP_MJ_SET_INFORMATION          0x06
#define IRP_MJ_QUERY_EA                 0x07
#define IRP_MJ_SET_EA                   0x08
#define IRP_MJ_FLUSH_BUFFERS            0x09
#define IRP_MJ_QUERY_VOLUME_INFORMATION 0x0A
#define IRP_MJ_SET_VOLUME_INFORMATION   0x0B
#define IRP_MJ_DIRECTORY_CONTROL        0x0C
#define IRP_MJ_FILE_SYSTEM_CONTROL      0x0D
#define IRP_MJ_DEVICE_CONTROL           0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_SHUTDOWN                 0x10
#define IRP_MJ_LOCK_CONTROL             0x11
#define IRP_MJ_CLEANUP                  0x12
#define IRP_MJ_CREATE_MAILSLOT          0x13
#define IRP_MJ_QUERY_SECURITY           0x14
#define IRP_MJ_SET_SECURITY             0x15
#define IRP_MJ_POWER                    0x16
#define IRP_MJ_SYSTEM_CONTROL           0x17
#define IRP_MJ_DEVICE_CHANGE            0x18
#define IRP_MJ_QUERY_QUOTA              0x19
#define IRP_MJ_SET_QUOTA                0x1A
#define IRP_MJ_PNP                      0x1B
#define IRP_MJ_MAXIMUM_FUNCTION         0x1B

/* ---- CTL_CODE ---- */
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define METHOD_BUFFERED 0
#define METHOD_IN_DIRECT 1
#define METHOD_OUT_DIRECT 2
#define METHOD_NEITHER 3
#define FILE_ANY_ACCESS 0
#define FILE_READ_ACCESS 1
#define FILE_WRITE_ACCESS 2

/* ---- pool types ---- */
#define NonPagedPool 0
#define PagedPool 1
#define NonPagedPoolCacheAligned 4

/* ---- device characteristics ---- */
#define DEVICE_CHARACTERISTICS_MASK 0x0000FFFF
#define FILE_DEVICE_CHARACTERISTICS 0xFFFF0000
#define FILE_REMOVABLE_MEDIA 0x00000001
#define FILE_READ_ONLY_DEVICE 0x00000002
#define FILE_FLOPPY_DISKETTE 0x00000004
#define FILE_WRITE_ONCE_MEDIA 0x00000008
#define FILE_REMOTE_DEVICE 0x00000010
#define FILE_DEVICE_IS_MOUNTED 0x00000020
#define FILE_VIRTUAL_VOLUME 0x00000040
#define FILE_AUTOGENERATED_DEVICE_NAME 0x00000080
#define FILE_DEVICE_SECURE_OPEN 0x00000100
#define FILE_CHARACTERISTIC_PNP_DEVICE 0x00000800
#define FILE_CHARACTERISTIC_TS_DEVICE 0x00001000
#define FILE_CHARACTERISTIC_FPNOTIFIER_DEVICE 0x00002000
#define FILE_EXCLUSIVE 0x00010000
#define FILE_VIRTUAL_DISK 0x00020000
#define FILE_NO_IMPERSONATION 0x00040000
#define FILE_DEVICE_OPEN_CASED_NAMES 0x00200000

/* ---- service load options ---- */
#define SERVICE_KERNEL_DRIVER 1
#define SERVICE_ERROR_IGNORE 0
#define SERVICE_ERROR_NORMAL 1
#define SERVICE_ERROR_SEVERE 2
#define SERVICE_ERROR_CRITICAL 3
#define SERVICE_BOOT_START 0
#define SERVICE_SYSTEM_START 1
#define SERVICE_AUTO_START 2
#define SERVICE_DEMAND_START 3
#define SERVICE_DISABLED 4

/* ---- object attributes ---- */
#define OBJ_KERNEL_HANDLE 0x00000200
#define OBJ_FORCE_ACCESS_CHECK 0x00000400
#define OBJ_CASE_INSENSITIVE 0x00000040

/* ---- key values ---- */
#define KEY_WRITE 0x20006
#define KEY_READ 0x20019
#define KEY_ALL_ACCESS 0xF003F
#define REG_SZ 1
#define REG_MULTI_SZ 7
#define REG_DWORD 4
#define REG_QWORD 11
#define REG_BINARY 3

/* KeyValueInformationClass for ZwQueryValueKey: 0 = partial info (title+type+
 * data), which is what a two-pass registry read uses. */
#define KeyValuePartialInformation 0

#define DO_BUFFERED_IO 0x00000004
#define DO_EXCLUSIVE 0x00000020
#define DO_DIRECT_IO 0x00000010
#define DO_MAP_IO_BUFFER 0x00000040
#define DO_POWER_PAGABLE 0x00002000

#define IO_NO_PARAMETER_CHECKING 0x01
#define IO_USE_CONTROLLING_NTFS 0x08

/* ---- priority hints for IoCompleteRequest ---- */
#define IO_NO_INCREMENT 0
#define IO_DISK_INCREMENT 1
#define IO_NAMEPT_INCREMENT 2
#define IO_NETWORK_INCREMENT 3
#define IO_SERIAL_INCREMENT 4
#define IO_PARALLEL_INCREMENT 5
#define IO_TAPE_INCREMENT 6
#define IO_VIDEO_INCREMENT 7
#define IO_AUDIO_INCREMENT 8
#define IO_DEFAULT_INCREMENT 8

/* ---- kernel processor modes ---- */
#define KernelMode 0
#define UserMode 1

/* ---- strings ---- */
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;

typedef struct _STRING {
    USHORT Length;
    USHORT MaximumLength;
    CHAR *Buffer;
} STRING, *PSTRING;
typedef STRING ANSI_STRING;
typedef STRING *PANSI_STRING;
typedef const STRING *PCANSI_STRING;

#define ANSI_STRING_NULL ((PANSI_STRING)0)
#define UNICODE_STRING_NULL ((PUNICODE_STRING)0)

/* ---- I/O status ---- */
typedef struct _IO_STATUS_BLOCK {
    NTSTATUS Status;
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY;

/* ---- 64-bit integer / physical address (x64: 8-byte union, passed by
 * value to MmMapIoSpace per the real SDK wdm.h) ---- */
typedef union _LARGE_INTEGER_X64 {
    struct {
        ULONG LowPart;
        LONG HighPart;
    } DUMMYSTRUCTNAME;
    struct {
        ULONG LowPart;
        LONG HighPart;
    } DUMMYUNIONNAME;
    LONGLONG QuadPart;
} LARGE_INTEGER_X64, *PLARGE_INTEGER_X64;
typedef LARGE_INTEGER_X64 PHYSICAL_ADDRESS, *PPHYSICAL_ADDRESS;

/* ---- memory caching types (values from the real SDK wdm.h enum) ---- */
#define MmNonCached 0
#define MmCached    1
#define MmWriteCombined 2

/* ---- object attributes (x64 layout, sizeof 0x30; used by the Zw*Key
 * family which takes POBJECT_ATTRIBUTES) ---- */
typedef struct _OBJECT_ATTRIBUTES_X64 {
    ULONG Length;                   /* 0x00: sizeof(this struct) */
    VOID *RootDirectory;            /* 0x08: HANDLE */
    PUNICODE_STRING ObjectName;     /* 0x10 */
    ULONG Attributes;               /* 0x18 */
    VOID *SecurityDescriptor;       /* 0x20 */
    VOID *SecurityQualityOfService; /* 0x28 */
} OBJECT_ATTRIBUTES_X64, *POBJECT_ATTRIBUTES_X64;

/* ---- registry value information (KeyValuePartialInformation) ---- */
typedef struct _KEY_VALUE_PARTIAL_INFORMATION_X64 {
    ULONG TitleIndex;   /* 0x00 */
    ULONG Type;         /* 0x04: REG_SZ etc. */
    ULONG DataLength;   /* 0x08 */
    UCHAR Data[1];      /* 0x0C: variable */
} KEY_VALUE_PARTIAL_INFORMATION_X64, *PKEY_VALUE_PARTIAL_INFORMATION_X64;

/* ---- device object (x64 layout, transcribed from ReactOS iotypes.h) ----
 *   Type(2) Size(2) ReferenceCount(4) DriverObject(8) NextDevice(8)
 *   AttachedDevice(8) CurrentIrp(8) Timer(8) Flags(4) Characteristics(4)
 *   Vpb(8) DeviceExtension(8) DeviceType(4) StackSize(1) Queue union(0x48)
 *   AlignmentRequirement(4) ...
 * Offsets verified against the real WDK (zig MinGW ddk/wdm.h) below. */
typedef struct _DEVICE_OBJECT_X64 {
    CSHORT Type;          /* 0x00 */
    USHORT Size;          /* 0x02 */
    LONG ReferenceCount;  /* 0x04 */
    struct _DRIVER_OBJECT_X64 *DriverObject; /* 0x08 */
    struct _DEVICE_OBJECT_X64 *NextDevice;   /* 0x10 */
    struct _DEVICE_OBJECT_X64 *AttachedDevice; /* 0x18 */
    struct _IRP_X64 *CurrentIrp; /* 0x20 */
    VOID *Timer;          /* 0x28 */
    ULONG Flags;          /* 0x30 */
    ULONG Characteristics; /* 0x34 */
    VOID *Vpb;            /* 0x38 */
    VOID *DeviceExtension; /* 0x40 */
    ULONG DeviceType;     /* 0x48 */
    CHAR StackSize;       /* 0x4C */
    CHAR _pad0[3];        /* 0x4D */
    UCHAR _queue[0x48];   /* 0x50: union of LIST_ENTRY and WAIT_CONTEXT_BLOCK */
    ULONG AlignmentRequirement; /* 0x98 */
} DEVICE_OBJECT_X64, *PDEVICE_OBJECT_X64;

/* ---- IRP (x64 layout) ----
 * Offsets verified against the real Windows WDK (zig's any-windows-any/ddk/
 * wdm.h) with _Static_assert probes: sizeof(IRP)=0xD0,
 *   SystemBuffer          = IRP + 0x18
 *   UserBuffer            = IRP + 0x70
 *   Tail                  = IRP + 0x78  (DriverContext[4] 0x78..0x97, Thread
 *                         0x98, AuxiliaryBuffer 0xA0, ListEntry 0xA8,
 *                         CurrentStackLocation 0xB8, OriginalFileObject 0xC0)
 * An earlier revision used KIRQL=int (real: UCHAR), which shifted Tail to 0x80
 * and CurrentStackLocation to 0xC0, corrupting every ISL read at runtime.
 */
typedef struct _IRP_X64 {
    CSHORT Type;        /* 0x00 */
    USHORT Size;        /* 0x02 */
    ULONG _pad0;        /* 0x04 — alignment pad so MdlAddress lands on 0x08 */
    PVOID MdlAddress;   /* 0x08 */
    ULONG Flags;        /* 0x10 */
    ULONG _pad2;        /* 0x14 */
    union {             /* 0x18 */
        struct _IRP_X64 *MasterIrp;
        volatile LONG IrpCount;
        PVOID SystemBuffer;
    } AssociatedIrp;
    LIST_ENTRY ThreadListEntry; /* 0x20 */
    struct {             /* 0x30 */
        NTSTATUS Status;
        ULONG _pad3;
        ULONG_PTR Information;
    } IoStatus;
    KPROCESSOR_MODE RequestorMode; /* 0x40 */
    BOOLEAN PendingReturned;       /* 0x41 */
    CHAR StackCount;               /* 0x42 */
    CHAR CurrentLocation;          /* 0x43 */
    BOOLEAN Cancel;                /* 0x44 */
    /* Real WDK packs Cancel(0x44)/CancelIrql(0x45)/ApcEnvironment(0x46)/
     * AllocationFlags(0x47) with NO inter-field padding (KIRQL is a UCHAR),
     * then UserIosb realigns to 0x48. No manual pad bytes may be inserted here
     * or every following field shifts. */
    KIRQL CancelIrql;              /* 0x45 */
    CCHAR ApcEnvironment;          /* 0x46 */
    UCHAR AllocationFlags;         /* 0x47 */
    PIO_STATUS_BLOCK UserIosb;     /* 0x48 */
    VOID *UserEvent;               /* 0x50 */
    union {                        /* 0x58 */
        struct {
            PVOID UserApcRoutine;
            PVOID UserApcContext;
        } AsynchronousParameters;
        LONGLONG AllocationSize;
    } Overlay;
    VOID (*CancelRoutine)(struct _IRP_X64 *); /* 0x68 */
    PVOID UserBuffer;               /* 0x70 */
    union {                        /* 0x78 = Tail */
        struct {
            union {                /* 0x78: KDEVICE_QUEUE_ENTRY(24) vs DriverContext[4](32) */
                struct {           /* KDEVICE_QUEUE_ENTRY */
                    LIST_ENTRY DeviceListEntry;
                    ULONG SortKey;
                    BOOLEAN Inserted;
                    CHAR _pad6[3];
                } QueueEntry;
                PVOID DriverContext[4];
            } u1;                  /* 0x78..0x97 */
            VOID *Thread;          /* 0x98 */
            PCHAR AuxiliaryBuffer; /* 0xA0 */
            struct {               /* 0xA8 */
                LIST_ENTRY ListEntry;
                struct _IO_STACK_LOCATION_X64 *CurrentStackLocation; /* 0xB8 */
            } u2;
            VOID *OriginalFileObject; /* 0xC0 */
        } Overlay;
        /* Fallback sized to cover KAPC (88 bytes on x64) so a self-allocated
         * IRP_X64 is never undersized relative to the kernel's IRP. The real
         * Tail is max(Overlay=80, KAPC=88) = 88, giving sizeof(IRP)=0xD0. */
        CHAR _tail[88];
    } Tail;
} IRP_X64, *PIRP_X64;

/* ---- IO_STACK_LOCATION (x64 layout) ----
 * Verified against the real Windows WDK (zig's any-windows-any/ddk/wdm.h) with
 * _Static_assert probes: sizeof(IO_STACK_LOCATION) = 0x48. MajorFunction @0,
 * MinorFunction @1, Flags @2, Control @3, then the parameters union @8 (the
 * DeviceIoControl members carry POINTER_ALIGNMENT = DECLSPEC_ALIGN(8) on x64):
 *   OutputBufferLength @ +0x08, InputBufferLength @ +0x10,
 *   IoControlCode @ +0x18, Type3InputBuffer @ +0x20.
 *
 * The tail: DeviceObject @0x28, FileObject @0x30, CompletionRoutine @0x38,
 * Context @0x40 — sizeof 0x48. The parameters union is 0x20 bytes (its largest
 * member fits in 32 bytes). There is NO NextStackLocation field: "the next stack
 * location down" is reached by pointer arithmetic (CurrentStackLocation - 1),
 * per both ReactOS iofuncs.h and SDK wdm.h IoGetNextIrpStackLocation. Static
 * asserts below pin every offset.
 */
typedef struct _IO_STACK_LOCATION_X64 {
    UCHAR MajorFunction; /* 0x00 */
    UCHAR MinorFunction; /* 0x01 */
    UCHAR Flags;         /* 0x02 */
    UCHAR Control;       /* 0x03 */
    ULONG _pad0;         /* 0x04 — pad to 8-byte alignment for the union */
    union {              /* 0x08 — parameters union */
        struct {         /* Create */
            VOID *SecurityContext; /* 0x08 */
            ULONG Options;         /* 0x10 */
            USHORT FileAttributes; /* 0x14 */
            USHORT ShareAccess;    /* 0x16 */
            ULONG EaLength;        /* 0x18 */
        } Create;
        struct {         /* DeviceIoControl */
            ULONG OutputBufferLength; /* 0x08 */
            ULONG _pad2;              /* 0x0C */
            ULONG InputBufferLength;  /* 0x10 */
            ULONG _pad3;              /* 0x14 */
            ULONG IoControlCode;      /* 0x18 */
            PVOID Type3InputBuffer;   /* 0x20 */
        } DeviceIoControl;
        struct {         /* QueryId (IRP_MN_QUERY_ID) */
            ULONG IdType;             /* 0x08 */
        } QueryId;
        CHAR _params[32];
    } Parameters;
    struct _DEVICE_OBJECT_X64 *DeviceObject; /* 0x28 */
    struct _FILE_OBJECT_X64 *FileObject;     /* 0x30 */
    NTSTATUS (*CompletionRoutine)(struct _DEVICE_OBJECT_X64 *,
        struct _IRP_X64 *, PVOID); /* 0x38 */
    PVOID Context; /* 0x40 */
} IO_STACK_LOCATION_X64, *PIO_STACK_LOCATION_X64;

/* ---- FILE_OBJECT (x64, only fields we might touch) ---- */
typedef struct _FILE_OBJECT_X64 {
    CSHORT Type;
    USHORT Size;
    VOID *DeviceObject;
    PVOID _pad0;
    PLIST_ENTRY WaitBlockList;
    PCHAR FileFlags;
    USHORT ShareAccess;
    USHORT _pad1;
    LONGLONG PrivateCacheMap;
    PVOID _pad2[8];
} FILE_OBJECT_X64;

/* ---- MDL (x64 layout, transcribed from the real WDK sdk wdm.h) ----
 * Next(8) Size(2) MdlFlags(2) pad(4) Process(8) MappedSystemVa(8) StartVa(8)
 * ByteCount(4) ByteOffset(4) => sizeof(MDL)=0x30, MappedSystemVa @0x18.
 * Only MappedSystemVa/ByteOffset/ByteCount are meaningful to a filter; the
 * rest is opaque. The static asserts below pin the layout. */
typedef struct _MDL_X64 {
    struct _MDL_X64 *Next;  /* 0x00 */
    CSHORT Size;            /* 0x08 */
    CSHORT MdlFlags;        /* 0x0A (WDK: UCHAR MdlFlags + pad) */
    VOID *Process;          /* 0x10 (struct _EPROCESS *) */
    PVOID MappedSystemVa;   /* 0x18 */
    PVOID StartVa;          /* 0x20 */
    ULONG ByteCount;        /* 0x28 */
    ULONG ByteOffset;       /* 0x2C */
} MDL_X64, *PMDL_X64;

/* MM_PAGE_PRIORITY (wdm.h): the mapping-failure tolerance for
 * MmGetSystemAddressForMdlSafe. NormalPagePriority is the conventional
 * choice for non-critical local-filesystem requests. */
#define LowPagePriority    0
#define NormalPagePriority 16
#define HighPagePriority   32

/* ---- DRIVER_OBJECT (x64 layout, from ReactOS iotypes.h) ----
 * Type(2) Size(2) DeviceObject(8) Flags(4) pad(4) DriverStart(8)
 * DriverSize(4) pad(4) DriverSection(8) DriverExtension(8)
 * DriverName(16) HardwareDatabase(8) FastIoDispatch(8) DriverInit(8)
 * DriverStartIo(8) DriverUnload(8) MajorFunction[28](8 each)
 * => MajorFunction[0] @ 0x70, DriverUnload @ 0x68.
 */
typedef struct _DRIVER_OBJECT_X64 {
    CSHORT Type;   /* 0x00 */
    USHORT Size;   /* 0x02 */
    struct _DEVICE_OBJECT_X64 *DeviceObject; /* 0x08 */
    ULONG Flags;   /* 0x10 */
    ULONG _pad0;   /* 0x14 */
    PVOID DriverStart; /* 0x18 */
    ULONG DriverSize;  /* 0x20 */
    ULONG _pad1;       /* 0x24 */
    PVOID DriverSection; /* 0x28 */
    VOID *DriverExtension; /* 0x30 */
    UNICODE_STRING DriverName; /* 0x38 */
    UNICODE_STRING *HardwareDatabase; /* 0x48 */
    VOID *FastIoDispatch; /* 0x50 */
    NTSTATUS (*DriverInit)(struct _DRIVER_OBJECT_X64 *, UNICODE_STRING *); /* 0x58 */
    VOID (*DriverStartIo)(struct _DEVICE_OBJECT_X64 *, struct _IRP_X64 *); /* 0x60 */
    VOID (*DriverUnload)(struct _DRIVER_OBJECT_X64 *); /* 0x68 */
    NTSTATUS (*MajorFunction[28])(struct _DEVICE_OBJECT_X64 *, struct _IRP_X64 *); /* 0x70 */
} DRIVER_OBJECT_X64, *PDRIVER_OBJECT_X64;

typedef NTSTATUS (*SPOOF_DRIVER_ADD_DEVICE)(PDRIVER_OBJECT_X64, PDEVICE_OBJECT_X64);

typedef struct _DRIVER_EXTENSION_X64 {
    PDRIVER_OBJECT_X64 DriverObject; /* 0x00 */
    SPOOF_DRIVER_ADD_DEVICE AddDevice; /* 0x08 */
    ULONG Count; /* 0x10 */
    UNICODE_STRING ServiceKeyName; /* 0x18 */
} DRIVER_EXTENSION_X64, *PDRIVER_EXTENSION_X64;

/* ---- IRP stack-location helpers (inline forms of the WDK macros) ---- */
#define SL_INVOKE_ON_CANCEL  0x20
#define SL_INVOKE_ON_SUCCESS 0x40
#define SL_INVOKE_ON_ERROR   0x80
#define SL_PENDING_RETURNED  0x01
#define DO_DEVICE_INITIALIZING 0x00000080
#define DO_POWER_INRUSH      0x00004000

static inline PIO_STACK_LOCATION_X64 SpoofCurSL(PIRP_X64 Irp) {
    return Irp->Tail.Overlay.u2.CurrentStackLocation;
}
static inline PIO_STACK_LOCATION_X64 SpoofNextSL(PIRP_X64 Irp) {
    return Irp->Tail.Overlay.u2.CurrentStackLocation - 1;
}
/* Skip this driver's stack location when passing down (lower sees same slot).
 * Pre-increment: IoCallDriver/PoCallDriver decrement CurrentLocation and
 * CurrentStackLocation internally before dispatching to the next driver.
 * (The next lower slot's address is CSL-1 for CopySL/SetCompletion, which do
 * not go through IoCallDriver.) */
static inline VOID SpoofSkipSL(PIRP_X64 Irp) {
    Irp->CurrentLocation++;
    Irp->Tail.Overlay.u2.CurrentStackLocation++;
}
/* Copy the parameters for the next lower driver (leaves completion fields clear). */
static inline VOID SpoofCopySL(PIRP_X64 Irp) {
    PIO_STACK_LOCATION_X64 Src = SpoofCurSL(Irp);
    PIO_STACK_LOCATION_X64 Dst = SpoofNextSL(Irp);
    const UCHAR *S = (const UCHAR *)Src;
    UCHAR *D = (UCHAR *)Dst;
    ULONG i;
    for (i = 0; i < __builtin_offsetof(IO_STACK_LOCATION_X64, CompletionRoutine); i++) {
        D[i] = S[i];
    }
    Dst->Control = 0;
    Dst->CompletionRoutine = 0;
    Dst->Context = 0;
}
/* Arm a completion routine in the next lower stack location. */
static inline VOID SpoofSetCompletion(PIRP_X64 Irp,
    NTSTATUS (*Routine)(PDEVICE_OBJECT_X64, PIRP_X64, PVOID), PVOID Context) {
    PIO_STACK_LOCATION_X64 Next = SpoofNextSL(Irp);
    Next->CompletionRoutine = Routine;
    Next->Context = Context;
    Next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
}
static inline VOID SpoofMarkPending(PIRP_X64 Irp) {
    SpoofCurSL(Irp)->Control |= SL_PENDING_RETURNED;
}

/* ---- kernel API prototypes (resolved from ntoskrnl at load time) ---- */
extern ULONG DbgPrintEx(int ComponentId, int Level, const char *Fmt, ...);
extern VOID DbgPrint(const char *Fmt, ...);
extern PVOID ExAllocatePoolWithTag(int PoolType, ULONG Size, ULONG Tag);
extern VOID ExFreePoolWithTag(PVOID P, ULONG Tag);
extern NTSTATUS IoCreateDevice(PDRIVER_OBJECT_X64 DriverObject,
    ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName,
    ULONG DeviceType, ULONG DeviceCharacteristics,
    BOOLEAN Exclusive, struct _DEVICE_OBJECT_X64 **DeviceObject);
extern VOID IoDeleteDevice(struct _DEVICE_OBJECT_X64 *DeviceObject);
extern NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName,
    PUNICODE_STRING DeviceName);
extern VOID IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName);
extern VOID IoCompleteRequest(struct _IRP_X64 *Irp, UCHAR PriorityBoost);
extern VOID RtlInitUnicodeString(PUNICODE_STRING DestinationString,
    PCWSTR SourceString);
extern NTSTATUS RtlUpcaseUnicodeString(PUNICODE_STRING DestinationString,
    PCUNICODE_STRING SourceString, BOOLEAN AllocateDestinationString);
extern LONG RtlCompareUnicodeString(PCUNICODE_STRING String1,
    PCUNICODE_STRING String2, BOOLEAN CaseInSensitive);
extern NTSTATUS RtlAppendUnicodeToString(PUNICODE_STRING Destination,
    PCWSTR Source);
extern NTSTATUS RtlAppendUnicodeStringToString(PUNICODE_STRING Destination,
    PCUNICODE_STRING Source);
extern VOID RtlCopyUnicodeString(PUNICODE_STRING DestinationString,
    PCUNICODE_STRING SourceString);
extern NTSTATUS ZwCreateKey(PVOID *KeyHandle, ULONG DesiredAccess,
    VOID *ObjectAttributes, ULONG TitleIndex, PUNICODE_STRING Class,
    ULONG CreateOptions, PVOID *Disposition);
extern NTSTATUS ZwOpenKey(PVOID *KeyHandle, ULONG DesiredAccess,
    VOID *ObjectAttributes);
extern NTSTATUS ZwSetValueKey(PVOID KeyHandle, PUNICODE_STRING ValueName,
    ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize);
extern NTSTATUS ZwQueryValueKey(PVOID KeyHandle, PUNICODE_STRING ValueName,
    int KeyValueInformationClass, PVOID KeyValueInformation,
    ULONG Length, PULONG ResultLength);
extern NTSTATUS ZwDeleteValueKey(PVOID KeyHandle, PUNICODE_STRING ValueName);
extern VOID ZwClose(PVOID KeyHandle);
extern NTSTATUS ZwQueryInformationFile(PVOID FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
    ULONG Length, int FileInformationClass);
extern NTSTATUS IoBuildDeviceIoControlRequest(ULONG IoControlCode,
    struct _DEVICE_OBJECT_X64 *DeviceObject, PVOID InputBuffer,
    ULONG InputBufferLength, PVOID SystemBuffer,
    ULONG SystemBufferLength, BOOLEAN InternalDeviceIoControl,
    VOID *Event, struct _IRP_X64 **Irp);
extern LONG IoCallDriver(struct _DEVICE_OBJECT_X64 *DeviceObject,
    struct _IRP_X64 *Irp);
extern VOID KeStallExecutionProcessor(ULONG Microseconds);
/* MmMapIoSpace takes PHYSICAL_ADDRESS BY VALUE (8-byte union on x64),
 * per the real SDK wdm.h. IRQL <= DISPATCH_LEVEL required. */
extern PVOID MmMapIoSpace(PHYSICAL_ADDRESS PhysicalAddress,
    ULONG_PTR NumberOfBytes, int CacheType);
extern VOID MmUnmapIoSpace(PVOID BaseAddress, ULONG_PTR NumberOfBytes);
/* Returns a system VA for an MDL, mapping it if needed; NULL on failure.
 * IRQL <= DISPATCH_LEVEL (safe from an IRP completion routine). */
extern PVOID MmGetSystemAddressForMdlSafe(PMDL_X64 Mdl, ULONG Priority);

/* ---- static asserts: pin the x64 layouts we depend on ----
 * All values verified against the real Windows WDK (zig's bundled
 * any-windows-any/ddk/wdm.h) with _Static_assert probes: sizeof(IRP)=0xD0,
 * sizeof(IO_STACK_LOCATION)=0x48, CurrentStackLocation @0xB8, ISL DeviceObject
 * @0x28. An earlier revision used KIRQL=int (real: UCHAR) and a 0x28-byte ISL
 * parameters union (real: 0x20), which shifted CurrentStackLocation to 0xC0 and
 * inflated sizeof(IRP) to 0xD8 — corrupting every ISL read at runtime. */
typedef char ntddk_min_assert_irp_size[(sizeof(IRP_X64) == 0xD0) ? 1 : -1];
typedef char ntddk_min_assert_irp_sysbuf[
    (__builtin_offsetof(IRP_X64, AssociatedIrp.SystemBuffer) == 0x18) ? 1 : -1];
typedef char ntddk_min_assert_irp_userbuf[
    (__builtin_offsetof(IRP_X64, UserBuffer) == 0x70) ? 1 : -1];
typedef char ntddk_min_assert_irp_tail[
    (__builtin_offsetof(IRP_X64, Tail) == 0x78) ? 1 : -1];
typedef char ntddk_min_assert_irp_csl[
    (__builtin_offsetof(IRP_X64, Tail.Overlay.u2.CurrentStackLocation) == 0xB8) ? 1 : -1];
typedef char ntddk_min_assert_isl_iocode[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, Parameters.DeviceIoControl.IoControlCode) == 0x18) ? 1 : -1];
typedef char ntddk_min_assert_isl_inlen[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, Parameters.DeviceIoControl.InputBufferLength) == 0x10) ? 1 : -1];
typedef char ntddk_min_assert_isl_outlen[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, Parameters.DeviceIoControl.OutputBufferLength) == 0x08) ? 1 : -1];
typedef char ntddk_min_assert_isl_type3[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, Parameters.DeviceIoControl.Type3InputBuffer) == 0x20) ? 1 : -1];
typedef char ntddk_min_assert_isl_size[
    (sizeof(IO_STACK_LOCATION_X64) == 0x48) ? 1 : -1];
typedef char ntddk_min_assert_isl_devobj[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, DeviceObject) == 0x28) ? 1 : -1];
typedef char ntddk_min_assert_isl_fileobj[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, FileObject) == 0x30) ? 1 : -1];
typedef char ntddk_min_assert_isl_completion[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, CompletionRoutine) == 0x38) ? 1 : -1];
typedef char ntddk_min_assert_isl_context[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, Context) == 0x40) ? 1 : -1];
typedef char ntddk_min_assert_do_mf[
    (__builtin_offsetof(DRIVER_OBJECT_X64, MajorFunction[0]) == 0x70) ? 1 : -1];
typedef char ntddk_min_assert_do_unload[
    (__builtin_offsetof(DRIVER_OBJECT_X64, DriverUnload) == 0x68) ? 1 : -1];
typedef char ntddk_min_assert_do_name[
    (__builtin_offsetof(DRIVER_OBJECT_X64, DriverName) == 0x38) ? 1 : -1];
typedef char ntddk_min_assert_unicode_len[
    (sizeof(UNICODE_STRING) == 16) ? 1 : -1];
typedef char ntddk_min_assert_do_flags[
    (__builtin_offsetof(DEVICE_OBJECT_X64, Flags) == 0x30) ? 1 : -1];
typedef char ntddk_min_assert_do_chars[
    (__builtin_offsetof(DEVICE_OBJECT_X64, Characteristics) == 0x34) ? 1 : -1];
typedef char ntddk_min_assert_do_ext[
    (__builtin_offsetof(DEVICE_OBJECT_X64, DeviceExtension) == 0x40) ? 1 : -1];
typedef char ntddk_min_assert_objattr_size[
    (sizeof(OBJECT_ATTRIBUTES_X64) == 0x30) ? 1 : -1];
typedef char ntddk_min_assert_objattr_name[
    (__builtin_offsetof(OBJECT_ATTRIBUTES_X64, ObjectName) == 0x10) ? 1 : -1];
typedef char ntddk_min_assert_kvpi_data[
    (__builtin_offsetof(KEY_VALUE_PARTIAL_INFORMATION_X64, Data) == 0x0C) ? 1 : -1];
typedef char ntddk_min_assert_physaddr_size[
    (sizeof(PHYSICAL_ADDRESS) == 8) ? 1 : -1];
typedef char ntddk_min_assert_devobj_align[
    (__builtin_offsetof(DEVICE_OBJECT_X64, AlignmentRequirement) == 0x98) ? 1 : -1];
typedef char ntddk_min_assert_drv_ext_adddev[
    (__builtin_offsetof(DRIVER_EXTENSION_X64, AddDevice) == 0x08) ? 1 : -1];
typedef char ntddk_min_assert_queryid_off[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, Parameters.QueryId.IdType) == 0x08) ? 1 : -1];
typedef char ntddk_min_assert_isl_completion_off[
    (__builtin_offsetof(IO_STACK_LOCATION_X64, CompletionRoutine) == 0x38) ? 1 : -1];
typedef char ntddk_min_assert_mdl_size[(sizeof(MDL_X64) == 0x30) ? 1 : -1];
typedef char ntddk_min_assert_mdl_mappedva[
    (__builtin_offsetof(MDL_X64, MappedSystemVa) == 0x18) ? 1 : -1];
typedef char ntddk_min_assert_mdl_bytecount[
    (__builtin_offsetof(MDL_X64, ByteCount) == 0x28) ? 1 : -1];

/* ---- Plug and Play minor function codes ---- */
#define IRP_MN_START_DEVICE            0x00
#define IRP_MN_QUERY_REMOVE_DEVICE     0x01
#define IRP_MN_REMOVE_DEVICE           0x02
#define IRP_MN_CANCEL_REMOVE_DEVICE    0x03
#define IRP_MN_STOP_DEVICE             0x04
#define IRP_MN_QUERY_STOP_DEVICE       0x05
#define IRP_MN_CANCEL_STOP_DEVICE      0x06
#define IRP_MN_QUERY_CAPABILITIES      0x09
#define IRP_MN_QUERY_ID                0x13
#define IRP_MN_SURPRISE_REMOVAL        0x17

/* BUS_QUERY_ID_TYPE values carried in Parameters.QueryId.IdType */
#define BUS_QUERY_DEVICE_ID            0
#define BUS_QUERY_HARDWARE_IDS         1
#define BUS_QUERY_COMPATIBLE_IDS       2
#define BUS_QUERY_INSTANCE_ID          3
#define BUS_QUERY_DEVICE_SERIAL_NUMBER 4
#define BUS_QUERY_CONTAINER_ID         5

/* ---- storage control codes (winioctl.h / ntddscsi.h, x64-independent) ---- */
#define SPOOF_IOCTL_SCSI_PASS_THROUGH          0x0004D004u
#define SPOOF_IOCTL_SCSI_PASS_THROUGH_DIRECT   0x0004D014u
#define SPOOF_IOCTL_ATA_PASS_THROUGH           0x0004D02Cu
#define SPOOF_IOCTL_ATA_PASS_THROUGH_DIRECT    0x0004D030u
#define SPOOF_IOCTL_STORAGE_QUERY_PROPERTY     0x002D1400u
#define SPOOF_IOCTL_STORAGE_PROTOCOL_COMMAND   0x002DD3C0u
#define SPOOF_IOCTL_STORAGE_FIRMWARE_GET_INFO  0x002D1C00u
#define SPOOF_IOCTL_SMART_RCV_DRIVE_DATA       0x0007C088u

#define SPOOF_STORAGE_DEVICE_PROPERTY          0u
#define SPOOF_STORAGE_DEVICE_ID_PROPERTY       2u
#define SPOOF_STORAGE_DEVICE_PROTOCOL_SPECIFIC 50u

#define ATA_FLAGS_DATA_IN  0x02
#define ATA_CMD_IDENTIFY   0xEC
#define ATA_CMD_IDENTIFY_PACKET 0xA1

/* ---- extra kernel imports used by the storage filter ---- */
extern PDEVICE_OBJECT_X64 IoAttachDeviceToDeviceStack(PDEVICE_OBJECT_X64 SourceDevice,
    PDEVICE_OBJECT_X64 TargetDevice);
extern VOID IoDetachDevice(PDEVICE_OBJECT_X64 TargetDevice);
extern VOID ExFreePool(PVOID P);
extern NTSTATUS PoCallDriver(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp);
extern VOID PoStartNextPowerIrp(PIRP_X64 Irp);
/* User-buffer MDL mapping for METHOD_BUFFERED *_DIRECT pass-through IOCTLs
 * (their DataBuffer is a user VA, not an offset inside SystemBuffer). */
extern PMDL_X64 IoAllocateMdl(PVOID VirtualAddress, ULONG Length,
    BOOLEAN SecondaryBuffer, BOOLEAN ChargeQuota, PIRP_X64 Irp);
extern VOID IoFreeMdl(PMDL_X64 Mdl);
extern VOID MmProbeAndLockPages(PMDL_X64 Mdl, KPROCESSOR_MODE AccessMode, int Operation);
extern VOID MmUnlockPages(PMDL_X64 Mdl);

/* ---- extra kernel imports used by the hypervisor shim (driver v3) ----
 * On x64 (Windows 8+) KAFFINITY is a single group-0 mask, one bit per logical
 * processor. KeSetSystemAffinityThreadEx pins the current thread to exactly the
 * CPUs in the mask until KeRevertToUserAffinityThreadEx runs — the standard
 * trick for per-CPU VMX setup from a driver's DriverEntry thread. */
typedef unsigned long long KAFFINITY;
extern ULONG KeQueryActiveProcessorCountEx(USHORT NumberGroup);
extern VOID KeSetSystemAffinityThreadEx(KAFFINITY AffinityMask);
extern VOID KeRevertToUserAffinityThreadEx(VOID);
/* Physical address of any system virtual address, returned BY VALUE (8-byte
 * LARGE_INTEGER on x64). Used to turn the 4KB-aligned pool pages that hold the
 * VMXON region and per-CPU VMCS into the physical addresses VMX requires. */
extern PHYSICAL_ADDRESS MmGetPhysicalAddress(PVOID BaseAddress);

/* Loaded-module list (ntoskrnl exports PsLoadedModuleList). Entry layout:
 * InLoadOrderLinks @0x00, DllBase @0x18, FullImageName @0x28, BaseName @0x30. */
extern PVOID PsLoadedModuleList;
typedef struct _SPOOF_LDR_ENTRY {
    VOID *Flink, *Blink; /* InLoadOrderLinks @0x00 */
    UCHAR Pad0[0x10];
    PVOID DllBase; /* @0x18 */
    UCHAR Pad1[0x08];
    UNICODE_STRING FullImageName; /* @0x28 */
    UNICODE_STRING BaseName;      /* @0x30 */
} SPOOF_LDR_ENTRY, *PSPOOF_LDR_ENTRY;

#endif /* NTDDK_MIN_H */
