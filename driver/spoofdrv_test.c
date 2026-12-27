/*
 * spoofdrv_test.c — Spoofer kernel-driver pipeline test.
 *
 * Proves the zig+clang WDK-less toolchain produces a .sys that real Windows
 * will: load (DriverEntry), expose a device + symbolic link, dispatch
 * IOCTLs (METHOD_BUFFERED round-trip), and unload (DriverUnload).
 *
 * IOCTLs (FILE_DEVICE_UNKNOWN = 0x22, METHOD_BUFFERED, FILE_ANY_ACCESS):
 *   PING (function 0x800): driver returns magic+counter, proving dispatch +
 *                          system buffer write-back.
 *   ECHO (function 0x801): driver copies the input buffer back verbatim,
 *                          proving buffered input arrives intact.
 *   INFO (function 0x802): driver returns its identity struct, proving larger
 *                          structured output works.
 *
 * Build (from repo root, macOS or Windows):
 *   see scripts/build_driver.sh
 */
#include "ntddk_min.h"

#define IOCTL_SPOOF_TEST_PING \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_TEST_ECHO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_TEST_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_TEST_DUMP \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SPOOF_TEST_PING_MAGIC 0x50544947u /* "PTIG" little-endian-ish */
#define SPOOF_TEST_INFO_MAGIC 0x494e464fu /* "FINI" */
#define SPOOF_TEST_DRIVER_VERSION 1u
#define SPOOF_TEST_NAME L"SpooferTest"
#define SPOOF_TEST_DEVICE_NAME L"\\Device\\SpooferTest"
#define SPOOF_TEST_LINK_NAME L"\\DosDevices\\SpooferTest"
#define SPOOF_TEST_TAG 0x53704454u /* 'SpdT' */

typedef struct _SPOOF_TEST_PING {
    ULONG Magic;
    ULONG Counter;
} SPOOF_TEST_PING, *PSPOOF_TEST_PING;

typedef struct _SPOOF_TEST_ECHO {
    ULONG Length;
    CHAR Data[64];
} SPOOF_TEST_ECHO, *PSPOOF_TEST_ECHO;

typedef struct _SPOOF_TEST_INFO {
    ULONG Magic;
    ULONG Version;
    ULONG IOCTLCount;
    CHAR Name[16];
} SPOOF_TEST_INFO, *PSPOOF_TEST_INFO;

/*
 * DUMP: runtime ground truth for the IRP/ISL layout investigation. Returns the
 * raw bytes the driver actually read for the current stack location, the
 * resolved DeviceIoControl fields, and the dispatch pointers, so a harness can
 * tell apart "ISL layout wrong" from "dispatch never reached".
 */
typedef struct _SPOOF_TEST_DUMP {
    ULONG Magic;             /* 0x00: distinct marker, e.g. "DUMP" */
    ULONG ResolvedCode;      /* 0x04: IoControlCode as the driver read it */
    ULONG InLen;             /* 0x08: InputBufferLength */
    ULONG OutLen;            /* 0x0C: OutputBufferLength */
    ULONG MajorFn;           /* 0x10: ISL MajorFunction byte (+ Minor<<8) */
    ULONG IrpType;           /* 0x14: IRP.Type (IO_TYPE_IRP = 6) */
    ULONG_PTR IslPtr;        /* 0x18: CurrentStackLocation pointer the driver read */
    ULONG_PTR MfDevCtrl;     /* 0x20: DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] */
    ULONG_PTR IrpBase;       /* 0x28: the IRP pointer itself */
    ULONG IrpSize;           /* 0x30: IRP.Size */
    ULONG IrpStackCount;     /* 0x34: IRP.StackCount */
    ULONG IrpCurrentLocation;/* 0x38: IRP.CurrentLocation */
    ULONG IrpFlags;          /* 0x3C: IRP.Flags */
    ULONG_PTR CslField;      /* 0x40: raw pointer stored at IrpBase+0xB8 (CurrentStackLocation field) */
    ULONG_PTR ExpectedIsl;   /* 0x48: IrpBase + sizeof(IRP_X64) — where OUR layout says the slot lives */
    ULONG IoStatus;          /* 0x50: IRP.IoStatus.Status (low 32) */
    ULONG _padStatus;        /* 0x54 */
    ULONG_PTR IoInfo;        /* 0x58: IRP.IoStatus.Information */
    ULONG_PTR SysBuf;        /* 0x60: IRP.AssociatedIrp.SystemBuffer */
    CHAR RawIsl[80];         /* 0x68: first 0x50 bytes at IslPtr (what the driver actually dereferenced) */
    CHAR RawExpected[80];    /* 0xB8: first 0x50 bytes at ExpectedIsl (the in-IRP slot per our layout) */
} SPOOF_TEST_DUMP, *PSPOOF_TEST_DUMP;

/* Pin the DUMP layout: the Go harness (cmd/drvtest dumpBuf) must mirror these
 * offsets exactly or the diagnostic reads garbage. */
typedef char ntddk_test_assert_dump_size[(sizeof(SPOOF_TEST_DUMP) == 264) ? 1 : -1];
typedef char ntddk_test_assert_dump_islptr[
    (__builtin_offsetof(SPOOF_TEST_DUMP, IslPtr) == 0x18) ? 1 : -1];
typedef char ntddk_test_assert_dump_irpbase[
    (__builtin_offsetof(SPOOF_TEST_DUMP, IrpBase) == 0x28) ? 1 : -1];
typedef char ntddk_test_assert_dump_rawisl[
    (__builtin_offsetof(SPOOF_TEST_DUMP, RawIsl) == 0x68) ? 1 : -1];
typedef char ntddk_test_assert_dump_rawexp[
    (__builtin_offsetof(SPOOF_TEST_DUMP, RawExpected) == 0xB8) ? 1 : -1];

typedef struct _SPOOF_TEST_EXTENSION {
    ULONG Counter;
    ULONG IOCTLCount;
    BOOLEAN Linked;
} SPOOF_TEST_EXTENSION, *PSPOOF_TEST_EXTENSION;

static PDRIVER_OBJECT_X64 g_DriverObject = 0;
static PDEVICE_OBJECT_X64 g_DeviceObject = 0;
static UNICODE_STRING g_DeviceName;
static UNICODE_STRING g_LinkName;

/*
 * Create/Close/Cleanup complete the IRP the canonical WDM way: set
 * IoStatus.Status (the I/O manager reads it back for synchronous IRPs) and
 * call IoCompleteRequest. Returning STATUS_SUCCESS without completing is
 * tolerated for some IRP types, but completing explicitly is what every
 * documented driver does and removes any loader-version doubt.
 */
static NTSTATUS TestCreate(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    (void)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS TestClose(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    (void)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS TestCleanup(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    (void)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/*
 * FillDump snapshots everything the harness needs to tell the three DUMP faults
 * apart: the resolved IOCTL fields, the ISL pointer, the IRP pointer, and the
 * IRP-level state (Type/Size/StackCount/CurrentLocation/Flags). The decisive
 * check is IslPtr - IrpBase: for a StackSize=1 device the single ISL slot lives
 * at IRP+0xD0, so a correct dispatch reads IslPtr - IrpBase == 0xD0. Anything
 * else means the CurrentStackLocation pointer does not point where we think.
 */
static VOID FillDump(PSPOOF_TEST_DUMP D, PIRP_X64 Irp, PIO_STACK_LOCATION_X64 Sl,
    ULONG Code, ULONG InLen, ULONG OutLen, ULONG Magic) {
    ULONG n;
    /* The in-IRP slot per OUR layout: IRP base + sizeof(IRP_X64). For a
     * StackSize=1 device the single ISL lives exactly here, so a correct
     * dispatch has IslPtr == ExpectedIsl and RawIsl == RawExpected. Any other
     * relationship localizes the fault: IslPtr!=IrpBase means
     * CurrentStackLocation was set elsewhere; RawIsl!=RawExpected with equal
     * pointers means we are reading a stale/recycled slot. */
    const CHAR *Expected = (const CHAR *)((const CHAR *)Irp + sizeof(IRP_X64));
    D->Magic = Magic;
    D->ResolvedCode = Code;
    D->InLen = InLen;
    D->OutLen = OutLen;
    D->MajorFn = (ULONG)Sl->MajorFunction | ((ULONG)Sl->MinorFunction << 8);
    D->IrpType = (ULONG)Irp->Type;
    D->IslPtr = (ULONG_PTR)Sl;
    D->MfDevCtrl = g_DriverObject
        ? (ULONG_PTR)g_DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL]
        : 0;
    D->IrpBase = (ULONG_PTR)Irp;
    D->IrpSize = (ULONG)Irp->Size;
    D->IrpStackCount = (ULONG)(CHAR)Irp->StackCount;
    D->IrpCurrentLocation = (ULONG)(CHAR)Irp->CurrentLocation;
    D->IrpFlags = Irp->Flags;
    D->CslField = (ULONG_PTR)Irp->Tail.Overlay.u2.CurrentStackLocation;
    D->ExpectedIsl = (ULONG_PTR)Expected;
    D->IoStatus = (ULONG)Irp->IoStatus.Status;
    D->IoInfo = (ULONG_PTR)Irp->IoStatus.Information;
    D->SysBuf = (ULONG_PTR)Irp->AssociatedIrp.SystemBuffer;
    for (n = 0; n < sizeof(D->RawIsl); n++) {
        D->RawIsl[n] = ((const CHAR *)Sl)[n];
        D->RawExpected[n] = Expected[n];
    }
}

static NTSTATUS TestDeviceControl(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PIO_STACK_LOCATION_X64 Sl = Irp->Tail.Overlay.u2.CurrentStackLocation;
    ULONG IoControlCode = Sl->Parameters.DeviceIoControl.IoControlCode;
    ULONG InLen = Sl->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutLen = Sl->Parameters.DeviceIoControl.OutputBufferLength;
    PSPOOF_TEST_EXTENSION Ext =
        (PSPOOF_TEST_EXTENSION)DeviceObject->DeviceExtension;
    NTSTATUS Status = STATUS_SUCCESS;
    ULONG Info = 0;

    switch (IoControlCode) {
    case IOCTL_SPOOF_TEST_PING: {
        Ext->IOCTLCount++;
        PSPOOF_TEST_PING Ping = (PSPOOF_TEST_PING)Irp->AssociatedIrp.SystemBuffer;
        if (InLen < sizeof(SPOOF_TEST_PING) || OutLen < sizeof(SPOOF_TEST_PING)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (Ping->Magic != SPOOF_TEST_PING_MAGIC) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        Ext->Counter++;
        Ping->Counter = Ext->Counter;
        Info = sizeof(SPOOF_TEST_PING);
        break;
    }
    case IOCTL_SPOOF_TEST_ECHO: {
        Ext->IOCTLCount++;
        PSPOOF_TEST_ECHO Echo = (PSPOOF_TEST_ECHO)Irp->AssociatedIrp.SystemBuffer;
        ULONG i;
        if (InLen < sizeof(SPOOF_TEST_ECHO) || OutLen < sizeof(SPOOF_TEST_ECHO)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (Echo->Length > 64) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        /* Echo the declared length back; data is already in place because
         * METHOD_BUFFERED copies input into the system buffer. */
        for (i = Echo->Length; i < 64; i++) {
            Echo->Data[i] = '\0';
        }
        Info = sizeof(SPOOF_TEST_ECHO);
        break;
    }
    case IOCTL_SPOOF_TEST_INFO: {
        PSPOOF_TEST_INFO InfoBuf = (PSPOOF_TEST_INFO)Irp->AssociatedIrp.SystemBuffer;
        if (OutLen < sizeof(SPOOF_TEST_INFO)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        InfoBuf->Magic = SPOOF_TEST_INFO_MAGIC;
        InfoBuf->Version = SPOOF_TEST_DRIVER_VERSION;
        InfoBuf->IOCTLCount = Ext->IOCTLCount;
        /* Copy the name as ASCII for easy Go-side comparison. */
        {
            const WCHAR *w = SPOOF_TEST_NAME;
            ULONG n;
            for (n = 0; n < 15 && w[n] != 0; n++) {
                InfoBuf->Name[n] = (CHAR)w[n];
            }
            InfoBuf->Name[n] = '\0';
        }
        Info = sizeof(SPOOF_TEST_INFO);
        break;
    }
    case IOCTL_SPOOF_TEST_DUMP: {
        PSPOOF_TEST_DUMP Dump;
        if (OutLen < sizeof(SPOOF_TEST_DUMP)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        Dump = (PSPOOF_TEST_DUMP)Irp->AssociatedIrp.SystemBuffer;
        FillDump(Dump, Irp, Sl, IoControlCode, InLen, OutLen, 0x504d5544u);
        Info = sizeof(SPOOF_TEST_DUMP);
        break;
    }
    default:
        /*
         * Unmatched IOCTL code — diagnostic path. Two sub-cases:
         *
         *  1. The caller asked for a dump-sized output buffer (OutLen >= 264).
         *     METHOD_BUFFERED sizes the system buffer max(In, Out), so it is
         *     valid here. Fill it with what the driver actually read (the
         *     resolved IoControlCode, the ISL pointer, the raw ISL bytes) and
         *     answer SUCCESS with Information = sizeof(dump).
         *
         *     Returning SUCCESS here is ESSENTIAL, not cosmetic: the I/O
         *     manager copies the system buffer back to the user buffer only on
         *     a non-error status (IopCompleteRequest gates the copy on
         *     !NT_ERROR(IoStatus.Status); ReactOS ntoskrnl/io/iomgr/irp.c).
         *     If this branch returned STATUS_INVALID_DEVICE_REQUEST, the
         *     diagnostic would be written to the system buffer and then thrown
         *     away, and the harness could not tell "dispatch reached but the
         *     code arrived corrupted" from "dispatch never reached". With
         *     SUCCESS, a matched DUMP request that still lands here proves the
         *     switch comparison itself failed, and ResolvedCode/RawIsl show
         *     exactly what the driver read instead.
         *
         *  2. The caller did NOT ask for a dump buffer (e.g. the stage-5 PING,
         *     whose 8-byte output buffer cannot hold the 264-byte dump). There is
         *     nowhere to put the diagnostic and the copy-back is suppressed by
         *     the error status anyway, so just answer with the truthful
         *     STATUS_INVALID_DEVICE_REQUEST ("Incorrect function"). The
         *     harness distinguishes the two sub-cases by whether the stage-4b
         *     DUMP request (120-byte buffer) succeeded.
         */
        if (OutLen >= sizeof(SPOOF_TEST_DUMP)) {
            PSPOOF_TEST_DUMP Dump = (PSPOOF_TEST_DUMP)Irp->AssociatedIrp.SystemBuffer;
            FillDump(Dump, Irp, Sl, IoControlCode, InLen, OutLen, 0x4445464cu);
            Info = sizeof(SPOOF_TEST_DUMP);
            /* Status stays STATUS_SUCCESS on purpose — see comment above. */
        } else {
            Status = STATUS_INVALID_DEVICE_REQUEST;
        }
        break;
    }

    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static VOID TestUnload(PDRIVER_OBJECT_X64 DriverObject) {
    DbgPrintEx(78, 0, "Spoofer test driver: unload\n");
    if (g_DeviceObject) {
        PSPOOF_TEST_EXTENSION Ext =
            (PSPOOF_TEST_EXTENSION)g_DeviceObject->DeviceExtension;
        if (Ext && Ext->Linked) {
            IoDeleteSymbolicLink(&g_LinkName);
        }
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = 0;
    }
    (void)DriverObject;
}

/*
 * __declspec(dllexport): kernel loaders (Windows IopLoadDriverImage, ReactOS
 * MmLoadSystemImage) find DriverEntry via AddressOfEntryPoint, never the export
 * table — but manual mappers and PE parsers (kdmapper-style cheat loaders,
 * anti-cheat image scanners) commonly resolve DriverEntry by export name.
 * Emitting the export is free at load time and removes that failure mode.
 */
__declspec(dllexport)
NTSTATUS DriverEntry(PDRIVER_OBJECT_X64 DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS Status;
    PDEVICE_OBJECT_X64 DeviceObject = 0;
    PSPOOF_TEST_EXTENSION Ext = 0;

    (void)RegistryPath;
    g_DriverObject = DriverObject;

    RtlInitUnicodeString(&g_DeviceName, SPOOF_TEST_DEVICE_NAME);
    RtlInitUnicodeString(&g_LinkName, SPOOF_TEST_LINK_NAME);

    /*
     * FILE_AUTOGENERATED_DEVICE_NAME must NOT be set when an explicit
     * DeviceName is passed: IoCreateDevice then mints "\Device\%08lx" and
     * silently discards &g_DeviceName, so the device object lands at
     * \Device\00000001 while the symbolic link below still points at
     * \Device\SpooferTest. The link creation succeeds (targets are resolved
     * lazily), DriverEntry returns SUCCESS, the service goes RUNNING — and
     * the first CreateFile(\\.\SpooferTest) dies with FILE_NOT_FOUND because
     * the link target names no object. That exact failure mode cost this
     * pipeline days; the flag is a PDO convention, not ours.
     */
    Status = IoCreateDevice(DriverObject, sizeof(SPOOF_TEST_EXTENSION),
        &g_DeviceName, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE, &DeviceObject);
    if (Status != STATUS_SUCCESS) {
        DbgPrintEx(78, 0, "Spoofer test driver: IoCreateDevice failed 0x%08X\n",
            (unsigned int)Status);
        return Status;
    }

    Ext = (PSPOOF_TEST_EXTENSION)DeviceObject->DeviceExtension;
    Ext->Counter = 0;
    Ext->IOCTLCount = 0;
    Ext->Linked = FALSE;

    DeviceObject->Flags &= ~(DO_BUFFERED_IO | DO_DIRECT_IO);
    DeviceObject->Flags |= DO_BUFFERED_IO;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = TestCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = TestClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = TestCleanup;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = TestDeviceControl;
    DriverObject->DriverUnload = TestUnload;

    Status = IoCreateSymbolicLink(&g_LinkName, &g_DeviceName);
    if (Status != STATUS_SUCCESS) {
        DbgPrintEx(78, 0, "Spoofer test driver: IoCreateSymbolicLink failed 0x%08X\n",
            (unsigned int)Status);
        IoDeleteDevice(DeviceObject);
        return Status;
    }
    Ext->Linked = TRUE;

    g_DeviceObject = DeviceObject;
    DbgPrintEx(78, 0, "Spoofer test driver: loaded (version %u)\n",
        (unsigned int)SPOOF_TEST_DRIVER_VERSION);
    return STATUS_SUCCESS;
}
