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

static NTSTATUS TestDeviceControl(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PIO_STACK_LOCATION_X64 Sl = Irp->Tail.Overlay.u2.CurrentStackLocation;
    ULONG IoControlCode = Sl->Parameters.DeviceIoControl.IoControlCode;
    ULONG InLen = Sl->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutLen = Sl->Parameters.DeviceIoControl.OutputBufferLength;
    PSPOOF_TEST_EXTENSION Ext =
        (PSPOOF_TEST_EXTENSION)DeviceObject->DeviceExtension;
    NTSTATUS Status = STATUS_SUCCESS;
    ULONG Info = 0;

    Ext->IOCTLCount++;

    switch (IoControlCode) {
    case IOCTL_SPOOF_TEST_PING: {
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
    default:
        Status = STATUS_INVALID_DEVICE_REQUEST;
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
