/*
 * spoofdrv.c — msfirmware.sys: boot-time identity driver.
 *
 * Two roles in one image:
 *   1. Control device (\Device\msfirmware, \\.\msfirmware) used by spoofer.exe
 *      for STATUS / READTABLE / APPLY / RESTORE IOCTLs. It maps the SMBIOS
 *      structure table, patches it in memory and re-applies the boot plan from
 *      its service-key "DriverData" value at DriverEntry, before anti-cheat
 *      drivers load. It also writes the CPU identity values under
 *      HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 (the kernel rebuilds
 *      that volatile key from CPUID every boot, so a userland write is lost).
 *   2. DiskDrive class upper filter (see storageflt.c) that rewrites the disk
 *      identity every storage read path returns (descriptors, SCSI/ATA/NVMe
 *      queries, PnP query-id). The storage table lives in the same DriverData
 *      value.
 *
 * Unified boot plan ("DriverData", REG_BINARY, XOR-obfuscated on disk):
 *   "SPD2" | u32 version (3) | u32 sectionCount
 *   per section: u32 type | u32 length | bytes[length]
 *     type 1: SMBIOS byte-patch plan (SPPT, internal/smbios/ser.go)
 *     type 2: storage rewrite table   (SPST, internal/spoof/storage.go)
 *     type 3: CPU registry values     (SCPU, internal/spoof/driverplan.go)
 *     type 4: CPUID leaf overrides    (SCPD, internal/spoof/cpuid.go)
 *     type 5: PCI config overrides    (SCFG, internal/spoof/pciconfig.go)
 *     type 6: USB serial descriptors  (SUSB, internal/spoof/usbserial.go)
 *     type 7: GPU identity + EDID     (SGPU, internal/spoof/gpuident.go)
 *
 * IOCTLs (FILE_DEVICE_UNKNOWN = 0x22, METHOD_BUFFERED, FILE_ANY_ACCESS):
 *   STATUS    (0x800): driver + SMBIOS + hypervisor state.
 *   READTABLE (0x801): raw SMBIOS table bytes (two-pass BUFFER_TOO_SMALL).
 *   APPLY     (0x802): input = plain SPD2 envelope; applies all sections live.
 *   RESTORE   (0x803): reverts the SMBIOS table, clears all plans.
 *   PCICONFIG (0x804): read/write one PCI config DWORD (SPOOF_PCI_CONFIG_REQ).
 */
#include "spoofdrv.h"

#define IOCTL_SPOOF_SMBIOS_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS_READTABLE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS_APPLY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS_RESTORE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_PCI_CONFIG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_HIDE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SPOOF_DRIVER_VERSION 3u
#define SPOOF_DRIVER_NAME        L"msfirmware"
#define SPOOF_DRIVER_DEVICE_NAME L"\\Device\\msfirmware"
#define SPOOF_DRIVER_LINK_NAME   L"\\DosDevices\\msfirmware"
#ifndef SPOOF_DRIVER_TAG
#define SPOOF_DRIVER_TAG 0x46525053u /* 'SPRF' */
#endif
#define SPOOF_SMBIOS_TAG 0x466f7053u /* 'SopF' */

#define SPOOF_PLAN_VALUE L"D2"
#define SPOOF_DATA_MAGIC0 'S'
#define SPOOF_DATA_MAGIC1 'P'
#define SPOOF_DATA_MAGIC2 'D'
#define SPOOF_DATA_MAGIC3 '2'
#define SPOOF_DATA_VERSION 3u
#define SPOOF_SECTION_SMBIOS  1u
#define SPOOF_SECTION_STORAGE 2u
#define SPOOF_SECTION_CPU     3u
#define SPOOF_SECTION_CPUID   4u
#define SPOOF_SECTION_PCI     5u
#define SPOOF_SECTION_USB     6u
#define SPOOF_SECTION_GPU     7u
#define SPOOF_SECTION_ACPI    8u
#define SPOOF_SECTION_MSDM    9u
#define SPOOF_SECTION_MONITOR 10u
#define SPOOF_SECTION_BIOS    11u
#define SPOOF_SECTION_GPUUUID 12u

#define SPOOF_CPU_PLAN_MAGIC0 'S'
#define SPOOF_CPU_PLAN_MAGIC1 'C'
#define SPOOF_CPU_PLAN_MAGIC2 'P'
#define SPOOF_CPU_PLAN_MAGIC3 'U'
#define SPOOF_CPU_PLAN_VERSION 1u

/* Serialized SMBIOS patch plan (SPPT, internal/smbios/ser.go). */
#define SPOOF_PLAN_MAGIC   0x54505053u /* 'SPPT' little-endian */
#define SPOOF_PLAN_VERSION 1u
#define SPOOF_PLAN_HEADER_SIZE 16u

/* STATUS output magic: 'SSTS' little-endian. */
#define SPOOF_STATUS_MAGIC 0x53545353u

/* Entry-point scan window (Linux drivers/firmware/dmi_scan.c). */
#define SMBIOS_SCAN_START 0xF0000
#define SMBIOS_SCAN_SIZE  0x10000
#define SMBIOS_TABLE_MAX (1u << 20)

typedef struct _SPOOF_PLAN_HEADER {
    ULONG Magic;
    ULONG Version;
    ULONG Count;
    ULONG Reserved;
} SPOOF_PLAN_HEADER, *PSPOOF_PLAN_HEADER;

typedef struct _SPOOF_SMBIOS_STATUS {
    ULONG Magic;        /* SPOOF_STATUS_MAGIC */
    ULONG Version;      /* driver version */
    ULONG Patched;      /* 1 = SMBIOS patches currently applied */
    ULONG PatchCount;   /* entries in the applied SMBIOS plan */
    ULONG TableLength;  /* mapped table size */
    ULONG EntryVersion; /* major<<16 | minor<<8 | docbf (from the EP) */
    ULONG TablePhysLow; /* physical address of the table, low dword */
    ULONG TablePhysHigh;
    ULONG LastError;    /* NTSTATUS of the last failed operation, 0 = none */
    ULONG Reserved;
    /* v3 additions (append-only so existing prefix stays stable) */
    ULONG HvSupported;
    ULONG HvVmlaunched;
    ULONG HvCpuIdCount;
    ULONG HvPciCount;
    ULONG HvReason;
    ULONG HvReserved;
    ULONG UsbCount;
    ULONG GpuCount;
    ULONG Reserved2;
    ULONG Reserved3;
    /* Append-only runtime-trap proof (filled from SPOOF_HV_STATE). */
    ULONG HvMsrTrapped;
    ULONG HvCrTrapped;
    ULONG HvRdtscTrapped;
    ULONG HvEptEnabled;
    ULONG HvEptDegrades;
} SPOOF_SMBIOS_STATUS, *PSPOOF_SMBIOS_STATUS;

typedef struct _SPOOF_SMBIOS_EXTENSION {
    ULONG Magic;           /* SPOOF_EXT_MAGIC_CONTROL */
    PUCHAR TableBase;      /* MmMapIoSpace mapping of the table */
    ULONG_PTR TablePhys;   /* physical address of the table */
    ULONG TableLength;     /* table size */
    ULONG EntryVersion;    /* from the entry point */
    BOOLEAN Is64BitEP;     /* TRUE when a _SM3_ entry point was used */
    ULONG Patched;         /* 1 = patches applied */
    ULONG PatchCount;      /* entries in the applied plan */
    ULONG LastError;       /* NTSTATUS of the last failure */
    PUCHAR OriginalTable;  /* snapshot for RESTORE */
    ULONG OriginalLength;
    PUCHAR Plan;           /* pool copy of the last applied plan */
    ULONG PlanSize;
    ULONG PlanCount;
} SPOOF_SMBIOS_EXTENSION, *PSPOOF_SMBIOS_EXTENSION;

static PDRIVER_OBJECT_X64 g_DriverObject = 0;
static PDEVICE_OBJECT_X64 g_DeviceObject = 0;
static UNICODE_STRING g_DeviceName;
static UNICODE_STRING g_LinkName;
static PSPOOF_LDR_ENTRY g_LdrEntry = 0;

/* CPU registry boot plan (section 3), kept so a later AddDevice can retry if
 * HKLM\HARDWARE was not populated yet when DriverEntry ran. */
static UCHAR *g_CpuPlan = 0;
static ULONG g_CpuPlanLen = 0;
static BOOLEAN g_CpuApplied = FALSE;
/* BIOS registry boot plan (SBIO, same SCPU wire format). */
static UCHAR *g_BiosPlan = 0;
static ULONG g_BiosPlanLen = 0;
static BOOLEAN g_BiosApplied = FALSE;
/* GPU AdapterUUID boot plan (SGPZ, per-entry key paths). */
static UCHAR *g_GpuUUIDPlan = 0;
static ULONG g_GpuUUIDPlanLen = 0;
static BOOLEAN g_GpuUUIDApplied = FALSE;

/* ---- small endian-safe readers (buffers are byte-addressed, may be unaligned) ---- */
static ULONG ReadU32LE(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}
static USHORT ReadU16LE(const UCHAR *P) {
    return (USHORT)((ULONG)P[0] | ((ULONG)P[1] << 8));
}
static ULONG_PTR ReadU64LE(const UCHAR *P) {
    return (ULONG_PTR)ReadU32LE(P) | ((ULONG_PTR)ReadU32LE(P + 4) << 32);
}
static ULONG ReadBe24(const UCHAR *P) {
    return ((ULONG)P[0] << 16) | ((ULONG)P[1] << 8) | (ULONG)P[2];
}
static VOID ZeroMem(void *P, ULONG Len) {
    UCHAR *B = (UCHAR *)P;
    ULONG i;
    for (i = 0; i < Len; i++) B[i] = 0;
}
static VOID CopyMem(UCHAR *Dst, const UCHAR *Src, ULONG Len) {
    ULONG i;
    for (i = 0; i < Len; i++) Dst[i] = Src[i];
}

static int SmbiosChecksum(const UCHAR *Buf, ULONG Len) {
    ULONG Sum = 0, i;
    for (i = 0; i < Len; i++) Sum += Buf[i];
    return (Sum & 0xFF) == 0;
}
static int MemEqual(const UCHAR *A, const char *Sig, ULONG Len) {
    ULONG i;
    for (i = 0; i < Len; i++) {
        if (A[i] != (UCHAR)Sig[i]) return 0;
    }
    return 1;
}

/* Locate the SMBIOS entry point + structure table (non-EFI fallback). */
static NTSTATUS ScanSmbios(PSPOOF_SMBIOS_EXTENSION Ext) {
    PHYSICAL_ADDRESS Scan;
    UCHAR *Window;
    ULONG i;
    int Found64 = 0, Found32 = 0;
    ULONG_PTR TablePhys = 0;
    ULONG TableLength = 0;
    ULONG EntryVersion = 0;
    UCHAR *Table = 0;

    Ext->TableBase = 0;
    Ext->TablePhys = 0;
    Ext->TableLength = 0;
    Ext->EntryVersion = 0;
    Ext->Is64BitEP = 0;

    Scan.QuadPart = SMBIOS_SCAN_START;
    Window = (UCHAR *)MmMapIoSpace(Scan, SMBIOS_SCAN_SIZE, MmNonCached);
    if (Window == 0) {
        Ext->LastError = (ULONG)STATUS_NO_SUCH_DEVICE;
        return STATUS_NO_SUCH_DEVICE;
    }

    for (i = 0; i + 32 <= SMBIOS_SCAN_SIZE; i += 16) {
        const UCHAR *Ep = Window + i;
        ULONG EpSize;
        if (!MemEqual(Ep, "_SM3_", 5)) continue;
        EpSize = Ep[6];
        if (EpSize < 24 || EpSize > 32) continue;
        if (!SmbiosChecksum(Ep, EpSize)) continue;
        EntryVersion = ReadBe24(Ep + 7);
        TableLength = ReadU32LE(Ep + 12);
        TablePhys = ReadU64LE(Ep + 16);
        Found64 = 1;
        break;
    }

    if (!Found64) {
        for (i = 0; i + 32 <= SMBIOS_SCAN_SIZE; i += 16) {
            const UCHAR *Sm = Window + i;
            const UCHAR *Dmi = Sm + 16;
            ULONG SmSize, SmVer;
            int HaveSm = 0;
            if (MemEqual(Sm, "_SM_", 4)) {
                SmSize = Sm[5];
                if (SmSize >= 30 && SmSize <= 32 && SmbiosChecksum(Sm, SmSize)) {
                    SmVer = (ULONG)(((ULONG)Sm[6] << 8) | (ULONG)Sm[7]);
                    if (SmVer == 0x021F || SmVer == 0x0221) SmVer = 0x0203;
                    else if (SmVer == 0x0233) SmVer = 0x0206;
                    HaveSm = 1;
                }
            }
            if (MemEqual(Dmi, "_DMI_", 5) && SmbiosChecksum(Dmi, 15)) {
                ULONG DmiVer;
                if (HaveSm) DmiVer = SmVer;
                else DmiVer = (ULONG)((Dmi[14] & 0xF0) >> 4) * 10 + (ULONG)(Dmi[14] & 0x0F);
                DmiVer <<= 8;
                EntryVersion = ((DmiVer >> 16) & 0xFF) << 16 | ((DmiVer >> 8) & 0xFF) << 8;
                TableLength = ReadU16LE(Dmi + 6);
                TablePhys = ReadU32LE(Dmi + 8);
                Found32 = 1;
                break;
            }
        }
    }

    if (!Found64 && !Found32) {
        MmUnmapIoSpace(Window, SMBIOS_SCAN_SIZE);
        Ext->LastError = (ULONG)STATUS_DEVICE_DOES_NOT_EXIST;
        return STATUS_DEVICE_DOES_NOT_EXIST;
    }
    if (TableLength == 0 || TableLength > SMBIOS_TABLE_MAX) {
        MmUnmapIoSpace(Window, SMBIOS_SCAN_SIZE);
        Ext->LastError = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }
    {
        PHYSICAL_ADDRESS TableAddr;
        TableAddr.QuadPart = (LONGLONG)TablePhys;
        Table = (UCHAR *)MmMapIoSpace(TableAddr, TableLength, MmNonCached);
    }
    MmUnmapIoSpace(Window, SMBIOS_SCAN_SIZE);
    if (Table == 0) {
        Ext->LastError = (ULONG)STATUS_NO_SUCH_DEVICE;
        return STATUS_NO_SUCH_DEVICE;
    }
    Ext->TableBase = Table;
    Ext->TablePhys = TablePhys;
    Ext->TableLength = TableLength;
    Ext->EntryVersion = EntryVersion;
    Ext->Is64BitEP = (UCHAR)(Found64 ? 1 : 0);
    return STATUS_SUCCESS;
}

/* ---- SMBIOS patch plan (SPPT) ---- */

static ULONG ApplyPlanBytes(PSPOOF_SMBIOS_EXTENSION Ext, const UCHAR *Plan,
    ULONG PlanSize, int ValidateOld) {
    const SPOOF_PLAN_HEADER *H;
    ULONG Count, Offset, i;
    if (Ext->TableBase == 0 || Plan == 0 || PlanSize < SPOOF_PLAN_HEADER_SIZE) return 0xFFFFFFFFu;
    H = (const SPOOF_PLAN_HEADER *)Plan;
    if (H->Magic != SPOOF_PLAN_MAGIC || H->Version != SPOOF_PLAN_VERSION) return 0xFFFFFFFFu;
    Count = H->Count;
    Offset = SPOOF_PLAN_HEADER_SIZE;
    for (i = 0; i < Count; i++) {
        ULONG EntryOffset, OldLen, NewLen, n;
        const UCHAR *OldBytes, *NewBytes;
        if (Offset + 12 > PlanSize) return 0xFFFFFFFFu;
        EntryOffset = ReadU32LE(Plan + Offset);
        OldLen = ReadU32LE(Plan + Offset + 4);
        NewLen = ReadU32LE(Plan + Offset + 8);
        if (EntryOffset + OldLen > Ext->TableLength) return 0xFFFFFFFFu;
        OldBytes = Plan + Offset + 12;
        NewBytes = OldBytes + OldLen;
        if (Offset + 12 + OldLen + NewLen > PlanSize) return 0xFFFFFFFFu;
        if (ValidateOld) {
            for (n = 0; n < OldLen; n++) {
                if (Ext->TableBase[EntryOffset + n] != OldBytes[n]) return 0xFFFFFFFFu;
            }
        }
        for (n = 0; n < NewLen; n++) Ext->TableBase[EntryOffset + n] = NewBytes[n];
        Offset += 12 + OldLen + NewLen;
    }
    return Count;
}

static NTSTATUS EnsureBackup(PSPOOF_SMBIOS_EXTENSION Ext) {
    PUCHAR Backup;
    ULONG i;
    if (Ext->OriginalTable != 0) return STATUS_SUCCESS;
    Backup = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, Ext->TableLength, SPOOF_SMBIOS_TAG);
    if (Backup == 0) return (NTSTATUS)0xC000009AL;
    for (i = 0; i < Ext->TableLength; i++) Backup[i] = Ext->TableBase[i];
    Ext->OriginalTable = Backup;
    Ext->OriginalLength = Ext->TableLength;
    return STATUS_SUCCESS;
}

static NTSTATUS ApplyPlan(PSPOOF_SMBIOS_EXTENSION Ext, const UCHAR *Plan, ULONG PlanSize) {
    NTSTATUS Status;
    ULONG Applied;
    Status = EnsureBackup(Ext);
    if (Status != STATUS_SUCCESS) {
        Ext->LastError = (ULONG)Status;
        return Status;
    }
    Applied = ApplyPlanBytes(Ext, Plan, PlanSize, 1);
    if (Applied == 0xFFFFFFFFu) {
        Ext->LastError = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }
    if (Ext->Plan != 0) {
        ExFreePoolWithTag(Ext->Plan, SPOOF_SMBIOS_TAG);
        Ext->Plan = 0;
    }
    {
        PUCHAR Copy = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, PlanSize, SPOOF_SMBIOS_TAG);
        ULONG i;
        if (Copy != 0) {
            for (i = 0; i < PlanSize; i++) Copy[i] = Plan[i];
        }
        Ext->Plan = Copy;
        Ext->PlanSize = (Copy != 0) ? PlanSize : 0;
    }
    Ext->Patched = 1;
    Ext->PatchCount = Applied;
    Ext->LastError = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS RestorePlan(PSPOOF_SMBIOS_EXTENSION Ext) {
    ULONG i;
    if (Ext->TableBase == 0 || Ext->OriginalTable == 0) {
        Ext->LastError = (ULONG)STATUS_UNSUCCESSFUL;
        return STATUS_UNSUCCESSFUL;
    }
    for (i = 0; i < Ext->OriginalLength && i < Ext->TableLength; i++) {
        Ext->TableBase[i] = Ext->OriginalTable[i];
    }
    Ext->Patched = 0;
    Ext->PatchCount = 0;
    Ext->LastError = 0;
    return STATUS_SUCCESS;
}

/* Read the REG_SZ "PlanName" value (the random name of the boot-plan value).
 * Returns STATUS_SUCCESS and a NUL-terminated name in Buf, or an error
 * (caller falls back to SPOOF_PLAN_VALUE). */
static NTSTATUS ReadPlanName(PUNICODE_STRING RegistryPath, PWSTR Buf, ULONG BufChars) {
    OBJECT_ATTRIBUTES_X64 oa;
    UNICODE_STRING ValueName;
    PVOID KeyHandle = 0;
    NTSTATUS Status;
    ULONG ResultLength = 0;
    PUCHAR Buffer = 0;
    PKEY_VALUE_PARTIAL_INFORMATION_X64 Kvpi;

    RtlInitUnicodeString(&ValueName, L"PlanName");
    oa.Length = sizeof(OBJECT_ATTRIBUTES_X64);
    oa.RootDirectory = 0;
    oa.ObjectName = RegistryPath;
    oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor = 0;
    oa.SecurityQualityOfService = 0;
    Status = ZwOpenKey(&KeyHandle, KEY_READ, &oa);
    if (Status != STATUS_SUCCESS) return Status;
    Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation, 0, 0, &ResultLength);
    if (ResultLength == 0 || ResultLength > (4u * 1024u)) {
        ZwClose(KeyHandle);
        return STATUS_UNSUCCESSFUL;
    }
    Buffer = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, ResultLength, SPOOF_DRIVER_TAG);
    if (Buffer == 0) {
        ZwClose(KeyHandle);
        return (NTSTATUS)0xC000009AL;
    }
    Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation, Buffer, ResultLength, &ResultLength);
    ZwClose(KeyHandle);
    if (Status != STATUS_SUCCESS) {
        ExFreePoolWithTag(Buffer, SPOOF_DRIVER_TAG);
        return Status;
    }
    Kvpi = (PKEY_VALUE_PARTIAL_INFORMATION_X64)Buffer;
    if (Kvpi->Type != REG_SZ || Kvpi->DataLength == 0 || Kvpi->DataLength > ResultLength - 12) {
        ExFreePoolWithTag(Buffer, SPOOF_DRIVER_TAG);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    {
        ULONG n = Kvpi->DataLength / 2;
        ULONG i;
        if (n >= BufChars) n = BufChars - 1;
        for (i = 0; i < n; i++) Buf[i] = ((PWSTR)(Buffer + 12))[i];
        Buf[n] = 0;
    }
    ExFreePoolWithTag(Buffer, SPOOF_DRIVER_TAG);
    return STATUS_SUCCESS;
}

/* ---- registry helper: read one REG_BINARY value from the service key ---- */

static NTSTATUS ReadRegistryBinary(PUNICODE_STRING RegistryPath, PCWSTR ValueNameStr,
    PUCHAR *OutBuffer, PUCHAR *OutData, PULONG OutSize) {
    OBJECT_ATTRIBUTES_X64 oa;
    UNICODE_STRING ValueName;
    PVOID KeyHandle = 0;
    NTSTATUS Status;
    ULONG ResultLength = 0;
    PUCHAR Buffer = 0;
    PKEY_VALUE_PARTIAL_INFORMATION_X64 Kvpi;

    *OutBuffer = 0;
    *OutData = 0;
    *OutSize = 0;
    RtlInitUnicodeString(&ValueName, ValueNameStr);

    oa.Length = sizeof(OBJECT_ATTRIBUTES_X64);
    oa.RootDirectory = 0;
    oa.ObjectName = RegistryPath;
    oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor = 0;
    oa.SecurityQualityOfService = 0;

    Status = ZwOpenKey(&KeyHandle, KEY_READ, &oa);
    if (Status != STATUS_SUCCESS) return Status;

    Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation,
        0, 0, &ResultLength);
    if (ResultLength == 0 || ResultLength > (4u * 1024u * 1024u)) {
        ZwClose(KeyHandle);
        return STATUS_UNSUCCESSFUL;
    }
    Buffer = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, ResultLength, SPOOF_DRIVER_TAG);
    if (Buffer == 0) {
        ZwClose(KeyHandle);
        return (NTSTATUS)0xC000009AL;
    }
    Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation,
        Buffer, ResultLength, &ResultLength);
    ZwClose(KeyHandle);
    if (Status != STATUS_SUCCESS) {
        ExFreePoolWithTag(Buffer, SPOOF_DRIVER_TAG);
        return Status;
    }
    Kvpi = (PKEY_VALUE_PARTIAL_INFORMATION_X64)Buffer;
    if (Kvpi->Type != REG_BINARY || Kvpi->DataLength == 0 ||
        Kvpi->DataLength > ResultLength - 12) {
        ExFreePoolWithTag(Buffer, SPOOF_DRIVER_TAG);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *OutBuffer = Buffer;
    *OutData = Buffer + 12;
    *OutSize = Kvpi->DataLength;
    return STATUS_SUCCESS;
}

/* ---- CPU registry boot plan (SCPU) ---- */

static NTSTATUS ApplyRegPlanNow(const UCHAR *Plan, ULONG Len, const WCHAR *KeyPath) {
    OBJECT_ATTRIBUTES_X64 oa;
    UNICODE_STRING Path;
    PVOID KeyHandle = 0;
    NTSTATUS Status;
    ULONG off, count, i;

    if (Plan == 0 || Len < 12) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (Plan[0] != SPOOF_CPU_PLAN_MAGIC0 || Plan[1] != SPOOF_CPU_PLAN_MAGIC1 ||
        Plan[2] != SPOOF_CPU_PLAN_MAGIC2 || Plan[3] != SPOOF_CPU_PLAN_MAGIC3) {
        return STATUS_INVALID_PARAMETER;
    }
    if (ReadU32LE(Plan + 4) != SPOOF_CPU_PLAN_VERSION) return STATUS_INVALID_PARAMETER;
    count = ReadU32LE(Plan + 8);

    RtlInitUnicodeString(&Path, KeyPath);
    oa.Length = sizeof(OBJECT_ATTRIBUTES_X64);
    oa.RootDirectory = 0;
    oa.ObjectName = &Path;
    oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor = 0;
    oa.SecurityQualityOfService = 0;

    Status = ZwOpenKey(&KeyHandle, KEY_WRITE, &oa);
    if (Status != STATUS_SUCCESS) return Status;

    off = 12;
    Status = STATUS_SUCCESS;
    for (i = 0; i < count; i++) {
        ULONG nameLen, dataLen, type, n;
        const UCHAR *name, *data;
        WCHAR wname[80];
        UNICODE_STRING vname;
        if (off + 4 > Len) { Status = STATUS_INVALID_PARAMETER; break; }
        nameLen = Plan[off];
        type = Plan[off + 1];
        dataLen = ReadU16LE(Plan + off + 2);
        off += 4;
        if (nameLen == 0 || nameLen >= 80 || off + nameLen + dataLen > Len) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        name = Plan + off;
        data = name + nameLen;
        off += nameLen + dataLen;
        for (n = 0; n < nameLen; n++) wname[n] = (WCHAR)name[n];
        wname[nameLen] = 0;
        vname.Length = (USHORT)(nameLen * 2);
        vname.MaximumLength = (USHORT)((nameLen + 1) * 2);
        vname.Buffer = wname;
        {
            NTSTATUS SetStatus = ZwSetValueKey(KeyHandle, &vname, 0, type, (PVOID)data, dataLen);
            if (SetStatus != STATUS_SUCCESS && Status == STATUS_SUCCESS) Status = SetStatus;
        }
    }
    ZwClose(KeyHandle);
    return Status;
}

static NTSTATUS ApplyCpuPlanNow(VOID) {
    NTSTATUS s = ApplyRegPlanNow(g_CpuPlan, g_CpuPlanLen,
        L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0");
    /* Multi-socket: \1 leaks the real second CPU if left alone. Best-effort:
     * the key may not exist on single-socket machines. */
    if (s == STATUS_SUCCESS) {
        NTSTATUS s1 = ApplyRegPlanNow(g_CpuPlan, g_CpuPlanLen,
            L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\1");
        if (s1 != STATUS_SUCCESS && s1 != STATUS_OBJECT_NAME_NOT_FOUND) s = s1;
    }
    return s;
}
static NTSTATUS ApplyBiosPlanNow(VOID) {
    return ApplyRegPlanNow(g_BiosPlan, g_BiosPlanLen,
        L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS");
}
VOID SpoofTryApplyDeferredCpu(VOID) {
    if (g_CpuPlan != 0 && !g_CpuApplied) {
        if (ApplyCpuPlanNow() == STATUS_SUCCESS) g_CpuApplied = TRUE;
    }
    if (g_BiosPlan != 0 && !g_BiosApplied) {
        if (ApplyBiosPlanNow() == STATUS_SUCCESS) g_BiosApplied = TRUE;
    }
}

static VOID FreeRegPlan(UCHAR **Plan, ULONG *Len) {
    if (*Plan) ExFreePoolWithTag(*Plan, SPOOF_DRIVER_TAG);
    *Plan = 0;
    *Len = 0;
}

static VOID SetCpuPlan(const UCHAR *Data, ULONG Len) {
    UCHAR *Copy = 0;
    if (Len > 0) {
        Copy = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, Len, SPOOF_DRIVER_TAG);
        if (Copy == 0) return;
        CopyMem(Copy, Data, Len);
    }
    FreeRegPlan(&g_CpuPlan, &g_CpuPlanLen);
    g_CpuPlan = Copy;
    g_CpuPlanLen = Len;
    g_CpuApplied = FALSE;
    if (Copy != 0 && ApplyCpuPlanNow() == STATUS_SUCCESS) g_CpuApplied = TRUE;
}

static VOID SetBiosPlan(const UCHAR *Data, ULONG Len) {
    UCHAR *Copy = 0;
    if (Len > 0) {
        Copy = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, Len, SPOOF_DRIVER_TAG);
        if (Copy == 0) return;
        CopyMem(Copy, Data, Len);
    }
    FreeRegPlan(&g_BiosPlan, &g_BiosPlanLen);
    g_BiosPlan = Copy;
    g_BiosPlanLen = Len;
    g_BiosApplied = FALSE;
    if (Copy != 0 && ApplyBiosPlanNow() == STATUS_SUCCESS) g_BiosApplied = TRUE;
}

/* Apply the SGpZ GPU UUID plan: each entry carries its own key path
 * (Control\Video\{GUID}\0000) and an SZ value (AdapterUUID). Keys may
 * not exist until dxgkrnl starts, so callers retry on AddDevice. */
static NTSTATUS ApplyGpuUUIDPlanNow(VOID) {
    const UCHAR *Plan = g_GpuUUIDPlan;
    ULONG Len = g_GpuUUIDPlanLen, off, count, i;
    NTSTATUS Status = STATUS_SUCCESS;
    if (Plan == 0 || Len < 12) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (Plan[0] != 'S' || Plan[1] != 'G' || Plan[2] != 'P' || Plan[3] != 'Z')
        return STATUS_INVALID_PARAMETER;
    if (ReadU32LE(Plan + 4) != 1) return STATUS_INVALID_PARAMETER;
    count = ReadU32LE(Plan + 8);
    off = 12;
    for (i = 0; i < count; i++) {
        ULONG keyLen, nameLen, type, dataLen;
        const UCHAR *key, *name, *data;
        OBJECT_ATTRIBUTES_X64 oa;
        UNICODE_STRING Path, ValName;
        PVOID KeyHandle = 0;
        if (off + 4 > Len) return STATUS_INVALID_PARAMETER;
        keyLen = Plan[off];
        nameLen = Plan[off + 1];
        type = Plan[off + 2];
        dataLen = ReadU16LE(Plan + off + 2);
        off += 4;
        if (off + keyLen + nameLen + dataLen > Len) return STATUS_INVALID_PARAMETER;
        key = Plan + off;
        name = key + keyLen;
        data = name + nameLen;
        off += keyLen + nameLen + dataLen;
        if (type != REG_SZ) continue;
        Path.Length = (USHORT)(keyLen > 0 ? keyLen - 2 : 0);
        Path.MaximumLength = (USHORT)keyLen;
        Path.Buffer = (PWSTR)key;
        {
            WCHAR wname[80];
            ULONG n;
            if (nameLen == 0 || nameLen >= 80) return STATUS_INVALID_PARAMETER;
            for (n = 0; n < nameLen; n++) wname[n] = (WCHAR)name[n];
            wname[nameLen] = 0;
            ValName.Length = (USHORT)(nameLen * 2);
            ValName.MaximumLength = (USHORT)((nameLen + 1) * 2);
            ValName.Buffer = wname;
        }
        oa.Length = sizeof(OBJECT_ATTRIBUTES_X64);
        oa.RootDirectory = 0;
        oa.ObjectName = &Path;
        oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
        oa.SecurityDescriptor = 0;
        oa.SecurityQualityOfService = 0;
        Status = ZwOpenKey(&KeyHandle, KEY_WRITE, &oa);
        if (Status != STATUS_SUCCESS) return Status;
        Status = ZwSetValueKey(KeyHandle, &ValName, 0, REG_SZ, data, dataLen);
        ZwClose(KeyHandle);
        if (Status != STATUS_SUCCESS) return Status;
    }
    return STATUS_SUCCESS;
}

static VOID SetGpuUUIDPlan(const UCHAR *Data, ULONG Len) {
    UCHAR *Copy = 0;
    if (Len > 0) {
        Copy = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, Len, SPOOF_DRIVER_TAG);
        if (Copy == 0) return;
        CopyMem(Copy, Data, Len);
    }
    FreeRegPlan(&g_GpuUUIDPlan, &g_GpuUUIDPlanLen);
    g_GpuUUIDPlan = Copy;
    g_GpuUUIDPlanLen = Len;
    g_GpuUUIDApplied = FALSE;
    if (Copy != 0 && ApplyGpuUUIDPlanNow() == STATUS_SUCCESS) g_GpuUUIDApplied = TRUE;
}

VOID SpoofTryApplyDeferredGpuUUID(VOID) {
    if (g_GpuUUIDPlan != 0 && !g_GpuUUIDApplied) {
        if (ApplyGpuUUIDPlanNow() == STATUS_SUCCESS) g_GpuUUIDApplied = TRUE;
    }
}

/* ---- unified SPD2 plan parsing ---- */

/* Parse an SPD2 envelope and apply/store every section. The buffer is plain
 * (already XOR-decoded). Returns STATUS_SUCCESS unless the envelope is
 * malformed; an SMBIOS section that the loaded table rejects also fails. */
static NTSTATUS ApplyUnifiedPlan(PSPOOF_SMBIOS_EXTENSION Ext, UCHAR *Data, ULONG Len) {
    ULONG count, off, i;
    NTSTATUS Result = STATUS_SUCCESS;

    if (Data == 0 || Len < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != SPOOF_DATA_MAGIC0 || Data[1] != SPOOF_DATA_MAGIC1 ||
        Data[2] != SPOOF_DATA_MAGIC2 || Data[3] != SPOOF_DATA_MAGIC3) {
        return STATUS_INVALID_PARAMETER;
    }
    if (ReadU32LE(Data + 4) != SPOOF_DATA_VERSION) return STATUS_INVALID_PARAMETER;
    count = ReadU32LE(Data + 8);

    /* A fresh apply replaces every section; clear stale state. */
    SpoofClearStoragePlan();
    SpoofHvClearPlans();
    SpoofClearUsbPlan();
    SpoofClearGpuPlan();
    SpoofClearMonitorPlan();
    SpoofClearAcpiPlan();
    FreeRegPlan(&g_CpuPlan, &g_CpuPlanLen);
    g_CpuApplied = FALSE;
    FreeRegPlan(&g_BiosPlan, &g_BiosPlanLen);
    g_BiosApplied = FALSE;
    FreeRegPlan(&g_GpuUUIDPlan, &g_GpuUUIDPlanLen);
    g_GpuUUIDApplied = FALSE;

    off = 12;
    for (i = 0; i < count; i++) {
        ULONG type, slen;
        const UCHAR *sec;
        if (off + 8 > Len) return STATUS_INVALID_PARAMETER;
        type = ReadU32LE(Data + off);
        slen = ReadU32LE(Data + off + 4);
        off += 8;
        if (slen > Len - off) return STATUS_INVALID_PARAMETER;
        sec = Data + off;
        off += slen;
        switch (type) {
        case SPOOF_SECTION_SMBIOS:
            if (slen > 0 && Ext->TableBase != 0) {
                NTSTATUS S = ApplyPlan(Ext, sec, slen);
                if (S != STATUS_SUCCESS) Result = S;
            }
            break;
        case SPOOF_SECTION_STORAGE:
            SpoofLoadStoragePlan(sec, slen);
            /* Same GPU-style double load: the storageflt half rewrites the
             * storage-stack identity; the shim half keeps RTC/ATA hardware
             * I/O consistent with it. */
            SpoofHvLoadStoragePlan(sec, slen);
            break;
        case SPOOF_SECTION_CPU:
            SetCpuPlan(sec, slen);
            break;
        case SPOOF_SECTION_CPUID:
            if (slen > 0) SpoofHvLoadCpuidPlan(sec, slen);
            break;
        case SPOOF_SECTION_PCI:
            if (slen > 0) SpoofHvLoadPciPlan(sec, slen);
            break;
        case SPOOF_SECTION_USB:
            if (slen > 0) SpoofLoadUsbPlan(sec, slen);
            break;
        case SPOOF_SECTION_GPU:
            if (slen > 0) {
                SpoofLoadGpuPlan(sec, slen);
                SpoofHvLoadGpuPlan(sec, slen);
            }
            break;
        case SPOOF_SECTION_ACPI:
            if (slen > 0) SpoofLoadAcpiPlan(sec, slen);
            break;
        case SPOOF_SECTION_MSDM:
            if (slen > 0) SpoofLoadMsdmPlan(sec, slen);
            break;
        case SPOOF_SECTION_MONITOR:
            if (slen > 0) SpoofLoadMonitorPlan(sec, slen);
            break;
        case SPOOF_SECTION_BIOS:
            SetBiosPlan(sec, slen);
            break;
        case SPOOF_SECTION_GPUUUID:
            SetGpuUUIDPlan(sec, slen);
            break;
        default:
            break;
        }
    }
    /* Apply the resolved config-space patches to live config headers (the VMX
     * I/O shim keeps the planned view on reads even for read-only fields). */
    SpoofHvApplyPciPlan();
    return Result;
}

/* ---- IRP handlers ---- */

static int IsFilterDevice(PDEVICE_OBJECT_X64 DeviceObject) {
    if (!DeviceObject || !DeviceObject->DeviceExtension) return 0;
    return *(ULONG *)DeviceObject->DeviceExtension == SPOOF_EXT_MAGIC_FILTER;
}

static NTSTATUS CompleteLocal(PIRP_X64 Irp) {
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS SmbiosCreate(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    if (IsFilterDevice(DeviceObject)) return SpoofStoragePassThrough(DeviceObject, Irp);
    return CompleteLocal(Irp);
}
static NTSTATUS SmbiosClose(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    if (IsFilterDevice(DeviceObject)) return SpoofStoragePassThrough(DeviceObject, Irp);
    return CompleteLocal(Irp);
}
static NTSTATUS SmbiosCleanup(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    if (IsFilterDevice(DeviceObject)) return SpoofStoragePassThrough(DeviceObject, Irp);
    return CompleteLocal(Irp);
}
static NTSTATUS SmbiosDefault(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    if (IsFilterDevice(DeviceObject)) return SpoofStoragePassThrough(DeviceObject, Irp);
    return CompleteLocal(Irp);
}
static NTSTATUS SmbiosPnp(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    if (IsFilterDevice(DeviceObject)) return SpoofStoragePnp(DeviceObject, Irp);
    return CompleteLocal(Irp);
}
static NTSTATUS SmbiosPower(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    if (IsFilterDevice(DeviceObject)) return SpoofStoragePower(DeviceObject, Irp);
    return CompleteLocal(Irp);
}

static NTSTATUS SmbiosDeviceControl(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PIO_STACK_LOCATION_X64 Sl;
    ULONG IoControlCode, InLen, OutLen;
    PSPOOF_SMBIOS_EXTENSION Ext;
    PUCHAR SysBuf;
    NTSTATUS Status = STATUS_SUCCESS;
    ULONG Info = 0;

    if (IsFilterDevice(DeviceObject)) return SpoofStorageDeviceControl(DeviceObject, Irp);

    Sl = SpoofCurSL(Irp);
    IoControlCode = Sl->Parameters.DeviceIoControl.IoControlCode;
    InLen = Sl->Parameters.DeviceIoControl.InputBufferLength;
    OutLen = Sl->Parameters.DeviceIoControl.OutputBufferLength;
    Ext = (PSPOOF_SMBIOS_EXTENSION)DeviceObject->DeviceExtension;
    SysBuf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;

    switch (IoControlCode) {
    case IOCTL_SPOOF_SMBIOS_STATUS: {
        PSPOOF_SMBIOS_STATUS St;
        if (OutLen < sizeof(SPOOF_SMBIOS_STATUS)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            Info = sizeof(SPOOF_SMBIOS_STATUS);
            break;
        }
        St = (PSPOOF_SMBIOS_STATUS)SysBuf;
        St->Magic = SPOOF_STATUS_MAGIC;
        St->Version = SPOOF_DRIVER_VERSION;
        St->Patched = Ext->Patched;
        St->PatchCount = Ext->PatchCount;
        St->TableLength = Ext->TableLength;
        St->EntryVersion = Ext->EntryVersion;
        St->TablePhysLow = (ULONG)(Ext->TablePhys & 0xFFFFFFFFu);
        St->TablePhysHigh = (ULONG)(Ext->TablePhys >> 32);
        St->LastError = Ext->LastError;
        St->Reserved = 0;
        St->HvSupported = g_SpoofHvState.Supported;
        St->HvVmlaunched = g_SpoofHvState.Vmlaunched;
        St->HvCpuIdCount = g_SpoofHvState.CpuIdCount;
        St->HvPciCount = g_SpoofHvState.PciCount;
        St->HvReason = g_SpoofHvState.Reason;
        St->HvReserved = g_SpoofHvState.Reserved;
        St->UsbCount = SpoofUsbPlanCount();
        St->GpuCount = SpoofGpuPlanCount();
        St->Reserved2 = 0;
        St->Reserved3 = 0;
        St->HvMsrTrapped = g_SpoofHvState.MsrTrapped;
        St->HvCrTrapped = g_SpoofHvState.CrTrapped;
        St->HvRdtscTrapped = g_SpoofHvState.RdtscTrapped;
        St->HvEptEnabled = g_SpoofHvState.EptEnabled;
        St->HvEptDegrades = g_SpoofHvState.EptDegrades;
        Info = sizeof(SPOOF_SMBIOS_STATUS);
        break;
    }
    case IOCTL_SPOOF_SMBIOS_READTABLE: {
        if (Ext->TableBase == 0) {
            Status = STATUS_DEVICE_DOES_NOT_EXIST;
            break;
        }
        if (OutLen < Ext->TableLength) {
            Status = STATUS_BUFFER_TOO_SMALL;
            Info = Ext->TableLength;
            break;
        }
        CopyMem(SysBuf, Ext->TableBase, Ext->TableLength);
        Info = Ext->TableLength;
        break;
    }
    case IOCTL_SPOOF_SMBIOS_APPLY: {
        NTSTATUS S;
        if (InLen < 12) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        S = ApplyUnifiedPlan(Ext, SysBuf, InLen);
        if (S != STATUS_SUCCESS) {
            Status = S;
            break;
        }
        Info = SPOOF_PLAN_HEADER_SIZE;
        break;
    }
    case IOCTL_SPOOF_SMBIOS_RESTORE: {
        NTSTATUS S = RestorePlan(Ext);
        SpoofClearStoragePlan();
        SpoofHvClearPlans();
        SpoofClearUsbPlan();
        SpoofClearGpuPlan();
        FreeRegPlan(&g_CpuPlan, &g_CpuPlanLen);
        FreeRegPlan(&g_BiosPlan, &g_BiosPlanLen);
        FreeRegPlan(&g_GpuUUIDPlan, &g_GpuUUIDPlanLen);
        g_CpuApplied = TRUE; /* nothing more to defer */
        g_BiosApplied = TRUE;
        g_GpuUUIDApplied = TRUE;
        if (S != STATUS_SUCCESS) {
            Status = S;
            break;
        }
        Info = 0;
        break;
    }
    case IOCTL_SPOOF_PCI_CONFIG: {
        PSPOOF_PCI_CONFIG_REQ Req;
        if (InLen < sizeof(SPOOF_PCI_CONFIG_REQ) || OutLen < sizeof(SPOOF_PCI_CONFIG_REQ)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            Info = sizeof(SPOOF_PCI_CONFIG_REQ);
            break;
        }
        Req = (PSPOOF_PCI_CONFIG_REQ)SysBuf;
        if (Req->Write) {
            NTSTATUS S = SpoofHvWriteConfigAddr(Req->Addr, Req->Value);
            if (S != STATUS_SUCCESS) { Status = S; break; }
        } else {
            ULONG val = 0;
            NTSTATUS S = SpoofHvReadConfigAddr(Req->Addr, &val);
            if (S != STATUS_SUCCESS) { Status = S; break; }
            Req->Value = val;
        }
        Info = sizeof(SPOOF_PCI_CONFIG_REQ);
        break;
    }
    case IOCTL_SPOOF_HIDE: {
        /* Unlink this driver from PsLoadedModuleList so module enumeration
         * (anti-cheat, Task Manager, sc) no longer sees it. Service stop /
         * unload via the module list then fails — restore deletes the
         * service key and schedules the file for reboot-time deletion. */
        PSPOOF_LDR_ENTRY E = g_LdrEntry;
        if (!E || E->Flink == (PVOID)E || E->Blink == (PVOID)E) {
            Status = STATUS_NO_SUCH_DEVICE;
            break;
        }
        ((PSPOOF_LDR_ENTRY)E->Flink)->Blink = E->Blink;
        ((PSPOOF_LDR_ENTRY)E->Blink)->Flink = E->Flink;
        g_LdrEntry = 0;
        Info = 0;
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

static VOID SmbiosUnload(PDRIVER_OBJECT_X64 DriverObject) {
    PSPOOF_SMBIOS_EXTENSION Ext;
    DbgPrintEx(78, 0, "drv: unload\n");
    FreeRegPlan(&g_CpuPlan, &g_CpuPlanLen);
    FreeRegPlan(&g_BiosPlan, &g_BiosPlanLen);
    FreeRegPlan(&g_GpuUUIDPlan, &g_GpuUUIDPlanLen);
    SpoofHvUninit();
    if (g_DeviceObject) {
        Ext = (PSPOOF_SMBIOS_EXTENSION)g_DeviceObject->DeviceExtension;
        if (Ext) {
            if (Ext->OriginalTable) { ExFreePoolWithTag(Ext->OriginalTable, SPOOF_SMBIOS_TAG); Ext->OriginalTable = 0; }
            if (Ext->Plan) { ExFreePoolWithTag(Ext->Plan, SPOOF_SMBIOS_TAG); Ext->Plan = 0; }
            if (Ext->TableBase) { MmUnmapIoSpace(Ext->TableBase, Ext->TableLength); Ext->TableBase = 0; }
        }
        IoDeleteSymbolicLink(&g_LinkName);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = 0;
    }
    (void)DriverObject;
}

/* Derive the control device name from the loaded image's file name
 * (basename minus .sys) via PsLoadedModuleList, so the driver follows the
 * per-install random name Go chose (e.g. drvXXXXXXXX) instead of a fixed
 * "msfirmware". Falls back to "msfirmware" when the module is not found. */
static WCHAR g_DeviceBuf[64];
static WCHAR g_LinkBuf[64];

static void DriverBaseName(PDRIVER_OBJECT_X64 DriverObject) {
    PSPOOF_LDR_ENTRY E;
    PWSTR Head;
    ULONG n;
    if (!PsLoadedModuleList) goto Fallback;
    E = (PSPOOF_LDR_ENTRY)((PVOID *)PsLoadedModuleList)[0];
    for (; E && (PVOID)E != PsLoadedModuleList; E = (PSPOOF_LDR_ENTRY)E->Flink) {
        if (E->DllBase == (PVOID)DriverObject->DriverStart && E->BaseName.Length >= 8) {
            g_LdrEntry = E;
            Head = E->BaseName.Buffer;
            n = (E->BaseName.Length / 2) - 4; /* strip ".sys" */
            if (n > 32) n = 32;
            {
                ULONG i;
                for (i = 0; i < 8; i++) g_DeviceBuf[i] = L"\\Device\\"[i];
                for (i = 0; i < n; i++) g_DeviceBuf[8 + i] = Head[i];
                g_DeviceBuf[8 + n] = 0;
                for (i = 0; i < 12; i++) g_LinkBuf[i] = L"\\DosDevices\\"[i];
                for (i = 0; i < n; i++) g_LinkBuf[12 + i] = Head[i];
                g_LinkBuf[12 + n] = 0;
            }
            g_DeviceName.Buffer = g_DeviceBuf;
            g_DeviceName.MaximumLength = sizeof(g_DeviceBuf);
            g_DeviceName.Length = (USHORT)((8 + n) * 2);
            g_LinkName.Buffer = g_LinkBuf;
            g_LinkName.MaximumLength = sizeof(g_LinkBuf);
            g_LinkName.Length = (USHORT)((12 + n) * 2);
            return;
        }
    }
Fallback:
    RtlInitUnicodeString(&g_DeviceName, SPOOF_DRIVER_DEVICE_NAME);
    RtlInitUnicodeString(&g_LinkName, SPOOF_DRIVER_LINK_NAME);
}

static VOID WriteDriverEntryStatus(PUNICODE_STRING RegistryPath, ULONG Stage, NTSTATUS Status) {
    OBJECT_ATTRIBUTES_X64 oa;
    PVOID KeyHandle = 0;
    UNICODE_STRING ValueName;
    ULONG Data;
    oa.Length = sizeof(OBJECT_ATTRIBUTES_X64);
    oa.RootDirectory = 0;
    oa.ObjectName = RegistryPath;
    oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor = 0;
    oa.SecurityQualityOfService = 0;
    if (ZwOpenKey(&KeyHandle, KEY_WRITE, &oa) != STATUS_SUCCESS) return;
    RtlInitUnicodeString(&ValueName, L"DriverEntryStage");
    Data = Stage;
    ZwSetValueKey(KeyHandle, &ValueName, 0, REG_DWORD, &Data, sizeof(Data));
    RtlInitUnicodeString(&ValueName, L"DriverEntryStatus");
    Data = (ULONG)Status;
    ZwSetValueKey(KeyHandle, &ValueName, 0, REG_DWORD, &Data, sizeof(Data));
    ZwClose(KeyHandle);
}

__declspec(dllexport)
NTSTATUS DriverEntry(PDRIVER_OBJECT_X64 DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS Status;
    PDEVICE_OBJECT_X64 DeviceObject = 0;
    PSPOOF_SMBIOS_EXTENSION Ext = 0;
    PDRIVER_EXTENSION_X64 DrvExt;
    ULONG i;

    g_DriverObject = DriverObject;
    g_CpuPlan = 0;
    g_CpuPlanLen = 0;
    g_CpuApplied = FALSE;

    DriverBaseName(DriverObject);

    DriverObject->DriverUnload = SmbiosUnload;

    Status = IoCreateDevice(DriverObject, sizeof(SPOOF_SMBIOS_EXTENSION),
        &g_DeviceName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
        FALSE, &DeviceObject);
    WriteDriverEntryStatus(RegistryPath, 1, Status);
    DbgPrintEx(78, 0, "drv: IoCreateDevice -> 0x%08X DeviceObject=%p DriverUnload=%p\n", (unsigned int)Status, (void *)DeviceObject, (void *)DriverObject->DriverUnload);
    if (Status != STATUS_SUCCESS) return Status;

    Ext = (PSPOOF_SMBIOS_EXTENSION)DeviceObject->DeviceExtension;
    ZeroMem(Ext, sizeof(SPOOF_SMBIOS_EXTENSION));
    Ext->Magic = SPOOF_EXT_MAGIC_CONTROL;

    DeviceObject->Flags &= ~(DO_BUFFERED_IO | DO_DIRECT_IO);
    DeviceObject->Flags |= DO_BUFFERED_IO;

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = SmbiosDefault;
    }
    DriverObject->MajorFunction[IRP_MJ_CREATE] = SmbiosCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SmbiosClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = SmbiosCleanup;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SmbiosDeviceControl;
    DriverObject->MajorFunction[IRP_MJ_PNP] = SmbiosPnp;
    DriverObject->MajorFunction[IRP_MJ_POWER] = SmbiosPower;
    DriverObject->DriverUnload = SmbiosUnload;
    WriteDriverEntryStatus(RegistryPath, 2, STATUS_SUCCESS);
    DbgPrintEx(78, 0, "drv: DriverUnload set -> %p DeviceObject=%p\n", (void *)DriverObject->DriverUnload, (void *)DeviceObject);

    /* AddDevice intentionally NOT set: setting it makes Windows treat the
     * driver as a PNP driver, clearing DRVO_LEGACY_DRIVER, which makes
     * NtUnloadDriver (UnloadPnpDrivers=FALSE) return 0xC0000010. */

    Status = IoCreateSymbolicLink(&g_LinkName, &g_DeviceName);
    WriteDriverEntryStatus(RegistryPath, 3, Status);
    DbgPrintEx(78, 0, "drv: IoCreateSymbolicLink -> 0x%08X\n", (unsigned int)Status);
    if (Status != STATUS_SUCCESS) {
        Status = STATUS_SUCCESS;
    }
    g_DeviceObject = DeviceObject;

    {
        NTSTATUS ScanStatus = ScanSmbios(Ext);
        if (ScanStatus != STATUS_SUCCESS) {
            DbgPrintEx(78, 0, "drv: no SMBIOS table (0x%08X)\n", (unsigned int)ScanStatus);
        }
    }

    /* Boot-time apply: read the unified plan from the service key, decode the
     * XOR mask, and apply SMBIOS + storage + CPU before readers run. */
    {
        PUCHAR RawBuf = 0, RawData = 0;
        ULONG RawSize = 0;
        {
            WCHAR PlanNameBuf[64];
            PWSTR PlanName = SPOOF_PLAN_VALUE;
            if (ReadPlanName(RegistryPath, PlanNameBuf, 64) == STATUS_SUCCESS) PlanName = PlanNameBuf;
            Status = ReadRegistryBinary(RegistryPath, PlanName, &RawBuf, &RawData, &RawSize);
        }
        if (Status == STATUS_SUCCESS) {
            ULONG k;
            for (k = 0; k < RawSize; k++) {
                RawData[k] ^= (UCHAR)(0x5A + (UCHAR)(k * 13));
            }
            Status = ApplyUnifiedPlan(Ext, RawData, RawSize);
            DbgPrintEx(78, 0, "drv: boot plan %s (smbios patches=%u)\n",
                Status == STATUS_SUCCESS ? "applied" : "partial", (unsigned int)Ext->PatchCount);
            ExFreePoolWithTag(RawBuf, SPOOF_DRIVER_TAG);
        } else if (Status != STATUS_OBJECT_NAME_NOT_FOUND) {
            DbgPrintEx(78, 0, "drv: plan read failed 0x%08X\n", (unsigned int)Status);
        }
    }

    /* Start the resident VMX CPUID/PCI-config shim after the boot plan is in
     * place so every subsequent CPUID execution on every CPU sees the plan. */
    SpoofHvInit();

    DbgPrintEx(78, 0, "drv: loaded v%u (table=%p len=%u patched=%u hv=%u/%u cpuid=%u pci=%u)\n",
        (unsigned int)SPOOF_DRIVER_VERSION, (void *)Ext->TableBase,
        (unsigned int)Ext->TableLength, (unsigned int)Ext->Patched,
        (unsigned int)g_SpoofHvState.Supported, (unsigned int)g_SpoofHvState.Vmlaunched,
        (unsigned int)g_SpoofHvState.CpuIdCount, (unsigned int)g_SpoofHvState.PciCount);
    WriteDriverEntryStatus(RegistryPath, 4, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}
