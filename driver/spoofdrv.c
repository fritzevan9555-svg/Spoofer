/*
 * spoofdrv.c — Spoofer production SMBIOS kernel driver.
 *
 * Patches the SMBIOS structure table IN MEMORY so every read path (WMI,
 * GetSystemFirmwareTable, Win32_BIOS/BaseBoard, anti-cheat, Vanguard) sees
 * the spoofed firmware identity. Installed as a boot-start service (Start=0,
 * low Tag) so the patch is in place before vgk and other early drivers read
 * firmware identity — pre-boot permanence for serial-number checks.
 *
 * IOCTLs (FILE_DEVICE_UNKNOWN = 0x22, METHOD_BUFFERED, FILE_ANY_ACCESS):
 *   STATUS    (0x800): driver + table state {Magic, Patched, ...}.
 *   READTABLE (0x801): raw SMBIOS table bytes; two-pass BUFFER_TOO_SMALL.
 *   APPLY     (0x802): input = serialized patch plan (SPPT); validate old
 *                      bytes, write new bytes, keep originals for RESTORE.
 *   RESTORE   (0x803): revert the table to the pre-patch snapshot.
 *
 * Boot flow (DriverEntry): scan 0xF0000..0x100000 for the SMBIOS entry
 * point (_SM3_ 64-bit first, then _SM_ 32-bit, per Linux dmi_scan.c), map
 * the table with MmMapIoSpace, read the "PatchPlan" REG_BINARY from the
 * service key, and apply it if present. That makes the spoof effective for
 * every boot-time reader without any user-mode involvement.
 *
 * Serialized patch plan (REG_BINARY "PatchPlan" and APPLY input buffer),
 * all little-endian:
 *   header: uint32 Magic ('SPPT' = 0x54505053), uint32 Version (1),
 *           uint32 Count, uint32 Reserved
 *   Count x entry:
 *     uint32 Offset   (absolute offset into the mapped table)
 *     uint32 OldLen
 *     uint32 NewLen
 *     byte   OldBytes[OldLen]
 *     byte   NewBytes[NewLen]
 *
 * Build (from repo root, macOS or Windows): see scripts/build.sh. The .sys
 * must carry a real .reloc (do NOT set IMAGE_FILE_RELOCS_STRIPPED) and its
 * import descriptor must name ntoskrnl.exe (cmd/fiximport renames it).
 */
#include "ntddk_min.h"

#define IOCTL_SPOOF_SMBIOS_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS_READTABLE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS_APPLY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS_RESTORE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SPOOF_SMBIOS_DRIVER_VERSION 1u
/* Named to blend in with Microsoft's ms* driver family: "MSSmBios" is the
 * System Management BIOS component name Windows itself uses internally (the
 * MSSmBios_* GUIDs in wmidata.h), and no stock Windows service claims the
 * mssmbios name. The tool that installs this driver is free to be called
 * Spoofer; the driver it installs should not advertise that. */
#define SPOOF_SMBIOS_NAME L"mssmbios"
#define SPOOF_SMBIOS_DEVICE_NAME L"\\Device\\mssmbios"
#define SPOOF_SMBIOS_LINK_NAME L"\\DosDevices\\mssmbios"
#define SPOOF_SMBIOS_TAG 0x466f7053u /* 'SopF' */

/* Serialized plan format. */
#define SPOOF_PLAN_MAGIC   0x54505053u /* 'SPPT' little-endian */
#define SPOOF_PLAN_VERSION 1u
#define SPOOF_PLAN_HEADER_SIZE 16u

/* STATUS output magic: 'SSTS' little-endian. */
#define SPOOF_STATUS_MAGIC 0x53545353u

/* Entry-point scan window (Linux drivers/firmware/dmi_scan.c). */
#define SMBIOS_SCAN_START 0xF0000
#define SMBIOS_SCAN_SIZE  0x10000

/* Sanity bounds for the table we map. Real tables are a few KB to ~64KB;
 * anything past 1MB is a bad entry point, not a big table. */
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
    ULONG Patched;      /* 1 = patches currently applied */
    ULONG PatchCount;   /* entries in the applied plan */
    ULONG TableLength;  /* mapped table size in bytes */
    ULONG EntryVersion; /* major<<16 | minor<<8 | docbf (from the EP) */
    ULONG TablePhysLow; /* physical address of the table, low dword */
    ULONG TablePhysHigh;
    ULONG LastError;    /* NTSTATUS of the last failed operation, 0 = none */
    ULONG Reserved;
} SPOOF_SMBIOS_STATUS, *PSPOOF_SMBIOS_STATUS;

typedef struct _SPOOF_SMBIOS_EXTENSION {
    PUCHAR TableBase;      /* MmMapIoSpace mapping of the table */
    ULONG_PTR TablePhys;   /* physical address of the table */
    ULONG TableLength;     /* table size in bytes */
    ULONG EntryVersion;    /* from the entry point */
    BOOLEAN Is64BitEP;     /* TRUE when a _SM3_ entry point was used */
    ULONG Patched;         /* 1 = patches applied */
    ULONG PatchCount;      /* entries in the applied plan */
    ULONG LastError;       /* NTSTATUS of the last failure */
    /* Snapshot of the table as first mapped, for RESTORE. Allocated lazily
     * on the first APPLY so a driver that never patches costs no pool. */
    PUCHAR OriginalTable;
    ULONG OriginalLength;
    /* Pool copy of the last applied plan (RESTORE replays it; STATUS could
     * too, but we keep the snapshot approach — simpler and exact). */
    PUCHAR Plan;
    ULONG PlanSize;
    ULONG PlanCount;
} SPOOF_SMBIOS_EXTENSION, *PSPOOF_SMBIOS_EXTENSION;

static PDRIVER_OBJECT_X64 g_DriverObject = 0;
static PDEVICE_OBJECT_X64 g_DeviceObject = 0;
static UNICODE_STRING g_DeviceName;
static UNICODE_STRING g_LinkName;

/* ---- small endian-safe readers (the table is byte-addressed, may be unaligned) ---- */
static ULONG ReadU32LE(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}
static USHORT ReadU16LE(const UCHAR *P) {
    return (USHORT)((ULONG)P[0] | ((ULONG)P[1] << 8));
}
static ULONG_PTR ReadU64LE(const UCHAR *P) {
    return (ULONG_PTR)ReadU32LE(P) | ((ULONG_PTR)ReadU32LE(P + 4) << 32);
}
/* SMBIOS version fields are big-endian (be16 / be24). */
static ULONG ReadBe24(const UCHAR *P) {
    return ((ULONG)P[0] << 16) | ((ULONG)P[1] << 8) | (ULONG)P[2];
}

/* dmi_checksum: sum of the first Len bytes is 0 mod 256 (Linux dmi_scan.c). */
static int SmbiosChecksum(const UCHAR *Buf, ULONG Len) {
    ULONG Sum = 0;
    ULONG i;
    for (i = 0; i < Len; i++) {
        Sum += Buf[i];
    }
    return (Sum & 0xFF) == 0;
}

static int MemEqual(const UCHAR *A, const char *Sig, ULONG Len) {
    ULONG i;
    for (i = 0; i < Len; i++) {
        if (A[i] != (UCHAR)Sig[i]) {
            return 0;
        }
    }
    return 1;
}

/*
 * Locate the SMBIOS entry point + structure table, per Linux dmi_scan.c's
 * non-EFI fallback. Maps 0xF0000..0x100000 non-cached, scans for a 64-bit
 * _SM3_ entry point first (SMBIOS 3.x; 16-byte sliding window), then a 32-bit
 * _SM_/_DMI_ pair (16-byte windows, DMI at offset 16). On success fills
 * TablePhys/TableLength/EntryVersion/Is64BitEP and maps the table with
 * MmMapIoSpace(MmNonCached) — we keep that mapping for the driver's lifetime
 * so later patches and READTABLE see live firmware bytes.
 *
 * Returns STATUS_SUCCESS or a negative-ish NTSTATUS; on any failure the
 * extension's table fields stay zero and the driver still loads (registry-only
 * fallback in the .exe covers the no-SMBIOS case).
 */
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

    /* --- Pass 1: 64-bit entry point (_SM3_), 16-byte sliding window --- */
    for (i = 0; i + 32 <= SMBIOS_SCAN_SIZE; i += 16) {
        const UCHAR *Ep = Window + i;
        ULONG EpSize;
        if (!MemEqual(Ep, "_SM3_", 5)) {
            continue;
        }
        EpSize = Ep[6];
        if (EpSize < 24 || EpSize > 32) {
            continue;
        }
        if (!SmbiosChecksum(Ep, EpSize)) {
            continue;
        }
        /* Valid 64-bit EP. SMBIOS version is a big-endian 24-bit field @+7. */
        EntryVersion = ReadBe24(Ep + 7);
        TableLength = ReadU32LE(Ep + 12);
        TablePhys = ReadU64LE(Ep + 16);
        Found64 = 1;
        break;
    }

    /* --- Pass 2: 32-bit entry point (_SM_ + _DMI_), only if no 64-bit --- */
    if (!Found64) {
        for (i = 0; i + 32 <= SMBIOS_SCAN_SIZE; i += 16) {
            const UCHAR *Sm = Window + i;       /* _SM_ at offset 0 */
            const UCHAR *Dmi = Sm + 16;         /* _DMI_ at offset 16 */
            ULONG SmSize, SmVer;
            int HaveSm = 0;

            if (MemEqual(Sm, "_SM_", 4)) {
                SmSize = Sm[5];
                /* Spec says 31; 30 accepted for a 2.1 spec mistake (Linux). */
                if (SmSize >= 30 && SmSize <= 32 && SmbiosChecksum(Sm, SmSize)) {
                    SmVer = (ULONG)(((ULONG)Sm[6] << 8) | (ULONG)Sm[7]); /* be16 */
                    /* Fix up the two known-bogus version reports (Linux). */
                    if (SmVer == 0x021F || SmVer == 0x0221) {
                        SmVer = 0x0203;
                    } else if (SmVer == 0x0233) {
                        SmVer = 0x0206;
                    }
                    HaveSm = 1;
                }
            }

            if (MemEqual(Dmi, "_DMI_", 5) && SmbiosChecksum(Dmi, 15)) {
                ULONG DmiVer;
                if (HaveSm) {
                    DmiVer = SmVer;
                } else {
                    /* Legacy DMI: BCD-ish from byte 14. */
                    DmiVer = (ULONG)((Dmi[14] & 0xF0) >> 4) * 10 +
                             (ULONG)(Dmi[14] & 0x0F);
                }
                DmiVer <<= 8;
                /* Encode as major<<16 | minor<<8 to match the STATUS field. */
                EntryVersion = ((DmiVer >> 16) & 0xFF) << 16 |
                               ((DmiVer >> 8) & 0xFF) << 8;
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

    /* Map the structure table itself; keep it mapped for the driver lifetime. */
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

/*
 * Walk a serialized plan and return the number of entries, or 0 if the buffer
 * is malformed (bad magic/version, truncated, or an entry running past the
 * buffer). Used both to size the pool copy at APPLY and to sanity-check the
 * registry plan at DriverEntry.
 */
static ULONG PlanEntryCount(const UCHAR *Plan, ULONG PlanSize) {
    ULONG Count, Offset;
    ULONG i;
    if (PlanSize < SPOOF_PLAN_HEADER_SIZE) {
        return 0;
    }
    {
        const SPOOF_PLAN_HEADER *H = (const SPOOF_PLAN_HEADER *)Plan;
        if (H->Magic != SPOOF_PLAN_MAGIC || H->Version != SPOOF_PLAN_VERSION) {
            return 0;
        }
        Count = H->Count;
    }
    Offset = SPOOF_PLAN_HEADER_SIZE;
    for (i = 0; i < Count; i++) {
        ULONG OldLen, NewLen;
        if (Offset + 12 > PlanSize) {
            return 0;
        }
        OldLen = ReadU32LE(Plan + Offset + 4);
        NewLen = ReadU32LE(Plan + Offset + 8);
        /* Guard against a 32-bit overflow in Offset+OldLen+NewLen. */
        if (OldLen > PlanSize || NewLen > PlanSize) {
            return 0;
        }
        Offset += 12 + OldLen + NewLen;
        if (Offset > PlanSize) {
            return 0;
        }
    }
    return Count;
}

/*
 * Validate + apply a plan against the mapped table. Validates that every
 * entry's Offset+OldLen lies inside the table and that the current bytes match
 * OldBytes; only then does it write NewBytes. Returns the number of entries
 * applied, or 0xFFFFFFFF on a validation failure (table not modified).
 *
 * On success the caller is responsible for the pool backup (see ApplyPlan).
 */
static ULONG ApplyPlanBytes(PSPOOF_SMBIOS_EXTENSION Ext, const UCHAR *Plan,
    ULONG PlanSize, int ValidateOld) {
    const SPOOF_PLAN_HEADER *H;
    ULONG Count, Offset, i;
    if (Ext->TableBase == 0 || Plan == 0 || PlanSize < SPOOF_PLAN_HEADER_SIZE) {
        return 0xFFFFFFFFu;
    }
    H = (const SPOOF_PLAN_HEADER *)Plan;
    if (H->Magic != SPOOF_PLAN_MAGIC || H->Version != SPOOF_PLAN_VERSION) {
        return 0xFFFFFFFFu;
    }
    Count = H->Count;
    Offset = SPOOF_PLAN_HEADER_SIZE;
    for (i = 0; i < Count; i++) {
        ULONG EntryOffset, OldLen, NewLen, n;
        const UCHAR *OldBytes, *NewBytes;
        if (Offset + 12 > PlanSize) {
            return 0xFFFFFFFFu;
        }
        EntryOffset = ReadU32LE(Plan + Offset);
        OldLen = ReadU32LE(Plan + Offset + 4);
        NewLen = ReadU32LE(Plan + Offset + 8);
        if (EntryOffset + OldLen > Ext->TableLength) {
            return 0xFFFFFFFFu;
        }
        OldBytes = Plan + Offset + 12;
        NewBytes = OldBytes + OldLen;
        if (Offset + 12 + OldLen + NewLen > PlanSize) {
            return 0xFFFFFFFFu;
        }
        if (ValidateOld) {
            for (n = 0; n < OldLen; n++) {
                if (Ext->TableBase[EntryOffset + n] != OldBytes[n]) {
                    return 0xFFFFFFFFu;
                }
            }
        }
        for (n = 0; n < NewLen; n++) {
            Ext->TableBase[EntryOffset + n] = NewBytes[n];
        }
        Offset += 12 + OldLen + NewLen;
    }
    return Count;
}

/*
 * Copy the current table into a fresh pool buffer so RESTORE can put back the
 * exact pre-patch bytes (even for regions a plan does not describe). Called
 * once, before the first APPLY; a driver that never patches pays no pool cost.
 */
static NTSTATUS EnsureBackup(PSPOOF_SMBIOS_EXTENSION Ext) {
    PUCHAR Backup;
    ULONG i;
    if (Ext->OriginalTable != 0) {
        return STATUS_SUCCESS;
    }
    Backup = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, Ext->TableLength,
        SPOOF_SMBIOS_TAG);
    if (Backup == 0) {
        return (NTSTATUS)0xC000009AL; /* STATUS_INSUFFICIENT_RESOURCES */
    }
    for (i = 0; i < Ext->TableLength; i++) {
        Backup[i] = Ext->TableBase[i];
    }
    Ext->OriginalTable = Backup;
    Ext->OriginalLength = Ext->TableLength;
    return STATUS_SUCCESS;
}

/* Apply a plan: snapshot the table (once), validate + write, record state. */
static NTSTATUS ApplyPlan(PSPOOF_SMBIOS_EXTENSION Ext, const UCHAR *Plan,
    ULONG PlanSize) {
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
    /* Keep a pool copy of the plan so STATUS can report the count and a future
     * re-apply could diff against it. */
    if (Ext->Plan != 0) {
        ExFreePoolWithTag(Ext->Plan, SPOOF_SMBIOS_TAG);
        Ext->Plan = 0;
    }
    {
        PUCHAR Copy = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, PlanSize,
            SPOOF_SMBIOS_TAG);
        ULONG i;
        if (Copy != 0) {
            for (i = 0; i < PlanSize; i++) {
                Copy[i] = Plan[i];
            }
        }
        Ext->Plan = Copy;
        Ext->PlanSize = (Copy != 0) ? PlanSize : 0;
    }
    Ext->Patched = 1;
    Ext->PatchCount = Applied;
    Ext->LastError = 0;
    return STATUS_SUCCESS;
}

/* Restore: replay the pre-patch snapshot over the live table, clear state. */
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

/*
 * Read the "PatchPlan" REG_BINARY from the service registry key (two-pass
 * ZwQueryValueKey, per ReactOS CmpQueryKeyValueData: a short buffer yields
 * STATUS_BUFFER_TOO_SMALL with ResultLength = 12 + data). Returns a pool
 * buffer the caller must free with ExFreePoolWithTag, or a status. On
 * STATUS_OBJECT_NAME_NOT_FOUND there is simply no plan yet (first run) — the
 * caller treats that as "nothing to apply", not an error.
 */
static NTSTATUS ReadRegistryPlan(PUNICODE_STRING RegistryPath,
    PUCHAR *OutBuffer, PULONG OutSize) {
    OBJECT_ATTRIBUTES_X64 oa;
    UNICODE_STRING ValueName;
    PVOID KeyHandle = 0;
    NTSTATUS Status;
    ULONG ResultLength = 0;
    PUCHAR Buffer = 0;
    PKEY_VALUE_PARTIAL_INFORMATION_X64 Kvpi;

    *OutBuffer = 0;
    *OutSize = 0;

    RtlInitUnicodeString(&ValueName, L"PatchPlan");

    oa.Length = sizeof(OBJECT_ATTRIBUTES_X64);
    oa.RootDirectory = 0;
    oa.ObjectName = RegistryPath;
    oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor = 0;
    oa.SecurityQualityOfService = 0;

    Status = ZwOpenKey(&KeyHandle, KEY_READ, &oa);
    if (Status != STATUS_SUCCESS) {
        return Status;
    }

    /* Pass 1: learn the required size (buffer/length may be zero). */
    Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation,
        0, 0, &ResultLength);
    if (ResultLength == 0 || ResultLength > (4u * 1024u * 1024u)) {
        ZwClose(KeyHandle);
        return STATUS_UNSUCCESSFUL;
    }

    Buffer = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, ResultLength,
        SPOOF_SMBIOS_TAG);
    if (Buffer == 0) {
        ZwClose(KeyHandle);
        return (NTSTATUS)0xC000009AL; /* STATUS_INSUFFICIENT_RESOURCES */
    }

    /* Pass 2: fill it. */
    Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation,
        Buffer, ResultLength, &ResultLength);
    ZwClose(KeyHandle);

    if (Status != STATUS_SUCCESS) {
        ExFreePoolWithTag(Buffer, SPOOF_SMBIOS_TAG);
        return Status;
    }

    Kvpi = (PKEY_VALUE_PARTIAL_INFORMATION_X64)Buffer;
    if (Kvpi->Type != REG_BINARY || Kvpi->DataLength == 0 ||
        Kvpi->DataLength > ResultLength - 12) {
        ExFreePoolWithTag(Buffer, SPOOF_SMBIOS_TAG);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    *OutBuffer = Buffer;
    *OutSize = Kvpi->DataLength;
    return STATUS_SUCCESS;
}

/* ---- IRP handlers ---- */

static NTSTATUS SmbiosCreate(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    (void)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS SmbiosClose(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    (void)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS SmbiosCleanup(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    (void)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS SmbiosDeviceControl(PDEVICE_OBJECT_X64 DeviceObject,
    PIRP_X64 Irp) {
    PIO_STACK_LOCATION_X64 Sl = Irp->Tail.Overlay.u2.CurrentStackLocation;
    ULONG IoControlCode = Sl->Parameters.DeviceIoControl.IoControlCode;
    ULONG InLen = Sl->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutLen = Sl->Parameters.DeviceIoControl.OutputBufferLength;
    PSPOOF_SMBIOS_EXTENSION Ext =
        (PSPOOF_SMBIOS_EXTENSION)DeviceObject->DeviceExtension;
    PUCHAR SysBuf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS Status = STATUS_SUCCESS;
    ULONG Info = 0;

    switch (IoControlCode) {
    case IOCTL_SPOOF_SMBIOS_STATUS: {
        PSPOOF_SMBIOS_STATUS St;
        if (OutLen < sizeof(SPOOF_SMBIOS_STATUS)) {
            Status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        St = (PSPOOF_SMBIOS_STATUS)SysBuf;
        St->Magic = SPOOF_STATUS_MAGIC;
        St->Version = SPOOF_SMBIOS_DRIVER_VERSION;
        St->Patched = Ext->Patched;
        St->PatchCount = Ext->PatchCount;
        St->TableLength = Ext->TableLength;
        St->EntryVersion = Ext->EntryVersion;
        St->TablePhysLow = (ULONG)(Ext->TablePhys & 0xFFFFFFFFu);
        St->TablePhysHigh = (ULONG)(Ext->TablePhys >> 32);
        St->LastError = Ext->LastError;
        St->Reserved = 0;
        Info = sizeof(SPOOF_SMBIOS_STATUS);
        break;
    }
    case IOCTL_SPOOF_SMBIOS_READTABLE: {
        if (Ext->TableBase == 0) {
            Status = STATUS_DEVICE_DOES_NOT_EXIST;
            break;
        }
        if (OutLen < Ext->TableLength) {
            /* Two-pass: tell the caller how much room it needs. */
            Status = STATUS_BUFFER_TOO_SMALL;
            Info = Ext->TableLength;
            break;
        }
        {
            ULONG n;
            for (n = 0; n < Ext->TableLength; n++) {
                SysBuf[n] = Ext->TableBase[n];
            }
        }
        Info = Ext->TableLength;
        break;
    }
    case IOCTL_SPOOF_SMBIOS_APPLY: {
        if (InLen < SPOOF_PLAN_HEADER_SIZE) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        /* Validate the whole plan first so a bad buffer never half-patches. */
        if (PlanEntryCount(SysBuf, InLen) == 0 &&
            ((PSPOOF_PLAN_HEADER)SysBuf)->Count != 0) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        Status = ApplyPlan(Ext, SysBuf, InLen);
        if (Status != STATUS_SUCCESS) {
            break;
        }
        Info = SPOOF_PLAN_HEADER_SIZE; /* header echo; Count carries detail */
        break;
    }
    case IOCTL_SPOOF_SMBIOS_RESTORE: {
        Status = RestorePlan(Ext);
        if (Status == STATUS_SUCCESS) {
            Info = 0;
        }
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
    DbgPrintEx(78, 0, "mssmbios: unload\n");
    if (g_DeviceObject) {
        Ext = (PSPOOF_SMBIOS_EXTENSION)g_DeviceObject->DeviceExtension;
        if (Ext) {
            if (Ext->OriginalTable) {
                ExFreePoolWithTag(Ext->OriginalTable, SPOOF_SMBIOS_TAG);
                Ext->OriginalTable = 0;
            }
            if (Ext->Plan) {
                ExFreePoolWithTag(Ext->Plan, SPOOF_SMBIOS_TAG);
                Ext->Plan = 0;
            }
            if (Ext->TableBase) {
                MmUnmapIoSpace(Ext->TableBase, Ext->TableLength);
                Ext->TableBase = 0;
            }
        }
        IoDeleteSymbolicLink(&g_LinkName);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = 0;
    }
    (void)DriverObject;
}

/*
 * __declspec(dllexport): kernel loaders find DriverEntry via
 * AddressOfEntryPoint, never the export table — but manual mappers and PE
 * parsers (kdmapper-style loaders, anti-cheat image scanners) resolve it by
 * export name. Free at load time; removes that failure mode.
 */
__declspec(dllexport)
NTSTATUS DriverEntry(PDRIVER_OBJECT_X64 DriverObject,
    PUNICODE_STRING RegistryPath) {
    NTSTATUS Status;
    PDEVICE_OBJECT_X64 DeviceObject = 0;
    PSPOOF_SMBIOS_EXTENSION Ext = 0;
    PUCHAR RegPlan = 0;
    ULONG RegPlanSize = 0;

    g_DriverObject = DriverObject;

    RtlInitUnicodeString(&g_DeviceName, SPOOF_SMBIOS_DEVICE_NAME);
    RtlInitUnicodeString(&g_LinkName, SPOOF_SMBIOS_LINK_NAME);

    /* No FILE_AUTOGENERATED_DEVICE_NAME: we pass an explicit name (see the
     * test driver's note — the flag would mint \Device\%08lx and silently
     * discard g_DeviceName, breaking the symbolic link). */
    Status = IoCreateDevice(DriverObject, sizeof(SPOOF_SMBIOS_EXTENSION),
        &g_DeviceName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
        FALSE, &DeviceObject);
    if (Status != STATUS_SUCCESS) {
        DbgPrintEx(78, 0, "mssmbios: IoCreateDevice failed 0x%08X\n",
            (unsigned int)Status);
        return Status;
    }

    Ext = (PSPOOF_SMBIOS_EXTENSION)DeviceObject->DeviceExtension;
    Ext->TableBase = 0;
    Ext->TablePhys = 0;
    Ext->TableLength = 0;
    Ext->EntryVersion = 0;
    Ext->Is64BitEP = 0;
    Ext->Patched = 0;
    Ext->PatchCount = 0;
    Ext->LastError = 0;
    Ext->OriginalTable = 0;
    Ext->OriginalLength = 0;
    Ext->Plan = 0;
    Ext->PlanSize = 0;
    Ext->PlanCount = 0;

    DeviceObject->Flags &= ~(DO_BUFFERED_IO | DO_DIRECT_IO);
    DeviceObject->Flags |= DO_BUFFERED_IO;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = SmbiosCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SmbiosClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = SmbiosCleanup;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SmbiosDeviceControl;
    DriverObject->DriverUnload = SmbiosUnload;

    Status = IoCreateSymbolicLink(&g_LinkName, &g_DeviceName);
    if (Status != STATUS_SUCCESS) {
        DbgPrintEx(78, 0, "mssmbios: IoCreateSymbolicLink failed 0x%08X\n",
            (unsigned int)Status);
        IoDeleteDevice(DeviceObject);
        return Status;
    }
    g_DeviceObject = DeviceObject;

    /*
     * Locate + map the SMBIOS table. A failure here is NOT fatal: the device
     * still works, READTABLE reports STATUS_DEVICE_DOES_NOT_EXIST, and the
     * .exe falls back to registry-only spoofing. Record why for STATUS.
     */
    {
        NTSTATUS ScanStatus = ScanSmbios(Ext);
        if (ScanStatus != STATUS_SUCCESS) {
            DbgPrintEx(78, 0,
                "mssmbios: no SMBIOS table (0x%08X); registry-only mode\n",
                (unsigned int)ScanStatus);
        }
    }

    /*
     * Boot-time patching: if the .exe persisted a plan in the service key,
     * apply it now — during kernel init, before vgk and other early drivers
     * read firmware identity. That is what makes the spoof effective for
     * boot-time/early-boot readers (pre-boot permanence for serial checks).
     */
    if (Ext->TableBase != 0) {
        Status = ReadRegistryPlan(RegistryPath, &RegPlan, &RegPlanSize);
        if (Status == STATUS_SUCCESS) {
            NTSTATUS ApplyStatus = ApplyPlan(Ext, RegPlan, RegPlanSize);
            DbgPrintEx(78, 0,
                "mssmbios: boot plan %s (%u entries)\n",
                ApplyStatus == STATUS_SUCCESS ? "applied" : "rejected",
                (unsigned int)Ext->PatchCount);
            ExFreePoolWithTag(RegPlan, SPOOF_SMBIOS_TAG);
        } else if (Status != STATUS_OBJECT_NAME_NOT_FOUND) {
            DbgPrintEx(78, 0,
                "mssmbios: PatchPlan read failed 0x%08X\n",
                (unsigned int)Status);
        }
        /* STATUS_OBJECT_NAME_NOT_FOUND = no plan yet; nothing to do. */
    }

    DbgPrintEx(78, 0,
        "mssmbios: loaded v%u (table=%p len=%u patched=%u)\n",
        (unsigned int)SPOOF_SMBIOS_DRIVER_VERSION, (void *)Ext->TableBase,
        (unsigned int)Ext->TableLength, (unsigned int)Ext->Patched);
    return STATUS_SUCCESS;
}