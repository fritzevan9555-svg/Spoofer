/*
 * spoofdrv.h — shared definitions between the control device (spoofdrv.c)
 * and the storage filter (storageflt.c) halves of msfirmware.sys.
 */
#ifndef SPOOFDRV_H
#define SPOOFDRV_H

#include "ntddk_min.h"

#define SPOOF_EXT_MAGIC_CONTROL 0x4354524Cu /* 'CTRL' */
#define SPOOF_EXT_MAGIC_FILTER  0x46494C54u /* 'FILT' */

/* Storage identity table. Layout must match internal/spoof/storage.go
 * (STSP/SPST wire format: fixed-size NUL-padded ASCII fields). */
#define SPOOF_STORAGE_VENDOR_MAX   16
#define SPOOF_STORAGE_MODEL_MAX    48
#define SPOOF_STORAGE_FIRMWARE_MAX 16
#define SPOOF_STORAGE_SERIAL_MAX   32
#define SPOOF_MAX_STORAGE_ENTRIES  16

typedef struct _SPOOF_STORAGE_ENTRY {
    char OldVendor[SPOOF_STORAGE_VENDOR_MAX];
    char OldModel[SPOOF_STORAGE_MODEL_MAX];
    char OldFirmware[SPOOF_STORAGE_FIRMWARE_MAX];
    char OldSerial[SPOOF_STORAGE_SERIAL_MAX];
    char NewVendor[SPOOF_STORAGE_VENDOR_MAX];
    char NewModel[SPOOF_STORAGE_MODEL_MAX];
    char NewFirmware[SPOOF_STORAGE_FIRMWARE_MAX];
    char NewSerial[SPOOF_STORAGE_SERIAL_MAX];
} SPOOF_STORAGE_ENTRY;

typedef struct _SPOOF_STORAGE_PLAN {
    ULONG Count;
    SPOOF_STORAGE_ENTRY Entries[SPOOF_MAX_STORAGE_ENTRIES];
} SPOOF_STORAGE_PLAN;

/* Per-device extension for a filter device object created by AddDevice. */
typedef struct _SPOOF_FILTER_EXTENSION {
    ULONG Magic;                 /* SPOOF_EXT_MAGIC_FILTER */
    PDEVICE_OBJECT_X64 LowerDevice;    /* next device below this filter */
    PDEVICE_OBJECT_X64 PhysicalDevice; /* PDO this filter was attached to */
    ULONG StorageSlot;           /* 0 = unknown; else matched entry index + 1 */
} SPOOF_FILTER_EXTENSION, *PSPOOF_FILTER_EXTENSION;

/* storageflt.c exports */
NTSTATUS SpoofFilterAddDevice(PDRIVER_OBJECT_X64 DriverObject,
    PDEVICE_OBJECT_X64 PhysicalDeviceObject);
NTSTATUS SpoofStoragePnp(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp);
NTSTATUS SpoofStorageDeviceControl(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp);
NTSTATUS SpoofStoragePassThrough(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp);
NTSTATUS SpoofStoragePower(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp);
VOID SpoofLoadStoragePlan(const UCHAR *Data, ULONG Length);
VOID SpoofClearStoragePlan(VOID);

/* spoofdrv.c exports */
VOID SpoofTryApplyDeferredCpu(VOID);

#endif /* SPOOFDRV_H */
