/*
 * spoofdrv.h — shared definitions between the control device (spoofdrv.c)
 * and the storage filter (storageflt.c) halves of msfirmware.sys.
 */
#ifndef SPOOFDRV_H
#define SPOOFDRV_H

#include "ntddk_min.h"
#include "hypervisor.h"

#define SPOOF_EXT_MAGIC_CONTROL 0x4354524Cu /* 'CTRL' */
#define SPOOF_EXT_MAGIC_FILTER  0x46494C54u /* 'FILT' */
#define SPOOF_USB_MAX_ENTRIES   16
#define SPOOF_USB_DESC_MAX      252  /* max string-descriptor payload bytes */
/* SPOOF_GPU_MAX_BLOCKS lives in hypervisor.h (shared SGPU wire cap). */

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
    /* SPST v2 extensions (keep layout 8-byte aligned at the end). */
    unsigned long long NewCapacityBytes;
    UCHAR NewBusType;
    UCHAR Reserved[7];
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
VOID SpoofLoadUsbPlan(const UCHAR *Data, ULONG Length);
VOID SpoofClearUsbPlan(VOID);
ULONG SpoofUsbPlanCount(VOID);
VOID SpoofLoadGpuPlan(const UCHAR *Data, ULONG Length);
VOID SpoofClearGpuPlan(VOID);
VOID SpoofLoadMonitorPlan(const UCHAR *Data, ULONG Length);
VOID SpoofClearMonitorPlan(VOID);
VOID SpoofMonitorRewrite(PIRP_X64 Irp);
ULONG SpoofGpuPlanCount(VOID);

/* spoofdrv.c exports */
VOID SpoofTryApplyDeferredCpu(VOID);
VOID SpoofTryApplyDeferredGpuUUID(VOID);

/* PCI config access IOCTL (0x804) request/response, 16 bytes, METHOD_BUFFERED.
 * Addr = (bus<<16)|(dev<<11)|(fn<<8)|reg; wildcard bus/dev/fn 0xFFFF/0x1F/0x07
 * addresses the resolved GPU. Write=0 reads Value; Write=1 writes Value. */
typedef struct _SPOOF_PCI_CONFIG_REQ {
    ULONG Addr;
    ULONG Value;
    ULONG Write;
    ULONG Mask;
} SPOOF_PCI_CONFIG_REQ, *PSPOOF_PCI_CONFIG_REQ;

/* acpi.c exports */
VOID SpoofLoadAcpiPlan(const UCHAR *Data, ULONG Length);
VOID SpoofClearAcpiPlan(VOID);
VOID SpoofLoadMsdmPlan(const UCHAR *Data, ULONG Length);

/* hypervisor.c extra entry points used by spoofdrv.c */
NTSTATUS SpoofHvLoadGpuPlan(const UCHAR *Data, ULONG Length);
NTSTATUS SpoofHvWriteConfigAddr(ULONG Addr, ULONG Value);

#endif /* SPOOFDRV_H */
