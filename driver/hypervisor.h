/*
 * hypervisor.h — VMX root-mode shim for msfirmware.sys (driver v3).
 *
 * A resident, fail-safe Intel-VT shim: at DriverEntry the driver VMXONs on
 * every online CPU and VMLAUNCHes into a "guest" that is all of Windows. From
 * then on every CPUID execution exits into the shim, which substitutes the
 * planned register values and VMRESUMEs — so CPUID spoofing holds for
 * boot-time anti-cheat drivers, ring 3, and everything in between, below every
 * registry/SMBIOS surface the rest of the driver rewrites.
 *
 * Design rules (all failure paths degrade, never crash):
 *   - VMX is only entered when the CPU supports it (CPUID.1:ECX.5), VMX is not
 *     already locked/disabled by firmware (IA32_FEATURE_CONTROL), and we are
 *     not already running under another hypervisor (CPUID leaf 0x40000000
 *     signature: Hyper-V / KVM / VMware all skip VMXON).
 *   - Any setup failure disables the shim and leaves Windows running natively;
 *     the STATUS IOCTL reports the reason.
 *   - CPUID exits, PCI config I/O (0xCF8/0xCFC-0xCFF), RTC CMOS I/O
 *     (0x70/0x71), legacy-ATA PIO I/O (0x1F0-0x1F7/0x3F6) and CR4 access
 *     (to hide VMXE) exit into the shim. Interrupts and MSR access are not
 *     exiting-enabled, so they run natively at full speed.
 *   - Plans are immutable structs swapped by pointer (the storageflt pattern):
 *     a VMEXIT reader may observe an older plan mid-swap but never a freed one.
 */
#ifndef HYPERVISOR_H
#define HYPERVISOR_H

#include "ntddk_min.h"

/* CPUID leaf override — wire format mirrors SCPD in internal/spoof/cpuid.go:
 * "SCPD" + u32 version + u32 count, then 32-byte entries
 * (leaf, subleaf, regMask, reserved, EAX, EBX, ECX, EDX). The cap matches
 * cpuIdMaxEntries in cpuid.go (24): vendor + brand + topology + SMT + clocks
 * + signature + the 8 cache subleaves the planner can emit at once. */
#define SPOOF_CPUID_MAX_ENTRIES 32
#define SPOOF_CPUID_REG_EAX 0x1u
#define SPOOF_CPUID_REG_EBX 0x2u
#define SPOOF_CPUID_REG_ECX 0x4u
#define SPOOF_CPUID_REG_EDX 0x8u

typedef struct _SPOOF_CPUID_LEAF {
    ULONG Leaf;
    ULONG Subleaf;
    ULONG RegMask;
    ULONG Reserved;
    ULONG Eax;
    ULONG Ebx;
    ULONG Ecx;
    ULONG Edx;
} SPOOF_CPUID_LEAF, *PSPOOF_CPUID_LEAF;

/* PCI config override — wire format mirrors SCFG in internal/spoof/pciconfig.go:
 * "SCFG" + u32 version + u32 count, then 12-byte entries (addr, mask, value).
 * addr = (bus<<16)|(dev<<11)|(fn<<8)|reg with reg a DWORD offset. The planner
 * emits a wildcard bus/dev/fn (0xFFFF/0x1F/0x07) for the GPU header registers;
 * the driver resolves it at apply time by scanning the bus for the real
 * VID/DID that config 0x00 still reports (the plan carries the spoofed pair). */
#define SPOOF_PCI_MAX_ENTRIES    32
#define SPOOF_PCI_WILDCARD_BUS   0xFFFFu
#define SPOOF_PCI_WILDCARD_DEV   0x1Fu
#define SPOOF_PCI_WILDCARD_FN    0x07u
#define SPOOF_PCI_CFG_VID_DID    0x00u /* vendor (low half) / device (high half) */
#define SPOOF_PCI_CFG_REVISION   0x08u /* low byte = revision */
#define SPOOF_PCI_CFG_SUBSYS_VID 0x2Cu /* subsystem vendor */
#define SPOOF_PCI_CFG_SUBSYS_DID 0x2Eu /* subsystem device */

/* SGPU section cap: how many EDID blocks the wire can carry (the Go writer
 * caps at gpuEdidMaxBlocks in internal/spoof/gpuident.go). Both C halves use
 * it to validate the SGPU wire length; the block bytes themselves are the
 * registry applier's business, never consumed in the driver. */
#define SPOOF_GPU_MAX_BLOCKS 4

typedef struct _SPOOF_PCI_OVERRIDE {
    ULONG Addr;
    ULONG Mask;
    ULONG Value;
} SPOOF_PCI_OVERRIDE, *PSPOOF_PCI_OVERRIDE;

/* One override with the wildcard bus/dev/fn resolved to real numbers. */
typedef struct _SPOOF_PCI_RESOLVED {
    ULONG Bus;
    ULONG Dev;
    ULONG Fn;
    ULONG Reg;
    ULONG Mask;
    ULONG Value;
} SPOOF_PCI_RESOLVED, *PSPOOF_PCI_RESOLVED;

/* Immutable plan; swapped in whole (see design rules above). */
typedef struct _SPOOF_HV_PLAN {
    ULONG CpuIdCount;
    SPOOF_CPUID_LEAF CpuId[SPOOF_CPUID_MAX_ENTRIES];
    ULONG PciCount;
    SPOOF_PCI_RESOLVED Pci[SPOOF_PCI_MAX_ENTRIES];
} SPOOF_HV_PLAN, *PSPOOF_HV_PLAN;

/* Reported through the STATUS IOCTL so userland verify can see the shim. */
typedef struct _SPOOF_HV_STATE {
    ULONG Supported;  /* 1 = VMXON succeeded on at least one CPU */
    ULONG Vmlaunched; /* 1 = the shim is currently hosting the guest */
    ULONG CpuIdCount; /* leaf overrides in the active plan */
    ULONG PciCount;   /* config overrides in the active plan */
    ULONG Reason;     /* NTSTATUS of the last failure; 0 = none */
    ULONG EptEnabled; /* 1 = EPT active (MMCONFIG trapped via EPT) */
    ULONG EptDegrades;/* CPUs that fell back to EPT-off on unknown faults */
    ULONG MsrTrapped; /* 1 = MSR bitmap exits hide FEATURE_CONTROL/VMX MSRs */
    ULONG CrTrapped;  /* 1 = CR-access exits hide CR4.VMXE */
    ULONG RdtscTrapped; /* 1 = RDTSC exits add timing jitter */
    ULONG Reserved;
} SPOOF_HV_STATE, *PSPOOF_HV_STATE;

extern SPOOF_HV_STATE g_SpoofHvState;

/* hypervisor.c exports (called from spoofdrv.c) */
VOID SpoofHvInit(VOID);
VOID SpoofHvUninit(VOID);
NTSTATUS SpoofHvLoadCpuidPlan(const UCHAR *Data, ULONG Length);
NTSTATUS SpoofHvLoadPciPlan(const UCHAR *Data, ULONG Length);
NTSTATUS SpoofHvLoadGpuPlan(const UCHAR *Data, ULONG Length);
/* SPST storage identity for the shim's hardware-direct I/O surfaces (RTC
 * seed + legacy-ATA IDENTIFY/sector model). Wire format is the same SPST
 * section storageflt.c parses; the shim keeps its own copy. */
NTSTATUS SpoofHvLoadStoragePlan(const UCHAR *Data, ULONG Length);
VOID SpoofHvClearPlans(VOID);
/* Apply the resolved config overrides to live config space (GPU header). */
NTSTATUS SpoofHvApplyPciPlan(VOID);
/* Direct config-space access for the PCI config IOCTL (verify path). */
NTSTATUS SpoofHvReadConfig(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, PULONG Value);
NTSTATUS SpoofHvWriteConfig(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, ULONG Value);
/* Wildcard-aware forms for the config IOCTL. */
NTSTATUS SpoofHvResolveGpu(PULONG Bus, PULONG Dev, PULONG Fn);
NTSTATUS SpoofHvReadConfigAddr(ULONG Addr, PULONG Value);
NTSTATUS SpoofHvWriteConfigAddr(ULONG Addr, ULONG Value);

#endif /* HYPERVISOR_H */