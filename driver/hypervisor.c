/*
 * hypervisor.c — resident Intel VMX root-mode shim (driver v3).
 *
 * See hypervisor.h for the contract. The shim VMXONs each active CPU, loads a
 * per-CPU VMCS and VMLAUNCHes into a guest that is all of Windows. Every CPUID
 * exits back into the root-mode handler, which executes the real CPUID on the
 * logical processor and overlays the planned register values. I/O port
 * 0xCF8/0xCFC..0xCFF (PCI config mechanism #1) is also trapped via an I/O
 * bitmap so config-space reads observe the planned GPU header/subsystem
 * patches without touching any other I/O port.
 *
 * All failures degrade to native operation; nothing here is required for the
 * rest of the driver to work.
 */
#include "hypervisor.h"

#ifndef HV_TAG
#define HV_TAG 0x56534D53u /* 'SMSV' */
#endif

/* ---- MSRs ---- */
#define MSR_IA32_FEATURE_CONTROL 0x03Au
#define MSR_IA32_VMX_BASIC       0x480u
#define MSR_IA32_VMX_PINBASED    0x481u
#define MSR_IA32_VMX_PROCBASED   0x482u
#define MSR_IA32_VMX_EXIT_CTLS   0x483u
#define MSR_IA32_VMX_ENTRY_CTLS  0x484u
#define MSR_IA32_VMX_CR0_FIXED0  0x486u
#define MSR_IA32_VMX_CR0_FIXED1  0x487u
#define MSR_IA32_VMX_CR4_FIXED0  0x488u
#define MSR_IA32_VMX_CR4_FIXED1  0x489u
#define MSR_IA32_VMX_PROCBASED2  0x48Bu
#define MSR_IA32_DEBUGCTL        0x1D9u
#define MSR_IA32_SYSENTER_CS     0x174u
#define MSR_IA32_SYSENTER_ESP    0x175u
#define MSR_IA32_SYSENTER_EIP    0x176u
#define MSR_IA32_FS_BASE         0xC0000100u
#define MSR_IA32_GS_BASE         0xC0000101u
#define MSR_IA32_EFER            0xC0000080u

/* ---- VM-execution control bits ---- */
#define CPU_BASED_USE_IO_BITMAPS   0x02000000u
#define CPU_BASED_USE_MSR_BITMAPS  0x10000000u
#define CPU_BASED_ACTIVATE_2ND     0x80000000u
#define SECONDARY_ENABLE_RDTSCP    0x00000008u
#define SECONDARY_ENABLE_INVPCID   0x00001000u
#define SECONDARY_ENABLE_XSAVES    0x00100000u
#define VM_EXIT_IA32E_MODE         0x00000200u
#define VM_ENTRY_IA32E_MODE        0x00000200u

/* ---- VMCS field encodings ---- */
#define VMCS_LINK_POINTER       0x2800u
#define VMCS_MSR_BITMAP         0x2004u
#define VMCS_IO_BITMAP_A        0x2000u
#define VMCS_IO_BITMAP_B        0x2002u
#define VMCS_PIN_BASED          0x4000u
#define VMCS_PROC_BASED         0x4002u
#define VMCS_EXCEPTION_BITMAP   0x4004u
#define VMCS_EXIT_CTLS          0x400Cu
#define VMCS_ENTRY_CTLS         0x4012u
#define VMCS_SECONDARY_CTLS     0x401Eu

#define VMCS_GUEST_ES_SEL       0x0800u
#define VMCS_GUEST_CS_SEL       0x0802u
#define VMCS_GUEST_SS_SEL       0x0804u
#define VMCS_GUEST_DS_SEL       0x0806u
#define VMCS_GUEST_FS_SEL       0x0808u
#define VMCS_GUEST_GS_SEL       0x080Au
#define VMCS_GUEST_LDTR_SEL     0x080Cu
#define VMCS_GUEST_TR_SEL       0x080Eu
#define VMCS_HOST_ES_SEL        0x0C00u
#define VMCS_HOST_CS_SEL        0x0C02u
#define VMCS_HOST_SS_SEL        0x0C04u
#define VMCS_HOST_DS_SEL        0x0C06u
#define VMCS_HOST_FS_SEL        0x0C08u
#define VMCS_HOST_GS_SEL        0x0C0Au
#define VMCS_HOST_TR_SEL        0x0C0Cu

#define VMCS_EXIT_REASON        0x4402u
#define VMCS_EXIT_INSTR_LEN     0x440Cu
#define VMCS_EXIT_QUAL          0x6400u
#define VMCS_VM_INSTR_ERROR     0x4400u

#define VMCS_GUEST_ES_LIMIT     0x4800u
#define VMCS_GUEST_CS_LIMIT     0x4802u
#define VMCS_GUEST_SS_LIMIT     0x4804u
#define VMCS_GUEST_DS_LIMIT     0x4806u
#define VMCS_GUEST_FS_LIMIT     0x4808u
#define VMCS_GUEST_GS_LIMIT     0x480Au
#define VMCS_GUEST_LDTR_LIMIT   0x480Cu
#define VMCS_GUEST_TR_LIMIT     0x480Eu
#define VMCS_GUEST_GDTR_LIMIT   0x4810u
#define VMCS_GUEST_IDTR_LIMIT   0x4812u
#define VMCS_GUEST_ES_AR        0x4814u
#define VMCS_GUEST_CS_AR        0x4816u
#define VMCS_GUEST_SS_AR        0x4818u
#define VMCS_GUEST_DS_AR        0x481Au
#define VMCS_GUEST_FS_AR        0x481Cu
#define VMCS_GUEST_GS_AR        0x481Eu
#define VMCS_GUEST_LDTR_AR      0x4820u
#define VMCS_GUEST_TR_AR        0x4822u
#define VMCS_GUEST_INTR_STATE   0x4824u
#define VMCS_GUEST_ACTIVITY     0x4826u
#define VMCS_GUEST_SYSENTER_CS  0x482Au

#define VMCS_HOST_SYSENTER_CS   0x4C00u
#define VMCS_CR0_GUEST_HOST_MASK 0x6000u
#define VMCS_CR4_GUEST_HOST_MASK 0x6002u
#define VMCS_CR0_READ_SHADOW    0x6004u
#define VMCS_CR4_READ_SHADOW    0x6006u

#define VMCS_GUEST_CR0          0x6800u
#define VMCS_GUEST_CR3          0x6802u
#define VMCS_GUEST_CR4          0x6804u
#define VMCS_GUEST_ES_BASE      0x6806u
#define VMCS_GUEST_CS_BASE      0x6808u
#define VMCS_GUEST_SS_BASE      0x680Au
#define VMCS_GUEST_DS_BASE      0x680Cu
#define VMCS_GUEST_FS_BASE      0x680Eu
#define VMCS_GUEST_GS_BASE      0x6810u
#define VMCS_GUEST_LDTR_BASE    0x6812u
#define VMCS_GUEST_TR_BASE      0x6814u
#define VMCS_GUEST_GDTR_BASE    0x6816u
#define VMCS_GUEST_IDTR_BASE    0x6818u
#define VMCS_GUEST_DR7          0x681Au
#define VMCS_GUEST_RSP          0x681Cu
#define VMCS_GUEST_RIP          0x681Eu
#define VMCS_GUEST_RFLAGS       0x6820u
#define VMCS_GUEST_PENDING_DBG  0x6822u
#define VMCS_GUEST_SYSENTER_ESP 0x6824u
#define VMCS_GUEST_SYSENTER_EIP 0x6826u
#define VMCS_GUEST_DEBUGCTL     0x2802u
#define VMCS_GUEST_EFER         0xC0E0u
#define VMCS_HOST_EFER          0x8200u

#define VMCS_HOST_CR0           0x6C00u
#define VMCS_HOST_CR3           0x6C02u
#define VMCS_HOST_CR4           0x6C04u
#define VMCS_HOST_FS_BASE       0x6C06u
#define VMCS_HOST_GS_BASE       0x6C08u
#define VMCS_HOST_TR_BASE       0x6C0Au
#define VMCS_HOST_GDTR_BASE     0x6C0Cu
#define VMCS_HOST_IDTR_BASE     0x6C0Eu
#define VMCS_HOST_SYSENTER_ESP  0x6C10u
#define VMCS_HOST_SYSENTER_EIP  0x6C12u
#define VMCS_HOST_RSP           0x6C14u
#define VMCS_HOST_RIP           0x6C16u

#define EXIT_CPUID      10u
#define EXIT_INVD       13u
#define EXIT_VMCALL     18u
#define EXIT_CR_ACCESS  28u
#define EXIT_IO         30u
#define EXIT_XSETBV     55u

#define HYPERVISOR_MAGIC_CPUID 0x53504656u /* 'SPFV' */

#define HV_MAX_CPUS 32 /* KAFFINITY is 32-bit; 1ULL<<i truncates for i>=32 */
#define HV_HOST_STACK_SIZE 16384u
#define HV_PAGE_SIZE 4096u

/* ---- register save area used by the asm exit entry (see push order below) ---- */
typedef struct _HV_REGS {
    ULONG64 R15, R14, R13, R12, R11, R10, R9, R8;
    ULONG64 Rdi, Rsi, Rbp, Rbx, Rdx, Rcx, Rax;
} HV_REGS, *PHV_REGS;

/* Unload handoff globals read by the asm iretq path. Written only while the
 * unloading CPU is the sole CPU executing the magic CPUID sequence. */
volatile ULONG64 g_HvUnloadRip;
volatile ULONG64 g_HvUnloadRsp;
volatile ULONG64 g_HvUnloadRflags;
volatile ULONG64 g_HvUnloadCs;
volatile ULONG64 g_HvUnloadSs;
volatile ULONG64 g_HvUnloadRax;
volatile ULONG64 g_HvUnloadCr3;
volatile ULONG64 g_HvUnloadFsBase;
volatile ULONG64 g_HvUnloadGsBase;
volatile ULONG64 g_HvUnloadSysEnterCs;
volatile ULONG64 g_HvUnloadSysEnterEsp;
volatile ULONG64 g_HvUnloadSysEnterEip;

/* Forward declaration of the asm entry point. */
extern VOID SpoofHvExitEntry(VOID);

/* ---- inline asm helpers ---- */
static FORCE_INLINE void HvCpuid(ULONG Leaf, ULONG Sub, ULONG Out[4]) {
    ULONG a = Leaf, b = 0, c = Sub, d = 0;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    Out[0] = a; Out[1] = b; Out[2] = c; Out[3] = d;
}

static FORCE_INLINE ULONG64 HvReadMsr(ULONG Msr) {
    ULONG lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(Msr));
    return ((ULONG64)hi << 32) | lo;
}
static FORCE_INLINE void HvWriteMsr(ULONG Msr, ULONG64 Val) {
    __asm__ volatile("wrmsr" : : "c"(Msr), "a"((ULONG)Val), "d"((ULONG)(Val >> 32)));
}
static FORCE_INLINE ULONG64 HvReadCr0(VOID) {
    ULONG64 v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v;
}
static FORCE_INLINE ULONG64 HvReadCr3(VOID) {
    ULONG64 v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v;
}
static FORCE_INLINE ULONG64 HvReadCr4(VOID) {
    ULONG64 v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v;
}
static FORCE_INLINE VOID HvWriteCr0(ULONG64 v) {
    __asm__ volatile("mov %0, %%cr0" : : "r"(v) : "memory");
}
static FORCE_INLINE VOID HvWriteCr3(ULONG64 v) {
    __asm__ volatile("mov %0, %%cr3" : : "r"(v) : "memory");
}
static FORCE_INLINE VOID HvWriteCr4(ULONG64 v) {
    __asm__ volatile("mov %0, %%cr4" : : "r"(v) : "memory");
}
static FORCE_INLINE ULONG64 HvReadDr7(VOID) {
    ULONG64 v; __asm__ volatile("mov %%dr7, %0" : "=r"(v)); return v;
}
static FORCE_INLINE USHORT HvReadSeg(ULONG Which) {
    USHORT v = 0;
    switch (Which) {
    case 0: __asm__ volatile("mov %%cs, %0" : "=r"(v)); break;
    case 1: __asm__ volatile("mov %%ss, %0" : "=r"(v)); break;
    case 2: __asm__ volatile("mov %%ds, %0" : "=r"(v)); break;
    case 3: __asm__ volatile("mov %%es, %0" : "=r"(v)); break;
    case 4: __asm__ volatile("mov %%fs, %0" : "=r"(v)); break;
    case 5: __asm__ volatile("mov %%gs, %0" : "=r"(v)); break;
    case 6: __asm__ volatile("str %0" : "=r"(v)); break;
    case 7: __asm__ volatile("sldt %0" : "=r"(v)); break;
    }
    return v;
}

/* VMX instructions set CF=1 on failure and do NOT modify ZF, so the
 * result must be captured with setc (CF only). setna also tests ZF, which
 * is stale, making every helper a coin flip (a bad HvVmRead returns 0 and
 * the exit loop never advances RIP -> boot hang). */
static FORCE_INLINE UCHAR HvVmxOn(ULONG64 Phys) {
    UCHAR fail;
    __asm__ volatile("vmxon %1\n\t" "setc %0" : "=qm"(fail) : "m"(Phys) : "cc", "memory");
    return fail;
}
static FORCE_INLINE UCHAR HvVmClear(ULONG64 Phys) {
    UCHAR fail;
    __asm__ volatile("vmclear %1\n\t" "setc %0" : "=qm"(fail) : "m"(Phys) : "cc", "memory");
    return fail;
}
static FORCE_INLINE UCHAR HvVmPtrLd(ULONG64 Phys) {
    UCHAR fail;
    __asm__ volatile("vmptrld %1\n\t" "setc %0" : "=qm"(fail) : "m"(Phys) : "cc", "memory");
    return fail;
}
static FORCE_INLINE VOID HvVmxOff(VOID) {
    __asm__ volatile("vmxoff" : : : "cc", "memory");
}
static FORCE_INLINE UCHAR HvVmWrite(ULONG Field, ULONG64 Val) {
    UCHAR fail;
    __asm__ volatile("vmwrite %2, %1\n\t" "setc %0"
        : "=qm"(fail) : "r"((ULONG64)Field), "r"(Val) : "cc", "memory");
    return fail;
}
static FORCE_INLINE ULONG64 HvVmRead(ULONG Field) {
    ULONG64 val = 0;
    UCHAR fail = 1;
    __asm__ volatile("vmread %2, %1\n\t" "setc %0"
        : "=qm"(fail), "=r"(val) : "r"((ULONG64)Field) : "cc", "memory");
    return fail ? 0 : val;
}

static FORCE_INLINE ULONG HvInl(USHORT Port) {
    ULONG v;
    __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(Port));
    return v;
}
static FORCE_INLINE void HvOutl(USHORT Port, ULONG v) {
    __asm__ volatile("outl %0, %1" : : "a"(v), "Nd"(Port));
}

static FORCE_INLINE ULONG HvRawReadConfigDword(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg) {
    ULONG addr = 0x80000000u | ((Bus & 0xFFu) << 16) | ((Dev & 0x1Fu) << 11) |
                 ((Fn & 0x7u) << 8) | (Reg & 0xFCu);
    HvOutl(0xCF8, addr);
    return HvInl(0xCFC);
}
static FORCE_INLINE void HvRawWriteConfigDword(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, ULONG Val) {
    ULONG addr = 0x80000000u | ((Bus & 0xFFu) << 16) | ((Dev & 0x1Fu) << 11) |
                 ((Fn & 0x7u) << 8) | (Reg & 0xFCu);
    HvOutl(0xCF8, addr);
    HvOutl(0xCFC, Val);
}

/* ---- descriptor table helpers ---- */
typedef struct __attribute__((packed)) _HV_DESC {
    USHORT Limit;
    ULONG64 Base;
} HV_DESC, *PHV_DESC;

static FORCE_INLINE void HvReadGdtr(PHV_DESC D) {
    __asm__ volatile("sgdt %0" : "=m"(*D));
}
static FORCE_INLINE void HvReadIdtr(PHV_DESC D) {
    __asm__ volatile("sidt %0" : "=m"(*D));
}

typedef struct _HV_SEG {
    USHORT Selector;
    ULONG Limit;
    ULONG64 Base;
    ULONG Ar;
} HV_SEG, *PHV_SEG;

static VOID HvParseSeg(const HV_DESC *Gdtr, USHORT Sel, int IncludeSystemUpper, PHV_SEG Out) {
    const UCHAR *E;
    ULONG access, flags, lim, type;
    ULONG64 base;

    Out->Selector = Sel;
    if ((Sel & 0xFFF8u) == 0) {
        Out->Limit = 0;
        Out->Base = 0;
        Out->Ar = 0x10000u; /* unusable */
        return;
    }
    E = (const UCHAR *)(ULONG_PTR)Gdtr->Base + (Sel & 0xFFF8u);
    lim = (ULONG)E[0] | ((ULONG)E[1] << 8) | (((ULONG)E[6] & 0x0Fu) << 16);
    base = (ULONG64)E[2] | ((ULONG64)E[3] << 8) | ((ULONG64)E[4] << 16) |
           ((ULONG64)E[7] << 24);
    access = E[5];
    flags = (E[6] >> 4) & 0x0Fu;
    type = access & 0x0Fu;
    if ((access & 0x10u) == 0 && IncludeSystemUpper &&
        (type == 9u || type == 11u || type == 2u)) {
        base |= ((ULONG64)E[8] | ((ULONG64)E[9] << 8) |
                 ((ULONG64)E[10] << 16) | ((ULONG64)E[11] << 24)) << 32;
    }
    Out->Base = base;
    if (flags & 0x08u) Out->Limit = (lim << 12) | 0xFFFu;
    else Out->Limit = lim;
    Out->Ar = access | (flags << 12);
    if ((access & 0x80u) == 0) Out->Ar |= 0x10000u;
}

/* ---- plan storage (immutable; pointer-published like the storage plan) ---- */

static SPOOF_CPUID_LEAF g_HvCpuLeaves[SPOOF_CPUID_MAX_ENTRIES];
static ULONG g_HvCpuLeafCount = 0;
static SPOOF_PCI_OVERRIDE g_HvPciRaw[SPOOF_PCI_MAX_ENTRIES];
static ULONG g_HvPciRawCount = 0;
static USHORT g_HvGpuRealVid = 0;
static USHORT g_HvGpuRealDid = 0;
static ULONG g_HvGpuEdidBlocks = 0;
static ULONG g_HvResolvedGpuBus = 0xFFFFFFFFu;
static ULONG g_HvResolvedGpuDev = 0;
static ULONG g_HvResolvedGpuFn = 0;
static SPOOF_HV_PLAN * volatile g_HvPlan = 0;
SPOOF_HV_STATE g_SpoofHvState;

/* Per-CPU state indexed by the low 8 bits of the APIC id: the exit
 * handler only knows the current CPU's APIC id, so per-CPU tables must be
 * keyed by it. Distinct CPUs whose APIC ids share low 8 bits would alias;
 * that needs >256 CPUs, above HV_MAX_CPUS. */
static volatile ULONG g_HvConfigAddr[256];
static volatile ULONG64 g_HvOrigCr0[256];
static volatile ULONG64 g_HvOrigCr4[256];

typedef struct _HV_CPU_SLOT {
    PUCHAR RawVmxOn;
    PUCHAR RawVmcs;
    PUCHAR RawMsr;
    PUCHAR RawIoA;
    PUCHAR RawIoB;
    PUCHAR RawStack;
    PUCHAR VmxOn;
    PUCHAR Vmcs;
    PUCHAR Msr;
    PUCHAR IoA;
    PUCHAR IoB;
    ULONG64 StackTop;
    ULONG64 VmxOnPhys;
    ULONG64 VmcsPhys;
    BOOLEAN Launched;
} HV_CPU_SLOT, *PHV_CPU_SLOT;

static HV_CPU_SLOT g_HvSlots[HV_MAX_CPUS];
static ULONG g_HvSlotCount = 0;
static ULONG g_HvCpuCount = 0;
static PUCHAR g_HvPml4Raw = 0;
static PUCHAR g_HvPml4 = 0;
static ULONG64 g_HvHostCr3 = 0;
static volatile LONG g_HvActive = 0;

static VOID HvZero(VOID *P, ULONG Len) {
    UCHAR *B = (UCHAR *)P;
    ULONG i;
    for (i = 0; i < Len; i++) B[i] = 0;
}

static FORCE_INLINE ULONG HvLapicId(VOID) {
    ULONG out[4];
    /* x2APIC id (CPUID 0xB subleaf 1, ECX[31:8]) when available: the
     * leaf-1 EBX[31:24] xAPIC id is only 8 bits and collides past 256 CPUs.
     * Fall back to leaf 1 for xAPIC-only processors. */
    HvCpuid(0xB, 1, out);
    if (out[0] >= 1u) return (out[2] >> 8) & 0xFFFFFFu;
    HvCpuid(1, 0, out);
    return (out[1] >> 24) & 0xFFu;
}

static PUCHAR HvAllocAligned(ULONG Size, PUCHAR *RawOut) {
    PUCHAR raw = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, Size + HV_PAGE_SIZE - 1, HV_TAG);
    if (!raw) return 0;
    *RawOut = raw;
    return (PUCHAR)(((ULONG_PTR)raw + HV_PAGE_SIZE - 1) & ~((ULONG_PTR)HV_PAGE_SIZE - 1));
}

/* Resolve wildcard SCFG entries against the GPU (real VID/DID from SGPU when
 * available, otherwise the first display-class PCI function). */
static BOOLEAN HvFindGpu(UCHAR *FoundBus, UCHAR *FoundDev, UCHAR *FoundFn) {
    ULONG bus, dev, fn;
    UCHAR bestBus = 0, bestDev = 0, bestFn = 0;
    BOOLEAN haveBest = FALSE;
    int pass;

    if (g_HvGpuRealVid != 0 || g_HvGpuRealDid != 0) {
        for (pass = 0; pass < 2; pass++) {
            ULONG maxBus = (pass == 0) ? 32 : 256;
            for (bus = 0; bus < maxBus; bus++) {
                for (dev = 0; dev < 32; dev++) {
                    for (fn = 0; fn < 8; fn++) {
                        ULONG id = HvRawReadConfigDword(bus, dev, fn, 0x00);
                        if ((USHORT)(id & 0xFFFFu) == g_HvGpuRealVid &&
                            (USHORT)(id >> 16) == g_HvGpuRealDid) {
                            *FoundBus = (UCHAR)bus; *FoundDev = (UCHAR)dev; *FoundFn = (UCHAR)fn;
                            return TRUE;
                        }
                    }
                }
            }
        }
        return FALSE;
    }
    for (bus = 0; bus < 256; bus++) {
        for (dev = 0; dev < 32; dev++) {
            for (fn = 0; fn < 8; fn++) {
                ULONG id = HvRawReadConfigDword(bus, dev, fn, 0x00);
                ULONG cls;
                if (id == 0xFFFFFFFFu) continue;
                cls = HvRawReadConfigDword(bus, dev, fn, 0x08);
                if (((cls >> 24) & 0xFFu) == 3u) {
                    if (((cls >> 16) & 0xFFu) == 0x00u) {
                        *FoundBus = (UCHAR)bus; *FoundDev = (UCHAR)dev; *FoundFn = (UCHAR)fn;
                        return TRUE;
                    }
                    if (!haveBest) {
                        bestBus = (UCHAR)bus; bestDev = (UCHAR)dev; bestFn = (UCHAR)fn;
                        haveBest = TRUE;
                    }
                }
            }
        }
    }
    if (haveBest) {
        *FoundBus = bestBus; *FoundDev = bestDev; *FoundFn = bestFn;
        return TRUE;
    }
    return FALSE;
}

static VOID HvPublishPlan(VOID) {
    SPOOF_HV_PLAN *Plan;
    ULONG i;

    g_HvResolvedGpuBus = 0xFFFFFFFFu;
    if (g_HvPlan) { ExFreePoolWithTag(g_HvPlan, HV_TAG); g_HvPlan = 0; }
    Plan = (SPOOF_HV_PLAN *)ExAllocatePoolWithTag(NonPagedPool, sizeof(SPOOF_HV_PLAN), HV_TAG);
    if (!Plan) return;
    HvZero(Plan, sizeof(SPOOF_HV_PLAN));

    Plan->CpuIdCount = g_HvCpuLeafCount;
    for (i = 0; i < g_HvCpuLeafCount && i < SPOOF_CPUID_MAX_ENTRIES; i++) {
        Plan->CpuId[i] = g_HvCpuLeaves[i];
    }

    if (g_HvPciRawCount > 0) {
        UCHAR gb = 0, gd = 0, gf = 0;
        BOOLEAN haveGpu = FALSE;
        for (i = 0; i < g_HvPciRawCount && i < SPOOF_PCI_MAX_ENTRIES; i++) {
            SPOOF_PCI_OVERRIDE *O = &g_HvPciRaw[i];
            ULONG bus = (O->Addr >> 16) & 0xFFu;
            ULONG dev = (O->Addr >> 11) & 0x1Fu;
            ULONG fn = (O->Addr >> 8) & 0x7u;
            ULONG reg = O->Addr & 0xFFu;
            if (bus == 0xFFFFu && dev == 0x1Fu && fn == 0x07u) {
                if (!haveGpu) {
                    if (!HvFindGpu(&gb, &gd, &gf)) break;
                    haveGpu = TRUE;
                    g_HvResolvedGpuBus = gb;
                    g_HvResolvedGpuDev = gd;
                    g_HvResolvedGpuFn = gf;
                }
                bus = gb; dev = gd; fn = gf;
            }
            if (Plan->PciCount < SPOOF_PCI_MAX_ENTRIES) {
                SPOOF_PCI_RESOLVED *R = &Plan->Pci[Plan->PciCount++];
                R->Bus = bus; R->Dev = dev; R->Fn = fn; R->Reg = reg;
                R->Mask = O->Mask; R->Value = O->Value;
            }
        }
    }

    g_HvPlan = Plan;
    g_SpoofHvState.CpuIdCount = Plan->CpuIdCount;
    g_SpoofHvState.PciCount = Plan->PciCount;
}

static VOID HvApplyPlanToDword(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, PULONG Value) {
    SPOOF_HV_PLAN *Plan = g_HvPlan;
    ULONG i;
    if (!Plan) return;
    for (i = 0; i < Plan->PciCount; i++) {
        SPOOF_PCI_RESOLVED *R = &Plan->Pci[i];
        if (R->Bus == Bus && R->Dev == Dev && R->Fn == Fn && R->Reg == (Reg & 0xFCu)) {
            *Value = (*Value & ~R->Mask) | (R->Value & R->Mask);
        }
    }
}

static ULONG HvReadConfigVirtual(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg) {
    ULONG val = HvRawReadConfigDword(Bus, Dev, Fn, Reg);
    HvApplyPlanToDword(Bus, Dev, Fn, Reg, &val);
    return val;
}

/* ---- exit handler ---- */

static FORCE_INLINE int HvLeafUsesSubleaf(ULONG Leaf) {
    switch (Leaf) {
    case 4u: case 7u: case 0x0Bu: case 0x0Du: case 0x14u: case 0x17u:
    case 0x18u: case 0x1Du: case 0x1Fu:
    case 0x8000001Du: case 0x80000020u:
        return 1;
    default:
        return 0;
    }
}

static VOID HvHandleCpuid(PHV_REGS Regs) {
    SPOOF_HV_PLAN *Plan = g_HvPlan;
    ULONG leaf = (ULONG)Regs->Rax;
    ULONG sub = (ULONG)Regs->Rcx;
    ULONG out[4];
    ULONG i;

    HvCpuid(leaf, sub, out);
    if (Plan) {
        int usesSub = HvLeafUsesSubleaf(leaf);
        for (i = 0; i < Plan->CpuIdCount; i++) {
            SPOOF_CPUID_LEAF *L = &Plan->CpuId[i];
            if (L->Leaf != leaf) continue;
            if (usesSub && L->Subleaf != sub) continue;
            if (L->RegMask & SPOOF_CPUID_REG_EAX) out[0] = L->Eax;
            if (L->RegMask & SPOOF_CPUID_REG_EBX) out[1] = L->Ebx;
            if (L->RegMask & SPOOF_CPUID_REG_ECX) out[2] = L->Ecx;
            if (L->RegMask & SPOOF_CPUID_REG_EDX) out[3] = L->Edx;
            break;
        }
    }
    Regs->Rax = (ULONG64)out[0];
    Regs->Rbx = (ULONG64)out[1];
    Regs->Rcx = (ULONG64)out[2];
    Regs->Rdx = (ULONG64)out[3];
}

static VOID HvSetGuestRax(PHV_REGS Regs, ULONG Size, ULONG Val) {
    switch (Size) {
    case 1: Regs->Rax = (Regs->Rax & ~(ULONG64)0xFFu) | (Val & 0xFFu); break;
    case 2: Regs->Rax = (Regs->Rax & ~(ULONG64)0xFFFFu) | (Val & 0xFFFFu); break;
    default: Regs->Rax = (ULONG64)Val; break;
    }
}

static ULONG64 *HvRegPtr(PHV_REGS Regs, ULONG Reg) {
    switch (Reg & 15u) {
    case 0: return &Regs->Rax;
    case 1: return &Regs->Rcx;
    case 2: return &Regs->Rdx;
    case 3: return &Regs->Rbx;
    case 4: return &Regs->Rax; /* RSP not encodable in MOV CR; harmless */
    case 5: return &Regs->Rbp;
    case 6: return &Regs->Rsi;
    case 7: return &Regs->Rdi;
    case 8: return &Regs->R8;
    case 9: return &Regs->R9;
    case 10: return &Regs->R10;
    case 11: return &Regs->R11;
    case 12: return &Regs->R12;
    case 13: return &Regs->R13;
    case 14: return &Regs->R14;
    default: return &Regs->R15;
    }
}

/* MOV to CR4 is trapped only for the masked VMXE bit so the guest never sees
 * CR4.VMXE=1 (VMX root/non-root presence tell). Keep VMXE in the actual CR4
 * while the read shadow reflects whatever the guest wrote. */
static VOID HvHandleCrAccess(PHV_REGS Regs) {
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG cr = (ULONG)(qual & 0xFu);
    ULONG reg = (ULONG)((qual >> 8) & 0xFu);
    /* SDM CR-access qual: bits 3:0 CR, bit 4 direction (1 = MOV to CR). */
    ULONG dir = (ULONG)((qual >> 4) & 1u);
    if (cr == 4u && dir == 1u) {
        ULONG64 val = *HvRegPtr(Regs, reg);
        ULONG64 cur = HvReadCr4();
        ULONG64 actual = (val & ~(1ULL << 13)) | (cur & (1ULL << 13));
        HvWriteCr4(actual);
        HvVmWrite(VMCS_GUEST_CR4, actual);
        HvVmWrite(VMCS_CR4_READ_SHADOW, val & ~(1ULL << 13));
    }
}

static VOID HvHandleIo(PHV_REGS Regs) {
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG sizeCode = (ULONG)(qual & 0x7u);
    ULONG size = sizeCode + 1u;
    /* SDM IO exit qual: bits 2:0 size, bit 3 string, bit 4 direction (1=IN). */
    int isIn = (int)((qual >> 4) & 1u);
    int isString = (int)((qual >> 3) & 1u);
    ULONG port = (ULONG)((qual >> 16) & 0xFFFFu);
    ULONG lapic = HvLapicId();
    ULONG latch = g_HvConfigAddr[lapic & 0xFFu];

    if (isString) return;
    if (size != 1u && size != 2u && size != 4u) return;

    if (port == 0xCF8u) {
        if (isIn) {
            ULONG val;
            if (size == 4) val = latch;
            else if (size == 2) val = (latch >> ((port & 3u) * 8)) & 0xFFFFu;
            else val = (latch >> ((port & 3u) * 8)) & 0xFFu;
            HvSetGuestRax(Regs, size, val);
        } else {
            ULONG val = (ULONG)Regs->Rax;
            if (size == 4) {
                latch = val;
            } else {
                ULONG shift = (port & 3u) * 8u;
                ULONG mask = (size == 1) ? 0xFFu : 0xFFFFu;
                latch = (latch & ~(mask << shift)) | ((val & mask) << shift);
            }
            g_HvConfigAddr[lapic & 0xFFu] = latch;
        }
        return;
    }
    if (port >= 0xCFCu && port <= 0xCFFu) {
        ULONG bus = (latch >> 16) & 0xFFu;
        ULONG dev = (latch >> 11) & 0x1Fu;
        ULONG fn = (latch >> 8) & 0x7u;
        ULONG reg = latch & 0xFCu;
        ULONG lane = port & 3u;
        if (!(latch & 0x80000000u)) {
            if (isIn) HvSetGuestRax(Regs, size, 0xFFFFFFFFu);
            return;
        }
        if (size > 1 && lane + size > 4) {
            ULONG shift = lane * 8u;
            if (isIn) {
                ULONG v = HvReadConfigVirtual(bus, dev, fn, reg);
                ULONG v2 = HvReadConfigVirtual(bus, dev, fn, reg + 4);
                ULONG vv = (ULONG)(((ULONG64)v >> shift) | ((ULONG64)v2 << (32u - shift)));
                HvSetGuestRax(Regs, size, vv);
            } else {
                ULONG val = (ULONG)Regs->Rax;
                ULONG v = HvRawReadConfigDword(bus, dev, fn, reg);
                ULONG v2 = HvRawReadConfigDword(bus, dev, fn, reg + 4);
                ULONG mask = (size == 1) ? 0xFFu : 0xFFFFu;
                ULONG64 merged = ((ULONG64)v | ((ULONG64)v2 << 32));
                ULONG64 clear = ~((ULONG64)mask << shift);
                merged = (merged & clear) | (((ULONG64)(val & mask)) << shift);
                HvRawWriteConfigDword(bus, dev, fn, reg, (ULONG)merged);
                HvRawWriteConfigDword(bus, dev, fn, reg + 4, (ULONG)(merged >> 32));
            }
            return;
        }
        if (isIn) {
            ULONG v = HvReadConfigVirtual(bus, dev, fn, reg);
            ULONG shift = lane * 8u;
            ULONG mask = (size == 4) ? 0xFFFFFFFFu : ((1u << (size * 8u)) - 1u);
            HvSetGuestRax(Regs, size, (v >> shift) & mask);
        } else {
            ULONG v = HvRawReadConfigDword(bus, dev, fn, reg);
            ULONG shift = lane * 8u;
            ULONG mask = (size == 4) ? 0xFFFFFFFFu : ((1u << (size * 8u)) - 1u);
            ULONG val = (ULONG)Regs->Rax;
            v = (v & ~(mask << shift)) | ((val & mask) << shift);
            HvRawWriteConfigDword(bus, dev, fn, reg, v);
        }
    }
}

ULONG SpoofHvExitHandlerC(PHV_REGS Regs) {
    ULONG reason = (ULONG)(HvVmRead(VMCS_EXIT_REASON) & 0xFFFFu);
    ULONG len = (ULONG)HvVmRead(VMCS_EXIT_INSTR_LEN);
    ULONG64 rip;

    if (reason == EXIT_CPUID) {
        ULONG leaf = (ULONG)Regs->Rax;
        if (leaf == HYPERVISOR_MAGIC_CPUID) {
            ULONG64 gr = HvVmRead(VMCS_GUEST_RIP);
            g_HvUnloadRip = gr + len;
            g_HvUnloadRsp = HvVmRead(VMCS_GUEST_RSP);
            g_HvUnloadRflags = HvVmRead(VMCS_GUEST_RFLAGS);
            g_HvUnloadCs = HvVmRead(VMCS_GUEST_CS_SEL);
            g_HvUnloadSs = HvVmRead(VMCS_GUEST_SS_SEL);
            g_HvUnloadCr3 = HvVmRead(VMCS_GUEST_CR3);
            g_HvUnloadFsBase = HvVmRead(VMCS_GUEST_FS_BASE);
            g_HvUnloadGsBase = HvVmRead(VMCS_GUEST_GS_BASE);
            g_HvUnloadSysEnterCs = HvVmRead(VMCS_GUEST_SYSENTER_CS);
            g_HvUnloadSysEnterEsp = HvVmRead(VMCS_GUEST_SYSENTER_ESP);
            g_HvUnloadSysEnterEip = HvVmRead(VMCS_GUEST_SYSENTER_EIP);
            return 1;
        }
        HvHandleCpuid(Regs);
    } else if (reason == EXIT_INVD) {
        __asm__ volatile("wbinvd" : : : "memory");
    } else if (reason == EXIT_XSETBV) {
        ULONG eax = (ULONG)Regs->Rax, edx = (ULONG)Regs->Rdx, ecx = (ULONG)Regs->Rcx;
        __asm__ volatile("xsetbv" : : "a"(eax), "d"(edx), "c"(ecx));
    } else if (reason == EXIT_IO) {
        HvHandleIo(Regs);
    } else if (reason == EXIT_CR_ACCESS) {
        HvHandleCrAccess(Regs);
    } else if (reason == EXIT_VMCALL || (reason >= 18u && reason <= 27u)) {
        ULONG64 rf = HvVmRead(VMCS_GUEST_RFLAGS) | 1u;
        HvVmWrite(VMCS_GUEST_RFLAGS, rf);
    }

    rip = HvVmRead(VMCS_GUEST_RIP);
    HvVmWrite(VMCS_GUEST_RIP, rip + len);
    return 0;
}

volatile ULONG g_HvResumeFails = 0;

VOID SpoofHvRestoreCpuRegsC(VOID) {
    ULONG lapic = HvLapicId();
    HvWriteCr3(g_HvUnloadCr3);
    HvWriteCr4(g_HvOrigCr4[lapic & 0xFFu]);
    HvWriteCr0(g_HvOrigCr0[lapic & 0xFFu]);
    HvWriteMsr(MSR_IA32_FS_BASE, g_HvUnloadFsBase);
    HvWriteMsr(MSR_IA32_GS_BASE, g_HvUnloadGsBase);
    HvWriteMsr(MSR_IA32_SYSENTER_CS, g_HvUnloadSysEnterCs);
    HvWriteMsr(MSR_IA32_SYSENTER_ESP, g_HvUnloadSysEnterEsp);
    HvWriteMsr(MSR_IA32_SYSENTER_EIP, g_HvUnloadSysEnterEip);
}

extern VOID SpoofHvUnloadResume(VOID);

__asm__(
".text\n"
".globl SpoofHvExitEntry\n"
"SpoofHvExitEntry:\n"
"  push %rax\n"
"  push %rcx\n"
"  push %rdx\n"
"  push %rbx\n"
"  push %rbp\n"
"  push %rsi\n"
"  push %rdi\n"
"  push %r8\n"
"  push %r9\n"
"  push %r10\n"
"  push %r11\n"
"  push %r12\n"
"  push %r13\n"
"  push %r14\n"
"  push %r15\n"
"  sub $0x28, %rsp\n"
"  lea 0x28(%rsp), %rcx\n"
"  call SpoofHvExitHandlerC\n"
"  test %eax, %eax\n"
"  jnz SpoofHvUnloadResume\n"
"  add $0x28, %rsp\n"
"  pop %r15\n"
"  pop %r14\n"
"  pop %r13\n"
"  pop %r12\n"
"  pop %r11\n"
"  pop %r10\n"
"  pop %r9\n"
"  pop %r8\n"
"  pop %rdi\n"
"  pop %rsi\n"
"  pop %rbp\n"
"  pop %rbx\n"
"  pop %rdx\n"
"  pop %rcx\n"
"  pop %rax\n"
"  vmresume\n"
"  jc SpoofHvResumeFail\n"
"  ud2\n"
"SpoofHvResumeFail:\n"
"  incq g_HvResumeFails(%rip)\n"
"  cli\n"
"  hlt\n"
"  jmp SpoofHvResumeFail\n"
"\n"
".globl SpoofHvUnloadResume\n"
"SpoofHvUnloadResume:\n"
"  vmxoff\n"
"  call SpoofHvRestoreCpuRegsC\n"
"  add $0x28, %rsp\n"
"  pop %r15\n"
"  pop %r14\n"
"  pop %r13\n"
"  pop %r12\n"
"  pop %r11\n"
"  pop %r10\n"
"  pop %r9\n"
"  pop %r8\n"
"  pop %rdi\n"
"  pop %rsi\n"
"  pop %rbp\n"
"  pop %rbx\n"
"  pop %rdx\n"
"  pop %rcx\n"
"  pop %rax\n"
"  mov %rax, g_HvUnloadRax(%rip)\n"
"  mov g_HvUnloadRsp(%rip), %rsp\n"
"  mov g_HvUnloadSs(%rip), %rax\n"
"  push %rax\n"
"  mov g_HvUnloadRsp(%rip), %rax\n"
"  push %rax\n"
"  mov g_HvUnloadRflags(%rip), %rax\n"
"  push %rax\n"
"  mov g_HvUnloadCs(%rip), %rax\n"
"  push %rax\n"
"  mov g_HvUnloadRip(%rip), %rax\n"
"  push %rax\n"
"  mov g_HvUnloadRax(%rip), %rax\n"
"  iretq\n"
);

/* ---- per-CPU VMX setup ---- */

static FORCE_INLINE ULONG64 HvAdjustControls(ULONG64 Cap, ULONG64 Desired) {
    /* Capability MSRs: low dword = must-be-1, high dword = may-be-1. */
    ULONG lo = (ULONG)Cap;
    ULONG hi = (ULONG)(Cap >> 32);
    return ((Desired & (ULONG64)hi) | (ULONG64)lo);
}

/* VMCS guest RSP/RIP/RFLAGS are filled in by this tiny inline asm sequence so
 * the continuation (label 1) is the instruction immediately after VMLAUNCH. */
static int HvVmlaunchAndContinue(VOID) {
    int fail = 0;
    __asm__ volatile(
        "pushfq\n\t"
        "pop %%rdx\n\t"
        "mov $0x6820, %%rax\n\t"
        "vmwrite %%rdx, %%rax\n\t"
        "mov $0x681e, %%rax\n\t"
        "lea 1f(%%rip), %%rdx\n\t"
        "vmwrite %%rdx, %%rax\n\t"
        "mov $0x681c, %%rax\n\t"
        "mov %%rsp, %%rdx\n\t"
        "vmwrite %%rdx, %%rax\n\t"
        "vmlaunch\n\t"
        "jc 2f\n\t"
        "1:\n\t"
        "jmp 3f\n\t"
        "2:\n\t"
        "movl $1, %0\n\t"
        "3:\n\t"
        : "+m"(fail) : : "rax", "rdx", "cc", "memory");
    return fail;
}

static NTSTATUS HvSetupCpu(ULONG SlotIndex) {
    PHV_CPU_SLOT Slot = &g_HvSlots[SlotIndex];
    ULONG basicLo, basicHi, rev;
    ULONG64 basic, feat, cr0, cr4, origCr0, origCr4;
    ULONG64 pinCap, procCap, exitCap, entryCap, secCap = 0;
    ULONG64 pinDesired = 0, procDesired, exitDesired, entryDesired, secDesired = 0;
    ULONG64 procCtls, exitCtls, entryCtls;
    ULONG64 cr0Fixed0, cr0Fixed1, cr4Fixed0, cr4Fixed1;
    ULONG64 cr3, fsBase, gsBase, sysCs, sysEsp, sysEip, dr7, debugCtl, efer;
    ULONG cpuid0[4], cpuid1[4];
    HV_DESC gdtr, idtr;
    HV_SEG segCs, segSs, segDs, segEs, segFs, segGs, segLdtr, segTr;
    USHORT selCs, selSs, selDs, selEs, selFs, selGs, selTr, selLdtr;
    ULONG lapic;
    NTSTATUS Status = STATUS_UNSUCCESSFUL;

    HvCpuid(0, 0, cpuid0);
    HvCpuid(1, 0, cpuid1);
    if (cpuid0[0] < 1) return STATUS_NOT_SUPPORTED;
    if ((cpuid1[2] & (1u << 5)) == 0) return STATUS_NOT_SUPPORTED;
    if (cpuid1[2] & (1u << 31)) return STATUS_NOT_IMPLEMENTED;

    feat = HvReadMsr(MSR_IA32_FEATURE_CONTROL);
    if ((feat & 1u) == 0) {
        feat |= 0x5u;
        HvWriteMsr(MSR_IA32_FEATURE_CONTROL, feat);
    } else if ((feat & 0x4u) == 0) {
        return STATUS_NOT_IMPLEMENTED;
    }

    basic = HvReadMsr(MSR_IA32_VMX_BASIC);
    basicLo = (ULONG)basic;
    basicHi = (ULONG)(basic >> 32);
    if ((basicHi & 0x1FFFu) > HV_PAGE_SIZE) return STATUS_NOT_SUPPORTED;
    if (((basic >> 50) & 0xFu) != 6u) return STATUS_NOT_SUPPORTED;
    rev = basicLo & 0x7FFFFFFFu;

    cr0Fixed0 = HvReadMsr(MSR_IA32_VMX_CR0_FIXED0);
    cr0Fixed1 = HvReadMsr(MSR_IA32_VMX_CR0_FIXED1);
    cr4Fixed0 = HvReadMsr(MSR_IA32_VMX_CR4_FIXED0);
    cr4Fixed1 = HvReadMsr(MSR_IA32_VMX_CR4_FIXED1);

    origCr0 = HvReadCr0();
    origCr4 = HvReadCr4();
    cr0 = (origCr0 & cr0Fixed1) | cr0Fixed0;
    cr4 = (origCr4 & cr4Fixed1) | cr4Fixed0 | (1ULL << 13);

    lapic = HvLapicId();
    g_HvOrigCr0[lapic & 0xFFu] = origCr0;
    g_HvOrigCr4[lapic & 0xFFu] = origCr4;
    g_HvConfigAddr[lapic & 0xFFu] = 0;

    HvWriteCr0(cr0);
    HvWriteCr4(cr4);

    *(volatile ULONG *)Slot->VmxOn = rev;
    *(volatile ULONG *)Slot->Vmcs = rev;
    Slot->VmxOnPhys = MmGetPhysicalAddress(Slot->VmxOn).QuadPart & ~0xFFFULL;
    Slot->VmcsPhys = MmGetPhysicalAddress(Slot->Vmcs).QuadPart & ~0xFFFULL;

    if (HvVmxOn(Slot->VmxOnPhys)) goto fail_restore;
    if (HvVmClear(Slot->VmcsPhys)) { HvVmxOff(); goto fail_restore; }
    if (HvVmPtrLd(Slot->VmcsPhys)) { HvVmxOff(); goto fail_restore; }

    pinCap = HvReadMsr(MSR_IA32_VMX_PINBASED);
    procCap = HvReadMsr(MSR_IA32_VMX_PROCBASED);
    exitCap = HvReadMsr(MSR_IA32_VMX_EXIT_CTLS);
    entryCap = HvReadMsr(MSR_IA32_VMX_ENTRY_CTLS);
    /* No MSR bitmaps: the bitmap is 4 pages but only 1 was allocated, so
     * MSR writes would exit unhandled and never take effect. */
    procDesired = CPU_BASED_USE_IO_BITMAPS | CPU_BASED_ACTIVATE_2ND;
    if ((procCap >> 32) & CPU_BASED_ACTIVATE_2ND) {
        secCap = HvReadMsr(MSR_IA32_VMX_PROCBASED2);
        secDesired = SECONDARY_ENABLE_RDTSCP | SECONDARY_ENABLE_INVPCID | SECONDARY_ENABLE_XSAVES;
        secDesired = HvAdjustControls(secCap, secDesired);
    } else {
        procDesired &= ~CPU_BASED_ACTIVATE_2ND;
    }
    pinDesired = HvAdjustControls(pinCap, pinDesired);
    procCtls = HvAdjustControls(procCap, procDesired);
    exitDesired = VM_EXIT_IA32E_MODE;
    entryDesired = VM_ENTRY_IA32E_MODE;
    exitCtls = HvAdjustControls(exitCap, exitDesired);
    entryCtls = HvAdjustControls(entryCap, entryDesired);

    if (HvVmWrite(VMCS_LINK_POINTER, ~0ULL)) goto fail_vmxoff;
    if (HvVmWrite(VMCS_PIN_BASED, pinDesired)) goto fail_vmxoff;
    if (HvVmWrite(VMCS_PROC_BASED, procCtls)) goto fail_vmxoff;
    if (HvVmWrite(VMCS_EXCEPTION_BITMAP, 0)) goto fail_vmxoff;
    if (HvVmWrite(VMCS_EXIT_CTLS, exitCtls)) goto fail_vmxoff;
    if (HvVmWrite(VMCS_ENTRY_CTLS, entryCtls)) goto fail_vmxoff;
    if (procCtls & CPU_BASED_ACTIVATE_2ND) {
        if (HvVmWrite(VMCS_SECONDARY_CTLS, secDesired)) goto fail_vmxoff;
    }
    if (procCtls & CPU_BASED_USE_IO_BITMAPS) {
        ULONG64 aPhys = MmGetPhysicalAddress(Slot->IoA).QuadPart & ~0xFFFULL;
        ULONG64 bPhys = MmGetPhysicalAddress(Slot->IoB).QuadPart & ~0xFFFULL;
        if (HvVmWrite(VMCS_IO_BITMAP_A, aPhys)) goto fail_vmxoff;
        if (HvVmWrite(VMCS_IO_BITMAP_B, bPhys)) goto fail_vmxoff;
    }

    HvReadGdtr(&gdtr);
    HvReadIdtr(&idtr);
    selCs = HvReadSeg(0); selSs = HvReadSeg(1); selDs = HvReadSeg(2);
    selEs = HvReadSeg(3); selFs = HvReadSeg(4); selGs = HvReadSeg(5);
    selTr = HvReadSeg(6); selLdtr = HvReadSeg(7);
    HvParseSeg(&gdtr, selCs, 0, &segCs);
    HvParseSeg(&gdtr, selSs, 0, &segSs);
    HvParseSeg(&gdtr, selDs, 0, &segDs);
    HvParseSeg(&gdtr, selEs, 0, &segEs);
    HvParseSeg(&gdtr, selFs, 0, &segFs);
    HvParseSeg(&gdtr, selGs, 0, &segGs);
    HvParseSeg(&gdtr, selLdtr, 1, &segLdtr);
    HvParseSeg(&gdtr, selTr, 1, &segTr);

    cr3 = HvReadCr3();
    fsBase = HvReadMsr(MSR_IA32_FS_BASE);
    gsBase = HvReadMsr(MSR_IA32_GS_BASE);
    sysCs = HvReadMsr(MSR_IA32_SYSENTER_CS);
    sysEsp = HvReadMsr(MSR_IA32_SYSENTER_ESP);
    sysEip = HvReadMsr(MSR_IA32_SYSENTER_EIP);
    dr7 = HvReadDr7();
    debugCtl = HvReadMsr(MSR_IA32_DEBUGCTL);
    efer = HvReadMsr(MSR_IA32_EFER);
    segFs.Base = fsBase;
    segGs.Base = gsBase;

    HvVmWrite(VMCS_GUEST_CS_SEL, segCs.Selector);
    HvVmWrite(VMCS_GUEST_CS_BASE, segCs.Base);
    HvVmWrite(VMCS_GUEST_CS_LIMIT, segCs.Limit);
    HvVmWrite(VMCS_GUEST_CS_AR, segCs.Ar);
    HvVmWrite(VMCS_GUEST_SS_SEL, segSs.Selector);
    HvVmWrite(VMCS_GUEST_SS_BASE, segSs.Base);
    HvVmWrite(VMCS_GUEST_SS_LIMIT, segSs.Limit);
    HvVmWrite(VMCS_GUEST_SS_AR, segSs.Ar);
    HvVmWrite(VMCS_GUEST_DS_SEL, segDs.Selector);
    HvVmWrite(VMCS_GUEST_DS_BASE, segDs.Base);
    HvVmWrite(VMCS_GUEST_DS_LIMIT, segDs.Limit);
    HvVmWrite(VMCS_GUEST_DS_AR, segDs.Ar);
    HvVmWrite(VMCS_GUEST_ES_SEL, segEs.Selector);
    HvVmWrite(VMCS_GUEST_ES_BASE, segEs.Base);
    HvVmWrite(VMCS_GUEST_ES_LIMIT, segEs.Limit);
    HvVmWrite(VMCS_GUEST_ES_AR, segEs.Ar);
    HvVmWrite(VMCS_GUEST_FS_SEL, segFs.Selector);
    HvVmWrite(VMCS_GUEST_FS_BASE, segFs.Base);
    HvVmWrite(VMCS_GUEST_FS_LIMIT, segFs.Limit);
    HvVmWrite(VMCS_GUEST_FS_AR, segFs.Ar);
    HvVmWrite(VMCS_GUEST_GS_SEL, segGs.Selector);
    HvVmWrite(VMCS_GUEST_GS_BASE, segGs.Base);
    HvVmWrite(VMCS_GUEST_GS_LIMIT, segGs.Limit);
    HvVmWrite(VMCS_GUEST_GS_AR, segGs.Ar);
    HvVmWrite(VMCS_GUEST_LDTR_SEL, segLdtr.Selector);
    HvVmWrite(VMCS_GUEST_LDTR_BASE, segLdtr.Base);
    HvVmWrite(VMCS_GUEST_LDTR_LIMIT, segLdtr.Limit);
    HvVmWrite(VMCS_GUEST_LDTR_AR, segLdtr.Ar);
    HvVmWrite(VMCS_GUEST_TR_SEL, segTr.Selector);
    HvVmWrite(VMCS_GUEST_TR_BASE, segTr.Base);
    HvVmWrite(VMCS_GUEST_TR_LIMIT, segTr.Limit);
    HvVmWrite(VMCS_GUEST_TR_AR, segTr.Ar);
    HvVmWrite(VMCS_GUEST_GDTR_BASE, gdtr.Base);
    HvVmWrite(VMCS_GUEST_GDTR_LIMIT, gdtr.Limit);
    HvVmWrite(VMCS_GUEST_IDTR_BASE, idtr.Base);
    HvVmWrite(VMCS_GUEST_IDTR_LIMIT, idtr.Limit);
    HvVmWrite(VMCS_GUEST_DR7, dr7);
    HvVmWrite(VMCS_GUEST_DEBUGCTL, debugCtl);
    HvVmWrite(VMCS_GUEST_CR0, cr0);
    HvVmWrite(VMCS_GUEST_CR3, cr3);
    HvVmWrite(VMCS_GUEST_CR4, cr4);
    HvVmWrite(VMCS_CR0_GUEST_HOST_MASK, 0);
    HvVmWrite(VMCS_CR4_GUEST_HOST_MASK, 1ULL << 13); /* trap MOV to CR4, hide VMXE */
    HvVmWrite(VMCS_CR0_READ_SHADOW, origCr0);
    HvVmWrite(VMCS_CR4_READ_SHADOW, origCr4 & ~(1ULL << 13));
    HvVmWrite(VMCS_GUEST_ACTIVITY, 0);
    HvVmWrite(VMCS_GUEST_INTR_STATE, 0);
    HvVmWrite(VMCS_GUEST_PENDING_DBG, 0);
    HvVmWrite(VMCS_GUEST_SYSENTER_CS, sysCs);
    HvVmWrite(VMCS_GUEST_SYSENTER_ESP, sysEsp);
    HvVmWrite(VMCS_GUEST_SYSENTER_EIP, sysEip);
    /* Without EFER fields, VMLAUNCH fails (LME=0) and the shim never starts. */
    HvVmWrite(VMCS_GUEST_EFER, efer);

    HvVmWrite(VMCS_HOST_CS_SEL, segCs.Selector & ~3u);
    HvVmWrite(VMCS_HOST_SS_SEL, segSs.Selector & ~3u);
    HvVmWrite(VMCS_HOST_DS_SEL, segDs.Selector & ~3u);
    HvVmWrite(VMCS_HOST_ES_SEL, segEs.Selector & ~3u);
    HvVmWrite(VMCS_HOST_FS_SEL, segFs.Selector & ~3u);
    HvVmWrite(VMCS_HOST_GS_SEL, segGs.Selector & ~3u);
    HvVmWrite(VMCS_HOST_TR_SEL, segTr.Selector & ~3u);
    HvVmWrite(VMCS_HOST_CR0, cr0);
    HvVmWrite(VMCS_HOST_CR3, g_HvHostCr3);
    HvVmWrite(VMCS_HOST_CR4, cr4);
    HvVmWrite(VMCS_HOST_FS_BASE, segFs.Base);
    HvVmWrite(VMCS_HOST_GS_BASE, segGs.Base);
    HvVmWrite(VMCS_HOST_TR_BASE, segTr.Base);
    HvVmWrite(VMCS_HOST_GDTR_BASE, gdtr.Base);
    HvVmWrite(VMCS_HOST_IDTR_BASE, idtr.Base);
    HvVmWrite(VMCS_HOST_SYSENTER_CS, sysCs);
    HvVmWrite(VMCS_HOST_SYSENTER_ESP, sysEsp);
    HvVmWrite(VMCS_HOST_SYSENTER_EIP, sysEip);
    HvVmWrite(VMCS_HOST_EFER, efer);
    HvVmWrite(VMCS_HOST_RSP, Slot->StackTop);
    HvVmWrite(VMCS_HOST_RIP, (ULONG64)(ULONG_PTR)&SpoofHvExitEntry);

    if (HvVmlaunchAndContinue() == 0) {
        Slot->Launched = TRUE;
        return STATUS_SUCCESS;
    }

    {
        ULONG err = (ULONG)HvVmRead(VMCS_VM_INSTR_ERROR);
        Status = (err != 0) ? (NTSTATUS)(0xC0000000u | (err & 0xFFFu)) : STATUS_UNSUCCESSFUL;
    }
fail_vmxoff:
    HvVmxOff();
fail_restore:
    HvWriteCr4(origCr4);
    HvWriteCr0(origCr0);
    return Status;
}

VOID SpoofHvInit(VOID) {
    ULONG count;
    ULONG i;
    PUCHAR mapped;
    PHYSICAL_ADDRESS phys;
    ULONG64 cr3;
    ULONG64 cr3Phys;
    NTSTATUS lastFail = STATUS_SUCCESS;

    if (g_HvActive) return;
    HvZero(&g_SpoofHvState, sizeof(g_SpoofHvState));
    HvZero(&g_HvSlots[0], sizeof(g_HvSlots));
    g_HvSlotCount = 0;
    g_HvCpuCount = 0;
    g_HvPml4Raw = 0;
    g_HvPml4 = 0;

    count = KeQueryActiveProcessorCountEx(0);
    if (count == 0) count = 1;
    if (count > HV_MAX_CPUS) count = HV_MAX_CPUS;

    cr3 = HvReadCr3();
    cr3Phys = cr3 & ~0xFFFULL;
    g_HvPml4 = HvAllocAligned(HV_PAGE_SIZE, &g_HvPml4Raw);
    if (!g_HvPml4) { g_SpoofHvState.Reason = (ULONG)STATUS_INSUFFICIENT_RESOURCES; return; }
    HvZero(g_HvPml4, HV_PAGE_SIZE);
    phys.QuadPart = (LONGLONG)cr3Phys;
    mapped = (PUCHAR)MmMapIoSpace(phys, HV_PAGE_SIZE, MmCached);
    if (!mapped) { g_SpoofHvState.Reason = (ULONG)STATUS_INSUFFICIENT_RESOURCES; return; }
    for (i = 0; i < HV_PAGE_SIZE; i++) g_HvPml4[i] = mapped[i];
    MmUnmapIoSpace(mapped, HV_PAGE_SIZE);
    g_HvHostCr3 = MmGetPhysicalAddress(g_HvPml4).QuadPart & ~0xFFFULL;
    if (g_HvHostCr3 == 0) { g_SpoofHvState.Reason = (ULONG)STATUS_UNSUCCESSFUL; return; }

    for (i = 0; i < count; i++) {
        PHV_CPU_SLOT S = &g_HvSlots[i];
        S->VmxOn = HvAllocAligned(HV_PAGE_SIZE, &S->RawVmxOn);
        S->Vmcs = HvAllocAligned(HV_PAGE_SIZE, &S->RawVmcs);
        S->Msr = HvAllocAligned(HV_PAGE_SIZE, &S->RawMsr);
        S->IoA = HvAllocAligned(HV_PAGE_SIZE, &S->RawIoA);
        S->IoB = HvAllocAligned(HV_PAGE_SIZE, &S->RawIoB);
        S->RawStack = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, HV_HOST_STACK_SIZE + 16u, HV_TAG);
        if (!S->VmxOn || !S->Vmcs || !S->Msr || !S->IoA || !S->IoB || !S->RawStack) {
            g_HvSlotCount = i + 1;
            g_SpoofHvState.Reason = (ULONG)STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        HvZero(S->VmxOn, HV_PAGE_SIZE);
        HvZero(S->Vmcs, HV_PAGE_SIZE);
        HvZero(S->Msr, HV_PAGE_SIZE);
        HvZero(S->IoA, HV_PAGE_SIZE);
        HvZero(S->IoB, HV_PAGE_SIZE);
        S->StackTop = ((ULONG_PTR)S->RawStack + 15u) & ~(ULONG_PTR)15u;
        S->StackTop += HV_HOST_STACK_SIZE - 16u;
        S->IoA[0xCF8u >> 3] |= (UCHAR)(1u << (0xCF8u & 7u));
        {
            ULONG p;
            for (p = 0xCFCu; p <= 0xCFFu; p++) {
                S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            }
        }
        g_HvSlotCount = i + 1;
    }
    g_HvCpuCount = g_HvSlotCount;
    if (g_HvCpuCount == 0) return;

    for (i = 0; i < g_HvCpuCount; i++) {
        KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << i));
        if (!g_HvSlots[i].Launched) {
            NTSTATUS st = HvSetupCpu(i);
            if (st != STATUS_SUCCESS) {
                lastFail = st;
                g_SpoofHvState.Reason = (ULONG)st;
            }
        }
    }
    KeRevertToUserAffinityThreadEx();

    for (i = 0; i < g_HvCpuCount; i++) {
        if (g_HvSlots[i].Launched) {
            g_SpoofHvState.Supported = 1;
            g_SpoofHvState.Vmlaunched = 1;
            break;
        }
    }
    if (!g_SpoofHvState.Supported && g_SpoofHvState.Reason == 0) {
        g_SpoofHvState.Reason = (ULONG)lastFail;
    }
    g_HvActive = 1;
}

VOID SpoofHvUninit(VOID) {
    ULONG i;
    ULONG launched = 0;

    if (!g_HvActive) return;
    for (i = 0; i < g_HvCpuCount; i++) {
        if (g_HvSlots[i].Launched) {
            ULONG out[4];
            KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << i));
            HvCpuid(HYPERVISOR_MAGIC_CPUID, 0, out);
            launched++;
        }
    }
    if (launched) KeRevertToUserAffinityThreadEx();
    g_SpoofHvState.Vmlaunched = 0;

    for (i = 0; i < g_HvSlotCount; i++) {
        PHV_CPU_SLOT S = &g_HvSlots[i];
        if (S->RawVmxOn) ExFreePoolWithTag(S->RawVmxOn, HV_TAG);
        if (S->RawVmcs) ExFreePoolWithTag(S->RawVmcs, HV_TAG);
        if (S->RawMsr) ExFreePoolWithTag(S->RawMsr, HV_TAG);
        if (S->RawIoA) ExFreePoolWithTag(S->RawIoA, HV_TAG);
        if (S->RawIoB) ExFreePoolWithTag(S->RawIoB, HV_TAG);
        if (S->RawStack) ExFreePoolWithTag(S->RawStack, HV_TAG);
    }
    if (g_HvPml4Raw) ExFreePoolWithTag(g_HvPml4Raw, HV_TAG);
    HvZero(&g_HvSlots[0], sizeof(g_HvSlots));
    g_HvSlotCount = 0;
    g_HvCpuCount = 0;
    g_HvPml4Raw = 0; g_HvPml4 = 0; g_HvHostCr3 = 0;
    g_HvActive = 0;
}

/* ---- plan loaders / config service ---- */

NTSTATUS SpoofHvLoadCpuidPlan(const UCHAR *Data, ULONG Length) {
    ULONG count, i;
    if (!Data || Length < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'C' || Data[2] != 'P' || Data[3] != 'D')
        return STATUS_INVALID_PARAMETER;
    if ((Data[4] | ((ULONG)Data[5] << 8) | ((ULONG)Data[6] << 16) | ((ULONG)Data[7] << 24)) != 1u)
        return STATUS_INVALID_PARAMETER;
    count = (ULONG)Data[8] | ((ULONG)Data[9] << 8) | ((ULONG)Data[10] << 16) | ((ULONG)Data[11] << 24);
    if (count > SPOOF_CPUID_MAX_ENTRIES) count = SPOOF_CPUID_MAX_ENTRIES;
    if (Length < 12u + count * 32u) return STATUS_INVALID_PARAMETER;
    g_HvCpuLeafCount = count;
    for (i = 0; i < count; i++) {
        const UCHAR *e = Data + 12u + i * 32u;
#define HV_RD32(P) ((ULONG)(P)[0] | ((ULONG)(P)[1] << 8) | ((ULONG)(P)[2] << 16) | ((ULONG)(P)[3] << 24))
        g_HvCpuLeaves[i].Leaf = HV_RD32(e + 0);
        g_HvCpuLeaves[i].Subleaf = HV_RD32(e + 4);
        g_HvCpuLeaves[i].RegMask = HV_RD32(e + 8);
        g_HvCpuLeaves[i].Reserved = HV_RD32(e + 12);
        g_HvCpuLeaves[i].Eax = HV_RD32(e + 16);
        g_HvCpuLeaves[i].Ebx = HV_RD32(e + 20);
        g_HvCpuLeaves[i].Ecx = HV_RD32(e + 24);
        g_HvCpuLeaves[i].Edx = HV_RD32(e + 28);
#undef HV_RD32
    }
    HvPublishPlan();
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvLoadPciPlan(const UCHAR *Data, ULONG Length) {
    ULONG count, i;
    if (!Data || Length < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'C' || Data[2] != 'F' || Data[3] != 'G')
        return STATUS_INVALID_PARAMETER;
    if ((Data[4] | ((ULONG)Data[5] << 8) | ((ULONG)Data[6] << 16) | ((ULONG)Data[7] << 24)) != 1u)
        return STATUS_INVALID_PARAMETER;
    count = (ULONG)Data[8] | ((ULONG)Data[9] << 8) | ((ULONG)Data[10] << 16) | ((ULONG)Data[11] << 24);
    if (count > SPOOF_PCI_MAX_ENTRIES) count = SPOOF_PCI_MAX_ENTRIES;
    if (Length < 12u + count * 12u) return STATUS_INVALID_PARAMETER;
    g_HvPciRawCount = count;
    for (i = 0; i < count; i++) {
        const UCHAR *e = Data + 12u + i * 12u;
        g_HvPciRaw[i].Addr = (ULONG)e[0] | ((ULONG)e[1] << 8) | ((ULONG)e[2] << 16) | ((ULONG)e[3] << 24);
        g_HvPciRaw[i].Mask = (ULONG)e[4] | ((ULONG)e[5] << 8) | ((ULONG)e[6] << 16) | ((ULONG)e[7] << 24);
        g_HvPciRaw[i].Value = (ULONG)e[8] | ((ULONG)e[9] << 8) | ((ULONG)e[10] << 16) | ((ULONG)e[11] << 24);
    }
    HvPublishPlan();
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvLoadGpuPlan(const UCHAR *Data, ULONG Length) {
    ULONG count, version;
    if (!Data || Length < 28) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'G' || Data[2] != 'P' || Data[3] != 'U')
        return STATUS_INVALID_PARAMETER;
    version = (ULONG)Data[4] | ((ULONG)Data[5] << 8) | ((ULONG)Data[6] << 16) | ((ULONG)Data[7] << 24);
    if (version != 1u) return STATUS_INVALID_PARAMETER;
    count = (ULONG)Data[8] | ((ULONG)Data[9] << 8) | ((ULONG)Data[10] << 16) | ((ULONG)Data[11] << 24);
    g_HvGpuEdidBlocks = count;
    /* tail at 12: SubSysVid(2) SubSysDid(2) RealVid(2) RealDid(2) LUID(8) */
    g_HvGpuRealVid = (USHORT)((ULONG)Data[16] | ((ULONG)Data[17] << 8));
    g_HvGpuRealDid = (USHORT)((ULONG)Data[18] | ((ULONG)Data[19] << 8));
    HvPublishPlan();
    return STATUS_SUCCESS;
}

VOID SpoofHvClearPlans(VOID) {
    g_HvCpuLeafCount = 0;
    g_HvPciRawCount = 0;
    g_HvGpuRealVid = 0;
    g_HvGpuRealDid = 0;
    g_HvGpuEdidBlocks = 0;
    g_HvPlan = 0;
    g_HvResolvedGpuBus = 0xFFFFFFFFu;
    g_SpoofHvState.CpuIdCount = 0;
    g_SpoofHvState.PciCount = 0;
}

NTSTATUS SpoofHvApplyPciPlan(VOID) {
    SPOOF_HV_PLAN *Plan = g_HvPlan;
    ULONG i;
    if (!Plan) return STATUS_SUCCESS;
    for (i = 0; i < Plan->PciCount; i++) {
        SPOOF_PCI_RESOLVED *R = &Plan->Pci[i];
        ULONG cur = HvRawReadConfigDword(R->Bus, R->Dev, R->Fn, R->Reg);
        ULONG val = (cur & ~R->Mask) | (R->Value & R->Mask);
        HvRawWriteConfigDword(R->Bus, R->Dev, R->Fn, R->Reg, val);
    }
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvReadConfig(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, PULONG Value) {
    if (!Value) return STATUS_INVALID_PARAMETER;
    *Value = HvReadConfigVirtual(Bus, Dev, Fn, Reg);
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvWriteConfig(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, ULONG Value) {
    HvRawWriteConfigDword(Bus, Dev, Fn, Reg, Value);
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvResolveGpu(PULONG Bus, PULONG Dev, PULONG Fn) {
    if (g_HvResolvedGpuBus == 0xFFFFFFFFu) {
        UCHAR gb = 0, gd = 0, gf = 0;
        if (!HvFindGpu(&gb, &gd, &gf)) return STATUS_NO_SUCH_DEVICE;
        g_HvResolvedGpuBus = gb; g_HvResolvedGpuDev = gd; g_HvResolvedGpuFn = gf;
    }
    if (Bus) *Bus = g_HvResolvedGpuBus;
    if (Dev) *Dev = g_HvResolvedGpuDev;
    if (Fn) *Fn = g_HvResolvedGpuFn;
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvReadConfigAddr(ULONG Addr, PULONG Value) {
    ULONG bus = (Addr >> 16) & 0xFFu;
    ULONG dev = (Addr >> 11) & 0x1Fu;
    ULONG fn = (Addr >> 8) & 0x7u;
    ULONG reg = Addr & 0xFFu;
    if (bus == 0xFFFFu && dev == 0x1Fu && fn == 0x07u) {
        NTSTATUS S = SpoofHvResolveGpu(&bus, &dev, &fn);
        if (S != STATUS_SUCCESS) return S;
    }
    return SpoofHvReadConfig(bus, dev, fn, reg, Value);
}

NTSTATUS SpoofHvWriteConfigAddr(ULONG Addr, ULONG Value) {
    ULONG bus = (Addr >> 16) & 0xFFu;
    ULONG dev = (Addr >> 11) & 0x1Fu;
    ULONG fn = (Addr >> 8) & 0x7u;
    ULONG reg = Addr & 0xFFu;
    if (bus == 0xFFFFu && dev == 0x1Fu && fn == 0x07u) {
        NTSTATUS S = SpoofHvResolveGpu(&bus, &dev, &fn);
        if (S != STATUS_SUCCESS) return S;
    }
    return SpoofHvWriteConfig(bus, dev, fn, reg, Value);
}
