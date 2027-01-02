/*
 * hypervisor.c — resident Intel VMX root-mode shim (driver v3).
 *
 * See hypervisor.h for the contract. The shim VMXONs each active CPU, loads a
 * per-CPU VMCS and VMLAUNCHes into a guest that is all of Windows. Every CPUID
 * exits back into the root-mode handler, which executes the real CPUID on the
 * logical processor and overlays the planned register values. I/O ports
 * 0xCF8/0xCFC..0xCFF (PCI config mechanism #1), 0x70/0x71 (RTC CMOS) and
 * 0x1F0..0x1F7/0x3F6 (legacy-ATA PIO) are trapped via an I/O bitmap so the
 * hardware-direct surfaces observe the same spoofed identity the rest of the
 * driver publishes: config-space reads see the planned GPU header/subsystem
 * patches, CMOS reads see seed-derived machine identity bytes, and an ATA
 * IDENTIFY on the legacy channel returns the planned SATA drive's strings.
 * String I/O (INSB/INSW/INSD) to any trapped port is emulated element by
 * element through the same dispatch.
 *
 * All failures degrade to native operation; nothing here is required for the
 * rest of the driver to work.
 */
#include "hypervisor.h"
/* Shared wire formats (SPST storage entries, GPU plan) live in spoofdrv.h,
 * which in turn includes hypervisor.h — no cycle. The shim parses the same
 * SPST section the storageflt half consumes. */
#include "spoofdrv.h"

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
#define CPU_BASED_ENABLE_EPT        0x00000002u
#define SECONDARY_EPT_VIOLATION     0x00040000u
#define MSR_IA32_VMX_EPT_VPID_CAP   0x486u
#define CPU_BASED_USE_IO_BITMAPS   0x02000000u
#define CPU_BASED_USE_MSR_BITMAPS  0x10000000u
#define CPU_BASED_CR_ACCESS        0x00020000u
#define CPU_BASED_RDPMC_EXITING     0x00000800u
#define CPU_BASED_RDTSC_EXIT      0x00001000u
#define CPU_BASED_HLT_EXITING      0x00000080u
#define CPU_BASED_MWAIT_EXITING    0x00000400u
#define CPU_BASED_MONITOR_EXITING  0x20000000u
#define CPU_BASED_MOV_DR_EXITING   0x00800000u
#define CPU_BASED_CR8_LOAD_EXITING 0x00080000u
#define CPU_BASED_CR8_STORE_EXITING 0x00100000u
#define SECONDARY_WBINVD_EXITING    0x00000040u
#define SECONDARY_PAUSE_LOOP_EXITING 0x00000400u
#define SECONDARY_RDRAND_EXITING   0x00000800u
#define SECONDARY_RDSEED_EXITING    0x00010000u
#define SECONDARY_VIRTUALIZE_X2APIC 0x00000010u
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
#define VMCS_GUEST_DR0           0x6800u
#define VMCS_GUEST_DR1           0x6802u
#define VMCS_GUEST_DR2           0x6804u
#define VMCS_GUEST_DR3           0x6806u
#define VMCS_GUEST_DR6           0x680Au
#define VMCS_GUEST_CR8           0x6828u
#define VMCS_GUEST_EFER         0x2806u
#define VMCS_HOST_EFER          0x2C02u
#define VMCS_XSS_EXIT_BITMAP    0x202Cu
#define VMCS_EPTP              0x201Au
#define VMCS_GUEST_GPA        0x6416u
#define VMCS_GUEST_RAX        0x6C18u
#define VMCS_GUEST_RCX        0x6C1Au
#define VMCS_GUEST_RDX        0x6C1Cu
#define VMCS_GUEST_RBX        0x6C1Eu
#define VMCS_GUEST_RSI        0x6C20u
#define VMCS_GUEST_RDI        0x6C22u
#define VMCS_GUEST_RBP        0x6C24u
#define VMCS_GUEST_R8         0x6C26u
#define VMCS_GUEST_R9         0x6C28u
#define VMCS_GUEST_R10        0x6C2Au
#define VMCS_GUEST_R11        0x6C2Cu
#define VMCS_GUEST_R12        0x6C2Eu
#define VMCS_GUEST_R13        0x6C30u
#define VMCS_GUEST_R14        0x6C32u
#define VMCS_GUEST_R15         0x6C34u
/* VMCS guest XMMn: 0x2810 + 2*n (128-bit, 64-bit guest-state fields);
 * high half via encoding|1. ZMM/K: 0x2830+2n / 0x2850+2n (not decoded). */
#define VMCS_GUEST_XMM0       0x2810u
#define VMCS_GUEST_ZMM0       0x2830u /* 256-bit guest-state, 0x2830+2n, |1 = high */
#define VMCS_GUEST_K0         0x2850u /* K0-K7 mask registers, 64-bit, 0x2850+2n */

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
#define EXIT_HLT        12u
#define EXIT_INVD       13u
#define EXIT_RDPMC      15u
#define EXIT_RDTSC      16u
#define EXIT_VMCALL     18u
#define EXIT_VMCLEAR    19u
#define EXIT_VMLAUNCH    20u
#define EXIT_VMPTRLD    21u
#define EXIT_VMPTRST    22u
#define EXIT_VMREAD     23u
#define EXIT_VMRESUME   24u
#define EXIT_VMWRITE    25u
#define EXIT_VMXOFF     26u
#define EXIT_VMXON      27u
#define EXIT_CR_ACCESS  28u
#define EXIT_DR_ACCESS  29u
#define EXIT_IO         30u
#define EXIT_MSR_READ   31u
#define EXIT_MSR_WRITE  32u
#define EXIT_MWAIT      36u
#define EXIT_MONITOR    39u
#define EXIT_PAUSE      40u
#define EXIT_EPT_VIOLATION 48u
#define EXIT_INVEPT     50u
#define EXIT_RDTSCP     51u
#define EXIT_EPT_MISCONFIG 52u
#define EXIT_WBINVD     54u
#define EXIT_XSETBV     55u
#define EXIT_RDRAND     57u
#define EXIT_INVPCID    58u
#define EXIT_VMFUNC     59u
#define EXIT_ENCLS      60u
#define EXIT_RDSEED     61u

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
static FORCE_INLINE ULONG64 HvReadDr(ULONG n) {
    ULONG64 v = 0;
    switch (n) {
    case 0: __asm__ volatile("mov %%dr0, %0" : "=r"(v)); break;
    case 1: __asm__ volatile("mov %%dr1, %0" : "=r"(v)); break;
    case 2: __asm__ volatile("mov %%dr2, %0" : "=r"(v)); break;
    case 3: __asm__ volatile("mov %%dr3, %0" : "=r"(v)); break;
    case 6: __asm__ volatile("mov %%dr6, %0" : "=r"(v)); break;
    case 7: __asm__ volatile("mov %%dr7, %0" : "=r"(v)); break;
    }
    return v;
}
static FORCE_INLINE ULONG64 HvReadCr8(VOID) {
    ULONG64 v; __asm__ volatile("mov %%cr8, %0" : "=r"(v)); return v;
}
static FORCE_INLINE VOID HvWriteCr8(ULONG64 v) {
    __asm__ volatile("mov %0, %%cr8" : : "r"(v) : "memory");
}
/* Guest-visible APIC ID: odd multiplier + offset is a bijection mod 256,
 * so every CPU still has a unique ID but it is not the physical one. */
static FORCE_INLINE ULONG HvSpoofApicId(ULONG id) { return ((id * 37u + 11u) & 0xFFu); }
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
static FORCE_INLINE ULONG HvInb(USHORT Port) {
    UCHAR v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(Port));
    return v;
}
static FORCE_INLINE void HvOutb(USHORT Port, UCHAR v) {
    __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(Port));
}
static FORCE_INLINE USHORT HvInw(USHORT Port) {
    USHORT v;
    __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(Port));
    return v;
}
static FORCE_INLINE void HvOutw(USHORT Port, USHORT v) {
    __asm__ volatile("outw %0, %1" : : "a"(v), "Nd"(Port));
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
static ULONG g_HvResolvedGpuBus = 0xFFFFFFFFu;
static ULONG g_HvResolvedGpuDev = 0;
static ULONG g_HvResolvedGpuFn = 0;
static SPOOF_HV_PLAN * volatile g_HvPlan = 0;
SPOOF_HV_STATE g_SpoofHvState;

/* ---- extra kernel imports used by the hypervisor shim (driver v3) ---- */
extern NTSTATUS MmCopyVirtualMemory(PVOID SourceProcess, ULONG64 SourceAddress,
    PVOID TargetProcess, ULONG64 TargetAddress, ULONG64 BufferSize,
    KPROCESSOR_MODE PreviousMode, ULONG64 *ReturnSize);

/* ---- hardware-direct I/O identity (RTC + legacy ATA), from the SPST plan ----
 *
 * The shim answers the surfaces the storage stack never sees: CMOS bytes and
 * the legacy-ATA channel. Everything identity-bearing derives from one FNV-1a
 * seed over the plan's new serial/firmware/model strings, so every surface
 * agrees on "which machine is this" without any new entropy source.
 *
 * g_HvAtaWords[256] is the ATA IDENTIFY image in wire order (ATA words are
 * stored big-endian on the wire; ReadAtaString in storageflt.c reads Raw[i^1]
 * to undo the per-word byte swap — the same convention is kept here).
 * g_HvCmosBytes[128] is the CMOS RAM image; bytes outside the spoofed
 * identity bands pass through to real hardware at read time. */
static USHORT g_HvAtaWords[256];
static UCHAR g_HvCmosBytes[128];
static ULONG g_HvCmosValid = 0; /* 1 = full 128-byte image built */
static ULONG g_HvAtaIdValid = 0;   /* 1 = a SATA entry populated the image */
static ULONG g_HvAtaCapacity = 0;  /* LBA28 sector count (words 60/61) */
static ULONG64 g_HvSeed = 0;       /* FNV-1a over the plan's new strings */

/* ATA command set the shim models (linux ata.h / T13):
 *   0xEC IDENTIFY DEVICE, 0x20 READ SECTORS, 0x30 WRITE SECTORS,
 *   0xC4 READ MULTIPLE, 0x91 DEVICE CONFIGURATION (identify-packet family).
 * Anything else (NVMe-era 0x25/0x35, PACKET 0xA0, ...) leaves the model idle
 * so the data ports read 0xFFFF — the "no device on this channel" answer. */
#define HV_ATA_CMD_IDENTIFY 0xECu
#define HV_ATA_CMD_READ     0x20u
#define HV_ATA_CMD_WRITE    0x30u
#define HV_ATA_CMD_READMULT 0xC4u
#define HV_ATA_STATUS_READY 0x50u /* DRDY | DRAT | (ERR=0) */
#define HV_ATA_STATUS_DATA  0x58u /* + DRQ: data pending in the buffer */
#define HV_ATA_ERR_NONE     0x01u /* idle error register value */

/* Per-CPU hardware-I/O state, keyed like g_HvConfigAddr (see below).
 * ATA state is [512]: index 0-255 = primary channel (0x1F0-0x1F7/0x3F6),
 * 256-511 = secondary channel (0x170-0x177/0x376), each with its own latch
 * set so a guest probing both channels sees two independent devices. */
static volatile ULONG g_HvRtcIndex[256];  /* latched 0x70 index (bit7 = NMI off) */
static volatile ULONG g_HvAtaCmd[512];    /* last command written to 0x1F7/0x177 */
static volatile ULONG g_HvAtaCount[512];  /* sector count (0x1F2/0x172) */
static volatile ULONG g_HvAtaLba[512];    /* 28-bit LBA (0x1F3-0x1F5/0x173-0x175) */
static volatile ULONG g_HvAtaHead[512];   /* drive/head (0x1F6/0x176) */
static volatile ULONG g_HvAtaOff[512];    /* byte offset inside the sector buffer */
static volatile ULONG g_HvAtaFeat[512];   /* features (0x1F1/0x171) */
static volatile ULONG g_HvAtaRemaining[512]; /* sectors left in current READ */
static volatile ULONG g_HvAtaCurLba[512]; /* LBA of sector currently served */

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
static PUCHAR g_HvStringBounce = 0;
static ULONG64 g_HvHostCr3 = 0;
static volatile LONG g_HvActive = 0;

/* ---- EPT / MMCONFIG (wave 4, area 1c) ----
 * One shared EPT, identity-mapped with 2MB leaves; every MCFG window is
 * re-mapped through 4KB PTs with RWX=0 so each MMCONFIG access EPT-violates
 * and is emulated against the real MMIO window. Any doubt (no EPT caps, no
 * MCFG, slab overflow, unknown faulting opcode) degrades EPT on that CPU
 * only; the guest then runs natively. */
#define HV_EPT_MAX_WINDOWS 8u
#define HV_EPT_MAX_PTS    512u
typedef struct _HV_EPT_WINDOW {
    ULONG64 Base; /* GPA of the window */
    ULONG64 Len;  /* bytes */
    PVOID Va;    /* MmMapIoSpaceEx(MmUncached) mapping, or 0 */
    ULONG IsTpm; /* TPM MMIO BAR: DID_VID vendor masked on reads */
    ULONG IsRom; /* GPU expansion-ROM BAR: reads answer 0xFF (no VBIOS) */
    ULONG IsDead; /* xHCI/SMBus BAR: reads 0xFF, writes swallowed (dead controller) */
    ULONG IsNvme; /* NVMe BAR0: serial at 0x500 answered with spoofed digits */
    ULONG IsAhci; /* AHCI BAR5: CAP 64-bit-ABAR bit masked (IDENTIFY via FIS stays real) */
    ULONG IsApic; /* local APIC MMIO page: ID register (0x10) permuted */
} HV_EPT_WINDOW, *PHV_EPT_WINDOW;
static HV_EPT_WINDOW g_HvEptWindows[HV_EPT_MAX_WINDOWS];
static ULONG g_HvEptWindowCount = 0;
static PUCHAR g_HvEptPml4Raw = 0;
static PUCHAR g_HvEptPml4 = 0;
static ULONG64 g_HvEptPhys = 0;
static volatile ULONG g_HvEptDegrades = 0;

/* HvZero/HvAllocAligned live below; the EPT builder is placed early for
 * readability of the globals it owns. */
static VOID HvZero(VOID *P, ULONG Len);
typedef ULONG_PTR SIZE_T;
typedef int MEMORY_CACHING_TYPE;
#ifndef MmUncached
#define MmUncached 0
#endif
extern PVOID MmMapIoSpaceEx(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes,
    MEMORY_CACHING_TYPE CacheType, ULONG Priority);
/* InterlockedIncrement is not an ntoskrnl.exe export on modern Windows
 * (it is an inline in exfuncs.h); use the lock-prefixed add directly. */
static VOID HvAtomicInc(PLONG Addend) { (VOID)__sync_fetch_and_add(Addend, 1); }

static ULONG64 HvRd64LE(const UCHAR *P) {
    ULONG64 v = 0; ULONG i;
    for (i = 0; i < 8; i++) v |= (ULONG64)P[i] << (8 * i);
    return v;
}
static ULONG HvRd32LE(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}

/* Find the MCFG table (RSDP -> XSDT/RSDT walk, same scan as acpi.c). */
static VOID HvEptFindMcfg(VOID) {
    ULONG64 rsdpPhys = 0, xsdtPhys = 0, rsdtPhys = 0;
    ULONG i, rev;
    UCHAR *W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){0}, 0x100000, MmCached);
    if (!W) return;
    for (i = 0; i + 20 <= 0x100000UL; i += 16) {
        UCHAR *P = W + i; ULONG sum = 0, k;
        if (P[0] == 'R' && P[1] == 'S' && P[2] == 'D' && P[3] == ' ' &&
            P[4] == ' ' && P[5] == 'P' && P[6] == 'T' && P[7] == 'R' && P[8] == ' ') {
            for (k = 0; k < 20; k++) sum += P[k];
            if ((sum & 0xFFu) == 0) { rsdpPhys = i; break; }
        }
    }
    MmUnmapIoSpace(W, 0x100000);
    if (rsdpPhys == 0) return;
    W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)rsdpPhys}, 48, MmCached);
    if (!W) return;
    rev = W[15];
    rsdtPhys = HvRd32LE(W + 16);
    if (rev >= 2 && HvRd32LE(W + 20) >= 36) xsdtPhys = HvRd64LE(W + 44);
    MmUnmapIoSpace(W, 48);
    if (xsdtPhys) {
        ULONG tlen, count, n;
        W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)xsdtPhys}, 36, MmCached);
        if (!W) return;
        tlen = HvRd32LE(W + 4);
        MmUnmapIoSpace(W, 36);
        if (tlen < 36 || tlen > 0x100000UL) return;
        count = (tlen - 36) / 8;
        for (n = 0; n < count && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; n++) {
            ULONG64 entry;
            W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)(xsdtPhys + 36 + n * 8)}, 8, MmCached);
            if (!W) continue;
            entry = HvRd64LE(W);
            MmUnmapIoSpace(W, 8);
            if (!entry) continue;
            W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)entry}, 44, MmCached);
            if (!W || !(W[0] == 'M' && W[1] == 'C' && W[2] == 'F' && W[3] == 'G')) {
                if (W) MmUnmapIoSpace(W, 44);
                continue;
            }
            {
                ULONG len = HvRd32LE(W + 4), cnt = 0;
                MmUnmapIoSpace(W, 44);
                if (len < 60 || len > 0x100000UL) return;
                cnt = (len - 44) / 16;
                for (i = 0; i < cnt && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; i++) {
                    UCHAR *E = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)(entry + 44 + i * 16)}, 16, MmCached);
                    ULONG64 base, wlen;
                    if (!E) continue;
                    base = HvRd64LE(E);
                    wlen = (ULONG64)(E[10] - E[9] + 1u) * 0x10000000ULL;
                    MmUnmapIoSpace(E, 16);
                    if (base && wlen) {
                        g_HvEptWindows[g_HvEptWindowCount].Base = base;
                        g_HvEptWindows[g_HvEptWindowCount].Len = wlen;
                        g_HvEptWindows[g_HvEptWindowCount].Va = 0;
                        g_HvEptWindowCount++;
                    }
                }
            }
            return;
        }
    } else if (rsdtPhys) {
        ULONG tlen, count, n;
        W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)rsdtPhys}, 36, MmCached);
        if (!W) return;
        tlen = HvRd32LE(W + 4);
        MmUnmapIoSpace(W, 36);
        if (tlen < 36 || tlen > 0x100000UL) return;
        count = (tlen - 36) / 4;
        for (n = 0; n < count && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; n++) {
            ULONG64 entry;
            W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)(rsdtPhys + 36 + n * 4)}, 4, MmCached);
            if (!W) continue;
            entry = HvRd32LE(W);
            MmUnmapIoSpace(W, 4);
            if (!entry) continue;
            W = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)entry}, 44, MmCached);
            if (!W || !(W[0] == 'M' && W[1] == 'C' && W[2] == 'F' && W[3] == 'G')) {
                if (W) MmUnmapIoSpace(W, 44);
                continue;
            }
            {
                ULONG len = HvRd32LE(W + 4), cnt = 0;
                MmUnmapIoSpace(W, 44);
                if (len < 60 || len > 0x100000UL) return;
                cnt = (len - 44) / 16;
                for (i = 0; i < cnt && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; i++) {
                    UCHAR *E = (UCHAR *)MmMapIoSpace((PHYSICAL_ADDRESS){(LONGLONG)(entry + 44 + i * 16)}, 16, MmCached);
                    ULONG64 base, wlen;
                    if (!E) continue;
                    base = HvRd64LE(E);
                    wlen = (ULONG64)(E[10] - E[9] + 1u) * 0x10000000ULL;
                    MmUnmapIoSpace(E, 16);
                    if (base && wlen) {
                        g_HvEptWindows[g_HvEptWindowCount].Base = base;
                        g_HvEptWindows[g_HvEptWindowCount].Len = wlen;
                        g_HvEptWindows[g_HvEptWindowCount].Va = 0;
                        g_HvEptWindowCount++;
                    }
                }
            }
            return;
        }
    }
}

/* TPM MMIO BAR (PCI class 0x0C/0x03): one more EPT window so a raw BAR read
 * of DID_VID (offset 0x0C) can be vendor-masked in the EPT handler. */
static VOID HvEptFindTpmBar(VOID) {
    ULONG bus, dev, fn;
    for (bus = 0; bus < 256 && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; bus++) {
        for (dev = 0; dev < 32; dev++) {
            for (fn = 0; fn < 8; fn++) {
                ULONG cls = HvRawReadConfigDword(bus, dev, fn, 0x08);
                ULONG bar, size;
                if (cls == 0xFFFFFFFFu) continue;
                if (((cls >> 24) & 0xFFu) != 0x0Cu || ((cls >> 16) & 0xFFu) != 0x03u) continue;
                bar = HvRawReadConfigDword(bus, dev, fn, 0x10);
                if (bar & 1u) continue; /* I/O BAR, not MMIO */
                HvRawWriteConfigDword(bus, dev, fn, 0x10, 0xFFFFFFFFu);
                size = HvRawReadConfigDword(bus, dev, fn, 0x10);
                HvRawWriteConfigDword(bus, dev, fn, 0x10, bar);
                size = (~size & ~0xFu) + 1u;
                if (size < 0x1000u || size > 0x100000u) continue;
                g_HvEptWindows[g_HvEptWindowCount].Base = bar & ~0xFu;
                g_HvEptWindows[g_HvEptWindowCount].Len = size;
                g_HvEptWindows[g_HvEptWindowCount].Va = 0;
                g_HvEptWindows[g_HvEptWindowCount].IsTpm = 1;
                g_HvEptWindowCount++;
                return;
            }
        }
    }
}

/* GPU expansion-ROM BAR (config 0x30): reads answer 0xFF, so a raw VBIOS
 * fetch sees an empty ROM. */
static VOID HvEptFindGpuRom(VOID) {
    ULONG bus, dev, fn;
    for (bus = 0; bus < 256 && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; bus++) {
        for (dev = 0; dev < 32; dev++) {
            for (fn = 0; fn < 8; fn++) {
                ULONG cls = HvRawReadConfigDword(bus, dev, fn, 0x08);
                ULONG rom, size;
                if (cls == 0xFFFFFFFFu) continue;
                if (((cls >> 24) & 0xFFu) != 3u) continue; /* display class */
                rom = HvRawReadConfigDword(bus, dev, fn, 0x30);
                if ((rom & 1u) == 0) continue; /* ROM not enabled */
                HvRawWriteConfigDword(bus, dev, fn, 0x30, 0xFFFFFFFEu);
                size = HvRawReadConfigDword(bus, dev, fn, 0x30);
                HvRawWriteConfigDword(bus, dev, fn, 0x30, rom);
                size = (~size & ~0x7u) + 1u;
                if (size < 0x1000u || size > 0x100000u) continue;
                g_HvEptWindows[g_HvEptWindowCount].Base = rom & ~0x7u;
                g_HvEptWindows[g_HvEptWindowCount].Len = size;
                g_HvEptWindows[g_HvEptWindowCount].Va = 0;
                g_HvEptWindows[g_HvEptWindowCount].IsRom = 1;
                g_HvEptWindowCount++;
                return;
            }
        }
    }
}

/* Find the first MMIO/ROM BAR for a PCI class and add an EPT window.
 * kind: 1=IsRom (0xFF reads), 2=IsDead, 3=IsNvme. ROM BARs (bit0 set) use
 * 0xFFFFFFFE sizing; MMIO BARs use 0xFFFFFFFF. */
static VOID HvEptFindMmio(ULONG clsBase, ULONG clsSub, ULONG barReg, ULONG kind) {
    ULONG bus, dev, fn;
    for (bus = 0; bus < 256 && g_HvEptWindowCount < HV_EPT_MAX_WINDOWS; bus++) {
        for (dev = 0; dev < 32; dev++) {
            for (fn = 0; fn < 8; fn++) {
                ULONG cls = HvRawReadConfigDword(bus, dev, fn, 0x08);
                ULONG bar, size, romStyle = (kind == 1u);
                if (cls == 0xFFFFFFFFu) continue;
                if (((cls >> 24) & 0xFFu) != clsBase || ((cls >> 16) & 0xFFu) != clsSub) continue;
                bar = HvRawReadConfigDword(bus, dev, fn, barReg);
                if (romStyle ? ((bar & 1u) == 0) : (bar & 1u)) continue;
                HvRawWriteConfigDword(bus, dev, fn, barReg, romStyle ? 0xFFFFFFFEu : 0xFFFFFFFFu);
                size = HvRawReadConfigDword(bus, dev, fn, barReg);
                HvRawWriteConfigDword(bus, dev, fn, barReg, bar);
                size = romStyle ? ((~size & ~0x7u) + 1u) : ((~size & ~0xFu) + 1u);
                if (size < 0x1000u || size > 0x100000u) continue;
                g_HvEptWindows[g_HvEptWindowCount].Base = bar & (romStyle ? ~0x7u : ~0xFu);
                g_HvEptWindows[g_HvEptWindowCount].Len = size;
                g_HvEptWindows[g_HvEptWindowCount].Va = 0;
                if (kind == 1u) g_HvEptWindows[g_HvEptWindowCount].IsRom = 1;
                else if (kind == 2u) g_HvEptWindows[g_HvEptWindowCount].IsDead = 1;
                else if (kind == 4u) g_HvEptWindows[g_HvEptWindowCount].IsAhci = 1;
                else g_HvEptWindows[g_HvEptWindowCount].IsNvme = 1;
                g_HvEptWindowCount++;
                return;
            }
        }
    }
}

/* Build the shared identity EPT with MCFG windows punched to 4KB MMIO PTs.
 * Returns 1 when g_HvEptPhys is usable. */
static int HvEptBuild(VOID) {
    ULONG cpuid1[4], cpuid8[4];
    ULONG64 cap, maxAddr, npml4, i, j;
    ULONG needPts = 0, w;
    PUCHAR slab = 0;
    PUCHAR cursor;
    ULONG64 *pml4, *pd, *pt;
    HvCpuid(1, 0, cpuid1);
    if ((cpuid1[2] & (1u << 6)) == 0) return 0; /* no EPT */
    cap = HvReadMsr(MSR_IA32_VMX_EPT_VPID_CAP);
    if ((cap & (1ULL << 6)) == 0 || (cap & (1ULL << 16)) == 0) return 0; /* need 4-level + 2MB */
    HvCpuid(0x80000008, 0, cpuid8);
    if ((cpuid8[0] & 0xFFFFFFF0u) != 0x80000000u) return 0;
    maxAddr = 1ULL << ((cpuid8[3] & 0xFFu) < 39u ? (cpuid8[3] & 0xFFu) : 39u);
    if (maxAddr < (1ULL << 30)) return 0;
    npml4 = maxAddr >> 30;
    if (npml4 > 512u) npml4 = 512;
    HvEptFindMcfg();
    if (g_HvEptWindowCount == 0) return 0;
    HvEptFindTpmBar();
    HvEptFindGpuRom();
    /* Raw-controller reads: NVMe serial (BAR0 0x500), xHCI + SMBus (DIMM SPD)
     * as dead controllers, BIOS SPI ROM as empty. */
    HvEptFindMmio(1u, 8u, 0x10u, 3u);   /* NVMe */
    HvEptFindMmio(9u, 4u, 0x10u, 2u);   /* xHCI */
    HvEptFindMmio(0x0Cu, 5u, 0x10u, 2u); /* SMBus host */
    HvEptFindMmio(6u, 0u, 0x20u, 1u);   /* BIOS ROM / SPI flash BAR4 */
    HvEptFindMmio(1u, 6u, 0x24u, 4u);   /* AHCI BAR5 */
    if (g_HvEptWindowCount < HV_EPT_MAX_WINDOWS) { /* local APIC page */
        g_HvEptWindows[g_HvEptWindowCount].Base = 0xFEE00000ULL;
        g_HvEptWindows[g_HvEptWindowCount].Len = 0x1000;
        g_HvEptWindows[g_HvEptWindowCount].Va = 0;
        g_HvEptWindows[g_HvEptWindowCount].IsApic = 1;
        g_HvEptWindowCount++;
    }
    /* Count PTs: one per 2MB chunk intersecting a window. */
    for (w = 0; w < g_HvEptWindowCount; w++) {
        ULONG64 first = g_HvEptWindows[w].Base >> 21, last = (g_HvEptWindows[w].Base + g_HvEptWindows[w].Len - 1) >> 21;
        needPts += (ULONG)(last - first + 1);
    }
    if (needPts > HV_EPT_MAX_PTS) return 0;
    slab = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool,
        (npml4 + needPts + 1) * HV_PAGE_SIZE, HV_TAG);
    if (!slab) return 0;
    HvZero(slab, (ULONG)((npml4 + needPts + 1) * HV_PAGE_SIZE));
    pml4 = (ULONG64 *)(((ULONG_PTR)slab + HV_PAGE_SIZE - 1) & ~(ULONG_PTR)(HV_PAGE_SIZE - 1));
    /* The aligned PML4 is the first page; PDs/PTs follow in the same slab
     * (alignment waste <= one page, already reserved by the +1). */
    cursor = (PUCHAR)pml4 + HV_PAGE_SIZE;
    g_HvEptPml4Raw = slab;
    g_HvEptPml4 = (PUCHAR)pml4;
    g_HvEptPhys = MmGetPhysicalAddress(pml4).QuadPart & ~0xFFFULL;
    if (g_HvEptPhys == 0) return 0;
    for (i = 0; i < npml4; i++) {
        pd = (ULONG64 *)cursor; cursor += HV_PAGE_SIZE;
        /* RWX | MT_WB(6) | A(8) | D(9) = 0x307 */
        pml4[i] = (MmGetPhysicalAddress(pd).QuadPart & ~0xFFFULL) | 0x307ULL;
        for (j = 0; j < 512; j++) {
            ULONG64 gpa = (i << 30) | (j << 21);
            int inWin = 0;
            for (w = 0; w < g_HvEptWindowCount; w++) {
                if (gpa + (1ULL << 21) > g_HvEptWindows[w].Base &&
                    gpa < g_HvEptWindows[w].Base + g_HvEptWindows[w].Len) { inWin = 1; break; }
            }
            if (!inWin) {
                pd[j] = gpa | 0x307ULL | (1ULL << 7); /* PS=1, 2MB leaf */
            } else {
                pt = (ULONG64 *)cursor; cursor += HV_PAGE_SIZE;
                pd[j] = (MmGetPhysicalAddress(pt).QuadPart & ~0xFFFULL) | 0x307ULL;
                { ULONG k;
                for (k = 0; k < 512; k++) {
                    ULONG64 pg = gpa + ((ULONG64)k << 12);
                    int mmio = 0;
                    for (w = 0; w < g_HvEptWindowCount; w++) {
                        if (pg >= g_HvEptWindows[w].Base &&
                            pg < g_HvEptWindows[w].Base + g_HvEptWindows[w].Len) { mmio = 1; break; }
                    }
                    pt[k] = mmio ? (pg | 0x300ULL) : (pg | 0x307ULL); /* MMIO: RWX=0 */
                }
                }
            }
        }
    }
    for (w = 0; w < g_HvEptWindowCount; w++) {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (LONGLONG)g_HvEptWindows[w].Base;
        g_HvEptWindows[w].Va = MmMapIoSpaceEx(pa, (SIZE_T)g_HvEptWindows[w].Len, MmUncached, 0);
        if (!g_HvEptWindows[w].Va) return 0;
    }
    return 1;
}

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

/* ---- hardware-direct identity derivation (RTC/ATA) ---- */

/* FNV-1a over a NUL-terminated ASCII string. The seed ties every spoofed
 * hardware-direct surface (CMOS identity bytes, ATA sector data) to the same
 * storage identity the rest of the driver publishes. */
static ULONG64 HvSeedBytes(ULONG64 H, const char *S) {
    ULONG i;
    if (!S) return H;
    for (i = 0; S[i]; i++) {
        H ^= (ULONG64)(UCHAR)S[i];
        H *= 0x100000001B3ULL; /* FNV-1a 64-bit prime */
    }
    return H;
}

/* splitmix64 finalizer — one well-mixed 64-bit value per call. */
static ULONG64 HvMix(ULONG64 Z) {
    Z += 0x9E3779B97F4A7C15ULL;
    Z = (Z ^ (Z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    Z = (Z ^ (Z >> 27)) * 0x94D049BB133111EBULL;
    return Z ^ (Z >> 31);
}

/* A byte of deterministic per-(slot, register) identity noise. */
static UCHAR HvSeedByte(ULONG Slot, ULONG Reg) {
    return (UCHAR)(HvMix(g_HvSeed ^ ((ULONG64)Slot << 32) ^ ((ULONG64)Reg << 8)) & 0xFFu);
}

/* Copy up to Cap bytes of an identity field, trimming trailing spaces the way
 * the storageflt writer does (fields are space-padded on the wire). */
static ULONG HvFieldCopy(char *Dst, ULONG Cap, const char *Src) {
    ULONG n = 0, len = 0;
    char tmp[64];
    if (!Src) return 0;
    while (Src[len] && len < sizeof(tmp)) { tmp[len] = Src[len]; len++; }
    while (len > 0 && tmp[len - 1] == ' ') len--;
    for (n = 0; n < len && n + 1 < Cap; n++) Dst[n] = tmp[n];
    Dst[n] = 0;
    return n;
}

/* Pad an ATA identity string field (Bytes/2 words) with trailing spaces and
 * store it byte-swapped inside each 16-bit word (the wire convention the
 * storageflt ReadAtaString/WriteAtaString pair implements). */
static void HvAtaPutString(ULONG WordOff, ULONG Bytes, const char *Val) {
    char tmp[64];
    ULONG len = 0, i;
    if (!Val) Val = "";
    while (Val[len] && len < sizeof(tmp)) len++;
    for (i = 0; i < Bytes; i++) tmp[i] = (i < len) ? Val[i] : ' ';
    for (i = 0; i < Bytes; i++) {
        USHORT w = (USHORT)(((ULONG)tmp[i ^ 1] << 8) | (ULONG)tmp[i]);
        g_HvAtaWords[WordOff + (i >> 1)] = w;
    }
}

/* Build the IDENTIFY image + CMOS identity bands from one SPST entry.
 * Entry layout mirrors SPOOF_STORAGE_ENTRY in spoofdrv.h (240 bytes). */
static void HvAtaBuildImage(const UCHAR *E) {
    ULONG i;
    char serial[32], model[48], fw[16];
    ULONG64 cap;
    UCHAR busType;

    HvZero(g_HvAtaWords, sizeof(g_HvAtaWords));
    HvFieldCopy(serial, sizeof(serial), (const char *)(E + 176)); /* NewSerial */
    HvFieldCopy(model, sizeof(model), (const char *)(E + 128));   /* NewModel */
    HvFieldCopy(fw, sizeof(fw), (const char *)(E + 160));         /* NewFirmware */
    cap = 0;
    for (i = 0; i < 8; i++) cap |= (ULONG64)E[224 + i] << (8 * i); /* NewCapacityBytes */
    busType = E[232]; /* NewBusType */

    /* Word 0: fixed device, non-removable, ATA-1 capability set. */
    g_HvAtaWords[0] = 0x0040;
    /* Word 21: ATA-1 buffer size in 512-byte increments = 1 (QEMU reports
     * 512; the earlier 0x0020 note was wrong — see hw/ide/core.c). */
    g_HvAtaWords[21] = 1;
    /* Words 23-26: firmware (8 bytes), 27-46: model (40 bytes),
     * 10-25: serial (20 bytes). */
    HvAtaPutString(23, 8, fw);
    HvAtaPutString(27, 40, model);
    HvAtaPutString(10, 20, serial);
    /* Word 48: dword I/O; 49: LBA + DMA supported (QEMU-identical bits). */
    g_HvAtaWords[48] = 1;
    g_HvAtaWords[49] = (1u << 11) | (1u << 9) | (1u << 8);
    /* Word 53: valid-words bitmap (54-58, 64-70, 88 valid). */
    g_HvAtaWords[53] = 1u | (1u << 1) | (1u << 2);
    /* Word 82/83: command-set support (NOP/WCACHE/SMART; LBA48 + flushes). */
    g_HvAtaWords[82] = (1u << 14) | (1u << 5) | 1u;
    g_HvAtaWords[83] = (1u << 14) | (1u << 13) | (1u << 12) | (1u << 10);
    /* Word 88: UDMA modes supported. */
    g_HvAtaWords[88] = 0x3Fu | (1u << 13);
    /* Word 93: parallel-ATA flag (QEMU: 1 | bit14 | 0x2000). */
    g_HvAtaWords[93] = 1u | (1u << 14) | 0x2000u;
    /* Word 106: logical sector size — 0 means the legacy 512-byte size. */
    g_HvAtaWords[106] = 0;
    /* Capacity: LBA28 (words 60/61) clamped like QEMU, LBA48 (words 100-103)
     * full. NVMe-bus entries keep the same strings but no CHS geometry. */
    if (busType == 11u || busType == 0u) {
        ULONG64 lba28 = cap / 512ull;
        if (lba28 > 0xFFFFFFFULL) lba28 = 0xFFFFFFFULL;
        g_HvAtaWords[60] = (USHORT)(lba28 & 0xFFFFu);
        g_HvAtaWords[61] = (USHORT)(lba28 >> 16);
        g_HvAtaCapacity = (ULONG)lba28;
        g_HvAtaWords[100] = (USHORT)(cap & 0xFFFFu);
        g_HvAtaWords[101] = (USHORT)((cap >> 16) & 0xFFFFu);
        g_HvAtaWords[102] = (USHORT)((cap >> 32) & 0xFFFFu);
        g_HvAtaWords[103] = (USHORT)((cap >> 48) & 0xFFFFu);
    }
    g_HvAtaIdValid = 1;
}

/* Build the full 128-byte CMOS image. The clock/control block 0x00-0x0B is
 * snapshotted from real hardware at load (a frozen wall clock is itself a
 * tell); everything else is seed-derived. The 0x2E/0x2F checksum is
 * auto-detected: when the real checksum equals the sum of real bytes
 * 0x10-0x2D, the image's checksum is recomputed over the spoofed bytes so
 * a checksum-validating reader still passes; otherwise 0x2E/0x2F stay
 * seed-derived. Reads serve the image once g_HvCmosValid is set. */
static void HvCmosBuildBands(void) {
    ULONG reg, sum;
    UCHAR realSumLo, realSumHi;
    for (reg = 0; reg <= 0x0B; reg++) {
        HvOutb(0x70, (UCHAR)reg);
        g_HvCmosBytes[reg] = (UCHAR)HvInb(0x71);
    }
    for (reg = 0x0C; reg <= 0x7F; reg++) g_HvCmosBytes[reg] = HvSeedByte(1, reg);
    HvOutb(0x70, 0x2E);
    realSumLo = (UCHAR)HvInb(0x71);
    HvOutb(0x70, 0x2F);
    realSumHi = (UCHAR)HvInb(0x71);
    sum = 0;
    for (reg = 0x10; reg <= 0x2D; reg++) {
        HvOutb(0x70, (UCHAR)reg);
        sum += (ULONG)HvInb(0x71);
    }
    if ((UCHAR)(sum & 0xFFu) == realSumLo && (UCHAR)((sum >> 8) & 0xFFu) == realSumHi) {
        sum = 0;
        for (reg = 0x10; reg <= 0x2D; reg++) sum += g_HvCmosBytes[reg];
        g_HvCmosBytes[0x2E] = (UCHAR)(sum & 0xFFu);
        g_HvCmosBytes[0x2F] = (UCHAR)((sum >> 8) & 0xFFu);
    }
    g_HvCmosValid = 1;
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

/* CR-access handler: CPU_BASED_CR_ACCESS exits every CR access, so the
 * guest never observes the real CR4 (VMXE forced on, read shadow VMXE-off)
 * or the host CR0/CR3. */
static VOID HvHandleCrAccess(PHV_REGS Regs) {
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG cr = (ULONG)(qual & 0xFu);
    ULONG reg = (ULONG)((qual >> 8) & 0xFu);
    ULONG type = (ULONG)((qual >> 12) & 0x7u); /* 0 MOV-to, 1 MOV-from, 2 CLTS */
    ULONG dir = (ULONG)((qual >> 4) & 1u);
    if (type == 2u) { /* CLTS: clear TS in the guest CR0 shadow only */
        ULONG64 v = HvVmRead(VMCS_GUEST_CR0) & ~0x8ULL;
        HvVmWrite(VMCS_GUEST_CR0, v);
        HvVmWrite(VMCS_CR0_READ_SHADOW, v);
        return;
    }
    if (dir == 1u) { /* MOV reg -> CR: execute in root, shadow guest view */
        ULONG64 val = *HvRegPtr(Regs, reg);
        if (cr == 4u) {
            ULONG64 actual = (val & ~(1ULL << 13)) | (HvReadCr4() & (1ULL << 13));
            HvWriteCr4(actual);
            HvVmWrite(VMCS_GUEST_CR4, actual);
            HvVmWrite(VMCS_CR4_READ_SHADOW, val & ~(1ULL << 13));
        } else if (cr == 0u) {
            HvWriteCr0(val);
            HvVmWrite(VMCS_GUEST_CR0, val);
            HvVmWrite(VMCS_CR0_READ_SHADOW, val);
        } else if (cr == 3u) {
            HvWriteCr3(val);
            HvVmWrite(VMCS_GUEST_CR3, val);
        } else if (cr == 8u) {
            HvWriteCr8(val);
            HvVmWrite(VMCS_GUEST_CR8, val);
        }
    } else { /* MOV CR -> reg: answer from the shadow/guest view */
        if (cr == 4u) *HvRegPtr(Regs, reg) = HvVmRead(VMCS_CR4_READ_SHADOW);
        else if (cr == 0u) *HvRegPtr(Regs, reg) = HvVmRead(VMCS_CR0_READ_SHADOW);
        else if (cr == 3u) *HvRegPtr(Regs, reg) = HvVmRead(VMCS_GUEST_CR3);
        else if (cr == 8u) *HvRegPtr(Regs, reg) = HvVmRead(VMCS_GUEST_CR8);
    }
}

/* DR handler (MOV-DR exiting): qual bits 2:0 = DR number, bit 4 = read
 * (1) vs write (0), bits 11:8 = GPR. VMCS guest DR fields hold the value. */
static VOID HvHandleDr(PHV_REGS Regs) {
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG dr = (ULONG)(qual & 7u);
    ULONG isRead = (ULONG)((qual >> 4) & 1u);
    ULONG gpr = (ULONG)((qual >> 8) & 15u);
    ULONG field;
    switch (dr) {
    case 0: field = VMCS_GUEST_DR0; break;
    case 1: field = VMCS_GUEST_DR1; break;
    case 2: field = VMCS_GUEST_DR2; break;
    case 3: field = VMCS_GUEST_DR3; break;
    case 6: field = VMCS_GUEST_DR6; break;
    case 7: field = VMCS_GUEST_DR7; break;
    default: return; /* DR4/DR5 unusable: 0 */
    }
    if (isRead) *HvRegPtr(Regs, gpr) = HvVmRead(field);
    else HvVmWrite(field, *HvRegPtr(Regs, gpr));
}

/* MSR bitmap handler: FEATURE_CONTROL and the VMX MSRs (0x480-0x48B) exit.
 * Reads answer VMX-off/zero; writes are swallowed (real stays locked). */
static VOID HvHandleMsr(PHV_REGS Regs, int isWrite) {
    ULONG msr = (ULONG)Regs->Rcx;
    if (isWrite) {
        if (msr == MSR_IA32_FEATURE_CONTROL || (msr >= 0x480u && msr <= 0x48Bu) || msr == 0x1A0u || msr == 0x19Cu) return;
        __asm__ volatile("wrmsr" : : "c"(msr), "a"((ULONG)Regs->Rax), "d"((ULONG)(Regs->Rdx >> 32)));
        return;
    }
    {
        ULONG64 v = HvReadMsr(msr);
        if (msr == MSR_IA32_FEATURE_CONTROL) v &= ~0x4ULL; /* VMX enable off */
        else if (msr >= 0x480u && msr <= 0x48Bu) v = 0;
        else if (msr == 0x10Au) v = 0; /* ARCH_CAPABILITIES: hide RDCL_NO / IA32_XSS hints */
        else if (msr == 0x1A0u) v = 0; /* IA32_XSS: hide XSAVE state-component presence */
        else if (msr == 0x19Cu) v = 0; /* IA32_MTRRCAP: hide MTRR count */
        else if (msr == 0x800u) v = (v & 0x00FFFFFFULL) | ((ULONG64)HvSpoofApicId(HvLapicId()) << 24);
        Regs->Rax = v & 0xFFFFFFFFULL;
        Regs->Rdx = (v >> 32) & 0xFFFFFFFFULL;
    }
}

static VOID HvSetMsrBit(PUCHAR Msr, ULONG MsrNum, int Read) {
    ULONG idx = MsrNum & 0x7FFu;
    PUCHAR page = Msr + ((MsrNum & 0xC0000000u) ? 0x2000u : 0) + (Read ? 0 : 0x1000u);
    page[idx >> 3] |= (UCHAR)(1u << (idx & 7u));
}

/* ---- RTC (0x70/0x71) ----
 *
 * The guest latches an index through 0x70 (bit 7 disables NMI) and reads the
 * byte through 0x71. Identity bands 0x30-0x3D and 0x62-0x7F answer from the
 * seed-derived image; every other register passes through to real CMOS RAM
 * (index forwarded, byte read back) so the clock and equipment bytes stay
 * genuine. Writes to 0x71 are swallowed: the image is immutable once built,
 * and the real CMOS keeps its own values. */
static ULONG HvRtcRead(ULONG Index) {
    ULONG idx = Index & 0x7Fu;
    if (g_HvCmosValid) return g_HvCmosBytes[idx];
    /* No SPST plan: pass-through to real CMOS RAM. */
    HvOutb(0x70, (UCHAR)(Index & 0x7Fu));
    return HvInb(0x71);
}

static VOID HvHandleRtc(PHV_REGS Regs, int isIn, ULONG lapic) {
    ULONG port = (ULONG)(HvVmRead(VMCS_EXIT_QUAL) >> 16) & 0xFFFFu;
    ULONG val = (ULONG)Regs->Rax;
    if (port == 0x70u) {
        if (isIn) {
            HvSetGuestRax(Regs, 1, g_HvRtcIndex[lapic & 0xFFu] & 0x7Fu);
        } else {
            g_HvRtcIndex[lapic & 0xFFu] = val & 0xFFu; /* bit 7 = NMI mask */
        }
        return;
    }
    /* 0x71: data register. */
    if (isIn) {
        HvSetGuestRax(Regs, 1, HvRtcRead(g_HvRtcIndex[lapic & 0xFFu]));
    }
    /* writes swallowed */
}

/* ---- legacy ATA (0x1F0-0x1F7 + 0x3F6) ----
 *
 * A minimal PIO device model for the primary channel. IDENTIFY (0xEC) serves
 * the planned SATA entry's image; READ SECTORS / READ MULTIPLE (0x20/0xC4)
 * serve seed-derived per-LBA data; WRITE SECTORS (0x30) and everything else
 * (NVMe-era commands, PACKET) leave the model idle so the data ports read
 * 0xFFFF — the "no device" answer an NVMe-only system would give anyway.
 * Status: 0x50 idle/ready, 0x58 with DRQ while data is pending. */
/* The secondary channel is deviceless: READY, never DRQ — the "no device
 * on this channel" answer, matching an NVMe-only system. */
static ULONG HvAtaStatus(ULONG ch, int secondary) {
    ULONG Cmd = g_HvAtaCmd[ch];
    if (secondary) return HV_ATA_STATUS_READY;
    if (Cmd == HV_ATA_CMD_IDENTIFY) return HV_ATA_STATUS_DATA;
    if (Cmd == HV_ATA_CMD_READ || Cmd == HV_ATA_CMD_READMULT) {
        /* DRQ while sectors remain; READY once the count is drained. */
        if (g_HvAtaRemaining[ch] > 0) return HV_ATA_STATUS_DATA;
        return HV_ATA_STATUS_READY;
    }
    return HV_ATA_STATUS_READY;
}

/* Seed-derived sector payload: one splitmix64 stream per (seed, LBA), the
 * same mixer the CMOS bands use, so sector content is deterministic and
 * per-LBA distinct without storing 512 bytes per sector. */
static USHORT HvAtaSectorWord(ULONG64 Seed, ULONG Lba, ULONG Off) {
    ULONG64 z = HvMix(Seed ^ ((ULONG64)Lba << 20) ^ ((ULONG64)Off << 1));
    return (USHORT)(z & 0xFFFFu);
}

static ULONG HvAtaReadData(ULONG ch, int secondary) {
    ULONG cmd = g_HvAtaCmd[ch];
    ULONG off = g_HvAtaOff[ch];
    if (secondary) return 0xFFFFu; /* deviceless: no IDENTIFY, no data */
    if (cmd == HV_ATA_CMD_IDENTIFY) {
        if (!g_HvAtaIdValid) return 0xFFFFu;
        if (off >= 512u) return 0xFFFFu;
        return g_HvAtaWords[off >> 1];
    }
    if (cmd == HV_ATA_CMD_READ || cmd == HV_ATA_CMD_READMULT) {
        ULONG lba = g_HvAtaCurLba[ch];
        /* NVMe-only channel (no IDENTIFY device): the drive answers nothing,
         * just like the IDENTIFY path — 0xFF, not seed data. */
        if (!g_HvAtaIdValid) return 0xFFFFu;
        if (g_HvAtaCapacity && lba >= g_HvAtaCapacity) return 0xFFFFu;
        if (off >= 512u) return 0xFFFFu;
        return HvAtaSectorWord(g_HvSeed, lba, off);
    }
    return 0xFFFFu;
}

/* Channel-relative ATA handler: off 0-7 = data..status, alt = alternate
 * status/control. Primary uses ports 0x1F0-0x1F7/0x3F6, secondary
 * 0x170-0x177/0x376 with its own latch set (index +256) and deviceless
 * answers. */
static VOID HvHandleAta(PHV_REGS Regs, int isIn, int size, ULONG port,
                        ULONG lapic, int secondary) {
    ULONG val = (ULONG)Regs->Rax;
    ULONG ch = (lapic & 0xFFu) + (secondary ? 256u : 0u);
    ULONG *cmd = &g_HvAtaCmd[ch];
    ULONG off = port - (secondary ? 0x170u : 0x1F0u);

    if (port == (secondary ? 0x376u : 0x3F6u)) {
        /* Alternate status / control: reads mirror the status register;
         * writes (nIEN, software reset) are absorbed. */
        if (isIn) HvSetGuestRax(Regs, size, HvAtaStatus(ch, secondary));
        return;
    }
    if (off == 0) {
        /* Data register: word accesses only in practice; byte reads return
         * the low half of the current word. */
        ULONG w = HvAtaReadData(ch, secondary);
        if (isIn) {
            ULONG v = (size == 1) ? (w & 0xFFu) : w;
            HvSetGuestRax(Regs, size, v);
        }
        /* Data writes (WRITE SECTORS payload) are swallowed. */
        g_HvAtaOff[ch] += (ULONG)size;
        if (g_HvAtaOff[ch] >= 512u) {
            g_HvAtaOff[ch] -= 512u;
            if (isIn && (*cmd == HV_ATA_CMD_READ || *cmd == HV_ATA_CMD_READMULT) && !secondary) {
                /* Sector drained: advance to the next LBA in the count. */
                if (g_HvAtaRemaining[ch] > 0) g_HvAtaRemaining[ch]--;
                if (g_HvAtaRemaining[ch] > 0) g_HvAtaCurLba[ch]++;
            }
        }
        return;
    }
    if (off == 1) {
        if (isIn) HvSetGuestRax(Regs, size, HV_ATA_ERR_NONE);
        else g_HvAtaFeat[ch] = val & 0xFFu;
        return;
    }
    if (off == 2) {
        if (isIn) HvSetGuestRax(Regs, size, g_HvAtaCount[ch] & 0xFFu);
        else g_HvAtaCount[ch] = val & 0xFFu;
        return;
    }
    if (off >= 3 && off <= 5) {
        ULONG shift = (off - 3) * 8;
        if (isIn) {
            HvSetGuestRax(Regs, size, (g_HvAtaLba[ch] >> shift) & 0xFFu);
        } else {
            ULONG lba = g_HvAtaLba[ch];
            ULONG mask = 0xFFu << shift;
            lba = (lba & ~mask) | ((val << shift) & mask);
            g_HvAtaLba[ch] = lba;
        }
        return;
    }
    if (off == 6) {
        if (isIn) {
            HvSetGuestRax(Regs, size, g_HvAtaHead[ch] & 0xFFu);
        } else {
            g_HvAtaHead[ch] = val & 0xFFu;
        }
        return;
    }
    /* off 7: status (read) / command (write). */
    if (isIn) {
        HvSetGuestRax(Regs, size, HvAtaStatus(ch, secondary));
        return;
    }
    *cmd = val & 0xFFu;
    g_HvAtaOff[ch] = 0; /* any command restarts the buffer */
    if (*cmd == HV_ATA_CMD_READ || *cmd == HV_ATA_CMD_READMULT) {
        /* LBA comes from the drive/head register's low nibble + off 3-5;
         * re-assemble with the head's LBA bit 24 already in g_HvAtaLba. */
        ULONG lba = g_HvAtaLba[ch];
        lba = (lba & 0x0FFFFFFFu) | ((g_HvAtaHead[ch] & 0x0Fu) << 24);
        g_HvAtaLba[ch] = lba;
        g_HvAtaCurLba[ch] = lba;
        g_HvAtaRemaining[ch] = (g_HvAtaCount[ch] == 0) ? 256u : g_HvAtaCount[ch];
    }
}

/* ---- unified I/O dispatch (single-access + string element) ----
 *
 * Returns 1 when the port was handled by the shim (config latch, RTC, ATA),
 * 0 when the caller should fall back to real hardware. String I/O elements
 * route through the same function so INS/OUTS to a trapped port see exactly
 * what a single IN/OUT would. */
static int HvIoDispatch(PHV_REGS Regs, int isIn, ULONG size, ULONG port, ULONG lapic) {
    ULONG latch = g_HvConfigAddr[lapic & 0xFFu];

    if (size != 1u && size != 2u && size != 4u) return 0;

    if (port == 0x70u || port == 0x71u) {
        HvHandleRtc(Regs, isIn, lapic);
        return 1;
    }
    if (port >= 0x1F0u && port <= 0x1F7u) {
        HvHandleAta(Regs, isIn, size, port, lapic, 0);
        return 1;
    }
    if (port >= 0x170u && port <= 0x177u) {
        HvHandleAta(Regs, isIn, size, port, lapic, 1);
        return 1;
    }
    if (port == 0x3F6u) {
        HvHandleAta(Regs, isIn, size, port, lapic, 0);
        return 1;
    }
    if (port == 0x376u) {
        HvHandleAta(Regs, isIn, size, port, lapic, 1);
        return 1;
    }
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
        return 1;
    }
    if (port >= 0xCFCu && port <= 0xCFFu) {
        ULONG bus = (latch >> 16) & 0xFFu;
        ULONG dev = (latch >> 11) & 0x1Fu;
        ULONG fn = (latch >> 8) & 0x7u;
        ULONG reg = latch & 0xFCu;
        ULONG lane = port & 3u;
        if (!(latch & 0x80000000u)) {
            if (isIn) HvSetGuestRax(Regs, size, 0xFFFFFFFFu);
            return 1;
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
            return 1;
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
        return 1;
    }
    /* Deviceless legacy devices: reads answer 0xFF, writes swallowed. */
    if ((port >= 0x3F2u && port <= 0x3FFu) || (port >= 0x378u && port <= 0x37Au) ||
        (port >= 0x278u && port <= 0x27Au) || (port >= 0x3BCu && port <= 0x3BEu) ||
        (port >= 0x2F8u && port <= 0x2FFu) || port <= 0x1Fu ||
        (port >= 0xC0u && port <= 0xDEu) || port == 0x81u || port == 0x82u ||
        port == 0x87u || port == 0xFEu) {
        if (isIn) HvSetGuestRax(Regs, size, 0xFFFFFFFFu);
        return 1;
    }
    return 0;
}

/* ---- string I/O (INSB/INSW/INSD, OUTS*) ----
 *
 * A trapped string instruction is emulated element by element: the loop runs
 * in the exit handler with the guest's architectural state (ES:DI / DS:SI
 * bases, DF from RFLAGS bit 10, element count = ECX when the qual's REP bit
 * (bit 5) is set, else 1) driving each access through HvIoDispatch. INS and
 * OUTS touch no flags and no accumulator (SDM "Flags Affected: None"); only
 * DI/SI (and ECX when REP) are updated. The handler runs on the shim stack
 * with the host CR3, so guest memory is reached through a pre-mapped bounce
 * buffer + MmCopyVirtualMemory (a raw dereference of a guest VA under the
 * host page tables would fault); an element that cannot be copied aborts the
 * loop with the partial transfer already applied (documented residual — the
 * guest's own retry sees a consistent state). ECX=0 transfers nothing
 * (architectural). */

static ULONG64 HvStringBase(ULONG Which) {
    /* Which: 0 = ES (INS dest), 1 = DS (OUTS src). */
    return HvVmRead(Which == 0 ? VMCS_GUEST_ES_BASE : VMCS_GUEST_DS_BASE);
}

/* Copy Len bytes between a guest VA and the bounce buffer. Returns 1 on
 * success. PreviousMode = KernelMode so a kernel caller's VA works too. */
static int HvStringCopy(ULONG64 GuestVa, VOID *Bounce, ULONG Len, int ToGuest) {
    ULONG64 written = 0;
    NTSTATUS S;
    if (ToGuest) {
        S = MmCopyVirtualMemory(0, (ULONG64)Bounce, 0, GuestVa, Len, KernelMode, &written);
    } else {
        S = MmCopyVirtualMemory(0, GuestVa, 0, (ULONG64)Bounce, Len, KernelMode, &written);
    }
    return (S == STATUS_SUCCESS && written == (ULONG64)Len) ? 1 : 0;
}

static VOID HvHandleStringIo(PHV_REGS Regs) {
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG sizeCode = (ULONG)(qual & 0x7u);
    ULONG size = sizeCode + 1u;
    /* I/O exit qual (SDM; KVM handle_io and FreeBSD vmx.c agree):
     * bits 2:0 access size, bit 3 direction (1 = IN), bit 4 string,
     * bit 5 REP prefix, bits 31:16 port. */
    int isIn = (int)((qual >> 3) & 1u);
    int rep = (int)((qual >> 5) & 1u);
    ULONG port = (ULONG)((qual >> 16) & 0xFFFFu);
    ULONG lapic = HvLapicId();
    ULONG64 flags = HvVmRead(VMCS_GUEST_RFLAGS);
    int df = (int)((flags >> 10) & 1u);
    ULONG count;
    ULONG64 savedRax = Regs->Rax;
    ULONG64 base;
    ULONG64 idx;
    ULONG i;
    ULONG j;

    if (size != 1u && size != 2u && size != 4u) return;

    /* REP (qual bit 5) uses ECX as the element count; a plain INS/OUTS
     * executes exactly one element (FreeBSD inout_str_count). */
    count = rep ? (ULONG)Regs->Rcx : 1u;
    if (count == 0) return;

    /* 64-bit guests address through the full RDI/RSI (ES/DS base 0);
     * 32-bit guests leave the high halves zero, so the full value is
     * right in both modes. Segment overrides are not decoded (ES:DI /
     * DS:SI assumed — what the Windows HAL emits). */
    base = (isIn ? HvStringBase(0) : HvStringBase(1)) & 0xFFFFFFFFFULL;
    idx = isIn ? Regs->Rdi : Regs->Rsi;

    ULONG remaining = count;
    for (i = 0; i < count; i++) {
        ULONG64 addr = base + idx;
        ULONG64 val;
        if (isIn) {
            /* INS m8/m16/m32, DX: port value into the element. The dispatch
             * and raw paths carry it through Rax; the guest's own Rax is
             * restored after the loop (INS does not touch the accumulator). */
            if (!HvIoDispatch(Regs, isIn, size, port, lapic)) {
                ULONG v = (size == 1) ? HvInb((USHORT)port)
                       : (size == 2) ? (ULONG)HvInw((USHORT)port)
                                     : HvInl((USHORT)port);
                Regs->Rax = v;
            }
            val = Regs->Rax;
            for (j = 0; j < size; j++) {
                g_HvStringBounce[j] = (UCHAR)(val >> (8 * j)); /* little-endian */
            }
            if (!HvStringCopy(addr, g_HvStringBounce, size, 1)) { remaining = count - i; break; } /* fault: abort, keep remaining */
        } else {
            /* OUTS m8/m16/m32, DX: source is DS:SI memory. The dispatch
             * paths read the element through Rax, so stage it there; the
             * guest's own Rax is restored after the loop (OUTS does not
             * touch the accumulator). */
            if (!HvStringCopy(addr, g_HvStringBounce, size, 0)) { remaining = count - i; break; } /* fault: abort, keep remaining */
            val = (size == 1) ? g_HvStringBounce[0]
               : (size == 2) ? (ULONG)(USHORT)((g_HvStringBounce[0]) | ((ULONG)g_HvStringBounce[1] << 8))
               : (ULONG)(ULONG)((g_HvStringBounce[0]) | ((ULONG)g_HvStringBounce[1] << 8) |
                                ((ULONG)g_HvStringBounce[2] << 16) | ((ULONG)g_HvStringBounce[3] << 24));
            Regs->Rax = val;
            if (!HvIoDispatch(Regs, isIn, size, port, lapic)) {
                if (size == 1) HvOutb((USHORT)port, (UCHAR)val);
                else if (size == 2) HvOutw((USHORT)port, (USHORT)val);
                else HvOutl((USHORT)port, (ULONG)val);
            }
        }
        idx = df ? (idx - size) : (idx + size);
    }

    if (isIn) {
        Regs->Rdi = idx;
    } else {
        Regs->Rsi = idx;
    }
    Regs->Rax = savedRax; /* INS/OUTS affect no registers but DI/SI (and ECX when REP) */
    /* DF preserved: INS/OUTS affect no flags (SDM "Flags Affected: None").
     * ECX: REP counts down to 0; a plain INS/OUTS leaves ECX untouched. */
    if (rep) {
        /* 0 only when the whole REP drained; on a mid-rep fault the
         * untransferred elements stay in ECX so the guest retries. */
        Regs->Rcx = remaining;
    }
}

static VOID HvHandleIo(PHV_REGS Regs) {
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG sizeCode = (ULONG)(qual & 0x7u);
    ULONG size = sizeCode + 1u;
    /* I/O exit qual (SDM; KVM handle_io and FreeBSD vmx.c agree):
     * bits 2:0 size, bit 3 direction (1 = IN), bit 4 string, bit 5 REP,
     * bits 31:16 port. */
    int isIn = (int)((qual >> 3) & 1u);
    int isString = (int)((qual >> 4) & 1u);
    ULONG port = (ULONG)((qual >> 16) & 0xFFFFu);
    ULONG lapic = HvLapicId();

    if (isString) {
        HvHandleStringIo(Regs);
        return;
    }
    if (size != 1u && size != 2u && size != 4u) return;
    (VOID)HvIoDispatch(Regs, isIn, size, port, lapic);
}

static ULONG HvGuestRegField(ULONG Idx) {
    /* ModRM order: RAX RCX RDX RBX RSP RBP RSI RDI R8..R15 */
    static const ULONG F[8] = { VMCS_GUEST_RAX, VMCS_GUEST_RCX, VMCS_GUEST_RDX,
        VMCS_GUEST_RBX, VMCS_GUEST_RSP, VMCS_GUEST_RBP, VMCS_GUEST_RSI, VMCS_GUEST_RDI };
    return Idx < 8 ? F[Idx] : VMCS_GUEST_R8 + 2u * (Idx - 8);
}

/* Per-CPU EPT degrade: drop EPT on this VMCS only; the guest re-executes
 * natively (handler must not advance RIP for the degraded instruction). */
static VOID HvEptDegrade(VOID) {
    ULONG64 v = HvVmRead(VMCS_PROC_BASED) & ~(ULONG64)CPU_BASED_ENABLE_EPT;
    HvVmWrite(VMCS_PROC_BASED, v);
    v = HvVmRead(VMCS_SECONDARY_CTLS) & ~(ULONG64)SECONDARY_EPT_VIOLATION;
    HvVmWrite(VMCS_SECONDARY_CTLS, v);
    HvAtomicInc((LONG *)&g_HvEptDegrades);
    g_SpoofHvState.EptDegrades = g_HvEptDegrades;
}

/* Emulate one EPT-violating MOV (8B/89/8A/88) against the real MMIO window.
 * Returns 1 when consumed (handler advances RIP by VM_EXIT_INSTRUCTION_LEN),
 * 0 when degraded (handler must leave RIP alone). */
static int HvHandleEptViolation(VOID) {
    ULONG64 gpa = HvVmRead(VMCS_GUEST_GPA);
    ULONG64 qual = HvVmRead(VMCS_EXIT_QUAL);
    ULONG64 rip = HvVmRead(VMCS_GUEST_RIP);
    UCHAR *B = g_HvStringBounce;
    ULONG w, p = 0, rexW = 0, rexR = 0, rexX = 0, rexB = 0, op, modrm, mod, reg, rm;
    ULONG size, isStore, idx, isLea, isZx, isSx, srcSize, aluOp = 0, immSize = 0;
    ULONG xmmOp = 0, xmmSize = 0, farPtr = 0, has66 = 0, hasF2 = 0, hasF3 = 0;
    ULONG xmmArith = 0, xmmVec = 0, vexVvvv = 0, isGather = 0, isScatter = 0, evexMask = 0;
    LONG imm = 0; ULONG64 imm64 = 0;
    ULONG64 ea = 0, base = 0, index = 0, disp64 = 0;
    int ripRel = 0;
    PHV_EPT_WINDOW Win = 0;
    for (w = 0; w < g_HvEptWindowCount; w++) {
        if (gpa >= g_HvEptWindows[w].Base && gpa < g_HvEptWindows[w].Base + g_HvEptWindows[w].Len) {
            Win = &g_HvEptWindows[w]; break;
        }
    }
    if (!Win || !Win->Va) { HvEptDegrade(); return 0; }
    if (!HvStringCopy(rip, B, 15, 0)) { HvEptDegrade(); return 0; }
    /* EVEX (AVX-512): 0x62 -- only 0F-map, unmasked (aaa==0) memory forms. */
    if (B[0] == 0x62) {
        ULONG pp, ll;
        if (p + 5 > 14) { HvEptDegrade(); return 0; }
        if ((B[1] & 7) != 1) { HvEptDegrade(); return 0; } /* 0F map only */
        pp = B[2] & 3; ll = (B[3] >> 5) & 3;
        evexMask = B[3] & 7; /* aaa: K-mask (0 = unmasked) */
        vexVvvv = ((B[2] >> 3) & 15) ^ 15;
        rexR = ((B[1] >> 4) & 1) ? 0 : 1;
        op = B[4]; p = 5;
        xmmVec = (ll == 1 || ll == 2) ? 1 : 0; /* 256/512-bit: ZMM fields */
        has66 = (pp == 1); hasF3 = (pp == 2); hasF2 = (pp == 3);
        if (ll == 2) xmmSize = 64; else if (ll == 1) xmmSize = 32; else xmmSize = 16;
        if (op == 0x28 || op == 0x29 || op == 0x6F || op == 0x7F ||
            op == 0x10 || op == 0x11) {
            xmmOp = (op == 0x29 || op == 0x7F || op == 0x11) ? 2 : 1;
            if (op == 0x10 || op == 0x11) {
                if (hasF3) xmmSize = 4; else if (hasF2) xmmSize = 8;
            }
        } else if (op == 0x90 || op == 0x91 || op == 0x92 || op == 0x93) {
            isGather = 1; xmmOp = 3;
        } else if (op == 0x94 || op == 0x95 || op == 0x96 || op == 0x97) {
            isScatter = 1; xmmOp = 5;
        } else if (op == 0xFC || op == 0xFD || op == 0xFE || op == 0xD4 || op == 0xD5 ||
                  op == 0xF8 || op == 0xF9 || op == 0xFA || op == 0xFB || op == 0xDB ||
                  op == 0xDF || op == 0xEB || op == 0xEF) {
            xmmOp = 3;
            if (op == 0xFC) xmmArith = 1; else if (op == 0xFD) xmmArith = 2;
            else if (op == 0xFE) xmmArith = 4; else if (op == 0xD4) xmmArith = 8;
            else if (op == 0xD5) xmmArith = 9; else if (op == 0xF8) xmmArith = 11;
            else if (op == 0xF9) xmmArith = 12; else if (op == 0xFA) xmmArith = 14;
            else if (op == 0xFB) xmmArith = 16; else if (op == 0xDB) xmmArith = 20;
            else if (op == 0xDF) xmmArith = 21; else if (op == 0xEB) xmmArith = 22;
            else xmmArith = 23;
        } else { HvEptDegrade(); return 0; }
        goto have_modrm;
    }
    /* VEX: C5 (2-byte) / C4 (3-byte) -- only MMCONFIG memory forms decoded. */
    if (B[0] == 0xC5 || B[0] == 0xC4) {
        ULONG vpp, vexL;
        if (B[0] == 0xC5) {
            if (p + 3 > 14) { HvEptDegrade(); return 0; }
            vpp = B[1] & 3; vexL = (B[1] >> 2) & 1;
            vexVvvv = ((B[1] >> 4) & 7) ^ 7; /* vvvv inverted */
            rexR = ((B[1] >> 7) & 1) ? 0 : 1; /* R is inverted */
            op = B[2]; p = 3;
        } else {
            if (p + 4 > 14) { HvEptDegrade(); return 0; }
            vpp = B[2] & 3; vexL = (B[2] >> 2) & 1;
            vexVvvv = ((B[2] >> 4) & 7) ^ 7; /* vvvv inverted */
            rexR = ((B[1] >> 7) & 1) ? 0 : 1; /* R inverted; X/B ignored */
            op = B[3]; p = 4;
        }
        xmmVec = vexL; /* 256-bit: ZMM fields */
        has66 = (vpp == 1); hasF3 = (vpp == 2); hasF2 = (vpp == 3);
        has66 = (vpp == 1); hasF3 = (vpp == 2); hasF2 = (vpp == 3);
        if (op == 0x6F) { xmmOp = 1; xmmSize = vexL ? 32 : 16; } /* VMOVDQA/VMOVDQU load */
        else if (op == 0x7F) { xmmOp = 2; xmmSize = vexL ? 32 : 16; }
        else if (op == 0x28) { xmmOp = 1; xmmSize = vexL ? 32 : 16; }
        else if (op == 0x29) { xmmOp = 2; xmmSize = vexL ? 32 : 16; }
        else if (op == 0x90 || op == 0x91 || op == 0x92 || op == 0x93) { isGather = 1; xmmOp = 3; xmmSize = vexL ? 32 : 16; }
        else if (op == 0x94 || op == 0x95 || op == 0x96 || op == 0x97) { isScatter = 1; xmmOp = 5; xmmSize = vexL ? 32 : 16; }
        else if (op == 0x6E && has66 && vexL) { xmmOp = 4; xmmSize = 32; } /* VPBROADCASTB */
        else if (op == 0x18 && has66 && vexL) { xmmOp = 4; xmmSize = 32; } /* VBROADCASTSS dword */
        else if (op == 0xFC || op == 0xFD || op == 0xFE || op == 0xD4 || op == 0xD5 ||
                 op == 0xF8 || op == 0xF9 || op == 0xFA || op == 0xFB || op == 0xDB ||
                 op == 0xDF || op == 0xEB || op == 0xEF) {
            xmmOp = 3; xmmSize = vexL ? 32 : 16;
            if (op == 0xFC) xmmArith = 1; else if (op == 0xFD) xmmArith = 2;
            else if (op == 0xFE) xmmArith = 4; else if (op == 0xD4) xmmArith = 8;
            else if (op == 0xD5) xmmArith = 9; else if (op == 0xF8) xmmArith = 11;
            else if (op == 0xF9) xmmArith = 12; else if (op == 0xFA) xmmArith = 14;
            else if (op == 0xFB) xmmArith = 16; else if (op == 0xDB) xmmArith = 20;
            else if (op == 0xDF) xmmArith = 21; else if (op == 0xEB) xmmArith = 22;
            else xmmArith = 23; /* EF PXOR */
        } else if (op == 0x10) {
            if (hasF3) { xmmOp = 1; xmmSize = 4; } /* VMOVSS */
            else if (hasF2) { xmmOp = 1; xmmSize = 8; } /* VMOVSD */
            else { xmmOp = 1; xmmSize = vexL ? 32 : 16; } /* VMOVUPS */
        } else if (op == 0x11) {
            if (hasF3) { xmmOp = 2; xmmSize = 4; }
            else if (hasF2) { xmmOp = 2; xmmSize = 8; }
            else { xmmOp = 2; xmmSize = vexL ? 32 : 16; }
        } else if (op == 0x6E) {
            if (hasF2) { xmmOp = 1; xmmSize = 8; } /* VMOVQ */
            else { xmmOp = 1; xmmSize = 4; } /* VMOVD */
        } else if (op == 0x7E) {
            if (hasF2) { xmmOp = 2; xmmSize = 8; }
            else { xmmOp = 2; xmmSize = 4; }
        } else { HvEptDegrade(); return 0; }
        goto have_modrm;
    }
    /* Prefixes, then REX (only the last REX before the opcode counts). */
    for (;; p++) {
        UCHAR c = B[p];
        if (c >= 0x40 && c <= 0x4F) { rexW = (c >> 3) & 1; rexR = (c >> 2) & 1; rexX = (c >> 1) & 1; rexB = c & 1; }
        else if (c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 ||
                 c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65) {
            if (c == 0x66) { rexW = 2; has66 = 1; } /* 0x66 operand-size override marker */
            else if (c == 0xF2) hasF2 = 1;
            else if (c == 0xF3) hasF3 = 1;
        } else break;
        if (p > 14) { HvEptDegrade(); return 0; }
    }
    op = B[p++];
    /* String primitives: F3 A4/A5 MOVS, F3 A6/A7 CMPS, F3 AA/AB STOS,
     * F3 AC/AD LODS, F3 AE/AF SCAS. */
    if (p >= 2 && (B[p-2] == 0xF3 || B[p-2] == 0xF2) && ((op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF))) {
        ULONG sz = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u;
        ULONG64 srcEa, dstEa; int isRep = (B[p-2] == 0xF3);
        if (op == 0xA4 || op == 0xA5) {
            srcEa = HvStringBase(1) + HvVmRead(VMCS_GUEST_RSI);
            dstEa = HvStringBase(0) + HvVmRead(VMCS_GUEST_RDI);
            if (gpa != dstEa && gpa != srcEa) { HvEptDegrade(); return 0; }
            if (!HvStringCopy(srcEa, B, sz, 0)) { HvEptDegrade(); return 0; }
            if (!HvStringCopy(dstEa, B, sz, 1)) { HvEptDegrade(); return 0; }
            ULONG64 fl = HvVmRead(VMCS_GUEST_RFLAGS);
            if ((fl >> 10) & 1) { HvVmWrite(VMCS_GUEST_RSI, HvVmRead(VMCS_GUEST_RSI) - sz); HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) - sz); }
            else { HvVmWrite(VMCS_GUEST_RSI, HvVmRead(VMCS_GUEST_RSI) + sz); HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) + sz); }
            if (isRep && HvVmRead(VMCS_GUEST_RCX)) HvVmWrite(VMCS_GUEST_RCX, HvVmRead(VMCS_GUEST_RCX) - 1);
            return 1;
        }
        if (op == 0xA6 || op == 0xA7) { /* CMPS: compare [RSI] vs [RDI] */
            srcEa = HvStringBase(1) + HvVmRead(VMCS_GUEST_RSI);
            dstEa = HvStringBase(0) + HvVmRead(VMCS_GUEST_RDI);
            if (gpa != dstEa && gpa != srcEa) { HvEptDegrade(); return 0; }
            ULONG64 sv = 0, dv = 0; ULONG k2;
            if (!HvStringCopy(srcEa, B, sz, 0)) { HvEptDegrade(); return 0; }
            for (k2 = 0; k2 < sz; k2++) sv |= (ULONG64)B[k2] << (8 * k2);
            if (!HvStringCopy(dstEa, B, sz, 0)) { HvEptDegrade(); return 0; }
            for (k2 = 0; k2 < sz; k2++) dv |= (ULONG64)B[k2] << (8 * k2);
            ULONG64 fl = HvVmRead(VMCS_GUEST_RFLAGS) & ~0x8D5ULL; /* ZF SF PF CF OF AF */
            ULONG64 diff = sv - dv;
            if (sz == 1) { if (sv == dv) fl |= 0x40; if (sv < dv) fl |= 1; if (diff & 0x80) fl |= 0x80; }
            else if (sz == 2) { if (sv == dv) fl |= 0x40; if (sv < dv) fl |= 1; if (diff & 0x8000) fl |= 0x80; }
            else { if (sv == dv) fl |= 0x40; if (sv < dv) fl |= 1; if (diff & (1ULL << (sz * 8 - 1))) fl |= 0x80; }
            HvVmWrite(VMCS_GUEST_RFLAGS, fl);
            ULONG64 fl2 = HvVmRead(VMCS_GUEST_RFLAGS);
            if ((fl2 >> 10) & 1) { HvVmWrite(VMCS_GUEST_RSI, HvVmRead(VMCS_GUEST_RSI) - sz); HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) - sz); }
            else { HvVmWrite(VMCS_GUEST_RSI, HvVmRead(VMCS_GUEST_RSI) + sz); HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) + sz); }
            if (isRep && HvVmRead(VMCS_GUEST_RCX)) HvVmWrite(VMCS_GUEST_RCX, HvVmRead(VMCS_GUEST_RCX) - 1);
            return 1;
        }
        if (op == 0xAE || op == 0xAF) { /* SCAS: compare RAX low sz bytes vs [RDI] */
            dstEa = HvStringBase(0) + HvVmRead(VMCS_GUEST_RDI);
            if (gpa != dstEa) { HvEptDegrade(); return 0; }
            ULONG64 av = HvVmRead(VMCS_GUEST_RAX) & ((sz == 1) ? 0xFFULL : (sz == 2) ? 0xFFFFULL : 0xFFFFFFFFULL);
            ULONG64 dv = 0; ULONG k2;
            if (!HvStringCopy(dstEa, B, sz, 0)) { HvEptDegrade(); return 0; }
            for (k2 = 0; k2 < sz; k2++) dv |= (ULONG64)B[k2] << (8 * k2);
            ULONG64 fl = HvVmRead(VMCS_GUEST_RFLAGS) & ~0x8D5ULL;
            ULONG64 diff = av - dv;
            if (av == dv) fl |= 0x40;
            if (av < dv) fl |= 1;
            if (diff & (1ULL << (sz * 8 - 1))) fl |= 0x80;
            HvVmWrite(VMCS_GUEST_RFLAGS, fl);
            ULONG64 fl2 = HvVmRead(VMCS_GUEST_RFLAGS);
            if ((fl2 >> 10) & 1) HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) - sz);
            else HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) + sz);
            if (isRep && HvVmRead(VMCS_GUEST_RCX)) HvVmWrite(VMCS_GUEST_RCX, HvVmRead(VMCS_GUEST_RCX) - 1);
            return 1;
        }
        if (op == 0xAA || op == 0xAB) {
            dstEa = HvStringBase(0) + HvVmRead(VMCS_GUEST_RDI);
            if (gpa != dstEa) { HvEptDegrade(); return 0; }
            ULONG64 v = HvVmRead(VMCS_GUEST_RAX); ULONG i2;
            for (i2 = 0; i2 < sz; i2++) B[i2] = (UCHAR)(v >> (8 * i2));
            if (!HvStringCopy(dstEa, B, sz, 1)) { HvEptDegrade(); return 0; }
            ULONG64 fl = HvVmRead(VMCS_GUEST_RFLAGS);
            if ((fl >> 10) & 1) HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) - sz);
            else HvVmWrite(VMCS_GUEST_RDI, HvVmRead(VMCS_GUEST_RDI) + sz);
            if (isRep && HvVmRead(VMCS_GUEST_RCX)) HvVmWrite(VMCS_GUEST_RCX, HvVmRead(VMCS_GUEST_RCX) - 1);
            return 1;
        }
        if (op == 0xAC || op == 0xAD) {
            srcEa = HvStringBase(1) + HvVmRead(VMCS_GUEST_RSI);
            if (gpa != srcEa) { HvEptDegrade(); return 0; }
            if (!HvStringCopy(srcEa, B, sz, 0)) { HvEptDegrade(); return 0; }
            ULONG64 v = 0; ULONG i2;
            for (i2 = 0; i2 < sz; i2++) v |= (ULONG64)B[i2] << (8 * i2);
            if (sz == 1 && (v & 0x80)) v |= 0xFFFFFF00ULL;
            if (sz == 2 && (v & 0x8000)) v |= 0xFFFFFFFF0000ULL;
            HvVmWrite(VMCS_GUEST_RAX, v);
            ULONG64 fl = HvVmRead(VMCS_GUEST_RFLAGS);
            if ((fl >> 10) & 1) HvVmWrite(VMCS_GUEST_RSI, HvVmRead(VMCS_GUEST_RSI) - sz);
            else HvVmWrite(VMCS_GUEST_RSI, HvVmRead(VMCS_GUEST_RSI) + sz);
            if (isRep && HvVmRead(VMCS_GUEST_RCX)) HvVmWrite(VMCS_GUEST_RCX, HvVmRead(VMCS_GUEST_RCX) - 1);
            return 1;
        }
        HvEptDegrade(); return 0;
    }
    /* moffs: A0/A2 byte, A1/A3 dword/word/qword at absolute disp64. */
    if (op >= 0xA0 && op <= 0xA3) {
        ULONG sz = (op == 0xA0 || op == 0xA2) ? 1u : (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u;
        ULONG i2; disp64 = 0;
        for (i2 = 0; i2 < 8; i2++) disp64 |= (ULONG64)B[p + i2] << (8 * i2);
        if (disp64 != gpa) { HvEptDegrade(); return 0; }
        if (op == 0xA1 || op == 0xA3) { /* load: read MMIO into RAX */
            UCHAR *M = (UCHAR *)Win->Va + (ULONG)(gpa - Win->Base); ULONG64 v = 0;
            for (i2 = 0; i2 < sz; i2++) v |= (ULONG64)M[i2] << (8 * i2);
            HvVmWrite(VMCS_GUEST_RAX, v); return 1;
        }
        { /* store: RAX low sz bytes into MMIO */
            UCHAR *M = (UCHAR *)Win->Va + (ULONG)(gpa - Win->Base); ULONG64 v = HvVmRead(VMCS_GUEST_RAX);
            for (i2 = 0; i2 < sz; i2++) M[i2] = (UCHAR)(v >> (8 * i2)); return 1;
        }
    }
    /* Two-byte 0F: MOVZX B6/B7, MOVSX BE/BF (memory source). */
    if (op == 0x0F) {
        op = B[p++];
        if (op == 0x28 || op == 0x29 || op == 0x10 || op == 0x11 ||
            op == 0x6F || op == 0x7F || op == 0x6E || op == 0x7E) {
            /* SSE memory forms: MOVAPS/MOVUPS/MOVDQA/MOVDQU (16), MOVSS
             * (F3, 4), MOVSD (F2, 8), MOVD (4) / MOVQ (F2, 8). */
            if (op == 0x28) { xmmOp = 1; xmmSize = 16; }
            else if (op == 0x29) { xmmOp = 2; xmmSize = 16; }
            else if (op == 0x6F) { xmmOp = 1; xmmSize = 16; }
            else if (op == 0x7F) { xmmOp = 2; xmmSize = 16; }
            else if (op == 0x10 || op == 0x11) {
                if (hasF3) { xmmOp = (op == 0x10) ? 1 : 2; xmmSize = 4; }
                else if (hasF2) { xmmOp = (op == 0x10) ? 1 : 2; xmmSize = 8; }
                else { xmmOp = (op == 0x10) ? 1 : 2; xmmSize = 16; }
            } else if (op == 0x6E) {
                if (hasF2) { xmmOp = 1; xmmSize = 8; }
                else { xmmOp = 1; xmmSize = 4; }
            } else { /* 0x7E */
                if (hasF2) { xmmOp = 2; xmmSize = 8; }
                else { xmmOp = 2; xmmSize = 4; }
            }
            goto have_modrm;
        }
        if (op == 0xFC || op == 0xFD || op == 0xFE || op == 0xD4 || op == 0xD5 ||
            op == 0xF8 || op == 0xF9 || op == 0xFA || op == 0xFB || op == 0xDB ||
            op == 0xDF || op == 0xEB || op == 0xEF) {
            if (!has66) { HvEptDegrade(); return 0; }
            xmmOp = 3; xmmSize = 16;
            if (op == 0xFC) xmmArith = 1; else if (op == 0xFD) xmmArith = 2;
            else if (op == 0xFE) xmmArith = 4; else if (op == 0xD4) xmmArith = 8;
            else if (op == 0xD5) xmmArith = 9; else if (op == 0xF8) xmmArith = 11;
            else if (op == 0xF9) xmmArith = 12; else if (op == 0xFA) xmmArith = 14;
            else if (op == 0xFB) xmmArith = 16; else if (op == 0xDB) xmmArith = 20;
            else if (op == 0xDF) xmmArith = 21; else if (op == 0xEB) xmmArith = 22;
            else xmmArith = 23;
            goto have_modrm;
        }
        if (op == 0xAF) { aluOp = 17; size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; isStore = 0; goto have_modrm; }
        if (op != 0xB6 && op != 0xB7 && op != 0xBE && op != 0xBF) { HvEptDegrade(); return 0; }
        srcSize = (op == 0xB6 || op == 0xBE) ? 1u : 2u;
        isZx = (op == 0xB6 || op == 0xB7) ? 1 : 0;
        isSx = !isZx;
        size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u;
        isStore = 0;
        goto have_modrm;
    }
    if ((op <= 0x33 && ((op & 7) <= 3 || (op & 7) == 3)) && (op & 0xC0) == 0 && ((op & 7) <= 3)) {
        /* 00-03 OR, 08-0B ADC, 10-13 SBB, 18-1B AND, 20-23 SUB, 28-2B XOR, 30-33 CMP */
        aluOp = (op >> 3) & 7; /* 0 OR 1 ADC 2 SBB 3 AND 4 SUB 5 XOR 6 CMP */
        if (op & 1) isStore = 1; else isStore = 0;
        size = ((op & 1) == 0) ? 1u : (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; /* even=byte, odd=word+ */
        goto have_modrm;
    }
    if (op == 0x84 || op == 0x85) { aluOp = 8; size = (op == 0x84) ? 1u : (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; isStore = 0; goto have_modrm; }
    if (op == 0x69 || op == 0x6B) { aluOp = 19; immSize = (op == 0x69) ? ((rexW == 1) ? 4u : (rexW == 2) ? 2u : 4u) : 1u; size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; isStore = 0; goto have_modrm; }
    if (op == 0x80 || op == 0x81 || op == 0x83) { aluOp = 20; immSize = (op == 0x81) ? ((rexW == 2) ? 2u : 4u) : 1u; size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; if (op == 0x80) size = 1u; isStore = 1; goto have_modrm; }
    if (op == 0xF6) { aluOp = 21; size = 1u; isStore = 1; goto have_modrm; }
    if (op == 0xF7) { aluOp = 21; size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; isStore = 1; goto have_modrm; }
    if (op == 0xFE) { aluOp = 22; size = 1u; isStore = 1; goto have_modrm; }
    if (op == 0xFF) { aluOp = 23; size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; isStore = 1; goto have_modrm; }
    if (op == 0x8F) { aluOp = 24; size = (rexW == 1) ? 8u : (rexW == 2) ? 2u : 4u; isStore = 1; goto have_modrm; }
    if (op != 0x8B && op != 0x89 && op != 0x8A && op != 0x88 && op != 0x8D) { HvEptDegrade(); return 0; }
    if (op == 0x8D) { isLea = 1; isStore = 0; }
    have_modrm:
    if (p > 14) { HvEptDegrade(); return 0; }
    modrm = B[p++];
    mod = modrm >> 6; reg = (modrm >> 3) & 7; rm = modrm & 7;
    if (mod == 3) { HvEptDegrade(); return 0; } /* register-direct: not memory */
    if (aluOp == 0) {
        if (op == 0x8B || op == 0x8A) { isStore = 0; } else { isStore = 1; }
    }
    if (xmmOp) { size = xmmSize; }
    else if (isZx || isSx) { size = srcSize; isStore = 0; }
    else if (op == 0x8A || op == 0x88) size = 1;
    else if (rexW == 1) size = 8;
    else if (rexW == 2) size = 2;
    else size = 4;
    if (aluOp == 23 && (reg == 3 || reg == 5) && mod == 0 && rm == 6) {
        farPtr = 1; ea = rip + p; /* 6-byte far pointer lives at rip+p */
    } else if (rm == 4 && mod != 3) { /* SIB */
        UCHAR sib = B[p++];
        ULONG scale = 1UL << (sib >> 6);
        idx = ((sib >> 3) & 7) | (rexX ? 8 : 0);
        if (idx != 4) index = HvVmRead(HvGuestRegField(idx)) * scale;
        rm = sib & 7;
        if (mod == 0 && rm == 5) { /* disp32 absolute (no base) */
            LONG d = (LONG)((ULONG)B[p] | ((ULONG)B[p + 1] << 8) | ((ULONG)B[p + 2] << 16) | ((ULONG)B[p + 3] << 24));
            ea = (ULONG64)(ULONG)d; p += 4;
        } else {
            base = HvVmRead(HvGuestRegField(rm | (rexB ? 8 : 0)));
        }
    } else if (mod == 0 && rm == 5) {
        ripRel = 1;
    } else {
        base = HvVmRead(HvGuestRegField(rm | (rexB ? 8 : 0)));
    }
    if (farPtr) { /* ea already = rip + p (far pointer location) */ }
    else if (mod == 1) {
        ea = base + index + (ULONG64)(LONG)(CHAR)B[p++];
    } else if (mod == 2) {
        LONG d = (LONG)((ULONG)B[p] | ((ULONG)B[p + 1] << 8) | ((ULONG)B[p + 2] << 16) | ((ULONG)B[p + 3] << 24));
        ea = base + index + (ULONG64)d; p += 4;
    } else if (ripRel) {
        LONG d = (LONG)((ULONG)B[p] | ((ULONG)B[p + 1] << 8) | ((ULONG)B[p + 2] << 16) | ((ULONG)B[p + 3] << 24));
        ea = rip + p + 4 + (ULONG64)d; p += 4;
    } else {
        ea = base + index;
    }
    if (xmmOp) {
        if (!isGather && !isScatter && ea != gpa) { HvEptDegrade(); return 0; }
        {
            ULONG xi = reg | (rexR ? 8 : 0);
            ULONG fld = (xmmVec ? VMCS_GUEST_ZMM0 : VMCS_GUEST_XMM0) + 2u * xi;
            UCHAR *M = (UCHAR *)Win->Va + (ULONG)(gpa - Win->Base);
            ULONG k2;
            if (xmmOp == 1) { /* load: memory -> XMM/ZMM (masked chunks skipped) */
                for (k2 = 0; k2 < xmmSize; k2 += 8) {
                    ULONG64 v = 0; ULONG j;
                    if (evexMask && !((HvVmRead(VMCS_GUEST_K0 + 2u * evexMask) >> (k2 / 8)) & 1)) continue;
                    for (j = 0; j < 8; j++) v |= (ULONG64)M[k2 + j] << (8 * j);
                    HvVmWrite(fld + (k2 / 8), v);
                }
            } else if (xmmOp == 2) { /* store: XMM/ZMM -> memory (masked chunks skipped) */
                for (k2 = 0; k2 < xmmSize; k2 += 8) {
                    ULONG64 v; ULONG j;
                    if (evexMask && !((HvVmRead(VMCS_GUEST_K0 + 2u * evexMask) >> (k2 / 8)) & 1)) continue;
                    v = HvVmRead(fld + (k2 / 8));
                    for (j = 0; j < 8; j++) M[k2 + j] = (UCHAR)(v >> (8 * j));
                }
            } else if (xmmOp == 4) { /* broadcast: 1 (0x6E) or 4 (0x18) bytes */
                ULONG n = (op == 0x18) ? 4u : 1u;
                ULONG64 v = 0; ULONG j;
                for (j = 0; j < n; j++) v |= (ULONG64)M[j] << (8 * j);
                for (k2 = 0; k2 < xmmSize; k2 += 8)
                    HvVmWrite(fld + (k2 / 8),
                        (n == 1) ? (ULONG64)(UCHAR)v * 0x0101010101010101ULL : v * 0x0001000100010001ULL);
                return 1;
            } else if (isScatter) { /* VSCATTER: src vector = reg, indices = vvvv */
                ULONG scale = (op == 0x94) ? 1u : (op == 0x95) ? 2u : (op == 0x96) ? 4u : 8u;
                ULONG elem = (op == 0x94) ? 4u : (op == 0x95) ? 2u : (op == 0x96) ? 4u : 8u;
                ULONG64 base = HvVmRead(HvGuestRegField(rm | (rexB ? 8 : 0)));
                ULONG idxFld = (xmmVec ? VMCS_GUEST_ZMM0 : VMCS_GUEST_XMM0) + 2u * vexVvvv;
                ULONG cnt = xmmSize / elem;
                for (k2 = 0; k2 < cnt; k2++) {
                    ULONG64 iv = HvVmRead(idxFld + ((k2 * elem) / 8));
                    ULONG64 addr = base + (iv & ((1ULL << (elem * 8)) - 1ULL)) * scale;
                    UCHAR *S = (UCHAR *)Win->Va + (ULONG)(addr - Win->Base);
                    ULONG64 sv = HvVmRead(fld + ((k2 * elem) / 8));
                    ULONG j;
                    for (j = 0; j < elem; j++) S[j] = (UCHAR)(sv >> (8 * j));
                }
                return 1;
            } else if (isGather) { /* VPGATHER: index vector = vvvv, base = rm reg */
                ULONG scale = (op == 0x90) ? 1u : (op == 0x91) ? 2u : (op == 0x92) ? 4u : 8u;
                ULONG elem = (op == 0x90) ? 4u : (op == 0x91) ? 2u : (op == 0x92) ? 4u : 8u;
                ULONG64 base = HvVmRead(HvGuestRegField(rm | (rexB ? 8 : 0)));
                ULONG idxFld = (xmmVec ? VMCS_GUEST_ZMM0 : VMCS_GUEST_XMM0) + 2u * vexVvvv;
                ULONG cnt = xmmSize / elem;
                for (k2 = 0; k2 < cnt; k2++) {
                    ULONG64 iv = HvVmRead(idxFld + ((k2 * elem) / 8));
                    ULONG64 addr = base + (iv & ((1ULL << (elem * 8)) - 1ULL)) * scale;
                    UCHAR *S = (UCHAR *)Win->Va + (ULONG)(addr - Win->Base);
                    ULONG j; ULONG64 v = 0;
                    for (j = 0; j < elem; j++) v |= (ULONG64)S[j] << (8 * j);
                    HvVmWrite(fld + ((k2 * elem) / 8), v);
                }
                return 1;
            } else { /* xmmOp == 3: packed integer arith, dest = reg, src = memory */
                UCHAR buf[32], out[32];
                ULONG64 dval[4];
                for (k2 = 0; k2 < xmmSize; k2 += 8) {
                    ULONG64 v = HvVmRead(fld + (k2 / 8));
                    ULONG j;
                    for (j = 0; j < 8; j++) buf[k2 + j] = (UCHAR)(v >> (8 * j));
                }
                {
                    ULONG esz = (xmmArith == 1 || xmmArith == 11 || xmmArith == 20 || xmmArith == 21 || xmmArith == 22 || xmmArith == 23) ? 1u
                        : (xmmArith == 2 || xmmArith == 9 || xmmArith == 12) ? 2u
                        : (xmmArith == 4 || xmmArith == 14) ? 4u : 8u;
                    ULONG mask = (esz == 1) ? 0xFFu : (esz == 2) ? 0xFFFFu : (esz == 4) ? 0xFFFFFFFFu : 0xFFFFFFFFFFFFFFFFULL;
                    for (k2 = 0; k2 < xmmSize; k2 += esz) {
                        ULONG av = 0, bv = 0; ULONG j;
                        for (j = 0; j < esz; j++) {
                            av |= (ULONG)(buf[k2 + j]) << (8 * j);
                            bv |= (ULONG)M[k2 + j] << (8 * j);
                        }
                        ULONG r = 0;
                        if (xmmArith == 1 || xmmArith == 2 || xmmArith == 4 || xmmArith == 8) r = (av + bv) & mask;
                        else if (xmmArith == 11 || xmmArith == 12 || xmmArith == 14 || xmmArith == 16) r = (av - bv) & mask;
                        else if (xmmArith == 20) r = av & bv;
                        else if (xmmArith == 21) r = (~av) & bv;
                        else if (xmmArith == 22) r = av | bv;
                        else if (xmmArith == 23) r = av ^ bv;
                        else if (xmmArith == 9) r = (av * bv) & mask; /* PMULLW */
                        for (j = 0; j < esz; j++) out[k2 + j] = (UCHAR)((r >> (8 * j)) & 0xFF);
                    }
                }
                for (k2 = 0; k2 < xmmSize; k2 += 8) {
                    ULONG64 v = 0; ULONG j;
                    if (evexMask && !((HvVmRead(VMCS_GUEST_K0 + 2u * evexMask) >> (k2 / 8)) & 1)) continue;
                    for (j = 0; j < 8; j++) v |= (ULONG64)out[k2 + j] << (8 * j);
                    HvVmWrite(fld + (k2 / 8), v);
                }
            }
            return 1;
        }
    }
    if (aluOp != 0) {
        if (ea != gpa) { HvEptDegrade(); return 0; }
        /* Immediate decode (after ModRM/disp). */
        if (aluOp == 20 || aluOp == 19 || (aluOp == 21 && reg == 0)) {
            ULONG k2; imm = 0;
            for (k2 = 0; k2 < immSize; k2++) imm |= (LONG)(B[p + k2]) << (8 * k2);
            if (immSize == 1 && (imm & 0x80)) imm |= ~0xFF; /* sign-extend imm8 */
            p += immSize;
        }
        {
            UCHAR *M = (UCHAR *)Win->Va + (ULONG)(gpa - Win->Base);
            ULONG target = reg | (rexR ? 8 : 0);
            ULONG field = HvGuestRegField(target);
            ULONG64 mv = 0, rv = HvVmRead(field); ULONG k2;
            for (k2 = 0; k2 < size; k2++) mv |= (ULONG64)M[k2] << (8 * k2);
            ULONG64 mask = (size >= 8) ? ~0ULL : ((1ULL << (size * 8)) - 1ULL);
            mv &= mask; rv &= mask; imm64 = (ULONG64)imm & mask;
            ULONG64 res = 0; ULONG64 fl = HvVmRead(VMCS_GUEST_RFLAGS);
            int doFlags = 1, doWriteMem = 0, doWriteReg = 0, cfIn = (int)((fl >> 0) & 1);
            if (aluOp <= 6) { /* OR ADC SBB AND SUB XOR CMP */
                if (isStore) { /* mem OP reg */
                    if (aluOp == 0) res = mv | rv;
                    else if (aluOp == 1) res = mv + rv + cfIn;
                    else if (aluOp == 2) res = mv - rv - cfIn;
                    else if (aluOp == 3) res = mv & rv;
                    else if (aluOp == 4) res = mv - rv;
                    else if (aluOp == 5) res = mv ^ rv;
                    else res = mv - rv;
                    if (aluOp != 6) doWriteMem = 1;
                } else { /* reg OP mem */
                    if (aluOp == 0) res = rv | mv;
                    else if (aluOp == 1) res = rv + mv + cfIn;
                    else if (aluOp == 2) res = rv - mv - cfIn;
                    else if (aluOp == 3) res = rv & mv;
                    else if (aluOp == 4) res = rv - mv;
                    else if (aluOp == 5) res = rv ^ mv;
                    else res = rv - mv;
                    if (aluOp != 6) doWriteReg = 1;
                }
            } else if (aluOp == 8) { res = mv & rv; }
            else if (aluOp == 17) { res = mv * rv; doWriteReg = 1; doFlags = 0; }
            else if (aluOp == 19) { res = mv * imm64; doWriteReg = 1; doFlags = 0; }
            else if (aluOp == 20) { /* mem OP imm, reg field selects op */
                ULONG f = (reg & 7);
                if (f == 0) res = mv + imm64; else if (f == 1) res = mv + imm64 + cfIn;
                else if (f == 2) res = mv - imm64 - cfIn; else if (f == 3) res = mv & imm64;
                else if (f == 4) res = mv - imm64; else if (f == 5) res = mv ^ imm64;
                else if (f == 6) res = mv - imm64; else res = mv + imm64;
                if (f != 6) doWriteMem = 1;
                aluOp = f; /* reuse for flag overflow calc below */
            }
            else if (aluOp == 21) { /* F6/F7: reg field selects */
                if (reg == 0) { res = mv & imm64; doFlags = 1; }
                else if (reg == 2) { res = ~mv; doFlags = 0; doWriteMem = 1; }
                else if (reg == 3) { res = (0 - mv) & mask; doWriteMem = 1; }
                else if (reg == 4) { /* MUL: AX/RAX product */
                    ULONG64 prod = mv * (HvVmRead(VMCS_GUEST_RAX) & mask);
                    HvVmWrite(VMCS_GUEST_RAX, prod & mask);
                    HvVmWrite(VMCS_GUEST_RDX, (size >= 8) ? 0 : (prod >> (size * 8)) & mask);
                    return 1;
                }
                else if (reg == 6) { /* DIV */
                    ULONG64 q = (size >= 8) ? (HvVmRead(VMCS_GUEST_RAX) >> 0) : ((HvVmRead(VMCS_GUEST_RDX) & mask) << (size * 8)) | (HvVmRead(VMCS_GUEST_RAX) & mask);
                    if (mv == 0) { HvEptDegrade(); return 0; }
                    HvVmWrite(VMCS_GUEST_RAX, q / mv);
                    HvVmWrite(VMCS_GUEST_RDX, q % mv);
                    return 1;
                }
                else if (reg == 5) { /* IMUL: DX:AX = AX * mem */
                    ULONG64 prod = mv * (HvVmRead(VMCS_GUEST_RAX) & mask);
                    HvVmWrite(VMCS_GUEST_RAX, prod & mask);
                    HvVmWrite(VMCS_GUEST_RDX, (size >= 8) ? 0 : (prod >> (size * 8)) & mask);
                    return 1;
                }
                else if (reg == 7) { /* IDIV */
                    if (mv == 0) { HvEptDegrade(); return 0; }
                    long long sv = (long long)(HvVmRead(VMCS_GUEST_RAX) & mask);
                    if (size < 8 && (sv & (1ULL << (size * 8 - 1)))) sv |= -((1ULL << (size * 8)) - 1ULL);
                    long long dv = (long long)(mv & mask);
                    if (dv & (1ULL << (size * 8 - 1))) dv |= -((1ULL << (size * 8)) - 1ULL);
                    HvVmWrite(VMCS_GUEST_RAX, (ULONG64)(sv / dv));
                    HvVmWrite(VMCS_GUEST_RDX, (ULONG64)(sv % dv));
                    return 1;
                }
                else { HvEptDegrade(); return 0; }
            }
            else if (aluOp == 22) { /* FE INC/DEC byte */
                if (reg == 0) { res = (mv + 1) & mask; doWriteMem = 1; }
                else if (reg == 1) { res = (mv - 1) & mask; doWriteMem = 1; }
                else { HvEptDegrade(); return 0; }
            }
            else if (aluOp == 23) { /* FF */
                if (reg == 3 || reg == 5) { /* far CALL/JMP: 6-byte pointer */
                    if (!farPtr) { HvEptDegrade(); return 0; }
                    ULONG64 off32 = (ULONG64)M[0] | ((ULONG64)M[1] << 8) |
                        ((ULONG64)M[2] << 16) | ((ULONG64)M[3] << 24);
                    ULONG seg = M[4] | ((ULONG)M[5] << 8);
                    if (reg == 3) {
                        ULONG64 rsp = HvVmRead(VMCS_GUEST_RSP);
                        UCHAR tmp[16]; ULONG k3;
                        for (k3 = 0; k3 < 8; k3++) tmp[k3] = (UCHAR)((rip + p) >> (8 * k3));
                        for (k3 = 0; k3 < 8; k3++) tmp[8 + k3] = (UCHAR)((HvVmRead(VMCS_GUEST_CS_SEL)) >> (8 * k3));
                        if (!HvStringCopy(rsp - 16, tmp, 16, 1)) { HvEptDegrade(); return 0; }
                        HvVmWrite(VMCS_GUEST_RSP, rsp - 16);
                    }
                    {
                        UCHAR desc[8]; ULONG64 gdtr = HvVmRead(VMCS_GUEST_GDTR_BASE);
                        ULONG64 base;
                        if ((seg & 7) != 0 || !HvStringCopy(gdtr + (seg & ~7u), desc, 8, 0)) {
                            HvVmWrite(VMCS_GUEST_CS_SEL, seg);
                            HvVmWrite(VMCS_GUEST_CS_BASE, (ULONG64)seg << 4);
                        } else {
                            base = (ULONG64)desc[2] | ((ULONG64)desc[3] << 8) |
                                ((ULONG64)desc[4] << 16) | ((ULONG64)desc[7] << 24);
                            HvVmWrite(VMCS_GUEST_CS_SEL, seg);
                            HvVmWrite(VMCS_GUEST_CS_BASE, base);
                        }
                    }
                    HvVmWrite(VMCS_GUEST_RIP, off32 - p); /* handler adds len */
                    return 1;
                }
                if (reg == 0) { res = (mv + 1) & mask; doWriteMem = 1; }
                else if (reg == 1) { res = (mv - 1) & mask; doWriteMem = 1; }
                else if (reg == 2) { /* CALL near: push RIP, jump */
                    ULONG64 rsp = HvVmRead(VMCS_GUEST_RSP);
                    UCHAR tmp[8]; ULONG k3;
                    for (k3 = 0; k3 < 8; k3++) tmp[k3] = (UCHAR)((rip + p) >> (8 * k3));
                    if (!HvStringCopy(rsp - 8, tmp, 8, 1)) { HvEptDegrade(); return 0; }
                    HvVmWrite(VMCS_GUEST_RSP, rsp - 8);
                    HvVmWrite(VMCS_GUEST_RIP, mv - p); /* handler adds len */
                    return 1;
                }
                else if (reg == 4) { HvVmWrite(VMCS_GUEST_RIP, mv - p); return 1; }
                else if (reg == 6) { /* PUSH m */
                    ULONG64 rsp = HvVmRead(VMCS_GUEST_RSP);
                    UCHAR tmp[8]; ULONG k3;
                    for (k3 = 0; k3 < size; k3++) tmp[k3] = M[k3];
                    if (!HvStringCopy(rsp - 8, tmp, size, 1)) { HvEptDegrade(); return 0; }
                    HvVmWrite(VMCS_GUEST_RSP, rsp - 8);
                    return 1;
                }
                else { HvEptDegrade(); return 0; }
            }
            else if (aluOp == 24) { /* 8F POP m: stack -> mem */
                ULONG64 rsp = HvVmRead(VMCS_GUEST_RSP);
                UCHAR tmp[8];
                if (!HvStringCopy(rsp, tmp, size, 0)) { HvEptDegrade(); return 0; }
                for (k2 = 0; k2 < size; k2++) M[k2] = tmp[k2];
                HvVmWrite(VMCS_GUEST_RSP, rsp + 8);
                return 1;
            }
            if (doFlags) {
                ULONG64 r = res & mask;
                ULONG bits = 0; ULONG k3;
                for (k3 = 0; k3 < 8; k3++) if ((r >> k3) & 1) bits++;
                fl &= ~0x8D5ULL;
                if (r == 0) fl |= 0x40;
                if (r & (1ULL << (size * 8 - 1))) fl |= 0x80;
                if ((bits & 1) == 0) fl |= 4;
                if (aluOp == 0 || aluOp == 1 || aluOp == 3 || aluOp == 5) fl &= ~1ULL;
                if (aluOp == 1 || aluOp == 0) fl |= (mv + rv + (aluOp == 1 ? cfIn : 0)) & ~mask ? 1 : 0;
                if (aluOp == 2 || aluOp == 4 || aluOp == 6) fl |= (mv < rv) ? 1 : 0;
                HvVmWrite(VMCS_GUEST_RFLAGS, fl);
            }
            if (doWriteMem) for (k2 = 0; k2 < size; k2++) M[k2] = (UCHAR)((res >> (8 * k2)) & 0xFF);
            if (doWriteReg) {
                ULONG64 cur = HvVmRead(field);
                if (size == 1) cur = (cur & ~0xFFULL) | (res & 0xFF);
                else if (size == 2) cur = (cur & ~0xFFFFULL) | (res & 0xFFFF);
                else cur = res;
                HvVmWrite(field, cur);
            }
            return 1;
        }
    }
    if (isLea) {
        ULONG tgt = reg | (rexR ? 8 : 0);
        if (ea != gpa) { HvEptDegrade(); return 0; }
        HvVmWrite(HvGuestRegField(tgt), ea);
        return 1;
    }
    if (ea != gpa) { HvEptDegrade(); return 0; } /* decoded EA must match the fault */
    {
        UCHAR *M = (UCHAR *)Win->Va + (gpa - Win->Base);
        ULONG target = reg | (rexR ? 8 : 0);
        ULONG field = HvGuestRegField(target);
        ULONG64 v = 0, cur;
        ULONG i;
        ULONG off = (ULONG)(gpa - Win->Base);
        if (Win->IsRom || Win->IsDead) { /* no VBIOS / dead controller: 0xFF */
            if (!isStore) {
                cur = HvVmRead(field);
                if (size == 1) cur = (cur & ~0xFFULL) | 0xFFULL;
                else if (size == 2) cur = (cur & ~0xFFFFULL) | 0xFFFFULL;
                else cur = (size == 8) ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
                HvVmWrite(field, cur);
            }
            return 1;
        }
        if (Win->IsTpm && off == 0x0Cu && isStore) return 1; /* swallow */
        for (i = 0; i < (isZx || isSx ? srcSize : size); i++) v |= (ULONG64)M[i] << (8 * i);
        if (Win->IsAhci && off == 0u && !isStore) v &= 0x7FFFFFFFULL; /* CAP bit31 (64-bit ABAR) off */
        if (Win->IsTpm && off == 0x0Cu) v = (v & 0xFFFF0000ULL) | 0xFFFFULL; /* vendor masked */
        if (Win->IsApic && off == 0x10u && !isStore) v = (v & 0x00FFFFFFULL) | ((ULONG64)HvSpoofApicId(HvLapicId()) << 24);
        if (Win->IsNvme && off >= 0x500u && off < 0x514u && !isStore) { /* spoofed serial */
            ULONG k; v = 0;
            for (k = 0; k < size; k++) {
                UCHAR b = (off + k < 0x502u) ? (UCHAR)((off + k == 0x500u) ? 'S' : 'N')
                                             : (UCHAR)('0' + ((off + k) * 7u % 10u));
                v |= (ULONG64)b << (8 * k);
            }
        }
        if (isSx && srcSize == 1 && (v & 0x80)) v |= 0xFFFFFF00ULL;
        if (isSx && srcSize == 2 && (v & 0x8000)) v |= 0xFFFFFFFF0000ULL;
        if (!isStore) {
            cur = HvVmRead(field);
            if (size == 1) cur = (cur & ~0xFFULL) | v;
            else if (size == 2) cur = (cur & ~0xFFFFULL) | v;
            else if (size == 4) cur = v; /* zero-extend */
            else cur = v;
            HvVmWrite(field, cur);
        } else {
            ULONG64 src = HvVmRead(field);
            for (i = 0; i < size; i++) M[i] = (UCHAR)(src >> (8 * i));
        }
        (VOID)qual;
    }
    return 1;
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
    } else if (reason == EXIT_MSR_READ) {
        HvHandleMsr(Regs, 0);
    } else if (reason == EXIT_MSR_WRITE) {
        HvHandleMsr(Regs, 1);
    } else if (reason == EXIT_HLT) {
        __asm__ volatile("hlt" ::: "memory");
    } else if (reason == EXIT_RDPMC) {
        ULONG lo = 0, hi = 0;
        __asm__ volatile("rdpmc" : "=a"(lo), "=d"(hi) : "c"((ULONG)Regs->Rcx));
        Regs->Rax = lo; Regs->Rdx = hi;
    } else if (reason == EXIT_MWAIT || reason == EXIT_MONITOR) {
        /* No monitor set: MWAIT/MONITOR return immediately. */
    } else if (reason == EXIT_PAUSE) {
        __asm__ volatile("pause" ::: "memory");
    } else if (reason == EXIT_DR_ACCESS) {
        HvHandleDr(Regs);
    } else if (reason == EXIT_WBINVD) {
        __asm__ volatile("wbinvd" : : : "memory");
    } else if (reason == EXIT_RDRAND || reason == EXIT_RDSEED) {
        ULONG lo = 0; ULONG64 rf;
        if (reason == EXIT_RDRAND) __asm__ volatile("rdrand %0" : "=r"(lo) : : "cc");
        else __asm__ volatile("rdseed %0" : "=r"(lo) : : "cc");
        Regs->Rax = lo;
        rf = HvVmRead(VMCS_GUEST_RFLAGS) | 1u; /* CF=1: loaded */
        HvVmWrite(VMCS_GUEST_RFLAGS, rf);
    } else if (reason == EXIT_EPT_MISCONFIG) {
        HvEptDegrade();
        return 0; /* re-execute natively */
    } else if (reason == EXIT_INVEPT || reason == EXIT_INVPCID) {
        /* Flushes are a no-op for the guest: advance RIP only. */
    } else if (reason == EXIT_VMXON || reason == EXIT_VMXOFF ||
               reason == EXIT_VMCALL || (reason >= 18u && reason <= 27u) ||
               reason == EXIT_VMFUNC || reason == EXIT_ENCLS) {
        /* Guest VMX/VMCALL/ENCLS fails: CF=1, no state change. */
        HvVmWrite(VMCS_GUEST_RFLAGS, HvVmRead(VMCS_GUEST_RFLAGS) | 1u);
    } else if (reason == EXIT_RDTSC || reason == EXIT_RDTSCP) {
        /* Timing tell: every exit costs ~1000+ cycles; add deterministic
         * jitter (200-2000 cycles) so repeated rdtsc reads look noisy, not
         * uniformly slow. */
        ULONG64 t; ULONG lo, hi; static volatile ULONG seq = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        t = ((ULONG64)hi << 32) | lo;
        t += 200u + (((seq++ * 2654435761u) >> 8) % 1800u);
        Regs->Rax = t & 0xFFFFFFFFULL;
        Regs->Rdx = (t >> 32) & 0xFFFFFFFFULL;
        if (reason == EXIT_RDTSCP) {
            /* RDTSCP returns the real TSC_AUX in RCX; serve it via MSR 0xC0000103. */
            ULONG lo2 = 0, hi2 = 0;
            __asm__ volatile("rdmsr" : "=a"(lo2), "=d"(hi2) : "c"((ULONG)0xC0000103u));
            Regs->Rcx = ((ULONG64)hi2 << 32) | lo2;
        }
    } else if (reason == EXIT_EPT_VIOLATION) {
        if (!HvHandleEptViolation()) return 0; /* degraded: re-execute natively */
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
    g_HvRtcIndex[lapic & 0xFFu] = 0;
    g_HvAtaCmd[lapic & 0xFFu] = 0;
    g_HvAtaCount[lapic & 0xFFu] = 0;
    g_HvAtaLba[lapic & 0xFFu] = 0;
    g_HvAtaHead[lapic & 0xFFu] = 0;
    g_HvAtaOff[lapic & 0xFFu] = 0;
    g_HvAtaFeat[lapic & 0xFFu] = 0;
    g_HvAtaRemaining[lapic & 0xFFu] = 0;
    g_HvAtaCurLba[lapic & 0xFFu] = 0;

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
    /* MSR + CR-access exits hide FEATURE_CONTROL/VMX MSRs and CR4.VMXE
     * from guest reads (see HvHandleMsr/HvHandleCrAccess). */
    procDesired = CPU_BASED_USE_IO_BITMAPS | CPU_BASED_USE_MSR_BITMAPS |
                  CPU_BASED_CR_ACCESS | CPU_BASED_RDTSC_EXIT | CPU_BASED_RDPMC_EXITING |
                  CPU_BASED_HLT_EXITING | CPU_BASED_MWAIT_EXITING |
                  CPU_BASED_MONITOR_EXITING | CPU_BASED_MOV_DR_EXITING |
                  CPU_BASED_CR8_LOAD_EXITING | CPU_BASED_CR8_STORE_EXITING |
                  CPU_BASED_ACTIVATE_2ND;
    {
        ULONG m;
        for (m = 0x480u; m <= 0x48Bu; m++) { HvSetMsrBit(Slot->Msr, m, 1); HvSetMsrBit(Slot->Msr, m, 0); }
        HvSetMsrBit(Slot->Msr, 0x10Au, 1); HvSetMsrBit(Slot->Msr, 0x10Au, 0);
        HvSetMsrBit(Slot->Msr, 0x1A0u, 1); HvSetMsrBit(Slot->Msr, 0x1A0u, 0);
        HvSetMsrBit(Slot->Msr, 0x19Cu, 1); HvSetMsrBit(Slot->Msr, 0x19Cu, 0);
        for (m = 0x800u; m <= 0x8FFu; m++) { HvSetMsrBit(Slot->Msr, m, 1); HvSetMsrBit(Slot->Msr, m, 0); }
        HvSetMsrBit(Slot->Msr, MSR_IA32_FEATURE_CONTROL, 1);
        HvSetMsrBit(Slot->Msr, MSR_IA32_FEATURE_CONTROL, 0);
    }
    if ((procCap >> 32) & CPU_BASED_ACTIVATE_2ND) {
        secCap = HvReadMsr(MSR_IA32_VMX_PROCBASED2);
        secDesired = SECONDARY_ENABLE_RDTSCP | SECONDARY_ENABLE_INVPCID | SECONDARY_ENABLE_XSAVES |
                     SECONDARY_WBINVD_EXITING | SECONDARY_PAUSE_LOOP_EXITING |
                     SECONDARY_RDRAND_EXITING | SECONDARY_RDSEED_EXITING |
                     SECONDARY_VIRTUALIZE_X2APIC;
        if (g_HvEptPhys) { procDesired |= CPU_BASED_ENABLE_EPT; secDesired |= SECONDARY_EPT_VIOLATION; }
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
    if (g_HvEptPhys && (procCtls & CPU_BASED_ENABLE_EPT)) {
        if (HvVmWrite(VMCS_EPTP, g_HvEptPhys | 0x5EULL)) goto fail_vmxoff; /* MT_WB | PWL_4 | AD */
    }
    /* XSAVES/XRSTORS run natively when SECONDARY_ENABLE_XSAVES is set (KVM:
     * vmx.c:4897, VMX_XSS_EXIT_BITMAP 0) so exit reasons 63/64 never fire;
     * write the bitmap explicitly (page is HvZero'd at allocation) so a
     * nonzero value can never leak in from a prior VMCS state. */
    if (HvVmWrite(VMCS_XSS_EXIT_BITMAP, 0)) goto fail_vmxoff;
    if (procCtls & CPU_BASED_USE_IO_BITMAPS) {
        ULONG64 aPhys = MmGetPhysicalAddress(Slot->IoA).QuadPart & ~0xFFFULL;
        ULONG64 bPhys = MmGetPhysicalAddress(Slot->IoB).QuadPart & ~0xFFFULL;
        if (HvVmWrite(VMCS_IO_BITMAP_A, aPhys)) goto fail_vmxoff;
        if (HvVmWrite(VMCS_IO_BITMAP_B, bPhys)) goto fail_vmxoff;
    }
    if (procCtls & CPU_BASED_USE_MSR_BITMAPS) {
        if (HvVmWrite(VMCS_MSR_BITMAP, MmGetPhysicalAddress(Slot->Msr).QuadPart & ~0xFFFULL)) goto fail_vmxoff;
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
    HvVmWrite(VMCS_GUEST_DR0, HvReadDr(0));
    HvVmWrite(VMCS_GUEST_DR1, HvReadDr(1));
    HvVmWrite(VMCS_GUEST_DR2, HvReadDr(2));
    HvVmWrite(VMCS_GUEST_DR3, HvReadDr(3));
    HvVmWrite(VMCS_GUEST_DR6, HvReadDr(6));
    HvVmWrite(VMCS_GUEST_DR7, dr7);
    HvVmWrite(VMCS_GUEST_CR8, HvReadCr8());
    HvVmWrite(VMCS_GUEST_DEBUGCTL, debugCtl);
    HvVmWrite(VMCS_GUEST_CR0, cr0);
    HvVmWrite(VMCS_GUEST_CR3, cr3);
    HvVmWrite(VMCS_GUEST_CR4, cr4);
    HvVmWrite(VMCS_CR0_GUEST_HOST_MASK, 0);
    /* Guest reads CR4 bit 13 (VMXE) from the read shadow (VMXE cleared);
     * no CR-exit control is enabled, so MOVs to CR4 run natively. */
    HvVmWrite(VMCS_CR4_GUEST_HOST_MASK, 1ULL << 13); /* mask CR4 bit 13 */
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
        g_SpoofHvState.MsrTrapped = 1;
        g_SpoofHvState.CrTrapped = 1;
        g_SpoofHvState.RdtscTrapped = 1;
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
    /* Bounce buffer for string-I/O element copies (NonPagedPool: always
     * mapped, so the exit handler can reach it with the host CR3). */
    g_HvStringBounce = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, 4096u, HV_TAG);
    if (!g_HvStringBounce) {
        g_SpoofHvState.Reason = (ULONG)STATUS_INSUFFICIENT_RESOURCES;
        return;
    }
    phys.QuadPart = (LONGLONG)cr3Phys;
    mapped = (PUCHAR)MmMapIoSpace(phys, HV_PAGE_SIZE, MmCached);
    if (!mapped) { g_SpoofHvState.Reason = (ULONG)STATUS_INSUFFICIENT_RESOURCES; return; }
    for (i = 0; i < HV_PAGE_SIZE; i++) g_HvPml4[i] = mapped[i];
    MmUnmapIoSpace(mapped, HV_PAGE_SIZE);
    g_HvHostCr3 = MmGetPhysicalAddress(g_HvPml4).QuadPart & ~0xFFFULL;
    if (g_HvHostCr3 == 0) { g_SpoofHvState.Reason = (ULONG)STATUS_UNSUCCESSFUL; return; }
    /* Shared EPT (identity + MCFG windows as MMIO). Built once; any
     * failure leaves g_HvEptPhys == 0 and the shim runs exactly as before. */
    if (HvEptBuild()) g_SpoofHvState.EptEnabled = 1;

    for (i = 0; i < count; i++) {
        PHV_CPU_SLOT S = &g_HvSlots[i];
        S->VmxOn = HvAllocAligned(HV_PAGE_SIZE, &S->RawVmxOn);
        S->Vmcs = HvAllocAligned(HV_PAGE_SIZE, &S->RawVmcs);
        S->Msr = HvAllocAligned(4u * HV_PAGE_SIZE, &S->RawMsr); /* MSR bitmap: 4 pages */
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
        HvZero(S->Msr, 4u * HV_PAGE_SIZE);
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
            /* RTC CMOS index/data. */
            for (p = 0x70u; p <= 0x71u; p++) {
                S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            }
            /* Legacy-ATA primary channel: data + command/block registers and
             * the alternate status/control register. */
            for (p = 0x1F0u; p <= 0x1F7u; p++) {
                S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            }
            S->IoA[0x3F6u >> 3] |= (UCHAR)(1u << (0x3F6u & 7u));
            /* Legacy-ATA secondary channel (deviceless): 0x170-0x177/0x376. */
            for (p = 0x170u; p <= 0x177u; p++) {
                S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            }
            S->IoA[0x376u >> 3] |= (UCHAR)(1u << (0x376u & 7u));
            /* Legacy FDC 0x3F2-0x3F7, LPT 0x378/0x278/0x3BC, COM 0x3F8/0x2F8,
             * DMA controller 0x00-0x1F + page registers: all deviceless. */
            for (p = 0x3F2u; p <= 0x3F7u; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x378u; p <= 0x37Au; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x278u; p <= 0x27Au; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x3BCu; p <= 0x3BEu; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x3F8u; p <= 0x3FFu; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x2F8u; p <= 0x2FFu; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x00u; p <= 0x1Fu; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x81u; p <= 0x82u; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0x87u; p <= 0x87u; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            for (p = 0xC0u; p <= 0xDEu; p++) S->IoA[p >> 3] |= (UCHAR)(1u << (p & 7u));
            S->IoA[0xFEu >> 3] |= (UCHAR)(1u << (0xFEu & 7u));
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
    if (g_HvStringBounce) ExFreePoolWithTag(g_HvStringBounce, HV_TAG);
    g_HvStringBounce = 0;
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
    /* The shim consumes the header and tail only — the EDID block bytes are
     * the registry applier's business. Validate the wire length so a
     * truncated section cannot masquerade as complete (cap first so the
     * multiply cannot overflow on garbage). */
    if (count > SPOOF_GPU_MAX_BLOCKS) count = SPOOF_GPU_MAX_BLOCKS;
    if (Length < 28u + count * 260u) return STATUS_INVALID_PARAMETER;
    /* tail at 12: SubSysVid(2) SubSysDid(2) RealVid(2) RealDid(2) LUID(8) */
    g_HvGpuRealVid = (USHORT)((ULONG)Data[16] | ((ULONG)Data[17] << 8));
    g_HvGpuRealDid = (USHORT)((ULONG)Data[18] | ((ULONG)Data[19] << 8));
    HvPublishPlan();
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvLoadStoragePlan(const UCHAR *Data, ULONG Length) {
    ULONG count, ver, i;
    const UCHAR *sata = 0;
    if (!Data || Length < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'P' || Data[2] != 'S' || Data[3] != 'T')
        return STATUS_INVALID_PARAMETER;
    ver = (ULONG)Data[4] | ((ULONG)Data[5] << 8) | ((ULONG)Data[6] << 16) | ((ULONG)Data[7] << 24);
    if (ver != 2u) return STATUS_INVALID_PARAMETER;
    count = (ULONG)Data[8] | ((ULONG)Data[9] << 8) | ((ULONG)Data[10] << 16) | ((ULONG)Data[11] << 24);
    if (count > SPOOF_MAX_STORAGE_ENTRIES) count = SPOOF_MAX_STORAGE_ENTRIES;
    if (Length < 12u + count * (ULONG)sizeof(SPOOF_STORAGE_ENTRY)) return STATUS_INVALID_PARAMETER;

    /* Seed: FNV-1a over every entry's new serial/firmware/model strings —
     * the same identity the storage stack publishes, so the RTC/ATA surfaces
     * agree with it without a second source of truth. */
    g_HvSeed = 0xCBF29CE484222325ULL; /* FNV-1a 64-bit offset basis */
    for (i = 0; i < count; i++) {
        const UCHAR *e = Data + 12u + i * (ULONG)sizeof(SPOOF_STORAGE_ENTRY);
        g_HvSeed = HvSeedBytes(g_HvSeed, (const char *)(e + 128)); /* NewModel */
        g_HvSeed = HvSeedBytes(g_HvSeed, (const char *)(e + 160)); /* NewFirmware */
        g_HvSeed = HvSeedBytes(g_HvSeed, (const char *)(e + 176)); /* NewSerial */
        /* First SATA entry (NewBusType == 11) feeds the ATA device model. */
        if (!sata && e[232] == 11u) sata = e;
    }
    HvCmosBuildBands();
    if (sata) {
        HvAtaBuildImage(sata);
    } else {
        /* NVMe-only (or no plan): the legacy channel has no device; the
         * model answers 0xFFFF like an empty port. */
        g_HvAtaIdValid = 0;
        g_HvAtaCapacity = 0;
        HvZero(g_HvAtaWords, sizeof(g_HvAtaWords));
    }
    return STATUS_SUCCESS;
}

VOID SpoofHvClearPlans(VOID) {
    g_HvCpuLeafCount = 0;
    g_HvPciRawCount = 0;
    g_HvGpuRealVid = 0;
    g_HvGpuRealDid = 0;
    g_HvPlan = 0;
    g_HvResolvedGpuBus = 0xFFFFFFFFu;
    g_HvSeed = 0;
    g_HvAtaIdValid = 0;
    g_HvAtaCapacity = 0;
    HvZero(g_HvAtaWords, sizeof(g_HvAtaWords));
    HvZero(g_HvCmosBytes, sizeof(g_HvCmosBytes));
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
