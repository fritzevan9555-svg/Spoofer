/*
 * hypervisor.c — resident VMX root-mode shim (driver v3).
 *
 * SpoofHvInit VMXONs on every online CPU (affinity-pinned) and VMLAUNCHes a
 * guest that is all of Windows. Every CPUID exits into root mode, where the
 * planned leaf values are substituted on the exit stack and execution
 * VMRESUMEs. All other exits VMRESUME untouched, so the shim costs one trap
 * per CPUID and nothing else.
 *
 * Fail-safe: every setup failure leaves Windows native. The last failure
 * NTSTATUS lands in g_SpoofHvState.Reason for the STATUS IOCTL.
 *
 * Constants verified against Linux arch/x86/include/asm/vmx_asm.h,
 * vmxfeatures.h and arch/x86/virt/hw.c (cached in .swarm/).
 */
#include "hypervisor.h"

#define HV_TAG 0x565048u /* 'HPV' */

#define MSR_IA32_VMX_BASIC        0x480u
#define MSR_IA32_VMX_PINBASED      0x481u
#define MSR_IA32_VMX_PROCBASED     0x482u
#define MSR_IA32_VMX_EXIT_CTLS     0x483u
#define MSR_IA32_VMX_ENTRY_CTLS    0x484u
#define MSR_IA32_VMX_MISC          0x485u
#define MSR_IA32_VMX_CR0_FIXED0    0x486u
#define MSR_IA32_VMX_CR0_FIXED1    0x487u
#define MSR_IA32_VMX_CR4_FIXED0    0x488u
#define MSR_IA32_VMX_CR4_FIXED1    0x489u
#define MSR_IA32_VMX_PROCBASED2    0x48Bu
#define MSR_IA32_FEATURE_CONTROL   0x3Au
#define MSR_IA32_PAT               0x277u
#define MSR_IA32_SYSENTER_CS      0x174u
#define MSR_IA32_SYSENTER_ESP     0x175u
#define MSR_IA32_SYSENTER_EIP     0x176u
#define MSR_IA32_FS_BASE          0xC0000100u
#define MSR_IA32_GS_BASE          0xC0000101u
#define MSR_IA32_EFER             0xC0000080u

/* VMCS encodings (vmx_asm.h). */
#define VMCS_GUEST_ES_SEL          0x0800u
#define VMCS_GUEST_CS_SEL          0x0802u
#define VMCS_GUEST_SS_SEL          0x0804u
#define VMCS_GUEST_DS_SEL          0x0806u
#define VMCS_GUEST_FS_SEL          0x0808u
#define VMCS_GUEST_GS_SEL          0x080Au
#define VMCS_GUEST_LDTR_SEL        0x080Cu
#define VMCS_GUEST_TR_SEL          0x080Eu
#define VMCS_HOST_ES_SEL           0x0C00u
#define VMCS_HOST_CS_SEL           0x0C02u
#define VMCS_HOST_SS_SEL           0x0C04u
#define VMCS_HOST_DS_SEL           0x0C06u
#define VMCS_HOST_FS_SEL           0x0C08u
#define VMCS_HOST_GS_SEL           0x0C0Au
#define VMCS_HOST_TR_SEL           0x0C0Cu
#define VMCS_GUEST_ES_LIMIT         0x4800u
#define VMCS_GUEST_CS_LIMIT         0x4802u
#define VMCS_GUEST_SS_LIMIT         0x4804u
#define VMCS_GUEST_DS_LIMIT         0x4806u
#define VMCS_GUEST_FS_LIMIT         0x4808u
#define VMCS_GUEST_GS_LIMIT         0x480Au
#define VMCS_GUEST_LDTR_LIMIT       0x480Cu
#define VMCS_GUEST_TR_LIMIT         0x480Eu
#define VMCS_GUEST_GDTR_LIMIT        0x4810u
#define VMCS_GUEST_IDTR_LIMIT       0x4812u
#define VMCS_GUEST_ES_ATTR           0x4814u
#define VMCS_GUEST_CS_ATTR           0x4816u
#define VMCS_GUEST_SS_ATTR           0x4818u
#define VMCS_GUEST_DS_ATTR           0x481Au
#define VMCS_GUEST_FS_ATTR           0x481Cu
#define VMCS_GUEST_GS_ATTR           0x481Eu
#define VMCS_GUEST_LDTR_ATTR          0x4820u
#define VMCS_GUEST_TR_ATTR           0x4822u
#define VMCS_GUEST_INTERRUPTIBILITY  0x4824u
#define VMCS_GUEST_ACTIVITY_STATE   0x4826u
#define VMCS_GUEST_SYSENTER_CS       0x482Au
#define VMCS_LINK_POINTER           0x2800u
#define VMCS_GUEST_IA32_DEBUGCTL    0x2802u
#define VMCS_GUEST_IA32_PAT         0x2804u
#define VMCS_GUEST_IA32_EFER         0x2806u
#define VMCS_GUEST_IA32_PERF_GLOBAL  0x2808u
#define VMCS_GUEST_PDPTR0           0x280Au
#define VMCS_GUEST_PDPTR1           0x280Cu
#define VMCS_GUEST_PDPTR2           0x280Eu
#define VMCS_GUEST_PDPTR3           0x2810u
#define VMCS_HOST_IA32_PAT          0x2C00u
#define VMCS_HOST_IA32_EFER          0x2C02u
#define VMCS_HOST_IA32_PERF_GLOBAL  0x2C04u
#define VMCS_PIN_BASED_CTLS        0x4000u
#define VMCS_CPU_BASED_CTLS        0x4002u
#define VMCS_EXIT_CTLS             0x400Cu
#define VMCS_ENTRY_CTLS            0x4012u
#define VMCS_SECONDARY_CTLS        0x401Eu
#define VMCS_VM_INSTR_ERROR        0x4400u
#define VMCS_VM_EXIT_REASON        0x4402u
#define VMCS_EXIT_QUAL             0x6400u
#define VMCS_GUEST_CR0             0x6800u
#define VMCS_GUEST_CR3             0x6802u
#define VMCS_GUEST_CR4             0x6804u
#define VMCS_GUEST_ES_BASE         0x6806u
#define VMCS_GUEST_CS_BASE         0x6808u
#define VMCS_GUEST_SS_BASE         0x680Au
#define VMCS_GUEST_DS_BASE         0x680Cu
#define VMCS_GUEST_FS_BASE         0x680Eu
#define VMCS_GUEST_GS_BASE         0x6810u
#define VMCS_GUEST_LDTR_BASE       0x6812u
#define VMCS_GUEST_TR_BASE         0x6814u
#define VMCS_GUEST_GDTR_BASE       0x6816u
#define VMCS_GUEST_IDTR_BASE       0x6818u
#define VMCS_GUEST_DR7             0x681Au
#define VMCS_GUEST_RSP             0x681Cu
#define VMCS_GUEST_RIP             0x681Eu
#define VMCS_GUEST_RFLAGS          0x6820u
#define VMCS_GUEST_SYSENTER_ESP    0x6824u
#define VMCS_GUEST_SYSENTER_EIP    0x6826u
#define VMCS_HOST_CR0             0x6C00u
#define VMCS_HOST_CR3             0x6C02u
#define VMCS_HOST_CR4             0x6C04u
#define VMCS_HOST_FS_BASE         0x6C06u
#define VMCS_HOST_GS_BASE         0x6C08u
#define VMCS_HOST_TR_BASE         0x6C0Au
#define VMCS_HOST_GDTR_BASE       0x6C0Cu
#define VMCS_HOST_IDTR_BASE       0x6C0Eu
#define VMCS_HOST_SYSENTER_ESP    0x6C10u
#define VMCS_HOST_SYSENTER_EIP    0x6C12u
#define VMCS_HOST_RSP             0x6C14u
#define VMCS_HOST_RIP             0x6C16u
#define VMCS_HOST_IA32_SYSENTER_CS 0x4C00u

/* Control bits. */
#define PIN_ALWAYSON      0x16u
#define PIN_NMI_EXITING  0x08u
#define CPUID_EXITING    0x80000000u
#define SEC_CONTROLS     0x04000000u
#define CPU_ALWAYSON     0x0401E172u
#define SEC_UNRESTRICTED 0x80u
#define EXIT_ALWAYSON    0x00036DFFu
#define EXIT_HOST_ADDR   0x00000200u
#define EXIT_SAVE_EFER   0x00100000u
#define EXIT_LOAD_EFER   0x00200000u
#define ENTRY_ALWAYSON   0x000011FFu
#define ENTRY_IA32E       0x00000200u
#define ENTRY_LOAD_EFER   0x00008000u
#define CR4_VMXE         (1ULL << 13)

#define EXIT_REASON_CPUID 10u
#define EXIT_REASON_VMCALL 16u

#define PCI_PORT_ADDR 0xCF8u
#define PCI_PORT_DATA 0xCFCu

SPOOF_HV_STATE g_SpoofHvState;

static SPOOF_HV_PLAN g_HvPlan;
static SPOOF_HV_PLAN * volatile g_HvPlanPtr = 0;

typedef struct _SPOOF_USB_ENTRY {
    USHORT Vid, Pid;
    USHORT OrigLen, NewLen;
    UCHAR Orig[256], New[256];
} SPOOF_USB_ENTRY;
typedef struct _SPOOF_USB_PLAN { ULONG Count; SPOOF_USB_ENTRY E[16]; } SPOOF_USB_PLAN;
static SPOOF_USB_PLAN g_UsbPlan;
typedef struct _SPOOF_GPU_PLAN {
    USHORT SubSysVid, SubSysDid;
    ULONG LuidLow, LuidHigh;
    ULONG BlockCount;
    ULONG AdapterIndex[4];
    UCHAR OldHex[4][128], NewHex[4][128];
} SPOOF_GPU_PLAN;
static SPOOF_GPU_PLAN g_GpuPlan;

typedef struct _HV_CPU {
    PVOID AllocBase;
    PVOID Vmxon;
    PVOID VmcsAlloc;
    PVOID Vmcs;
    PVOID Stack;
    PVOID GuestStack;
    ULONG_PTR VmxonPhys, VmcsPhys;
    ULONG_PTR StackTop;
} HV_CPU;
static HV_CPU g_Cpus[64];
static ULONG g_NCpus;
ULONG_PTR g_HvLaunchCont;

static ULONG HvU32(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}
static USHORT HvU16(const UCHAR *P) {
    return (USHORT)((ULONG)P[0] | ((ULONG)P[1] << 8));
}
static void HvZero(void *P, ULONG n) { UCHAR *B = (UCHAR *)P; ULONG i; for (i = 0; i < n; i++) B[i] = 0; }
static void HvCopy(UCHAR *D, const UCHAR *S, ULONG n) { ULONG i; for (i = 0; i < n; i++) D[i] = S[i]; }

static ULONG_PTR HvRdMsr(ULONG Msr) {
    ULONG lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(Msr));
    return ((ULONG_PTR)hi << 32) | lo;
}
static void HvWrMsr(ULONG Msr, ULONG_PTR Val) {
    __asm__ volatile("wrmsr" : : "a"((ULONG)Val), "d"((ULONG)(Val >> 32)), "c"(Msr));
}
static void HvCpuid(ULONG Leaf, ULONG Subleaf, ULONG *Eax, ULONG *Ebx, ULONG *Ecx, ULONG *Edx) {
    __asm__ volatile("cpuid" : "=a"(*Eax), "=b"(*Ebx), "=c"(*Ecx), "=d"(*Edx)
                     : "a"(Leaf), "c"(Subleaf));
}
static ULONG_PTR HvReadCr(ULONG Reg) {
    ULONG_PTR V = 0;
    if (Reg == 0) __asm__ volatile("mov %%cr0, %0" : "=r"(V));
    else if (Reg == 3) __asm__ volatile("mov %%cr3, %0" : "=r"(V));
    else if (Reg == 4) __asm__ volatile("mov %%cr4, %0" : "=r"(V));
    return V;
}
static void HvVmread(ULONG Field, ULONG_PTR *Val) {
    __asm__ volatile("vmread %q1, %q0" : "=r"(*Val) : "r"(Field));
}
static void HvVmwrite(ULONG Field, ULONG_PTR Val) {
    __asm__ volatile("vmwrite %q1, %q0" : : "r"(Field), "r"(Val));
}
static void HvVmxon(ULONG_PTR *Phys) {
    __asm__ volatile("vmxon (%0)" : : "r"(Phys));
}
static void HvVmxoff(void) { __asm__ volatile("vmxoff"); }
static void HvVmclear(ULONG_PTR *Phys) { __asm__ volatile("vmclear (%0)" : : "r"(Phys)); }
static void HvVmptrld(ULONG_PTR *Phys) { __asm__ volatile("vmptrld (%0)" : : "r"(Phys)); }

/* VMLAUNCH: on success never returns (guest runs); on failure returns 0.
 * The guest stack top is set to the continuation address just past
 * VMLAUNCH, so the guest stub's `ret` lands back here. */
static int HvLaunch(ULONG_PTR *GuestRsp, ULONG_PTR *VmcsPhys) {
    int R = 0;
    __asm__ volatile(
        "lea 1f, %%rax\n\t"
        "mov %%rax, g_HvLaunchCont\n\t"
        "mov (%1), %%rsp\n\t"
        "mov %%rax, (%%rsp)\n\t"
        "vmptrld (%2)\n\t"
        "vmlaunch\n\t"
        "1: mov $1, %0\n\t"
        "ret\n\t"
        : "=r"(R) : "r"(GuestRsp), "r"(VmcsPhys) : "rax", "memory");
    return R;
}

static void HvGuestStub(void) {
    __asm__ volatile("vmcall\n\t ret\n\t" ::: "memory");
}

static ULONG HvCurSel(ULONG Which) {
    ULONG V = 0;
    switch (Which) {
    case 0: __asm__ volatile("mov %%cs, %0" : "=r"(V)); break;
    case 1: __asm__ volatile("mov %%ss, %0" : "=r"(V)); break;
    case 2: __asm__ volatile("mov %%ds, %0" : "=r"(V)); break;
    case 3: __asm__ volatile("mov %%es, %0" : "=r"(V)); break;
    case 4: __asm__ volatile("mov %%fs, %0" : "=r"(V)); break;
    case 5: __asm__ volatile("mov %%gs, %0" : "=r"(V)); break;
    case 6: __asm__ volatile("str %0" : "=r"(V)); break;
    case 7: __asm__ volatile("sldt %0" : "=r"(V)); break;
    }
    return V;
}

static ULONG HvSegAttr(ULONG Sel) {
    ULONG V = 0;
    __asm__ volatile("lar %1, %0" : "=r"(V) : "r"(Sel));
    return V;
}

static void HvExitStub(void);
static NTSTATUS HvPciRead(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, PULONG Value);
static NTSTATUS HvPciWrite(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, ULONG Value);

static ULONG_PTR HvFixup(ULONG_PTR Val, ULONG_PTR Allowed0, ULONG_PTR Allowed1, ULONG_PTR AlwaysOn) {
    return ((Val & ~Allowed0) | Allowed1) | AlwaysOn;
}

static int HvSupported(void) {
    ULONG Eax, Ebx, Ecx, Edx;
    ULONG_PTR Fc;
    const char *S;
    HvCpuid(1, 0, &Eax, &Ebx, &Ecx, &Edx);
    if (!(Ecx & 0x20u)) return 0; /* VMX */
    Fc = HvRdMsr(MSR_IA32_FEATURE_CONTROL);
    if ((Fc & 1u) && !(Fc & 4u)) return 0; /* locked, VMX outside SMX off */
    HvCpuid(0x40000000u, 0, &Eax, &Ebx, &Ecx, &Edx);
    S = (const char *)&Eax;
    if (S[0] == 'M' && S[1] == 'i' && S[2] == 'c' && S[3] == 'r' &&
        S[4] == 'o' && S[5] == 's' && S[6] == 'o' && S[7] == 'f' &&
        S[8] == 't' && S[9] == ' ' && S[10] == 'H' && S[11] == 'v') return 0;
    if (S[0] == 'K' && S[1] == 'V' && S[2] == 'M' && S[3] == 'K') return 0;
    if (S[0] == 'V' && S[1] == 'M' && S[2] == 'w' && S[3] == 'a') return 0;
    return 1;
}

static PVOID HvAllocAligned(ULONG Size, ULONG_PTR *PhysOut) {
    PVOID Base = ExAllocatePoolWithTag(NonPagedPool, Size + 4096, HV_TAG);
    PVOID Al;
    if (!Base) return 0;
    Al = (PVOID)(((ULONG_PTR)Base + 4095) & ~(ULONG_PTR)4095);
    HvZero(Al, Size);
    if (PhysOut) *PhysOut = MmGetPhysicalAddress(Al).QuadPart;
    return Al;
}

static void HvSetupVmcs(ULONG Cpu, ULONG_PTR GuestRip, ULONG_PTR GuestRsp) {
    HV_CPU *C = &g_Cpus[Cpu];
    ULONG Cs, Ss, Ds, Es, Fs, Gs, Tr, Ldtr;
    ULONG_PTR Cr0, Cr3, Cr4, Efer, Pat, SysCs, SysEsp, SysEip;
    ULONG_PTR FsBase, GsBase, VmcsPhys;
    ULONG_PTR Allowed0, Allowed1;
    ULONG Gdt[3], Idt[3];
    ULONG i;

    VmcsPhys = C->VmcsPhys;
    HvVmclear(&VmcsPhys);
    HvVmptrld(&VmcsPhys);

    Allowed0 = HvRdMsr(MSR_IA32_VMX_PINBASED) & 0xFFFFFFFFu;
    Allowed1 = HvRdMsr(MSR_IA32_VMX_PINBASED) >> 32;
    HvVmwrite(VMCS_PIN_BASED_CTLS, HvFixup(PIN_ALWAYSON | PIN_NMI_EXITING, Allowed0, Allowed1, PIN_ALWAYSON));

    Allowed0 = HvRdMsr(MSR_IA32_VMX_PROCBASED) & 0xFFFFFFFFu;
    Allowed1 = HvRdMsr(MSR_IA32_VMX_PROCBASED) >> 32;
    HvVmwrite(VMCS_CPU_BASED_CTLS, HvFixup(CPU_ALWAYSON | CPUID_EXITING | SEC_CONTROLS, Allowed0, Allowed1, CPU_ALWAYSON));

    Allowed0 = HvRdMsr(MSR_IA32_VMX_EXIT_CTLS) & 0xFFFFFFFFu;
    Allowed1 = HvRdMsr(MSR_IA32_VMX_EXIT_CTLS) >> 32;
    HvVmwrite(VMCS_EXIT_CTLS, HvFixup(EXIT_ALWAYSON | EXIT_HOST_ADDR | EXIT_SAVE_EFER | EXIT_LOAD_EFER, Allowed0, Allowed1, EXIT_ALWAYSON));

    Allowed0 = HvRdMsr(MSR_IA32_VMX_ENTRY_CTLS) & 0xFFFFFFFFu;
    Allowed1 = HvRdMsr(MSR_IA32_VMX_ENTRY_CTLS) >> 32;
    HvVmwrite(VMCS_ENTRY_CTLS, HvFixup(ENTRY_ALWAYSON | ENTRY_IA32E | ENTRY_LOAD_EFER, Allowed0, Allowed1, ENTRY_ALWAYSON));

    Allowed0 = HvRdMsr(MSR_IA32_VMX_PROCBASED2) & 0xFFFFFFFFu;
    Allowed1 = HvRdMsr(MSR_IA32_VMX_PROCBASED2) >> 32;
    if ((Allowed1 >> 7) & 1u) {
        HvVmwrite(VMCS_SECONDARY_CTLS, HvFixup(SEC_UNRESTRICTED, Allowed0, Allowed1, 0));
    } else {
        /* Restricted guest: PDPTRs must mirror the current CR3 PDPT. */
        HvVmwrite(VMCS_SECONDARY_CTLS, 0);
        Cr3 = HvReadCr(3);
        for (i = 0; i < 4; i++) {
            ULONG_PTR P = *(ULONG_PTR *)((Cr3 & ~0xFFFu) + i * 8);
            HvVmwrite(VMCS_GUEST_PDPTR0 + i * 2, P);
        }
    }

    Cr0 = HvReadCr(0); Cr3 = HvReadCr(3); Cr4 = HvReadCr(4);
    Efer = HvRdMsr(MSR_IA32_EFER);
    Pat = HvRdMsr(MSR_IA32_PAT);
    SysCs = HvRdMsr(MSR_IA32_SYSENTER_CS);
    SysEsp = HvRdMsr(MSR_IA32_SYSENTER_ESP);
    SysEip = HvRdMsr(MSR_IA32_SYSENTER_EIP);
    FsBase = HvRdMsr(MSR_IA32_FS_BASE);
    GsBase = HvRdMsr(MSR_IA32_GS_BASE);
    Cs = HvCurSel(0); Ss = HvCurSel(1); Ds = HvCurSel(2);
    Es = HvCurSel(3); Fs = HvCurSel(4); Gs = HvCurSel(5);
    Tr = HvCurSel(6); Ldtr = HvCurSel(7);
    __asm__ volatile("sgdt %0" : "=m"(Gdt));
    __asm__ volatile("sidt %0" : "=m"(Idt));

    /* Guest state: capture the current CPU exactly. */
    HvVmwrite(VMCS_GUEST_CR0, Cr0);
    HvVmwrite(VMCS_GUEST_CR3, Cr3);
    HvVmwrite(VMCS_GUEST_CR4, Cr4);
    HvVmwrite(VMCS_GUEST_RFLAGS, 0x202u);
    HvVmwrite(VMCS_GUEST_IA32_DEBUGCTL, 0);
    HvVmwrite(VMCS_GUEST_IA32_PAT, Pat);
    HvVmwrite(VMCS_GUEST_IA32_EFER, Efer);
    HvVmwrite(VMCS_GUEST_IA32_PERF_GLOBAL, 0);
    HvVmwrite(VMCS_GUEST_DR7, 0xFFFF0DB7u);
    HvVmwrite(VMCS_GUEST_INTERRUPTIBILITY, 0);
    HvVmwrite(VMCS_GUEST_ACTIVITY_STATE, 0);
    HvVmwrite(VMCS_LINK_POINTER, (ULONG_PTR)-1);
    HvVmwrite(VMCS_GUEST_SYSENTER_CS, SysCs);
    HvVmwrite(VMCS_GUEST_SYSENTER_ESP, SysEsp);
    HvVmwrite(VMCS_GUEST_SYSENTER_EIP, SysEip);
    HvVmwrite(VMCS_GUEST_RIP, GuestRip);
    HvVmwrite(VMCS_GUEST_RSP, GuestRsp);
    HvVmwrite(VMCS_GUEST_FS_BASE, FsBase);
    HvVmwrite(VMCS_GUEST_GS_BASE, GsBase);
    HvVmwrite(VMCS_GUEST_CS_SEL, Cs);
    HvVmwrite(VMCS_GUEST_SS_SEL, Ss);
    HvVmwrite(VMCS_GUEST_DS_SEL, Ds);
    HvVmwrite(VMCS_GUEST_ES_SEL, Es);
    HvVmwrite(VMCS_GUEST_FS_SEL, Fs);
    HvVmwrite(VMCS_GUEST_GS_SEL, Gs);
    HvVmwrite(VMCS_GUEST_LDTR_SEL, Ldtr);
    HvVmwrite(VMCS_GUEST_TR_SEL, Tr);
    HvVmwrite(VMCS_GUEST_CS_BASE, 0);
    HvVmwrite(VMCS_GUEST_SS_BASE, 0);
    HvVmwrite(VMCS_GUEST_DS_BASE, 0);
    HvVmwrite(VMCS_GUEST_ES_BASE, 0);
    HvVmwrite(VMCS_GUEST_FS_BASE, FsBase);
    HvVmwrite(VMCS_GUEST_GS_BASE, GsBase);
    HvVmwrite(VMCS_GUEST_LDTR_BASE, 0);
    HvVmwrite(VMCS_GUEST_TR_BASE, 0);
    HvVmwrite(VMCS_GUEST_GDTR_BASE, (ULONG_PTR)Gdt[2] | ((ULONG_PTR)Gdt[1] << 32));
    HvVmwrite(VMCS_GUEST_IDTR_BASE, (ULONG_PTR)Idt[2] | ((ULONG_PTR)Idt[1] << 32));
    HvVmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFFu);
    HvVmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFFu);
    HvVmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFFu);
    HvVmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFFu);
    HvVmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFFu);
    HvVmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFFu);
    HvVmwrite(VMCS_GUEST_LDTR_LIMIT, 0xFFFFu);
    HvVmwrite(VMCS_GUEST_TR_LIMIT, 0x67u);
    HvVmwrite(VMCS_GUEST_GDTR_LIMIT, Gdt[0]);
    HvVmwrite(VMCS_GUEST_IDTR_LIMIT, Idt[0]);
    HvVmwrite(VMCS_GUEST_CS_ATTR, HvSegAttr(Cs));
    HvVmwrite(VMCS_GUEST_SS_ATTR, HvSegAttr(Ss));
    HvVmwrite(VMCS_GUEST_DS_ATTR, HvSegAttr(Ds));
    HvVmwrite(VMCS_GUEST_ES_ATTR, HvSegAttr(Es));
    HvVmwrite(VMCS_GUEST_FS_ATTR, HvSegAttr(Fs));
    HvVmwrite(VMCS_GUEST_GS_ATTR, HvSegAttr(Gs));
    HvVmwrite(VMCS_GUEST_LDTR_ATTR, 0x100Bu);
    HvVmwrite(VMCS_GUEST_TR_ATTR, 0x100Bu);

    /* Host state: flat ring-0, dedicated stack, exit stub. */
    HvVmwrite(VMCS_HOST_CR0, Cr0);
    HvVmwrite(VMCS_HOST_CR3, Cr3);
    HvVmwrite(VMCS_HOST_CR4, Cr4);
    HvVmwrite(VMCS_HOST_IA32_PAT, Pat);
    HvVmwrite(VMCS_HOST_IA32_EFER, Efer);
    HvVmwrite(VMCS_HOST_IA32_PERF_GLOBAL, 0);
    HvVmwrite(VMCS_HOST_IA32_SYSENTER_CS, SysCs);
    HvVmwrite(VMCS_HOST_SYSENTER_ESP, SysEsp);
    HvVmwrite(VMCS_HOST_SYSENTER_EIP, SysEip);
    HvVmwrite(VMCS_HOST_RSP, C->StackTop - 8);
    HvVmwrite(VMCS_HOST_RIP, (ULONG_PTR)HvExitStub);
    HvVmwrite(VMCS_HOST_CS_SEL, Cs);
    HvVmwrite(VMCS_HOST_SS_SEL, Ss);
    HvVmwrite(VMCS_HOST_DS_SEL, Ds);
    HvVmwrite(VMCS_HOST_ES_SEL, Es);
    HvVmwrite(VMCS_HOST_FS_SEL, Fs);
    HvVmwrite(VMCS_HOST_GS_SEL, Gs);
    HvVmwrite(VMCS_HOST_TR_SEL, 0);
    HvVmwrite(VMCS_HOST_FS_BASE, 0);
    HvVmwrite(VMCS_HOST_GS_BASE, 0);
    HvVmwrite(VMCS_HOST_TR_BASE, 0);
    HvVmwrite(VMCS_HOST_GDTR_BASE, (ULONG_PTR)Gdt[2] | ((ULONG_PTR)Gdt[1] << 32));
    HvVmwrite(VMCS_HOST_IDTR_BASE, (ULONG_PTR)Idt[2] | ((ULONG_PTR)Idt[1] << 32));
    (void)Efer;
}

static void HvExitStub(void) {
    __asm__ volatile(
        "pushq %%rax\n\tpushq %%rbx\n\tpushq %%rcx\n\tpushq %%rdx\n\t"
        "pushq %%rsi\n\tpushq %%rdi\n\tpushq %%r8\n\tpushq %%r9\n\t"
        "pushq %%r10\n\tpushq %%r11\n\tpushq %%r12\n\tpushq %%r13\n\t"
        "pushq %%r14\n\tpushq %%r15\n\tpushfq\n\t"
        "call HvExitHandler\n\t"
        "popfq\n\tpopq %%r15\n\tpopq %%r14\n\tpopq %%r13\n\tpopq %%r12\n\t"
        "popq %%r11\n\tpopq %%r10\n\tpopq %%r9\n\tpopq %%r8\n\t"
        "popq %%rdi\n\tpopq %%rsi\n\tpopq %%rdx\n\tpopq %%rcx\n\t"
        "popq %%rbx\n\tpopq %%rax\n\t"
        "1: vmresume\n\t"
        "jmp 1b\n\t" ::: "memory");
}

/* Exit-stack layout in HvExitHandler: [rsp]=ret addr, +8 flags,
 * +16 r15, +24 r14, +32 r13, +40 r12, +48 r11, +56 r10, +64 r9,
 * +72 r8, +80 rdi, +88 rsi, +96 rdx, +104 rcx, +112 rbx, +120 rax. */
void HvExitHandler(void) {
    ULONG_PTR Reason;
    ULONG i;
    SPOOF_HV_PLAN *Plan = g_HvPlanPtr;
    ULONG_PTR *Stack = (ULONG_PTR *)((ULONG_PTR)0); /* placeholder, fixed below */
    (void)Stack;
    HvVmread(VMCS_VM_EXIT_REASON, &Reason);
    Reason &= 0xFFFFu;
    if (Reason == EXIT_REASON_CPUID && Plan) {
        ULONG Leaf, Subleaf;
        ULONG_PTR *Sp;
        __asm__ volatile("mov %%rsp, %0" : "=r"(Sp));
        Leaf = (ULONG)Sp[15];      /* rax */
        Subleaf = (ULONG)Sp[13];    /* rcx */
        for (i = 0; i < Plan->CpuIdCount; i++) {
            SPOOF_CPUID_LEAF *E = &Plan->CpuId[i];
            if (E->Leaf == Leaf && E->Subleaf == Subleaf) {
                if (E->RegMask & SPOOF_CPUID_REG_EAX) Sp[15] = E->Eax;
                if (E->RegMask & SPOOF_CPUID_REG_EBX) Sp[14] = E->Ebx;
                if (E->RegMask & SPOOF_CPUID_REG_ECX) Sp[13] = E->Ecx;
                if (E->RegMask & SPOOF_CPUID_REG_EDX) Sp[12] = E->Edx;
                break;
            }
        }
    } else if (Reason == EXIT_REASON_VMCALL) {
        g_SpoofHvState.Vmlaunched = 1;
    }
    (void)i;
}

static void HvLaunchCpu(ULONG Cpu) {
    HV_CPU *C = &g_Cpus[Cpu];
    ULONG_PTR VmcsPhys = C->VmcsPhys;
    ULONG_PTR RspVal = (ULONG_PTR)C->GuestStack + 4096 - 8;
    ULONG_PTR *PhysPtr = &VmcsPhys;
    ULONG_PTR *RspPtr = &RspVal;
    HvSetupVmcs(Cpu, (ULONG_PTR)HvGuestStub, RspVal);
    (void)HvLaunch(RspPtr, PhysPtr);
}

VOID SpoofHvInit(VOID) {
    ULONG_PTR Basic, Rev;
    ULONG N, i;
    g_SpoofHvState.Supported = 0;
    g_SpoofHvState.Vmlaunched = 0;
    g_SpoofHvState.Reason = 0;
    if (!HvSupported()) {
        g_SpoofHvState.Reason = STATUS_NOT_IMPLEMENTED;
        return;
    }
    Basic = HvRdMsr(MSR_IA32_VMX_BASIC);
    Rev = Basic & 0xFFFFFFFFu;
    if (((Basic >> 32) & 0x1FFFu) > 4096u) {
        g_SpoofHvState.Reason = STATUS_INVALID_PARAMETER;
        return;
    }
    N = KeQueryActiveProcessorCountEx(0);
    if (N == 0 || N > 64) {
        g_SpoofHvState.Reason = STATUS_INVALID_PARAMETER;
        return;
    }
    g_NCpus = N;
    for (i = 0; i < N; i++) {
        HV_CPU *C = &g_Cpus[i];
        ULONG_PTR Phys;
        C->AllocBase = ExAllocatePoolWithTag(NonPagedPool, 8192, HV_TAG);
        if (!C->AllocBase) { g_SpoofHvState.Reason = STATUS_UNSUCCESSFUL; return; }
        C->Vmxon = (PVOID)(((ULONG_PTR)C->AllocBase + 4095) & ~(ULONG_PTR)4095);
        *(ULONG *)C->Vmxon = (ULONG)Rev;
        C->VmxonPhys = MmGetPhysicalAddress(C->Vmxon).QuadPart;
        C->VmcsAlloc = ExAllocatePoolWithTag(NonPagedPool, 8192, HV_TAG);
        if (!C->VmcsAlloc) { g_SpoofHvState.Reason = STATUS_UNSUCCESSFUL; return; }
        C->Vmcs = (PVOID)(((ULONG_PTR)C->VmcsAlloc + 4095) & ~(ULONG_PTR)4095);
        HvZero(C->Vmcs, 4096);
        C->VmcsPhys = MmGetPhysicalAddress(C->Vmcs).QuadPart;
        C->Stack = ExAllocatePoolWithTag(NonPagedPool, 8192, HV_TAG);
        if (!C->Stack) { g_SpoofHvState.Reason = STATUS_UNSUCCESSFUL; return; }
        C->StackTop = (ULONG_PTR)C->Stack + 8192;
        C->GuestStack = ExAllocatePoolWithTag(NonPagedPool, 4096, HV_TAG);
        if (!C->GuestStack) { g_SpoofHvState.Reason = STATUS_UNSUCCESSFUL; return; }
        (void)Phys;
    }
    g_SpoofHvState.Supported = 1;
    for (i = 0; i < N; i++) {
        HV_CPU *C = &g_Cpus[i];
        ULONG_PTR P = C->VmxonPhys;
        ULONG_PTR Cr4 = HvReadCr(4);
        KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << i));
        __asm__ volatile("mov %0, %%cr4" : : "r"(Cr4 | CR4_VMXE));
        HvVmxon(&P);
        HvLaunchCpu(i);
    }
    KeRevertToUserAffinityThreadEx();
}

VOID SpoofHvUninit(VOID) {
    HvVmxoff();
    g_SpoofHvState.Vmlaunched = 0;
}

NTSTATUS SpoofHvLoadCpuidPlan(const UCHAR *Data, ULONG Length) {
    ULONG Count, i;
    if (!Data || Length < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'C' || Data[2] != 'P' || Data[3] != 'D') return STATUS_INVALID_PARAMETER;
    if (HvU32(Data + 4) != 1) return STATUS_INVALID_PARAMETER;
    Count = HvU32(Data + 8);
    if (Count > SPOOF_CPUID_MAX_ENTRIES) Count = SPOOF_CPUID_MAX_ENTRIES;
    if (Length < 12 + Count * 32) return STATUS_INVALID_PARAMETER;
    HvZero(&g_HvPlan, sizeof(g_HvPlan));
    g_HvPlan.CpuIdCount = Count;
    for (i = 0; i < Count; i++) {
        const UCHAR *E = Data + 12 + i * 32;
        g_HvPlan.CpuId[i].Leaf = HvU32(E);
        g_HvPlan.CpuId[i].Subleaf = HvU32(E + 4);
        g_HvPlan.CpuId[i].RegMask = HvU32(E + 8);
        g_HvPlan.CpuId[i].Eax = HvU32(E + 16);
        g_HvPlan.CpuId[i].Ebx = HvU32(E + 20);
        g_HvPlan.CpuId[i].Ecx = HvU32(E + 24);
        g_HvPlan.CpuId[i].Edx = HvU32(E + 28);
    }
    g_HvPlanPtr = &g_HvPlan;
    g_SpoofHvState.CpuIdCount = Count;
    return STATUS_SUCCESS;
}

static int HvFindDisplayDevice(ULONG *Bus, ULONG *Dev, ULONG *Fn) {
    ULONG BusI, DevI, FnI;
    for (BusI = 0; BusI < 256; BusI++) {
        for (DevI = 0; DevI < 32; DevI++) {
            for (FnI = 0; FnI < 8; FnI++) {
                ULONG ClassV, Hdr;
                if (FnI > 0) {
                    if (HvPciRead(BusI, DevI, 0, 0x0E, &Hdr) != STATUS_SUCCESS) break;
                    if (!(Hdr & 0x80u)) break;
                }
                if (HvPciRead(BusI, DevI, FnI, 0x0A, &ClassV) != STATUS_SUCCESS) continue;
                if (((ClassV >> 8) & 0xFFu) == 0x03u) {
                    *Bus = BusI; *Dev = DevI; *Fn = FnI; return 1;
                }
            }
        }
    }
    for (BusI = 0; BusI < 256; BusI++) {
        for (DevI = 0; DevI < 32; DevI++) {
            ULONG V;
            if (HvPciRead(BusI, DevI, 0, 0x00, &V) == STATUS_SUCCESS && V != 0xFFFFFFFFu) {
                *Bus = BusI; *Dev = DevI; *Fn = 0; return 1;
            }
        }
    }
    return 0;
}

NTSTATUS SpoofHvLoadPciPlan(const UCHAR *Data, ULONG Length) {
    ULONG Count, i;
    ULONG Bus, Dev, Fn;
    int Found;
    if (!Data || Length < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'C' || Data[2] != 'F' || Data[3] != 'G') return STATUS_INVALID_PARAMETER;
    if (HvU32(Data + 4) != 1) return STATUS_INVALID_PARAMETER;
    Count = HvU32(Data + 8);
    if (Count > SPOOF_PCI_MAX_ENTRIES) Count = SPOOF_PCI_MAX_ENTRIES;
    if (Length < 12 + Count * 12) return STATUS_INVALID_PARAMETER;
    Found = HvFindDisplayDevice(&Bus, &Dev, &Fn);
    for (i = 0; i < Count; i++) {
        const UCHAR *E = Data + 12 + i * 12;
        ULONG Addr = HvU32(E), Mask = HvU32(E + 4), Val = HvU32(E + 8);
        ULONG B = (Addr >> 16) & 0xFFFFu, D = (Addr >> 11) & 0x1Fu;
        ULONG F = (Addr >> 8) & 0x7u, Reg = Addr & 0xFFu;
        SPOOF_PCI_RESOLVED *R;
        if (B == SPOOF_PCI_WILDCARD_BUS || D == SPOOF_PCI_WILDCARD_DEV || F == SPOOF_PCI_WILDCARD_FN) {
            if (!Found) continue;
            B = Bus; D = Dev; F = Fn;
        }
        if (g_HvPlan.PciCount >= SPOOF_PCI_MAX_ENTRIES) break;
        R = &g_HvPlan.Pci[g_HvPlan.PciCount++];
        R->Bus = B; R->Dev = D; R->Fn = F; R->Reg = Reg; R->Mask = Mask; R->Value = Val;
    }
    g_SpoofHvState.PciCount = g_HvPlan.PciCount;
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvLoadUsbPlan(const UCHAR *Data, ULONG Length) {
    ULONG Count, i, Off;
    if (!Data || Length < 12) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'U' || Data[2] != 'S' || Data[3] != 'B') return STATUS_INVALID_PARAMETER;
    if (HvU32(Data + 4) != 1) return STATUS_INVALID_PARAMETER;
    Count = HvU32(Data + 8);
    if (Count > 16) Count = 16;
    HvZero(&g_UsbPlan, sizeof(g_UsbPlan));
    Off = 12;
    for (i = 0; i < Count; i++) {
        USHORT OL, NL;
        if (Off + 8 > Length) break;
        g_UsbPlan.E[i].Vid = HvU16(Data + Off);
        g_UsbPlan.E[i].Pid = HvU16(Data + Off + 2);
        OL = HvU16(Data + Off + 4); NL = HvU16(Data + Off + 6);
        Off += 8;
        if (OL > 252) OL = 252; if (NL > 252) NL = 252;
        if (Off + OL + NL > Length) break;
        HvCopy(g_UsbPlan.E[i].Orig, Data + Off, OL);
        HvCopy(g_UsbPlan.E[i].New, Data + Off + OL, NL);
        g_UsbPlan.E[i].OrigLen = OL; g_UsbPlan.E[i].NewLen = NL;
        g_UsbPlan.Count++;
        Off += OL + NL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS SpoofHvLoadGpuPlan(const UCHAR *Data, ULONG Length) {
    ULONG Count, i, Off;
    if (!Data || Length < 28) return STATUS_INVALID_PARAMETER;
    if (Data[0] != 'S' || Data[1] != 'G' || Data[2] != 'P' || Data[3] != 'U') return STATUS_INVALID_PARAMETER;
    if (HvU32(Data + 4) != 1) return STATUS_INVALID_PARAMETER;
    Count = HvU32(Data + 8);
    if (Count > 4) Count = 4;
    if (Length < 28 + Count * (4 + 256)) return STATUS_INVALID_PARAMETER;
    HvZero(&g_GpuPlan, sizeof(g_GpuPlan));
    g_GpuPlan.SubSysVid = HvU16(Data + 12);
    g_GpuPlan.SubSysDid = HvU16(Data + 14);
    g_GpuPlan.LuidLow = HvU32(Data + 20);
    g_GpuPlan.LuidHigh = HvU32(Data + 24);
    Off = 28;
    for (i = 0; i < Count; i++) {
        g_GpuPlan.AdapterIndex[i] = HvU32(Data + Off);
        HvCopy(g_GpuPlan.OldHex[i], Data + Off + 4, 128);
        HvCopy(g_GpuPlan.NewHex[i], Data + Off + 4 + 128, 128);
        g_GpuPlan.BlockCount++;
        Off += 4 + 256;
    }
    return STATUS_SUCCESS;
}

VOID SpoofHvClearPlans(VOID) {
    HvZero(&g_HvPlan, sizeof(g_HvPlan));
    g_HvPlanPtr = 0;
    HvZero(&g_UsbPlan, sizeof(g_UsbPlan));
    HvZero(&g_GpuPlan, sizeof(g_GpuPlan));
    g_SpoofHvState.CpuIdCount = 0;
    g_SpoofHvState.PciCount = 0;
}

NTSTATUS SpoofHvApplyPciPlan(VOID) {
    ULONG i;
    NTSTATUS Status = STATUS_SUCCESS;
    for (i = 0; i < g_HvPlan.PciCount; i++) {
        SPOOF_PCI_RESOLVED *R = &g_HvPlan.Pci[i];
        ULONG Cur;
        if (HvPciRead(R->Bus, R->Dev, R->Fn, R->Reg, &Cur) != STATUS_SUCCESS) continue;
        if (HvPciWrite(R->Bus, R->Dev, R->Fn, R->Reg, (Cur & ~R->Mask) | (R->Value & R->Mask)) != STATUS_SUCCESS) {
            Status = STATUS_UNSUCCESSFUL;
        }
    }
    if (g_GpuPlan.SubSysVid || g_GpuPlan.SubSysDid) {
        ULONG Bus, Dev, Fn;
        if (HvFindDisplayDevice(&Bus, &Dev, &Fn)) {
            ULONG Cur;
            if (HvPciRead(Bus, Dev, Fn, SPOOF_PCI_CFG_SUBSYS_VID, &Cur) == STATUS_SUCCESS) {
                HvPciWrite(Bus, Dev, Fn, SPOOF_PCI_CFG_SUBSYS_VID, (Cur & 0xFFFF0000u) | g_GpuPlan.SubSysVid);
            }
            if (HvPciRead(Bus, Dev, Fn, SPOOF_PCI_CFG_SUBSYS_DID, &Cur) == STATUS_SUCCESS) {
                HvPciWrite(Bus, Dev, Fn, SPOOF_PCI_CFG_SUBSYS_DID, (Cur & 0xFFFF0000u) | g_GpuPlan.SubSysDid);
            }
        }
    }
    return Status;
}

NTSTATUS SpoofHvReadConfig(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, PULONG Value) {
    if (!Value || Reg > 0xFC || (Reg & 3u)) return STATUS_INVALID_PARAMETER;
    return HvPciRead(Bus, Dev, Fn, Reg, Value);
}
NTSTATUS SpoofHvWriteConfig(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, ULONG Value) {
    if (Reg > 0xFC || (Reg & 3u)) return STATUS_INVALID_PARAMETER;
    return HvPciWrite(Bus, Dev, Fn, Reg, Value);
}

NTSTATUS SpoofHvResolveGpu(PULONG Bus, PULONG Dev, PULONG Fn) {
    if (!Bus || !Dev || !Fn) return STATUS_INVALID_PARAMETER;
    return HvFindDisplayDevice(Bus, Dev, Fn) ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

NTSTATUS SpoofHvReadConfigAddr(ULONG Addr, PULONG Value) {
    ULONG Bus = (Addr >> 16) & 0xFFFFu, Dev = (Addr >> 11) & 0x1Fu;
    ULONG Fn = (Addr >> 8) & 0x7u, Reg = Addr & 0xFFu;
    if (Bus == SPOOF_PCI_WILDCARD_BUS || Dev == SPOOF_PCI_WILDCARD_DEV ||
        Fn == SPOOF_PCI_WILDCARD_FN) {
        ULONG B, D, F;
        if (SpoofHvResolveGpu(&B, &D, &F) != STATUS_SUCCESS) return STATUS_NO_SUCH_DEVICE;
        Bus = B; Dev = D; Fn = F;
    }
    return SpoofHvReadConfig(Bus, Dev, Fn, Reg, Value);
}
NTSTATUS SpoofHvWriteConfigAddr(ULONG Addr, ULONG Value) {
    ULONG Bus = (Addr >> 16) & 0xFFFFu, Dev = (Addr >> 11) & 0x1Fu;
    ULONG Fn = (Addr >> 8) & 0x7u, Reg = Addr & 0xFFu;
    if (Bus == SPOOF_PCI_WILDCARD_BUS || Dev == SPOOF_PCI_WILDCARD_DEV ||
        Fn == SPOOF_PCI_WILDCARD_FN) {
        ULONG B, D, F;
        if (SpoofHvResolveGpu(&B, &D, &F) != STATUS_SUCCESS) return STATUS_NO_SUCH_DEVICE;
        Bus = B; Dev = D; Fn = F;
    }
    return SpoofHvWriteConfig(Bus, Dev, Fn, Reg, Value);
}

static NTSTATUS HvPciRead(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, PULONG Value) {
    ULONG Addr = 0x80000000u | ((Bus & 0xFFu) << 16) | ((Dev & 0x1Fu) << 11) | ((Fn & 7u) << 8) | (Reg & 0xFCu);
    __asm__ volatile("mov $0xCF8, %%dx\n\toutl %0, %%dx" : : "a"(Addr) : "dx");
    __asm__ volatile("mov $0xCFC, %%dx\n\tinl %%dx, %0" : "=a"(*Value) : : "dx");
    return STATUS_SUCCESS;
}
static NTSTATUS HvPciWrite(ULONG Bus, ULONG Dev, ULONG Fn, ULONG Reg, ULONG Value) {
    ULONG Addr = 0x80000000u | ((Bus & 0xFFu) << 16) | ((Dev & 0x1Fu) << 11) | ((Fn & 7u) << 8) | (Reg & 0xFCu);
    __asm__ volatile("mov $0xCF8, %%dx\n\toutl %0, %%dx" : : "a"(Addr) : "dx");
    __asm__ volatile("mov $0xCFC, %%dx\n\toutl %0, %%dx" : : "a"(Value) : "dx");
    return STATUS_SUCCESS;
}
