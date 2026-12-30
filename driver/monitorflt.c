/*
 * monitorflt.c — Monitor-class PnP code rewriting (wave 4, area 2).
 *
 * The same msfirmware.sys image is registered as a Monitor class
 * UpperFilters entry, so SpoofFilterAddDevice attaches above every monitor
 * PDO. IRP_MN_QUERY_ID answers "DISPLAY\<MFR####>" / "MONITOR\<MFR####>"
 * from the live EDID on the DDC cable; the SPMN plan (section 10) pairs the
 * real code with the spoofed one and SpoofMonitorRewrite swaps the code
 * in place in the returned buffer (old and new codes are both 7 chars).
 * Registered after storageflt's QueryIdComplete so storage rewrites run
 * first; both only touch the buffer when their plan matches.
 */
#include "spoofdrv.h"

#ifndef SPOOF_MON_TAG
#define SPOOF_MON_TAG 0x4E4F4D53u /* 'SNOM' */
#endif

#define SPOOF_MON_MAX_ENTRIES 8u

typedef struct _SPOOF_MON_ENTRY {
    UCHAR OldCode[8];
    UCHAR NewCode[8];
} SPOOF_MON_ENTRY;

typedef struct _SPOOF_MON_PLAN {
    ULONG Count;
    SPOOF_MON_ENTRY Entries[SPOOF_MON_MAX_ENTRIES];
} SPOOF_MON_PLAN, *PSPOOF_MON_PLAN;

static SPOOF_MON_PLAN * volatile g_MonPlan = 0;

static ULONG MonU32(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}
static void MonZero(void *P, ULONG Len) {
    UCHAR *B = (UCHAR *)P;
    ULONG i;
    for (i = 0; i < Len; i++) B[i] = 0;
}
static int MonEqCI(const UCHAR *A, const UCHAR *B, ULONG N) {
    ULONG i;
    for (i = 0; i < N; i++) {
        UCHAR a = A[i], b = B[i];
        if (a >= 'a' && a <= 'z') a = (UCHAR)(a - 32);
        if (b >= 'a' && b <= 'z') b = (UCHAR)(b - 32);
        if (a != b) return 0;
    }
    return 1;
}
static ULONG MonWideLen(const WCHAR *S, ULONG Cap) {
    ULONG n = 0;
    while (n < Cap && S[n] != 0) n++;
    return n;
}

VOID SpoofClearMonitorPlan(VOID) { g_MonPlan = 0; }

VOID SpoofLoadMonitorPlan(const UCHAR *Data, ULONG Length) {
    ULONG count, i;
    PSPOOF_MON_PLAN Plan;
    if (!Data || Length < 12) return;
    if (Data[0] != 'S' || Data[1] != 'P' || Data[2] != 'M' || Data[3] != 'N') return;
    if (MonU32(Data + 4) != 1) return;
    count = MonU32(Data + 8);
    if (count > SPOOF_MON_MAX_ENTRIES) count = SPOOF_MON_MAX_ENTRIES;
    if (Length < 12u + count * 16u) return;
    Plan = (PSPOOF_MON_PLAN)ExAllocatePoolWithTag(NonPagedPool, sizeof(SPOOF_MON_PLAN), SPOOF_MON_TAG);
    if (!Plan) return;
    MonZero(Plan, sizeof(SPOOF_MON_PLAN));
    for (i = 0; i < count; i++) {
        ULONG j;
        for (j = 0; j < 8; j++) {
            Plan->Entries[i].OldCode[j] = Data[12 + i * 16 + j];
            Plan->Entries[i].NewCode[j] = Data[12 + i * 16 + 8 + j];
        }
        Plan->Count++;
    }
    g_MonPlan = Plan;
}

/* Swap old -> new monitor codes in the QUERY_ID result buffer, in place.
 * Only device/hwid answers carry the codes; both are 7-char, so the buffer
 * length and NUL termination are preserved. */
VOID SpoofMonitorRewrite(PIRP_X64 Irp) {
    PSPOOF_MON_PLAN Plan = g_MonPlan;
    ULONG idType, chars, i, pos;
    WCHAR *Buf;
    if (!Plan || Plan->Count == 0) return;
    if ((LONG)Irp->IoStatus.Status < 0 || Irp->IoStatus.Information == 0) return;
    idType = SpoofCurSL(Irp)->Parameters.QueryId.IdType;
    if (idType != BUS_QUERY_DEVICE_ID && idType != BUS_QUERY_HARDWARE_IDS) return;
    Buf = (WCHAR *)Irp->IoStatus.Information;
    chars = MonWideLen(Buf, 8192);
    if (chars == 0) return;
    for (i = 0; i < Plan->Count; i++) {
        for (pos = 0; pos + 7 <= chars; pos++) {
            if (MonEqCI((const UCHAR *)Buf + pos * 2, Plan->Entries[i].OldCode, 7)) {
                ULONG j;
                for (j = 0; j < 7; j++) Buf[pos + j] = (WCHAR)Plan->Entries[i].NewCode[j];
                pos += 7;
            }
        }
    }
}
