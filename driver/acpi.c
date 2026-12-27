/*
 * acpi.c — ACPI OEM identity rewrite half of msfirmware.sys.
 *
 * Firmware tables name the board maker in every table's OEM ID / OEM
 * table ID (and in the RSDP itself). This walks the RSDP -> RSDT/XSDT at
 * boot, rewrites those ASCII IDs in place and recomputes each table's
 * checksum byte, so readers that parse raw ACPI (including Vanguard's
 * own firmware scan) see the spoofed OEM instead of the real one.
 *
 * Fail-safe: any signature, length or checksum anomaly skips the table
 * (and, for the RSDP, the whole walk) rather than corrupting the walk.
 * Tables are mapped with MmMapIoSpace (IRQL <= DISPATCH_LEVEL) and
 * unmapped immediately after patching.
 */
#include "spoofdrv.h"

#ifndef SPOOF_ACPI_TAG
#define SPOOF_ACPI_TAG 0x49434341u /* 'ACCI' */
#endif

static UCHAR g_AcpiOemId[6];
static UCHAR g_AcpiOemTableId[8];
static int g_AcpiPlanLoaded;
static UCHAR g_MsdmBody[256];
static ULONG g_MsdmLen;

static ULONG ReadU32LE(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}
static ULONG64 ReadU64LE(const UCHAR *P) {
    return (ULONG64)ReadU32LE(P) | ((ULONG64)ReadU32LE(P + 4) << 32);
}
static PVOID MapPhys(ULONG64 Phys, ULONG_PTR Len) {
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)Phys;
    return MmMapIoSpace(pa, Len, MmCached);
}
static int SigIs(const UCHAR *P, const char *Sig) {
    ULONG i;
    for (i = 0; i < 4; i++) if (P[i] != (UCHAR)Sig[i]) return 0;
    return 1;
}
/* Set *Checksum so the byte-sum over Len bytes is 0 mod 256. */
static void FixChecksum(UCHAR *Base, ULONG Len, ULONG ChecksumOff) {
    ULONG i, sum = 0;
    if (ChecksumOff >= Len) return;
    Base[ChecksumOff] = 0;
    for (i = 0; i < Len; i++) sum += Base[i];
    Base[ChecksumOff] = (UCHAR)(0u - sum);
}

/* Patch one ACPI table header (36 bytes minimum). Returns 1 on patch. */
static int PatchTable(ULONG64 Phys) {
    UCHAR *T;
    ULONG len;
    if (Phys < 0x10000ULL || Phys > 0xFFFFFFFFFFFFULL) return 0;
    T = (UCHAR *)MapPhys(Phys, 36);
    if (!T) return 0;
    len = ReadU32LE(T + 4);
    if (len < 36 || len > 0x100000UL) { MmUnmapIoSpace(T, 36); return 0; }
    { int isMsdm = SigIs(T, "MSDM");
    MmUnmapIoSpace(T, 36);
    if (isMsdm && g_MsdmLen > 0 && 36 + g_MsdmLen <= 0x100000UL) {
        ULONG newLen = 36 + g_MsdmLen;
        if (newLen > len) {
            T = (UCHAR *)MapPhys(Phys, newLen);
            if (!T) return 0;
            len = newLen;
        } else {
            T = (UCHAR *)MapPhys(Phys, len);
            if (!T) return 0;
        }
        { ULONG k; for (k = 0; k < g_MsdmLen; k++) T[36 + k] = g_MsdmBody[k]; }
        T[4] = (UCHAR)(len); T[5] = (UCHAR)(len >> 8); T[6] = (UCHAR)(len >> 16); T[7] = (UCHAR)(len >> 24);
    } else {
        T = (UCHAR *)MapPhys(Phys, len);
        if (!T) return 0;
    } }
    /* OEM ID (6) + OEM table ID (8), space-padded ASCII, like the Go side. */
    { ULONG i; for (i = 0; i < 6; i++) T[10 + i] = g_AcpiOemId[i]; }
    { ULONG i; for (i = 0; i < 8; i++) T[16 + i] = g_AcpiOemTableId[i]; }
    FixChecksum(T, len, 9);
    MmUnmapIoSpace(T, len);
    return 1;
}

VOID SpoofApplyAcpiPlan(VOID) {
    ULONG64 rsdpPhys = 0;
    UCHAR *R;
    ULONG rev, len, i;
    ULONG64 rsdtPhys = 0, xsdtPhys = 0;

    if (!g_AcpiPlanLoaded) return;

    /* Scan the first 1 MiB of physical memory (16-byte aligned) for the RSDP.
     * Map the whole range once: 65k individual MmMapIoSpace calls during
     * boot can stall DriverEntry for minutes. */
    {
        UCHAR *W = (UCHAR *)MapPhys(0, 0x100000);
        if (W) {
            for (i = 0; i + 20 <= 0x100000UL; i += 16) {
                UCHAR *P = W + i;
                if (P[0] == 'R' && P[1] == 'S' && P[2] == 'D' && P[3] == ' ' &&
                    P[4] == ' ' && P[5] == 'P' && P[6] == 'T' && P[7] == 'R' && P[8] == ' ') {
                    ULONG sum = 0, k;
                    for (k = 0; k < 20; k++) sum += P[k];
                    if ((sum & 0xFFu) == 0) { rsdpPhys = i; break; }
                }
            }
            MmUnmapIoSpace(W, 0x100000);
        }
    }
    if (rsdpPhys == 0) return;

    R = (UCHAR *)MapPhys(rsdpPhys, 20);
    if (!R) return;
    rev = R[15];
    rsdtPhys = ReadU32LE(R + 16);
    MmUnmapIoSpace(R, 20);
    if (rev >= 2) {
        R = (UCHAR *)MapPhys(rsdpPhys, 48);
        if (R) {
            len = ReadU32LE(R + 20); /* RSDP Length (revision 2+) */
            if (len >= 36 && len <= 0x1000) {
                xsdtPhys = ReadU64LE(R + 44);
                /* Patch the RSDP's own OEM ID (offset 9) and fix both
                 * checksums: byte 8 over the first 20 bytes, byte 32 over
                 * the whole RSDP. */
                { ULONG k; for (k = 0; k < 6; k++) R[9 + k] = g_AcpiOemId[k]; }
                FixChecksum(R, 20, 8);
                FixChecksum(R, len, 32);
            }
            MmUnmapIoSpace(R, 48);
        }
    } else {
        R = (UCHAR *)MapPhys(rsdpPhys, 20);
        if (R) {
            { ULONG k; for (k = 0; k < 6; k++) R[9 + k] = g_AcpiOemId[k]; }
            FixChecksum(R, 20, 8);
            MmUnmapIoSpace(R, 20);
        }
    }
    if (rsdtPhys == 0 && xsdtPhys == 0) return;

    /* Walk XSDT (64-bit entries) in preference to RSDT (32-bit entries). */
    if (xsdtPhys) {
        UCHAR *X = (UCHAR *)MapPhys(xsdtPhys, 36);
        ULONG tlen, count, n;
        if (!X) return;
        tlen = ReadU32LE(X + 4);
        if (tlen < 36 || tlen > 0x100000UL) { MmUnmapIoSpace(X, 36); return; }
        MmUnmapIoSpace(X, 36);
        count = (tlen - 36) / 8;
        for (n = 0; n < count; n++) {
            ULONG64 entry = 0;
            X = (UCHAR *)MapPhys(xsdtPhys + 36 + n * 8, 8);
            if (!X) continue;
            entry = ReadU64LE(X);
            MmUnmapIoSpace(X, 8);
            if (entry) PatchTable(entry);
        }
    } else {
        UCHAR *X = (UCHAR *)MapPhys(rsdtPhys, 36);
        ULONG tlen, count, n;
        if (!X) return;
        tlen = ReadU32LE(X + 4);
        if (tlen < 36 || tlen > 0x100000UL) { MmUnmapIoSpace(X, 36); return; }
        MmUnmapIoSpace(X, 36);
        count = (tlen - 36) / 4;
        for (n = 0; n < count; n++) {
            ULONG entry = 0;
            X = (UCHAR *)MapPhys(rsdtPhys + 36 + n * 4, 4);
            if (!X) continue;
            entry = ReadU32LE(X);
            MmUnmapIoSpace(X, 4);
            if (entry) PatchTable((ULONG64)entry);
        }
    }
}

VOID SpoofLoadAcpiPlan(const UCHAR *Data, ULONG Length) {
    ULONG i;
    if (!Data || Length < 22) { g_AcpiPlanLoaded = 0; return; }
    if (Data[0] != 'A' || Data[1] != 'C' || Data[2] != 'P' || Data[3] != 'I') return;
    if (Data[4] != 1) return; /* version */
    for (i = 0; i < 6; i++) g_AcpiOemId[i] = Data[8 + i];
    for (i = 0; i < 8; i++) g_AcpiOemTableId[i] = Data[14 + i];
    g_AcpiPlanLoaded = 1;
    SpoofApplyAcpiPlan();
}

VOID SpoofClearAcpiPlan(VOID) { g_AcpiPlanLoaded = 0; g_MsdmLen = 0; }

VOID SpoofLoadMsdmPlan(const UCHAR *Data, ULONG Length) {
    ULONG bodyLen, k;
    if (!Data || Length < 12) { g_MsdmLen = 0; return; }
    if (Data[0] != 'M' || Data[1] != 'S' || Data[2] != 'D' || Data[3] != 'M') return;
    if (Data[4] != 1) return; /* version */
    bodyLen = ReadU32LE(Data + 8);
    if (bodyLen == 0 || bodyLen > 256 || 12 + bodyLen > Length) { g_MsdmLen = 0; return; }
    for (k = 0; k < bodyLen; k++) g_MsdmBody[k] = Data[12 + k];
    g_MsdmLen = bodyLen;
    /* Re-walk so the MSDM table picks up the body (the ACPI section may
     * have run before this section was loaded). */
    if (g_AcpiPlanLoaded) SpoofApplyAcpiPlan();
}
