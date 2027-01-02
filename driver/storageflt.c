/*
 * storageflt.c — disk identity filter half of msfirmware.sys.
 *
 * Registered as a DiskDrive class upper filter (UpperFilters). It attaches
 * above every disk FDO at boot and rewrites the identity the storage stack
 * returns: STORAGE_DEVICE_DESCRIPTOR (Win32_DiskDrive / Get-PhysicalDisk /
 * wmic), SCSI INQUIRY (standard, VPD 0x80 serial), ATA IDENTIFY (via ATA
 * pass-through), NVMe Identify Controller data (protocol-specific query and
 * IOCTL_STORAGE_PROTOCOL_COMMAND), and PnP query-id strings (IRP_MN_QUERY_ID)
 * so instance paths / hardware IDs carry the spoofed model and serial too.
 *
 * Requests are passed straight down; a completion routine rewrites the
 * returned buffer using the plan stored in the driver's service-key
 * "DriverData" value (SPST section). Entries are matched against the real
 * identity the hardware reports, never by disk index, so a request can only
 * ever be rewritten by the entry that describes that exact drive.
 */
#include "spoofdrv.h"

#ifndef SPOOF_IO_TAG
#define SPOOF_IO_TAG   0x4F49534Du /* 'MSIO' */
#endif
#ifndef SPOOF_PLAN_TAG
#define SPOOF_PLAN_TAG 0x4E4C5350u /* 'PSLN' */
#endif

/* ---- little-endian scalar readers (buffers may be unaligned) ---- */
static ULONG FltU32(const UCHAR *P) {
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}
static USHORT FltU16(const UCHAR *P) {
    return (USHORT)((ULONG)P[0] | ((ULONG)P[1] << 8));
}
static ULONG64 FltU64(const UCHAR *P) {
    return (ULONG64)FltU32(P) | ((ULONG64)FltU32(P + 4) << 32);
}
static ULONG FltMin(ULONG A, ULONG B) { return A < B ? A : B; }

static void FltZero(void *P, ULONG Len) {
    UCHAR *B = (UCHAR *)P;
    ULONG i;
    for (i = 0; i < Len; i++) B[i] = 0;
}

static char FltUpper(char C) {
    if (C >= 'a' && C <= 'z') return (char)(C - 32);
    return C;
}
static int FltIsSpace(char C) {
    return C == ' ' || C == '\t' || C == '\r' || C == '\n';
}
static ULONG FltStrLen(const char *S) {
    ULONG n = 0;
    while (S[n]) n++;
    return n;
}
static void FltCopyStr(char *Dst, ULONG DstSize, const char *Src) {
    ULONG i = 0;
    if (DstSize == 0) return;
    while (Src[i] && i + 1 < DstSize) { Dst[i] = Src[i]; i++; }
    Dst[i] = 0;
}

/* Copy src[0..srcLen) into dst (dstSize incl NUL), trimming ASCII spaces at
 * both ends and stopping at an embedded NUL. */
static void FltCopyTrim(char *Dst, ULONG DstSize, const char *Src, ULONG SrcLen) {
    ULONG s = 0, e = SrcLen, n = 0;
    if (DstSize == 0) return;
    while (s < e && Src[s] != 0 && FltIsSpace(Src[s])) s++;
    while (e > s && (Src[e - 1] == 0 || FltIsSpace(Src[e - 1]))) e--;
    while (s + n < e && n + 1 < DstSize) { Dst[n] = Src[s + n]; n++; }
    Dst[n] = 0;
}
static void FltTrimInPlace(char *S) {
    ULONG len = FltStrLen(S), s = 0, e = len, i;
    while (s < e && FltIsSpace(S[s])) s++;
    while (e > s && FltIsSpace(S[e - 1])) e--;
    for (i = 0; i < e - s; i++) S[i] = S[s + i];
    S[e - s] = 0;
}
static int FltAsciiEqTrim(const char *A, const char *B) {
    ULONG ia = 0, ib = 0, ea, eb;
    while (FltIsSpace(A[ia])) ia++;
    while (FltIsSpace(B[ib])) ib++;
    ea = FltStrLen(A); while (ea > ia && FltIsSpace(A[ea - 1])) ea--;
    eb = FltStrLen(B); while (eb > ib && FltIsSpace(B[eb - 1])) eb--;
    if (ea - ia != eb - ib) return 0;
    while (ia < ea) {
        if (FltUpper(A[ia]) != FltUpper(B[ib])) return 0;
        ia++; ib++;
    }
    return 1;
}
/* True when either string is a prefix of the other (length >= minLen). */
static int FltAsciiPrefix(const char *A, const char *B, ULONG minLen) {
    ULONG la = FltStrLen(A), lb = FltStrLen(B), n, i;
    if (la == 0 || lb == 0) return 0;
    n = la < lb ? la : lb;
    if (n < minLen) return 0;
    for (i = 0; i < n; i++) {
        if (FltUpper(A[i]) != FltUpper(B[i])) return 0;
    }
    return 1;
}

/* ---- plan storage (immutable once published; old plan leaked on replace) ---- */

static SPOOF_STORAGE_PLAN * volatile g_StoragePlan = 0;

VOID SpoofClearStoragePlan(VOID) {
    g_StoragePlan = 0;
}

VOID SpoofLoadStoragePlan(const UCHAR *Data, ULONG Length) {
    ULONG count, ver, i;
    SPOOF_STORAGE_PLAN *Plan;
    if (!Data || Length < 12) return;
    if (Data[0] != 'S' || Data[1] != 'P' || Data[2] != 'S' || Data[3] != 'T') return;
    ver = FltU32(Data + 4);
    if (ver != 2) return;
    count = FltU32(Data + 8);
    if (count > SPOOF_MAX_STORAGE_ENTRIES) count = SPOOF_MAX_STORAGE_ENTRIES;
    if (Length < 12 + count * (ULONG)sizeof(SPOOF_STORAGE_ENTRY)) return;
    Plan = (SPOOF_STORAGE_PLAN *)ExAllocatePoolWithTag(NonPagedPool, sizeof(SPOOF_STORAGE_PLAN), SPOOF_PLAN_TAG);
    if (!Plan) return;
    FltZero(Plan, sizeof(SPOOF_STORAGE_PLAN));
    Plan->Count = count;
    {
        const UCHAR *Src = Data + 12;
        UCHAR *Dst = (UCHAR *)Plan->Entries;
        ULONG n = count * (ULONG)sizeof(SPOOF_STORAGE_ENTRY);
        for (i = 0; i < n; i++) Dst[i] = Src[i];
    }
    g_StoragePlan = Plan; /* single aligned pointer store; old plan stays valid for readers */
}

static const SPOOF_STORAGE_ENTRY *PlanEntry(ULONG slot) {
    SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
    if (!Plan || slot == 0 || slot > Plan->Count) return 0;
    return &Plan->Entries[slot - 1];
}

/* ---- USB serial plan, GPU/EDID plan (sections 6 and 7) ---- */

typedef struct _SPOOF_USB_ENTRY {
    USHORT Vid;
    USHORT Pid;
    USHORT OrigLen; /* UTF-16LE bytes */
    USHORT NewLen;
    UCHAR Orig[SPOOF_USB_DESC_MAX];
    UCHAR New[SPOOF_USB_DESC_MAX];
} SPOOF_USB_ENTRY;

typedef struct _SPOOF_USB_PLAN {
    ULONG Count;
    SPOOF_USB_ENTRY Entries[SPOOF_USB_MAX_ENTRIES];
} SPOOF_USB_PLAN;

typedef struct _SPOOF_GPU_PLAN {
    ULONG Count;
    USHORT SubSysVid;
    USHORT SubSysDid;
} SPOOF_GPU_PLAN;

static SPOOF_USB_PLAN * volatile g_UsbPlan = 0;
static SPOOF_GPU_PLAN * volatile g_GpuPlan = 0;

ULONG SpoofUsbPlanCount(VOID) {
    SPOOF_USB_PLAN *P = g_UsbPlan;
    return P ? P->Count : 0;
}
ULONG SpoofGpuPlanCount(VOID) {
    SPOOF_GPU_PLAN *P = g_GpuPlan;
    if (!P) return 0;
    return P->Count + ((P->SubSysVid || P->SubSysDid) ? 1u : 0u);
}
VOID SpoofClearUsbPlan(VOID) { g_UsbPlan = 0; }
VOID SpoofClearGpuPlan(VOID) { g_GpuPlan = 0; }

VOID SpoofLoadUsbPlan(const UCHAR *Data, ULONG Length) {
    ULONG count, i, off;
    if (!Data || Length < 12) return;
    if (Data[0] != 'S' || Data[1] != 'U' || Data[2] != 'S' || Data[3] != 'B') return;
    if (FltU32(Data + 4) != 1) return;
    count = FltU32(Data + 8);
    if (count > SPOOF_USB_MAX_ENTRIES) count = SPOOF_USB_MAX_ENTRIES;
    {
        SPOOF_USB_PLAN *Plan = (SPOOF_USB_PLAN *)ExAllocatePoolWithTag(NonPagedPool,
            sizeof(SPOOF_USB_PLAN), SPOOF_PLAN_TAG);
        if (!Plan) return;
        FltZero(Plan, sizeof(SPOOF_USB_PLAN));
        off = 12;
        for (i = 0; i < count; i++) {
            USHORT olen, nlen;
            if (off + 8 > Length) break;
            olen = FltU16(Data + off + 4);
            nlen = FltU16(Data + off + 6);
            off += 8;
            if (off + olen + nlen > Length) break;
            if (olen > SPOOF_USB_DESC_MAX || nlen > SPOOF_USB_DESC_MAX) {
                off += olen + nlen;
                continue;
            }
            Plan->Entries[Plan->Count].Vid = FltU16(Data + off - 8);
            Plan->Entries[Plan->Count].Pid = FltU16(Data + off - 6);
            Plan->Entries[Plan->Count].OrigLen = olen;
            Plan->Entries[Plan->Count].NewLen = nlen;
            {
                PUCHAR E = Plan->Entries[Plan->Count].Orig;
                PUCHAR N = Plan->Entries[Plan->Count].New;
                ULONG j;
                for (j = 0; j < olen; j++) E[j] = Data[off + j];
                for (j = 0; j < nlen; j++) N[j] = Data[off + olen + j];
            }
            Plan->Count++;
            off += olen + nlen;
        }
        g_UsbPlan = Plan;
    }
}

VOID SpoofLoadGpuPlan(const UCHAR *Data, ULONG Length) {
    ULONG count;
    if (!Data || Length < 28) return;
    if (Data[0] != 'S' || Data[1] != 'G' || Data[2] != 'P' || Data[3] != 'U') return;
    if (FltU32(Data + 4) != 1) return;
    count = FltU32(Data + 8);
    /* The filter consumes the plan's count and subsystem IDs only — the EDID
     * block bytes are the registry applier's business. Validate the wire
     * length (header 12 + tail 16 + count x 260) so a truncated section
     * cannot under-report its blocks; reject rather than half-load. */
    if (count > SPOOF_GPU_MAX_BLOCKS) count = SPOOF_GPU_MAX_BLOCKS;
    if (Length < 12u + 16u + count * 260u) return;
    {
        SPOOF_GPU_PLAN *Plan = (SPOOF_GPU_PLAN *)ExAllocatePoolWithTag(NonPagedPool,
            sizeof(SPOOF_GPU_PLAN), SPOOF_PLAN_TAG);
        if (!Plan) return;
        FltZero(Plan, sizeof(SPOOF_GPU_PLAN));
        Plan->Count = count;
        Plan->SubSysVid = FltU16(Data + 12);
        Plan->SubSysDid = FltU16(Data + 14);
        g_GpuPlan = Plan;
    }
}

/* Match a storage entry against the real drive identity. Serial matches (exact, then
 * prefix for space/truncation differences) win over model matches. Returns
 * the 1-based slot, or 0. */
static ULONG MatchIdentity(const char *serial, const char *model) {
    SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
    ULONG i;
    if (!Plan) return 0;
    if (serial && serial[0]) {
        for (i = 0; i < Plan->Count; i++) {
            const char *os = Plan->Entries[i].OldSerial;
            if (os[0] && FltAsciiEqTrim(serial, os)) return i + 1;
        }
        for (i = 0; i < Plan->Count; i++) {
            const char *os = Plan->Entries[i].OldSerial;
            if (os[0] && FltAsciiPrefix(serial, os, 6)) return i + 1;
        }
    }
    if (model && model[0]) {
        for (i = 0; i < Plan->Count; i++) {
            const char *om = Plan->Entries[i].OldModel;
            if (om[0] && FltAsciiEqTrim(model, om)) return i + 1;
        }
        for (i = 0; i < Plan->Count; i++) {
            const char *om = Plan->Entries[i].OldModel;
            if (om[0] && FltAsciiPrefix(model, om, 8)) return i + 1;
        }
    }
    return 0;
}

/* ---- helpers that write spoofed values into fixed-width slot formats ---- */

/* Pick the new value or keep the old when the plan leaves it empty. */
static void PickField(char *Dst, ULONG DstSize, const char *NewVal, const char *OldVal) {
    if (NewVal && NewVal[0]) FltCopyStr(Dst, DstSize, NewVal);
    else FltCopyStr(Dst, DstSize, OldVal ? OldVal : "");
}

/* Space-pad val into a fixed-width ASCII field (e.g. SCSI INQUIRY, NVMe
 * identify). Truncates to width. */
static void PutSpaced(char *Dst, ULONG Width, const char *Val) {
    ULONG i = 0;
    while (i < Width && Val[i]) { Dst[i] = Val[i]; i++; }
    while (i < Width) { Dst[i] = ' '; i++; }
}

/* ---- STORAGE_DEVICE_DESCRIPTOR rewrite ---- */

static void ExtractCStr(const char *Buf, ULONG Limit, ULONG Off, char *Dst, ULONG DstSize) {
    ULONG i = 0;
    if (DstSize == 0) return;
    Dst[0] = 0;
    if (Off == 0 || Off >= Limit) return;
    while (Off + i < Limit && Buf[Off + i] != 0 && i + 1 < DstSize) {
        Dst[i] = Buf[Off + i];
        i++;
    }
    Dst[i] = 0;
    FltTrimInPlace(Dst);
}

/* Rewrite a STORAGE_DEVICE_DESCRIPTOR in place. Returns the (possibly new)
 * Information length. */
static ULONG RewriteDeviceDescriptor(PDEVICE_OBJECT_X64 Fdo, UCHAR *Buf, ULONG OutLen, ULONG InfoLen) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    ULONG limit = OutLen;
    ULONG serialOff, modelOff, revOff, vendorOff;
    char oldVendor[64], oldModel[128], oldRev[32], oldSerial[64];
    char newVendor[64], newModel[128], newRev[32], newSerial[64];
    const SPOOF_STORAGE_ENTRY *E;
    ULONG slot, rawLen, need, off;
    UCHAR hdr[0x24];
    ULONG i;

    /* Trust only the output buffer capacity and the descriptor's own Size
     * field, never IoStatus.Information (varies by Windows version/provider). */
    if (limit < 0x24) return InfoLen;
    if (FltU32(Buf + 4) >= 0x24 && FltU32(Buf + 4) < limit) limit = FltU32(Buf + 4);
    if (limit < 0x24) return InfoLen;

    vendorOff = FltU32(Buf + 0x0C);
    modelOff = FltU32(Buf + 0x10);
    revOff = FltU32(Buf + 0x14);
    serialOff = FltU32(Buf + 0x18);
    ExtractCStr((const char *)Buf, limit, vendorOff, oldVendor, sizeof(oldVendor));
    ExtractCStr((const char *)Buf, limit, modelOff, oldModel, sizeof(oldModel));
    ExtractCStr((const char *)Buf, limit, revOff, oldRev, sizeof(oldRev));
    ExtractCStr((const char *)Buf, limit, serialOff, oldSerial, sizeof(oldSerial));

    slot = 0;
    if (Ext && Ext->StorageSlot) {
        slot = Ext->StorageSlot;
        if (!PlanEntry(slot)) slot = 0;
    }
    if (slot == 0) {
        slot = MatchIdentity(oldSerial, oldModel);
        if (slot != 0 && Ext) Ext->StorageSlot = slot;
    }
    if (slot == 0) return InfoLen;
    E = PlanEntry(slot);
    if (!E) return InfoLen;

    PickField(newVendor, sizeof(newVendor), E->NewVendor, oldVendor);
    PickField(newModel, sizeof(newModel), E->NewModel, oldModel);
    PickField(newRev, sizeof(newRev), E->NewFirmware, oldRev);
    PickField(newSerial, sizeof(newSerial), E->NewSerial, oldSerial);

    /* BusType (STORAGE_BUS_TYPE enum at descriptor offset 0x1C). */
    if (E->NewBusType != 0 && OutLen >= 0x20) {
        Buf[0x1C] = E->NewBusType;
        Buf[0x1D] = 0; Buf[0x1E] = 0; Buf[0x1F] = 0;
    }

    rawLen = FltU32(Buf + 0x20);
    if (rawLen > limit - 0x24) rawLen = limit - 0x24;
    need = 0x24 + rawLen +
        (FltStrLen(newVendor) ? FltStrLen(newVendor) + 1 : 0) +
        (FltStrLen(newModel) ? FltStrLen(newModel) + 1 : 0) +
        (FltStrLen(newRev) ? FltStrLen(newRev) + 1 : 0) +
        (FltStrLen(newSerial) ? FltStrLen(newSerial) + 1 : 0);

    if (need <= OutLen) {
        for (i = 0; i < 0x24; i++) hdr[i] = Buf[i];
        off = 0x24 + rawLen;
        for (i = 0; i < 0x24; i++) Buf[i] = hdr[i];
        /* Raw properties stay at 0x24..0x24+rawLen (unchanged). */
        {
            ULONG vOff = 0, mOff = 0, rOff = 0, sOff = 0;
            const char *strs[4];
            ULONG *offs[4];
            ULONG k;
            strs[0] = newVendor;  offs[0] = &vOff;
            strs[1] = newModel;   offs[1] = &mOff;
            strs[2] = newRev;     offs[2] = &rOff;
            strs[3] = newSerial;  offs[3] = &sOff;
            for (k = 0; k < 4; k++) {
                ULONG n = FltStrLen(strs[k]), j;
                if (n == 0) { *offs[k] = 0; continue; }
                *offs[k] = off;
                for (j = 0; j <= n; j++) Buf[off + j] = (UCHAR)strs[k][j];
                off += n + 1;
            }
            {
                UCHAR *W = Buf;
                W[0x0C] = (UCHAR)(vOff); W[0x0D] = (UCHAR)(vOff >> 8); W[0x0E] = (UCHAR)(vOff >> 16); W[0x0F] = (UCHAR)(vOff >> 24);
                W[0x10] = (UCHAR)(mOff); W[0x11] = (UCHAR)(mOff >> 8); W[0x12] = (UCHAR)(mOff >> 16); W[0x13] = (UCHAR)(mOff >> 24);
                W[0x14] = (UCHAR)(rOff); W[0x15] = (UCHAR)(rOff >> 8); W[0x16] = (UCHAR)(rOff >> 16); W[0x17] = (UCHAR)(rOff >> 24);
                W[0x18] = (UCHAR)(sOff); W[0x19] = (UCHAR)(sOff >> 8); W[0x1A] = (UCHAR)(sOff >> 16); W[0x1B] = (UCHAR)(sOff >> 24);
                W[0x04] = (UCHAR)(off); W[0x05] = (UCHAR)(off >> 8); W[0x06] = (UCHAR)(off >> 16); W[0x07] = (UCHAR)(off >> 24);
            }
        }
        return off;
    }

    /* Fallback: output buffer too small to rebuild. Overwrite the existing
     * slots in place, truncating new values to their old slot lengths. */
    {
        struct { ULONG Off; const char *NewVal; } fields[4];
        ULONG k;
        fields[0].Off = vendorOff; fields[0].NewVal = newVendor;
        fields[1].Off = modelOff;  fields[1].NewVal = newModel;
        fields[2].Off = revOff;    fields[2].NewVal = newRev;
        fields[3].Off = serialOff; fields[3].NewVal = newSerial;
        for (k = 0; k < 4; k++) {
            if (fields[k].Off == 0 || fields[k].Off >= limit) continue;
            {
                ULONG oldLen = 0, newLen, j;
                while (fields[k].Off + oldLen < limit && Buf[fields[k].Off + oldLen] != 0) oldLen++;
                newLen = FltStrLen(fields[k].NewVal);
                if (newLen > oldLen) newLen = oldLen;
                for (j = 0; j < newLen; j++) Buf[fields[k].Off + j] = (UCHAR)fields[k].NewVal[j];
                if (fields[k].Off + newLen < limit) Buf[fields[k].Off + newLen] = 0;
            }
        }
    }
    return InfoLen;
}

/* ---- generic ASCII token replace (STORAGE_DEVICE_ID_DESCRIPTOR etc.) ---- */

/* Replace old token with new token inside buf when the old token fits; pads
 * the remainder of the old span with spaces when new is shorter. Never grows
 * the buffer. Returns 1 when something was replaced. */
static int ReplaceAsciiToken(UCHAR *Buf, ULONG Len, const char *OldTok, const char *NewTok) {
    ULONG oldLen = FltStrLen(OldTok), newLen = FltStrLen(NewTok), i, j;
    if (oldLen == 0 || newLen == 0 || newLen > oldLen || oldLen > Len) return 0;
    for (i = 0; i + oldLen <= Len; i++) {
        for (j = 0; j < oldLen; j++) {
            if (FltUpper((char)Buf[i + j]) != FltUpper(OldTok[j])) break;
        }
        if (j == oldLen) {
            for (j = 0; j < newLen; j++) Buf[i + j] = (UCHAR)NewTok[j];
            for (j = newLen; j < oldLen; j++) Buf[i + j] = ' ';
            return 1;
        }
    }
    return 0;
}

static int RewriteTokenBuffer(PUCHAR Buf, ULONG Len, const SPOOF_STORAGE_ENTRY *E) {
    int changed = 0;
    if (!E) return 0;
    if (E->OldSerial[0] && E->NewSerial[0]) changed |= ReplaceAsciiToken(Buf, Len, E->OldSerial, E->NewSerial);
    if (E->OldModel[0] && E->NewModel[0]) changed |= ReplaceAsciiToken(Buf, Len, E->OldModel, E->NewModel);
    if (E->OldFirmware[0] && E->NewFirmware[0]) changed |= ReplaceAsciiToken(Buf, Len, E->OldFirmware, E->NewFirmware);
    return changed;
}

/* ---- NVMe Identify Controller rewrite ----
 * The identify payload is 4096 bytes: serial[20] @4, model[40] @24,
 * firmware[8] @64, all ASCII space-padded. Locate the real serial in the
 * buffer (robust against differing offsets in query wrappers) and rewrite the
 * three adjacent fields. */
static int RewriteNvmeBuffer(PUCHAR Buf, ULONG Len) {
    SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
    ULONG i;
    if (!Plan || Len < 72) return 0;
    for (i = 0; i < Plan->Count; i++) {
        const SPOOF_STORAGE_ENTRY *E = &Plan->Entries[i];
        char oldSer[SPOOF_STORAGE_SERIAL_MAX + 1];
        ULONG olen, pos;
        int found = 0;
        FltCopyTrim(oldSer, sizeof(oldSer), E->OldSerial, FltStrLen(E->OldSerial));
        olen = FltStrLen(oldSer);
        if (olen < 3 || olen > 20) continue;
        for (pos = 0; pos + 68 <= Len; pos++) {
            ULONG j;
            for (j = 0; j < olen; j++) {
                if (FltUpper((char)Buf[pos + j]) != FltUpper(oldSer[j])) break;
            }
            if (j != olen) continue;
            /* The rest of the 20-byte serial field must be space padding (or
             * NUL), proving we are at a field start, not an incidental hit. */
            for (j = olen; j < 20; j++) {
                if (Buf[pos + j] != ' ' && Buf[pos + j] != 0) break;
            }
            if (j != 20) continue;
            found = 1;
            break;
        }
        if (!found) continue;
        {
            char val[SPOOF_STORAGE_SERIAL_MAX + 1];
            PickField(val, sizeof(val), E->NewSerial, E->OldSerial);
            PutSpaced((char *)Buf + pos, 20, val);
            PutSpaced((char *)Buf + pos + 20, 40, E->NewModel[0] ? E->NewModel : E->OldModel);
            PutSpaced((char *)Buf + pos + 60, 8, E->NewFirmware[0] ? E->NewFirmware : E->OldFirmware);
        }
        return 1;
    }
    return 0;
}

/* ---- SCSI pass-through (INQUIRY / VPD 0x80) ---- */

static void RewriteScsiInquiry(PDEVICE_OBJECT_X64 Fdo, UCHAR *Data, ULONG Len) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    const SPOOF_STORAGE_ENTRY *E;
    char oldModel[32], oldRev[16], newModel[64], newRev[16];
    ULONG slot;

    if (Len < 36) return;
    FltCopyTrim(oldModel, sizeof(oldModel), (const char *)Data + 16, 16);
    FltCopyTrim(oldRev, sizeof(oldRev), (const char *)Data + 32, 4);
    slot = 0;
    if (Ext && Ext->StorageSlot) slot = Ext->StorageSlot;
    if (slot == 0 || !PlanEntry(slot)) {
        slot = MatchIdentity("", oldModel);
        if (slot != 0 && Ext) Ext->StorageSlot = slot;
    }
    E = PlanEntry(slot);
    if (!E) return;
    PickField(newModel, sizeof(newModel), E->NewModel, oldModel);
    PickField(newRev, sizeof(newRev), E->NewFirmware, oldRev);
    PutSpaced((char *)Data + 16, 16, newModel);
    PutSpaced((char *)Data + 32, 4, newRev);
    if (E->NewVendor[0]) PutSpaced((char *)Data + 8, 8, E->NewVendor);
}

static void RewriteScsiVpd80(PDEVICE_OBJECT_X64 Fdo, UCHAR *Data, ULONG Len) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    const SPOOF_STORAGE_ENTRY *E;
    char oldSerial[64], newSerial[64];
    ULONG pageLen, slot, newLen;

    if (Len < 4) return;
    pageLen = Data[3];
    if (pageLen > Len - 4) pageLen = Len - 4;
    FltCopyTrim(oldSerial, sizeof(oldSerial), (const char *)Data + 4, pageLen);
    slot = MatchIdentity(oldSerial, "");
    if (slot == 0 && Ext && Ext->StorageSlot) slot = Ext->StorageSlot;
    E = PlanEntry(slot);
    if (!E) return;
    if (slot != 0 && Ext) Ext->StorageSlot = slot;
    if (!E->NewSerial[0]) return;
    FltCopyStr(newSerial, sizeof(newSerial), E->NewSerial);
    newLen = FltStrLen(newSerial);
    if (newLen <= pageLen) {
        ULONG i;
        for (i = 0; i < newLen; i++) Data[4 + i] = (UCHAR)newSerial[i];
        for (i = newLen; i < pageLen; i++) Data[4 + i] = ' ';
    } else if (newLen <= 255 && 4 + newLen <= Len) {
        ULONG i;
        for (i = 0; i < newLen; i++) Data[4 + i] = (UCHAR)newSerial[i];
        Data[3] = (UCHAR)newLen;
    }
}

/* SCSI VPD page 0x83 (Device Identification): rewrite the serial token inside
 * ASCII/UTF-8 designators in place, padding shorter replacements with spaces
 * (the descriptor and page length fields stay unchanged). Matches all plan
 * entries when no storage slot has been learned yet. */
static void RewriteScsiVpd83(PDEVICE_OBJECT_X64 Fdo, UCHAR *Data, ULONG Len) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    ULONG pageLen, pos, end;
    if (Len < 4 || Data[1] != 0x83) return;
    pageLen = ((ULONG)Data[2] << 8) | Data[3];
    if (pageLen > Len - 4) pageLen = Len - 4;
    end = 4 + pageLen;
    pos = 4;
    while (pos + 4 <= end) {
        ULONG codeSet = Data[pos] & 0x0F;
        ULONG idLen = Data[pos + 3];
        UCHAR *id = Data + pos + 4;
        if (pos + 4 + idLen > end) break;
        if (codeSet == 2 || codeSet == 3) {
            SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
            const SPOOF_STORAGE_ENTRY *E = 0;
            if (Ext && Ext->StorageSlot) E = PlanEntry(Ext->StorageSlot);
            if (E && RewriteTokenBuffer(id, idLen, E)) return;
            if (Plan) {
                ULONG i;
                for (i = 0; i < Plan->Count; i++) {
                    if (RewriteTokenBuffer(id, idLen, &Plan->Entries[i])) {
                        if (Ext) Ext->StorageSlot = i + 1;
                        return;
                    }
                }
            }
        }
        pos += 4 + idLen;
    }
}

/* ---- ATA pass-through IDENTIFY (byte-swapped 16-bit words) ---- */

static void ReadAtaString(const UCHAR *Raw, ULONG Bytes, char *Dst, ULONG DstSize) {
    ULONG i, n = 0;
    if (DstSize == 0) return;
    for (i = 0; i < Bytes && n + 1 < DstSize; i++) {
        UCHAR c = Raw[i ^ 1]; /* ATA words store each char pair byte-swapped */
        if (c == 0) break;
        Dst[n++] = (char)c;
    }
    Dst[n] = 0;
    FltTrimInPlace(Dst);
}

static void WriteAtaString(UCHAR *Raw, ULONG Bytes, const char *Val) {
    char tmp[48];
    ULONG i, len = FltStrLen(Val);
    if (Bytes > sizeof(tmp)) Bytes = sizeof(tmp);
    for (i = 0; i < Bytes; i++) tmp[i] = ' ';
    for (i = 0; i < len && i < Bytes; i++) tmp[i] = Val[i];
    for (i = 0; i < Bytes; i++) Raw[i] = (UCHAR)tmp[i ^ 1];
}

static void RewriteAtaIdentify(PDEVICE_OBJECT_X64 Fdo, UCHAR *Data, ULONG Len) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    const SPOOF_STORAGE_ENTRY *E;
    char oldSerial[24], oldModel[44], oldFw[12];
    char newSerial[64], newModel[64], newFw[16];
    ULONG slot;

    if (Len < 94) return;
    ReadAtaString(Data + 20, 20, oldSerial, sizeof(oldSerial));
    ReadAtaString(Data + 46, 8, oldFw, sizeof(oldFw));
    ReadAtaString(Data + 54, 40, oldModel, sizeof(oldModel));
    slot = MatchIdentity(oldSerial, oldModel);
    if (slot == 0 && Ext && Ext->StorageSlot) slot = Ext->StorageSlot;
    E = PlanEntry(slot);
    if (!E) return;
    if (slot != 0 && Ext) Ext->StorageSlot = slot;
    PickField(newSerial, sizeof(newSerial), E->NewSerial, oldSerial);
    PickField(newModel, sizeof(newModel), E->NewModel, oldModel);
    PickField(newFw, sizeof(newFw), E->NewFirmware, oldFw);
    WriteAtaString(Data + 20, 20, newSerial);
    WriteAtaString(Data + 46, 8, newFw);
    WriteAtaString(Data + 54, 40, newModel);
}

/* ---- PnP query-id wide-string rewriting ---- */

typedef struct _SPOOF_TOKENPAIR {
    WCHAR OldTok[160];
    WCHAR NewTok[160];
    ULONG OldLen;
    ULONG NewLen;
} SPOOF_TOKENPAIR;

static ULONG WideLen(const WCHAR *S, ULONG Max) {
    ULONG n = 0;
    while (n < Max && S[n] != 0) n++;
    return n;
}
static int WideCharEqCI(WCHAR A, WCHAR B) {
    if (A >= 'a' && A <= 'z') A = (WCHAR)(A - 32);
    if (B >= 'a' && B <= 'z') B = (WCHAR)(B - 32);
    return A == B;
}
static int WideMatchCI(const WCHAR *A, const WCHAR *B, ULONG Len) {
    ULONG i;
    for (i = 0; i < Len; i++) {
        if (!WideCharEqCI(A[i], B[i])) return 0;
    }
    return 1;
}

/* Build the serial token form: uppercase ASCII without whitespace. */
static void MakeSerialToken(WCHAR *Dst, ULONG DstCap, const char *Src) {
    ULONG i = 0, n = 0;
    while (Src[i] && n + 1 < DstCap) {
        char c = Src[i++];
        if (c < 0x21 || c > 0x7E) continue;
        Dst[n++] = (WCHAR)FltUpper(c);
    }
    Dst[n] = 0;
}

/* PnP VEN_/PROD_ token form: uppercase, spaces become underscores. */
static void MakePnpToken(WCHAR *Dst, ULONG DstCap, const char *Src) {
    ULONG i = 0, n = 0;
    while (Src[i] && n + 1 < DstCap) {
        char c = Src[i++];
        if (c == ' ') c = '_';
        if (c < 0x21 || c > 0x7E) continue;
        Dst[n++] = (WCHAR)FltUpper(c);
    }
    Dst[n] = 0;
}

static int AddTokenPair(const char *Old, const char *New, SPOOF_TOKENPAIR *Pairs, ULONG MaxPairs, ULONG *Count) {
    if (*Count >= MaxPairs) return 0;
    MakePnpToken(Pairs[*Count].OldTok, 160, Old);
    MakePnpToken(Pairs[*Count].NewTok, 160, New);
    Pairs[*Count].OldLen = WideLen(Pairs[*Count].OldTok, 160);
    Pairs[*Count].NewLen = WideLen(Pairs[*Count].NewTok, 160);
    /* Short tokens match inside unrelated words (e.g. "SATA"); require >= 4. */
    if (Pairs[*Count].OldLen >= 4 && Pairs[*Count].NewLen >= 4) { (*Count)++; return 1; }
    return 0;
}

/* DeviceID / HardwareIDs pairs: vendor + model (the VEN_/PROD_ anchors). */
static int BuildDeviceTokenPairs(const SPOOF_STORAGE_ENTRY *E, SPOOF_TOKENPAIR *Pairs, ULONG MaxPairs) {
    ULONG n = 0;
    if (E->OldVendor[0] && E->NewVendor[0]) AddTokenPair(E->OldVendor, E->NewVendor, Pairs, MaxPairs, &n);
    if (E->OldModel[0] && E->NewModel[0]) AddTokenPair(E->OldModel, E->NewModel, Pairs, MaxPairs, &n);
    return (int)n;
}

// BuildTokenPairs builds the upper-case serial replacement pair. PnP query-id
// rewriting is deliberately limited to the serial-bearing ids (InstanceID,
// DeviceSerialNumber): leaving DeviceID/HardwareIDs untouched keeps the
// existing INF binding and Enum device-id key stable, while the instance
// serial (the unique hardware-ban anchor) changes.
static int BuildTokenPairs(const SPOOF_STORAGE_ENTRY *E, SPOOF_TOKENPAIR *Pairs, ULONG MaxPairs) {
    ULONG n = 0;
    if (E->OldSerial[0] && E->NewSerial[0] && n < MaxPairs) {
        MakeSerialToken(Pairs[n].OldTok, 160, E->OldSerial);
        MakeSerialToken(Pairs[n].NewTok, 160, E->NewSerial);
        Pairs[n].OldLen = WideLen(Pairs[n].OldTok, 160);
        Pairs[n].NewLen = WideLen(Pairs[n].NewTok, 160);
        if (Pairs[n].OldLen > 0 && Pairs[n].NewLen > 0) n++;
    }
    return (int)n;
}

/* Build a replacement pair from one SUSB entry's UTF-16LE wire bytes. Only
 * printable ASCII serials can appear verbatim in a PnP instance ID; anything
 * else is left for the descriptor filter. */
static int BuildUsbTokenPairs(const SPOOF_USB_ENTRY *E, SPOOF_TOKENPAIR *Out) {
    ULONG i, n = 0, m = 0;
    if (!E || E->OrigLen == 0 || E->NewLen == 0) return 0;
    if ((E->OrigLen & 1u) || (E->NewLen & 1u)) return 0;
    for (i = 0; i + 1 < E->OrigLen; i += 2) {
        USHORT c = (USHORT)(E->Orig[i] | ((USHORT)E->Orig[i + 1] << 8));
        if (c < 0x21 || c > 0x7E || n + 1 >= 160) return 0;
        Out->OldTok[n++] = (WCHAR)FltUpper((char)c);
    }
    for (i = 0; i + 1 < E->NewLen; i += 2) {
        USHORT c = (USHORT)(E->New[i] | ((USHORT)E->New[i + 1] << 8));
        if (c < 0x21 || c > 0x7E || m + 1 >= 160) return 0;
        Out->NewTok[m++] = (WCHAR)FltUpper((char)c);
    }
    Out->OldTok[n] = 0;
    Out->NewTok[m] = 0;
    Out->OldLen = n;
    Out->NewLen = m;
    /* Only serial-shaped tokens (>= 4 chars) are safe to rewrite in a PnP ID. */
    return (n >= 4 && m > 0) ? 1 : 0;
}

/* Scan/replace every token occurrence in Src. When Dst is NULL, only the
 * output length is computed. Sets *Changed when any replacement happened. */
static ULONG WideScanReplace(const WCHAR *Src, ULONG SrcLen, const SPOOF_TOKENPAIR *Pairs,
    ULONG PairCount, WCHAR *Dst, ULONG DstCap, int *Changed) {
    ULONG i = 0, out = 0;
    while (i < SrcLen) {
        ULONG k, matched = 0;
        for (k = 0; k < PairCount; k++) {
            if (Pairs[k].OldLen == 0 || i + Pairs[k].OldLen > SrcLen) continue;
            if (WideMatchCI(Src + i, Pairs[k].OldTok, Pairs[k].OldLen)) {
                ULONG j;
                for (j = 0; j < Pairs[k].NewLen; j++) {
                    if (Dst && out < DstCap) Dst[out] = Pairs[k].NewTok[j];
                    out++;
                }
                i += Pairs[k].OldLen;
                matched = 1;
                if (Changed) *Changed = 1;
                break;
            }
        }
        if (!matched) {
            if (Dst && out < DstCap) Dst[out] = Src[i];
            out++;
            i++;
        }
    }
    return out;
}

/* Rewrite one wide string understood by IRP_MN_QUERY_ID (single null-terminated
 * string, or multi-sz list). Returns a newly allocated buffer, or 0 when no
 * entry matched. The old buffer is intentionally not freed (the PnP manager
 * owns buffers it is given; leaking one tiny block per boot is harmless). */
#define SPOOF_MAX_TOKEN_PAIRS 32

static WCHAR *RewriteQueryIdBuffer(PDEVICE_OBJECT_X64 Fdo, const WCHAR *Src, ULONG TotalChars, int DeviceIds) {
    SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
    SPOOF_USB_PLAN *UsbPlan = g_UsbPlan;
    /* Pool, not stack: 32 pairs x 648 bytes = 20KB, which made clang emit a
     * ___chkstk_ms probe (not an ntoskrnl.exe export). */
    SPOOF_TOKENPAIR *Pairs;
    ULONG npairs = 0, i, outLen;
    WCHAR *Dst;
    int changed = 0;
    (void)Fdo;

    if ((!Plan || Plan->Count == 0) && (!UsbPlan || UsbPlan->Count == 0)) return 0;
    if (!Src || TotalChars == 0) return 0;
    Pairs = (SPOOF_TOKENPAIR *)ExAllocatePoolWithTag(NonPagedPool, SPOOF_MAX_TOKEN_PAIRS * sizeof(SPOOF_TOKENPAIR), SPOOF_IO_TAG);
    if (!Pairs) return 0;

    if (Plan) {
        for (i = 0; i < Plan->Count && npairs < SPOOF_MAX_TOKEN_PAIRS; i++) {
            if (BuildTokenPairs(&Plan->Entries[i], &Pairs[npairs], 1) > 0) npairs++;
            if (DeviceIds && npairs + 1 < SPOOF_MAX_TOKEN_PAIRS) {
                ULONG added = (ULONG)BuildDeviceTokenPairs(&Plan->Entries[i], &Pairs[npairs], SPOOF_MAX_TOKEN_PAIRS - npairs);
                npairs += added;
            }
        }
    }
    if (UsbPlan) {
        for (i = 0; i < UsbPlan->Count && npairs < SPOOF_MAX_TOKEN_PAIRS; i++) {
            if (BuildUsbTokenPairs(&UsbPlan->Entries[i], &Pairs[npairs]) > 0) npairs++;
        }
    }
    if (npairs == 0) { ExFreePoolWithTag(Pairs, SPOOF_IO_TAG); return 0; }

    WideScanReplace(Src, TotalChars, Pairs, npairs, 0, 0, &changed);
    if (!changed) { ExFreePoolWithTag(Pairs, SPOOF_IO_TAG); return 0; }
    outLen = WideScanReplace(Src, TotalChars, Pairs, npairs, 0, 0, 0);
    Dst = (WCHAR *)ExAllocatePoolWithTag(NonPagedPool, (outLen + 2) * (ULONG)sizeof(WCHAR), SPOOF_IO_TAG);
    if (!Dst) { ExFreePoolWithTag(Pairs, SPOOF_IO_TAG); return 0; }
    WideScanReplace(Src, TotalChars, Pairs, npairs, Dst, outLen + 1, 0);
    ExFreePoolWithTag(Pairs, SPOOF_IO_TAG);
    Dst[outLen] = 0;
    Dst[outLen + 1] = 0;
    return Dst;
}

static void RewriteQueryId(PDEVICE_OBJECT_X64 Fdo, PIRP_X64 Irp) {
    ULONG idType = SpoofCurSL(Irp)->Parameters.QueryId.IdType;
    const WCHAR *Buf = (const WCHAR *)Irp->IoStatus.Information;
    ULONG chars;
    WCHAR *NewBuf;

    if (!Buf) return;
    if (idType != BUS_QUERY_INSTANCE_ID && idType != BUS_QUERY_DEVICE_SERIAL_NUMBER &&
        idType != BUS_QUERY_DEVICE_ID && idType != BUS_QUERY_HARDWARE_IDS) return;
    chars = WideLen(Buf, 8192);
    if (chars == 0) return;
    chars += 1; /* include NUL */
    NewBuf = RewriteQueryIdBuffer(Fdo, Buf, chars,
        (idType == BUS_QUERY_DEVICE_ID || idType == BUS_QUERY_HARDWARE_IDS));
    if (NewBuf) {
        /* Remember which storage entry matched this device so capacity and
         * bus-type IOCTLs on the same device know which slot to use. */
        PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
        if (Ext && Ext->StorageSlot == 0) {
            SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
            if (Plan) {
                ULONG i;
                for (i = 0; i < Plan->Count; i++) {
                    SPOOF_TOKENPAIR P[1];
                    int changed = 0;
                    if (BuildTokenPairs(&Plan->Entries[i], P, 1) == 0) continue;
                    WideScanReplace(Buf, chars, P, 1, 0, 0, &changed);
                    if (changed) { Ext->StorageSlot = i + 1; break; }
                }
            }
        }
        Irp->IoStatus.Information = (ULONG_PTR)NewBuf;
    }
}

/* ---- completion routines ---- */

typedef struct _SPOOF_IO_CTX {
    PDEVICE_OBJECT_X64 Fdo;
    ULONG PropertyId;
    ULONG Aux; /* SMART_RCV_DRIVE_DATA: command byte captured from input */
    PMDL_X64 UserMdl; /* locked user DataBuffer for *_DIRECT pass-through */
} SPOOF_IO_CTX, *PSPOOF_IO_CTX;

static NTSTATUS QueryIdComplete(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp, PVOID Context) {
    (void)DeviceObject;
    if ((LONG)Irp->IoStatus.Status >= 0 && Irp->IoStatus.Information != 0) {
        PDEVICE_OBJECT_X64 Fdo = (PDEVICE_OBJECT_X64)Context;
        if (Fdo) RewriteQueryId(Fdo, Irp);
        SpoofMonitorRewrite(Irp);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FilterRemoveComplete(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp, PVOID Context) {
    PDEVICE_OBJECT_X64 Fdo = (PDEVICE_OBJECT_X64)Context;
    PSPOOF_FILTER_EXTENSION Ext;
    (void)DeviceObject;
    (void)Irp;
    if (!Fdo) return STATUS_SUCCESS;
    Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    if (Ext && Ext->LowerDevice) {
        IoDetachDevice(Ext->LowerDevice);
        Ext->LowerDevice = 0;
    }
    IoDeleteDevice(Fdo);
    return STATUS_SUCCESS;
}

#define SPOOF_IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION 0x00220410u
#define SPOOF_IOCTL_NDIS_QUERY_OID 0x00001504u
#define SPOOF_IOCTL_DD_GET_EDID 0x001D0040u
#define SPOOF_IOCTL_DISK_GET_LENGTH_INFO        0x0007405Cu
#define SPOOF_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX  0x000700A0u
#define SPOOF_IOCTL_STORAGE_READ_CAPACITY       0x002D5140u

static void PutU64LE(UCHAR *P, ULONG64 V) {
    P[0] = (UCHAR)(V); P[1] = (UCHAR)(V >> 8); P[2] = (UCHAR)(V >> 16); P[3] = (UCHAR)(V >> 24);
    P[4] = (UCHAR)(V >> 32); P[5] = (UCHAR)(V >> 40); P[6] = (UCHAR)(V >> 48); P[7] = (UCHAR)(V >> 56);
}

/* Rewrite a USB string-descriptor response carried in USB_DESCRIPTOR_REQUEST:
 * ConnectionIndex(4) + SetupPacket(8) + Data. The descriptor starts at offset
 * 12: bLength, bDescriptorType(3=string), then UTF-16LE payload. Match by
 * original payload content (the hub request itself carries no VID/PID) and
 * substitute the planned serial. */
static void RewriteUsbStringDescriptor(UCHAR *Sys, ULONG OutLen) {
    SPOOF_USB_PLAN *Plan = g_UsbPlan;
    ULONG i, limit, oldLen, payloadLen;
    if (!Plan || !Sys || OutLen < 14) return;
    if (Sys[4] != 0x80 || Sys[5] != 6) return;          /* GET_DESCRIPTOR */
    if (((USHORT)Sys[6] | ((USHORT)Sys[7] << 8)) >> 8 != 3) return; /* string */
    limit = OutLen;
    if (limit > 12 + 2 + SPOOF_USB_DESC_MAX) limit = 12 + 2 + SPOOF_USB_DESC_MAX;
    oldLen = Sys[12];
    if (oldLen < 2 || 12 + oldLen > OutLen) return;
    if (Sys[13] != 3) return;
    payloadLen = oldLen - 2;
    if (payloadLen > SPOOF_USB_DESC_MAX) return;
    for (i = 0; i < Plan->Count; i++) {
        SPOOF_USB_ENTRY *E = &Plan->Entries[i];
        ULONG j;
        if (E->OrigLen != payloadLen) continue;
        for (j = 0; j < payloadLen; j++) {
            UCHAR a = Sys[14 + j], b = E->Orig[j];
            if (a >= 'a' && a <= 'z') a = (UCHAR)(a - 32);
            if (b >= 'a' && b <= 'z') b = (UCHAR)(b - 32);
            if (a != b) break;
        }
        if (j != payloadLen) continue;
        if (E->NewLen > limit - 14) return;
        for (j = 0; j < E->NewLen; j++) Sys[14 + j] = E->New[j];
        for (; j < payloadLen; j++) Sys[14 + j] = 0;
        Sys[12] = (UCHAR)(E->NewLen + 2);
        return;
    }
}

/* MmGetSystemAddressForMdlSafe is not an ntoskrnl.exe export on modern
 * Windows (only MmGetSystemRoutineAddress is); resolve it lazily. */
typedef PVOID (*PFN_MmGetSystemAddressForMdlSafe)(PMDL_X64 Mdl, ULONG Priority);
extern PVOID MmGetSystemRoutineAddress(PUNICODE_STRING Name);

static PFN_MmGetSystemAddressForMdlSafe g_MmGetSystemAddressForMdlSafe;

static PVOID SpoofMdlSafe(PMDL_X64 Mdl) {
    if (!g_MmGetSystemAddressForMdlSafe) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"MmGetSystemAddressForMdlSafe");
        g_MmGetSystemAddressForMdlSafe =
            (PFN_MmGetSystemAddressForMdlSafe)MmGetSystemRoutineAddress(&name);
    }
    return g_MmGetSystemAddressForMdlSafe ? g_MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority) : 0;
}

static UCHAR *DirectBufferPtr(PSPOOF_IO_CTX C, PIRP_X64 Irp, UCHAR *Sys) {
    if (C && C->UserMdl) {
        return (UCHAR *)SpoofMdlSafe(C->UserMdl);
    }
    if (Irp->MdlAddress) {
        return (UCHAR *)SpoofMdlSafe((PMDL_X64)Irp->MdlAddress);
    }
    if (Irp->RequestorMode == KernelMode) {
        return (UCHAR *)(ULONG_PTR)FltU64(Sys + 0x18);
    }
    return 0;
}

/* Length of the user DataBuffer to lock for a *_DIRECT pass-through whose
 * completion we rewrite; 0 when the request is not an identity query. */
static ULONG DirectLockLength(ULONG code, const UCHAR *Sys, ULONG inLen) {
    if (!Sys) return 0;
    if (code == SPOOF_IOCTL_SCSI_PASS_THROUGH_DIRECT) {
        ULONG cdbLen, transfer;
        if (inLen < 0x24 + 6) return 0;
        cdbLen = Sys[6];
        if (cdbLen < 6 || 0x24u + cdbLen > inLen) return 0;
        if (Sys[0x24] != 0x12) return 0; /* INQUIRY */
        if (Sys[0x08] != 1) return 0;    /* DataIn */
        transfer = FltU32(Sys + 0x0C);
        if (transfer == 0 || transfer > 0x10000u) return 0;
        return transfer;
    }
    if (code == SPOOF_IOCTL_ATA_PASS_THROUGH_DIRECT) {
        USHORT flags;
        UCHAR cmd;
        ULONG transfer;
        if (inLen < 0x30) return 0;
        flags = FltU16(Sys + 0x02);
        if ((flags & ATA_FLAGS_DATA_IN) == 0) return 0;
        cmd = Sys[0x28 + 6];
        if (cmd != ATA_CMD_IDENTIFY && cmd != ATA_CMD_IDENTIFY_PACKET) return 0;
        transfer = FltU32(Sys + 0x08);
        if (transfer < 512 || transfer > 0x10000u) return 0;
        return transfer;
    }
    return 0;
}

static void HandleStorageIoctl(PSPOOF_IO_CTX C, PIRP_X64 Irp) {
    PIO_STACK_LOCATION_X64 Sl = SpoofCurSL(Irp);
    ULONG code = Sl->Parameters.DeviceIoControl.IoControlCode;
    ULONG outLen = Sl->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG infoLen = (ULONG)Irp->IoStatus.Information;
    UCHAR *Sys = (UCHAR *)Irp->AssociatedIrp.SystemBuffer;
    PDEVICE_OBJECT_X64 Fdo = C->Fdo;
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;

    if (!Sys || outLen == 0) return;

    if (code == SPOOF_IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION) {
        RewriteUsbStringDescriptor(Sys, outLen);
        return;
    }
    if (code == SPOOF_IOCTL_NDIS_QUERY_OID && outLen >= 14) {
        /* NDIS_OID_REQUEST: Header(4) + Oid(4) + Data. Permanent/current
         * address answered from the storage plan's spoofed serial digits
         * (deterministic, never the burned-in MAC). */
        ULONG oid = FltU32(Sys + 4);
        if (oid == 0x01010104u || oid == 0x010101F2u) {
            SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
            if (Plan && Plan->Count > 0) {
                const SPOOF_STORAGE_ENTRY *E = &Plan->Entries[0];
                ULONG k;
                for (k = 0; k < 6; k++) {
                    char c = E->NewSerial[k];
                    Sys[8 + k] = (c >= '0' && c <= '9') ? (UCHAR)(c - '0') : (UCHAR)(k * 7u + 2u);
                }
                Sys[8] |= 0x02u; /* locally administered */
            }
        }
        return;
    }
    if (code == SPOOF_IOCTL_DD_GET_EDID && outLen >= 128) {
        /* Live DDC EDID: re-derive manufacturer + numeric serial
         * deterministically from the original bytes, then fix checksum
         * per 128-byte block (base + every extension block). Extension
         * 0xFF/0xFC descriptor text is rewritten the same way. */
        if (Sys[0] == 0 && Sys[1] == 0xFF && Sys[7] == 0) {
            ULONG h = Sys[8] * 31u + Sys[9] * 17u + Sys[12] * 7u + Sys[13];
            ULONG k, blk, off, sum;
            Sys[8] = (UCHAR)((h >> 8) & 0xFF); Sys[9] = (UCHAR)(h & 0xFF);
            for (k = 0; k < 4; k++) Sys[12 + k] = (UCHAR)((h >> (k * 8)) & 0xFF);
            for (blk = 0; blk + 128 <= outLen; blk += 128) {
                UCHAR *B = Sys + blk;
                if (blk > 0 && B[0] == 0x02) {
                    /* CEA-861: hash-fill data-block payloads (tag+len kept,
                     * DTDs after B[2]*2 preserved) so vendor OUI / VCDB /
                     * HDR metadata no longer fingerprints the panel. */
                    ULONG dtdOff = (ULONG)B[2] * 2u, off2;
                    if (dtdOff < 4u || dtdOff > 128u) dtdOff = 4u;
                    for (off2 = 4; off2 + 2 <= dtdOff && off2 + 2 <= 126; ) {
                        ULONG blen = B[off2 + 1], k2;
                        if (blen == 0) break;
                        for (k2 = 0; k2 < blen && off2 + 2 + k2 < dtdOff && off2 + 2 + k2 < 127; k2++)
                            B[off2 + 2 + k2] = (UCHAR)('0' + ((h >> (k2 % 8)) & 0xFu) % 10u);
                        off2 += 2 + blen;
                    }
                }
                if (blk > 0) {
                    /* Extension block: descriptors start at offset 4. */
                    for (off = 4; off + 18 <= 128; off += 18) {
                        if (B[off] == 0 && B[off + 1] == 0 &&
                            (B[off + 3] == 0xFF || B[off + 3] == 0xFC)) {
                            ULONG k2;
                            for (k2 = 0; k2 < 13; k2++)
                                B[off + 5 + k2] = (UCHAR)('0' + ((h >> (k2 % 8)) & 0xFu) % 10u);
                            B[off + 18 - 1] = 0x0A;
                        }
                    }
                }
                sum = 0;
                for (k = 0; k < 127; k++) sum += B[k];
                B[127] = (UCHAR)(0 - sum);
            }
        }
        return;
    }

    if (code == SPOOF_IOCTL_DISK_GET_LENGTH_INFO ||
        code == SPOOF_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX ||
        code == SPOOF_IOCTL_STORAGE_READ_CAPACITY) {
        const SPOOF_STORAGE_ENTRY *E = PlanEntry(Ext ? Ext->StorageSlot : 0);
        ULONG64 cap;
        if (!E || E->NewCapacityBytes == 0) return;
        cap = (ULONG64)E->NewCapacityBytes;
        if (code == SPOOF_IOCTL_DISK_GET_LENGTH_INFO) {
            if (outLen >= 8) PutU64LE(Sys, cap);
        } else if (code == SPOOF_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX) {
            if (outLen >= 32) {
                ULONG bytesPerSector = FltU32(Sys + 20);
                ULONG sectorsPerTrack = FltU32(Sys + 16);
                ULONG tracksPerCyl = FltU32(Sys + 12);
                ULONG64 trackBytes = (ULONG64)bytesPerSector * sectorsPerTrack;
                ULONG64 cylBytes = trackBytes * tracksPerCyl;
                if (bytesPerSector && sectorsPerTrack && tracksPerCyl && cylBytes) {
                    PutU64LE(Sys, cap / cylBytes);
                }
                PutU64LE(Sys + 24, cap);
            }
        } else {
            if (outLen >= 28) {
                ULONG blockLen = FltU32(Sys + 8);
                if (blockLen == 0) blockLen = 512;
                PutU64LE(Sys + 12, cap / blockLen);
                PutU64LE(Sys + 20, cap);
            }
        }
        return;
    }

    if (code == SPOOF_IOCTL_STORAGE_FIRMWARE_GET_INFO) {
        /* STORAGE_FIRMWARE_GET_INFO: Version(1) Reserved[7] Size(4) then
         * STORAGE_FIRMWARE_SLOT_DESCRIPTOR[1] (28 bytes: SlotNumber,
         * ActivateStatus, SlotChangeCount, Reserved, FirmwareRevision[8],
         * SlotName[16]). Rewrite every slot's firmware revision with the
         * planned NewFirmware (NUL-padded to 8). */
        ULONG lim = FltMin(outLen, infoLen ? infoLen : outLen);
        ULONG size = (lim >= 12) ? FltU32(Sys + 8) : 0;
        const SPOOF_STORAGE_ENTRY *E = PlanEntry(Ext ? Ext->StorageSlot : 0);
        if (E && size >= 12 && size <= lim) {
            ULONG n, slots = (size - 12) / 28;
            for (n = 0; n < slots; n++) {
                UCHAR *slot = Sys + 12 + n * 28;
                ULONG k;
                for (k = 0; k < 8; k++) {
                    char c = E->NewFirmware[k];
                    slot[4 + k] = (c != 0) ? (UCHAR)c : 0;
                }
            }
        }
        return;
    }

    if (code == SPOOF_IOCTL_STORAGE_QUERY_PROPERTY) {
        if (C->PropertyId == SPOOF_STORAGE_DEVICE_PROPERTY) {
            ULONG newInfo = RewriteDeviceDescriptor(Fdo, Sys, outLen, FltMin(outLen, infoLen ? infoLen : outLen));
            if (newInfo != Irp->IoStatus.Information) Irp->IoStatus.Information = newInfo;
        } else if (C->PropertyId == SPOOF_STORAGE_DEVICE_ID_PROPERTY) {
            ULONG lim = FltMin(outLen, infoLen ? infoLen : outLen);
            const SPOOF_STORAGE_ENTRY *E = PlanEntry(Ext ? Ext->StorageSlot : 0);
            if (E) {
                RewriteTokenBuffer(Sys, lim, E);
            } else {
                /* No prior serial-bearing query on this device: probe every
                 * entry's tokens (serial/model/firmware) in the returned IDs. */
                SPOOF_STORAGE_PLAN *Plan = g_StoragePlan;
                ULONG i;
                if (Plan) {
                    for (i = 0; i < Plan->Count; i++) {
                        if (RewriteTokenBuffer(Sys, lim, &Plan->Entries[i])) {
                            if (Ext) Ext->StorageSlot = i + 1;
                            break;
                        }
                    }
                }
            }
        } else if (C->PropertyId == SPOOF_STORAGE_DEVICE_PROTOCOL_SPECIFIC) {
            ULONG lim = FltMin(outLen, infoLen ? infoLen : outLen);
            if (!RewriteNvmeBuffer(Sys, lim) && Ext && Ext->StorageSlot) {
                /* Still nothing matched; descriptor content may be partial. */
            }
        }
        return;
    }

    if (code == SPOOF_IOCTL_STORAGE_PROTOCOL_COMMAND) {
        ULONG lim = FltMin(outLen, infoLen ? infoLen : outLen);
        if (lim >= 0x50) {
            /* STORAGE_PROTOCOL_COMMAND: ProtocolType @0x08, DataSize @0x0C,
             * DataOffset @0x10 (offset of the STORAGE_PROTOCOL_DATA_DESCRIPTOR
             * from the start of this structure). */
            ULONG proto = FltU32(Sys + 0x08);
            ULONG dataLen = FltU32(Sys + 0x0C);
            ULONG dataOff = FltU32(Sys + 0x10);
            if (proto == 3 && dataLen >= 72 && dataOff < outLen && dataLen <= outLen - dataOff) {
                RewriteNvmeBuffer(Sys + dataOff, dataLen);
            }
        }
        return;
    }

    if (code == SPOOF_IOCTL_SCSI_PASS_THROUGH || code == SPOOF_IOCTL_SCSI_PASS_THROUGH_DIRECT) {
        int direct = (code == SPOOF_IOCTL_SCSI_PASS_THROUGH_DIRECT);
        UCHAR *ptr = 0;
        ULONG transfer, off, cdbLen;
        if (outLen < 0x24 + 6) return;
        cdbLen = Sys[6];
        if (cdbLen < 6 || 0x24u + cdbLen > outLen) return;
        if (Sys[0x24] != 0x12) return;       /* SCSI INQUIRY */
        if (Sys[0x08] != 1) return;          /* DataIn = device to host */
        transfer = FltU32(Sys + 0x0C);
        if (transfer == 0) return;
        if (!direct) {
            off = (ULONG)FltU64(Sys + 0x18);
            if (off >= outLen || outLen - off < transfer) return;
            ptr = Sys + off;
        } else {
            /* _DIRECT requests are METHOD_BUFFERED: DataBuffer is a user VA
             * (locked into C->UserMdl at dispatch), not an offset. */
            ptr = DirectBufferPtr(C, Irp, Sys);
            if (!ptr) return;
        }
        if (Sys[0x24 + 1] & 1) {
            if (Sys[0x24 + 2] == 0x80) RewriteScsiVpd80(Fdo, ptr, transfer);
            else if (Sys[0x24 + 2] == 0x83) RewriteScsiVpd83(Fdo, ptr, transfer);
        } else {
            RewriteScsiInquiry(Fdo, ptr, transfer);
        }
        return;
    }

    if (code == SPOOF_IOCTL_SMART_RCV_DRIVE_DATA) {
        /* SENDCMDOUTPARAMS: cBufferSize(4) + DRIVERSTATUS(12) then the
         * 512-byte data buffer at offset 16. The command was captured from
         * SENDCMDINPARAMS.irDriveRegs.bCommandReg (offset 10) in dispatch. */
        if (C->Aux != ATA_CMD_IDENTIFY && C->Aux != ATA_CMD_IDENTIFY_PACKET) return;
        if (outLen >= 16 + 512 && (infoLen == 0 || infoLen >= 16 + 512)) {
            RewriteAtaIdentify(Fdo, Sys + 16, 512);
        }
        return;
    }

    if (code == SPOOF_IOCTL_ATA_PASS_THROUGH || code == SPOOF_IOCTL_ATA_PASS_THROUGH_DIRECT) {
        int direct = (code == SPOOF_IOCTL_ATA_PASS_THROUGH_DIRECT);
        UCHAR *ptr = 0;
        ULONG transfer, off;
        USHORT flags;
        UCHAR cmd;
        if (outLen < 0x30) return;
        flags = FltU16(Sys + 0x02);
        if ((flags & ATA_FLAGS_DATA_IN) == 0) return;
        cmd = Sys[0x28 + 6];
        if (cmd != ATA_CMD_IDENTIFY && cmd != ATA_CMD_IDENTIFY_PACKET) return;
        transfer = FltU32(Sys + 0x08);
        if (transfer < 512) return;
        if (!direct) {
            off = (ULONG)FltU64(Sys + 0x18);
            if (off >= outLen || outLen - off < 512) return;
            ptr = Sys + off;
        } else {
            ptr = DirectBufferPtr(C, Irp, Sys);
            if (!ptr) return;
        }
        RewriteAtaIdentify(Fdo, ptr, 512);
        return;
    }
}

static NTSTATUS StorageIoComplete(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp, PVOID Context) {
    PSPOOF_IO_CTX C = (PSPOOF_IO_CTX)Context;
    (void)DeviceObject;
    if (C) {
        if ((LONG)Irp->IoStatus.Status >= 0) {
            HandleStorageIoctl(C, Irp);
        }
        if (C->UserMdl) {
            MmUnlockPages(C->UserMdl);
            IoFreeMdl(C->UserMdl);
        }
        ExFreePoolWithTag(C, SPOOF_IO_TAG);
    }
    return STATUS_SUCCESS;
}

/* ---- filter PnP / dispatch entry points ---- */

NTSTATUS SpoofStoragePnp(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION_X64 Sl = SpoofCurSL(Irp);
    if (Sl->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        SpoofCopySL(Irp);
        SpoofSetCompletion(Irp, FilterRemoveComplete, DeviceObject);
        return IoCallDriver(Ext->LowerDevice, Irp);
    }
    if (Sl->MinorFunction == IRP_MN_QUERY_ID) {
        SpoofCopySL(Irp);
        SpoofSetCompletion(Irp, QueryIdComplete, DeviceObject);
        return IoCallDriver(Ext->LowerDevice, Irp);
    }
    SpoofSkipSL(Irp);
    return IoCallDriver(Ext->LowerDevice, Irp);
}

NTSTATUS SpoofStorageDeviceControl(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION_X64 Sl = SpoofCurSL(Irp);
    SPOOF_IO_CTX *Ctx;

    Ctx = (SPOOF_IO_CTX *)ExAllocatePoolWithTag(NonPagedPool, sizeof(SPOOF_IO_CTX), SPOOF_IO_TAG);
    if (!Ctx) {
        SpoofSkipSL(Irp);
        return IoCallDriver(Ext->LowerDevice, Irp);
    }
    Ctx->Fdo = DeviceObject;
    Ctx->PropertyId = 0xFFFFFFFFu;
    Ctx->Aux = 0;
    Ctx->UserMdl = 0;
    {
        UCHAR *Sys = (UCHAR *)Irp->AssociatedIrp.SystemBuffer;
        ULONG inLen = Sl->Parameters.DeviceIoControl.InputBufferLength;
        ULONG code = Sl->Parameters.DeviceIoControl.IoControlCode;
        if (code == SPOOF_IOCTL_STORAGE_QUERY_PROPERTY) {
            if (Sys && inLen >= 4) Ctx->PropertyId = FltU32(Sys);
        } else if (code == SPOOF_IOCTL_SMART_RCV_DRIVE_DATA) {
            if (Sys && inLen >= 11) Ctx->Aux = Sys[10]; /* bCommandReg */
        } else if (Irp->RequestorMode == UserMode && Irp->MdlAddress == 0) {
            /* *_DIRECT pass-through puts a user VA in DataBuffer. Lock it at
             * dispatch (PASSIVE/APC) so the completion routine can map and
             * rewrite the returned identity through our own MDL. */
            ULONG lockLen = DirectLockLength(code, Sys, inLen);
            if (lockLen > 0) {
                PVOID va = Sys ? (PVOID)(ULONG_PTR)FltU64(Sys + 0x18) : 0;
                if (va) {
                    PMDL_X64 m = IoAllocateMdl(va, lockLen, FALSE, FALSE, 0);
                    if (m) {
                        MmProbeAndLockPages(m, Irp->RequestorMode, 2 /*IoModifyAccess*/);
                        Ctx->UserMdl = m;
                    }
                }
            }
        }
    }
    SpoofCopySL(Irp);
    SpoofSetCompletion(Irp, StorageIoComplete, Ctx);
    return IoCallDriver(Ext->LowerDevice, Irp);
}

NTSTATUS SpoofStoragePassThrough(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    SpoofSkipSL(Irp);
    return IoCallDriver(Ext->LowerDevice, Irp);
}

NTSTATUS SpoofStoragePower(PDEVICE_OBJECT_X64 DeviceObject, PIRP_X64 Irp) {
    PSPOOF_FILTER_EXTENSION Ext = (PSPOOF_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    PoStartNextPowerIrp(Irp);
    SpoofSkipSL(Irp);
    return PoCallDriver(Ext->LowerDevice, Irp);
}

NTSTATUS SpoofFilterAddDevice(PDRIVER_OBJECT_X64 DriverObject, PDEVICE_OBJECT_X64 Pdo) {
    PDEVICE_OBJECT_X64 Fdo = 0;
    PSPOOF_FILTER_EXTENSION Ext;
    NTSTATUS Status;

    Status = IoCreateDevice(DriverObject, sizeof(SPOOF_FILTER_EXTENSION), 0,
        FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &Fdo);
    if (Status != STATUS_SUCCESS) return Status;

    Ext = (PSPOOF_FILTER_EXTENSION)Fdo->DeviceExtension;
    FltZero(Ext, sizeof(SPOOF_FILTER_EXTENSION));
    Ext->Magic = SPOOF_EXT_MAGIC_FILTER;
    Ext->PhysicalDevice = Pdo;
    Ext->LowerDevice = IoAttachDeviceToDeviceStack(Fdo, Pdo);
    if (!Ext->LowerDevice) {
        IoDeleteDevice(Fdo);
        return STATUS_NO_SUCH_DEVICE;
    }

    Fdo->Flags |= (Pdo->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE | DO_POWER_INRUSH));
    Fdo->DeviceType = Pdo->DeviceType;
    Fdo->Characteristics = Pdo->Characteristics;
    Fdo->StackSize = (CHAR)(Pdo->StackSize + 1);
    Fdo->AlignmentRequirement = Pdo->AlignmentRequirement;
    Fdo->Flags &= ~DO_DEVICE_INITIALIZING;
    /* HKLM\HARDWARE exists by the time disk PnP startups run; retry the CPU
     * registry plan here if DriverEntry ran too early for it. */
    SpoofTryApplyDeferredCpu();
    SpoofTryApplyDeferredGpuUUID();
    return STATUS_SUCCESS;
}
