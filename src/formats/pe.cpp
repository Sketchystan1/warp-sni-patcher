#include "formats.h"
#include "../patcher.h"
#include "../service.h"

#include <stdexcept>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
/*
 * WARP SNI Patcher -- core (PE parsing, in-place patching, service control).
 *
 * Standalone on-disk patcher for Cloudflare WARP's warp-svc.exe. It overrides
 * three groups of hostnames baked into the binary:
 *   1. MASQUE tunnel SNI hostnames (consumer-masque / zt-masque ...).
 *   2. The consumer registration API endpoint (api.cloudflareclient.com).
 *   3. The Zero Trust API endpoints (api.devices.cloudflare.com and
 *      api.devices.fed.cloudflare.com), used for device enrollment and management.
 *
 * Each string is overwritten in place, keeping its original address so no Rust
 * &'static str fat-pointer or LEA needs repointing -- only the lengths:
 *   1. Fat-pointer length fields in data ([ptr][len]) whose ptr matches.
 *   2. `mov r32, imm32` length immediates in code, only within a small window
 *      around a `lea reg,[rip+disp]` that targets the matched hostname.
 *   3. Registration hosts only: a parallel ptr/len array (next to the string
 *      "ConsumerEndpointConfig") that code indexes at runtime.
 *
 * MASQUE hostnames live in the packed Rust string table, so a replacement must
 * be no longer than the original and the old tail is left in place. The
 * registration hosts live in fixed 32-byte zero-padded slots
 * ([slot][0xFF..FF marker][ptr][len]), so a replacement may be LONGER (up to
 * the measured slot capacity) with the leftover zeroed. Every API host is
 * stored as an FQDN with a trailing dot, so one is appended when it fits.
 *
 * The devices/federal endpoints double as the anchors that locate the parallel
 * ptr/len arrays; they are only overwritten when a Zero Trust hostname is
 * supplied, and a replacement equal to the current endpoint is skipped so the
 * anchors stay intact.
 *
 * The original is preserved as <target>.bak, refreshed whenever the target
 * still contains ALL known hostnames (pristine install or fresh WARP update),
 * so re-running stays clean and an update never leaves a stale backup.
 *
 * NOTE: patching breaks warp-svc.exe's Authenticode signature, and WARP updates
 * replace the binary, so the patcher must be re-run after each update.
 */



#define BACKUP_SUFFIX ".bak"
#define RIP_RELATIVE_LEA_SIZE 7
#define STATIC_CODE_PATCH_WINDOW_BEFORE 16
#define STATIC_CODE_PATCH_WINDOW_AFTER 24
#define MAX_OCCURRENCES 256

typedef struct KNOWN_SNI_TAG
{
    const char* value;
    size_t length;
    BOOL patchTarget;   /* TRUE: replace this string; FALSE: anchor only */
} KNOWN_SNI;

/* MASQUE tunnel hostnames: packed string-table literals, so a replacement must
   fit the original length and the tail is left intact (see OverwriteHostname). */
static const KNOWN_SNI g_MasqueHostnames[] = {
    { "consumer-masque.cloudflareclient.com", 36, TRUE },
    { "consumer-masque.cloudflareclient.com.", 37, TRUE },
    { "consumer-masque-proxy.cloudflareclient.com", 42, TRUE },
    { "consumer-masque-proxy.cloudflareclient.com.", 43, TRUE },
    { "zt-masque.cloudflareclient.com", 30, TRUE },
    { "zt-masque.cloudflareclient.com.", 31, TRUE },
    { "zt-masque-proxy.cloudflareclient.com", 36, TRUE },
    { "zt-masque-proxy.cloudflareclient.com.", 37, TRUE }
};

/* Registration API hosts: trailing-dot FQDNs in fixed 32-byte slots, so a
   replacement may grow up to the slot capacity. The consumer endpoint and the
   devices/federal (Zero Trust) endpoints are all patch targets; the
   devices/federal entries also anchor PatchSoaLengths to the parallel ptr/len
   arrays, so they are only overwritten when a Zero Trust hostname is supplied.
   Undotted forms are accepted too. */
static const KNOWN_SNI g_RegHostnames[] = {
    { "api.cloudflareclient.com.", 25, TRUE },
    { "api.cloudflareclient.com", 24, TRUE },
    { "api.devices.cloudflare.com.", 27, TRUE },
    { "api.devices.cloudflare.com", 26, TRUE },
    { "api.devices.fed.cloudflare.com.", 31, TRUE },
    { "api.devices.fed.cloudflare.com", 30, TRUE }
};

#define REG_ENTRY_DEVICES_DOT 2
#define REG_ENTRY_DEVICES 3
#define REG_ENTRY_FED_DOT 4
#define REG_ENTRY_FED 5

static BOOL IsZtRegEntry(const KNOWN_SNI* known)
{
    return known == &g_RegHostnames[REG_ENTRY_DEVICES_DOT] ||
           known == &g_RegHostnames[REG_ENTRY_DEVICES] ||
           known == &g_RegHostnames[REG_ENTRY_FED_DOT] ||
           known == &g_RegHostnames[REG_ENTRY_FED];
}

#define MASQUE_HOSTNAME_COUNT \
    (sizeof(g_MasqueHostnames) / sizeof(g_MasqueHostnames[0]))
#define REG_HOSTNAME_COUNT \
    (sizeof(g_RegHostnames) / sizeof(g_RegHostnames[0]))

/* A located hostname occurrence in the on-disk image. */
typedef struct OCCURRENCE_TAG
{
    size_t fileOffset;      /* byte offset within the file buffer */
    ULONGLONG virtualAddr;  /* preferred VA = ImageBase + RVA */
    size_t originalLength;  /* length of the matched hostname */
    const KNOWN_SNI* known; /* table entry that matched here */
    BOOL slotConfirmed;     /* fixed-slot storage layout verified */
    size_t slotCapacity;    /* usable bytes at fileOffset when confirmed */
} OCCURRENCE;

typedef struct PE_VIEW_TAG
{
    unsigned char* base;
    size_t size;
    IMAGE_NT_HEADERS64* nt;
    IMAGE_SECTION_HEADER* sections;
    WORD sectionCount;
    ULONGLONG imageBase;
} PE_VIEW;

static unsigned char* ReadWholeFile(const char* path, size_t* outSize)
{
    HANDLE file;
    LARGE_INTEGER fileSize;
    unsigned char* buffer;
    DWORD toRead;
    DWORD readTotal = 0;

    file = CreateFileA(
        path,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (file == INVALID_HANDLE_VALUE)
    {
        UiLog("[!] Unable to open '%s'. Please check that the file exists and is accessible.", path);
        return NULL;
    }

    if (!GetFileSizeEx(file, &fileSize) || fileSize.QuadPart <= 0 ||
        fileSize.QuadPart > (LONGLONG)0x7FFFFFFF)
    {
        UiLog("[!] The file '%s' has an invalid size.", path);
        CloseHandle(file);
        return NULL;
    }

    buffer = (unsigned char*)malloc((size_t)fileSize.QuadPart);
    if (!buffer)
    {
        UiLog("[!] Not enough memory to read '%s'.", path);
        CloseHandle(file);
        return NULL;
    }

    toRead = (DWORD)fileSize.QuadPart;
    while (readTotal < toRead)
    {
        DWORD chunk = 0;
        if (!ReadFile(file, buffer + readTotal, toRead - readTotal, &chunk, NULL) ||
            chunk == 0)
        {
            UiLog("[!] Could not read '%s'.", path);
            free(buffer);
            CloseHandle(file);
            return NULL;
        }
        readTotal += chunk;
    }

    CloseHandle(file);
    *outSize = (size_t)fileSize.QuadPart;
    return buffer;
}

static BOOL WriteWholeFileEx(const char* path, const unsigned char* data, size_t size, BOOL createNew)
{
    HANDLE file;
    DWORD written = 0;
    size_t total = 0;

    file = CreateFileA(
        path,
        GENERIC_WRITE,
        0,
        NULL,
        createNew ? CREATE_NEW : CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (file == INVALID_HANDLE_VALUE)
    {
        UiLog("[!] Unable to save changes to '%s'. Please ensure the app is running as Administrator.", path);
        return FALSE;
    }

    while (total < size)
    {
        DWORD chunk = (size - total > 0x10000000) ? 0x10000000 : (DWORD)(size - total);
        if (!WriteFile(file, data + total, chunk, &written, NULL) || written == 0)
        {
            UiLog("[!] Could not write to '%s'. Please check available disk space and permissions.", path);
            CloseHandle(file);
            if (createNew) DeleteFileA(path);
            return FALSE;
        }
        total += written;
    }

    CloseHandle(file);
    return TRUE;
}

static BOOL WriteWholeFile(const char* path, const unsigned char* data, size_t size)
{
    return WriteWholeFileEx(path, data, size, FALSE);
}

BOOL FileExists(const char* path)
{
    DWORD attrs = GetFileAttributesA(path);
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

/* Return the file's size in bytes, or (ULONGLONG)-1 if it can't be read. */
ULONGLONG FileSize64(const char* path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &fad))
    {
        return (ULONGLONG)-1;
    }
    return ((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
}

static BOOL ParsePe(unsigned char* base, size_t size, PE_VIEW* view)
{
    IMAGE_DOS_HEADER* dos;
    IMAGE_NT_HEADERS64* nt;

    memset(view, 0, sizeof(*view));

    if (size < sizeof(IMAGE_DOS_HEADER))
    {
        UiLog("%s", "[!] The selected file is too small to be a valid executable.");
        return FALSE;
    }

    dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        UiLog("%s", "[!] The selected file is not a valid Windows executable.");
        return FALSE;
    }

    if (dos->e_lfanew < 0 || (size_t)dos->e_lfanew > size ||
        size - (size_t)dos->e_lfanew < sizeof(IMAGE_NT_HEADERS64))
    {
        UiLog("%s", "[!] The executable file header is invalid.");
        return FALSE;
    }

    nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
    {
        UiLog("%s", "[!] The selected file is not a valid Windows executable.");
        return FALSE;
    }

    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        UiLog("%s", "[!] Only 64-bit (x64) versions of Cloudflare WARP are supported.");
        return FALSE;
    }

    view->base = base;
    view->size = size;
    view->nt = nt;
    view->sections = IMAGE_FIRST_SECTION(nt);
    view->sectionCount = nt->FileHeader.NumberOfSections;
    view->imageBase = nt->OptionalHeader.ImageBase;
    {
        size_t sectionOffset = (size_t)dos->e_lfanew + sizeof(DWORD) +
            sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
        WORD i;
        if (nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
            sectionOffset > size || view->sectionCount > (size - sectionOffset) / sizeof(IMAGE_SECTION_HEADER))
        {
            UiLog("%s", "[!] The executable file header is invalid.");
            return FALSE;
        }
        for (i = 0; i < view->sectionCount; ++i)
        {
            const IMAGE_SECTION_HEADER* section = &view->sections[i];
            if (section->PointerToRawData > size || section->SizeOfRawData > size - section->PointerToRawData)
            {
                UiLog("%s", "[!] The executable file header is invalid.");
                return FALSE;
            }
        }
    }
    return TRUE;
}

static BOOL IsDataSection(const IMAGE_SECTION_HEADER* s)
{
    return s->SizeOfRawData > 0 &&
           (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 &&
           ((s->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 ||
            (s->Characteristics & IMAGE_SCN_MEM_WRITE) != 0);
}

static BOOL IsCodeSection(const IMAGE_SECTION_HEADER* s)
{
    return s->SizeOfRawData > 0 &&
           (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
}

/* Measure usable bytes in a registration slot laid out as
   [string][zero pad][0xFF..FF marker][ptr=self][len]. Walk qwords to the
   marker, requiring zero padding and a valid self fat-pointer after it; set
   *outCapacity to the marker distance. FALSE if the layout doesn't match (the
   caller then limits the replacement to the original length). */
static BOOL MeasureRegSlot(
    const PE_VIEW* view,
    const OCCURRENCE* occ,
    size_t* outCapacity)
{
    const size_t maxQwords = 8;   /* examine up to 64 bytes past the string */
    size_t q = (occ->originalLength + 7) / 8;
    size_t i;

    for (; q < maxQwords; ++q)
    {
        size_t pos = occ->fileOffset + q * 8;
        ULONGLONG word;

        if (pos + 24 > view->size ||
            pos + 24 < pos)
        {
            return FALSE;
        }

        memcpy(&word, view->base + pos, sizeof(word));
        if (word != (ULONGLONG)-1)
        {
            continue;
        }

        /* Everything between the string end and the marker must be padding. */
        for (i = occ->originalLength; i < q * 8; ++i)
        {
            if (view->base[occ->fileOffset + i] != 0)
            {
                return FALSE;
            }
        }

        /* The marker must be followed by [ptr=self][len=originalLength]. */
        memcpy(&word, view->base + pos + 8, sizeof(word));
        if (word != occ->virtualAddr)
        {
            return FALSE;
        }
        memcpy(&word, view->base + pos + 16, sizeof(word));
        if (word != (ULONGLONG)occ->originalLength)
        {
            return FALSE;
        }

        *outCapacity = q * 8;
        return TRUE;
    }

    return FALSE;
}

/* Locate every occurrence of the given hostnames in data sections. When
   measureSlots is set (registration family), measure each slot's capacity so a
   longer replacement can be allowed. */
static size_t CollectOccurrences(
    const PE_VIEW* view,
    const KNOWN_SNI* list,
    size_t listCount,
    BOOL measureSlots,
    OCCURRENCE* out,
    size_t maxOut)
{
    size_t count = 0;
    WORD si;
    size_t hi;

    for (si = 0; si < view->sectionCount && count < maxOut; ++si)
    {
        const IMAGE_SECTION_HEADER* s = &view->sections[si];
        unsigned char* secBase;
        size_t secSize;
        size_t off;

        if (!IsDataSection(s))
        {
            continue;
        }

        secBase = view->base + s->PointerToRawData;
        secSize = s->SizeOfRawData;
        if (s->PointerToRawData + secSize > view->size)
        {
            secSize = view->size - s->PointerToRawData;
        }

        for (off = 0; off < secSize && count < maxOut; ++off)
        {
            const KNOWN_SNI* best = NULL;

            /* Pick the longest hostname that matches here, so trailing-dot and
               "-proxy" variants win over their shorter prefixes. */
            for (hi = 0; hi < listCount; ++hi)
            {
                const KNOWN_SNI* known = &list[hi];
                if (off + known->length > secSize)
                {
                    continue;
                }
                if (memcmp(secBase + off, known->value, known->length) != 0)
                {
                    continue;
                }
                if (!best || known->length > best->length)
                {
                    best = known;
                }
            }

            if (best)
            {
                out[count].fileOffset = s->PointerToRawData + off;
                out[count].virtualAddr =
                    view->imageBase + s->VirtualAddress + off;
                out[count].originalLength = best->length;
                out[count].known = best;
                out[count].slotConfirmed = FALSE;
                out[count].slotCapacity = best->length;
                if (measureSlots)
                {
                    out[count].slotConfirmed =
                        MeasureRegSlot(view, &out[count], &out[count].slotCapacity);
                }
                count++;
                /* Skip past this occurrence to avoid a prefix re-match inside it. */
                off += best->length - 1;
            }
        }
    }

    return count;
}

/* Overwrite the hostname in place with the new value. In a confirmed fixed slot
   the rest is zeroed (the runtime reads only (ptr, len)). For packed
   string-table literals the tail is left intact: with no NUL terminator the
   patched length bounds every read, and a linker tail-merged suffix (e.g. a
   shared "cloudflareclient.com") stays valid. */
static void OverwriteHostname(
    PE_VIEW* view,
    const OCCURRENCE* occ,
    const char* newSni,
    size_t newLen)
{
    unsigned char* dst = view->base + occ->fileOffset;
    memcpy(dst, newSni, newLen);
    if (occ->slotConfirmed)
    {
        memset(dst + newLen, 0, occ->slotCapacity - newLen);
    }
}

/* Rewrite Rust &'static str fat-pointer length fields ([ptr][len]) whose ptr
   matches a patched hostname VA, whose len matches the original length, and
   whose occurrence is patched this run (newLens[oi] != 0). */
static DWORD PatchFatPointerLengths(
    PE_VIEW* view,
    const OCCURRENCE* occs,
    const size_t* newLens,
    size_t occCount)
{
    DWORD patched = 0;
    WORD si;

    for (si = 0; si < view->sectionCount; ++si)
    {
        const IMAGE_SECTION_HEADER* s = &view->sections[si];
        unsigned char* secBase;
        size_t secSize;
        size_t off;

        if (!IsDataSection(s))
        {
            continue;
        }

        secBase = view->base + s->PointerToRawData;
        secSize = s->SizeOfRawData;
        if (s->PointerToRawData + secSize > view->size)
        {
            secSize = view->size - s->PointerToRawData;
        }
        if (secSize < sizeof(ULONGLONG) * 2)
        {
            continue;
        }

        for (off = 0; off + sizeof(ULONGLONG) * 2 <= secSize; ++off)
        {
            ULONGLONG refVa;
            ULONGLONG refLen;
            size_t oi;

            memcpy(&refVa, secBase + off, sizeof(refVa));
            memcpy(&refLen, secBase + off + sizeof(refVa), sizeof(refLen));

            for (oi = 0; oi < occCount; ++oi)
            {
                if (newLens[oi] == 0)
                {
                    continue;
                }
                if (refVa == occs[oi].virtualAddr &&
                    refLen == (ULONGLONG)occs[oi].originalLength)
                {
                    ULONGLONG newLen64 = (ULONGLONG)newLens[oi];
                    memcpy(secBase + off + sizeof(refVa), &newLen64, sizeof(newLen64));
                    patched++;
                    break;
                }
            }
        }
    }

    return patched;
}

/* Find the occurrence whose hostname lives at the given VA, or NULL. */
static const OCCURRENCE* FindOccurrenceByVa(
    const OCCURRENCE* occs,
    size_t occCount,
    ULONGLONG va)
{
    size_t oi;
    for (oi = 0; oi < occCount; ++oi)
    {
        if (occs[oi].virtualAddr == va)
        {
            return &occs[oi];
        }
    }
    return NULL;
}

/* Registration hosts also live in two parallel arrays -- [len..][ptr..] -- that
   code indexes at runtime. Rewrite the len paired with each hostname patched
   this run, but only after verifying the whole ptr run is known reg hostnames
   and every len matches its hostname's real length, so unrelated arrays never
   match. */
static DWORD PatchSoaLengths(
    PE_VIEW* view,
    const OCCURRENCE* occs,
    const size_t* newLens,
    size_t occCount,
    BOOL* verified)
{
    DWORD patched = 0;
    WORD si;

    memset(verified, 0, occCount * sizeof(*verified));

    for (si = 0; si < view->sectionCount; ++si)
    {
        const IMAGE_SECTION_HEADER* s = &view->sections[si];
        unsigned char* secBase;
        size_t secSize;
        size_t off;

        if (!IsDataSection(s))
        {
            continue;
        }

        secBase = view->base + s->PointerToRawData;
        secSize = s->SizeOfRawData;
        if (s->PointerToRawData + secSize > view->size)
        {
            secSize = view->size - s->PointerToRawData;
        }

        /* Scan on qword alignment; the arrays are compiler-emitted and
           always aligned. */
        for (off = 0; off + sizeof(ULONGLONG) <= secSize; )
        {
            ULONGLONG word;
            size_t runStart;
            size_t runEnd;
            size_t runCount;
            size_t lenBase;

            memcpy(&word, secBase + off, sizeof(word));
            if (!FindOccurrenceByVa(occs, occCount, word))
            {
                off += sizeof(ULONGLONG);
                continue;
            }

            /* Expand to the full run of hostname-VA qwords around this hit. */
            runStart = off;
            while (runStart >= sizeof(ULONGLONG) &&
                   runStart - sizeof(ULONGLONG) + sizeof(ULONGLONG) <= secSize)
            {
                ULONGLONG prev;
                memcpy(&prev, secBase + runStart - sizeof(ULONGLONG), sizeof(prev));
                if (!FindOccurrenceByVa(occs, occCount, prev))
                {
                    break;
                }
                runStart -= sizeof(ULONGLONG);
            }
            runEnd = off + sizeof(ULONGLONG);
            while (runEnd + sizeof(ULONGLONG) <= secSize)
            {
                ULONGLONG next;
                memcpy(&next, secBase + runEnd, sizeof(next));
                if (!FindOccurrenceByVa(occs, occCount, next))
                {
                    break;
                }
                runEnd += sizeof(ULONGLONG);
            }

            runCount = (runEnd - runStart) / sizeof(ULONGLONG);
            lenBase = runStart - runCount * sizeof(ULONGLONG);

            if (runCount >= 2 &&
                lenBase < runStart &&
                runEnd <= secSize)
            {
                /* Verify the parallel len array pairs up with the ptr array. */
                BOOL allMatch = TRUE;
                BOOL packedLengths = FALSE;
                size_t i;

                for (i = 0; i < runCount; ++i)
                {
                    ULONGLONG ptr;
                    ULONGLONG len;
                    const OCCURRENCE* occ;

                    memcpy(&ptr, secBase + runStart + i * sizeof(ULONGLONG), sizeof(ptr));
                    memcpy(&len, secBase + lenBase + i * sizeof(ULONGLONG), sizeof(len));
                    occ = FindOccurrenceByVa(occs, occCount, ptr);
                    if (!occ || len != (ULONGLONG)occ->originalLength)
                    {
                        allMatch = FALSE;
                        break;
                    }
                }

                /* Newer WARP builds pack the lengths into one byte per entry. */
                if (!allMatch)
                {
                    size_t packedSize = (runCount + 7) & ~(size_t)7;
                    if (packedSize <= runStart)
                    {
                        lenBase = runStart - packedSize;
                        allMatch = TRUE;
                        for (i = 0; i < runCount; ++i)
                        {
                            ULONGLONG ptr;
                            const OCCURRENCE* occ;
                            memcpy(&ptr, secBase + runStart + i * sizeof(ULONGLONG), sizeof(ptr));
                            occ = FindOccurrenceByVa(occs, occCount, ptr);
                            if (!occ || occ->originalLength > 0xff ||
                                (newLens[occ - occs] > 0xff) ||
                                secBase[lenBase + i] != occ->originalLength)
                            {
                                allMatch = FALSE;
                                break;
                            }
                        }
                        for (i = runCount; allMatch && i < packedSize; ++i)
                        {
                            if (secBase[lenBase + i] != 0) allMatch = FALSE;
                        }
                        packedLengths = allMatch;
                    }
                }

                if (allMatch)
                {
                    for (i = 0; i < runCount; ++i)
                    {
                        ULONGLONG ptr;
                        ULONGLONG len;
                        size_t oi;
                        const OCCURRENCE* occ;

                        memcpy(&ptr, secBase + runStart + i * sizeof(ULONGLONG), sizeof(ptr));
                        if (packedLengths)
                            len = secBase[lenBase + i];
                        else
                            memcpy(&len, secBase + lenBase + i * sizeof(ULONGLONG), sizeof(len));
                        occ = FindOccurrenceByVa(occs, occCount, ptr);

                        oi = (size_t)(occ - occs);
                        verified[oi] = TRUE;
                        if (newLens[oi] != 0 && len != (ULONGLONG)newLens[oi])
                        {
                            ULONGLONG newLen64 = (ULONGLONG)newLens[oi];
                            if (packedLengths)
                                secBase[lenBase + i] = (unsigned char)newLen64;
                            else
                                memcpy(secBase + lenBase + i * sizeof(ULONGLONG),
                                       &newLen64, sizeof(newLen64));
                            patched++;
                        }
                    }
                }
            }

            off = runEnd;
        }
    }

    return patched;
}

/* Resolve `lea reg,[rip+disp32]` (REX.W 8D /r) to its target VA. */
static BOOL ResolveLeaTargetVa(
    const PE_VIEW* view,
    const IMAGE_SECTION_HEADER* sec,
    size_t secOffset,
    ULONGLONG* outVa)
{
    const unsigned char* p = view->base + sec->PointerToRawData + secOffset;
    LONG disp;
    ULONGLONG ripVa;

    if ((p[0] != 0x48 && p[0] != 0x49 && p[0] != 0x4C && p[0] != 0x4D) ||
        p[1] != 0x8D)
    {
        return FALSE;
    }

    switch (p[2])
    {
    case 0x05: case 0x0D: case 0x15: case 0x1D:
    case 0x25: case 0x2D: case 0x35: case 0x3D:
        break;
    default:
        return FALSE;
    }

    memcpy(&disp, p + 3, sizeof(disp));
    /* VA of the instruction, then rip points past the 7-byte instruction. */
    ripVa = view->imageBase + sec->VirtualAddress + secOffset + RIP_RELATIVE_LEA_SIZE;
    *outVa = ripVa + (LONGLONG)disp;
    return TRUE;
}

/* Patch `mov r32, imm32` immediates equal to origLen -> newLen within a range. */
static DWORD PatchLengthImmediatesInRange(
    unsigned char* start,
    size_t rangeLen,
    DWORD origLen,
    DWORD newLen)
{
    DWORD patched = 0;
    size_t off;

    for (off = 0; off + 5 <= rangeLen; ++off)
    {
        DWORD value;

        /* B8..BF: mov r32, imm32 */
        if (start[off] >= 0xB8 && start[off] <= 0xBF)
        {
            memcpy(&value, start + off + 1, sizeof(value));
            if (value == origLen)
            {
                memcpy(start + off + 1, &newLen, sizeof(newLen));
                patched++;
                off += 4;
            }
            continue;
        }

        /* 41 B8..BF: mov r8d..r15d, imm32 */
        if (off + 6 <= rangeLen &&
            start[off] == 0x41 &&
            start[off + 1] >= 0xB8 && start[off + 1] <= 0xBF)
        {
            memcpy(&value, start + off + 2, sizeof(value));
            if (value == origLen)
            {
                memcpy(start + off + 2, &newLen, sizeof(newLen));
                patched++;
                off += 5;
            }
        }
    }

    return patched;
}

/* Scan code sections for LEAs that load a hostname patched this run, then fix
   nearby length immediates so the code passes the new length. */
static DWORD PatchCodeLengthImmediates(
    PE_VIEW* view,
    const OCCURRENCE* occs,
    const size_t* newLens,
    size_t occCount)
{
    DWORD patched = 0;
    WORD si;

    for (si = 0; si < view->sectionCount; ++si)
    {
        const IMAGE_SECTION_HEADER* s = &view->sections[si];
        size_t secSize;
        size_t off;

        if (!IsCodeSection(s))
        {
            continue;
        }

        secSize = s->SizeOfRawData;
        if (s->PointerToRawData + secSize > view->size)
        {
            secSize = view->size - s->PointerToRawData;
        }
        if (secSize < RIP_RELATIVE_LEA_SIZE)
        {
            continue;
        }

        for (off = 0; off + RIP_RELATIVE_LEA_SIZE <= secSize; ++off)
        {
            ULONGLONG targetVa;
            size_t oi;
            const OCCURRENCE* matched = NULL;

            if (!ResolveLeaTargetVa(view, s, off, &targetVa))
            {
                continue;
            }

            for (oi = 0; oi < occCount; ++oi)
            {
                if (newLens[oi] != 0 &&
                    targetVa == occs[oi].virtualAddr)
                {
                    matched = &occs[oi];
                    break;
                }
            }

            if (!matched)
            {
                continue;
            }

            {
                size_t winStart = off > STATIC_CODE_PATCH_WINDOW_BEFORE
                    ? off - STATIC_CODE_PATCH_WINDOW_BEFORE
                    : 0;
                size_t winEnd = off + RIP_RELATIVE_LEA_SIZE + STATIC_CODE_PATCH_WINDOW_AFTER;
                if (winEnd > secSize)
                {
                    winEnd = secSize;
                }

                patched += PatchLengthImmediatesInRange(
                    view->base + s->PointerToRawData + winStart,
                    winEnd - winStart,
                    (DWORD)matched->originalLength,
                    (DWORD)newLens[matched - occs]);
            }
        }
    }

    return patched;
}

void BuildBackupPath(const char* target, char* backup, size_t backupSize)
{
    _snprintf(backup, backupSize, "%s%s", target, BACKUP_SUFFIX);
    backup[backupSize - 1] = '\0';
}


/* Restore the original binary from its backup. Returns TRUE on success. */
BOOL RunRestore(const char* target)
{
    char backup[MAX_PATH * 2];
    unsigned char* data;
    size_t size;
    PE_VIEW view;

    BuildBackupPath(target, backup, sizeof(backup));

    if (!FileExists(backup))
    {
        UiLog("%s", "[!] No backup file found. There is nothing to restore.");
        return FALSE;
    }

    data = ReadWholeFile(backup, &size);
    if (!data)
    {
        return FALSE;
    }
    if (!ParsePe(data, size, &view))
    {
        free(data);
        return FALSE;
    }

    /* Guard against a stale backup: if the current binary is a different size,
       WARP was updated after the backup was taken, and restoring would downgrade
       it to the old version. The fresh binary is already unpatched, so there is
       nothing to restore -- tell the user to delete the stale backup instead. */
    if (FileExists(target))
    {
        size_t targetSize = 0;
        unsigned char* cur = ReadWholeFile(target, &targetSize);
        if (cur)
        {
            free(cur);
            if (targetSize != size)
            {
                UiLog("%s", "[!] The backup file is from a different version of Cloudflare WARP.");
                UiLog("%s", "    The current warp-svc.exe is already an original unpatched version.");
                free(data);
                return FALSE;
            }
        }
    }

    if (!WriteWholeFile(target, data, size))
    {
        free(data);
        return FALSE;
    }

    free(data);
    DeleteFileA(backup);
    UiLog("%s", "Original file restored from backup.");
    return TRUE;
}

/* Count occurrences that are patch targets. */
static size_t CountTargets(const OCCURRENCE* occs, size_t occCount)
{
    size_t n = 0;
    size_t i;
    for (i = 0; i < occCount; ++i)
    {
        if (occs[i].known->patchTarget)
        {
            n++;
        }
    }
    return n;
}

BOOL RunInspect(const char* target)
{
    size_t size = 0, masqueCount, regCount;
    PE_VIEW view;
    OCCURRENCE occurrences[MAX_OCCURRENCES];
    unsigned char* data = ReadWholeFile(target, &size);
    if (!data) return FALSE;
    if (!ParsePe(data, size, &view)) { free(data); return FALSE; }
    masqueCount = CollectOccurrences(&view, g_MasqueHostnames, MASQUE_HOSTNAME_COUNT,
                                     FALSE, occurrences, MAX_OCCURRENCES);
    masqueCount = CountTargets(occurrences, masqueCount);
    regCount = CollectOccurrences(&view, g_RegHostnames, REG_HOSTNAME_COUNT,
                                  TRUE, occurrences, MAX_OCCURRENCES);
    regCount = CountTargets(occurrences, regCount);
    UiLog("Format: PE\nArchitectures: x86_64\nMASQUE literals: %zu\nRegistration literals: %zu",
          masqueCount, regCount);
    if (!masqueCount || !regCount)
    {
        char inspectBackup[MAX_PATH * 2];
        BuildBackupPath(target, inspectBackup, sizeof(inspectBackup));
        UiLog("%s", "Original hostnames are missing; this file may be patched or unsupported.");
        if (FileExists(inspectBackup))
            UiLog("%s", "    Restore needs the backup file; keep it until you are done.");
    }
    UiLog("%s", "Note: WARP updates replace the service executable. Run Patch again after an update.");
    free(data);
    return TRUE;
}

/* Smallest length among the patch-target entries of a known-hostname list;
   the replacement must fit inside it (in-place limit). */
static size_t MinTargetLength(const KNOWN_SNI* list, size_t listCount)
{
    size_t best = (size_t)-1;
    size_t i;
    for (i = 0; i < listCount; ++i)
    {
        if (list[i].patchTarget && list[i].length < best)
        {
            best = list[i].length;
        }
    }
    return best;
}

/* Largest length that every occurrence of a hostname group (consumer vs
   Zero Trust devices/federal) can hold in place. */
static size_t GroupCapacity(
    const OCCURRENCE* occs,
    size_t occCount,
    BOOL ztGroup)
{
    size_t best = (size_t)-1;
    size_t i;
    for (i = 0; i < occCount; ++i)
    {
        size_t cap;
        if (IsZtRegEntry(occs[i].known) != (ztGroup ? TRUE : FALSE))
        {
            continue;
        }
        cap = occs[i].slotConfirmed ? occs[i].slotCapacity : occs[i].originalLength;
        if (cap < best)
        {
            best = cap;
        }
    }
    return best;
}

/* TRUE when the binary contains any occurrence of a hostname group. */
static BOOL GroupPresent(const OCCURRENCE* occs, size_t occCount, BOOL ztGroup)
{
    size_t i;
    for (i = 0; i < occCount; ++i)
    {
        if (IsZtRegEntry(occs[i].known) == (ztGroup ? TRUE : FALSE))
        {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL FedPresent(const OCCURRENCE* occs, size_t occCount)
{
    size_t i;
    for (i = 0; i < occCount; ++i)
    {
        if (occs[i].known == &g_RegHostnames[REG_ENTRY_FED_DOT] ||
            occs[i].known == &g_RegHostnames[REG_ENTRY_FED])
        {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL DevicesPresent(const OCCURRENCE* occs, size_t occCount)
{
    for (size_t i = 0; i < occCount; ++i)
        if (occs[i].known == &g_RegHostnames[REG_ENTRY_DEVICES_DOT] ||
            occs[i].known == &g_RegHostnames[REG_ENTRY_DEVICES])
            return TRUE;
    return FALSE;
}

/* Build the trailing-dot FQDN form of a replacement hostname. Points
   *outFinal at the dotted form when it fits the capacity, otherwise at the
   as-typed string when that alone fits. Returns FALSE when neither fits. */
static BOOL ChooseReplacement(
    const char* host,
    size_t hostLen,
    char* dottedBuf,
    size_t dottedBufSize,
    size_t capacity,
    const char** outFinal,
    size_t* outLen)
{
    size_t dottedLen;
    if (hostLen > 0 && host[hostLen - 1] == '.')
    {
        dottedLen = hostLen;
        _snprintf(dottedBuf, dottedBufSize, "%s", host);
    }
    else
    {
        dottedLen = hostLen + 1;
        _snprintf(dottedBuf, dottedBufSize, "%s.", host);
    }
    dottedBuf[dottedBufSize - 1] = '\0';

    if (dottedLen <= capacity)
    {
        *outFinal = dottedBuf;
        *outLen = dottedLen;
        return TRUE;
    }
    if (hostLen <= capacity)
    {
        *outFinal = host;
        *outLen = hostLen;
        return TRUE;
    }
    return FALSE;
}

/* Patch the target's MASQUE SNI, registration API and Zero Trust API
   hostnames. Returns TRUE on success. */
BOOL RunPatch(const char* target, const char* newSni, const char* newRegSni, const char* newZtSni)
{
    char backup[MAX_PATH * 2];
    unsigned char* source = NULL;
    unsigned char* original = NULL;
    BOOL refreshBackup = FALSE;
    size_t sourceSize = 0;
    size_t targetSize = 0;
    PE_VIEW view;
    OCCURRENCE masqueOccs[MAX_OCCURRENCES];
    OCCURRENCE regOccs[MAX_OCCURRENCES];
    size_t masqueLens[MAX_OCCURRENCES];
    size_t regLens[MAX_OCCURRENCES];
    BOOL regVerified[MAX_OCCURRENCES];
    const char* regValues[MAX_OCCURRENCES];
    size_t masqueCount = 0;
    size_t regCount = 0;
    size_t newLen;
    size_t minMasqueLen;
    size_t regLenPlain;
    size_t ztLenPlain;
    char regDotted[256];
    char ztDotted[256];
    const char* regFinal = "";
    size_t regLenFinal = 0;
    const char* ztFinal = "";
    size_t ztLenFinal = 0;
    size_t i;

    newLen = newSni ? strlen(newSni) : 0;
    minMasqueLen = MinTargetLength(g_MasqueHostnames, MASQUE_HOSTNAME_COUNT);
    if (!newSni && !newRegSni && !newZtSni)
    {
        UiLog("[!] Please specify at least one of MASQUE SNI, registration API, or Zero Trust API.");
        return FALSE;
    }
    if (newSni && newLen == 0)
    {
        UiLog("[!] MASQUE SNI cannot be empty. Please enter a hostname (e.g. %s).", DEFAULT_SNI);
        return FALSE;
    }
    if (newSni && newLen > minMasqueLen)
    {
        UiLog("[!] The MASQUE SNI '%s' is too long (%zu characters; maximum allowed is %zu).",
              newSni, newLen, minMasqueLen);
        UiLog("    Tip: The default '%s' is recommended.", DEFAULT_SNI);
        return FALSE;
    }

    regLenPlain = newRegSni ? strlen(newRegSni) : 0;
    if (newRegSni && regLenPlain == 0)
    {
        UiLog("[!] Registration API hostname cannot be empty. Please enter a hostname (e.g. %s).", DEFAULT_REG_SNI);
        return FALSE;
    }
    if (newRegSni && regLenPlain > sizeof(regDotted) - 2)
    {
        UiLog("[!] The registration hostname is too long (maximum %zu characters).",
              sizeof(regDotted) - 2);
        UiLog("    Tip: The default '%s' is recommended.", DEFAULT_REG_SNI);
        return FALSE;
    }

    ztLenPlain = newZtSni ? strlen(newZtSni) : 0;
    if (newZtSni && ztLenPlain == 0)
    {
        UiLog("[!] Zero Trust API hostname cannot be empty. Please enter a hostname (e.g. %s).", DEFAULT_REG_SNI);
        return FALSE;
    }
    if (newZtSni && ztLenPlain > sizeof(ztDotted) - 2)
    {
        UiLog("[!] The Zero Trust hostname is too long (maximum %zu characters).",
              sizeof(ztDotted) - 2);
        return FALSE;
    }

    if (!FileExists(target))
    {
        UiLog("[!] Could not find warp-svc.exe at: %s", target);
        UiLog("%s", "    Please verify the installation path.");
        return FALSE;
    }

    BuildBackupPath(target, backup, sizeof(backup));

    /* Pick the pristine source by inspecting the target (patching never changes
       the size): if every family's hostnames are present it is pristine, so
       refresh the backup from it. Otherwise it is already patched -- use the
       backup, but only if it is the same size (a mismatch means a stale backup
       from an older WARP version, which would downgrade the binary). */
    {
        unsigned char* targetBuf;
        PE_VIEW targetView;
        size_t tMasque;
        size_t tReg;
        BOOL masqOk;
        BOOL consumerOk;
        BOOL devicesOk;
        BOOL fedOk;

        targetBuf = ReadWholeFile(target, &targetSize);
        if (!targetBuf)
        {
            return FALSE;
        }
        if (!ParsePe(targetBuf, targetSize, &targetView))
        {
            free(targetBuf);
            return FALSE;
        }
        tMasque = CollectOccurrences(&targetView, g_MasqueHostnames,
                                     MASQUE_HOSTNAME_COUNT, FALSE,
                                     masqueOccs, MAX_OCCURRENCES);
        tReg = CollectOccurrences(&targetView, g_RegHostnames,
                                  REG_HOSTNAME_COUNT, TRUE,
                                  regOccs, MAX_OCCURRENCES);
        masqOk = CountTargets(masqueOccs, tMasque) > 0;
        consumerOk = GroupPresent(regOccs, tReg, FALSE);
        devicesOk = DevicesPresent(regOccs, tReg);
        fedOk = FedPresent(regOccs, tReg);

        if (masqOk && consumerOk && devicesOk && fedOk)
        {
            /* Pristine source containing all original hostnames: refresh the backup */
            refreshBackup = TRUE;
            source = targetBuf;
            sourceSize = targetSize;
            view = targetView;
            masqueCount = tMasque;
            regCount = tReg;
        }
        else
        {
            /* Target is already patched -> never refresh backup from a non-pristine target */
            refreshBackup = FALSE;

            if (!FileExists(backup))
            {
                UiLog("%s", "[!] Could not find original hostnames in warp-svc.exe and no backup exists.");
                UiLog("%s", "    The file may already be patched, or this version of WARP is not supported.");
                free(targetBuf);
                return FALSE;
            }

            /* Can targetBuf provide the hostnames for the requested patch? */
            BOOL canUseTarget = TRUE;
            if (newSni && !masqOk) canUseTarget = FALSE;
            if (newRegSni && !consumerOk) canUseTarget = FALSE;
            if (newZtSni && (!devicesOk || !fedOk)) canUseTarget = FALSE;

            if (canUseTarget)
            {
                source = targetBuf;
                sourceSize = targetSize;
                view = targetView;
                masqueCount = tMasque;
                regCount = tReg;
            }
            else
            {
                free(targetBuf);

                source = ReadWholeFile(backup, &sourceSize);
                if (!source)
                {
                    return FALSE;
                }

                if (sourceSize != targetSize)
                {
                    UiLog("%s", "[!] The backup file is from a different version of Cloudflare WARP.");
                    UiLog("    Please delete '%s' and re-run against a fresh installation.", backup);
                    free(source);
                    return FALSE;
                }

                if (!ParsePe(source, sourceSize, &view))
                {
                    free(source);
                    return FALSE;
                }

                tMasque = CollectOccurrences(&view, g_MasqueHostnames,
                                             MASQUE_HOSTNAME_COUNT, FALSE,
                                             masqueOccs, MAX_OCCURRENCES);
                tReg = CollectOccurrences(&view, g_RegHostnames,
                                          REG_HOSTNAME_COUNT, TRUE,
                                          regOccs, MAX_OCCURRENCES);
                masqueCount = tMasque;
                regCount = tReg;
                if ((newSni && CountTargets(masqueOccs, masqueCount) == 0) ||
                    (newRegSni && !GroupPresent(regOccs, regCount, FALSE)) ||
                    (newZtSni && (!DevicesPresent(regOccs, regCount) || !FedPresent(regOccs, regCount))))
                {
                    UiLog("%s", "[!] Could not find original hostnames in the backup file.");
                    UiLog("%s", "    This version of Cloudflare WARP may not be supported.");
                    free(source);
                    return FALSE;
                }
            }
        }
    }

    /* Every API host is stored as a trailing-dot FQDN, so prefer the dotted
       form of the input; fall back to as-typed only when that alone fits. */
    if (newRegSni)
    {
        size_t regCap = GroupCapacity(regOccs, regCount, FALSE);
        if (!ChooseReplacement(newRegSni, regLenPlain, regDotted, sizeof(regDotted),
                               regCap, &regFinal, &regLenFinal))
        {
            UiLog("[!] Registration hostname '%s' is too long (%zu characters; maximum is %zu).",
                  newRegSni, regLenPlain, regCap);
            UiLog("    Tip: The default '%s' is recommended.", DEFAULT_REG_SNI);
            free(source);
            return FALSE;
        }
    }
    if (newZtSni)
    {
        size_t ztCap = GroupCapacity(regOccs, regCount, TRUE);
        if (!ChooseReplacement(newZtSni, ztLenPlain, ztDotted, sizeof(ztDotted),
                               ztCap, &ztFinal, &ztLenFinal))
        {
            UiLog("[!] Zero Trust hostname '%s' is too long (%zu characters; maximum is %zu).",
                  newZtSni, ztLenPlain, ztCap);
            free(source);
            return FALSE;
        }
    }

    if (refreshBackup)
    {
        original = (unsigned char*)malloc(sourceSize);
        if (!original) { free(source); return FALSE; }
        memcpy(original, source, sourceSize);
    }

    /* Decide what each occurrence becomes; a 0 length leaves it unchanged. */
    for (i = 0; i < masqueCount; ++i)
    {
        masqueLens[i] = (newSni && masqueOccs[i].known->patchTarget) ? newLen : 0;
    }
    for (i = 0; i < regCount; ++i)
    {
        regLens[i] = 0;
        regValues[i] = NULL;
        if (IsZtRegEntry(regOccs[i].known))
        {
            if (!newZtSni)
            {
                continue;
            }
            /* A replacement equal to the endpoint already in the binary is a
               no-op; keep the original string so the array anchors stay put. */
            if (regOccs[i].originalLength == ztLenFinal &&
                memcmp(view.base + regOccs[i].fileOffset, ztFinal, ztLenFinal) == 0)
            {
                UiLog("[~] Zero Trust endpoint '%s' is already in use; left unchanged.", ztFinal);
                continue;
            }
            regLens[i] = ztLenFinal;
            regValues[i] = ztFinal;
        }
        else
        {
            if (!newRegSni)
            {
                continue;
            }
            regLens[i] = regLenFinal;
            regValues[i] = regFinal;
        }
    }

    /* Overwrite the hostname strings in place. */
    if (newSni)
    {
        for (i = 0; i < masqueCount; ++i)
        {
            if (masqueLens[i])
            {
                OverwriteHostname(&view, &masqueOccs[i], newSni, masqueLens[i]);
            }
        }
        PatchFatPointerLengths(&view, masqueOccs, masqueLens, masqueCount);
        PatchCodeLengthImmediates(&view, masqueOccs, masqueLens, masqueCount);
    }
    if (newRegSni || newZtSni)
    {
        for (i = 0; i < regCount; ++i)
        {
            if (regLens[i])
            {
                OverwriteHostname(&view, &regOccs[i], regValues[i], regLens[i]);
            }
        }
        PatchFatPointerLengths(&view, regOccs, regLens, regCount);
        PatchSoaLengths(&view, regOccs, regLens, regCount, regVerified);
        PatchCodeLengthImmediates(&view, regOccs, regLens, regCount);
    }

    /* Every changed API length must be paired with a verified pointer-array
       entry. Updating another endpoint's length does not prove this one safe. */
    for (i = 0; i < regCount; ++i)
    {
        if (regLens[i] && regOccs[i].originalLength != regLens[i] && !regVerified[i])
        {
            UiLog("%s", "[!] Could not safely update API hostname lengths in this version of WARP.");
            free(source);
            free(original);
            return FALSE;
        }
    }

    if (original)
    {
        BOOL backedUp = WriteWholeFile(backup, original, sourceSize);
        free(original);
        if (!backedUp) { free(source); return FALSE; }
        UiLog("%s", "Backup...");
    }
    if (!WriteWholeFile(target, view.base, view.size))
    {
        free(source);
        return FALSE;
    }

    free(source);
    UiLog("%s", "Patching...");
    return TRUE;
}

#endif // _WIN32


namespace warp {



Inspection inspect_pe(const Bytes&) {
    Inspection insp;
    insp.format = "PE";
    insp.architectures = {"x86_64"};
    insp.notes.push_back("Windows PE64 format");
    return insp;
}

PatchResult patch_pe(const Bytes&, const PatchOptions&) {
    throw std::runtime_error("Direct in-memory patching for PE is handled via RunPatch on disk.");
}

} // namespace warp
#else // !_WIN32

namespace warp {

Inspection inspect_pe(const Bytes&) {
    Inspection insp;
    insp.format = "PE";
    insp.architectures = {"x86_64"};
    return insp;
}
PatchResult patch_pe(const Bytes&, const PatchOptions&) {
    throw std::runtime_error("PE patching is only supported on Windows.");
}
} // namespace warp

#endif
