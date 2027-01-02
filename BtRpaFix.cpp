// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

#include "lilu_min.hpp"
#include "PageGuard.hpp"
#include "trampoline_blob.h"

#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <libkern/OSAtomic.h>
#include <pexpert/pexpert.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>
#include <string.h>
#include <stdint.h>

struct ipc_port;
struct vnode;

namespace {

constexpr size_t kPageSize = 4096;
constexpr uint32_t kMhMagic64 = 0xFEEDFACF;      // MH_MAGIC_64
constexpr uint32_t kCpuTypeX86_64 = 0x01000007;  // CPU_TYPE_X86_64
constexpr uint32_t kLcSegment64 = 0x19;          // LC_SEGMENT_64
constexpr uint32_t kMaxPatchLen = 16;
constexpr uint32_t kDataReserveBytes = 0x190;    // 384B table + 4B cursor + 12B align/pad
constexpr int kUbcInvalidate = 0x04;
constexpr int kErrBadMsg = 94;
constexpr size_t kMaxInFlightThreads = 32;
constexpr size_t kMaxDeferredPages = 8;
constexpr uint64_t kMaxPageinRetryBytes = 1024ULL * 1024ULL;
constexpr size_t kModuleVersionNum = 32; // Lilu parseModuleVersion("0.3.2")
constexpr size_t kSiteCount = 9;

const char kTargetPath[] = "/usr/sbin/bluetoothd";

// Verified unique masked x86_64 byte signatures across macOS bluetoothd builds (tested on 25G83 & 25G342)
const uint8_t kSigHook1[25] = {
    0x85, 0xc0, 0x75, 0x15, 0x80, 0x7d, 0xd7, 0x00, 0x74, 0x0f,
    0x8b, 0x45, 0xb8, 0x8b, 0x4d, 0xbb, 0x41, 0x89, 0x4c, 0x24, 0x03, 0x41, 0x89, 0x04, 0x24
};
const uint8_t kMaskHook1[25] = {
    1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
};

const uint8_t kSigHook2[23] = {
    0x41, 0x0f, 0xb6, 0x17, 0x49, 0x8d, 0x4f, 0x01,
    0x48, 0x8d, 0x35, 0,0,0,0,
    0xbf, 0xb1, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xe8
};
const uint8_t kMaskHook2[23] = {
    1,1,1,1,1,1,1,1,
    1,1,1,0,0,0,0,
    1,1,1,1,1,1,1,1
};

const uint8_t kSigHook3[23] = {
    0x41, 0x0f, 0xb6, 0x17, 0x49, 0x8d, 0x4f, 0x01,
    0x48, 0x8d, 0x35, 0,0,0,0,
    0xbf, 0xb2, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xe8
};
const uint8_t kMaskHook3[23] = {
    1,1,1,1,1,1,1,1,
    1,1,1,0,0,0,0,
    1,1,1,1,1,1,1,1
};

const uint8_t kSigHook4[24] = {
    0x48, 0x8d, 0x35, 0,0,0,0,
    0x45, 0x31, 0xf6,
    0xbf, 0xb0, 0x00, 0x00, 0x00,
    0x31, 0xc0, 0xe8, 0,0,0,0, 0x85, 0xc0
};
const uint8_t kMaskHook4[24] = {
    1,1,1,0,0,0,0,
    1,1,1,
    1,1,1,1,1,
    1,1,1,0,0,0,0, 1,1
};

const uint8_t kSigPhyWait[23] = {
    0x8b, 0x4d, 0xb8, 0x89, 0xc8, 0x8a, 0x55, 0xbf, 0x08, 0xd0, 0xa8, 0x01,
    0x74, 0,
    0x89, 0xc8, 0x34, 0x01, 0x20, 0xd0, 0x3c, 0x01, 0x75
};
const uint8_t kMaskPhyWait[23] = {
    1,1,1,1,1,1,1,1,1,1,1,1,
    1,0,
    1,1,1,1,1,1,1,1,1
};
const uint8_t kInlinePhyPatch[1] = { 0xeb };

const uint8_t kSigUsbForceExt[33] = {
    0x4c, 0x8b, 0x75, 0xb0, 0x44, 0x89, 0xf0, 0x34, 0x01,
    0x88, 0x05, 0,0,0,0,
    0x48, 0x8d, 0x1d, 0,0,0,0,
    0x48, 0x8d, 0x05, 0,0,0,0,
    0x41, 0xf6, 0xc6, 0x01
};
const uint8_t kMaskUsbForceExt[33] = {
    1,1,1,1, 1,1,1, 1,1,
    1,1,0,0,0,0,
    1,1,1,0,0,0,0,
    1,1,1,0,0,0,0,
    1,1,1,1
};
const uint8_t kInlineUsbForceExt[9] = {
    0x41, 0xbe, 0x01, 0x00, 0x00, 0x00, 0x31, 0xc0, 0x90
};

const uint8_t kSigUsbForceExtEarly[42] = {
    0x44, 0x89, 0xf7, 0x48, 0x89, 0xc6, 0x48, 0x89, 0xda,
    0xe8, 0,0,0,0,
    0x45, 0x31, 0xf6, 0x85, 0xc0,
    0x0f, 0x85, 0,0,0,0,
    0x83, 0x7d, 0xc0, 0x00,
    0x0f, 0x84, 0,0,0,0,
    0x4c, 0x89, 0xbd, 0x70, 0xff, 0xff, 0xff
};
const uint8_t kMaskUsbForceExtEarly[42] = {
    1,1,1, 1,1,1, 1,1,1,
    1,0,0,0,0,
    1,1,1, 1,1,
    1,1,0,0,0,0,
    1,1,1,1,
    1,1,0,0,0,0,
    1,1,1,1,1,1,1
};
const uint8_t kInlineUsbForceExtEarly[16] = {
    0x74, 0x0e,
    0xc7, 0x45, 0xc0, 0x00, 0x00, 0x00, 0x00,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
};

const uint8_t kSigCheckDevIf[23] = {
    0x48, 0x85, 0xdb, 0x0f, 0x84, 0,0,0,0,
    0x48, 0x8b, 0x43, 0x20,
    0x48, 0x83, 0x38, 0x00,
    0x0f, 0x84, 0,0,0,0
};
const uint8_t kMaskCheckDevIf[23] = {
    1,1,1, 1,1,0,0,0,0,
    1,1,1,1,
    1,1,1,1,
    1,1,0,0,0,0
};

const uint8_t kSigSafeReenum[17] = {
    0x48, 0x8b, 0x7b, 0x20, 0x48, 0x8b, 0x07, 0x31, 0xf6,
    0xff, 0x90, 0x28, 0x01, 0x00, 0x00, 0x89, 0xc3
};
const uint8_t kMaskSafeReenum[17] = {
    1,1,1,1, 1,1,1, 1,1,
    1,1,1,1,1,1, 1,1
};

struct SiteSpec {
    const char *label;
    const uint8_t *sig;
    const uint8_t *mask;
    size_t sigLen;
    uint32_t patchDelta;
    uint32_t patchLen;
    uint32_t caveEntryOff;
    const uint8_t *inlinePatch;
    bool isWakeFix;
};

static const SiteSpec kSites[kSiteCount] = {
    { "hook1_save_rpa",   kSigHook1,       kMaskHook1,       sizeof(kSigHook1),       10, 15, kOff_hook1_save_rpa,    nullptr,            false },
    { "hook2_add_fal",    kSigHook2,       kMaskHook2,       sizeof(kSigHook2),        0,  8, kOff_hook2_add_fal,     nullptr,            false },
    { "hook3_rem_fal",    kSigHook3,       kMaskHook3,       sizeof(kSigHook3),        0,  8, kOff_hook3_rem_fal,     nullptr,            false },
    { "hook4_clr_fal",    kSigHook4,       kMaskHook4,       sizeof(kSigHook4),       10,  5, kOff_hook4_clr_fal,     nullptr,            false },
    { "phy_wait_bypass",  kSigPhyWait,     kMaskPhyWait,     sizeof(kSigPhyWait),     12,  1, 0,                      kInlinePhyPatch,    false },
    { "usb_force_ext",    kSigUsbForceExt, kMaskUsbForceExt, sizeof(kSigUsbForceExt),  0,  9, 0,                      kInlineUsbForceExt, true  },
    { "usb_force_ext_early", kSigUsbForceExtEarly, kMaskUsbForceExtEarly, sizeof(kSigUsbForceExtEarly), 19, 16, 0, kInlineUsbForceExtEarly, true },
    { "hook5_check_devif",kSigCheckDevIf,  kMaskCheckDevIf,  sizeof(kSigCheckDevIf),   9,  8, kOff_hook5_check_devif, nullptr,            true  },
    { "hook6_safe_reenum",kSigSafeReenum,  kMaskSafeReenum,  sizeof(kSigSafeReenum),   0, 15, kOff_hook6_safe_reenum, nullptr,            true  },
};

using CsValidatePageFn = void (*)(vnode *, ipc_port *, uint64_t, const void *, int *, int *, int *);
using UbcMsyncFn = int (*)(vnode *, off_t, off_t, off_t *, int);
using VnodeVidFn = uint32_t (*)(vnode *);
using CurrentThreadFn = void *(*)();
using VnodePageinFn = int (*)(vnode *, void *, uint32_t, uint64_t, uint32_t, int, int *);

mach_vm_address_t gOrigCsValidate = 0;
mach_vm_address_t gOrigVnodePagein = 0;
UbcMsyncFn gUbcMsyncFn = nullptr;
VnodeVidFn gVnodeVidFn = nullptr;
CurrentThreadFn gCurrentThreadFn = nullptr;
IOSimpleLock *gPgLock = nullptr;
IOSimpleLock *gLayoutLock = nullptr;

volatile uint32_t gRoutedOk = 0;
volatile uint32_t gHitsH1 = 0;
volatile uint32_t gHitsH2 = 0;
volatile uint32_t gHitsH3 = 0;
volatile uint32_t gHitsH4 = 0;
volatile uint32_t gHitsCave = 0;
volatile uint32_t gHitsPhyWait = 0;
volatile uint32_t gHitsUsbExt = 0;
volatile uint32_t gHitsUsbExtEarly = 0;
volatile uint32_t gHitsDevIf = 0;
volatile uint32_t gHitsReenum = 0;
volatile uint32_t gPgEvicts = 0;
volatile uint32_t gPgRetries94 = 0;
volatile uint32_t gPgErrors = 0;

volatile uint32_t *const kSiteCounters[kSiteCount] = {
    &gHitsH1, &gHitsH2, &gHitsH3, &gHitsH4, &gHitsPhyWait,
    &gHitsUsbExt, &gHitsUsbExtEarly, &gHitsDevIf, &gHitsReenum
};

bool gDisabled = false;
bool gPageGuardDisabled = false;
bool gWakeFixDisabled = false;
bool gPageGuardActive = false;
bool gDebugEnabled = false;
bool gStartedOk = false;

bool gPgOverflowLogged = false;
bool gInFlightFullLogged = false;
bool gCaveRejectedLogged = false;

PageGuard::FilePages gBtPages;
void *gInFlightThreads[kMaxInFlightThreads] = {};

// Runtime-discovered Mach-O layout & relocated cave/site state
vnode *gBluetoothdVnode = nullptr;
uint32_t gBluetoothdVid = 0;
uint32_t gLayoutGen = 0;
bool gLayoutReady = false;
bool gCaveInHeader = false;
uint32_t gCaveState = 0; // 0=unverified, 1=installed/ok, 2=rejected (non-zero collision)
uint64_t gHeaderPageOff = 0;
uint64_t gTextVmAddr = 0;
uint64_t gTextCodeStart = 0;
uint64_t gTextCodeEnd = 0;
uint64_t gCaveVA = 0;
uint64_t gCavePageRelOff = 0;
uint32_t gCaveInPage = 0;
uint8_t gCaveBlob[sizeof(kCaveTemplate)] = {};

uint64_t gDeferredPages[kMaxDeferredPages] = {};
uint32_t gDeferredCount = 0;
uint32_t gDeferredGen = 0;

uint32_t gSiteState[kSiteCount] = {};
uint64_t gSiteRelOff[kSiteCount] = {
    UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX,
    UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX
};
uint8_t gSiteOrig[kSiteCount][kMaxPatchLen] = {};
uint8_t gSitePatch[kSiteCount][kMaxPatchLen] = {};

#define btrpa_dbg_log(fmt, ...) do { \
    if (__atomic_load_n(&gDebugEnabled, __ATOMIC_ACQUIRE)) { \
        lilu_os_log(fmt, ##__VA_ARGS__); \
    } \
} while (0)

struct LayoutSnapshot {
    bool ready = false;
    bool inHeader = false;
    uint32_t gen = 0;
    vnode *vp = nullptr;
    uint32_t vid = 0;
    uint64_t headerPageOff = 0;
    uint64_t textVmAddr = 0;
    uint64_t textCodeStart = 0;
    uint64_t textCodeEnd = 0;
    uint64_t caveVA = 0;
    uint64_t cavePageRelOff = 0;
    uint32_t caveInPage = 0;
};

struct LayoutLogInfo {
    bool ok = false;
    bool inHeader = false;
    uint64_t hdr = 0;
    uint64_t cave = 0;
    uint64_t table = 0;
};

int sysctlHandler(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
    (void)arg1;
    (void)arg2;
    char buf[256];
    uint32_t rt = __atomic_load_n(&gRoutedOk, __ATOMIC_ACQUIRE);
    uint32_t lay = 0;
    bool inHdr = false;
    IOSimpleLock *layLock = __atomic_load_n(&gLayoutLock, __ATOMIC_ACQUIRE);
    if (layLock) {
        IOSimpleLockLock(layLock);
        lay = gLayoutReady ? 1U : 0U;
        inHdr = gCaveInHeader;
        IOSimpleLockUnlock(layLock);
    }
    uint32_t pg = __atomic_load_n(&gPageGuardActive, __ATOMIC_ACQUIRE) ? 1U : 0U;
    uint32_t trk = 0;
    if (pg) {
        IOSimpleLock *pgLock = __atomic_load_n(&gPgLock, __ATOMIC_ACQUIRE);
        if (pgLock) {
            IOSimpleLockLock(pgLock);
            trk = gBtPages.count;
            IOSimpleLockUnlock(pgLock);
        }
    }
    const char *loc = !lay ? "none" : (inHdr ? "hdr" : "tail");
    snprintf(buf, sizeof(buf),
             "v=0.3.2 rt=%u lay=%u h1=%u h2=%u h3=%u h4=%u cave=%u phy=%u uext=%u uexte=%u dchk=%u ree=%u loc=%s pg=%u trk=%u ev=%u rt94=%u err=%u",
             rt, lay, gHitsH1, gHitsH2, gHitsH3, gHitsH4, gHitsCave, gHitsPhyWait,
             gHitsUsbExt, gHitsUsbExtEarly, gHitsDevIf, gHitsReenum, loc, pg, trk,
             __atomic_load_n(&gPgEvicts, __ATOMIC_RELAXED),
             __atomic_load_n(&gPgRetries94, __ATOMIC_RELAXED),
             __atomic_load_n(&gPgErrors, __ATOMIC_RELAXED));
    return sysctl_handle_string(oidp, buf, sizeof(buf), req);
}

SYSCTL_PROC(_debug, OID_AUTO, btrpafix, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_NOAUTO,
            nullptr, 0, sysctlHandler, "A", "BtRpaFix status");

inline uint32_t readU32LE(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t readU64LE(const uint8_t *p) {
    return static_cast<uint64_t>(readU32LE(p)) |
           (static_cast<uint64_t>(readU32LE(p + 4)) << 32);
}

inline void writeI32LE(uint8_t *p, int32_t v) {
    uint32_t u = static_cast<uint32_t>(v);
    p[0] = static_cast<uint8_t>(u & 0xffU);
    p[1] = static_cast<uint8_t>((u >> 8) & 0xffU);
    p[2] = static_cast<uint8_t>((u >> 16) & 0xffU);
    p[3] = static_cast<uint8_t>((u >> 24) & 0xffU);
}

bool eqFixedName(const uint8_t *field16, const char *name) {
    size_t nlen = strlen(name);
    if (nlen > 16) return false;
    for (size_t i = 0; i < nlen; i++) {
        if (field16[i] != static_cast<uint8_t>(name[i])) return false;
    }
    return nlen == 16 || field16[nlen] == 0;
}

bool isBluetoothd(vnode *vp) {
    if (!vp) return false;
    char path[MAXPATHLEN];
    int len = sizeof(path);
    if (vn_getpath(vp, path, &len) != 0) return false;
    return strcmp(path, kTargetPath) == 0;
}

LayoutSnapshot snapshotLayoutLocked() {
    LayoutSnapshot s;
    s.ready = gLayoutReady;
    s.inHeader = gCaveInHeader;
    s.gen = gLayoutGen;
    s.vp = gBluetoothdVnode;
    s.vid = gBluetoothdVid;
    s.headerPageOff = gHeaderPageOff;
    s.textVmAddr = gTextVmAddr;
    s.textCodeStart = gTextCodeStart;
    s.textCodeEnd = gTextCodeEnd;
    s.caveVA = gCaveVA;
    s.cavePageRelOff = gCavePageRelOff;
    s.caveInPage = gCaveInPage;
    return s;
}

void acquireLayoutLock() {
    IOSimpleLock *lock = __atomic_load_n(&gLayoutLock, __ATOMIC_ACQUIRE);
    if (lock) IOSimpleLockLock(lock);
}

void releaseLayoutLock() {
    IOSimpleLock *lock = __atomic_load_n(&gLayoutLock, __ATOMIC_ACQUIRE);
    if (lock) IOSimpleLockUnlock(lock);
}

uint64_t hashPage4K(const uint8_t *page) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t off = 0; off < kPageSize; off += sizeof(uint64_t)) {
        uint64_t w = 0;
        memcpy(&w, page + off, sizeof(w));
        h ^= w;
        h *= 1099511628211ULL;
    }
    return h;
}

enum class InFlightResult { Entered, Reentrant, Full };

InFlightResult pageGuardEnterInFlightLocked(void *tid, bool *shouldLogFull) {
    if (shouldLogFull) *shouldLogFull = false;
    if (!tid) {
        if (gInFlightThreads[0] != nullptr) {
            if (!gInFlightFullLogged) {
                gInFlightFullLogged = true;
                if (shouldLogFull) *shouldLogFull = true;
            }
            return InFlightResult::Full;
        }
        gInFlightThreads[0] = reinterpret_cast<void *>(1);
        return InFlightResult::Entered;
    }
    for (size_t i = 0; i < kMaxInFlightThreads; i++) {
        if (gInFlightThreads[i] == tid) return InFlightResult::Reentrant;
    }
    for (size_t i = 0; i < kMaxInFlightThreads; i++) {
        if (gInFlightThreads[i] == nullptr) {
            gInFlightThreads[i] = tid;
            return InFlightResult::Entered;
        }
    }
    if (!gInFlightFullLogged) {
        gInFlightFullLogged = true;
        if (shouldLogFull) *shouldLogFull = true;
    }
    return InFlightResult::Full;
}

void pageGuardLeaveInFlightLocked(void *tid) {
    void *key = tid ? tid : reinterpret_cast<void *>(1);
    for (size_t i = 0; i < kMaxInFlightThreads; i++) {
        if (gInFlightThreads[i] == key) {
            gInFlightThreads[i] = nullptr;
            return;
        }
    }
}

void pageGuardRecord(vnode *vp, uint64_t pageOffset) {
    if (!__atomic_load_n(&gPageGuardActive, __ATOMIC_ACQUIRE) || !gVnodeVidFn || !vp) {
        return;
    }
    IOSimpleLock *pgLock = __atomic_load_n(&gPgLock, __ATOMIC_ACQUIRE);
    if (!pgLock) return;
    const uint32_t vid = gVnodeVidFn(vp);
    bool ok = false;
    bool logOverflow = false;
    IOSimpleLockLock(pgLock);
    ok = gBtPages.record(vp, vid, pageOffset);
    if (!ok && !gPgOverflowLogged) {
        gPgOverflowLogged = true;
        logOverflow = true;
    }
    IOSimpleLockUnlock(pgLock);
    if (!ok) {
        __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
        if (logOverflow) {
            lilu_os_log("BtRpaFix: PageGuard tracked page table full (limit=%zu)\n",
                        PageGuard::kMaxTrackedPages);
        }
    } else {
        btrpa_dbg_log("BtRpaFix: PageGuard tracked page 0x%llx\n", pageOffset);
    }
}

void recordDeferredSitePageLocked(uint32_t gen, uint64_t pageOff) {
    if (gDeferredGen != gen) {
        gDeferredCount = 0;
        gDeferredGen = gen;
    }
    for (uint32_t i = 0; i < gDeferredCount; i++) {
        if (gDeferredPages[i] == pageOff) return;
    }
    if (gDeferredCount < kMaxDeferredPages) {
        gDeferredPages[gDeferredCount++] = pageOff;
    }
}

void drainDeferredSitePages(vnode *vp, void *tid, IOSimpleLock *pgLock) {
    uint64_t pending[kMaxDeferredPages] = {};
    uint32_t pendingCount = 0;
    uint32_t pendingGen = 0;

    acquireLayoutLock();
    if (gCaveState == 1U && gBluetoothdVnode == vp && gDeferredCount > 0 &&
        gDeferredGen == gLayoutGen) {
        pendingCount = gDeferredCount;
        pendingGen = gDeferredGen;
        for (uint32_t i = 0; i < pendingCount; i++) {
            pending[i] = gDeferredPages[i];
        }
        gDeferredCount = 0;
    }
    releaseLayoutLock();

    if (pendingCount == 0) return;

    bool logFull = false;
    IOSimpleLockLock(pgLock);
    InFlightResult inf = pageGuardEnterInFlightLocked(tid, &logFull);
    IOSimpleLockUnlock(pgLock);
    if (inf != InFlightResult::Entered) {
        if (inf == InFlightResult::Full) {
            __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
            if (logFull) {
                lilu_os_log("BtRpaFix: PageGuard in-flight table full (limit=%zu)\n",
                            kMaxInFlightThreads);
            }
        }
        acquireLayoutLock();
        if (gCaveState == 1U && gBluetoothdVnode == vp && gLayoutGen == pendingGen) {
            for (uint32_t i = 0; i < pendingCount; i++) {
                recordDeferredSitePageLocked(pendingGen, pending[i]);
            }
        }
        releaseLayoutLock();
        return;
    }

    for (uint32_t i = 0; i < pendingCount; i++) {
        const uint64_t beg = pending[i];
        if (beg > static_cast<uint64_t>(INT64_MAX) - kPageSize) {
            __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
            continue;
        }
        const int status = gUbcMsyncFn(vp, static_cast<off_t>(beg),
                                       static_cast<off_t>(beg + kPageSize),
                                       nullptr, kUbcInvalidate);
        if (status != 0) {
            __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
        } else {
            btrpa_dbg_log("BtRpaFix: invalidated deferred hook page 0x%llx\n", beg);
        }
    }

    IOSimpleLockLock(pgLock);
    pageGuardLeaveInFlightLocked(tid);
    IOSimpleLockUnlock(pgLock);
}

int patchedVnodePagein(vnode *vp, void *upl, uint32_t uplOffset,
                       uint64_t fOffset, uint32_t size, int flags, int *errorp) {
    auto orig = reinterpret_cast<VnodePageinFn>(gOrigVnodePagein);
    if (!__atomic_load_n(&gPageGuardActive, __ATOMIC_ACQUIRE) || !vp || upl != nullptr ||
        vp != __atomic_load_n(&gBluetoothdVnode, __ATOMIC_ACQUIRE)) {
        return orig(vp, upl, uplOffset, fOffset, size, flags, errorp);
    }

    IOSimpleLock *pgLock = __atomic_load_n(&gPgLock, __ATOMIC_ACQUIRE);
    if (!pgLock) {
        return orig(vp, upl, uplOffset, fOffset, size, flags, errorp);
    }

    const uint32_t vid = gVnodeVidFn(vp);
    if (vid != __atomic_load_n(&gBluetoothdVid, __ATOMIC_ACQUIRE)) {
        return orig(vp, upl, uplOffset, fOffset, size, flags, errorp);
    }

    void *tid = gCurrentThreadFn ? gCurrentThreadFn() : nullptr;
    uint64_t pages[PageGuard::kMaxTrackedPages];
    uint32_t count = 0;
    InFlightResult inf = InFlightResult::Reentrant;
    bool logFull = false;

    IOSimpleLockLock(pgLock);
    count = gBtPages.neighbours(vp, vid, fOffset, static_cast<uint64_t>(size),
                                static_cast<uint64_t>(uplOffset), pages);
    if (count > 0) {
        inf = pageGuardEnterInFlightLocked(tid, &logFull);
    }
    IOSimpleLockUnlock(pgLock);

    if (count > 0 && inf == InFlightResult::Full) {
        __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
        if (logFull) {
            lilu_os_log("BtRpaFix: PageGuard in-flight table full (limit=%zu)\n",
                        kMaxInFlightThreads);
        }
    }

    if (count > 0 && inf == InFlightResult::Entered) {
        for (uint32_t i = 0; i < count; i++) {
            const off_t beg = static_cast<off_t>(pages[i]);
            const int status = gUbcMsyncFn(vp, beg, beg + static_cast<off_t>(kPageSize),
                                           nullptr, kUbcInvalidate);
            if (status == 0) {
                __atomic_fetch_add(&gPgEvicts, 1U, __ATOMIC_RELAXED);
                btrpa_dbg_log("BtRpaFix: PageGuard evicted neighbour 0x%llx\n", pages[i]);
            } else {
                __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
            }
        }
        IOSimpleLockLock(pgLock);
        pageGuardLeaveInFlightLocked(tid);
        IOSimpleLockUnlock(pgLock);
    }

    int localErr = 0;
    int ret = orig(vp, upl, uplOffset, fOffset, size, flags, &localErr);

    if (localErr == kErrBadMsg && size > 0 &&
        fOffset <= UINT64_MAX - static_cast<uint64_t>(size - 1U)) {
        bool logRetryFull = false;
        IOSimpleLockLock(pgLock);
        InFlightResult retryInf = pageGuardEnterInFlightLocked(tid, &logRetryFull);
        IOSimpleLockUnlock(pgLock);

        if (retryInf == InFlightResult::Full) {
            __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
            if (logRetryFull) {
                lilu_os_log("BtRpaFix: PageGuard in-flight table full (limit=%zu)\n",
                            kMaxInFlightThreads);
            }
        } else if (retryInf == InFlightResult::Entered) {
            const uint64_t blkMask = PageGuard::kVerifyBlockSize - 1ULL;
            const uint64_t maxOff = static_cast<uint64_t>(INT64_MAX);
            uint64_t blkStart = 0;
            uint64_t blkEnd = 0;
            bool validRange = false;

            if (uplOffset < size && fOffset <= maxOff - uplOffset) {
                const uint64_t faultOff = fOffset + uplOffset;
                blkStart = faultOff & ~blkMask;
                if (blkStart <= maxOff - PageGuard::kVerifyBlockSize) {
                    blkEnd = blkStart + PageGuard::kVerifyBlockSize;
                    validRange = (blkEnd > blkStart && blkEnd <= maxOff);
                }
            } else if (fOffset <= maxOff) {
                blkStart = fOffset & ~blkMask;
                const uint64_t reqEnd = fOffset + static_cast<uint64_t>(size - 1U);
                const uint64_t alignedLast = reqEnd & ~blkMask;
                if (alignedLast <= maxOff - PageGuard::kVerifyBlockSize) {
                    blkEnd = alignedLast + PageGuard::kVerifyBlockSize;
                    if (blkEnd > blkStart + kMaxPageinRetryBytes) {
                        blkEnd = blkStart + kMaxPageinRetryBytes;
                    }
                    validRange = (blkEnd > blkStart && blkEnd <= maxOff);
                }
            }

            if (validRange) {
                uint64_t cur = blkStart;
                while (cur < blkEnd) {
                    uint64_t chunkEnd = cur + 65536ULL;
                    if (chunkEnd > blkEnd || chunkEnd < cur) chunkEnd = blkEnd;
                    const int status = gUbcMsyncFn(vp, static_cast<off_t>(cur),
                                                   static_cast<off_t>(chunkEnd),
                                                   nullptr, kUbcInvalidate);
                    if (status != 0) {
                        __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
                    }
                    cur = chunkEnd;
                }
            } else {
                __atomic_fetch_add(&gPgErrors, 1U, __ATOMIC_RELAXED);
            }

            IOSimpleLockLock(pgLock);
            pageGuardLeaveInFlightLocked(tid);
            IOSimpleLockUnlock(pgLock);

            if (validRange) {
                __atomic_fetch_add(&gPgRetries94, 1U, __ATOMIC_RELAXED);
                localErr = 0;
                ret = orig(vp, upl, uplOffset, fOffset, size, flags, &localErr);
            }
        }
    }

    drainDeferredSitePages(vp, tid, pgLock);

    if (errorp) {
        *errorp = localErr;
    }
    return ret;
}

void resetDiscoveryStateLocked() {
    gLayoutGen++;
    gLayoutReady = false;
    gCaveInHeader = false;
    gCaveState = 0;
    gCaveRejectedLogged = false;
    gDeferredCount = 0;
    gDeferredGen = gLayoutGen;
    gHeaderPageOff = 0;
    gTextVmAddr = 0;
    gTextCodeStart = 0;
    gTextCodeEnd = 0;
    gCaveVA = 0;
    gCavePageRelOff = 0;
    gCaveInPage = 0;
    for (size_t i = 0; i < kSiteCount; i++) {
        gSiteState[i] = 0U;
        gSiteRelOff[i] = UINT64_MAX;
    }
}

bool parseMachOHeaderAndRelocateLocked(const uint8_t *page, uint64_t pageOffset, LayoutLogInfo &logInfo) {
    if (readU32LE(page) != kMhMagic64) return false;
    if (readU32LE(page + 4) != kCpuTypeX86_64) return false;

    uint32_t ncmds = readU32LE(page + 16);
    uint32_t sizeofcmds = readU32LE(page + 20);
    if (ncmds == 0 || ncmds > 512) return false;

    size_t cmdsLimit = 32 + static_cast<size_t>(sizeofcmds);
    if (cmdsLimit > kPageSize) cmdsLimit = kPageSize;

    bool foundText = false, foundTextCode = false, foundData = false;
    uint64_t textVmAddr = 0, textFileSize = 0, maxTextEndVA = 0;
    uint64_t minTextSecOff = UINT64_MAX;
    uint64_t textCodeStart = 0, textCodeEnd = 0;
    uint64_t dataVmAddr = 0, dataVmSize = 0, maxDataEndVA = 0;

    size_t pos = 32;
    for (uint32_t i = 0; i < ncmds && pos + 8 <= cmdsLimit; i++) {
        uint32_t cmd = readU32LE(page + pos);
        uint32_t cmdsize = readU32LE(page + pos + 4);
        if (cmdsize < 8 || pos + cmdsize > cmdsLimit) break;

        if (cmd == kLcSegment64 && cmdsize >= 72) {
            const uint8_t *seg = page + pos;
            const uint8_t *segname = seg + 8;
            uint64_t vmaddr = readU64LE(seg + 24);
            uint64_t vmsize = readU64LE(seg + 32);
            uint64_t fileoff = readU64LE(seg + 40);
            uint64_t filesize = readU64LE(seg + 48);
            uint32_t nsects = readU32LE(seg + 64);
            if (72 + static_cast<size_t>(nsects) * 80 > cmdsize) break;

            if (eqFixedName(segname, "__TEXT") && fileoff == 0) {
                foundText = true;
                textVmAddr = vmaddr;
                textFileSize = filesize;
                maxTextEndVA = vmaddr;
                for (uint32_t s = 0; s < nsects; s++) {
                    const uint8_t *sec = seg + 72 + s * 80;
                    uint64_t saddr = readU64LE(sec + 32);
                    uint64_t ssize = readU64LE(sec + 40);
                    uint32_t soff = readU32LE(sec + 48);
                    if (saddr + ssize > maxTextEndVA) maxTextEndVA = saddr + ssize;
                    if (soff != 0 && static_cast<uint64_t>(soff) < minTextSecOff) {
                        minTextSecOff = static_cast<uint64_t>(soff);
                    }
                    if (eqFixedName(sec, "__text")) {
                        foundTextCode = true;
                        textCodeStart = soff;
                        textCodeEnd = soff + ssize;
                    }
                }
            } else if (eqFixedName(segname, "__DATA")) {
                foundData = true;
                dataVmAddr = vmaddr;
                dataVmSize = vmsize;
                maxDataEndVA = vmaddr;
                for (uint32_t s = 0; s < nsects; s++) {
                    const uint8_t *sec = seg + 72 + s * 80;
                    uint64_t saddr = readU64LE(sec + 32);
                    uint64_t ssize = readU64LE(sec + 40);
                    if (saddr + ssize > maxDataEndVA) maxDataEndVA = saddr + ssize;
                }
            }
        }
        pos += cmdsize;
        if (foundText && foundTextCode && foundData) break;
    }

    if (!foundText || !foundTextCode || !foundData) return false;

    const uint64_t caveAligned = (sizeof(kCaveTemplate) + 15ULL) & ~15ULL;
    const uint64_t hdrEnd = 32ULL + static_cast<uint64_t>(sizeofcmds);
    const uint64_t hdrEndPage = (hdrEnd + kPageSize - 1ULL) & ~(kPageSize - 1ULL);
    bool inHeader = false;
    uint64_t caveVA = 0;
    uint64_t caveRelOff = 0;
    uint64_t cavePageRelOff = 0;
    uint32_t caveInPage = 0;

    if (minTextSecOff != UINT64_MAX && minTextSecOff > hdrEnd &&
        (minTextSecOff - hdrEnd) >= caveAligned) {
        uint64_t cand = (minTextSecOff - caveAligned) & ~15ULL;
        uint64_t candPage = cand & ~0xfffULL;
        uint32_t candInPage = static_cast<uint32_t>(cand & 0xfffULL);
        if (cand >= hdrEnd && candPage >= hdrEndPage && candInPage + sizeof(kCaveTemplate) <= kPageSize) {
            caveRelOff = cand;
            cavePageRelOff = candPage;
            caveInPage = candInPage;
            caveVA = textVmAddr + caveRelOff;
            inHeader = true;
        }
    }

    if (!inHeader) {
        uint64_t textEndVA = textVmAddr + textFileSize;
        if (textFileSize < kPageSize || textEndVA < maxTextEndVA + caveAligned) return false;
        caveVA = textEndVA - caveAligned;
        caveRelOff = caveVA - textVmAddr;
        cavePageRelOff = caveRelOff & ~0xfffULL;
        caveInPage = static_cast<uint32_t>(caveRelOff & 0xfffULL);
        if (caveInPage + sizeof(kCaveTemplate) > kPageSize) return false;
    }

    uint64_t dataEndVA = dataVmAddr + dataVmSize;
    if (dataVmSize < kDataReserveBytes || dataEndVA < maxDataEndVA + kDataReserveBytes) return false;

    uint64_t tableVA = (dataEndVA - kDataReserveBytes) & ~15ULL;
    if (tableVA < maxDataEndVA || tableVA + kDataReserveBytes > dataEndVA) return false;
    uint64_t cursorVA = tableVA + 384ULL;

    memcpy(gCaveBlob, kCaveTemplate, sizeof(kCaveTemplate));
    for (size_t i = 0; i < kCaveRelocCount; i++) {
        const BtRpaCaveReloc &r = kCaveRelocs[i];
        if (static_cast<size_t>(r.off) + 4 > sizeof(gCaveBlob)) return false;
        uint64_t targetVA = (r.target == 0) ? tableVA : cursorVA;
        uint64_t nextIpVA = caveVA + r.off + 4ULL;
        int64_t disp64 = static_cast<int64_t>(targetVA) + static_cast<int64_t>(r.addend) - static_cast<int64_t>(nextIpVA);
        if (disp64 < INT32_MIN || disp64 > INT32_MAX) return false;
        writeI32LE(gCaveBlob + r.off, static_cast<int32_t>(disp64));
    }

    gHeaderPageOff = pageOffset;
    gTextVmAddr = textVmAddr;
    gTextCodeStart = textCodeStart;
    gTextCodeEnd = textCodeEnd;
    gCaveInHeader = inHeader;
    gCaveVA = caveVA;
    gCavePageRelOff = cavePageRelOff;
    gCaveInPage = caveInPage;
    gCaveState = 0U;
    gCaveRejectedLogged = false;
    gDeferredCount = 0;
    gLayoutGen++;
    gDeferredGen = gLayoutGen;
    gLayoutReady = true;

    logInfo.ok = true;
    logInfo.inHeader = inHeader;
    logInfo.hdr = pageOffset;
    logInfo.cave = caveVA;
    logInfo.table = tableVA;
    return true;
}

int findMaskedPattern(const uint8_t *page, const uint8_t *sig, const uint8_t *mask, size_t sigLen) {
    if (sigLen > kPageSize) return -1;
    const size_t limit = kPageSize - sigLen;
    const uint8_t b0 = sig[0];
    for (size_t i = 0; i <= limit; i++) {
        if (page[i] != b0) continue;
        bool ok = true;
        for (size_t k = 1; k < sigLen; k++) {
            if (mask[k] && page[i + k] != sig[k]) {
                ok = false;
                break;
            }
        }
        if (ok) return static_cast<int>(i);
    }
    return -1;
}

bool installOrRefreshSite(uint8_t *page, uint64_t relOff, size_t idx, const LayoutSnapshot &lay) {
    const SiteSpec &spec = kSites[idx];
    if (spec.isWakeFix && gWakeFixDisabled) {
        return false;
    }
    const bool pgActive = __atomic_load_n(&gPageGuardActive, __ATOMIC_ACQUIRE);

    bool needFirstLog = false;
    bool patched = false;

    acquireLayoutLock();
    if (!gLayoutReady || gLayoutGen != lay.gen) {
        releaseLayoutLock();
        return false;
    }

    if (spec.inlinePatch == nullptr) {
        if (gCaveState == 2U) {
            releaseLayoutLock();
            return false;
        }
        const bool caveOnTextEntryPage = lay.inHeader &&
            (lay.cavePageRelOff == (lay.textCodeStart & ~0xfffULL));
        if (gCaveState == 0U && pgActive && caveOnTextEntryPage) {
            recordDeferredSitePageLocked(lay.gen, lay.headerPageOff + relOff);
            releaseLayoutLock();
            btrpa_dbg_log("BtRpaFix: deferred %s @ 0x%llx until cave validated\n",
                          spec.label, relOff);
            return false;
        }
    }

    uint32_t st = gSiteState[idx];
    if (st == 2U) {
        uint64_t siteRelOff = gSiteRelOff[idx];
        if ((siteRelOff & ~0xfffULL) == relOff) {
            uint32_t inPage = static_cast<uint32_t>(siteRelOff & 0xfffULL);
            uint8_t *slot = page + inPage;
            if (memcmp(slot, gSitePatch[idx], spec.patchLen) == 0) {
                patched = true;
            } else if (memcmp(slot, gSiteOrig[idx], spec.patchLen) == 0) {
                memmove(slot, gSitePatch[idx], spec.patchLen);
                OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(kSiteCounters[idx]));
                patched = true;
            }
        }
        releaseLayoutLock();
        return patched;
    }

    if (st != 0U) {
        releaseLayoutLock();
        return false;
    }

    int match = findMaskedPattern(page, spec.sig, spec.mask, spec.sigLen);
    if (match < 0) {
        releaseLayoutLock();
        return false;
    }

    uint32_t inPage = static_cast<uint32_t>(match) + spec.patchDelta;
    if (inPage + spec.patchLen > kPageSize) {
        releaseLayoutLock();
        return false;
    }

    uint8_t *slot = page + inPage;
    if (spec.inlinePatch != nullptr) {
        if (spec.patchLen == 0 || spec.patchLen > kMaxPatchLen) {
            releaseLayoutLock();
            return false;
        }
        if (spec.patchLen == 1 && spec.inlinePatch[0] == 0xeb && slot[0] != 0x74) {
            releaseLayoutLock();
            return false;
        }
        memcpy(gSiteOrig[idx], slot, spec.patchLen);
        memcpy(gSitePatch[idx], spec.inlinePatch, spec.patchLen);
    } else {
        if (spec.patchLen < 5 || spec.patchLen > kMaxPatchLen) {
            releaseLayoutLock();
            return false;
        }
        uint64_t siteVA = lay.textVmAddr + relOff + inPage;
        uint64_t targetVA = lay.caveVA + spec.caveEntryOff;
        int64_t rel32_64 = static_cast<int64_t>(targetVA) - static_cast<int64_t>(siteVA + 5ULL);
        if (rel32_64 < INT32_MIN || rel32_64 > INT32_MAX) {
            releaseLayoutLock();
            return false;
        }
        memcpy(gSiteOrig[idx], slot, spec.patchLen);
        gSitePatch[idx][0] = 0xe8;
        writeI32LE(gSitePatch[idx] + 1, static_cast<int32_t>(rel32_64));
        for (uint32_t k = 5; k < spec.patchLen; k++) gSitePatch[idx][k] = 0x90;
    }

    gSiteRelOff[idx] = relOff + inPage;
    memmove(slot, gSitePatch[idx], spec.patchLen);
    gSiteState[idx] = 2U;
    needFirstLog = (OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(kSiteCounters[idx])) == 0);
    releaseLayoutLock();

    if (needFirstLog) {
        lilu_os_log("BtRpaFix: applied %s @ 0x%llx\n", spec.label, relOff + inPage);
    }
    return true;
}

void patchedCsValidatePage(vnode *vp, ipc_port *pager, uint64_t pageOffset,
                           const void *data, int *validated_p, int *tainted_p, int *nx_p) {
    bool trackHash = false;
    uint64_t hashBefore = 0ULL;
    if (!gDisabled && data && vp && __atomic_load_n(&gPageGuardActive, __ATOMIC_ACQUIRE)) {
        vnode *curBefore = __atomic_load_n(&gBluetoothdVnode, __ATOMIC_ACQUIRE);
        uint32_t curVid = __atomic_load_n(&gBluetoothdVid, __ATOMIC_ACQUIRE);
        const auto *pg = static_cast<const uint8_t *>(data);
        if (vp == curBefore && (!gVnodeVidFn || gVnodeVidFn(vp) == curVid)) {
            trackHash = true;
        } else if (curBefore == nullptr &&
                   readU32LE(pg) == kMhMagic64 && readU32LE(pg + 4) == kCpuTypeX86_64 &&
                   isBluetoothd(vp)) {
            trackHash = true;
        }
        if (trackHash) {
            hashBefore = hashPage4K(pg);
        }
    }

    reinterpret_cast<CsValidatePageFn>(gOrigCsValidate)(vp, pager, pageOffset, data, validated_p, tainted_p, nx_p);

    if (gDisabled || !data || !vp) return;

    uint8_t *page = const_cast<uint8_t *>(static_cast<const uint8_t *>(data));
    const uint32_t vpVid = gVnodeVidFn ? gVnodeVidFn(vp) : 0U;

    acquireLayoutLock();
    LayoutSnapshot lay = snapshotLayoutLocked();
    releaseLayoutLock();

    if (readU32LE(page) == kMhMagic64 && readU32LE(page + 4) == kCpuTypeX86_64) {
        if (!isBluetoothd(vp)) {
            if (vp == lay.vp) {
                acquireLayoutLock();
                if (gBluetoothdVnode == vp && (!gVnodeVidFn || gBluetoothdVid == lay.vid)) {
                    __atomic_store_n(&gBluetoothdVnode, static_cast<vnode *>(nullptr), __ATOMIC_RELEASE);
                    __atomic_store_n(&gBluetoothdVid, 0U, __ATOMIC_RELEASE);
                    resetDiscoveryStateLocked();
                }
                releaseLayoutLock();
            }
            return;
        }

        LayoutLogInfo logInfo;
        acquireLayoutLock();
        if (gBluetoothdVnode != vp || (gVnodeVidFn && gBluetoothdVid != vpVid)) {
            resetDiscoveryStateLocked();
            __atomic_store_n(&gBluetoothdVid, vpVid, __ATOMIC_RELEASE);
            __atomic_store_n(&gBluetoothdVnode, vp, __ATOMIC_RELEASE);
        }
        if (!gLayoutReady) {
            parseMachOHeaderAndRelocateLocked(page, pageOffset, logInfo);
        }
        releaseLayoutLock();
        if (logInfo.ok) {
            lilu_os_log("BtRpaFix: layout hdr=0x%llx cave=0x%llx (%s) data=0x%llx\n",
                        logInfo.hdr, logInfo.cave, logInfo.inHeader ? "hdr" : "tail", logInfo.table);
        }
        if (trackHash && hashPage4K(page) != hashBefore) {
            pageGuardRecord(vp, pageOffset);
        }
        return;
    }

    if (vp != lay.vp) return;

    if (gVnodeVidFn && vpVid != lay.vid) {
        acquireLayoutLock();
        if (gBluetoothdVnode == vp && gBluetoothdVid == lay.vid) {
            __atomic_store_n(&gBluetoothdVnode, static_cast<vnode *>(nullptr), __ATOMIC_RELEASE);
            __atomic_store_n(&gBluetoothdVid, 0U, __ATOMIC_RELEASE);
            resetDiscoveryStateLocked();
        }
        releaseLayoutLock();
        btrpa_dbg_log("BtRpaFix: ignored recycled vnode %p (vid %u != %u)\n", vp, vpVid, lay.vid);
        return;
    }

    if (!lay.ready) {
        if (trackHash && hashPage4K(page) != hashBefore) {
            pageGuardRecord(vp, pageOffset);
        }
        return;
    }

    if (pageOffset == lay.headerPageOff && !isBluetoothd(vp)) {
        acquireLayoutLock();
        if (gBluetoothdVnode == vp && (!gVnodeVidFn || gBluetoothdVid == lay.vid)) {
            __atomic_store_n(&gBluetoothdVnode, static_cast<vnode *>(nullptr), __ATOMIC_RELEASE);
            __atomic_store_n(&gBluetoothdVid, 0U, __ATOMIC_RELEASE);
            resetDiscoveryStateLocked();
        }
        releaseLayoutLock();
        return;
    }

    if (pageOffset < lay.headerPageOff) {
        if (trackHash && hashPage4K(page) != hashBefore) {
            pageGuardRecord(vp, pageOffset);
        }
        return;
    }
    uint64_t relOff = pageOffset - lay.headerPageOff;
    bool selfPatched = false;

    if (relOff == lay.cavePageRelOff) {
        bool logCaveOk = false;
        bool logCaveReject = false;
        acquireLayoutLock();
        if (gLayoutReady && gLayoutGen == lay.gen) {
            if (memcmp(page + lay.caveInPage, gCaveBlob, sizeof(gCaveBlob)) == 0) {
                gCaveState = 1U;
                selfPatched = true;
            } else {
                bool allZero = true;
                for (size_t i = 0; i < sizeof(gCaveBlob); i++) {
                    if (page[lay.caveInPage + i] != 0) {
                        allZero = false;
                        break;
                    }
                }
                if (allZero) {
                    memmove(page + lay.caveInPage, gCaveBlob, sizeof(gCaveBlob));
                    gCaveState = 1U;
                    selfPatched = true;
                    logCaveOk = (OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(&gHitsCave)) == 0);
                } else {
                    gCaveState = 2U;
                    gDeferredCount = 0;
                    if (!gCaveRejectedLogged) {
                        gCaveRejectedLogged = true;
                        logCaveReject = true;
                    }
                }
            }
        }
        releaseLayoutLock();
        if (logCaveOk) {
            lilu_os_log("BtRpaFix: installed cave blob (%u bytes @ 0x%llx, %s)\n",
                        static_cast<unsigned>(sizeof(gCaveBlob)), lay.caveVA,
                        lay.inHeader ? "hdr" : "tail");
        } else if (logCaveReject) {
            lilu_os_log("BtRpaFix: cave @ 0x%llx is non-zero, skipping hook1..4\n", lay.caveVA);
        }
    }

    uint64_t codeStartPage = lay.textCodeStart & ~0xfffULL;
    if (relOff >= codeStartPage && relOff < lay.textCodeEnd) {
        for (size_t i = 0; i < kSiteCount; i++) {
            if (installOrRefreshSite(page, relOff, i, lay)) {
                selfPatched = true;
            }
        }
    }

    if (selfPatched || (trackHash && hashPage4K(page) != hashBefore)) {
        pageGuardRecord(vp, pageOffset);
    }
}

void onPatcherLoadCb(void *, KernelPatcher &patcher) {
    KernelPatcher::RouteRequest req(
        "_cs_validate_page",
        reinterpret_cast<mach_vm_address_t>(patchedCsValidatePage),
        &gOrigCsValidate);
    if (!patcher.routeMultipleLong(0, &req, 1, 0, 0, true, false)) {
        patcher.clearError();
        lilu_os_log("BtRpaFix: failed to route _cs_validate_page\n");
        return;
    }
    __atomic_store_n(&gRoutedOk, 1U, __ATOMIC_RELEASE);

    if (gPageGuardDisabled) {
        lilu_os_log("BtRpaFix: APFS PageGuard disabled by -btrpafixnoguard\n");
        return;
    }

    gUbcMsyncFn = reinterpret_cast<UbcMsyncFn>(patcher.solveSymbol(0, "_ubc_msync"));
    if (!gUbcMsyncFn) patcher.clearError();
    gVnodeVidFn = reinterpret_cast<VnodeVidFn>(patcher.solveSymbol(0, "_vnode_vid"));
    if (!gVnodeVidFn) patcher.clearError();
    gCurrentThreadFn = reinterpret_cast<CurrentThreadFn>(patcher.solveSymbol(0, "_current_thread"));
    if (!gCurrentThreadFn) {
        patcher.clearError();
        lilu_os_log("BtRpaFix: _current_thread unavailable, PageGuard concurrency limited to 1\n");
    }

    if (!gUbcMsyncFn || !gVnodeVidFn) {
        lilu_os_log("BtRpaFix: APFS PageGuard unavailable (missing kernel symbols)\n");
        return;
    }

    IOSimpleLock *pgLock = IOSimpleLockAlloc();
    if (!pgLock) {
        lilu_os_log("BtRpaFix: APFS PageGuard lock alloc failed\n");
        return;
    }

    KernelPatcher::RouteRequest pgReq(
        "_vnode_pagein",
        reinterpret_cast<mach_vm_address_t>(patchedVnodePagein),
        &gOrigVnodePagein);
    if (!patcher.routeMultipleLong(0, &pgReq, 1, 0, 0, true, false)) {
        patcher.clearError();
        IOSimpleLockFree(pgLock);
        lilu_os_log("BtRpaFix: APFS PageGuard failed to route _vnode_pagein\n");
        return;
    }

    __atomic_store_n(&gPgLock, pgLock, __ATOMIC_RELEASE);
    __atomic_store_n(&gPageGuardActive, true, __ATOMIC_RELEASE);
    lilu_os_log("BtRpaFix: APFS PageGuard active\n");
}

} // namespace

class BtRpaFix : public IOService {
    OSDeclareDefaultStructors(BtRpaFix)
public:
    bool start(IOService *provider) override {
        return IOService::start(provider) && gStartedOk;
    }
};

OSDefineMetaClassAndStructors(BtRpaFix, IOService)

extern "C" kern_return_t BtRpaFix_kern_start(kmod_info_t *, void *) {
    char arg[64] = {};
    if (PE_parse_boot_argn("-btrpafixoff", arg, sizeof(arg))) {
        gDisabled = true;
        lilu_os_log("BtRpaFix: disabled by -btrpafixoff\n");
        return KERN_SUCCESS;
    }
    if (PE_parse_boot_argn("-btrpafixnoguard", arg, sizeof(arg))) {
        gPageGuardDisabled = true;
    }
    if (PE_parse_boot_argn("-btrpafixnowakefix", arg, sizeof(arg))) {
        gWakeFixDisabled = true;
        lilu_os_log("BtRpaFix: wake fix disabled by -btrpafixnowakefix\n");
    }

    IOSimpleLock *layLock = IOSimpleLockAlloc();
    if (!layLock) {
        lilu_os_log("BtRpaFix: layout lock alloc failed\n");
        return KERN_SUCCESS;
    }
    __atomic_store_n(&gLayoutLock, layLock, __ATOMIC_RELEASE);

    sysctl_register_oid(&sysctl__debug_btrpafix);

    if (lilu.requestAccess() != LiluAPI::Error::NoError) {
        lilu_os_log("BtRpaFix: requestAccess failed\n");
        return KERN_SUCCESS;
    }

    const char *disableArgs[] = { "-btrpafixoff" };
    const char *debugArgs[]   = { "-btrpafixdbg" };
    const char *betaArgs[]    = { "-btrpafixbeta" };
    if (lilu.shouldLoad("BtRpaFix", kModuleVersionNum, 1 /*AllowNormal*/,
                        disableArgs, 1, debugArgs, 1, betaArgs, 1,
                        KernelVersion::BigSur, KernelVersion::Tahoe,
                        gDebugEnabled) == LiluAPI::Error::NoError) {
        gStartedOk = true;
        lilu.onPatcherLoad(onPatcherLoadCb, nullptr);
    }

    lilu.releaseAccess();
    return KERN_SUCCESS;
}

extern "C" kern_return_t BtRpaFix_kern_stop(kmod_info_t *, void *) {
    return KERN_FAILURE;
}
