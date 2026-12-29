// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace PageGuard {

static constexpr uint64_t kPageSize = 4096ULL;
static constexpr uint64_t kVerifyBlockSize = 16384ULL;
static constexpr size_t kMaxTrackedPages = 64;

struct FilePages {
    void *node = nullptr;
    uint32_t generation = 0;
    uint32_t count = 0;
    uint64_t offsets[kMaxTrackedPages] = {};

    void reset(void *current, uint32_t vid) {
        __atomic_store_n(&node, current, __ATOMIC_RELEASE);
        generation = vid;
        count = 0;
    }

    bool record(void *current, uint32_t vid, uint64_t pageOffset) {
        if (!current) return false;
        const uint64_t aligned = pageOffset & ~(kPageSize - 1ULL);
        if (aligned > UINT64_MAX - kPageSize) return false;

        if (__atomic_load_n(&node, __ATOMIC_RELAXED) != current || generation != vid) {
            reset(current, vid);
        }

        for (uint32_t i = 0; i < count; i++) {
            if (offsets[i] == aligned) return true;
        }
        if (count >= kMaxTrackedPages) return false;

        offsets[count++] = aligned;
        return true;
    }

    uint32_t neighbours(void *current, uint32_t vid,
                        uint64_t start, uint64_t size, uint64_t required,
                        uint64_t *outPages) const {
        if (!current || !outPages) return 0;
        if (__atomic_load_n(&node, __ATOMIC_RELAXED) != current || generation != vid) return 0;
        if (size == 0 || start > UINT64_MAX - (size - 1ULL)) return 0;

        const uint64_t firstBlock = start / kVerifyBlockSize;
        const uint64_t lastBlock = (start + size - 1ULL) / kVerifyBlockSize;
        const bool hasFaultPage = (required < size);
        const uint64_t faultPage = hasFaultPage ? ((start + required) / kPageSize) : 0ULL;

        uint32_t n = 0;
        for (uint32_t i = 0; i < count; i++) {
            const uint64_t page = offsets[i];
            const uint64_t block = page / kVerifyBlockSize;
            if (block >= firstBlock && block <= lastBlock &&
                (!hasFaultPage || (page / kPageSize) != faultPage)) {
                outPages[n++] = page;
            }
        }
        return n;
    }
};

} // namespace PageGuard
