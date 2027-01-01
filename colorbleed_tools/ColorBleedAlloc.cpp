/*!
 *  @file ColorBleedAlloc.cpp
 *  @brief OOM guard: icRealloc override for colorbleed tools
 *
 *  iccDEV routes all tag data allocations through icRealloc() (IccUtil.cpp).
 *  Malicious profiles can trigger 4GB+ allocations via CIccTagXYZ::SetSize,
 *  CIccTagData::SetSize, CIccMpeTintArray::Read, etc.
 *
 *  This file must be linked BEFORE libIccProfLib2-static.a so the linker
 *  picks our definition over the library's. build.sh handles link order.
 *
 *  Copyright (c) 2021-2026 David H Hoyt LLC
 *  License: GPL-3.0-or-later
 */

#include <cstdio>
#include <cstdlib>
#include <cstddef>

static constexpr size_t CB_MAX_SINGLE_ALLOC = 256 * 1024 * 1024; // 256 MB
static constexpr size_t CB_MAX_TOTAL_ALLOC  = 1ULL << 30;       // 1 GB cumulative

// Track cumulative allocation across all icRealloc calls in this process.
// Thread-local so forked children each get their own counter.
static thread_local size_t g_total_alloc = 0;
static thread_local size_t g_realloc_calls = 0;
static thread_local size_t g_realloc_failures = 0;

size_t ColorBleedIccReallocAcceptedBytes() { return g_total_alloc; }
size_t ColorBleedIccReallocCalls() { return g_realloc_calls; }
size_t ColorBleedIccReallocFailures() { return g_realloc_failures; }

// Must match iccDEV signature: void* icRealloc(void*, size_t)
void* icRealloc(void *ptr, size_t size) {
  ++g_realloc_calls;
  if (size == 0) {
    free(ptr);
    return nullptr;
  }
  if (size > CB_MAX_SINGLE_ALLOC) {
    ++g_realloc_failures;
    fprintf(stderr, "[ColorBleed] icRealloc(%p, %zu) rejected (%.1fMB > %zuMB limit)\n",
            ptr, size, (double)size / (1024.0*1024.0),
            CB_MAX_SINGLE_ALLOC / (1024*1024));
    // Do NOT free(ptr) -- caller may still reference the old buffer.
    // Returning nullptr signals allocation failure without causing UAF.
    return nullptr;
  }
  // Overflow-safe cumulative check: avoid g_total_alloc + size wrapping
  if (size > CB_MAX_TOTAL_ALLOC - g_total_alloc) {
    ++g_realloc_failures;
    fprintf(stderr, "[ColorBleed] icRealloc cumulative limit exceeded "
            "(total=%.1fMB + %.1fMB > %zuMB)\n",
            (double)g_total_alloc / (1024.0*1024.0),
            (double)size / (1024.0*1024.0),
            CB_MAX_TOTAL_ALLOC / (1024*1024));
    return nullptr;
  }
  void *result = realloc(ptr, size);
  if (result) g_total_alloc += size;
  else ++g_realloc_failures;
  return result;
}
