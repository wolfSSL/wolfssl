/* hse_dma.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* DMA buffer allocation, cache-line alignment, zero-copy bounds validation,
 * heap/static bounce buffers, and service descriptor storage for NXP S32K3 HSE.
 * Pure Level-0 leaf module: makes no calls into MU transport or crypto layers.
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_ALIGN_UP(sz) \
    (((sz) + (WC_HSE_CACHE_LINE_BYTES - 1U)) & ~(WC_HSE_CACHE_LINE_BYTES - 1U))
#define WC_HSE_ADD_OVERFLOW_U32(a, b)   ((b) > (UINT32_MAX - (a)))
#define WC_HSE_SEG_HAS_INPUT(src, sz)   (((src) != NULL) && ((sz) > 0U))
#define WC_HSE_IS_VALID_MU_CH(mu, ch, minCh) \
    (((mu) < WC_HSE_NUM_MU_INSTANCES) && \
     ((ch) >= (minCh)) && ((ch) < WC_HSE_MU_NUM_CHANNELS))

#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
#define WC_HSE_DMA_CLEAN_SZ(sz)  WC_HSE_ALIGN_UP(sz)
#if defined(WOLFSSL_STATIC_MEMORY) && defined(WOLFSSL_NO_MALLOC) && \
    defined(WOLFSSL_STATIC_ALIGN) && \
    (WOLFSSL_STATIC_ALIGN >= WC_HSE_CACHE_LINE_BYTES)
#define WC_HSE_DMA_STATIC_ALIGNED
#define WC_HSE_DMA_ALLOC_MAX     (UINT32_MAX - (WC_HSE_CACHE_LINE_BYTES - 1U))
#define WC_HSE_IS_PTR_ALIGNED(p) \
    (((uintptr_t)(p) & (uintptr_t)(WC_HSE_CACHE_LINE_BYTES - 1U)) == 0U)
#else
#define WC_HSE_DMA_OVERALLOC_ALIGN
#define WC_HSE_DMA_RAW_PTR(ptr)  (*((void**)((uintptr_t)(ptr) - sizeof(void*))))
#define WC_HSE_DMA_ALLOC_MAX \
    (UINT32_MAX - (WC_HSE_CACHE_LINE_BYTES * 2U) - (uint32_t)sizeof(void*))
#define WC_HSE_ALIGN_UP_PTR(p) \
    (((uintptr_t)(p) + (uintptr_t)(WC_HSE_CACHE_LINE_BYTES - 1U)) & \
     ~(uintptr_t)(WC_HSE_CACHE_LINE_BYTES - 1U))
#endif
#else
#define WC_HSE_DMA_CLEAN_SZ(sz)  (sz)
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
#define WC_HSE_IN_DMA_RANGE(off, len, limit) \
    (((off) <= (limit)) && ((uintptr_t)(len) <= ((limit) - (off))))
#define WC_HSE_IS_CACHE_ALIGNED(ptr, len) \
    ((((uintptr_t)(ptr) | (uintptr_t)(len)) & \
      (WC_HSE_CACHE_LINE_BYTES - 1U)) == 0U)
#endif

#ifdef WC_HSE_NO_ALLOC
/* Static per-(MU, channel) non-cacheable bounce slots used when dynamic
 * allocation is disabled. Each 64B slot (2 cache lines) stays quarantined via
 * s_abandoned[mu][ch] on timeout until drained, so HSE DMA never targets
 * caller-owned or DRBG seed memory. */
static uint8_t s_staticBounce[WC_HSE_NUM_MU_INSTANCES]
                             [WC_HSE_MU_NUM_CHANNELS]
                             [WC_HSE_STATIC_BOUNCE_SIZE] WC_HSE_NC_ATTR;
#define WC_HSE_IS_STATIC_BOUNCE(p) \
    (((uintptr_t)(p) - (uintptr_t)s_staticBounce) < sizeof(s_staticBounce))
#endif

#ifdef WC_HSE_ENABLE_SHARED_MEM
#ifdef WC_HSE_ADMIN_CHANNEL
#define WC_HSE_DESC_CH_BASE     0
#else
#define WC_HSE_DESC_CH_BASE     1
#endif
#define WC_HSE_DESC_SLOTS       (WC_HSE_MU_NUM_CHANNELS - WC_HSE_DESC_CH_BASE)
#define WC_HSE_SHARED_DESC(mu, ch) \
    (&wc_hse_desc[(mu)][(ch) - WC_HSE_DESC_CH_BASE].desc)

typedef union {
    wc_hseSrvDescriptor_t desc;
    uint8_t pad[WC_HSE_ALIGN_UP(sizeof(wc_hseSrvDescriptor_t))];
} wc_hseDescSlot_t;

static wc_hseDescSlot_t
    wc_hse_desc[WC_HSE_NUM_MU_INSTANCES][WC_HSE_DESC_SLOTS]
    WC_HSE_NC_ATTR;
#endif

/* =============================================================================
 *  DMA Heap Allocation (Cache-Line Aligned vs Standard)
 * ===========================================================================*/

/* Wipe and flush a DMA buffer back to SRAM before release. Returns 1 if no
 * XFREE is needed (NULL or static bounce slot), 0 if caller should XFREE it. */
static int wc_HSE_DmaWipeOrStatic(void* ptr, uint32_t origSize)
{
    if (ptr == NULL) {
        return 1;
    }
    if (origSize > 0U) {
        uint32_t cleanSize = WC_HSE_DMA_CLEAN_SZ(origSize);
        wc_ForceZero(ptr, cleanSize);
        /* Flush wiped lines back to SRAM so HSE-written seed/RNG bytes do not
         * linger in physical memory after release/XFREE. */
        WC_HSE_CACHE_CLEAN(ptr, cleanSize);
    }
#ifdef WC_HSE_NO_ALLOC
    if (WC_HSE_IS_STATIC_BOUNCE(ptr)) {
        return 1;
    }
#endif
    return 0;
}

#ifdef WC_HSE_DMA_OVERALLOC_ALIGN
/* Allocate a cache-line aligned and padded buffer from XMALLOC so DCIMVAC
 * never touches allocator headers or neighboring heap objects; raw pointer is
 * stored immediately below alignedPtr in the preceding cache line. */
void* wc_HSE_DmaAlloc(uint32_t size, void* heap, uint32_t* outPaddedSize)
{
    uint32_t paddedSize;
    uint32_t allocSize;
    uint8_t* raw;
    void*    alignedPtr;

    if (size > WC_HSE_DMA_ALLOC_MAX) {
        return NULL;
    }

    paddedSize = WC_HSE_ALIGN_UP(size);
    allocSize  = paddedSize + WC_HSE_CACHE_LINE_BYTES + (uint32_t)sizeof(void*);
    raw = (uint8_t*)XMALLOC(allocSize, heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (raw == NULL) {
        return NULL;
    }

    XMEMSET(raw, 0, allocSize);
    alignedPtr = (void*)WC_HSE_ALIGN_UP_PTR(raw + sizeof(void*));
    WC_HSE_DMA_RAW_PTR(alignedPtr) = (void*)raw;

    if (outPaddedSize != NULL) {
        *outPaddedSize = paddedSize;
    }
    return alignedPtr;
}

void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize, void* heap)
{
    void* raw;

    if (wc_HSE_DmaWipeOrStatic(alignedPtr, origSize)) {
        return;
    }
    raw = WC_HSE_DMA_RAW_PTR(alignedPtr);
    wc_ForceZero(raw, (uint32_t)((uintptr_t)alignedPtr - (uintptr_t)raw));
    XFREE(raw, heap, DYNAMIC_TYPE_TMP_BUFFER);
    return;
}
#elif defined(WC_HSE_DMA_STATIC_ALIGNED)
/* Static-memory buckets are already cache-line aligned (WOLFSSL_STATIC_ALIGN
 * >= 32) and isolated from wc_Memory headers, so allocate paddedSize directly
 * without extra alignment-wrapper overhead. */
void* wc_HSE_DmaAlloc(uint32_t size, void* heap, uint32_t* outPaddedSize)
{
    uint32_t paddedSize;
    void*    ptr;

    if (size > WC_HSE_DMA_ALLOC_MAX) {
        return NULL;
    }

    paddedSize = WC_HSE_ALIGN_UP(size);
    ptr = XMALLOC(paddedSize, heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (ptr != NULL) {
        if (!WC_HSE_IS_PTR_ALIGNED(ptr)) {
            XFREE(ptr, heap, DYNAMIC_TYPE_TMP_BUFFER);
            return NULL;
        }
        XMEMSET(ptr, 0, paddedSize);
        if (outPaddedSize != NULL) {
            *outPaddedSize = paddedSize;
        }
    }
    return ptr;
}

void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize, void* heap)
{
    if (wc_HSE_DmaWipeOrStatic(alignedPtr, origSize)) {
        return;
    }
    XFREE(alignedPtr, heap, DYNAMIC_TYPE_TMP_BUFFER);
    return;
}
#else /* WC_HSE_DISABLE_CACHE_MANAGEMENT */
void* wc_HSE_DmaAlloc(uint32_t size, void* heap, uint32_t* outPaddedSize)
{
    void* ptr = XMALLOC(size, heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (ptr != NULL) {
        XMEMSET(ptr, 0, size);
        if (outPaddedSize != NULL) {
            *outPaddedSize = size;
        }
    }
    return ptr;
}

void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize, void* heap)
{
    if (wc_HSE_DmaWipeOrStatic(alignedPtr, origSize)) {
        return;
    }
    XFREE(alignedPtr, heap, DYNAMIC_TYPE_TMP_BUFFER);
    return;
}
#endif /* WC_HSE_DMA_OVERALLOC_ALIGN / WC_HSE_DMA_STATIC_ALIGNED */

/* =============================================================================
 *  Zero-Copy Eligibility & Multi-Segment Bounce Buffers
 * ===========================================================================*/

#ifdef WC_HSE_ZERO_COPY_ENABLED
int wc_HSE_CanDma(const void *p, uint32_t len)
{
    uintptr_t base = (uintptr_t)(uint32_t)WC_HSE_DMA_REACHABLE_BASE;
    uintptr_t end  = (uintptr_t)(uint32_t)WC_HSE_DMA_REACHABLE_END;
    uintptr_t off;

    if (end <= base) {
        return 0;
    }
    off = (uintptr_t)p - base;
    if (!WC_HSE_IN_DMA_RANGE(off, len, end - base)) {
        return 0;
    }
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    if (!WC_HSE_IS_CACHE_ALIGNED(p, len)) {
        return 0;
    }
#endif
    return 1;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_BufferSetup_ex(uint32_t numSegments,
                               const uint32_t *segmentSizes,
                               const uint8_t **segmentSources,
                               uint8_t **hseBuf,
                               uint8_t **segmentPtrs,
                               void* heap)
{
    uint32_t totalSize = 0;
    uint32_t paddedSize = 0;
    uint32_t i;
    uint8_t* p;

    if (segmentSizes == NULL || segmentSources == NULL || hseBuf == NULL ||
        segmentPtrs == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    /* Sum segment lengths while guarding against 32-bit wraparound. */
    for (i = 0; i < numSegments; i++) {
        if (WC_HSE_ADD_OVERFLOW_U32(totalSize, segmentSizes[i])) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        totalSize += segmentSizes[i];
    }

    if (totalSize == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    p = (uint8_t*)wc_HSE_DmaAlloc(totalSize, heap, &paddedSize);
    if (p == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *hseBuf = p;

    /* Slice the DMA buffer into per-segment pointers and copy input data. */
    for (i = 0; i < numSegments; i++) {
        segmentPtrs[i] = p;
        if (WC_HSE_SEG_HAS_INPUT(segmentSources[i], segmentSizes[i])) {
            XMEMCPY(p, segmentSources[i], segmentSizes[i]);
        }
        p += segmentSizes[i];
    }

    WC_HSE_CACHE_CLEAN(*hseBuf, paddedSize);

    return WC_HSE_SRV_RSP_OK;
}

/* =============================================================================
 *  Port-Owned Bounce Buffers (Static WC_HSE_NO_ALLOC vs Heap)
 * ===========================================================================*/

#ifdef WC_HSE_NO_ALLOC
uint8_t* wc_HSE_BounceAcquire(uint8_t muInstance, int8_t channel,
                              uint32_t size, void* heap,
                              uint32_t* outCleanSize)
{
    (void)heap;
    if ((size > WC_HSE_STATIC_BOUNCE_SIZE) ||
        !WC_HSE_IS_VALID_MU_CH(muInstance, channel, 0)) {
        return NULL;
    }
    /* Zero slot on acquire to match heap DMA buffer behavior across builds. */
    XMEMSET(s_staticBounce[muInstance][channel], 0, WC_HSE_STATIC_BOUNCE_SIZE);
    *outCleanSize = WC_HSE_STATIC_BOUNCE_SIZE;
    WC_HSE_CACHE_CLEAN(s_staticBounce[muInstance][channel],
                       WC_HSE_STATIC_BOUNCE_SIZE);
    return s_staticBounce[muInstance][channel];
}
#else /* !WC_HSE_NO_ALLOC (heap bounce buffers) */
uint8_t* wc_HSE_BounceAcquire(uint8_t muInstance, int8_t channel,
                              uint32_t size, void* heap,
                              uint32_t* outCleanSize)
{
    uint8_t* hseBuf;

    (void)muInstance;
    (void)channel;
    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(size, heap, outCleanSize);
    if (hseBuf != NULL) {
        WC_HSE_CACHE_CLEAN(hseBuf, *outCleanSize);
    }
    return hseBuf;
}
#endif /* WC_HSE_NO_ALLOC */

/* =============================================================================
 *  Service Descriptor Storage (Shared-Memory vs Heap)
 * ===========================================================================*/

#ifdef WC_HSE_ENABLE_SHARED_MEM
volatile wc_hseSrvDescriptor_t*
    wc_HSE_AllocDescriptor(uint32_t serviceId, uint8_t muInstance,
                           int8_t channel, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;

    (void)heap;
    if (!WC_HSE_IS_VALID_MU_CH(muInstance, channel, WC_HSE_DESC_CH_BASE)) {
        WOLFSSL_HSE_DEBUG_PRINTF("HSE: no shared-memory descriptor for MU %u"
                                 " channel %d\n", (unsigned)muInstance,
                                 (int)channel);
        return NULL;
    }
    srvDesc = WC_HSE_SHARED_DESC(muInstance, channel);
    XMEMSET((void*)srvDesc, 0, sizeof(wc_hseSrvDescriptor_t));
    srvDesc->srvId = serviceId;
    return srvDesc;
}

void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc, void* heap)
{
    (void)heap;
    if (srvDesc == NULL) {
        return;
    }
    wc_ForceZero((void*)srvDesc, sizeof(wc_hseSrvDescriptor_t));
    return;
}
#else /* !WC_HSE_ENABLE_SHARED_MEM (heap descriptors) */
volatile wc_hseSrvDescriptor_t*
    wc_HSE_AllocDescriptor(uint32_t serviceId, uint8_t muInstance,
                           int8_t channel, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;

    (void)muInstance;
    (void)channel;
    srvDesc = (volatile wc_hseSrvDescriptor_t*)wc_HSE_DmaAlloc(
        (uint32_t)sizeof(wc_hseSrvDescriptor_t), heap, NULL);
    if (srvDesc == NULL) {
        return NULL;
    }
    srvDesc->srvId = serviceId;
    return srvDesc;
}

void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc, void* heap)
{
    wc_HSE_DmaFree((void*)srvDesc, (uint32_t)sizeof(wc_hseSrvDescriptor_t),
                   heap);
    return;
}
#endif /* WC_HSE_ENABLE_SHARED_MEM */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
