/* s32k3_hse_internal.h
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

/* Internal cross-translation-unit helpers for the S32K3 HSE port.
 * Not public API - application code should include s32k3_hse_port.h. */

#ifndef S32K3_HSE_INTERNAL_H
#define S32K3_HSE_INTERNAL_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef WOLFSSL_S32K3_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    #include <wolfssl/wolfcrypt/rsa.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Require 32B cache-line alignment on caller zero-copy buffers in MT builds
 * when D-cache management is active (port-owned wc_HSE_DmaAlloc buffers are
 * always 32B cache-line isolated whenever cache management is on). Bare-metal
 * apps with DMA-sharing ISRs on caller buffers may also opt in via
 * WC_HSE_STRICT_CACHE_ALIGN in user_settings.h. */
#if !defined(WC_HSE_DISABLE_CACHE_MANAGEMENT) && \
    !defined(SINGLE_THREADED) && \
    !defined(WC_HSE_STRICT_CACHE_ALIGN)
    #define WC_HSE_STRICT_CACHE_ALIGN
#endif

#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL) && \
    (WC_HSE_AUTO_SCAN_FIRST < 1)
    #error "WC_HSE_AUTO_SCAN_FIRST must be at least 1 unless ADMIN_CHANNEL set"
#endif

#ifdef WC_HSE_USE_RTD_CACHE_IP
    WC_HSE_LOCAL void wc_HSE_CleanRange(const void* ptr, uint32_t len);
#else
    #define wc_HSE_CleanRange(ptr, len) WC_HSE_CACHE_CLEAN((ptr), (len))
#endif

/* Port-local yield hook: delegates to optional user XYIELD() without defining
 * the shared XYIELD macro when the integrator leaves it unset. */
#ifdef XYIELD
    #define WC_HSE_YIELD()  XYIELD()
#else
    #define WC_HSE_YIELD()  ((void)0)
#endif

#define WC_HSE_SLOT_INACTIVE    0U
#define WC_HSE_SLOT_ACTIVE      1U
#define WC_HSE_SLOT_RECLAIMING  2U
#define WC_HSE_SLOT_IS_CLAIMED(s)  ((s) != WC_HSE_SLOT_INACTIVE)
#define WC_HSE_TOTAL_CHANNELS \
    ((uint32_t)(WC_HSE_NUM_MU_INSTANCES * WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_SLOT_MU(idx)   ((uint8_t)((idx) / WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_SLOT_CH(idx)   ((int8_t)((idx) % WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_SCAN_SPAN(start, end)    ((int8_t)((end) - (start)))
#define WC_HSE_RR_START(off, span)      ((int8_t)((off) % (uint8_t)(span)))
#define WC_HSE_RR_SLOT(base, off, i, span) \
    ((int8_t)((base) + (((off) + (i)) % (span))))
#define WC_HSE_VALID_MU_OUT(mu, outPtr) \
    (((outPtr) != NULL) && ((mu) < WC_HSE_NUM_MU_INSTANCES))
#define WC_HSE_VALID_MU_CH(mu, ch) \
    (((mu) < (uint8_t)WC_HSE_NUM_MU_INSTANCES) && \
     ((uint8_t)(ch) < (uint8_t)WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_INVALID_MU_CH(mu, ch) \
    (((mu) >= (uint8_t)WC_HSE_NUM_MU_INSTANCES) || \
     ((uint8_t)(ch) >= (uint8_t)WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_CHANNEL_NONE             ((int8_t)-1)
#define WC_HSE_STREAM_NONE              ((int8_t)-1)
#define WC_HSE_STREAM_ID_UNUSED         0U
#define WC_HSE_VALID_STREAM_ID(s) \
    (((s) >= 0) && ((uint8_t)(s) < (uint8_t)WC_HSE_STREAMS_PER_MU))
#define WC_HSE_INVALID_STREAM_ID(s) \
    (((s) < 0) || ((uint8_t)(s) >= (uint8_t)WC_HSE_STREAMS_PER_MU))
#define WC_HSE_DMA_PATH_INVALID         (-1)
#define WC_HSE_DMA_PATH_NATIVE          0
#define WC_HSE_DMA_PATH_BOUNCE          1
#define WC_HSE_DMA_MODE_AUTO            0
#define WC_HSE_DMA_MODE_BOUNCE          1
#define WC_HSE_DMA_MODE_NATIVE          2
#define WC_HSE_CACHE_ALIGN_UP(sz) \
    (((uint32_t)(sz) + (WC_HSE_CACHE_LINE_BYTES) - 1U) & \
     ~((WC_HSE_CACHE_LINE_BYTES) - 1U))
#define WC_HSE_HOST_ADDR(p)             ((HOST_ADDR)(uintptr_t)(p))
#define WC_HSE_BITS_PER_BYTE            8U
#define WC_HSE_SEG_SINGLE               1U
#define WC_HSE_MU_0                     0U
#define WC_HSE_MU_1                     1U
#define WC_HSE_CTX_INVALID              0U
#define WC_HSE_CTX_VALID                1U
#define WC_HSE_KEY_PARAM_UNUSED         0U
#define WC_HSE_STREAM_NOT_NEEDED        0
#define WC_HSE_STREAM_NEEDED            1

/* --- Level 0: defined in hse_dma.c (pure leaf - zero upward calls) ------- */
WC_HSE_LOCAL void* wc_HSE_DmaAlloc(uint32_t size, void* heap,
                                   uint32_t* outPaddedSize);
WC_HSE_LOCAL void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize,
                                 void* heap);

#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL)
/* Shared-mem without admin descriptor: reject channel 0. */
#define WC_HSE_IS_CHANNEL_ALLOWED(ch)    ((ch) != 0)
#define WC_HSE_IS_CHANNEL_DISALLOWED(ch) ((ch) == 0)
#else
/* Heap or admin-enabled shared-mem: all MU channels are permitted. */
#define WC_HSE_IS_CHANNEL_ALLOWED(ch)    1
#define WC_HSE_IS_CHANNEL_DISALLOWED(ch) 0
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Return 1 if [p, p+len) is within [WC_HSE_DMA_REACHABLE_BASE, _END) without
 * wraparound and (under WC_HSE_STRICT_CACHE_ALIGN) both p and len are
 * 32-byte (WC_HSE_CACHE_LINE_BYTES) aligned; otherwise return 0. */
WC_HSE_LOCAL int wc_HSE_CanDma(const void *p, uint32_t len);
/* Range-only check for read-only DMA inputs (cleaned, never invalidated). */
WC_HSE_LOCAL int wc_HSE_CanDmaIn(const void *p, uint32_t len);
#define WC_HSE_IS_BOUNCE(p)             ((p) == WC_HSE_DMA_PATH_BOUNCE)
#define WC_HSE_IS_NATIVE(p)             ((p) == WC_HSE_DMA_PATH_NATIVE)
#else
/* Zero-copy disabled: always bounce so dead zero-copy branches drop out. */
#define WC_HSE_IS_BOUNCE(p)             ((void)(p), 1)
#define WC_HSE_IS_NATIVE(p)             ((void)(p), 0)
#endif

/* Zeroize totalLen bytes (skipped if totalLen == 0), clean D-cache lines back
 * to SRAM, and free a cache-line-aligned bounce buffer allocated by
 * wc_HSE_BufferSetup_ex(). Safe on NULL hseBuf. */
#define WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap) \
    wc_HSE_DmaFree((hseBuf), (totalLen), (heap))

/* Allocate one 32B-aligned DMA bounce buffer for numSegments segments, copy
 * non-NULL sources, and clean D-cache. Returns WC_HSE_SRV_RSP_OK or
 * WC_HSE_SRV_RSP_INVALID_PARAM on invalid args, overflow, or OOM. */
WC_HSE_LOCAL uint32_t wc_HSE_BufferSetup_ex(uint32_t numSegments,
                                         const uint32_t *segmentSizes,
                                         const uint8_t **segmentSources,
                                         uint8_t **hseBuf,
                                         uint8_t **segmentPtrs,
                                         void* heap);

/* Allocate (heap) or select (shared-mem) a zeroed descriptor with srvId set. */
WC_HSE_LOCAL volatile wc_hseSrvDescriptor_t*
    wc_HSE_AllocDescriptor(uint32_t serviceId, uint8_t muInstance,
                           int8_t channel, void* heap);

/* Zeroize and release a descriptor from wc_HSE_PrepareDescriptor_ex() (safe on
 * NULL; frees in heap mode). On timeout, call wc_HSE_AbandonChannel_ex(). */
WC_HSE_LOCAL void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc,
                                 void* heap);

/* Bounce buffer helpers for port-owned DMA staging (heap or static under
 * WC_HSE_NO_ALLOC). */
WC_HSE_LOCAL uint8_t* wc_HSE_BounceAcquire(uint8_t muInstance, int8_t channel,
                                           uint32_t size, void* heap,
                                           uint32_t* outCleanSize);
#ifdef WC_HSE_NO_ALLOC
#ifndef WC_HSE_STATIC_BOUNCE_SIZE
    #define WC_HSE_STATIC_BOUNCE_SIZE  64U
#endif
#if ((WC_HSE_STATIC_BOUNCE_SIZE) < WC_HSE_CACHE_LINE_BYTES) || \
    (((WC_HSE_STATIC_BOUNCE_SIZE) % WC_HSE_CACHE_LINE_BYTES) != 0U)
    #error "WC_HSE_STATIC_BOUNCE_SIZE must be a non-zero multiple of 32"
#endif
#define WC_HSE_BOUNCE_ABANDON_SZ(sz)   WC_HSE_STATIC_BOUNCE_SIZE
#if (WC_HSE_STATIC_BOUNCE_SIZE < WC_HSE_RNG_MAX_SIZE)
    #define WC_HSE_BOUNCE_MAX_CHUNK    WC_HSE_STATIC_BOUNCE_SIZE
#else
    #define WC_HSE_BOUNCE_MAX_CHUNK    WC_HSE_RNG_MAX_SIZE
#endif
#else
#define WC_HSE_BOUNCE_ABANDON_SZ(sz)   (sz)
#define WC_HSE_BOUNCE_MAX_CHUNK        WC_HSE_RNG_MAX_SIZE
#endif /* WC_HSE_NO_ALLOC */

/* --- Level 1: defined in hse_mu.c / hse_mu_{st,mt}.c --------------------- */
/* Allocate (heap) or select (shared-mem) a zeroed descriptor with srvId set
 * for caller-owned (muInstance, channel). Returns NULL on invalid channel,
 * quarantined channel (shared-mem/no-alloc), or OOM. */
WC_HSE_LOCAL volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap);

/* Only reusable descriptors need a quarantine check before allocation.
 * Keep the public entry point and the internal fast path in sync. */
#if (defined(WC_HSE_ENABLE_SHARED_MEM) || defined(WC_HSE_NO_ALLOC)) && \
    !defined(WC_HSE_DISABLE_TIMEOUT_QUARANTINE)
    #define WC_HSE_CHECK_DESC_QUARANTINE
    #define WC_HSE_PREPARE_DESC wc_HSE_PrepareDescriptor_ex
#else
    #define WC_HSE_PREPARE_DESC wc_HSE_AllocDescriptor
#endif

#if defined(WC_HSE_PUBLIC) && \
    (defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC))
WC_HSE_LOCAL uint32_t wc_HSE_SendDescriptor(uint8_t mu, int8_t channel,
    volatile wc_hseSrvDescriptor_t* desc, void* heap);
#endif

/* Park port-allocated srvDesc/dmaBuf on a timed-out channel until late HSE
 * response drains (no-op if already quarantined). */
WC_HSE_LOCAL void wc_HSE_AbandonChannel_ex(
    uint8_t muInstance, int8_t channel, volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap);

/* Abandon (muInstance, channel) on WC_HSE_SRV_RSP_TIMEOUT; otherwise wipe and
 * free srvDesc and dmaBuf (safe when dmaBuf is NULL). */
WC_HSE_LOCAL void wc_HSE_CleanupOrAbandon_ex(
    uint8_t muInstance, int8_t channel, volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap, uint32_t response);

/* Scan range array indices for wc_HSE_ValidateChannelAcquire(). */
#define WC_HSE_SCAN_START               0
#define WC_HSE_SCAN_END                 1

/* checkClean modes for wc_HSE_TryReclaimAbandoned(). */
#define WC_HSE_RECLAIM_ONLY             0
#define WC_HSE_RECLAIM_CHECK_CLEAN      1

/* Internal quarantine/pool glue between hse_mu.c and hse_mu_{st,mt}.c. */
WC_HSE_LOCAL int wc_HSE_ValidateChannelAcquire(
    uint8_t muInstance, int8_t requestedCh, const int8_t* outChannel,
    int8_t outScan[2]);
WC_HSE_LOCAL void wc_HSE_AbandonChannelUser_ex(
    uint8_t muInstance, int8_t channel,
    volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
    void* heap, const void* userBuf,
    uint8_t* userWipe, uint32_t userWipeLen);
/* Attach a second caller-owned DMA pointer (and optional wipe range) to an
 * already-active abandoned slot (e.g., separate GCM tag or RAM key catalog). */
WC_HSE_LOCAL void wc_HSE_AbandonSetUser2(uint8_t muInstance, int8_t channel,
                                         const void* userBuf2,
                                         uint8_t* userWipe2,
                                         uint32_t userWipeLen2);
#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Record an additional directly accessed (or original chunked base) caller
 * buffer pointer on an already-active native abandoned slot so
 * wc_HSE_IsPtrQuarantined() reports it until late-response reclamation. */
WC_HSE_LOCAL void wc_HSE_AbandonAddUser(uint8_t muInstance, int8_t channel,
                                        const void* userPtr);
#endif
/* Park streamId on an already-active abandoned slot (call after timeout,
 * before releasing channel); wc_HSE_FreeReclaimed() releases streamId once the
 * late response drains. Distinct from WC_HSE_STREAM_ID_UNUSED (0, ONE_PASS). */
WC_HSE_LOCAL void wc_HSE_AbandonSetStream(uint8_t muInstance, int8_t channel,
                                          int8_t streamId);
#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_AES) || \
    defined(WOLFSSL_S32K3_CMAC)
/* Acquire stream (when needStream != 0) then MU channel in strict lock order,
 * and release in reverse order (parking timed-out stream on channel). */
WC_HSE_LOCAL int wc_HSE_AcquireStreamChannel(uint8_t mu, int needStream,
                                             int8_t* outCh,
                                             int8_t* outStreamId);
WC_HSE_LOCAL void wc_HSE_ReleaseStreamChannel(uint8_t mu, int needStream,
                                              int8_t ch, int8_t streamId,
                                              int opRet);
#endif
WC_HSE_LOCAL int wc_HSE_IsChannelQuarantined(uint8_t muInstance,
                                             int8_t channel);
#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)
WC_HSE_LOCAL uint32_t wc_HSE_StreamCtxRun(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t operation, uint8_t streamId,
                                          const uint8_t* inCtx,
                                          uint8_t* outCtx, int mode,
                                          void* heap);
#endif
/* Wipe DMA output buffer (NULL/len==0 no-op) and flush cache back to SRAM. */
WC_HSE_LOCAL void wc_HSE_WipeDmaOutput(uint8_t* ptr, uint32_t len);
WC_HSE_LOCAL int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                                            int8_t* reclaimedChOut,
                                            int checkClean);
WC_HSE_LOCAL void wc_HSE_FreeReclaimed(uint8_t muInstance, int8_t reclaimedCh);
#ifndef WC_HSE_SINGLE_THREADED
WC_HSE_LOCAL void wc_HSE_RestoreAbandonedStreams(uint8_t muInstance,
                                                 volatile uint8_t* claims);
#endif
WC_HSE_LOCAL uint32_t wc_hse_live_context_count(void);

#ifdef WC_HSE_SINGLE_THREADED
/* Single-threaded build: no per-MU mutexes to init/lock/destroy; DeInit
 * already holds wolfSSL_CryptHwMutex so lockHeld=1 skips re-locking. */
#define WC_HSE_INIT_MU_MUTEXES()           0
#define WC_HSE_DEINIT_MU_MUTEXES()         ((void)0)
#define WC_HSE_LOCK_MU_IF_INIT(mu)         0
#define WC_HSE_UNLOCK_MU(mu, locked)       do { (void)(mu); (void)(locked); } \
                                           while (0)
#define WC_HSE_LOCK_ACQUIRE                0
#define WC_HSE_LOCK_HELD                   1
WC_HSE_LOCAL void wc_HSE_ReclaimAll(int lockHeld);
/* Release an ST stream claim while wolfSSL_CryptHwMutex is already held. */
WC_HSE_LOCAL void wc_HSE_ReleaseStStreamLocked(uint8_t muInstance,
                                               int8_t streamId);
#define WC_HSE_RECLAIM_ALL_ABANDONED()    wc_HSE_ReclaimAll(WC_HSE_LOCK_ACQUIRE)
#define WC_HSE_DEINIT_RECLAIM_ABANDONED() wc_HSE_ReclaimAll(WC_HSE_LOCK_HELD)
#define WC_HSE_RELEASE_STREAM_RECLAIMED(mu, sid) \
    wc_HSE_ReleaseStStreamLocked((mu), (sid))
#else
WC_HSE_LOCAL int  wc_HSE_InitMuMutexes(void);
WC_HSE_LOCAL void wc_HSE_DeInitMuMutexes(void);
WC_HSE_LOCAL int  wc_HSE_LockMuIfInit(uint8_t muInstance);
WC_HSE_LOCAL void wc_HSE_UnlockMu(uint8_t muInstance, int locked);
WC_HSE_LOCAL void wc_HSE_ReclaimAllAbandoned(void);
#define WC_HSE_INIT_MU_MUTEXES()           wc_HSE_InitMuMutexes()
#define WC_HSE_DEINIT_MU_MUTEXES()         wc_HSE_DeInitMuMutexes()
#define WC_HSE_LOCK_MU_IF_INIT(mu)         wc_HSE_LockMuIfInit(mu)
#define WC_HSE_UNLOCK_MU(mu, locked)       wc_HSE_UnlockMu((mu), (locked))
#define WC_HSE_RECLAIM_ALL_ABANDONED()     wc_HSE_ReclaimAllAbandoned()
#define WC_HSE_DEINIT_RECLAIM_ABANDONED()  wc_HSE_ReclaimAllAbandoned()
#define WC_HSE_RELEASE_STREAM_RECLAIMED(mu, sid) \
    wc_HSE_ReleaseStream((mu), (sid))
#endif

/* --- Level 2: defined in hse_rng.c (used by hse_rng_api.c) --------------- */
#ifdef WOLFSSL_S32K3_TRNG
#define WC_HSE_RNG_MODE_AUTO    0
#define WC_HSE_RNG_MODE_BOUNCE  1
#define WC_HSE_RNG_MODE_NATIVE  2

WC_HSE_LOCAL uint32_t wc_HSE_RngAutoChannel(uint8_t *pOutput, uint32_t numBytes,
                                            uint8_t rngClass, int mode);
#endif

/* --- Level 2: defined in hse_hash.c (used by hse_hash_api.c) ------------- */
#ifdef WOLFSSL_S32K3_SHA
#define WC_HSE_HASH_MODE_AUTO           WC_HSE_DMA_MODE_AUTO
#define WC_HSE_HASH_MODE_BOUNCE         WC_HSE_DMA_MODE_BOUNCE
#define WC_HSE_HASH_MODE_NATIVE         WC_HSE_DMA_MODE_NATIVE
#define WC_HSE_HASH_CFG(accessMode, hashAlgo, streamId, mode) \
    (((uint32_t)(uint8_t)(accessMode)) | \
     ((uint32_t)(uint8_t)(hashAlgo) << 8U) | \
     ((uint32_t)(uint8_t)(streamId) << 16U) | \
     ((uint32_t)(uint8_t)(mode) << 24U))
#define WC_HSE_HASH_CFG_ACCESS(cfg)     ((uint8_t)((cfg) & 0xFFU))
#define WC_HSE_HASH_CFG_ALGO(cfg)       ((uint8_t)(((cfg) >> 8U) & 0xFFU))
#define WC_HSE_HASH_CFG_STREAM(cfg)     ((uint8_t)(((cfg) >> 16U) & 0xFFU))
#define WC_HSE_HASH_CFG_MODE(cfg)       ((int)(uint8_t)(((cfg) >> 24U) & 0xFFU))

#ifdef WC_HSE_PUBLIC
WC_HSE_LOCAL uint32_t wc_HSE_HashStart(uint8_t muInstance, int8_t requestedCh,
    uint8_t hashAlgo, uint8_t streamId, void* heap);
#endif
WC_HSE_LOCAL uint32_t wc_HSE_Hash_Run(
    uint8_t muInstance, int8_t requestedCh, uint32_t hashCfg,
    const uint8_t* pInput, uint32_t inputLen, uint8_t* pHash,
    uint32_t* pHashLen, void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_Hash_AutoChannel(
    uint32_t hashCfg, const uint8_t* pInput, uint32_t inputLen,
    uint8_t* pHash, uint32_t* pHashLen);
#endif

/* Pack catalog, group, and slot into an HSE key handle (evaluates ctx 3x). */
#define wc_hse_context_get_keyhandle(ctx) \
    WC_HSE_KEY_HANDLE((ctx)->hseKeyCatalog, (ctx)->hseKeyGroup, \
                      (ctx)->hseKeySlot)
#define WC_HSE_KEY_HANDLE_CATALOG(h) \
    (((uint32_t)(h) >> WC_HSE_KEY_HANDLE_CAT_SHIFT) & \
     WC_HSE_KEY_HANDLE_FIELD_MASK)
#define WC_HSE_KEY_HANDLE_GROUP(h) \
    (((uint32_t)(h) >> WC_HSE_KEY_HANDLE_GRP_SHIFT) & \
     WC_HSE_KEY_HANDLE_FIELD_MASK)
#define WC_HSE_KEY_HANDLE_SLOT(h) \
    ((uint32_t)(h) & WC_HSE_KEY_HANDLE_FIELD_MASK)
#define WC_HSE_KEY_HANDLE_RSVD_MASK     0xFF000000UL
#define WC_HSE_IS_NON_RAM_HANDLE(h) \
    ((((uint32_t)(h) & WC_HSE_KEY_HANDLE_RSVD_MASK) != 0UL) || \
     (WC_HSE_KEY_HANDLE_CATALOG(h) != WC_HSE_KEY_CATALOG_ID_RAM))
#define WC_HSE_IS_NON_WRITABLE_HANDLE(h) \
    ((((uint32_t)(h) & WC_HSE_KEY_HANDLE_RSVD_MASK) != 0UL) || \
     (WC_HSE_KEY_HANDLE_CATALOG(h) != WC_HSE_KEY_CATALOG_ID_RAM && \
      WC_HSE_KEY_HANDLE_CATALOG(h) != WC_HSE_KEY_CATALOG_ID_NVM))
#define WC_HSE_IS_INVALID_KEY_HANDLE(h) \
    ((h) == 0UL || (h) == WC_HSE_INVALID_KEY_HANDLE || \
     (((uint32_t)(h) & WC_HSE_KEY_HANDLE_RSVD_MASK) != 0UL) || \
     (WC_HSE_KEY_HANDLE_CATALOG(h) != WC_HSE_KEY_CATALOG_ID_ROM && \
      WC_HSE_KEY_HANDLE_CATALOG(h) != WC_HSE_KEY_CATALOG_ID_RAM && \
      WC_HSE_KEY_HANDLE_CATALOG(h) != WC_HSE_KEY_CATALOG_ID_NVM))

/* Map an HSE service response to 0, WC_TIMEOUT_E, or WC_HW_E (hse_util.c). */
WC_HSE_LOCAL int wc_HSE_MapRsp(uint32_t hseRsp);

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_KEYSTORE) || defined(WOLFSSL_S32K3_KDF) || \
    defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)) || \
    (defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE))
WC_HSE_LOCAL int wc_HSE_BadMuCh(uint8_t muInstance, int8_t channel);

/* Acquire a channel on WC_HSE_MU_DEFAULT (requires initialized HSE). */
WC_HSE_LOCAL uint32_t wc_HSE_AcquireDefChannel(int8_t* outCh);
#endif

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_KEYSTORE) || defined(WOLFSSL_S32K3_KDF) || \
    defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
#define WC_HSE_IMPORT_KEY_PARTS         3U
#define WC_HSE_IMPORT_KEY_PUB_IDX       0U /* RSA n / ECC pub / DH p */
#define WC_HSE_IMPORT_KEY_EXP_IDX       1U /* RSA e / DH pub */
#define WC_HSE_IMPORT_KEY_PRIV_IDX      2U /* Symmetric / ECC d / RSA d */

/* Read full wc_hseKeyInfo_t for keyHandle into *pKeyInfo (hse_keystore.c). */
WC_HSE_LOCAL uint32_t wc_HSE_GetKeyInfo_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint32_t keyHandle,
                                           wc_hseKeyInfo_t* pKeyInfo,
                                           void* heap);
/* Shared key-slot helpers and generic key management (hse_keystore.c). */
WC_HSE_LOCAL int wc_HSE_KeyParseRef(const byte* ref, word32 refSz,
                                    wc_hseKeyHandle_t* outHandle,
                                    uint8_t* outMu, int* outHasMu);
WC_HSE_LOCAL int wc_HSE_KeyBindCtx(void** devCtx, wc_hseKeyHandle_t handle,
                                   void* heap);
/* Populate wc_hseKeyInfo_t and HSE pKey[0..2]/keyLen[0..2] (pKey[0..1]
 * zeroed; callers for ECC/RSA fill pKey[0..1] after). */
WC_HSE_LOCAL void wc_HSE_KeySetupInfo(
    wc_hseKeyInfo_t* keyInfo, const uint8_t* parts[WC_HSE_IMPORT_KEY_PARTS],
    uint16_t lens[WC_HSE_IMPORT_KEY_PARTS], uint8_t keyType,
    uint16_t keyBitLen, uint16_t keyFlags, const uint8_t* pPriv,
    uint16_t privLen);
/* Generic HSE IMPORT_KEY HAL for all non-SHE key types (pKey[0..2]). */
WC_HSE_LOCAL uint32_t wc_HSE_ImportKey_ex(
    uint8_t muInstance, int8_t requestedCh, uint32_t keyHandle,
    const wc_hseKeyInfo_t* keyInfo,
    const uint8_t* const pKey[WC_HSE_IMPORT_KEY_PARTS],
    const uint16_t keyLen[WC_HSE_IMPORT_KEY_PARTS],
    int dmaMode, void* heap);
#if !defined(WC_HSE_NO_ALLOC) && \
    (defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
/* Success transfers the DMA buffer to the caller. Free it with the
 * original capacities, never the returned (possibly shorter) lengths. */
typedef struct {
    wc_hseKeyInfo_t info;
    uint16_t        pubLen;
    uint16_t        expLen;
} wc_HSE_PublicExport_t;

WC_HSE_LOCAL uint32_t wc_HSE_ExportKey_ex(uint8_t mu, int8_t ch,
    uint32_t handle, uint16_t pubCap, uint16_t expCap, uint8_t* native,
    wc_HSE_PublicExport_t** result, void* heap);
#endif
#endif

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
#if defined(WC_HSE_PUBLIC) || defined(WOLFSSL_S32K3_CMAC)
WC_HSE_LOCAL uint32_t wc_HSE_ImportAesKey_Run(wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, const uint8_t* pKey,
    uint32_t keyLen, uint16_t keyFlags, int dmaMode, void* heap);
#endif
#define WC_HSE_AES_VALID_KEY_SZ(sz) \
    ((sz) == AES_128_KEY_SIZE || (sz) == AES_192_KEY_SIZE || \
     (sz) == AES_256_KEY_SIZE)
#endif

#if defined(WOLFSSL_S32K3_AES)
/* --- Level 2: defined in hse_aes.c (used by hse_aes_api.c) --------------- */
#define WC_HSE_AES_MODE_AUTO    WC_HSE_DMA_MODE_AUTO
#define WC_HSE_AES_MODE_BOUNCE  WC_HSE_DMA_MODE_BOUNCE
#define WC_HSE_AES_MODE_NATIVE  WC_HSE_DMA_MODE_NATIVE

WC_HSE_LOCAL uint32_t wc_HSE_Aes_Run(
    wc_HSE_Context_t* hseCtx, uint8_t muInstance, int8_t requestedCh,
    uint8_t blkMode, uint8_t cipherDir, const uint8_t* pIV,
    const uint8_t* pInput, uint32_t inputLen, uint8_t* pOutput,
    uint32_t* pOutputLen, int dmaMode, void* heap);
#ifdef WC_HSE_PUBLIC
WC_HSE_LOCAL uint32_t wc_HSE_Aes_AutoRun(
    wc_HSE_Context_t* hseCtx, uint8_t blkMode, uint8_t cipherDir,
    const uint8_t* pIV, const uint8_t* pInput, uint32_t inputLen,
    uint8_t* pOutput, uint32_t* pOutputLen, int dmaMode);
#endif
#ifdef HAVE_AESGCM
typedef struct {
    const uint8_t* pIV;
    uint32_t       ivLen;
    const uint8_t* pAAD;
    uint32_t       aadLen;
    const uint8_t* pInput;
    uint32_t       inputLen;
    uint8_t*       pOutput;
    uint8_t*       pTag;
    uint32_t       tagLen;
    uint8_t        accessMode;
    uint8_t        streamId;
    uint8_t        cipherDir;
    uint8_t        dmaMode;
} wc_HSE_AeadIo;

WC_HSE_LOCAL uint32_t wc_HSE_Aead_Run(
    wc_HSE_Context_t* hseCtx, uint8_t muInstance, int8_t requestedCh,
    wc_HSE_AeadIo* io, void* heap);
#ifdef WC_HSE_PUBLIC
WC_HSE_LOCAL uint32_t wc_HSE_Aead_AutoRun(wc_HSE_Context_t* hseCtx,
                             wc_HSE_AeadIo* io);
#endif
#endif
#endif

/* --- Level 2: defined in hse_cmac.c (used by hse_cmac_api.c) ------------- */
#if defined(WOLFSSL_S32K3_CMAC)
#define WC_HSE_CMAC_MODE_AUTO    WC_HSE_DMA_MODE_AUTO
#define WC_HSE_CMAC_MODE_BOUNCE  WC_HSE_DMA_MODE_BOUNCE
#define WC_HSE_CMAC_MODE_NATIVE  WC_HSE_DMA_MODE_NATIVE
#define WC_HSE_CMAC_ACCESS_FAST  0xFFU
#define WC_HSE_CMAC_FINAL_STREAM 0
#define WC_HSE_CMAC_FINAL_FAST   1
#define WC_HSE_CMAC_VALID_UPD_LEN(len) \
    ((len) > 0U && (len) <= WC_HSE_CMAC_INPUT_MAX_SIZE && \
     ((len) % WC_AES_BLOCK_SIZE) == 0U)
#define WC_HSE_CMAC_STREAM_ID_BAD(sid) \
    ((sid) >= (uint8_t)WC_HSE_STREAMS_PER_MU)
#define WC_HSE_CMAC_MU_CH_BAD(mu, ch) \
    wc_HSE_BadMuCh((mu), (ch))

WC_HSE_LOCAL int wc_s32k3_cmac_free(Cmac* cmac);
WC_HSE_LOCAL int wc_s32k3_cmac_final_impl(Cmac* cmac, byte* out, word32* outSz,
                                          int isFast);
#ifdef WC_HSE_PUBLIC
WC_HSE_LOCAL uint32_t wc_HSE_CmacStart(const wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, uint8_t streamId, void* heap);
#endif
WC_HSE_LOCAL uint32_t wc_HSE_Cmac_Run(
    const wc_HSE_Context_t* hseCtx, uint8_t muInstance, int8_t requestedCh,
    uint8_t accessMode, uint8_t streamId, const uint8_t* pInput,
    uint32_t inputLen, uint8_t* pTag, uint32_t* pTagLen, int dmaMode,
    void* heap);
#endif /* WOLFSSL_S32K3_CMAC */

#if defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
WC_HSE_LOCAL int wc_HSE_HashLenToAlgo(word32 hashLen, uint8_t* hseAlgo);
#endif

#if defined(WOLF_CRYPTO_CB) && \
    (defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
#define wc_S32K3_IsOwnDevId(devId) ((devId) == WOLFSSL_S32_DEVID)
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_EXPORT_KEY) && \
    ((defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
#define WC_S32_CRYPTOCB_EXPORT_KEY wc_S32K3_CryptoCb_ExportKey
WC_HSE_LOCAL int wc_S32K3_CryptoCb_ExportKey(wc_CryptoInfo* info);
#endif

/* Internal automatic channel request outside the public int8_t range. */
#define WC_HSE_PK_AUTO_CH     256

/* Keep the private-key and skip-import flags in one dispatch argument. */
#define WC_HSE_SETKEY_PRIVATE 1U
#define WC_HSE_SETKEY_SKIP    2U
#define WC_HSE_SETKEY_FROM_ID 4U
#define WC_HSE_SETKEY_FLAGS(priv, skip) \
    (((unsigned int)((priv) != 0) * WC_HSE_SETKEY_PRIVATE) | \
     ((unsigned int)((skip) != 0) * WC_HSE_SETKEY_SKIP))

#if defined(WOLF_CRYPTO_CB) && (defined(WOLFSSL_S32K3_ECC) || \
    defined(WOLFSSL_S32K3_RSA))
WC_HSE_LOCAL int wc_s32k3_pk_check_id(const byte* id, word32 idLen,
    wc_hseKeyHandle_t* outHandle, uint8_t* outMu);
#endif

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
#define WC_HSE_ECC_P256_BYTES           32U
#define WC_HSE_ECC_P521_BYTES           66U
#define WC_HSE_ECC_MAX_BYTES            WC_HSE_ECC_P521_BYTES
#define WC_HSE_ECC_CTX_NONE             0U
#define WC_HSE_ECC_CTX_FAILED           2U
#define WC_HSE_ECC_MODE_BOUNCE          WC_HSE_DMA_MODE_BOUNCE
#define WC_HSE_ECC_MODE_NATIVE          WC_HSE_DMA_MODE_NATIVE

typedef struct {
    const uint8_t* hash;
    uint32_t       hashLen;
    void*          sigA;     /* Bounce sig in/out OR native pSigR/pSigRIn */
    uint32_t*      sigALen;  /* Bounce sigLen     OR native pSigRLen */
    void*          sigB;     /* Native pSigS/pSigSIn (NULL for bounce) */
    uint32_t*      sigBLen;  /* Native pSigSLen      (NULL for bounce) */
    int*           verifyResult;
    uint32_t       keyByteSize;
    uint16_t       keyBitLen;
    uint8_t        authDir;
    int            dmaMode;
} wc_HSE_EcdsaArgs_t;

WC_HSE_LOCAL int      wc_HSE_EccKeyInfoToCurve(const wc_hseKeyInfo_t* ki,
                                               int* wolfCurveId,
                                               uint32_t* byteSize);
WC_HSE_LOCAL int      wc_HSE_EccEnsurePub(ecc_key* key, WC_RNG* fallbackRng);
WC_HSE_LOCAL uint32_t wc_HSE_EccLoadKey_Run(ecc_key* key, uint16_t keyFlags,
    int isPair, void* heap, wc_HSE_Context_t* hseCtx, uint8_t muInstance,
    int8_t requestedCh);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_LOCAL uint32_t wc_HSE_EccLoadRaw_Run(wc_HSE_Context_t* hseCtx,
                                            uint8_t muInstance,
                                            int8_t requestedCh,
                                            const uint8_t* pPubKey,
                                            uint32_t pubKeyLen,
                                            const uint8_t* pPrivKey,
                                            uint32_t privKeyLen,
                                            uint16_t keyFlags,
                                            int wolfCurveId, void* heap);
#endif
WC_HSE_LOCAL uint32_t wc_HSE_ExportEccPub_Run(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint32_t keyHandle,
                                              ecc_key* keyOut,
                                              uint8_t* keyTypeOut,
                                              void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_GenerateEccKeyPairPub_ex(
                          wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                          int8_t requestedCh, int wolfCurveId,
                          uint16_t keyFlags, ecc_key* keyOut, void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_Ecdsa_Run(const wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance,
                                       int8_t requestedCh,
                                       const wc_HSE_EcdsaArgs_t* args,
                                       void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_EccQueryKeyBits_ex(
                          const wc_HSE_Context_t* hseCtx,
                          uint8_t muInstance, int8_t requestedCh,
                          const ecc_key* key, uint32_t* keyByteSize,
                          uint16_t* keyBitLen, void* heap);
WC_HSE_LOCAL int      wc_s32k3_ecc_ensure_ctx(ecc_key* key);
WC_HSE_LOCAL int      wc_s32k3_ecc_sw_check(const ecc_key* key);
WC_HSE_LOCAL int      wc_s32k3_ecc_sw_pub_check(const ecc_key* key);
#ifdef WOLF_CRYPTO_CB_SETKEY
WC_HSE_LOCAL int wc_s32k3_ecc_setkey(ecc_key* obj, ecc_key* tmpKey,
    unsigned int flags, uint8_t mu);

#define wc_s32k3_ecc_setkey_ex(obj, tmp, priv, skip, mu) \
    wc_s32k3_ecc_setkey((obj), (tmp), WC_HSE_SETKEY_FLAGS(priv, skip), (mu))
#endif
#if defined(WC_S32_CRYPTOCB_ECDSA_SIGN) || defined(WC_S32_CRYPTOCB_ECDSA_VERIFY)
WC_HSE_LOCAL int      wc_s32k3_ecdsa_op_ex(const wc_CryptoInfo* info,
                          ecc_key* key, uint8_t authDir, int8_t ch);
#endif
WC_HSE_LOCAL int      wc_s32k3_ecc_keygen_ex(WC_RNG* rng, ecc_key* key,
                                             int size, int curveId);
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#define WC_HSE_RSA_CTX_NONE             0U
#define WC_HSE_RSA_CTX_FAILED           2U
#define WC_HSE_RSA_MODE_AUTO            WC_HSE_DMA_MODE_AUTO
#define WC_HSE_RSA_MODE_BOUNCE          WC_HSE_DMA_MODE_BOUNCE
#define WC_HSE_RSA_MODE_NATIVE          WC_HSE_DMA_MODE_NATIVE

typedef struct {
    const uint8_t* input;
    uint32_t       inputLen;
    uint8_t*       output;
    uint32_t*      outputLen;
    int*           pResult;
    uint8_t        sign;
    uint8_t        dir;
    uint8_t        hashAlgo;
    int            dmaMode;
} wc_HSE_RsaArgs_t;

WC_HSE_LOCAL uint32_t wc_HSE_RsaLoadKey_Run(wc_HSE_Context_t* hseCtx,
                                            uint8_t muInstance,
                                            int8_t requestedCh,
                                            RsaKey* key, uint16_t keyFlags,
                                            int isPair, void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_ExportRsaPub_Run(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint32_t keyHandle,
                                              RsaKey* keyOut,
                                              uint8_t* keyTypeOut,
                                              void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_GenerateRsaKeyPairPub_ex(
                          wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                          int8_t requestedCh, uint32_t keyBitLen, long e,
                          uint16_t keyFlags, RsaKey* keyOut, void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_RsaRun(const wc_HSE_Context_t* ctx,
    uint8_t mu, int8_t ch, const wc_HSE_RsaArgs_t* args, void* heap);
#ifdef WOLF_CRYPTO_CB_SETKEY
WC_HSE_LOCAL int wc_s32k3_rsa_setkey(RsaKey* obj, RsaKey* tmpKey,
    unsigned int flags, uint8_t mu);

#define wc_s32k3_rsa_setkey_ex(obj, tmp, priv, skip, mu) \
    wc_s32k3_rsa_setkey((obj), (tmp), WC_HSE_SETKEY_FLAGS(priv, skip), (mu))
#endif
WC_HSE_LOCAL int      wc_s32k3_rsa_check_in(const RsaKey* key,
                                            const byte* in, word32 inLen,
                                            int type, uint8_t mu,
                                            int8_t ch);
#if defined(WC_S32_CRYPTOCB_RSA_VERIFY) || defined(WC_S32_CRYPTOCB_RSA_SIGN)
WC_HSE_LOCAL int      wc_s32k3_rsa_cipher_op_ex(const wc_CryptoInfo* info,
                          int8_t ch, uint8_t cipherDir);
#endif
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
WC_HSE_LOCAL int      wc_s32k3_rsa_keygen_ex(WC_RNG* rng, RsaKey* key,
                                             int size, long e);
#endif
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

/* --- Level 2: defined in hse_she.c (used by hse_she_api.c) --------------- */
#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)
#define WC_HSE_SHE_MODE_AUTO    WC_HSE_DMA_MODE_AUTO
#define WC_HSE_SHE_MODE_BOUNCE  WC_HSE_DMA_MODE_BOUNCE
#define WC_HSE_SHE_MODE_NATIVE  WC_HSE_DMA_MODE_NATIVE

WC_HSE_LOCAL uint32_t wc_HSE_SheGetId_Run(uint8_t muInstance,
                                          int8_t requestedCh,
                                          const byte* challenge, byte* uid,
                                          byte* sreg, byte* mac,
                                          int dmaMode, void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_SheLoadKey_Run(uint8_t muInstance,
                                            int8_t requestedCh,
                                            uint8_t sheGroupIndex,
                                            const byte* m1, const byte* m2,
                                            const byte* m3, byte* m4,
                                            byte* m5, int dmaMode,
                                            void* heap);
#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */

#if defined(WOLFSSL_S32K3_KDF) || defined(WOLFSSL_S32K3_KEYSTORE)
#define WC_HSE_KDF_COPY_ALIGN_MASK    3U
#endif /* WOLFSSL_S32K3_KDF || WOLFSSL_S32K3_KEYSTORE */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
#endif /* S32K3_HSE_INTERNAL_H */
