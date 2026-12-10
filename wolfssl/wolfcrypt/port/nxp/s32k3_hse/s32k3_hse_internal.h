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

/* Per-(MU, channel) quarantine record for timed-out requests whose DMA
 * descriptor and bounce/attribute buffer may still be owned by HSE until
 * the late response is drained in wc_MU_AcquireChannel(). */
typedef struct {
    volatile wc_hseSrvDescriptor_t* desc;
    uint8_t*    buf;
    uint32_t    bufOrigSize;
    void*       heap;
    const void* userBuf;
    uint8_t*    userWipe;
    uint32_t    userWipeLen;
    uint8_t     mu;
    int8_t      ch;
    uint8_t     active;
} wc_HSE_AbandonedSlot_t;

/* --- Level 0: defined in hse_dma.c (pure leaf - zero upward calls) ------- */
WC_HSE_LOCAL void* wc_HSE_DmaAlloc(uint32_t size, void* heap,
                                   uint32_t* outPaddedSize);
WC_HSE_LOCAL void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize,
                                 void* heap);

#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL)
/* Shared-mem without admin descriptor: reject channel 0. */
#define WC_HSE_IS_CHANNEL_ALLOWED(ch)  ((ch) != 0)
#else
/* Heap or admin-enabled shared-mem: all MU channels are permitted. */
#define WC_HSE_IS_CHANNEL_ALLOWED(ch)  1
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Return 1 if [p, p+len) is within [WC_HSE_DMA_REACHABLE_BASE, _END) without
 * wraparound and (under WC_HSE_STRICT_CACHE_ALIGN) both p and len are
 * 32-byte (WC_HSE_CACHE_LINE_BYTES) aligned; otherwise return 0. */
WC_HSE_LOCAL int wc_HSE_CanDma(const void *p, uint32_t len);
#define WC_HSE_IS_BOUNCE(b)             (b)
#else
/* Zero-copy disabled: always bounce so dead zero-copy branches drop out. */
#define WC_HSE_IS_BOUNCE(b)             ((void)(b), 1)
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
WC_HSE_LOCAL int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                                        wc_HSE_AbandonedSlot_t* reclaimedOut,
                                        int checkClean);
WC_HSE_LOCAL void wc_HSE_FreeReclaimed(wc_HSE_AbandonedSlot_t* slot);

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
#define WC_HSE_RECLAIM_ALL_ABANDONED()    wc_HSE_ReclaimAll(WC_HSE_LOCK_ACQUIRE)
#define WC_HSE_DEINIT_RECLAIM_ABANDONED() wc_HSE_ReclaimAll(WC_HSE_LOCK_HELD)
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
#endif

/* --- Level 2: defined in hse_rng.c (used by hse_rng_api.c) --------------- */
#ifdef WOLFSSL_S32K3_TRNG
#define WC_HSE_RNG_MODE_AUTO    0
#define WC_HSE_RNG_MODE_BOUNCE  1
#define WC_HSE_RNG_MODE_NATIVE  2

WC_HSE_LOCAL uint32_t wc_HSE_RngAutoChannel(uint8_t *pOutput, uint32_t numBytes,
                                            uint8_t rngClass, int mode);
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
#endif /* S32K3_HSE_INTERNAL_H */
