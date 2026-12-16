/* hse_rng.c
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

/* NXP S32K3 HSE RNG (TRNG/DRNG) HAL and wolfCrypt RNG/SEED crypto callbacks. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_TRNG)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

/* =============================================================================
 *  File-Scoped Macros & Static Tables
 * ===========================================================================*/

#define WC_HSE_RNG_CLASS_MASK           0xFFU
#define WC_HSE_RNG_MODE_SHIFT           8U
#define WC_HSE_RNG_MODE_MASK            0x3U
#define WC_HSE_RNG_MULTI_SHIFT          10U
#define WC_HSE_RNG_FLAG_MULTI           (1UL << WC_HSE_RNG_MULTI_SHIFT)
#define WC_HSE_RNG_IS_MULTI(v)          (((v) & WC_HSE_RNG_FLAG_MULTI) != 0UL)
#define WC_HSE_RNG_UNPACK_CLASS(v) \
    ((uint8_t)((v) & WC_HSE_RNG_CLASS_MASK))

#ifdef WC_HSE_ZERO_COPY_ENABLED
    #define WC_HSE_RNG_PACK(cls, mode) \
        ((uint32_t)(cls) | ((uint32_t)(mode) << WC_HSE_RNG_MODE_SHIFT))
    #define WC_HSE_RNG_UNPACK_MODE(v) \
        ((int)(((v) >> WC_HSE_RNG_MODE_SHIFT) & WC_HSE_RNG_MODE_MASK))
#else
    /* Zero-copy disabled: drop mode bits so dead zero-copy paths fold out. */
    #define WC_HSE_RNG_PACK(cls, mode)  ((void)(mode), (uint32_t)(cls))
    #define WC_HSE_RNG_UNPACK_MODE(v)   WC_HSE_RNG_MODE_BOUNCE
#endif

#ifdef WC_HSE_RNG_DIRECT_ZERO_COPY
    #define WC_HSE_RNG_DIRECT_MODE      WC_HSE_RNG_MODE_AUTO
#else
    #define WC_HSE_RNG_DIRECT_MODE      WC_HSE_RNG_MODE_BOUNCE
#endif

#ifndef WOLFSSL_S32K3_NO_RNG_PRINT
    #define WC_HSE_RNG_CB_PRINTF  WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF
#else
    /* RNG CryptoCB logging suppressed: compiles to no-op. */
    #define WC_HSE_RNG_CB_PRINTF(...)  ((void)0)
#endif

#ifdef WOLFSSL_S32K3_RNG_MULTI_DEVID
static const int s_rngDevIds[] = {
    WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0,
    WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0,
    WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0,
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1,
    WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1,
    WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1,
#endif
};
#define WC_HSE_RNG_DEV_COUNT \
    ((int)(sizeof(s_rngDevIds) / sizeof(s_rngDevIds[0])))
#endif /* WOLFSSL_S32K3_RNG_MULTI_DEVID */

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static int      wc_HSE_DecodeRngDevId(int devId, uint8_t* rngClass,
                                      uint8_t* mu);
static int      wc_HSE_RngCbRun(int devId, int mode, byte* out, word32 sz,
                                void* heap);
#ifdef WC_HSE_ZERO_COPY_ENABLED
static int      wc_HSE_RngSelectBounce(const uint8_t* pOutput,
                                       uint32_t numBytes, int mode,
                                       uint32_t* maxChunk);
#endif
static uint32_t wc_HSE_RngRunChunk(uint8_t muInstance, int8_t requestedCh,
                                   uint8_t *pOut, uint32_t chunk,
                                   uint8_t rngClass, void* heap, int useBounce,
                                   const void* callerBase);
static uint32_t wc_HSE_GetRandomInternal(uint8_t muInstance,
                                         int8_t requestedCh,
                                         uint8_t *pOutput, uint32_t numBytes,
                                         uint32_t rngClassAndMode, void* heap);
static int      wc_s32k3_trng_core(byte* output, word32 sz,
                                   uint32_t rngClassAndMode, uint8_t mu,
                                   int8_t channel, void* heap);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

/* Acquire a channel on WC_HSE_MU_DEFAULT, run RNG, release (requires HSE
 * initialized via wc_S32K3_CryptoCb_RegisterDevice() or
 * wc_HSE_TransportInit()). Placed here (cross-TU
 * from hse_rng_api.c) so -O2 does not inline it into all 12 API wrappers. */
uint32_t wc_HSE_RngAutoChannel(uint8_t *pOutput, uint32_t numBytes,
                               uint8_t rngClass, int mode)
{
    int8_t   channel;
    uint32_t ret;

    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    ret = wc_HSE_GetRandomInternal(WC_HSE_MU_DEFAULT, channel, pOutput,
                                   numBytes, WC_HSE_RNG_PACK(rngClass, mode),
                                   NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandomNumbers_native_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint8_t *pOutput, uint32_t numBytes,
                                           uint8_t rngClass, void* heap)
{
    return wc_HSE_GetRandomInternal(muInstance, requestedCh, pOutput, numBytes,
                                    WC_HSE_RNG_PACK(rngClass,
                                                    WC_HSE_RNG_MODE_NATIVE),
                                    heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_GetRandomNumbers_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t *pOutput, uint32_t numBytes,
                                    uint8_t rngClass, void* heap)
{
    return wc_HSE_GetRandomInternal(muInstance, requestedCh, pOutput, numBytes,
                                    WC_HSE_RNG_PACK(rngClass,
                                                    WC_HSE_RNG_MODE_AUTO),
                                    heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandomNumbers_alloc_ex(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t *pOutput, uint32_t numBytes,
                                          uint8_t rngClass, void* heap)
{
    return wc_HSE_GetRandomInternal(muInstance, requestedCh, pOutput, numBytes,
                                    WC_HSE_RNG_PACK(rngClass,
                                                    WC_HSE_RNG_MODE_BOUNCE),
                                    heap);
}
#endif /* !WC_HSE_NO_ALLOC */

int wc_S32K3_CryptoCb_Rng(wc_CryptoInfo* info)
{
    return wc_S32K3_CryptoCb_RngPerTuple(WC_DEFAULT_RNG_DEVID, info, NULL);
}

int wc_s32k3_trng_ex(byte* output, word32 sz,
                     uint8_t rngClass, uint8_t mu,
                     int8_t channel, void* heap)
{
    return wc_s32k3_trng_core(output, sz,
                              WC_HSE_RNG_PACK(rngClass, WC_HSE_RNG_MODE_AUTO),
                              mu, channel, heap);
}

int wc_s32k3_trng(byte* output, word32 sz, void* heap)
{
    int    ret;
    int8_t channel;

    ret = wc_MU_AcquireChannel(WC_DEFAULT_RNG_MU, WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_trng_ex(output, sz, WC_HSE_DEFAULT_RNG_CLASS,
                           WC_DEFAULT_RNG_MU, channel, heap);
    wc_MU_ReleaseChannel(WC_DEFAULT_RNG_MU, channel);
    return ret;
}

int wc_S32K3_CryptoCb_RngPerTuple(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    if (info->algo_type == WC_ALGO_TYPE_SEED) {
        /* DRBG seed buffer is ephemeral (freed immediately on error in
         * wc_InitRng_ex); bounce so HSE never DMAs into freed seed memory. */
        return wc_HSE_RngCbRun(devId, WC_HSE_RNG_MODE_BOUNCE,
                               info->seed.seed, info->seed.sz, NULL);
    }
#ifdef WOLFSSL_S32K3_RNG_DIRECT
    if (info->algo_type == WC_ALGO_TYPE_RNG) {
        void* heap = NULL;
        if (info->rng.rng != NULL) {
            heap = info->rng.rng->heap;
        }
        /* Bounce by default so internal wolfCrypt stack callers (TLS, RSA,
         * ECC) cannot unwind into active DMA on timeout; opt into AUTO via
         * WC_HSE_RNG_DIRECT_ZERO_COPY when [BASE, END) excludes stacks. */
        return wc_HSE_RngCbRun(devId, WC_HSE_RNG_DIRECT_MODE,
                               info->rng.out, info->rng.sz, heap);
    }
#endif
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#ifdef WOLFSSL_S32K3_RNG_MULTI_DEVID
int wc_S32K3_RegisterRngDevices(void)
{
    int rc;
    int i;

    for (i = 0; i < WC_HSE_RNG_DEV_COUNT; i++) {
        rc = wc_CryptoCb_RegisterDevice(s_rngDevIds[i],
                                        wc_S32K3_CryptoCb_RngPerTuple, NULL);
        if (rc != 0) {
            while (i > 0) {
                i--;
                wc_CryptoCb_UnRegisterDevice(s_rngDevIds[i]);
            }
            return rc;
        }
    }
    return 0;
}

void wc_S32K3_UnRegisterRngDevices(void)
{
    int i;

    for (i = 0; i < WC_HSE_RNG_DEV_COUNT; i++) {
        wc_CryptoCb_UnRegisterDevice(s_rngDevIds[i]);
    }
    return;
}
#endif /* WOLFSSL_S32K3_RNG_MULTI_DEVID */

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

/* Switch compiles to compact CSWTCH byte tables on contiguous devIds. */
static int wc_HSE_DecodeRngDevId(int devId, uint8_t* rngClass, uint8_t* mu)
{
    switch (devId) {
        case WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0:
            *rngClass = WC_HSE_RNG_CLASS_DRG3;
            *mu = 0U;
            return 0;
        case WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1:
            *rngClass = WC_HSE_RNG_CLASS_DRG3;
            *mu = 1U;
            return 0;
        case WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0:
            *rngClass = WC_HSE_RNG_CLASS_DRG4;
            *mu = 0U;
            return 0;
        case WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1:
            *rngClass = WC_HSE_RNG_CLASS_DRG4;
            *mu = 1U;
            return 0;
        case WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0:
            *rngClass = WC_HSE_RNG_CLASS_PTG3;
            *mu = 0U;
            return 0;
        case WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1:
            *rngClass = WC_HSE_RNG_CLASS_PTG3;
            *mu = 1U;
            return 0;
        default:
            return -1;
    }
}

static int wc_HSE_RngCbRun(int devId, int mode, byte* out, word32 sz,
                           void* heap)
{
    uint8_t rngClass;
    uint8_t mu;
    int8_t  channel;
    int     ret;

    if (wc_HSE_DecodeRngDevId(devId, &rngClass, &mu) != 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (sz == 0) {
        return 0;
    }
    if (wc_HSE_IsInitialized() == 0U) {
        return WC_HW_E;
    }

    WC_HSE_RNG_CB_PRINTF(
        "\t==> CryptoCB: RNG - Generating %u bytes (devId=%d)\r\n",
        (unsigned)sz, devId);
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_trng_core(out, sz, WC_HSE_RNG_PACK(rngClass, mode),
                             mu, channel, heap);
    wc_MU_ReleaseChannel(mu, channel);
    WC_HSE_RNG_CB_PRINTF(
        "\t<== CryptoCB: RNG - Complete (ret=%d)\r\n", ret);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Select RNG DMA path: 1=bounce, 0=zero-copy, -1=invalid native buffer. */
static int wc_HSE_RngSelectBounce(const uint8_t* pOutput, uint32_t numBytes,
                                  int mode, uint32_t* maxChunk)
{
    if (mode == WC_HSE_RNG_MODE_BOUNCE) {
        return 1;
    }
    if (wc_HSE_CanDma(pOutput, numBytes)) {
        uint32_t zcChunk = WC_HSE_RNG_MAX_SIZE;
#ifdef WC_HSE_STRICT_CACHE_ALIGN
        zcChunk &= ~(uint32_t)(WC_HSE_CACHE_LINE_BYTES - 1U);
#endif
        if (zcChunk > 0U) {
            *maxChunk = zcChunk;
            return 0;
        }
    }
    if (mode == WC_HSE_RNG_MODE_NATIVE) {
        return -1;
    }
    return 1;
}
#endif

/* Run one HSE RNG DMA transfer of chunk bytes (bounce or zero-copy). */
static uint32_t wc_HSE_RngRunChunk(uint8_t muInstance, int8_t requestedCh,
                                   uint8_t *pOut, uint32_t chunk,
                                   uint8_t rngClass, void* heap, int useBounce,
                                   const void* callerBase)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *dmaBuf;
    uint8_t *ownedBuf    = NULL;
    const void *userBuf  = NULL;
    uint8_t *userWipe    = NULL;
    uint32_t userWipeLen = 0U;
    uint32_t ownedSz     = 0U;
    uint32_t cleanSize   = 0U;
    uint32_t response;
    int      sendRet;

    /* Allocate descriptor BEFORE bounce buffer so WC_HSE_CACHE_CLEAN inside
     * wc_HSE_BounceAcquire() runs after all XMALLOC metadata writes. */
    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_RANDOM_NUM,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    if (WC_HSE_IS_BOUNCE(useBounce)) {
        dmaBuf = wc_HSE_BounceAcquire(muInstance, requestedCh, chunk, heap,
                                      &cleanSize);
        if (dmaBuf == NULL) {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        ownedBuf = dmaBuf;
        ownedSz  = WC_HSE_BOUNCE_ABANDON_SZ(chunk);
    }
    else {
        /* Clean pOut before HSE DMA so dirty D-Cache lines cannot later evict
         * over HSE's output. */
        dmaBuf    = pOut;
        cleanSize = chunk;
        WC_HSE_CACHE_CLEAN(dmaBuf, cleanSize);
    }

    srvDesc->hseSrv.getRandomNumReq.rngClass        = rngClass;
    srvDesc->hseSrv.getRandomNumReq.randomNumLength = chunk;
    srvDesc->hseSrv.getRandomNumReq.pRandomNum =
        (uint32_t)(uintptr_t)dmaBuf;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet == 0) {
        WC_HSE_CACHE_INVALIDATE(dmaBuf, cleanSize);
        if (WC_HSE_IS_BOUNCE(useBounce)) {
            XMEMCPY(pOut, dmaBuf, chunk);
        }
    }
    if (response != WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        wc_HSE_DmaFree(ownedBuf, ownedSz, heap);
        return response;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (!WC_HSE_IS_BOUNCE(useBounce)) {
        userBuf     = callerBase;
        userWipe    = pOut;
        userWipeLen = chunk;
    }
#else
    (void)callerBase;
#endif
    wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc, ownedBuf,
                                 ownedSz, heap, userBuf, userWipe, userWipeLen);
    return response;
}

/* Generate random bytes in chunks (capped at WC_HSE_RNG_MAX_SIZE unless
 * WC_HSE_RNG_FLAG_MULTI is set). Packed mode selects bounce vs zero-copy
 * (AUTO uses zero-copy per chunk when DMA-eligible, BOUNCE always bounces,
 * NATIVE requires DMA-eligible output). */
static uint32_t wc_HSE_GetRandomInternal(uint8_t muInstance,
                                         int8_t requestedCh,
                                         uint8_t *pOutput, uint32_t numBytes,
                                         uint32_t rngClassAndMode, void* heap)
{
    uint8_t  rngClass  = WC_HSE_RNG_UNPACK_CLASS(rngClassAndMode);
    uint32_t maxChunk  = WC_HSE_BOUNCE_MAX_CHUNK;
    uint32_t offset    = 0U;
    int      useBounce = 1;

    if (pOutput == NULL || numBytes == 0U ||
        (!WC_HSE_RNG_IS_MULTI(rngClassAndMode) &&
         numBytes > WC_HSE_RNG_MAX_SIZE)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    useBounce = wc_HSE_RngSelectBounce(
        pOutput, numBytes, WC_HSE_RNG_UNPACK_MODE(rngClassAndMode), &maxChunk);
    if (useBounce < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#endif

    while (offset < numBytes) {
        uint32_t chunk = numBytes - offset;
        uint32_t rsp;

        if (chunk > maxChunk) {
            chunk = maxChunk;
        }
        rsp = wc_HSE_RngRunChunk(muInstance, requestedCh, pOutput + offset,
                                 chunk, rngClass, heap, useBounce, pOutput);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            if (!WC_HSE_IS_BOUNCE(useBounce)) {
                uint32_t wipeLen = offset;
                if (rsp != WC_HSE_SRV_RSP_TIMEOUT) {
                    wipeLen += chunk;
                }
                if (wipeLen > 0U) {
                    wc_ForceZero(pOutput, wipeLen);
                    WC_HSE_CACHE_CLEAN(pOutput, wipeLen);
                }
            }
            else {
                wc_ForceZero(pOutput, offset);
            }
            return rsp;
        }
        offset += chunk;
    }
    return WC_HSE_SRV_RSP_OK;
}

static int wc_s32k3_trng_core(byte* output, word32 sz,
                              uint32_t rngClassAndMode, uint8_t mu,
                              int8_t channel, void* heap)
{
    uint32_t hse_response;

    if (sz == 0) {
        return 0;
    }
    hse_response = wc_HSE_GetRandomInternal(
        mu, channel, output, sz, rngClassAndMode | WC_HSE_RNG_FLAG_MULTI,
        heap);
    if (hse_response == WC_HSE_SRV_RSP_OK) {
        return 0;
    }
    WOLFSSL_S32K3_DEBUG_PRINTF(
        "HSE RNG failed (mu=%u class=%u): 0x%08X\r\n",
        (unsigned)mu, (unsigned)WC_HSE_RNG_UNPACK_CLASS(rngClassAndMode),
        (unsigned int)hse_response);
    if (hse_response == WC_HSE_SRV_RSP_TIMEOUT) {
        return WC_TIMEOUT_E;
    }
    return RNG_FAILURE_E;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_TRNG */
