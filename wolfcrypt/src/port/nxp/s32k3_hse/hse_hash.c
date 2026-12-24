/* hse_hash.c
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

/* NXP S32K3 HSE Hash HAL engine and wolfCrypt SHA-256 streaming CryptoCB.
 * Public HAL convenience wrappers live in hse_hash_api.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_SHA)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#if (WC_HSE_SHA_CHUNK_SIZE) < WC_SHA256_BLOCK_SIZE
    #error "WC_HSE_SHA_CHUNK_SIZE must be at least WC_SHA256_BLOCK_SIZE"
#endif

/* Finish and one-pass prepend the length word and digest to the input. */
#define WC_HSE_HASH_OUT_HDR_SIZE \
    ((uint32_t)sizeof(uint32_t) + WC_HSE_HASH_MAX_DIGEST_SIZE)
#define WC_HSE_HASH_OUT_ALIGN_SZ \
    WC_HSE_CACHE_ALIGN_UP(WC_HSE_HASH_OUT_HDR_SIZE)
#define WC_HSE_HASH_LEN_ALIGN_SZ \
    WC_HSE_CACHE_ALIGN_UP((uint32_t)sizeof(uint32_t))
#define WC_HSE_HASH_ALIGN_DOWN_BLK(n) \
    (((n) / WC_SHA256_BLOCK_SIZE) * WC_SHA256_BLOCK_SIZE)
#define WC_HSE_SHA_MAX_CHUNK \
    WC_HSE_HASH_ALIGN_DOWN_BLK(WC_HSE_SHA_CHUNK_SIZE)
/* Always bounce CryptoCB buffers through port-owned allocations so a timeout
 * cannot leave HSE DMA targeting freed ctx, stack &hashLen, or caller RAM. */
#define WC_HSE_HASH_RUN_BOUNCE(mu, ch, mode, algo, sid, in, inLen, out, \
                               outLen, hp) \
    wc_HSE_Hash_Run((mu), (ch), \
                    WC_HSE_HASH_CFG((mode), (algo), (sid), \
                                    WC_HSE_DMA_MODE_BOUNCE), \
                    (in), (inLen), (out), (outLen), (hp))

/* Pass routing by value so acquiring an update channel does not change
 * the route used by a subsequent final operation in the same callback. */
typedef struct {
    uint8_t mu;
    int8_t channel;
    int8_t streamId;
    uint8_t autoAcquire;
    uint8_t owner;
} wc_HSE_ShaRoute;

#define WC_HSE_SHA_DEFAULT_ROUTE \
    { WC_DEFAULT_SHA_MU, WC_HSE_CHANNEL_ANY, WC_HSE_STREAM_NONE, 1U, \
      WC_HSE_SHA_OWNER_NONE }
#define WC_HSE_SHA_BUF_BUFFERED         0
#define WC_HSE_SHA_BUF_FLUSH_READY      1
#define WC_HSE_SHA_CTX_IS_CORRUPT(c) \
    (((c)->hseInternalContext == NULL) || \
     ((c)->hseInternalContextSize != WC_MAX_STREAMING_CONTEXT_SIZE))
#define WC_HSE_HASH_IS_POISONED_NO_CTX(s) \
    (((s)->hiLen != 0U) || ((s)->loLen != (s)->buffLen))
#define WC_HSE_IS_SHA_COPY(info) \
    (((info)->algo_type == WC_ALGO_TYPE_COPY) && \
     ((info)->copy.algo == WC_ALGO_TYPE_HASH) && \
     ((info)->copy.type == WC_HASH_TYPE_SHA256))
#define WC_HSE_IS_SHA_FREE(info) \
    (((info)->algo_type == WC_ALGO_TYPE_FREE) && \
     ((info)->free.algo == WC_ALGO_TYPE_HASH) && \
     ((info)->free.type == WC_HASH_TYPE_SHA256))

#define WC_HSE_SHA_OWNER_NONE   0U
#define WC_HSE_SHA_OWNER_MU0    1U
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
#define WC_HSE_SHA_OWNER_MU1    2U
#endif

static volatile uint32_t s_shaChildLiveCtx[WC_HSE_NUM_MU_INSTANCES];

typedef struct {
    const void* dmaIn;
    const void* dmaLen;
    uint8_t* dmaHash;
    uint8_t* hseBuf;
    uint32_t hashLenVal;
    uint32_t totalLen;
} wc_HSE_HashDma_t;

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static int wc_HSE_Hash_ValidArgs(uint8_t accessMode, uint8_t streamId,
                                 const uint8_t* pInput, uint32_t inputLen,
                                 const uint8_t* pHash,
                                 const uint32_t* pHashLen);
#ifdef WC_HSE_ZERO_COPY_ENABLED
static int wc_HSE_Hash_SelectBounce(uint8_t accessMode,
                                    const uint8_t* pInput,
                                    uint32_t inputLen, uint8_t* pHash,
                                    uint32_t* pHashLen, int mode);
#endif
static WC_INLINE uint32_t wc_HSE_Hash_PrepDma(
                                    uint8_t accessMode, const uint8_t* pInput,
                                    uint32_t inputLen, uint8_t* pHash,
                                    uint32_t* pHashLen, int dmaPath,
                                    wc_HSE_HashDma_t* dma, void* heap);
static WC_INLINE uint32_t wc_HSE_Hash_FinalFinishOut(
                                           uint8_t* pHash, uint32_t* pHashLen,
                                           const wc_HSE_HashDma_t* dma,
                                           int sendRet, uint32_t response,
                                           int dmaPath);
static uint32_t wc_s32k3_sha_owner_from_devid(int devId);
static void wc_s32k3_sha_owner_adjust(uint32_t owner, int delta);
#ifdef WOLF_CRYPTO_CB_CMD
static uint32_t wc_s32k3_sha_child_live_count(uint8_t mu);
#endif
static int wc_s32k3_sha256_is_own_devid(int devId);
static void wc_s32k3_sha256_mark_failed(wc_Sha256* sha256);
static int wc_s32k3_sha256_validate_ctx(const wc_Sha256* sha256);
static wc_HSE_Context_t* wc_s32k3_sha256_ensure_ctx(wc_Sha256* sha256,
                                                    uint32_t owner);
static int wc_s32k3_sha_cb_run(int devId, uint32_t owner, wc_CryptoInfo* info);
static WC_INLINE int wc_s32k3_sha256_update_buffer(wc_Sha256* sha256,
                                                   const unsigned char** data,
                                                   unsigned int* len);
static int wc_s32k3_sha256_update_impl(wc_Sha256* sha256,
                                       const unsigned char* data,
                                       unsigned int len, wc_HSE_ShaRoute route);
static int wc_s32k3_sha256_final_impl(wc_Sha256* sha256, unsigned char* hash,
                                      wc_HSE_ShaRoute route);
static int wc_s32k3_sha256_copy_hse_ctx(const wc_HSE_Context_t* srcCtx,
                                        wc_Sha256* dst);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

#ifdef WC_HSE_PUBLIC
/* START carries no input or output buffers. */
uint32_t wc_HSE_HashStart(uint8_t muInstance, int8_t requestedCh,
    uint8_t hashAlgo, uint8_t streamId, void* heap)
{
    volatile wc_hseSrvDescriptor_t* desc;

    if (streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (wc_HSE_IsInitialized() == 0U ||
        wc_HSE_IsChannelQuarantined(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    desc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_HASH, muInstance, requestedCh,
                               heap);
    if (desc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    desc->hseSrv.hashReq.accessMode = WC_HSE_HASH_ACCESS_START;
    desc->hseSrv.hashReq.streamId = streamId;
    desc->hseSrv.hashReq.hashAlgo = hashAlgo;
    desc->hseSrv.hashReq.sgtOption = WC_HSE_SGT_OPTION_NONE;
    return wc_HSE_SendDescriptor(muInstance, requestedCh, desc, heap);
}
#endif

/* Unified Hash HAL engine for Start, Update, Finish, and OnePass across AUTO,
 * BOUNCE, and NATIVE modes. Placed here (cross-TU from hse_hash_api.c) so -O2
 * does not inline channel/DMA management into all 24 public wrappers. */
uint32_t wc_HSE_Hash_Run(
    uint8_t muInstance, int8_t requestedCh, uint32_t hashCfg,
    const uint8_t* pInput, uint32_t inputLen, uint8_t* pHash,
    uint32_t* pHashLen, void* heap)
{
    uint8_t accessMode = WC_HSE_HASH_CFG_ACCESS(hashCfg);
    uint8_t hashAlgo   = WC_HSE_HASH_CFG_ALGO(hashCfg);
    uint8_t streamId   = WC_HSE_HASH_CFG_STREAM(hashCfg);
    int     mode       = WC_HSE_HASH_CFG_MODE(hashCfg);
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_HSE_HashDma_t dma;
    uint32_t setupRsp;
    uint32_t response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int dmaPath = WC_HSE_DMA_PATH_BOUNCE;
    int sendRet;

    if (!wc_HSE_Hash_ValidArgs(accessMode, streamId, pInput, inputLen,
                               pHash, pHashLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (wc_HSE_IsInitialized() == 0U ||
        wc_HSE_IsChannelQuarantined(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (accessMode != WC_HSE_HASH_ACCESS_START) {
        dmaPath = wc_HSE_Hash_SelectBounce(accessMode, pInput, inputLen,
                                           pHash, pHashLen, mode);
    }
    if (dmaPath == WC_HSE_DMA_PATH_INVALID) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)mode;
#endif

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_HASH, muInstance,
                                 requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    setupRsp = wc_HSE_Hash_PrepDma(accessMode, pInput, inputLen, pHash,
                                   pHashLen, dmaPath, &dma, heap);
    if (setupRsp != WC_HSE_SRV_RSP_OK) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return setupRsp;
    }

    srvDesc->hseSrv.hashReq.accessMode = accessMode;
    srvDesc->hseSrv.hashReq.streamId = streamId;
    srvDesc->hseSrv.hashReq.hashAlgo = hashAlgo;
    srvDesc->hseSrv.hashReq.sgtOption = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.hashReq.inputLength = inputLen;
    if (inputLen > 0U) {
        srvDesc->hseSrv.hashReq.pInput = WC_HSE_HOST_ADDR(dma.dmaIn);
    }
    if (dma.dmaHash != NULL) {
        srvDesc->hseSrv.hashReq.pHashLength = WC_HSE_HOST_ADDR(dma.dmaLen);
        srvDesc->hseSrv.hashReq.pHash = WC_HSE_HOST_ADDR(dma.dmaHash);
    }
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        const void* user = NULL;
        uint8_t*    wipe = NULL;
        uint32_t    wipeLen = 0U;

#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_IS_NATIVE(dmaPath)) {
            user = dma.dmaIn;
            if (dma.dmaHash != NULL) {
                user = dma.dmaHash;
                wipe = dma.dmaHash;
                wipeLen = dma.hashLenVal;
            }
        }
#endif
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
            dma.hseBuf, dma.totalLen, heap, user, wipe, wipeLen);
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_IS_NATIVE(dmaPath)) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, dma.dmaIn);
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
            wc_HSE_AbandonAddUser(muInstance, requestedCh, dma.dmaLen);
#endif
        }
#endif
        return response;
    }
    if (pHash != NULL) {
        response = wc_HSE_Hash_FinalFinishOut(pHash, pHashLen, &dma, sendRet,
                                              response, dmaPath);
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    wc_HSE_DmaFree(dma.hseBuf, dma.totalLen, heap);
    return response;
}

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_Hash_AutoChannel(
    uint32_t hashCfg, const uint8_t* pInput, uint32_t inputLen,
    uint8_t* pHash, uint32_t* pHashLen)
{
    int8_t channel;
    uint32_t ret;

    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    ret = wc_HSE_Hash_Run(WC_HSE_MU_DEFAULT, channel, hashCfg, pInput,
                          inputLen, pHash, pHashLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

int wc_s32k3_sha256_update_ex(wc_Sha256* sha256, const unsigned char* data,
                              unsigned int len, uint8_t mu, int8_t channel,
                              int8_t streamId)
{
    wc_HSE_ShaRoute route;
    if (WC_HSE_INVALID_MU_CH(mu, channel) ||
        WC_HSE_IS_CHANNEL_DISALLOWED(channel) ||
        WC_HSE_INVALID_STREAM_ID(streamId)) {
        return BAD_FUNC_ARG;
    }
    route.mu = mu;
    route.channel = channel;
    route.streamId = streamId;
    route.autoAcquire = 0U;
    route.owner = WC_HSE_SHA_OWNER_NONE;
    if (sha256 != NULL) {
        route.owner = (uint8_t)wc_s32k3_sha_owner_from_devid(sha256->devId);
    }
    return wc_s32k3_sha256_update_impl(sha256, data, len, route);
}

int wc_s32k3_sha256_final_ex(wc_Sha256* sha256, unsigned char* hash,
                             uint8_t mu, int8_t channel, int8_t streamId)
{
    wc_HSE_ShaRoute route;
    if (WC_HSE_INVALID_MU_CH(mu, channel) ||
        WC_HSE_IS_CHANNEL_DISALLOWED(channel)) {
        return BAD_FUNC_ARG;
    }
    route.mu = mu;
    route.channel = channel;
    route.streamId = streamId;
    route.autoAcquire = 0U;
    route.owner = WC_HSE_SHA_OWNER_NONE;
    return wc_s32k3_sha256_final_impl(sha256, hash, route);
}
#endif /* WC_HSE_PUBLIC */

int wc_s32k3_sha256_copy(wc_Sha256* src, wc_Sha256* dst)
{
    const wc_HSE_Context_t* srcCtx;
    int ret = 0;

    if (src == NULL || dst == NULL || src == dst) {
        return BAD_FUNC_ARG;
    }
    srcCtx = (const wc_HSE_Context_t*)src->devCtx;
    if (srcCtx != NULL && srcCtx->hseContextValid &&
        WC_HSE_SHA_CTX_IS_CORRUPT(srcCtx)) {
        return BAD_FUNC_ARG;
    }

    if (dst->devId == src->devId ||
        wc_s32k3_sha256_is_own_devid(dst->devId)) {
        (void)wc_s32k3_sha256_free(dst);
    }
    wc_Sha256Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha256));
    dst->devCtx = NULL;
#ifdef WOLFSSL_HASH_FLAGS
    dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif
#ifdef WOLFSSL_HASH_KEEP
    dst->msg = NULL;
#endif
#if defined(WOLFSSL_SMALL_STACK_CACHE) && !defined(WC_SHA2_NO_SMALL_STACK)
    dst->W = (word32*)XMALLOC(WC_SHA256_TSCRATCH_SIZE,
                              dst->heap, DYNAMIC_TYPE_DIGEST);
    if (dst->W == NULL) {
        wc_Sha256Free(dst);
        return MEMORY_E;
    }
#endif

    if (srcCtx != NULL) {
        ret = wc_s32k3_sha256_copy_hse_ctx(srcCtx, dst);
    }
    if (ret != 0) {
        wc_Sha256Free(dst);
        return ret;
    }

#ifdef WOLFSSL_HASH_KEEP
    if (src->msg == NULL || src->len == 0U) {
        dst->len  = 0U;
        dst->used = 0U;
        return 0;
    }
    dst->msg = (byte*)XMALLOC(src->len, dst->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (dst->msg == NULL) {
        (void)wc_s32k3_sha256_free(dst);
        wc_Sha256Free(dst);
        return MEMORY_E;
    }
    XMEMCPY(dst->msg, src->msg, src->len);
#endif
    return 0;
}

int wc_s32k3_sha256_free(wc_Sha256* sha256)
{
    if (sha256 != NULL && sha256->devCtx != NULL) {
        wc_HSE_Context_t* hseCtx = (wc_HSE_Context_t*)sha256->devCtx;
        wc_s32k3_sha_owner_adjust(hseCtx->hseKeySlot, -1);
        wc_hse_context_free_ext(hseCtx, sha256->heap);
        sha256->devCtx = NULL;
    }
    return 0;
}

#ifdef WC_HSE_PUBLIC
int wc_s32k3_sha256_update(wc_Sha256* sha256, const unsigned char* data,
                           unsigned int len)
{
    wc_HSE_ShaRoute route = WC_HSE_SHA_DEFAULT_ROUTE;

    if (sha256 != NULL) {
        route.owner = (uint8_t)wc_s32k3_sha_owner_from_devid(sha256->devId);
    }
    return wc_s32k3_sha256_update_impl(sha256, data, len, route);
}

int wc_s32k3_sha256_final(wc_Sha256* sha256, unsigned char* hash)
{
    wc_HSE_ShaRoute route = WC_HSE_SHA_DEFAULT_ROUTE;

    return wc_s32k3_sha256_final_impl(sha256, hash, route);
}
#endif /* WC_HSE_PUBLIC */

int wc_S32K3_CryptoCb_Sha(wc_CryptoInfo* info)
{
    return wc_s32k3_sha_cb_run(WC_DEFAULT_SHA_DEVID, WC_HSE_SHA_OWNER_NONE,
                               info);
}

int wc_S32K3_CryptoCb_ShaPerMU(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;
    return wc_s32k3_sha_cb_run(devId, wc_s32k3_sha_owner_from_devid(devId),
                               info);
}

static int wc_s32k3_sha_cb_run(int devId, uint32_t owner, wc_CryptoInfo* info)
{
    int ret = 0;
    wc_HSE_ShaRoute route = WC_HSE_SHA_DEFAULT_ROUTE;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (devId) {
        case WOLFSSL_S32K3_DEVID_SHA_MU0:
            route.mu = WC_HSE_MU_0;
            break;
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        case WOLFSSL_S32K3_DEVID_SHA_MU1:
            route.mu = WC_HSE_MU_1;
            break;
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    route.owner = (uint8_t)owner;

#ifdef WOLF_CRYPTO_CB_CMD
    if (info->algo_type == WC_ALGO_TYPE_NONE &&
        info->cmd.type == WC_CRYPTOCB_CMD_TYPE_UNREGISTER) {
        if (wc_s32k3_sha_child_live_count(route.mu) != 0U) {
            return WC_NO_ERR_TRACE(BUSY_E);
        }
        return 0;
    }
#endif
#ifdef WOLF_CRYPTO_CB_COPY
    if (WC_HSE_IS_SHA_COPY(info)) {
        return wc_s32k3_sha256_copy((wc_Sha256*)info->copy.src,
                                    (wc_Sha256*)info->copy.dst);
    }
#endif
#ifdef WOLF_CRYPTO_CB_FREE
    if (WC_HSE_IS_SHA_FREE(info)) {
        (void)wc_s32k3_sha256_free((wc_Sha256*)info->free.obj);
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
#endif

    if (info->algo_type != WC_ALGO_TYPE_HASH ||
        info->hash.type != WC_HASH_TYPE_SHA256) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->hash.in == NULL &&
        (info->hash.inSz > 0U || info->hash.digest == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (info->hash.in != NULL) {
        ret = wc_s32k3_sha256_update_impl(info->hash.sha256, info->hash.in,
                                          info->hash.inSz, route);
    }
    if (ret == 0 && info->hash.digest != NULL) {
        ret = wc_s32k3_sha256_final_impl(info->hash.sha256, info->hash.digest,
                                         route);
    }
    return ret;
}

int wc_S32K3_RegisterShaDevices(void)
{
    int rc;

    rc = wc_CryptoCb_RegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU0,
                                    wc_S32K3_CryptoCb_ShaPerMU, NULL);
    if (rc != 0) {
        return rc;
    }
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    rc = wc_CryptoCb_RegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU1,
                                    wc_S32K3_CryptoCb_ShaPerMU, NULL);
    if (rc != 0) {
        wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU0);
        return rc;
    }
#endif
    return 0;
}

void wc_S32K3_UnRegisterShaDevices(void)
{
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU0);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU1);
#endif
    return;
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static int wc_HSE_Hash_ValidArgs(uint8_t accessMode, uint8_t streamId,
                                 const uint8_t* pInput, uint32_t inputLen,
                                 const uint8_t* pHash,
                                 const uint32_t* pHashLen)
{
    if (accessMode != WC_HSE_HASH_ACCESS_ONE_PASS &&
        streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return 0;
    }
    if (accessMode == WC_HSE_HASH_ACCESS_UPDATE &&
        (pInput == NULL || inputLen == 0U)) {
        return 0;
    }
    if (accessMode != WC_HSE_HASH_ACCESS_START &&
        accessMode != WC_HSE_HASH_ACCESS_UPDATE &&
        (pHash == NULL || pHashLen == NULL || *pHashLen == 0U ||
         (inputLen > 0U && pInput == NULL))) {
        return 0;
    }
    return 1;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Select Hash DMA path: BOUNCE, NATIVE, or INVALID. */
static int wc_HSE_Hash_SelectBounce(uint8_t accessMode, const uint8_t* pInput,
                                    uint32_t inputLen, uint8_t* pHash,
                                    uint32_t* pHashLen, int mode)
{
    int canZc = 0;

    if (mode == WC_HSE_DMA_MODE_BOUNCE) {
        return WC_HSE_DMA_PATH_BOUNCE;
    }
    if (accessMode == WC_HSE_HASH_ACCESS_UPDATE) {
        canZc = wc_HSE_CanDmaIn(pInput, inputLen);
    }
    else {
        canZc = (inputLen == 0U || wc_HSE_CanDmaIn(pInput, inputLen)) &&
                wc_HSE_CanDma(pHash, *pHashLen);
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        canZc = canZc && wc_HSE_CanDma(pHashLen, (uint32_t)sizeof(*pHashLen));
#endif
    }
    if (canZc) {
        return WC_HSE_DMA_PATH_NATIVE;
    }
    if (mode == WC_HSE_DMA_MODE_NATIVE) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_BOUNCE;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static WC_INLINE uint32_t wc_HSE_Hash_PrepDma(
                                    uint8_t accessMode, const uint8_t* pInput,
                                    uint32_t inputLen, uint8_t* pHash,
                                    uint32_t* pHashLen, int dmaPath,
                                    wc_HSE_HashDma_t* dma, void* heap)
{
    uint32_t prefix = 0U;
    uint32_t padded;

    XMEMSET(dma, 0, sizeof(*dma));
    if (accessMode == WC_HSE_HASH_ACCESS_START) {
        return WC_HSE_SRV_RSP_OK;
    }
    if (pHashLen != NULL) {
        dma->hashLenVal = *pHashLen;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_IS_NATIVE(dmaPath)) {
        dma->dmaIn = pInput;
        dma->dmaLen = pHashLen;
        dma->dmaHash = pHash;
        if (inputLen > 0U) {
            wc_HSE_CleanRange(pInput, inputLen);
        }
        if (accessMode == WC_HSE_HASH_ACCESS_UPDATE) {
            return WC_HSE_SRV_RSP_OK;
        }
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        return WC_HSE_SRV_RSP_OK;
#else
        /* Isolate only the length word. The digest remains zero-copy. */
        prefix = (uint32_t)sizeof(dma->hashLenVal);
        inputLen = 0U;
        wc_HSE_CleanRange(pHash, dma->hashLenVal);
#endif
    }
    else
#else
    (void)pHash;
#endif
    {
        if (dma->hashLenVal > WC_HSE_HASH_MAX_DIGEST_SIZE) {
            dma->hashLenVal = WC_HSE_HASH_MAX_DIGEST_SIZE;
        }
        if (accessMode != WC_HSE_HASH_ACCESS_UPDATE) {
            prefix = WC_HSE_HASH_OUT_HDR_SIZE;
        }
    }
    if (inputLen > UINT32_MAX - prefix) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    dma->totalLen = prefix + inputLen;
    dma->hseBuf = (uint8_t*)wc_HSE_DmaAlloc(dma->totalLen, heap, &padded);
    if (dma->hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (prefix != 0U) {
        dma->dmaLen = dma->hseBuf;
        if (WC_HSE_IS_BOUNCE(dmaPath)) {
            dma->dmaHash = dma->hseBuf + sizeof(dma->hashLenVal);
        }
        XMEMCPY(dma->hseBuf, &dma->hashLenVal, sizeof(dma->hashLenVal));
    }
    if (WC_HSE_IS_BOUNCE(dmaPath)) {
        dma->dmaIn = dma->hseBuf + prefix;
    }
    if (inputLen > 0U) {
        XMEMCPY(dma->hseBuf + prefix, pInput, inputLen);
    }
    wc_HSE_CleanRange(dma->hseBuf, padded);
    return WC_HSE_SRV_RSP_OK;
}

static WC_INLINE uint32_t wc_HSE_Hash_FinalFinishOut(
                                           uint8_t* pHash, uint32_t* pHashLen,
                                           const wc_HSE_HashDma_t* dma,
                                           int sendRet, uint32_t response,
                                           int dmaPath)
{
    uint32_t outLen = 0U;

    if (sendRet != 0) {
        if (WC_HSE_IS_NATIVE(dmaPath)) {
            wc_HSE_WipeDmaOutput(pHash, dma->hashLenVal);
        }
        return response;
    }
#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
    if (WC_HSE_IS_BOUNCE(dmaPath)) {
        WC_HSE_CACHE_INVALIDATE(dma->hseBuf, WC_HSE_HASH_OUT_ALIGN_SZ);
    }
    else {
        WC_HSE_CACHE_INVALIDATE(dma->hseBuf, WC_HSE_HASH_LEN_ALIGN_SZ);
        WC_HSE_CACHE_INVALIDATE(pHash, dma->hashLenVal);
    }
#endif
    XMEMCPY(&outLen, dma->dmaLen, sizeof(outLen));
    if (outLen > dma->hashLenVal) {
        if (WC_HSE_IS_NATIVE(dmaPath)) {
            wc_HSE_WipeDmaOutput(pHash, dma->hashLenVal);
            *pHashLen = 0U;
        }
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (WC_HSE_IS_BOUNCE(dmaPath)) {
        XMEMCPY(pHash, dma->dmaHash, outLen);
    }
    *pHashLen = outLen;
    return WC_HSE_SRV_RSP_OK;
}

static uint32_t wc_s32k3_sha_owner_from_devid(int devId)
{
    switch (devId) {
        case WOLFSSL_S32K3_DEVID_SHA_MU0:
            return WC_HSE_SHA_OWNER_MU0;
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        case WOLFSSL_S32K3_DEVID_SHA_MU1:
            return WC_HSE_SHA_OWNER_MU1;
#endif
        default:
            return WC_HSE_SHA_OWNER_NONE;
    }
}

static void wc_s32k3_sha_owner_adjust(uint32_t owner, int delta)
{
    uint32_t primask;
    uint32_t idx;

    if (owner < WC_HSE_SHA_OWNER_MU0) {
        return;
    }
    idx = owner - 1U;
    if (idx >= (uint32_t)WC_HSE_NUM_MU_INSTANCES) {
        return;
    }
    WC_HSE_IRQ_SAVE_DISABLE(primask);
    if (delta > 0) {
        s_shaChildLiveCtx[idx]++;
    }
    else if (delta < 0 && s_shaChildLiveCtx[idx] > 0U) {
        s_shaChildLiveCtx[idx]--;
    }
    WC_HSE_IRQ_RESTORE(primask);
    return;
}

#ifdef WOLF_CRYPTO_CB_CMD
static uint32_t wc_s32k3_sha_child_live_count(uint8_t mu)
{
    uint32_t primask;
    uint32_t count = 0U;

    if (mu < (uint8_t)WC_HSE_NUM_MU_INSTANCES) {
        WC_HSE_IRQ_SAVE_DISABLE(primask);
        count = s_shaChildLiveCtx[mu];
        WC_HSE_IRQ_RESTORE(primask);
    }
    return count;
}
#endif

static int wc_s32k3_sha256_is_own_devid(int devId)
{
    switch (devId) {
        case WOLFSSL_S32_DEVID:
        case WOLFSSL_S32K3_DEVID_SHA_MU0:
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        case WOLFSSL_S32K3_DEVID_SHA_MU1:
#endif
            return 1;
        default:
            return 0;
    }
}

/* Mark context failed and wipe partial plaintext/exported state so subsequent
 * Update/Final calls fail closed instead of returning stale data. */
static void wc_s32k3_sha256_mark_failed(wc_Sha256* sha256)
{
    wc_HSE_Context_t* hseCtx;

    wc_ForceZero(sha256->buffer, sizeof(sha256->buffer));
    sha256->buffLen = 0U;
    if (sha256->devCtx == NULL) {
        if (sha256->loLen == 0U && sha256->hiLen == 0U) {
            sha256->hiLen = 1U;
        }
        return;
    }
    hseCtx = (wc_HSE_Context_t*)sha256->devCtx;
    hseCtx->hseContextValid = WC_HSE_CTX_INVALID;
    wc_ForceZero(hseCtx->hseInternalContext, hseCtx->hseInternalContextSize);
    return;
}

static int wc_s32k3_sha256_validate_ctx(const wc_Sha256* sha256)
{
    const wc_HSE_Context_t* hseCtx;

    if (sha256 == NULL
#ifndef WOLF_CRYPTO_CB_FIND
        || sha256->devId == INVALID_DEVID
#endif
    ) {
        return BAD_FUNC_ARG;
    }
    if (sha256->buffLen >= WC_SHA256_BLOCK_SIZE) {
        return BUFFER_E;
    }
    hseCtx = (const wc_HSE_Context_t*)sha256->devCtx;
    if (hseCtx == NULL && WC_HSE_HASH_IS_POISONED_NO_CTX(sha256)) {
        return WC_HW_E;
    }
    if (hseCtx == NULL) {
        return 0;
    }
    if (!hseCtx->hseContextValid || WC_HSE_SHA_CTX_IS_CORRUPT(hseCtx)) {
        return WC_HW_E;
    }
    return 0;
}

/* Allocate host-side streaming context on first full block; HSE stream slots
 * are pooled per-call and persisted via Export/Import. */
static wc_HSE_Context_t* wc_s32k3_sha256_ensure_ctx(wc_Sha256* sha256,
                                                    uint32_t owner)
{
    wc_HSE_Context_t* hseCtx;

    if (sha256->devCtx != NULL) {
        return (wc_HSE_Context_t*)sha256->devCtx;
    }
    if (wc_hse_context_init_ext(&hseCtx, WC_HSE_KEY_PARAM_UNUSED,
                                WC_HSE_KEY_PARAM_UNUSED,
                                WC_HSE_KEY_PARAM_UNUSED, sha256->heap) != 0) {
        return NULL;
    }
    hseCtx->hseInternalContext = (uint8_t*)XMALLOC(
        WC_MAX_STREAMING_CONTEXT_SIZE, sha256->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (hseCtx->hseInternalContext == NULL) {
        wc_hse_context_free_ext(hseCtx, sha256->heap);
        return NULL;
    }
    hseCtx->hseInternalContextSize = WC_MAX_STREAMING_CONTEXT_SIZE;
    hseCtx->hseKeySlot = owner;
    wc_s32k3_sha_owner_adjust(hseCtx->hseKeySlot, 1);
    sha256->devCtx = (void*)hseCtx;
    return hseCtx;
}

/* Validate context and buffer sub-block input without touching HSE.
 * Returns FLUSH_READY when at least one full 64-byte block is ready to flush,
 * BUFFERED if buffered (or empty), or a negative wolfCrypt error code. */
static WC_INLINE int wc_s32k3_sha256_update_buffer(wc_Sha256* sha256,
                                                   const unsigned char** data,
                                                   unsigned int* len)
{
    word32 space;
    int ret;

    if (*len > 0U && *data == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_sha256_validate_ctx(sha256);
    if (ret != 0) {
        return ret;
    }
    if (*len == 0U) {
        return WC_HSE_SHA_BUF_BUFFERED;
    }

    sha256->loLen += *len;
    if (sha256->loLen < *len) {
        sha256->hiLen++;
    }

    space = WC_SHA256_BLOCK_SIZE - sha256->buffLen;
    if (*len < space) {
        XMEMCPY((byte*)sha256->buffer + sha256->buffLen, *data, *len);
        sha256->buffLen += *len;
        return WC_HSE_SHA_BUF_BUFFERED;
    }
    if (sha256->buffLen > 0U) {
        XMEMCPY((byte*)sha256->buffer + sha256->buffLen, *data, space);
        sha256->buffLen = WC_SHA256_BLOCK_SIZE;
        *data += space;
        *len -= space;
    }
    return WC_HSE_SHA_BUF_FLUSH_READY;
}

static int wc_s32k3_sha256_update_impl(wc_Sha256* sha256,
                                       const unsigned char* data,
                                       unsigned int len, wc_HSE_ShaRoute route)
{
    uint8_t mu = route.mu;
    uint32_t rsp;
    wc_HSE_Context_t* hseCtx;
    int ret;

    ret = wc_s32k3_sha256_update_buffer(sha256, &data, &len);
    if (ret != WC_HSE_SHA_BUF_FLUSH_READY) {
        return ret;
    }
    ret = 0;
    if (route.autoAcquire) {
        ret = wc_HSE_AcquireStreamChannel(mu, WC_HSE_STREAM_NEEDED,
                                          &route.channel, &route.streamId);
    }
    if (ret != 0) {
        wc_s32k3_sha256_mark_failed(sha256);
        return ret;
    }
    hseCtx = wc_s32k3_sha256_ensure_ctx(sha256, route.owner);
    if (hseCtx == NULL) {
        ret = MEMORY_E;
    }
    else {
        if (hseCtx->hseContextValid) {
            rsp = wc_HSE_StreamCtxRun(mu, route.channel,
                WC_HSE_IMPORT_STREAMING_CONTEXT, (uint8_t)route.streamId,
                hseCtx->hseInternalContext, NULL, WC_HSE_DMA_MODE_BOUNCE,
                sha256->heap);
        }
        else {
            rsp = WC_HSE_HASH_RUN_BOUNCE(mu, route.channel,
                WC_HSE_HASH_ACCESS_START, WC_HSE_HASH_ALGO_SHA2_256,
                (uint8_t)route.streamId, NULL, 0U, NULL, NULL, sha256->heap);
        }

        while (rsp == WC_HSE_SRV_RSP_OK &&
               (sha256->buffLen == WC_SHA256_BLOCK_SIZE ||
                len >= WC_SHA256_BLOCK_SIZE)) {
            const byte* src = data;
            word32 chunkSize = WC_HSE_HASH_ALIGN_DOWN_BLK(len);
            if (chunkSize > WC_HSE_SHA_MAX_CHUNK) {
                chunkSize = WC_HSE_SHA_MAX_CHUNK;
            }
            if (sha256->buffLen == WC_SHA256_BLOCK_SIZE) {
                src = (const byte*)sha256->buffer;
                chunkSize = WC_SHA256_BLOCK_SIZE;
            }
            rsp = WC_HSE_HASH_RUN_BOUNCE(mu, route.channel,
                WC_HSE_HASH_ACCESS_UPDATE, WC_HSE_HASH_ALGO_NULL,
                (uint8_t)route.streamId, src, chunkSize, NULL, NULL,
                sha256->heap);
            if (rsp != WC_HSE_SRV_RSP_OK) {
                break;
            }
            if (sha256->buffLen == WC_SHA256_BLOCK_SIZE) {
                wc_ForceZero(sha256->buffer, sizeof(sha256->buffer));
                sha256->buffLen = 0U;
                continue;
            }
            data += chunkSize;
            len -= chunkSize;
        }

        if (rsp == WC_HSE_SRV_RSP_OK) {
            if (len > 0U) {
                XMEMCPY((byte*)sha256->buffer, data, len);
                sha256->buffLen = len;
            }
            rsp = wc_HSE_StreamCtxRun(mu, route.channel,
                WC_HSE_EXPORT_STREAMING_CONTEXT, (uint8_t)route.streamId,
                NULL, hseCtx->hseInternalContext, WC_HSE_DMA_MODE_BOUNCE,
                sha256->heap);
        }
        if (rsp == WC_HSE_SRV_RSP_OK) {
            hseCtx->hseContextValid = WC_HSE_CTX_VALID;
        }
        else {
            ret = wc_HSE_MapRsp(rsp);
        }
    }
    if (ret != 0) {
        wc_s32k3_sha256_mark_failed(sha256);
    }
    if (route.autoAcquire) {
        wc_HSE_ReleaseStreamChannel(mu, WC_HSE_STREAM_NEEDED,
                                    route.channel, route.streamId, ret);
    }
    return ret;
}

static int wc_s32k3_sha256_final_impl(wc_Sha256* sha256, unsigned char* hash,
                                      wc_HSE_ShaRoute route)
{
    const wc_HSE_Context_t* hseCtx;
    int hseStreamNeeded;
    int ret;
    uint32_t hashLen = WC_SHA256_DIGEST_SIZE;
    uint32_t rsp;

    if (hash == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_sha256_validate_ctx(sha256);
    if (ret != 0) {
        return ret;
    }
    hseCtx = (const wc_HSE_Context_t*)sha256->devCtx;
    hseStreamNeeded = (hseCtx != NULL);
    if (!route.autoAcquire && hseStreamNeeded &&
        WC_HSE_INVALID_STREAM_ID(route.streamId)) {
        return BAD_FUNC_ARG;
    }
    if (route.autoAcquire) {
        ret = wc_HSE_AcquireStreamChannel(route.mu, hseStreamNeeded,
                                          &route.channel, &route.streamId);
    }
    if (ret != 0) {
        return ret;
    }
    if (hseCtx != NULL) {
        rsp = wc_HSE_StreamCtxRun(route.mu, route.channel,
            WC_HSE_IMPORT_STREAMING_CONTEXT, (uint8_t)route.streamId,
            hseCtx->hseInternalContext, NULL, WC_HSE_DMA_MODE_BOUNCE,
            sha256->heap);
        if (rsp == WC_HSE_SRV_RSP_OK) {
            rsp = WC_HSE_HASH_RUN_BOUNCE(route.mu, route.channel,
                WC_HSE_HASH_ACCESS_FINISH, WC_HSE_HASH_ALGO_NULL,
                (uint8_t)route.streamId, (const byte*)sha256->buffer,
                sha256->buffLen, hash, &hashLen, sha256->heap);
        }
    }
    else {
        rsp = WC_HSE_HASH_RUN_BOUNCE(route.mu, route.channel,
            WC_HSE_HASH_ACCESS_ONE_PASS, WC_HSE_HASH_ALGO_SHA2_256,
            WC_HSE_STREAM_ID_UNUSED, (const byte*)sha256->buffer,
            sha256->buffLen, hash, &hashLen, sha256->heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_HSE_MapRsp(rsp);
    }
    else if (hashLen != WC_SHA256_DIGEST_SIZE) {
        wc_ForceZero(hash, WC_SHA256_DIGEST_SIZE);
        ret = WC_HW_E;
    }
    else {
        (void)wc_s32k3_sha256_free(sha256);
        wc_ForceZero(sha256->buffer, sizeof(sha256->buffer));
        sha256->buffLen = 0U;
        sha256->loLen = 0U;
        sha256->hiLen = 0U;
    }
    if (ret != 0) {
        wc_s32k3_sha256_mark_failed(sha256);
    }
    if (route.autoAcquire) {
        wc_HSE_ReleaseStreamChannel(route.mu, hseStreamNeeded,
                                    route.channel, route.streamId, ret);
    }
    return ret;
}

static int wc_s32k3_sha256_copy_hse_ctx(const wc_HSE_Context_t* srcCtx,
                                        wc_Sha256* dst)
{
    wc_HSE_Context_t* dstCtx;

    dstCtx = wc_s32k3_sha256_ensure_ctx(dst, srcCtx->hseKeySlot);
    if (dstCtx == NULL) {
        return MEMORY_E;
    }
    dstCtx->hseStreamWait = srcCtx->hseStreamWait;
    if (srcCtx->hseContextValid) {
        XMEMCPY(dstCtx->hseInternalContext, srcCtx->hseInternalContext,
                WC_MAX_STREAMING_CONTEXT_SIZE);
        dstCtx->hseContextValid = WC_HSE_CTX_VALID;
    }
    else {
        XMEMSET(dstCtx->hseInternalContext, 0, WC_MAX_STREAMING_CONTEXT_SIZE);
    }
    return 0;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_SHA */
