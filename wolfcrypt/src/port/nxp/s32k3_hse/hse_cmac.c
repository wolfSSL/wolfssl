/* hse_cmac.c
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

/* NXP S32K3 HSE CMAC HAL (streaming, one-pass, Fast CMAC) and CryptoCB.
 * Public HAL convenience wrappers live in hse_cmac_api.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_CMAC)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_CMAC_BLK_SZ              16U
#define WC_HSE_FAST_CMAC_MIN_LIMIT      1U
#define WC_HSE_FAST_CMAC_MAX_LIMIT      255U
#if (WC_HSE_CMAC_INPUT_MAX_SIZE) < WC_HSE_CMAC_BLK_SZ || \
    ((WC_HSE_CMAC_INPUT_MAX_SIZE) % WC_HSE_CMAC_BLK_SZ) != 0
    #error "WC_HSE_CMAC_INPUT_MAX_SIZE must be a non-zero multiple of 16"
#endif
#if (WC_HSE_FAST_CMAC_MAX_SIZE) < WC_HSE_FAST_CMAC_MIN_LIMIT || \
    (WC_HSE_FAST_CMAC_MAX_SIZE) > WC_HSE_FAST_CMAC_MAX_LIMIT
    #error "WC_HSE_FAST_CMAC_MAX_SIZE must be between 1 and 255"
#endif
wc_static_assert(WC_HSE_ID_MIN_LEN <= AES_MAX_ID_LEN);

#define WC_HSE_CMAC_MIN_TAG_SIZE        8U
#define WC_HSE_CMAC_CTX_NONE            0U
#define WC_HSE_CMAC_CTX_VALID           1U
#define WC_HSE_CMAC_CTX_FAILED          2U
#define WC_HSE_CMAC_RESET_CLEAR         0
#define WC_HSE_CMAC_RESET_FAIL          1
#define WC_HSE_CMAC_INIT_ID             1

#define WC_HSE_CMAC_TAG_SZ_BAD(sz, minSz) \
    ((sz) < (minSz) || (sz) > WC_HSE_CMAC_TAG_SIZE)
#define WC_HSE_CMAC_IS_STREAMING(c) \
    (((const wc_HSE_Context_t*)(c)->aes.devCtx)->hseContextValid == \
     WC_HSE_CMAC_CTX_VALID)
#define WC_HSE_CMAC_CB_IS_ONESHOT(i) \
    ((i)->cmac.key != NULL && \
     ((i)->cmac.in != NULL || (i)->cmac.out != NULL))
#define WC_HSE_CMAC_CB_IS_INIT(i) \
    ((i)->cmac.in == NULL && (i)->cmac.out == NULL && \
     ((i)->cmac.key != NULL || (i)->cmac.keySz > 0U))

typedef struct {
    const uint8_t* dmaIn;
    uint8_t*       dmaTag;
    uint32_t*      dmaTagLen;
    uint8_t*       hseBuf;
    uint32_t       ownedSz;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    const void*    userBuf;
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
    uint8_t        userWipeLen;
#endif
#endif
    uint8_t        tagPrefixSz;
    uint8_t        tagSz;
} wc_HSE_CmacDma_t;

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int      wc_HSE_CmacSelectPath(int hasTag,
                                      const wc_HSE_CmacDma_t* dma,
                                      uint32_t inputLen, uint8_t* pTag,
                                      uint32_t* pTagLen, int dmaMode);
#endif
static uint32_t wc_HSE_CheckCmacArgs(const wc_HSE_Context_t* hseCtx,
                                     uint8_t accessMode, uint8_t streamId,
                                     const uint8_t* pInput, uint32_t inputLen,
                                     const uint8_t* pTag,
                                     const uint32_t* pTagLen,
                                     uint8_t* tagLenOut);
static WC_INLINE uint32_t wc_HSE_CmacPrepDma(wc_HSE_CmacDma_t* dma,
    uint8_t accessMode, uint32_t inputLen, int dmaPath, void* heap);
static WC_INLINE uint32_t wc_HSE_CmacPostSend(
                                    volatile wc_hseSrvDescriptor_t* srvDesc,
                                    int sendRet, int dmaPath,
                                    const wc_HSE_CmacDma_t* dma, uint8_t* pTag,
                                    uint32_t* pTagLen, uint32_t response);
static void     wc_s32k3_cmac_free_stream_ctx(wc_HSE_Context_t* hseCtx,
                                              void* heap);
static void     wc_s32k3_cmac_reset(Cmac* cmac, int fail);
static int      wc_s32k3_cmac_check_elig(Cmac* cmac);
static WC_NO_INLINE int wc_s32k3_cmac_start_or_import(Cmac* cmac,
    wc_HSE_Context_t* hseCtx, uint8_t streamId, int8_t channel);
static int      wc_s32k3_cmac_try_buffer(Cmac* cmac, const byte* in,
                                         word32 inSz, int* buffered);
static WC_NO_INLINE int wc_s32k3_cmac_feed_blocks(Cmac* cmac, const byte* in,
                                                  word32 inSz, int8_t channel,
                                                  uint8_t streamId,
                                                  int dmaMode);
static int      wc_s32k3_cmac_is_bound(const Cmac* cmac);
static WC_NO_INLINE int wc_s32k3_cmac_keyed(Cmac* cmac,
    const wc_CryptoInfo* info, int oneShot);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

#ifdef WC_HSE_PUBLIC
/* START carries no input or output buffers. */
uint32_t wc_HSE_CmacStart(const wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, uint8_t streamId, void* heap)
{
    volatile wc_hseSrvDescriptor_t* desc;

    if (WC_HSE_CMAC_MU_CH_BAD(muInstance, requestedCh) || hseCtx == NULL ||
        WC_HSE_CMAC_STREAM_ID_BAD(streamId)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    desc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_MAC, muInstance, requestedCh,
                               heap);
    if (desc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    desc->hseSrv.macReq.accessMode = WC_HSE_ACCESS_MODE_START;
    desc->hseSrv.macReq.sgtOption = WC_HSE_SGT_OPTION_NONE;
    desc->hseSrv.macReq.streamId = streamId;
    desc->hseSrv.macReq.authDir = WC_HSE_AUTH_DIR_GENERATE;
    desc->hseSrv.macReq.macScheme.macAlgo = WC_HSE_MAC_ALGO_CMAC;
    desc->hseSrv.macReq.macScheme.sch.cmac.cipherAlgo = WC_HSE_CIPHER_ALGO_AES;
    desc->hseSrv.macReq.keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    return wc_HSE_SendDescriptor(muInstance, requestedCh, desc, heap);
}
#endif

/* Unified CMAC HAL engine for Start, Update, Finish, OnePass, and Fast CMAC
 * across AUTO, BOUNCE, and NATIVE modes (called from hse_cmac_api.c). */
uint32_t wc_HSE_Cmac_Run(const wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                         int8_t requestedCh, uint8_t accessMode,
                         uint8_t streamId, const uint8_t* pInput,
                         uint32_t inputLen, uint8_t* pTag, uint32_t* pTagLen,
                         int dmaMode, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_HSE_CmacDma_t dma;
    HOST_ADDR        inAddr = 0U;
    uint32_t         srvId = WC_HSE_SRV_ID_MAC;
    uint32_t         response;
    int              hasTag;
    int              dmaPath = WC_HSE_DMA_PATH_BOUNCE;
    int              sendRet;

    XMEMSET(&dma, 0, sizeof(dma));
    if (WC_HSE_CMAC_MU_CH_BAD(muInstance, requestedCh) ||
        wc_HSE_CheckCmacArgs(hseCtx, accessMode, streamId, pInput, inputLen,
                             pTag, pTagLen, &dma.tagSz) != WC_HSE_SRV_RSP_OK) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    hasTag = (accessMode != WC_HSE_ACCESS_MODE_START &&
              accessMode != WC_HSE_ACCESS_MODE_UPDATE);
    dma.dmaIn  = pInput;
    dma.dmaTag = pTag;
    if (accessMode == WC_HSE_CMAC_ACCESS_FAST) {
        srvId = WC_HSE_SRV_ID_FAST_CMAC;
    }
    else if (hasTag) {
        dma.tagPrefixSz = (uint8_t)sizeof(uint32_t);
        dma.dmaTagLen   = pTagLen;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    dmaPath = wc_HSE_CmacSelectPath(hasTag, &dma, inputLen, pTag,
                                    pTagLen, dmaMode);
    if (dmaPath < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)dmaMode;
#endif

    srvDesc = WC_HSE_PREPARE_DESC(srvId, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_CmacPrepDma(&dma, accessMode, inputLen, dmaPath, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return response;
    }

    if (inputLen > 0U) {
        inAddr = WC_HSE_HOST_ADDR(dma.dmaIn);
    }
    if (accessMode == WC_HSE_CMAC_ACCESS_FAST) {
        srvDesc->hseSrv.fastCmacReq.keyHandle =
            wc_hse_context_get_keyhandle(hseCtx);
        srvDesc->hseSrv.fastCmacReq.pInput         = inAddr;
        srvDesc->hseSrv.fastCmacReq.inputBitLength =
            inputLen * WC_HSE_BITS_PER_BYTE;
        srvDesc->hseSrv.fastCmacReq.authDir        = WC_HSE_AUTH_DIR_GENERATE;
        srvDesc->hseSrv.fastCmacReq.tagBitLength   =
            (uint8_t)(dma.tagSz * WC_HSE_BITS_PER_BYTE);
        srvDesc->hseSrv.fastCmacReq.pTag = WC_HSE_HOST_ADDR(dma.dmaTag);
    }
    else {
        if (accessMode == WC_HSE_ACCESS_MODE_ONE_PASS) {
            streamId = WC_HSE_STREAM_ID_UNUSED;
        }
        srvDesc->hseSrv.macReq.accessMode  = accessMode;
        srvDesc->hseSrv.macReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
        srvDesc->hseSrv.macReq.streamId    = streamId;
        srvDesc->hseSrv.macReq.inputLength = inputLen;
        srvDesc->hseSrv.macReq.pInput      = inAddr;
        if (accessMode == WC_HSE_ACCESS_MODE_START ||
            accessMode == WC_HSE_ACCESS_MODE_ONE_PASS) {
            srvDesc->hseSrv.macReq.authDir = WC_HSE_AUTH_DIR_GENERATE;
            srvDesc->hseSrv.macReq.macScheme.macAlgo = WC_HSE_MAC_ALGO_CMAC;
            srvDesc->hseSrv.macReq.macScheme.sch.cmac.cipherAlgo =
                WC_HSE_CIPHER_ALGO_AES;
            srvDesc->hseSrv.macReq.keyHandle =
                wc_hse_context_get_keyhandle(hseCtx);
        }
        if (dma.dmaTagLen != NULL) {
            srvDesc->hseSrv.macReq.pTagLength =
                WC_HSE_HOST_ADDR(dma.dmaTagLen);
            srvDesc->hseSrv.macReq.pTag = WC_HSE_HOST_ADDR(dma.dmaTag);
        }
    }

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (hasTag) {
        response = wc_HSE_CmacPostSend(srvDesc, sendRet, dmaPath, &dma, pTag,
                                       pTagLen, response);
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        uint8_t* userWipe = NULL;
        uint32_t wipeLen = 0U;

#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        if (dma.userWipeLen > 0U) {
            userWipe = pTag;
            wipeLen = dma.userWipeLen;
        }
#endif
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
            dma.hseBuf, dma.ownedSz, heap, dma.userBuf, userWipe, wipeLen);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(dma.hseBuf, dma.ownedSz, heap);
    }
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
    /* With isolated tags the input is already the primary user buffer. */
    if (response == WC_HSE_SRV_RSP_TIMEOUT && WC_HSE_IS_NATIVE(dmaPath)) {
        if (inputLen > 0U) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, pInput);
        }
        if (dma.tagPrefixSz > 0U) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, pTagLen);
        }
    }
#endif
#else
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, dma.hseBuf,
                               dma.ownedSz, heap, response);
#endif
    return response;
}

int wc_s32k3_cmac_free(Cmac* cmac)
{
    int ret;
#ifndef WOLFSSL_AES_DIRECT
    int hadCtx;
#endif

    if (cmac == NULL) {
        return BAD_FUNC_ARG;
    }
    wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_CLEAR);
    cmac->devCtx = NULL;
#ifndef WOLFSSL_AES_DIRECT
    hadCtx = (cmac->aes.devCtx != NULL);
#endif
    ret = wc_s32k3_aes_free(&cmac->aes);
#ifndef WOLFSSL_AES_DIRECT
    if (hadCtx) {
        wc_AesFree(&cmac->aes);
    }
#endif
    return ret;
}

int wc_s32k3_cmac_update(Cmac* cmac, const byte* in, word32 inSz)
{
    wc_HSE_Context_t* hseCtx;
    uint32_t          rsp;
    int               buffered = 0;
    int               ret;
    int8_t            channel;
    int8_t            streamId;

    ret = wc_s32k3_cmac_check_elig(cmac);
    if (ret != 0) {
        return ret;
    }
    if ((in == NULL && inSz != 0U) || inSz > UINT32_MAX - WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (inSz == 0U) {
        return 0;
    }
    hseCtx = (wc_HSE_Context_t*)cmac->aes.devCtx;
    if (wc_HSE_IsInitialized() == 0U) {
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return WC_HW_E;
    }
    ret = wc_s32k3_cmac_try_buffer(cmac, in, inSz, &buffered);
    if (ret != 0 || buffered) {
        return ret;
    }
    if (hseCtx->hseInternalContext == NULL) {
        hseCtx->hseInternalContext = (uint8_t*)XMALLOC(
            WC_MAX_STREAMING_CONTEXT_SIZE, cmac->aes.heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        hseCtx->hseInternalContextSize = WC_MAX_STREAMING_CONTEXT_SIZE;
        hseCtx->hseContextValid = WC_HSE_CMAC_CTX_NONE;
        hseCtx->hseStreamWait   = 0;
    }
    if (hseCtx->hseInternalContext == NULL) {
        hseCtx->hseInternalContextSize = 0U;
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return MEMORY_E;
    }
    ret = wc_HSE_AcquireStreamChannel(cmac->id[WC_HSE_ID_MU],
                                      WC_HSE_STREAM_NEEDED, &channel,
                                      &streamId);
    if (ret != 0) {
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return ret;
    }
    ret = wc_s32k3_cmac_start_or_import(cmac, hseCtx, (uint8_t)streamId,
                                        channel);
#ifdef WOLFSSL_HASH_KEEP
    if (ret == 0 && cmac->used > 0U) {
        ret = wc_s32k3_cmac_feed_blocks(cmac, cmac->msg, cmac->used, channel,
                                        (uint8_t)streamId,
                                        WC_HSE_CMAC_MODE_BOUNCE);
        wc_ForceZero(cmac->msg, cmac->len);
        XFREE(cmac->msg, cmac->aes.heap, DYNAMIC_TYPE_TMP_BUFFER);
        cmac->msg  = NULL;
        cmac->used = 0U;
        cmac->len  = 0U;
    }
#endif
    if (ret == 0) {
        ret = wc_s32k3_cmac_feed_blocks(cmac, in, inSz, channel,
                                        (uint8_t)streamId,
                                        WC_HSE_CMAC_MODE_AUTO);
    }
    if (ret == 0) {
        rsp = wc_HSE_StreamCtxRun(cmac->id[WC_HSE_ID_MU], channel,
            WC_HSE_EXPORT_STREAMING_CONTEXT, (uint8_t)streamId, NULL,
            hseCtx->hseInternalContext, WC_HSE_DMA_MODE_BOUNCE,
            cmac->aes.heap);
        hseCtx->hseContextValid = WC_HSE_CMAC_CTX_VALID;
        ret = wc_HSE_MapRsp(rsp);
    }
    if (ret != 0) {
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
    }
    wc_HSE_ReleaseStreamChannel(cmac->id[WC_HSE_ID_MU], WC_HSE_STREAM_NEEDED,
                                channel, streamId, ret);
    return ret;
}

int wc_S32K3_CryptoCb_Cmac(wc_CryptoInfo* info)
{
    Cmac* cmac;
    int   isFast = WC_HSE_CMAC_FINAL_STREAM;

    if (info == NULL || info->cmac.cmac == NULL) {
        return BAD_FUNC_ARG;
    }
    if (info->cmac.type != WC_CMAC_AES) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    cmac = info->cmac.cmac;

    /* 1. Keyed one-shot (wc_AesCmacGenerate_ex with key != NULL): if cmac was
     *    pre-bound via wc_InitCmac_Id, re-import key (unless SKIP_IMPORT) and
     *    run on HSE; otherwise decline to software. Non-ID callers passing a
     *    Cmac to wc_AesCmacGenerate_ex with WOLFSSL_S32_DEVID should zero-init
     *    it first. */
    if (WC_HSE_CMAC_CB_IS_ONESHOT(info)) {
        return wc_s32k3_cmac_keyed(cmac, info, 1);
    }
    if (cmac->idLen == 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    /* 2. Init (wc_InitCmac_Id). */
    if (WC_HSE_CMAC_CB_IS_INIT(info)) {
        return wc_s32k3_cmac_keyed(cmac, info, 0);
    }
    if (cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    /* 3. Update (out == NULL) or Final (in == NULL, out != NULL). */
    if (info->cmac.out == NULL &&
        (info->cmac.outSz != NULL || info->cmac.keySz != 0U)) {
        return BAD_FUNC_ARG;
    }
    if (info->cmac.out == NULL) {
        return wc_s32k3_cmac_update(cmac, info->cmac.in, info->cmac.inSz);
    }
    if (info->cmac.in != NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->cmac.inSz != 0U || info->cmac.keySz != 0U) {
        return BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_HASH_KEEP
    if (!WC_HSE_CMAC_IS_STREAMING(cmac) &&
        (cmac->used > 0U || cmac->bufferSz > 0U) &&
        cmac->used <= WC_HSE_FAST_CMAC_MAX_SIZE &&
        cmac->bufferSz <= WC_HSE_FAST_CMAC_MAX_SIZE - cmac->used) {
        isFast = WC_HSE_CMAC_FINAL_FAST;
    }
#endif
    return wc_s32k3_cmac_final_impl(cmac, info->cmac.out, info->cmac.outSz,
                                    isFast);
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int wc_HSE_CmacSelectPath(int hasTag,
                                 const wc_HSE_CmacDma_t* dma, uint32_t inputLen,
                                 uint8_t* pTag, uint32_t* pTagLen, int dmaMode)
{
    int canZc;

    if (dmaMode == WC_HSE_CMAC_MODE_BOUNCE) {
        return WC_HSE_DMA_PATH_BOUNCE;
    }
    canZc = (inputLen == 0U || wc_HSE_CanDmaIn(dma->dmaIn, inputLen)) &&
            (dma->tagPrefixSz == 0U || pTagLen != NULL);
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
    if (hasTag) {
        canZc = canZc && wc_HSE_CanDmaIn(pTag, (uint32_t)dma->tagSz);
    }
    if (dma->tagPrefixSz > 0U && pTagLen != NULL) {
        canZc = canZc && wc_HSE_CanDmaIn(pTagLen, (uint32_t)sizeof(uint32_t));
    }
#else
    (void)hasTag;
    (void)pTag;
#endif
    if (canZc) {
        return WC_HSE_DMA_PATH_NATIVE;
    }
    if (dmaMode == WC_HSE_CMAC_MODE_NATIVE) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_BOUNCE;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static uint32_t wc_HSE_CheckCmacArgs(const wc_HSE_Context_t* hseCtx,
                                     uint8_t accessMode, uint8_t streamId,
                                     const uint8_t* pInput, uint32_t inputLen,
                                     const uint8_t* pTag,
                                     const uint32_t* pTagLen,
                                     uint8_t* tagLenOut)
{
    uint32_t tagBytes = WC_HSE_CMAC_TAG_SIZE;
    uint32_t minTag = WC_HSE_CMAC_MIN_TAG_SIZE;

    switch (accessMode) {
        case WC_HSE_ACCESS_MODE_START:
            if (hseCtx == NULL || WC_HSE_CMAC_STREAM_ID_BAD(streamId)) {
                return WC_HSE_SRV_RSP_INVALID_PARAM;
            }
            return WC_HSE_SRV_RSP_OK;
        case WC_HSE_ACCESS_MODE_UPDATE:
            if (WC_HSE_CMAC_STREAM_ID_BAD(streamId) || pInput == NULL ||
                !WC_HSE_CMAC_VALID_UPD_LEN(inputLen)) {
                return WC_HSE_SRV_RSP_INVALID_PARAM;
            }
            return WC_HSE_SRV_RSP_OK;
        case WC_HSE_ACCESS_MODE_FINISH:
            if (WC_HSE_CMAC_STREAM_ID_BAD(streamId) || inputLen == 0U) {
                return WC_HSE_SRV_RSP_INVALID_PARAM;
            }
            break;
        case WC_HSE_ACCESS_MODE_ONE_PASS:
            if (hseCtx == NULL) {
                return WC_HSE_SRV_RSP_INVALID_PARAM;
            }
            break;
        case WC_HSE_CMAC_ACCESS_FAST:
            if (hseCtx == NULL || inputLen > WC_HSE_FAST_CMAC_MAX_SIZE) {
                return WC_HSE_SRV_RSP_INVALID_PARAM;
            }
            minTag = WC_CMAC_TAG_MIN_SZ;
            break;
        default:
            return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (pTag == NULL || (inputLen > 0U && pInput == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (pTagLen != NULL) {
        tagBytes = *pTagLen;
    }
    if (WC_HSE_CMAC_TAG_SZ_BAD(tagBytes, minTag)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *tagLenOut = (uint8_t)tagBytes;
    return WC_HSE_SRV_RSP_OK;
}

static WC_INLINE uint32_t wc_HSE_CmacPrepDma(wc_HSE_CmacDma_t* dma,
    uint8_t accessMode, uint32_t inputLen, int dmaPath, void* heap)
{
    uint32_t       padded;
    uint32_t       tagSz32 = (uint32_t)dma->tagSz;
    uint32_t       metaSz = (uint32_t)dma->tagPrefixSz + tagSz32;

    if (accessMode == WC_HSE_ACCESS_MODE_START) {
        return WC_HSE_SRV_RSP_OK;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_IS_NATIVE(dmaPath)) {
        if (inputLen > 0U) {
            wc_HSE_CleanRange(dma->dmaIn, inputLen);
            dma->userBuf = dma->dmaIn;
        }
        if (accessMode == WC_HSE_ACCESS_MODE_UPDATE) {
            return WC_HSE_SRV_RSP_OK;
        }
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        wc_HSE_CleanRange(dma->dmaTag, tagSz32);
        if (dma->dmaTagLen != NULL) {
            wc_HSE_CleanRange(dma->dmaTagLen, sizeof(uint32_t));
        }
        dma->userBuf = dma->dmaTag;
        dma->userWipeLen = dma->tagSz;
        return WC_HSE_SRV_RSP_OK;
#else
        /* Only the tag and optional length need isolated storage. */
        inputLen = 0U;
#endif
    }
#endif /* WC_HSE_ZERO_COPY_ENABLED */
    if (inputLen > UINT32_MAX - metaSz) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    dma->ownedSz = metaSz + inputLen;
    dma->hseBuf = (uint8_t*)wc_HSE_DmaAlloc(dma->ownedSz, heap, &padded);
    if (dma->hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (dma->tagPrefixSz > 0U) {
        XMEMCPY(dma->hseBuf, &tagSz32, sizeof(tagSz32));
        dma->dmaTagLen = (uint32_t*)(void*)dma->hseBuf;
    }
    if (WC_HSE_IS_BOUNCE(dmaPath)) {
        if (inputLen > 0U) {
            XMEMCPY(dma->hseBuf + metaSz, dma->dmaIn, inputLen);
        }
        dma->dmaIn = dma->hseBuf + metaSz;
    }
    dma->dmaTag = dma->hseBuf + dma->tagPrefixSz;
    wc_HSE_CleanRange(dma->hseBuf, padded);
    return WC_HSE_SRV_RSP_OK;
}

static WC_INLINE uint32_t wc_HSE_CmacPostSend(
                                    volatile wc_hseSrvDescriptor_t* srvDesc,
                                    int sendRet, int dmaPath,
                                    const wc_HSE_CmacDma_t* dma, uint8_t* pTag,
                                    uint32_t* pTagLen, uint32_t response)
{
    uint32_t tagSz = (uint32_t)dma->tagSz;
    int      lenOk;

#if defined(WC_HSE_ZERO_COPY_ENABLED) && \
    defined(WC_HSE_DISABLE_CACHE_MANAGEMENT)
    if (sendRet != 0 && WC_HSE_IS_NATIVE(dmaPath) &&
        response != WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_WipeDmaOutput(pTag, tagSz);
    }
#endif
    if (sendRet != 0) {
        return response;
    }
#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
    WC_HSE_CACHE_INVALIDATE(dma->hseBuf,
                            WC_HSE_CACHE_ALIGN_UP((uint32_t)dma->tagPrefixSz +
                                                  tagSz));
#endif
    if (dma->dmaTagLen != NULL) {
        lenOk = (*dma->dmaTagLen == tagSz);
        (void)srvDesc;
    }
    else {
        lenOk = (srvDesc->hseSrv.fastCmacReq.tagBitLength ==
                 (uint8_t)(tagSz * WC_HSE_BITS_PER_BYTE));
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && \
    defined(WC_HSE_DISABLE_CACHE_MANAGEMENT)
    if (!lenOk && WC_HSE_IS_NATIVE(dmaPath)) {
        wc_HSE_WipeDmaOutput(pTag, tagSz);
    }
    if (!lenOk && WC_HSE_IS_NATIVE(dmaPath) && pTagLen != NULL) {
        *pTagLen = 0U;
    }
#endif
    if (!lenOk) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && \
    defined(WC_HSE_DISABLE_CACHE_MANAGEMENT)
    if (WC_HSE_IS_BOUNCE(dmaPath)) {
        XMEMCPY(pTag, dma->dmaTag, tagSz);
    }
#else
    (void)dmaPath;
    XMEMCPY(pTag, dma->dmaTag, tagSz);
#endif
    if (pTagLen != NULL) {
        *pTagLen = tagSz;
    }
    return WC_HSE_SRV_RSP_OK;
}

static void wc_s32k3_cmac_free_stream_ctx(wc_HSE_Context_t* hseCtx, void* heap)
{
    if (hseCtx->hseInternalContext != NULL) {
        wc_ForceZero(hseCtx->hseInternalContext,
                     hseCtx->hseInternalContextSize);
        XFREE(hseCtx->hseInternalContext, heap, DYNAMIC_TYPE_TMP_BUFFER);
        hseCtx->hseInternalContext     = NULL;
        hseCtx->hseInternalContextSize = 0U;
    }
    if (hseCtx->hseContextValid == WC_HSE_CMAC_CTX_VALID) {
        hseCtx->hseContextValid = WC_HSE_CMAC_CTX_NONE;
    }
    return;
}

static void wc_s32k3_cmac_reset(Cmac* cmac, int fail)
{
    wc_HSE_Context_t* hseCtx = (wc_HSE_Context_t*)cmac->aes.devCtx;

    if (hseCtx != NULL) {
        wc_s32k3_cmac_free_stream_ctx(hseCtx, cmac->aes.heap);
    }
    if (fail && hseCtx != NULL) {
        hseCtx->hseContextValid = WC_HSE_CMAC_CTX_FAILED;
    }
    wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
    cmac->bufferSz = 0U;
    cmac->totalSz  = 0U;
#ifdef WOLFSSL_HASH_KEEP
    if (cmac->msg != NULL) {
        wc_ForceZero(cmac->msg, cmac->len);
        XFREE(cmac->msg, cmac->aes.heap, DYNAMIC_TYPE_TMP_BUFFER);
        cmac->msg = NULL;
    }
    cmac->used = 0U;
    cmac->len  = 0U;
#endif
    return;
}

static int wc_s32k3_cmac_check_elig(Cmac* cmac)
{
    word32 keyLen = 0U;

    if (cmac == NULL) {
        return BAD_FUNC_ARG;
    }
    if (cmac->idLen == 0 || cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->idLen != WC_HSE_ID_MIN_LEN ||
        cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (cmac->bufferSz > WC_AES_BLOCK_SIZE) {
        return BAD_STATE_E;
    }
    if (((const wc_HSE_Context_t*)cmac->aes.devCtx)->hseContextValid ==
        WC_HSE_CMAC_CTX_FAILED) {
        return WC_HW_E;
    }
    if (wc_AesGetKeySize(&cmac->aes, &keyLen) != 0) {
        return BAD_FUNC_ARG;
    }
    if (cmac->aes.idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return 0;
}

static WC_NO_INLINE int wc_s32k3_cmac_start_or_import(Cmac* cmac,
    wc_HSE_Context_t* hseCtx, uint8_t streamId, int8_t channel)
{
    uint32_t rsp;

    if (hseCtx->hseContextValid == WC_HSE_CMAC_CTX_VALID) {
        rsp = wc_HSE_StreamCtxRun(cmac->id[WC_HSE_ID_MU], channel,
                                  WC_HSE_IMPORT_STREAMING_CONTEXT, streamId,
                                  hseCtx->hseInternalContext, NULL,
                                  WC_HSE_DMA_MODE_BOUNCE, cmac->aes.heap);
    }
    else {
        rsp = wc_HSE_Cmac_Run(hseCtx, cmac->id[WC_HSE_ID_MU], channel,
                              WC_HSE_ACCESS_MODE_START, streamId, NULL, 0U,
                              NULL, NULL, WC_HSE_CMAC_MODE_BOUNCE,
                              cmac->aes.heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return wc_HSE_MapRsp(rsp);
    }
    return 0;
}

static int wc_s32k3_cmac_try_buffer(Cmac* cmac, const byte* in, word32 inSz,
                                    int* buffered)
{
    int canBufBlock;
#ifdef WOLFSSL_HASH_KEEP
    word32 prevSz;
    int    canFast;
#endif

    *buffered   = 0;
    canBufBlock = (inSz <= WC_AES_BLOCK_SIZE - cmac->bufferSz);
#ifdef WOLFSSL_HASH_KEEP
    canBufBlock = canBufBlock && (cmac->used == 0U);
#endif
    if (canBufBlock) {
        XMEMCPY(cmac->buffer + cmac->bufferSz, in, inSz);
        cmac->bufferSz += inSz;
        *buffered = 1;
        return 0;
    }
#ifdef WOLFSSL_HASH_KEEP
    prevSz  = cmac->used + cmac->bufferSz;
    canFast = (!WC_HSE_CMAC_IS_STREAMING(cmac) &&
               inSz <= WC_HSE_FAST_CMAC_MAX_SIZE &&
               prevSz <= WC_HSE_FAST_CMAC_MAX_SIZE - inSz);
    if (canFast && cmac->msg == NULL) {
        cmac->msg  = (byte*)XMALLOC(WC_HSE_FAST_CMAC_MAX_SIZE, cmac->aes.heap,
                                    DYNAMIC_TYPE_TMP_BUFFER);
        cmac->len  = WC_HSE_FAST_CMAC_MAX_SIZE;
        cmac->used = 0U;
    }
    if (canFast && cmac->msg == NULL) {
        cmac->len = 0U;
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return MEMORY_E;
    }
    if (canFast && (prevSz > cmac->len || inSz > cmac->len - prevSz)) {
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return BAD_STATE_E;
    }
    if (canFast && cmac->bufferSz > 0U) {
        XMEMCPY(cmac->msg + cmac->used, cmac->buffer, cmac->bufferSz);
        wc_ForceZero(cmac->buffer, cmac->bufferSz);
        cmac->used    += cmac->bufferSz;
        cmac->bufferSz = 0U;
    }
    if (canFast) {
        XMEMCPY(cmac->msg + cmac->used, in, inSz);
        cmac->used += inSz;
        *buffered = 1;
    }
#endif
    return 0;
}

static WC_NO_INLINE int wc_s32k3_cmac_feed_blocks(Cmac* cmac, const byte* in,
                                                  word32 inSz, int8_t channel,
                                                  uint8_t streamId,
                                                  int dmaMode)
{
#ifdef WC_HSE_ZERO_COPY_ENABLED
    const byte* origIn = in;
#endif
    uint32_t rsp;
    word32   totalAvail;
    word32   processLen;
    word32   fromInput;

    /* Keep at least 1..16 bytes buffered for Final (HSE requires non-empty). */
    while (cmac->bufferSz + inSz > WC_AES_BLOCK_SIZE) {
        totalAvail = cmac->bufferSz + inSz;
        processLen = (totalAvail / WC_AES_BLOCK_SIZE) * WC_AES_BLOCK_SIZE;
        if (processLen == totalAvail) {
            processLen -= WC_AES_BLOCK_SIZE;
        }
        if (processLen > WC_HSE_CMAC_INPUT_MAX_SIZE) {
            processLen = WC_HSE_CMAC_INPUT_MAX_SIZE;
        }
        fromInput = processLen - cmac->bufferSz;
        if (cmac->bufferSz > 0U) {
            rsp = wc_HSE_Cmac_Update_Ex_ex(cmac->id[WC_HSE_ID_MU], channel,
                                           streamId, cmac->buffer,
                                           cmac->bufferSz, in, fromInput,
                                           cmac->aes.heap);
        }
        else {
            rsp = wc_HSE_Cmac_Run(NULL, cmac->id[WC_HSE_ID_MU], channel,
                                  WC_HSE_ACCESS_MODE_UPDATE, streamId, in,
                                  fromInput, NULL, NULL, dmaMode,
                                  cmac->aes.heap);
        }
        if (rsp != WC_HSE_SRV_RSP_OK) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
            if (rsp == WC_HSE_SRV_RSP_TIMEOUT && in != origIn) {
                wc_HSE_AbandonAddUser(cmac->id[WC_HSE_ID_MU], channel, origIn);
            }
#endif
            wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
            return wc_HSE_MapRsp(rsp);
        }
        cmac->bufferSz = 0U;
        in            += fromInput;
        inSz          -= fromInput;
        cmac->totalSz += processLen;
    }
    XMEMCPY(cmac->buffer + cmac->bufferSz, in, inSz);
    cmac->bufferSz += inSz;
    return 0;
}

int wc_s32k3_cmac_final_impl(Cmac* cmac, byte* out, word32* outSz, int isFast)
{
    wc_HSE_Context_t* hseCtx;
    const byte*       src;
    word32            srcSz;
    int               isStreaming;
    int               needStream;
    int               ret;
    int8_t            channel;
    int8_t            streamId;
    const wc_HSE_Context_t* runCtx;
    byte              fullTag[WC_AES_BLOCK_SIZE];
    uint32_t          tagLen = WC_AES_BLOCK_SIZE;
    word32            reqSz;
    uint32_t          rsp;
    uint8_t           mode = WC_HSE_ACCESS_MODE_ONE_PASS;
    uint8_t           runStream = WC_HSE_STREAM_ID_UNUSED;

    if (out == NULL || outSz == NULL ||
        WC_HSE_CMAC_TAG_SZ_BAD(*outSz, WC_CMAC_TAG_MIN_SZ)) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_cmac_check_elig(cmac);
    if (ret != 0) {
        return ret;
    }

    hseCtx      = (wc_HSE_Context_t*)cmac->aes.devCtx;
    isStreaming = (hseCtx->hseContextValid == WC_HSE_CMAC_CTX_VALID);
    src         = cmac->buffer;
    srcSz       = cmac->bufferSz;
#ifdef WOLFSSL_HASH_KEEP
    if (isFast && isStreaming) {
        return BAD_STATE_E;
    }
    if (cmac->used > 0U && (isStreaming || cmac->bufferSz > 0U)) {
        wc_ForceZero(out, *outSz);
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return BAD_STATE_E;
    }
    if (cmac->used > 0U) {
        src   = cmac->msg;
        srcSz = cmac->used;
    }
#endif
    needStream = (!isFast && isStreaming);
    ret = wc_HSE_AcquireStreamChannel(cmac->id[WC_HSE_ID_MU], needStream,
                                      &channel, &streamId);
    if (ret != 0) {
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
        return ret;
    }
    runCtx = hseCtx;
    reqSz = *outSz;
#ifdef WOLFSSL_HASH_KEEP
    if (isFast) {
        mode   = WC_HSE_CMAC_ACCESS_FAST;
        tagLen = reqSz;
    }
#endif
    if (needStream) {
        /* Only a valid exported context reaches streaming finalization. */
        rsp = wc_HSE_StreamCtxRun(cmac->id[WC_HSE_ID_MU], channel,
                                  WC_HSE_IMPORT_STREAMING_CONTEXT,
                                  (uint8_t)streamId,
                                  hseCtx->hseInternalContext, NULL,
                                  WC_HSE_DMA_MODE_BOUNCE, cmac->aes.heap);
        ret = wc_HSE_MapRsp(rsp);
        mode      = WC_HSE_ACCESS_MODE_FINISH;
        runCtx    = NULL;
        runStream = (uint8_t)streamId;
    }
    if (ret == 0) {
        /* Always bounce src and fullTag so Free on timeout cannot UAF. */
        rsp = wc_HSE_Cmac_Run(runCtx, cmac->id[WC_HSE_ID_MU], channel, mode,
                              runStream, src, srcSz, fullTag, &tagLen,
                              WC_HSE_CMAC_MODE_BOUNCE, cmac->aes.heap);
        ret = wc_HSE_MapRsp(rsp);
    }
    if (ret == 0) {
        XMEMCPY(out, fullTag, reqSz);
        *outSz = reqSz;
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_CLEAR);
    }
    else {
        wc_ForceZero(out, reqSz);
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_FAIL);
    }
    wc_ForceZero(fullTag, sizeof(fullTag));
    wc_HSE_ReleaseStreamChannel(cmac->id[WC_HSE_ID_MU], needStream, channel,
                                streamId, ret);
    return ret;
}

static int wc_s32k3_cmac_is_bound(const Cmac* cmac)
{
    return (cmac->type == WC_CMAC_AES &&
            cmac->aesInitType == WC_HSE_CMAC_INIT_ID &&
            cmac->idLen == WC_HSE_ID_MIN_LEN &&
            cmac->aes.idLen == WC_HSE_ID_MIN_LEN &&
            cmac->devCtx != NULL &&
            cmac->devCtx == cmac->aes.devCtx &&
            cmac->aes.devId == INVALID_DEVID &&
            XMEMCMP(cmac->id, cmac->aes.id, WC_HSE_ID_MIN_LEN) == 0);
}

static WC_NO_INLINE int wc_s32k3_cmac_keyed(Cmac* cmac,
    const wc_CryptoInfo* info, int oneShot)
{
    Aes*              aes = &cmac->aes;
    wc_HSE_Context_t* hseCtx;
    wc_hseKeyHandle_t handle;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    uint32_t          rsp = WC_HSE_SRV_RSP_OK;
    int               skipImport;
    int               ret;
    int8_t            channel;
    void*             heap;

    if (oneShot && !wc_s32k3_cmac_is_bound(cmac)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    heap = aes->heap;
    skipImport = (cmac->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0;
    if (oneShot) {
        if (info->cmac.out == NULL || info->cmac.outSz == NULL ||
            WC_HSE_CMAC_TAG_SZ_BAD(*info->cmac.outSz, WC_CMAC_TAG_MIN_SZ) ||
            (info->cmac.in == NULL && info->cmac.inSz > 0U)) {
            return BAD_FUNC_ARG;
        }
        mu = cmac->id[WC_HSE_ID_MU];
        if (mu >= WC_HSE_NUM_MU_INSTANCES) {
            return BAD_FUNC_ARG;
        }
        hseCtx = (wc_HSE_Context_t*)cmac->aes.devCtx;
        if (!skipImport && !WC_HSE_AES_VALID_KEY_SZ(info->cmac.keySz)) {
            return BAD_FUNC_ARG;
        }
        if (skipImport && hseCtx->hseContextValid == WC_HSE_CMAC_CTX_FAILED) {
            return WC_HW_E;
        }
        wc_s32k3_cmac_reset(cmac, WC_HSE_CMAC_RESET_CLEAR);
        ret = 0;
    }
    else {
        if (aes->devCtx != NULL) {
            return BAD_STATE_E;
        }
        if (cmac->idLen != WC_HSE_ID_MIN_LEN ||
            cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES ||
            !WC_HSE_AES_VALID_KEY_SZ(info->cmac.keySz) ||
            (!skipImport && info->cmac.key == NULL)) {
            cmac->type = WC_CMAC_NONE;
            return BAD_FUNC_ARG;
        }
        wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
        cmac->bufferSz = 0U;
        cmac->totalSz  = 0U;

        ret = wc_AesInit_Id(aes, cmac->id, cmac->idLen, heap, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_HSE_KeyParseRef(aes->id, (word32)aes->idLen, &handle, &mu,
                                     NULL);
        }
        if (ret == 0) {
            ret = wc_HSE_KeyBindCtx(&aes->devCtx, handle, heap);
        }
    }
    if (ret == 0 && !skipImport) {
        ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    }
    hseCtx = (wc_HSE_Context_t*)aes->devCtx;
    if (ret == 0 && !skipImport) {
        rsp = wc_HSE_ImportAesKey_Run(hseCtx, mu, channel, info->cmac.key,
            info->cmac.keySz, wc_HSE_IdGetFlags(aes->id),
            WC_HSE_DMA_MODE_BOUNCE, aes->heap);
        wc_MU_ReleaseChannel(mu, channel);
        ret = wc_HSE_MapRsp(rsp);
    }
    if (oneShot) {
        if (rsp != WC_HSE_SRV_RSP_OK) {
            hseCtx->hseContextValid = WC_HSE_CMAC_CTX_FAILED;
            if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
                return WC_TIMEOUT_E;
            }
            return ret;
        }
        if (ret != 0) {
            return ret;
        }
        if (!skipImport) {
            hseCtx->hseContextValid = WC_HSE_CMAC_CTX_NONE;
            aes->keylen = (int)info->cmac.keySz;
        }
        ret = wc_CmacUpdate(cmac, info->cmac.in, info->cmac.inSz);
        if (ret == 0) {
            ret = wc_CmacFinal(cmac, info->cmac.out, info->cmac.outSz);
        }
        else {
            (void)wc_CmacFree(cmac);
        }
        return ret;
    }
    if (ret != 0 && rsp != WC_HSE_SRV_RSP_TIMEOUT) {
        wc_hse_context_free_ext(hseCtx, heap);
        aes->devCtx  = NULL;
        cmac->devCtx = NULL;
        wc_AesFree(aes);
        cmac->type = WC_CMAC_NONE;
        return ret;
    }
    cmac->devCtx = aes->devCtx;
    aes->keylen  = (int)info->cmac.keySz;
    aes->rounds  = 0U;
    cmac->type   = WC_CMAC_AES;
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        hseCtx->hseContextValid = WC_HSE_CMAC_CTX_FAILED;
        return WC_TIMEOUT_E;
    }
    return 0;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_CMAC */
