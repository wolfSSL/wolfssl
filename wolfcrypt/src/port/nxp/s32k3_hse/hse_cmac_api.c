/* hse_cmac_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE CMAC (auto-channel and
 * explicit-channel _ex Start, Update, Update_Ex, Finish, OnePass, and Fast
 * CMAC). Core CMAC engine and CryptoCB live in hse_cmac.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_CMAC)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

/* =============================================================================
 *  File-Scoped Macros
 * ===========================================================================*/

wc_static_assert((uint32_t)(WC_HSE_CMAC_INPUT_MAX_SIZE) <
                 WC_HSE_SGT_FINAL_CHUNK_BIT_MASK);

#define WC_HSE_CMAC_SGT_ENTRIES         2U
#define WC_HSE_CMAC_SGL_PREFIX_IDX      0U
#define WC_HSE_CMAC_SGL_INPUT_IDX       1U

#ifdef WC_HSE_PUBLIC
/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_HSE_Cmac_AutoChannel(const wc_HSE_Context_t* hseCtx,
                                        uint8_t accessMode, uint8_t streamId,
                                        const uint8_t* pInput,
                                        uint32_t inputLen, uint8_t* pTag,
                                        uint32_t* pTagLen, int dmaMode);

/* =============================================================================
 *  Auto-Channel Public HAL Wrappers
 * ===========================================================================*/

uint32_t wc_HSE_Cmac_Start(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                           uint32_t keyLen)
{
    int8_t channel;
    uint32_t ret;

    (void)keyLen;
    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
        return ret;
    }
    ret = wc_HSE_CmacStart(hseCtx, WC_HSE_MU_DEFAULT, channel, streamId, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_Start_alloc(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                 uint32_t keyLen)
{
    return wc_HSE_Cmac_Start(hseCtx, streamId, keyLen);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Start_native(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                  uint32_t keyLen)
{
    return wc_HSE_Cmac_Start(hseCtx, streamId, keyLen);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_Update(uint8_t streamId, const uint8_t* pInput,
                            uint32_t inputLen)
{
    return wc_HSE_Cmac_AutoChannel(NULL, WC_HSE_ACCESS_MODE_UPDATE, streamId,
                                   pInput, inputLen, NULL, NULL,
                                   WC_HSE_CMAC_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_Update_alloc(uint8_t streamId, const uint8_t* pInput,
                                  uint32_t inputLen)
{
    return wc_HSE_Cmac_AutoChannel(NULL, WC_HSE_ACCESS_MODE_UPDATE, streamId,
                                   pInput, inputLen, NULL, NULL,
                                   WC_HSE_CMAC_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Update_native(uint8_t streamId, const uint8_t* pInput,
                                   uint32_t inputLen)
{
    return wc_HSE_Cmac_AutoChannel(NULL, WC_HSE_ACCESS_MODE_UPDATE, streamId,
                                   pInput, inputLen, NULL, NULL,
                                   WC_HSE_CMAC_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_Update_Ex(uint8_t streamId, const uint8_t* pPrefix,
                               uint32_t prefixLen, const uint8_t* pInput,
                               uint32_t inputLen)
{
    int8_t   channel;
    uint32_t ret;

    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
        return ret;
    }
    ret = wc_HSE_Cmac_Update_Ex_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                   pPrefix, prefixLen, pInput, inputLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Cmac_Finish(uint8_t streamId, const uint8_t* pInput,
                            uint32_t inputLen, uint8_t* pTag,
                            uint32_t* pTagLen)
{
    return wc_HSE_Cmac_AutoChannel(NULL, WC_HSE_ACCESS_MODE_FINISH, streamId,
                                   pInput, inputLen, pTag, pTagLen,
                                   WC_HSE_CMAC_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_Finish_alloc(uint8_t streamId, const uint8_t* pInput,
                                  uint32_t inputLen, uint8_t* pTag,
                                  uint32_t* pTagLen)
{
    return wc_HSE_Cmac_AutoChannel(NULL, WC_HSE_ACCESS_MODE_FINISH, streamId,
                                   pInput, inputLen, pTag, pTagLen,
                                   WC_HSE_CMAC_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Finish_native(uint8_t streamId, const uint8_t* pInput,
                                   uint32_t inputLen, uint8_t* pTag,
                                   uint32_t* pTagLen)
{
    return wc_HSE_Cmac_AutoChannel(NULL, WC_HSE_ACCESS_MODE_FINISH, streamId,
                                   pInput, inputLen, pTag, pTagLen,
                                   WC_HSE_CMAC_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_OnePass(wc_HSE_Context_t* hseCtx, const uint8_t* pInput,
                             uint32_t inputLen, uint8_t* pTag,
                             uint32_t* pTagLen, uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_Cmac_AutoChannel(hseCtx, WC_HSE_ACCESS_MODE_ONE_PASS,
                                   WC_HSE_STREAM_ID_UNUSED, pInput, inputLen,
                                   pTag, pTagLen, WC_HSE_CMAC_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_OnePass_alloc(wc_HSE_Context_t* hseCtx,
                                   const uint8_t* pInput, uint32_t inputLen,
                                   uint8_t* pTag, uint32_t* pTagLen,
                                   uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_Cmac_AutoChannel(hseCtx, WC_HSE_ACCESS_MODE_ONE_PASS,
                                   WC_HSE_STREAM_ID_UNUSED, pInput, inputLen,
                                   pTag, pTagLen, WC_HSE_CMAC_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_OnePass_native(wc_HSE_Context_t* hseCtx,
                                    const uint8_t* pInput, uint32_t inputLen,
                                    uint8_t* pTag, uint32_t* pTagLen,
                                    uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_Cmac_AutoChannel(hseCtx, WC_HSE_ACCESS_MODE_ONE_PASS,
                                   WC_HSE_STREAM_ID_UNUSED, pInput, inputLen,
                                   pTag, pTagLen, WC_HSE_CMAC_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#ifdef HSE_SPT_FAST_CMAC
uint32_t wc_HSE_FastCmac(wc_HSE_Context_t* hseCtx, const uint8_t* pInput,
                         uint32_t inputLen, uint8_t* pTag, uint32_t* pTagLen,
                         uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_Cmac_AutoChannel(hseCtx, WC_HSE_CMAC_ACCESS_FAST,
                                   WC_HSE_STREAM_ID_UNUSED, pInput, inputLen,
                                   pTag, pTagLen, WC_HSE_CMAC_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_FastCmac_alloc(wc_HSE_Context_t* hseCtx, const uint8_t* pInput,
                               uint32_t inputLen, uint8_t* pTag,
                               uint32_t* pTagLen, uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_Cmac_AutoChannel(hseCtx, WC_HSE_CMAC_ACCESS_FAST,
                                   WC_HSE_STREAM_ID_UNUSED, pInput, inputLen,
                                   pTag, pTagLen, WC_HSE_CMAC_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_FastCmac_native(wc_HSE_Context_t* hseCtx, const uint8_t* pInput,
                                uint32_t inputLen, uint8_t* pTag,
                                uint32_t* pTagLen, uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_Cmac_AutoChannel(hseCtx, WC_HSE_CMAC_ACCESS_FAST,
                                   WC_HSE_STREAM_ID_UNUSED, pInput, inputLen,
                                   pTag, pTagLen, WC_HSE_CMAC_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* HSE_SPT_FAST_CMAC */

/* =============================================================================
 *  Explicit-Channel (_ex) Public HAL Wrappers
 * ===========================================================================*/

uint32_t wc_HSE_Cmac_Start_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                              int8_t requestedCh, uint8_t streamId,
                              uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_CmacStart(hseCtx, muInstance, requestedCh, streamId, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_Start_alloc_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    uint8_t streamId, uint32_t keyLen,
                                    void* heap)
{
    (void)keyLen;
    return wc_HSE_CmacStart(hseCtx, muInstance, requestedCh, streamId, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Start_native_ex(wc_HSE_Context_t* hseCtx,
                                     uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, uint32_t keyLen,
                                     void* heap)
{
    (void)keyLen;
    return wc_HSE_CmacStart(hseCtx, muInstance, requestedCh, streamId, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_Update_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t* pInput,
                               uint32_t inputLen, void* heap)
{
    return wc_HSE_Cmac_Run(NULL, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_UPDATE, streamId, pInput,
                           inputLen, NULL, NULL, WC_HSE_CMAC_MODE_AUTO, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_Update_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t* pInput,
                                     uint32_t inputLen, void* heap)
{
    return wc_HSE_Cmac_Run(NULL, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_UPDATE, streamId, pInput,
                           inputLen, NULL, NULL, WC_HSE_CMAC_MODE_BOUNCE, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Update_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t* pInput,
                                      uint32_t inputLen, void* heap)
{
    return wc_HSE_Cmac_Run(NULL, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_UPDATE, streamId, pInput,
                           inputLen, NULL, NULL, WC_HSE_CMAC_MODE_NATIVE, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* WC_HSE_PUBLIC */

uint32_t wc_HSE_Cmac_Update_Ex_ex(uint8_t muInstance, int8_t requestedCh,
                                  uint8_t streamId, const uint8_t* pPrefix,
                                  uint32_t prefixLen, const uint8_t* pInput,
                                  uint32_t inputLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t       padded;
    uint32_t       totalLen;
    uint32_t       bufSz;
    uint32_t       response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    uint8_t        sgtOpt = WC_HSE_SGT_OPTION_NONE;
#if defined(WC_HSE_ZERO_COPY_ENABLED) && defined(HSE_SPT_SGT_OPTION)
    wc_hseScatterList_t* sgl;
    const void*          userBuf = NULL;
    int                  useSgt;
#endif

    if (WC_HSE_CMAC_STREAM_ID_BAD(streamId) ||
        prefixLen > UINT32_MAX - inputLen ||
        WC_HSE_CMAC_MU_CH_BAD(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    totalLen = prefixLen + inputLen;
    if (!WC_HSE_CMAC_VALID_UPD_LEN(totalLen) ||
        (prefixLen > 0U && pPrefix == NULL) ||
        (inputLen > 0U && pInput == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_MAC, muInstance,
                                 requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    bufSz = totalLen;
#if defined(WC_HSE_ZERO_COPY_ENABLED) && defined(HSE_SPT_SGT_OPTION)
    useSgt = (prefixLen > 0U && inputLen > 0U &&
              wc_HSE_CanDmaIn(pInput, inputLen));
    if (useSgt) {
        bufSz = (uint32_t)(WC_HSE_CMAC_SGT_ENTRIES * sizeof(*sgl));
        if (prefixLen > UINT32_MAX - bufSz) {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        bufSz += prefixLen;
    }
#endif
    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(bufSz, heap, &padded);
    if (hseBuf == NULL) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && defined(HSE_SPT_SGT_OPTION)
    if (useSgt) {
        uint8_t* prefix;

        sgl = (wc_hseScatterList_t*)(void*)hseBuf;
        prefix = (uint8_t*)(sgl + WC_HSE_CMAC_SGT_ENTRIES);
        XMEMCPY(prefix, pPrefix, prefixLen);
        sgl[WC_HSE_CMAC_SGL_PREFIX_IDX].length = prefixLen;
        sgl[WC_HSE_CMAC_SGL_PREFIX_IDX].pPtr = WC_HSE_HOST_ADDR(prefix);
        sgl[WC_HSE_CMAC_SGL_INPUT_IDX].length =
            inputLen | WC_HSE_SGT_FINAL_CHUNK_BIT_MASK;
        sgl[WC_HSE_CMAC_SGL_INPUT_IDX].pPtr = WC_HSE_HOST_ADDR(pInput);
        wc_HSE_CleanRange(pInput, inputLen);
        sgtOpt = WC_HSE_SGT_OPTION_INPUT;
        userBuf = pInput;
    }
    else
#endif
    {
        if (prefixLen > 0U) {
            XMEMCPY(hseBuf, pPrefix, prefixLen);
        }
        if (inputLen > 0U) {
            XMEMCPY(hseBuf + prefixLen, pInput, inputLen);
        }
    }
    wc_HSE_CleanRange(hseBuf, padded);

    srvDesc->hseSrv.macReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
    srvDesc->hseSrv.macReq.streamId    = streamId;
    srvDesc->hseSrv.macReq.sgtOption   = sgtOpt;
    srvDesc->hseSrv.macReq.inputLength = totalLen;
    srvDesc->hseSrv.macReq.pInput      = WC_HSE_HOST_ADDR(hseBuf);
    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc, &response);
#if defined(WC_HSE_ZERO_COPY_ENABLED) && defined(HSE_SPT_SGT_OPTION)
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     bufSz, heap, userBuf, NULL, 0U);
        return response;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, bufSz, heap);
#else
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, hseBuf,
                               bufSz, heap, response);
#endif
    return response;
}

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_Cmac_Finish_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t* pInput,
                               uint32_t inputLen, uint8_t* pTag,
                               uint32_t* pTagLen, void* heap)
{
    return wc_HSE_Cmac_Run(NULL, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_FINISH, streamId, pInput,
                           inputLen, pTag, pTagLen, WC_HSE_CMAC_MODE_AUTO,
                           heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_Finish_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t* pInput,
                                     uint32_t inputLen, uint8_t* pTag,
                                     uint32_t* pTagLen, void* heap)
{
    return wc_HSE_Cmac_Run(NULL, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_FINISH, streamId, pInput,
                           inputLen, pTag, pTagLen, WC_HSE_CMAC_MODE_BOUNCE,
                           heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Finish_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t* pInput,
                                      uint32_t inputLen, uint8_t* pTag,
                                      uint32_t* pTagLen, void* heap)
{
    return wc_HSE_Cmac_Run(NULL, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_FINISH, streamId, pInput,
                           inputLen, pTag, pTagLen, WC_HSE_CMAC_MODE_NATIVE,
                           heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_OnePass_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                int8_t requestedCh, const uint8_t* pInput,
                                uint32_t inputLen, uint8_t* pTag,
                                uint32_t* pTagLen, uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Run(hseCtx, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_ONE_PASS,
                           WC_HSE_STREAM_ID_UNUSED, pInput, inputLen, pTag,
                           pTagLen, WC_HSE_CMAC_MODE_AUTO, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_Cmac_OnePass_alloc_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t* pInput, uint32_t inputLen,
                                      uint8_t* pTag, uint32_t* pTagLen,
                                      uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Run(hseCtx, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_ONE_PASS,
                           WC_HSE_STREAM_ID_UNUSED, pInput, inputLen, pTag,
                           pTagLen, WC_HSE_CMAC_MODE_BOUNCE, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_OnePass_native_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t* pInput, uint32_t inputLen,
                                       uint8_t* pTag, uint32_t* pTagLen,
                                       uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Run(hseCtx, muInstance, requestedCh,
                           WC_HSE_ACCESS_MODE_ONE_PASS,
                           WC_HSE_STREAM_ID_UNUSED, pInput, inputLen, pTag,
                           pTagLen, WC_HSE_CMAC_MODE_NATIVE, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#ifdef HSE_SPT_FAST_CMAC
uint32_t wc_HSE_FastCmac_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                            int8_t requestedCh, const uint8_t* pInput,
                            uint32_t inputLen, uint8_t* pTag, uint32_t* pTagLen,
                            uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Run(hseCtx, muInstance, requestedCh,
                           WC_HSE_CMAC_ACCESS_FAST, WC_HSE_STREAM_ID_UNUSED,
                           pInput, inputLen, pTag, pTagLen,
                           WC_HSE_CMAC_MODE_AUTO, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_FastCmac_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, const uint8_t* pInput,
                                  uint32_t inputLen, uint8_t* pTag,
                                  uint32_t* pTagLen, uint32_t keyLen,
                                  void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Run(hseCtx, muInstance, requestedCh,
                           WC_HSE_CMAC_ACCESS_FAST, WC_HSE_STREAM_ID_UNUSED,
                           pInput, inputLen, pTag, pTagLen,
                           WC_HSE_CMAC_MODE_BOUNCE, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_FastCmac_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, const uint8_t* pInput,
                                   uint32_t inputLen, uint8_t* pTag,
                                   uint32_t* pTagLen, uint32_t keyLen,
                                   void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Run(hseCtx, muInstance, requestedCh,
                           WC_HSE_CMAC_ACCESS_FAST, WC_HSE_STREAM_ID_UNUSED,
                           pInput, inputLen, pTag, pTagLen,
                           WC_HSE_CMAC_MODE_NATIVE, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* HSE_SPT_FAST_CMAC */
#endif /* WC_HSE_PUBLIC */

/* =============================================================================
 *  Public CryptoCB Wrappers
 * ===========================================================================*/

#ifndef WOLFSSL_S32K3_AES
int wc_s32k3_aes_free(Aes* aes)
{
    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->devCtx != NULL) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)aes->devCtx, aes->heap);
        aes->devCtx = NULL;
    }
    return 0;
}
#endif /* !WOLFSSL_S32K3_AES */

#ifdef WC_HSE_PUBLIC
#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
int wc_s32k3_cmac_fast_final(Cmac* cmac, byte* out, word32* outSz)
{
    return wc_s32k3_cmac_final_impl(cmac, out, outSz, WC_HSE_CMAC_FINAL_FAST);
}
#endif /* WOLFSSL_HASH_KEEP && HSE_SPT_FAST_CMAC */

int wc_s32k3_cmac_stream_final(Cmac* cmac, byte* out, word32* outSz)
{
    return wc_s32k3_cmac_final_impl(cmac, out, outSz, WC_HSE_CMAC_FINAL_STREAM);
}

/* =============================================================================
 *  Helper Functions (Auto-Channel Wrappers)
 * ===========================================================================*/

static uint32_t wc_HSE_Cmac_AutoChannel(const wc_HSE_Context_t* hseCtx,
                                        uint8_t accessMode, uint8_t streamId,
                                        const uint8_t* pInput,
                                        uint32_t inputLen, uint8_t* pTag,
                                        uint32_t* pTagLen, int dmaMode)
{
    int8_t   channel;
    uint32_t ret;

    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
        return ret;
    }
    ret = wc_HSE_Cmac_Run(hseCtx, WC_HSE_MU_DEFAULT, channel, accessMode,
                          streamId, pInput, inputLen, pTag, pTagLen, dmaMode,
                          NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_CMAC */
