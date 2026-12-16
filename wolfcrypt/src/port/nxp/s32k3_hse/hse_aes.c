/* hse_aes.c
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

/* NXP S32K3 HSE AES HAL (ImportKey, CBC, ECB, GCM, AEAD) and CryptoCB. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_AES)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

wc_static_assert((WC_HSE_CBC_CHUNK_SIZE) >= WC_AES_BLOCK_SIZE &&
                 ((WC_HSE_CBC_CHUNK_SIZE) % WC_AES_BLOCK_SIZE) == 0U);
wc_static_assert((WC_HSE_ECB_CHUNK_SIZE) >= WC_AES_BLOCK_SIZE &&
                 ((WC_HSE_ECB_CHUNK_SIZE) % WC_AES_BLOCK_SIZE) == 0U);
wc_static_assert((WC_HSE_AEAD_CHUNK_SIZE) >= WC_AES_BLOCK_SIZE &&
                 ((WC_HSE_AEAD_CHUNK_SIZE) % WC_AES_BLOCK_SIZE) == 0U);

#ifndef WOLFSSL_MIN_AUTH_TAG_SZ
    #define WOLFSSL_MIN_AUTH_TAG_SZ     12
#endif

#define WC_HSE_AES_HOST_ADDR(p)         WC_HSE_HOST_ADDR(p)
#define WC_HSE_AES_ALIGN_UP(sz)         WC_HSE_CACHE_ALIGN_UP(sz)

#define WC_HSE_GCM_TAG_LEN_4            4U
#define WC_HSE_GCM_TAG_LEN_8            8U
#define WC_HSE_GCM_TAG_LEN_12           12U
#define WC_HSE_GCM_TAG_LEN_16           16U
#define WC_HSE_AES_BLOCK_ECB            0
#define WC_HSE_AES_BLOCK_CBC            1
#define WC_HSE_AES_SZ_ANY               0
#define WC_HSE_AES_SZ_BLOCK_ALIGNED     1

#define WC_HSE_AEAD_DIR_NONE            0U
#define WC_HSE_AEAD_DIR_ENC             1U
#define WC_HSE_AEAD_DIR_DEC             2U

#ifdef WC_HSE_NO_ALLOC
    #define WC_HSE_AES_CRYPTOCB_MODE    WC_HSE_AES_MODE_NATIVE
#else
    #define WC_HSE_AES_CRYPTOCB_MODE    WC_HSE_AES_MODE_AUTO
#endif

#ifdef WC_HSE_NO_ALLOC
    #define WC_HSE_AES_IS_BOUNCE(p)     ((void)(p), 0)
    #define WC_HSE_AES_IS_NATIVE(p)     ((void)(p), 1)
#elif defined(WC_HSE_ZERO_COPY_ENABLED)
    #define WC_HSE_AES_IS_BOUNCE(p)     ((p) == WC_HSE_DMA_PATH_BOUNCE)
    #define WC_HSE_AES_IS_NATIVE(p)     ((p) == WC_HSE_DMA_PATH_NATIVE)
#else
    #define WC_HSE_AES_IS_BOUNCE(p)     ((void)(p), 1)
    #define WC_HSE_AES_IS_NATIVE(p)     ((void)(p), 0)
#endif

#define WC_HSE_AES_SHOULD_WIPE_NATIVE(ret, path, rsp) \
    (((ret) != 0) && WC_HSE_AES_IS_NATIVE(path) && \
     ((rsp) != WC_HSE_SRV_RSP_TIMEOUT))
#define WC_HSE_AES_BOUNCE_SUCCEEDED(ret, path) \
    (((ret) == 0) && WC_HSE_AES_IS_BOUNCE(path))
#define WC_HSE_AES_NATIVE_SUCCEEDED(ret, path) \
    (((ret) == 0) && WC_HSE_AES_IS_NATIVE(path))

#ifdef HAVE_AESGCM
#define WC_HSE_GCM_ARGS_INVALID(g) \
    ((g)->iv == NULL || (g)->ivSz == 0U || (g)->authTag == NULL || \
     ((g)->sz > 0U && ((g)->in == NULL || (g)->out == NULL)) || \
     ((g)->authInSz > 0U && (g)->authIn == NULL))
#endif

#ifdef HAVE_AESGCM
/* Per-(MU, streamId) AEAD direction: 0=unset, 1=encrypt, 2=decrypt. */
static uint8_t s_aeadStreamDir[WC_HSE_NUM_MU_INSTANCES][WC_HSE_STREAMS_PER_MU];
#endif

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#ifdef HAVE_AESGCM
static int      wc_HSE_IsValidGcmTagLen(uint32_t tagLen);
static uint8_t  wc_HSE_AeadDirCode(uint8_t cipherDir);
#endif
static int      wc_HSE_IsValidCipherDir(uint8_t cipherDir);
#if defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESGCM)
static uint8_t  wc_HSE_CipherDirFromEnc(int enc);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
static int      wc_HSE_AesSelectBounce(int canZeroCopy, int mode);
static void     wc_HSE_CleanInOut(const uint8_t* pIn, uint8_t* pOut,
                                  uint32_t len);
static void     wc_HSE_AesPrepNative(const uint8_t* pIV, const uint8_t* pInput,
                                     uint32_t inputLen, uint8_t* pOutput,
                                     const uint8_t** dmaIV,
                                     const void** userBuf, uint8_t** userWipe,
                                     uint32_t* userWipeLen);
static void     wc_HSE_AesFinishOp(uint8_t muInstance, int8_t channel,
                                   volatile wc_hseSrvDescriptor_t* srvDesc,
                                   uint8_t* ownedBuf, uint32_t ownedSz,
                                   void* heap, const void* userBuf,
                                   uint8_t* userWipe, uint32_t userWipeLen,
                                   uint32_t response);
#endif
#ifdef HAVE_AESGCM
static WC_INLINE void wc_HSE_AeadPostSend(int sendRet, int dmaPath,
                                    int isEnc, uint8_t* hseBuf,
                                    uint32_t ownedSz,
                                    const uint8_t* dmaOut,
                                    const uint8_t* dmaTag,
                                    const wc_HSE_AeadIo* io, uint32_t response);
#endif
static void     wc_HSE_FillAesReq(volatile wc_hseSrvDescriptor_t* srvDesc,
                                  uint32_t keyHandle, uint8_t mode,
                                  uint8_t cipherDir, const uint8_t* pIV,
                                  const uint8_t* pInput, uint32_t inputLen,
                                  uint8_t* pOutput);
#ifndef WC_HSE_NO_ALLOC
static WC_INLINE uint32_t wc_HSE_AesPrepBounce(
                                     const uint8_t* pIV, const uint8_t* pInput,
                                     uint32_t inputLen, void* heap,
                                     uint8_t** hseBuf, uint32_t* ownedSz,
                                     const uint8_t** dmaIV,
                                     const uint8_t** dmaIn, uint8_t** dmaOut);
#ifdef HAVE_AESGCM
static WC_INLINE uint32_t wc_HSE_AeadPrepBounce(
                                      volatile wc_hseSrvDescriptor_t* srvDesc,
                                      const wc_HSE_AeadIo* io,
                                      int isEnc, void* heap, uint8_t** hseBuf,
                                      uint32_t* ownedSz, const uint8_t** dmaOut,
                                      const uint8_t** dmaTag);
#endif
#endif
static uint32_t wc_HSE_CheckAesArgs(wc_HSE_Context_t* hseCtx, uint8_t mode,
                                    uint8_t cipherDir, const uint8_t* pIV,
                                    const uint8_t* pInput, uint32_t inputLen,
                                    uint8_t* pOutput, uint32_t* pOutputLen);
#ifdef HAVE_AESGCM
static uint32_t wc_HSE_PrepareAeadArgs(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance,
                                       wc_HSE_AeadIo* io);
#endif
#if defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESGCM)
static int      wc_s32k3_aes_check_elig(const Aes* aes, word32 sz,
                                        int blockSized);
#endif
#if defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_DIRECT)
static WC_INLINE int wc_s32k3_aes_cb_block(Aes* aes, byte* out,
                                              const byte* in, word32 sz,
                                              int enc, int isCbc);
#endif
#ifdef HAVE_AESGCM
static int      wc_s32k3_gcm_fail(int enc, byte* out, word32 sz, word32 done,
                                  uint32_t rsp);
static WC_INLINE int wc_s32k3_aes_gcm_ex(Aes* aes,
                                            const wc_CryptoInfo* info,
                                            int8_t channel, int8_t streamId);
static WC_NO_INLINE int wc_s32k3_aes_cb_gcm(Aes* aes, wc_CryptoInfo* info);
#endif
static Aes*     wc_s32k3_cipher_aes(const wc_CryptoInfo* info);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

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

int wc_S32K3_CryptoCb_Aes(wc_CryptoInfo* info)
{
    Aes* aes;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    aes = wc_s32k3_cipher_aes(info);
    if (aes != NULL && aes->idLen != 0U && aes->idLen != WC_HSE_ID_MIN_LEN) {
        /* Reject malformed non-zero IDs fail-closed across all AES modes. */
        return BAD_FUNC_ARG;
    }
    if (aes != NULL && aes->idLen == WC_HSE_ID_MIN_LEN &&
        (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
        /* Mark skip-import key unset so any SW fallback fails closed. */
        aes->keyInstalled = 0;
    }

    switch (info->cipher.type) {
#ifdef HAVE_AES_CBC
        case WC_CIPHER_AES_CBC:
            return wc_s32k3_aes_cb_block(aes, info->cipher.aescbc.out,
                                         info->cipher.aescbc.in,
                                         info->cipher.aescbc.sz,
                                         info->cipher.enc,
                                         WC_HSE_AES_BLOCK_CBC);
#endif
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
        case WC_CIPHER_AES_ECB:
            return wc_s32k3_aes_cb_block(aes, info->cipher.aesecb.out,
                                         info->cipher.aesecb.in,
                                         info->cipher.aesecb.sz,
                                         info->cipher.enc,
                                         WC_HSE_AES_BLOCK_ECB);
#endif
#ifdef HAVE_AESGCM
        case WC_CIPHER_AES_GCM:
            return wc_s32k3_aes_cb_gcm(aes, info);
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#ifdef HAVE_AESGCM
static int wc_HSE_IsValidGcmTagLen(uint32_t tagLen)
{
    if (tagLen < (uint32_t)WOLFSSL_MIN_AUTH_TAG_SZ) {
        return 0;
    }
#if (WOLFSSL_MIN_AUTH_TAG_SZ <= 8)
    if (tagLen == WC_HSE_GCM_TAG_LEN_4 || tagLen == WC_HSE_GCM_TAG_LEN_8) {
        return 1;
    }
#endif
    return (tagLen >= WC_HSE_GCM_TAG_LEN_12 &&
            tagLen <= WC_HSE_GCM_TAG_LEN_16);
}
#endif

static int wc_HSE_IsValidCipherDir(uint8_t cipherDir)
{
    return (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT ||
            cipherDir == WC_HSE_CIPHER_DIR_DECRYPT);
}

#ifdef HAVE_AESGCM
static uint8_t wc_HSE_AeadDirCode(uint8_t cipherDir)
{
    if (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT) {
        return WC_HSE_AEAD_DIR_ENC;
    }
    return WC_HSE_AEAD_DIR_DEC;
}
#endif

#if defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESGCM)
static uint8_t wc_HSE_CipherDirFromEnc(int enc)
{
    if (enc != 0) {
        return WC_HSE_CIPHER_DIR_ENCRYPT;
    }
    return WC_HSE_CIPHER_DIR_DECRYPT;
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Select AES DMA path: BOUNCE, NATIVE, or INVALID. */
static int wc_HSE_AesSelectBounce(int canZeroCopy, int mode)
{
#ifdef WC_HSE_NO_ALLOC
    (void)mode;
    if (!canZeroCopy) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_NATIVE;
#else
    if (mode == WC_HSE_DMA_MODE_BOUNCE) {
        return WC_HSE_DMA_PATH_BOUNCE;
    }
    if (canZeroCopy) {
        return WC_HSE_DMA_PATH_NATIVE;
    }
    if (mode == WC_HSE_DMA_MODE_NATIVE) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_BOUNCE;
#endif
}

static void wc_HSE_CleanInOut(const uint8_t* pIn, uint8_t* pOut, uint32_t len)
{
    wc_HSE_CleanRange(pIn, len);
    if (pOut != pIn) {
        wc_HSE_CleanRange(pOut, len);
    }
    return;
}

static void wc_HSE_AesPrepNative(const uint8_t* pIV, const uint8_t* pInput,
                                 uint32_t inputLen, uint8_t* pOutput,
                                 const uint8_t** dmaIV, const void** userBuf,
                                 uint8_t** userWipe, uint32_t* userWipeLen)
{
    *dmaIV = pIV;
    if (pIV != NULL) {
        wc_HSE_CleanRange(pIV, WC_AES_BLOCK_SIZE);
    }
    wc_HSE_CleanInOut(pInput, pOutput, inputLen);
    *userBuf = pOutput;
    *userWipe = pOutput;
    *userWipeLen = inputLen;
    return;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#ifdef HAVE_AESGCM
static WC_INLINE void wc_HSE_AeadPostSend(int sendRet, int dmaPath,
                                    int isEnc, uint8_t* hseBuf,
                                    uint32_t ownedSz,
                                    const uint8_t* dmaOut,
                                    const uint8_t* dmaTag,
                                    const wc_HSE_AeadIo* io, uint32_t response)
{
    /* 1. Failure: wipe native caller buffers (skip on timeout). */
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_AES_SHOULD_WIPE_NATIVE(sendRet, dmaPath, response)) {
        wc_HSE_WipeDmaOutput(io->pOutput, io->inputLen);
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        wc_HSE_WipeDmaOutput(io->pTag, (uint32_t)(isEnc != 0) * io->tagLen);
#else
        if (isEnc != 0 && io->pTag != NULL && io->tagLen > 0U) {
            wc_ForceZero(io->pTag, io->tagLen);
        }
#endif
        return;
    }
#else
    (void)dmaPath;
    (void)response;
#endif
    if (sendRet != 0) {
        return;
    }

    /* 2. Native success: invalidate caller output, copy bounced tag. */
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_AES_IS_NATIVE(dmaPath) && io->inputLen > 0U) {
        WC_HSE_CACHE_INVALIDATE(io->pOutput, io->inputLen);
    }
#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
    if (WC_HSE_AES_IS_NATIVE(dmaPath) && isEnc) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, WC_HSE_AES_ALIGN_UP(ownedSz));
        XMEMCPY(io->pTag, dmaTag, io->tagLen);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)hseBuf;
    (void)ownedSz;
    (void)dmaOut;
    (void)dmaTag;
    (void)isEnc;
    return;
#else
    if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
        return;
    }
#endif
#endif

    /* 3. Bounce success: invalidate bounce buffer and copy results out. */
#ifndef WC_HSE_NO_ALLOC
    WC_HSE_CACHE_INVALIDATE(hseBuf, WC_HSE_AES_ALIGN_UP(ownedSz));
    if (io->inputLen > 0U) {
        XMEMCPY(io->pOutput, dmaOut, io->inputLen);
    }
    if (isEnc) {
        XMEMCPY(io->pTag, dmaTag, io->tagLen);
    }
#endif
    return;
}
#endif /* HAVE_AESGCM */

#ifdef WC_HSE_ZERO_COPY_ENABLED
static void wc_HSE_AesFinishOp(uint8_t muInstance, int8_t channel,
                               volatile wc_hseSrvDescriptor_t* srvDesc,
                               uint8_t* ownedBuf, uint32_t ownedSz,
                               void* heap, const void* userBuf,
                               uint8_t* userWipe, uint32_t userWipeLen,
                               uint32_t response)
{
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, channel, srvDesc, ownedBuf,
                                     ownedSz, heap, userBuf, userWipe,
                                     userWipeLen);
        return;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(ownedBuf, ownedSz, heap);
    return;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static void wc_HSE_FillAesReq(volatile wc_hseSrvDescriptor_t* srvDesc,
                              uint32_t keyHandle, uint8_t mode,
                              uint8_t cipherDir, const uint8_t* pIV,
                              const uint8_t* pInput, uint32_t inputLen,
                              uint8_t* pOutput)
{
    srvDesc->hseSrv.symCipherReq.accessMode =
        WC_HSE_CIPHER_ACCESS_ONE_PASS;
    srvDesc->hseSrv.symCipherReq.streamId        = WC_HSE_STREAM_ID_UNUSED;
    srvDesc->hseSrv.symCipherReq.cipherAlgo      = WC_HSE_CIPHER_ALGO_AES;
    srvDesc->hseSrv.symCipherReq.cipherBlockMode = mode;
    srvDesc->hseSrv.symCipherReq.cipherDir       = cipherDir;
    srvDesc->hseSrv.symCipherReq.sgtOption       = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.symCipherReq.keyHandle       = keyHandle;
    srvDesc->hseSrv.symCipherReq.pIV             = WC_HSE_AES_HOST_ADDR(pIV);
    srvDesc->hseSrv.symCipherReq.inputLength     = inputLen;
    srvDesc->hseSrv.symCipherReq.pInput          = WC_HSE_AES_HOST_ADDR(pInput);
    srvDesc->hseSrv.symCipherReq.pOutput         =
        WC_HSE_AES_HOST_ADDR(pOutput);
    return;
}

static uint32_t wc_HSE_CheckAesArgs(wc_HSE_Context_t* hseCtx, uint8_t mode,
                                    uint8_t cipherDir, const uint8_t* pIV,
                                    const uint8_t* pInput, uint32_t inputLen,
                                    uint8_t* pOutput, uint32_t* pOutputLen)
{
    if (hseCtx == NULL || pInput == NULL || pOutput == NULL ||
        pOutputLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (mode == WC_HSE_CIPHER_BLOCK_MODE_CBC && pIV == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (!wc_HSE_IsValidCipherDir(cipherDir)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (inputLen == 0U || (inputLen % WC_AES_BLOCK_SIZE) != 0U ||
        *pOutputLen < inputLen) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

#ifndef WC_HSE_NO_ALLOC
static WC_INLINE uint32_t wc_HSE_AesPrepBounce(
                                     const uint8_t* pIV, const uint8_t* pInput,
                                     uint32_t inputLen, void* heap,
                                     uint8_t** hseBuf, uint32_t* ownedSz,
                                     const uint8_t** dmaIV,
                                     const uint8_t** dmaIn, uint8_t** dmaOut)
{
    uint32_t ivSz = 0U;
    uint32_t padded;
    uint8_t* buf;

    if (pIV != NULL) {
        ivSz = (uint32_t)WC_AES_BLOCK_SIZE;
    }
    if (inputLen > (UINT32_MAX - ivSz) / 2U ||
        (inputLen == 0U && ivSz == 0U)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *ownedSz = ivSz + inputLen + inputLen;
    buf = (uint8_t*)wc_HSE_DmaAlloc(*ownedSz, heap, &padded);
    if (buf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *hseBuf = buf;
    *dmaIV = NULL;
    if (pIV != NULL) {
        XMEMCPY(buf, pIV, ivSz);
        *dmaIV = buf;
    }
    if (inputLen > 0U) {
        XMEMCPY(buf + ivSz, pInput, inputLen);
    }
    *dmaIn = buf + ivSz;
    *dmaOut = buf + ivSz + inputLen;
    wc_HSE_CleanRange(buf, padded);
    return WC_HSE_SRV_RSP_OK;
}
#endif

uint32_t wc_HSE_Aes_Run(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                        int8_t requestedCh, uint8_t blkMode,
                        uint8_t cipherDir, const uint8_t* pIV,
                        const uint8_t* pInput, uint32_t inputLen,
                        uint8_t* pOutput, uint32_t* pOutputLen,
                        int dmaMode, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    const uint8_t* dmaIV = NULL;
    const uint8_t* dmaIn = pInput;
    uint8_t*       dmaOut = pOutput;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    const void*    userBuf = NULL;
    uint8_t*       userWipe = NULL;
    uint32_t       userWipeLen = 0U;
#endif
    uint32_t       ownedSz = 0U;
    uint32_t       response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int            canZc = 0;
    int            dmaPath;
    int            sendRet;

    response = wc_HSE_CheckAesArgs(hseCtx, blkMode, cipherDir, pIV, pInput,
                                   inputLen, pOutput, pOutputLen);
    if (response != WC_HSE_SRV_RSP_OK ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    canZc = (pIV == NULL || wc_HSE_CanDmaIn(pIV, WC_AES_BLOCK_SIZE)) &&
            wc_HSE_CanDmaIn(pInput, inputLen) &&
            wc_HSE_CanDma(pOutput, inputLen);
    dmaPath = wc_HSE_AesSelectBounce(canZc, dmaMode);
    if (dmaPath < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)canZc;
    (void)dmaMode;
    dmaPath = WC_HSE_DMA_PATH_BOUNCE;
#endif

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_SYM_CIPHER, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
            wc_ForceZero(pOutput, inputLen);
        }
#endif
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_NO_ALLOC
    wc_HSE_AesPrepNative(pIV, pInput, inputLen, pOutput, &dmaIV, &userBuf,
                         &userWipe, &userWipeLen);
    response = WC_HSE_SRV_RSP_OK;
#elif defined(WC_HSE_ZERO_COPY_ENABLED)
    if (WC_HSE_AES_IS_BOUNCE(dmaPath)) {
        response = wc_HSE_AesPrepBounce(pIV, pInput, inputLen, heap, &hseBuf,
                                        &ownedSz, &dmaIV, &dmaIn, &dmaOut);
    }
    else {
        wc_HSE_AesPrepNative(pIV, pInput, inputLen, pOutput, &dmaIV, &userBuf,
                             &userWipe, &userWipeLen);
        response = WC_HSE_SRV_RSP_OK;
    }
#else
    response = wc_HSE_AesPrepBounce(pIV, pInput, inputLen, heap, &hseBuf,
                                    &ownedSz, &dmaIV, &dmaIn, &dmaOut);
#endif
    if (response != WC_HSE_SRV_RSP_OK) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
            wc_ForceZero(pOutput, inputLen);
        }
#endif
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return response;
    }

    wc_HSE_FillAesReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx), blkMode,
                      cipherDir, dmaIV, dmaIn, inputLen, dmaOut);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_AES_SHOULD_WIPE_NATIVE(sendRet, dmaPath, response)) {
        wc_HSE_WipeDmaOutput(pOutput, inputLen);
    }
#endif
#ifndef WC_HSE_NO_ALLOC
    if (WC_HSE_AES_BOUNCE_SUCCEEDED(sendRet, dmaPath)) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, WC_HSE_AES_ALIGN_UP(ownedSz));
        XMEMCPY(pOutput, dmaOut, inputLen);
        *pOutputLen = inputLen;
    }
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_AES_NATIVE_SUCCEEDED(sendRet, dmaPath)) {
        WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
        *pOutputLen = inputLen;
    }
    wc_HSE_AesFinishOp(muInstance, requestedCh, srvDesc, hseBuf, ownedSz, heap,
                       userBuf, userWipe, userWipeLen, response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT && WC_HSE_AES_IS_NATIVE(dmaPath)) {
        wc_HSE_AbandonAddUser(muInstance, requestedCh, pInput);
        wc_HSE_AbandonAddUser(muInstance, requestedCh, pIV);
    }
#else
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, hseBuf,
                               ownedSz, heap, response);
#endif
    return response;
}

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_Aes_AutoRun(wc_HSE_Context_t* hseCtx, uint8_t blkMode,
                            uint8_t cipherDir, const uint8_t* pIV,
                            const uint8_t* pInput, uint32_t inputLen,
                            uint8_t* pOutput, uint32_t* pOutputLen,
                            int dmaMode)
{
    int8_t   channel;
    uint32_t ret;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    int      canZc;
    int      dmaPath;
#endif

    ret = wc_HSE_CheckAesArgs(hseCtx, blkMode, cipherDir, pIV, pInput,
                              inputLen, pOutput, pOutputLen);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    canZc = (pIV == NULL || wc_HSE_CanDmaIn(pIV, WC_AES_BLOCK_SIZE)) &&
            wc_HSE_CanDmaIn(pInput, inputLen) &&
            wc_HSE_CanDma(pOutput, inputLen);
    dmaPath = wc_HSE_AesSelectBounce(canZc, dmaMode);
    if (dmaPath < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#endif
    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
            wc_ForceZero(pOutput, inputLen);
        }
#endif
        return ret;
    }
    ret = wc_HSE_Aes_Run(hseCtx, WC_HSE_MU_DEFAULT, channel, blkMode,
                         cipherDir, pIV, pInput, inputLen, pOutput, pOutputLen,
                         dmaMode, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */

#ifdef HAVE_AESGCM
static uint32_t wc_HSE_PrepareAeadArgs(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance,
                                       wc_HSE_AeadIo* io)
{
    /* Complete the caller's phase-specific request before DMA selection. */
    if (io->accessMode != WC_HSE_ACCESS_MODE_ONE_PASS &&
        io->streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (io->accessMode == WC_HSE_ACCESS_MODE_UPDATE ||
        io->accessMode == WC_HSE_ACCESS_MODE_FINISH) {
        io->pIV = NULL;
        io->ivLen = 0U;
        io->pAAD = NULL;
        io->aadLen = 0U;
    }
    if (io->accessMode == WC_HSE_ACCESS_MODE_UPDATE) {
        io->pTag = NULL;
        io->tagLen = 0U;
        if (io->pInput == NULL || io->pOutput == NULL || io->inputLen == 0U ||
            (io->inputLen % WC_AES_BLOCK_SIZE) != 0U) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        return WC_HSE_SRV_RSP_OK;
    }
    if (!wc_HSE_IsValidCipherDir(io->cipherDir)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (io->accessMode == WC_HSE_ACCESS_MODE_START ||
        io->accessMode == WC_HSE_ACCESS_MODE_ONE_PASS) {
        if (hseCtx == NULL || io->pIV == NULL || io->ivLen == 0U ||
            (io->aadLen > 0U && io->pAAD == NULL)) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        if (io->accessMode == WC_HSE_ACCESS_MODE_START) {
            io->pInput = NULL;
            io->inputLen = 0U;
            io->pOutput = NULL;
            io->pTag = NULL;
            io->tagLen = 0U;
            return WC_HSE_SRV_RSP_OK;
        }
    }
    else if (io->accessMode != WC_HSE_ACCESS_MODE_FINISH) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (io->pTag == NULL || !wc_HSE_IsValidGcmTagLen(io->tagLen) ||
        (io->inputLen > 0U && (io->pInput == NULL || io->pOutput == NULL))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (io->accessMode == WC_HSE_ACCESS_MODE_FINISH &&
        s_aeadStreamDir[muInstance][io->streamId] !=
            wc_HSE_AeadDirCode(io->cipherDir)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

#ifndef WC_HSE_NO_ALLOC
static WC_INLINE uint32_t wc_HSE_AeadPrepBounce(
                                      volatile wc_hseSrvDescriptor_t* srvDesc,
                                      const wc_HSE_AeadIo* io,
                                      int isEnc, void* heap, uint8_t** hseBuf,
                                      uint32_t* ownedSz, const uint8_t** dmaOut,
                                      const uint8_t** dmaTag)
{
    uint32_t padded;
    uint32_t total;
    uint8_t* p;

    if (io->aadLen > UINT32_MAX - io->ivLen ||
        io->tagLen > UINT32_MAX - io->ivLen - io->aadLen) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    total = io->ivLen + io->aadLen + io->tagLen;
    if (io->inputLen > (UINT32_MAX - total) / 2U ||
        (total == 0U && io->inputLen == 0U)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    total += io->inputLen + io->inputLen;
    p = (uint8_t*)wc_HSE_DmaAlloc(total, heap, &padded);
    if (p == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *hseBuf = p;
    *ownedSz = total;
    if (io->ivLen > 0U) {
        if (io->pIV != NULL) {
            XMEMCPY(p, io->pIV, io->ivLen);
        }
        srvDesc->hseSrv.aeadReq.pIV = WC_HSE_AES_HOST_ADDR(p);
        p += io->ivLen;
    }
    if (io->aadLen > 0U) {
        if (io->pAAD != NULL) {
            XMEMCPY(p, io->pAAD, io->aadLen);
        }
        srvDesc->hseSrv.aeadReq.pAAD = WC_HSE_AES_HOST_ADDR(p);
        p += io->aadLen;
    }
    if (io->inputLen > 0U) {
        if (io->pInput != NULL) {
            XMEMCPY(p, io->pInput, io->inputLen);
        }
        srvDesc->hseSrv.aeadReq.pInput = WC_HSE_AES_HOST_ADDR(p);
        p += io->inputLen;
        srvDesc->hseSrv.aeadReq.pOutput = WC_HSE_AES_HOST_ADDR(p);
        *dmaOut = p;
        p += io->inputLen;
    }
    if (io->tagLen > 0U) {
        if (!isEnc && io->pTag != NULL) {
            XMEMCPY(p, io->pTag, io->tagLen);
        }
        srvDesc->hseSrv.aeadReq.pTag = WC_HSE_AES_HOST_ADDR(p);
        *dmaTag = p;
    }
    wc_HSE_CleanRange(*hseBuf, padded);
    return WC_HSE_SRV_RSP_OK;
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Auto-channel callers must check DMA eligibility before acquisition too. */
static int wc_HSE_AeadSelectPath(const wc_HSE_AeadIo* io, int isEnc,
                                 int dmaMode)
{
    uint32_t checkLen = io->tagLen;
    int canZc;
    int tagOk = 1;

#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
    if (isEnc) {
        /* The output tag uses an isolated line even in native mode. */
        checkLen = 0U;
    }
#else
    (void)isEnc;
#endif
    if (checkLen > 0U) {
        tagOk = wc_HSE_CanDmaIn(io->pTag, checkLen);
    }
    canZc = tagOk &&
            (io->ivLen == 0U || wc_HSE_CanDmaIn(io->pIV, io->ivLen)) &&
            (io->aadLen == 0U || wc_HSE_CanDmaIn(io->pAAD, io->aadLen)) &&
            (io->inputLen == 0U || (wc_HSE_CanDmaIn(io->pInput, io->inputLen) &&
                                wc_HSE_CanDma(io->pOutput, io->inputLen)));
    return wc_HSE_AesSelectBounce(canZc, dmaMode);
}

static void wc_HSE_AeadWipeNative(const wc_HSE_AeadIo* io, int isEnc)
{
    if (io->inputLen > 0U) {
        wc_ForceZero(io->pOutput, io->inputLen);
    }
    if (isEnc) {
        wc_ForceZero(io->pTag, io->tagLen);
    }
}
#endif

uint32_t wc_HSE_Aead_Run(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                         int8_t requestedCh, wc_HSE_AeadIo* io,
                         void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    const uint8_t* dmaOut = NULL;
    const uint8_t* dmaTag = NULL;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    const void*    userBuf = NULL;
    uint8_t*       userWipe = NULL;
    uint32_t       userWipeLen = 0U;
#endif
    uint32_t       ownedSz = 0U;
    uint32_t       response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int            isEnc;
    int            dmaPath;
    int            sendRet;

    if (wc_HSE_BadMuCh(muInstance, requestedCh) ||
        wc_HSE_PrepareAeadArgs(hseCtx, muInstance, io) != WC_HSE_SRV_RSP_OK) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    isEnc = (io->tagLen > 0U && io->cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT);

#ifdef WC_HSE_ZERO_COPY_ENABLED
    dmaPath = wc_HSE_AeadSelectPath(io, isEnc, io->dmaMode);
    if (dmaPath < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)io->dmaMode;
    dmaPath = WC_HSE_DMA_PATH_BOUNCE;
#endif

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
            wc_HSE_AeadWipeNative(io, isEnc);
        }
#endif
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode     = io->accessMode;
    srvDesc->hseSrv.aeadReq.streamId       = io->streamId;
    srvDesc->hseSrv.aeadReq.authCipherMode = WC_HSE_AUTH_CIPHER_MODE_GCM;
    srvDesc->hseSrv.aeadReq.cipherDir      = io->cipherDir;
    if (hseCtx != NULL) {
        srvDesc->hseSrv.aeadReq.keyHandle =
            wc_hse_context_get_keyhandle(hseCtx);
    }
    srvDesc->hseSrv.aeadReq.ivLength       = io->ivLen;
    srvDesc->hseSrv.aeadReq.aadLength      = io->aadLen;
    srvDesc->hseSrv.aeadReq.sgtOption      = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.aeadReq.inputLength    = io->inputLen;
    srvDesc->hseSrv.aeadReq.tagLength      = io->tagLen;

#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
        if (io->ivLen > 0U) {
            wc_HSE_CleanRange(io->pIV, io->ivLen);
            srvDesc->hseSrv.aeadReq.pIV = WC_HSE_AES_HOST_ADDR(io->pIV);
            userBuf = io->pIV;
        }
        if (io->aadLen > 0U) {
            wc_HSE_CleanRange(io->pAAD, io->aadLen);
            srvDesc->hseSrv.aeadReq.pAAD = WC_HSE_AES_HOST_ADDR(io->pAAD);
        }
        if (io->tagLen > 0U && !isEnc && io->ivLen == 0U) {
            userBuf = io->pTag;
        }
        if (io->inputLen > 0U) {
            srvDesc->hseSrv.aeadReq.pInput = WC_HSE_AES_HOST_ADDR(io->pInput);
            srvDesc->hseSrv.aeadReq.pOutput = WC_HSE_AES_HOST_ADDR(io->pOutput);
            wc_HSE_CleanInOut(io->pInput, io->pOutput, io->inputLen);
            userBuf = io->pOutput;
            userWipe = io->pOutput;
            userWipeLen = io->inputLen;
        }
        if (io->tagLen > 0U) {
            dmaTag = io->pTag;
#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
            /* Isolate the output tag before invalidating its cache line. */
            if (isEnc) {
                uint32_t cleanSz;
                hseBuf = wc_HSE_BounceAcquire(muInstance, requestedCh,
                                               io->tagLen, heap, &cleanSz);
                if (hseBuf == NULL) {
                    wc_HSE_AeadWipeNative(io, isEnc);
                    wc_HSE_Cleanup_ex(srvDesc, heap);
                    return WC_HSE_SRV_RSP_INVALID_PARAM;
                }
                dmaTag = hseBuf;
                ownedSz = WC_HSE_BOUNCE_ABANDON_SZ(io->tagLen);
            }
            else {
                wc_HSE_CleanRange(io->pTag, io->tagLen);
            }
#else
            wc_HSE_CleanRange(io->pTag, io->tagLen);
            if (isEnc && io->inputLen == 0U) {
                userBuf = io->pTag;
                userWipe = io->pTag;
                userWipeLen = io->tagLen;
            }
#endif
            srvDesc->hseSrv.aeadReq.pTag = WC_HSE_AES_HOST_ADDR(dmaTag);
        }
    }
#ifndef WC_HSE_NO_ALLOC
    else
#endif
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#ifndef WC_HSE_NO_ALLOC
    {
        response = wc_HSE_AeadPrepBounce(srvDesc, io, isEnc,
                                         heap, &hseBuf, &ownedSz, &dmaOut,
                                         &dmaTag);
        if (response != WC_HSE_SRV_RSP_OK) {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            return response;
        }
    }
#endif

    if (io->accessMode == WC_HSE_ACCESS_MODE_START) {
        s_aeadStreamDir[muInstance][io->streamId] = WC_HSE_AEAD_DIR_NONE;
    }
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (io->accessMode == WC_HSE_ACCESS_MODE_START && sendRet == 0) {
        s_aeadStreamDir[muInstance][io->streamId] =
            wc_HSE_AeadDirCode(io->cipherDir);
    }
    if (io->accessMode == WC_HSE_ACCESS_MODE_FINISH) {
        s_aeadStreamDir[muInstance][io->streamId] = WC_HSE_AEAD_DIR_NONE;
    }
    if (io->inputLen > 0U || isEnc) {
        wc_HSE_AeadPostSend(sendRet, dmaPath, isEnc, hseBuf, ownedSz,
                            dmaOut, dmaTag, io, response);
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
            hseBuf, ownedSz, heap, userBuf, userWipe, userWipeLen);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, ownedSz, heap);
    }
    if (response == WC_HSE_SRV_RSP_TIMEOUT && WC_HSE_AES_IS_NATIVE(dmaPath)) {
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        if (isEnc && io->inputLen > 0U && io->tagLen > 0U) {
            wc_HSE_AbandonSetUser2(muInstance, requestedCh, io->pTag, io->pTag,
                                   io->tagLen);
        }
#endif
        if (io->ivLen > 0U) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, io->pIV);
        }
        if (io->aadLen > 0U) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, io->pAAD);
        }
        if (io->inputLen > 0U) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, io->pInput);
        }
        if (io->tagLen > 0U && !isEnc) {
            wc_HSE_AbandonAddUser(muInstance, requestedCh, io->pTag);
        }
    }
#else
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, hseBuf,
                               ownedSz, heap, response);
#endif
    return response;
}

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_Aead_AutoRun(wc_HSE_Context_t* hseCtx,
                             wc_HSE_AeadIo* io)
{
    int8_t   channel;
    uint32_t ret;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    int      isEnc;
    int      dmaPath;
#endif

    ret = wc_HSE_PrepareAeadArgs(hseCtx, WC_HSE_MU_DEFAULT, io);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    isEnc = (io->tagLen > 0U && io->cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT);
    dmaPath = wc_HSE_AeadSelectPath(io, isEnc, io->dmaMode);
    if (dmaPath < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#endif
    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (WC_HSE_AES_IS_NATIVE(dmaPath)) {
            wc_HSE_AeadWipeNative(io, isEnc);
        }
#endif
        return ret;
    }
    ret = wc_HSE_Aead_Run(hseCtx, WC_HSE_MU_DEFAULT, channel, io, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */
#endif /* HAVE_AESGCM */

#if defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESGCM)
static int wc_s32k3_aes_check_elig(const Aes* aes, word32 sz, int blockSized)
{
    if (aes->id[WC_HSE_ID_MU] >= (uint8_t)WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (aes->devCtx == NULL || !WC_HSE_AES_VALID_KEY_SZ(aes->keylen)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (blockSized && (sz % WC_AES_BLOCK_SIZE) != 0U) {
        return BAD_LENGTH_E;
    }
    return 0;
}
#endif

#if defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_DIRECT)
static WC_INLINE int wc_s32k3_aes_cb_block(Aes* aes, byte* out,
                                              const byte* in, word32 sz,
                                              int enc, int isCbc)
{
    int      ret;
    int8_t   channel;
    int8_t   streamId;
    uint32_t rsp;
    uint32_t outputLen;
    word32   offset = 0U;
    word32   chunk;
    word32   limit = WC_HSE_ECB_CHUNK_SIZE;
    uint8_t  mode = WC_HSE_CIPHER_BLOCK_MODE_ECB;
    uint8_t  dir = wc_HSE_CipherDirFromEnc(enc);
    uint8_t* iv = NULL;
#ifdef HAVE_AES_CBC
    byte origIv[WC_AES_BLOCK_SIZE];
    byte lastCt[WC_AES_BLOCK_SIZE];
#else
    (void)isCbc;
#endif

    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->idLen == 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    ret = wc_s32k3_aes_check_elig(aes, sz, WC_HSE_AES_SZ_BLOCK_ALIGNED);
    if (ret != 0) {
        return ret;
    }
    if (sz == 0U) {
        return 0;
    }
    if (out == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_HSE_AcquireStreamChannel(aes->id[WC_HSE_ID_MU],
                                      WC_HSE_STREAM_NOT_NEEDED, &channel,
                                      &streamId);
    if (ret != 0) {
        return ret;
    }
#ifdef HAVE_AES_CBC
    if (isCbc) {
        mode = WC_HSE_CIPHER_BLOCK_MODE_CBC;
        limit = WC_HSE_CBC_CHUNK_SIZE;
        iv = (uint8_t*)aes->reg;
        XMEMCPY(origIv, iv, sizeof(origIv));
        XMEMSET(lastCt, 0, sizeof(lastCt));
    }
#endif
    while (offset < sz) {
        chunk = sz - offset;
        if (chunk > limit) {
            chunk = limit;
        }
#ifdef HAVE_AES_CBC
        /* Save the ciphertext before an in-place decrypt overwrites it. */
        if (isCbc && !enc) {
            XMEMCPY(lastCt, in + offset + chunk - WC_AES_BLOCK_SIZE,
                    sizeof(lastCt));
        }
#endif
        outputLen = chunk;
        rsp = wc_HSE_Aes_Run((wc_HSE_Context_t*)aes->devCtx,
            aes->id[WC_HSE_ID_MU], channel, mode, dir, iv, in + offset,
            chunk, out + offset, &outputLen, WC_HSE_AES_CRYPTOCB_MODE,
            aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
#ifdef HAVE_AES_CBC
            if (isCbc && rsp != WC_HSE_SRV_RSP_TIMEOUT) {
                XMEMCPY(iv, origIv, sizeof(origIv));
            }
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
            if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
                uint8_t mu = aes->id[WC_HSE_ID_MU];

                if (iv != NULL) {
                    wc_HSE_AbandonAddUser(mu, channel, aes);
                }
                if (offset > 0U) {
                    wc_HSE_AbandonAddUser(mu, channel, out);
                    wc_HSE_AbandonAddUser(mu, channel, in);
                }
            }
#endif
            if (offset > 0U) {
                wc_ForceZero(out, offset);
            }
            ret = wc_HSE_MapRsp(rsp);
            break;
        }
        offset += chunk;
#ifdef HAVE_AES_CBC
        if (isCbc) {
            if (enc) {
                XMEMCPY(iv, out + offset - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
            }
            else {
                XMEMCPY(iv, lastCt, sizeof(lastCt));
            }
        }
#endif
    }
#ifdef HAVE_AES_CBC
    if (isCbc) {
        wc_ForceZero(origIv, sizeof(origIv));
        wc_ForceZero(lastCt, sizeof(lastCt));
    }
#endif
    wc_HSE_ReleaseStreamChannel(aes->id[WC_HSE_ID_MU],
                                WC_HSE_STREAM_NOT_NEEDED, channel, streamId,
                                ret);
    return ret;
}
#endif

#ifdef HAVE_AESGCM
static int wc_s32k3_gcm_fail(int enc, byte* out, word32 sz, word32 done,
                             uint32_t rsp)
{
    word32 wipeSz = sz;

    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        wipeSz = done;
    }
    if (!enc && out != NULL && wipeSz > 0U) {
        wc_ForceZero(out, wipeSz);
    }
    if (rsp == WC_HSE_SRV_RSP_VERIFY_FAILED) {
        return AES_GCM_AUTH_E;
    }
    return wc_HSE_MapRsp(rsp);
}

static WC_INLINE int wc_s32k3_aes_gcm_ex(Aes* aes,
                                            const wc_CryptoInfo* info,
                                            int8_t channel, int8_t streamId)
{
    uint32_t       rsp;
    wc_HSE_AeadIo  io;
    int            enc = info->cipher.enc;
    uint8_t        dir = wc_HSE_CipherDirFromEnc(enc);
    const byte*    p1;
    const byte*    p2;
    byte*          out;
    word32         n2;
    word32         sz;
    word32         chunk;
    word32         remaining;
    word32         offset = 0U;
    uint8_t        mode;
    int            isLast;

    XMEMSET(&io, 0, sizeof(io));
    if (enc) {
        io.pIV = info->cipher.aesgcm_enc.iv;
        io.ivLen = info->cipher.aesgcm_enc.ivSz;
        io.pAAD = info->cipher.aesgcm_enc.authIn;
        io.aadLen = info->cipher.aesgcm_enc.authInSz;
        out = info->cipher.aesgcm_enc.out;
        sz  = info->cipher.aesgcm_enc.sz;
        p1 = info->cipher.aesgcm_enc.in;
        p2 = info->cipher.aesgcm_enc.authTag;
        n2 = info->cipher.aesgcm_enc.authTagSz;
    }
    else {
        io.pIV = info->cipher.aesgcm_dec.iv;
        io.ivLen = info->cipher.aesgcm_dec.ivSz;
        io.pAAD = info->cipher.aesgcm_dec.authIn;
        io.aadLen = info->cipher.aesgcm_dec.authInSz;
        out = info->cipher.aesgcm_dec.out;
        sz  = info->cipher.aesgcm_dec.sz;
        p1 = info->cipher.aesgcm_dec.in;
        p2 = info->cipher.aesgcm_dec.authTag;
        n2 = info->cipher.aesgcm_dec.authTagSz;
    }
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = (uint8_t)streamId;
    io.cipherDir = dir;
    io.dmaMode = WC_HSE_AES_CRYPTOCB_MODE;
    rsp = wc_HSE_Aead_Run((wc_HSE_Context_t*)aes->devCtx,
        aes->id[WC_HSE_ID_MU], channel, &io, aes->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_s32k3_gcm_fail(enc, out, sz, 0U, rsp);
    }

    remaining = sz;
    do {
        isLast   = (remaining <= WC_HSE_AEAD_CHUNK_SIZE);
        chunk    = WC_HSE_AEAD_CHUNK_SIZE;
        mode     = WC_HSE_ACCESS_MODE_UPDATE;
        if (isLast) {
            chunk = remaining;
            mode = WC_HSE_ACCESS_MODE_FINISH;
            io.pTag = (byte*)p2;
            io.tagLen = n2;
        }
        if (chunk > 0U) {
            io.pInput = p1 + offset;
            io.pOutput = out + offset;
        }
        io.inputLen = chunk;
        io.accessMode = mode;
        rsp = wc_HSE_Aead_Run(NULL, aes->id[WC_HSE_ID_MU], channel, &io,
            aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
#ifdef WC_HSE_ZERO_COPY_ENABLED
            if (rsp == WC_HSE_SRV_RSP_TIMEOUT && offset > 0U && chunk > 0U) {
                wc_HSE_AbandonAddUser(aes->id[WC_HSE_ID_MU], channel, out);
                wc_HSE_AbandonAddUser(aes->id[WC_HSE_ID_MU], channel, p1);
            }
#endif
            return wc_s32k3_gcm_fail(enc, out, sz, offset, rsp);
        }
        offset    += chunk;
        remaining -= chunk;
    } while (!isLast);
    return 0;
}

static WC_NO_INLINE int wc_s32k3_aes_cb_gcm(Aes* aes, wc_CryptoInfo* info)
{
    word32 gSz;
    word32 gTagSz;
    word32 gAadSz;
    int    badArgs;
    int    ret;
    int    hasSwKey;
    int8_t channel;
    int8_t streamId;

    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->idLen == 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->cipher.enc) {
        badArgs = WC_HSE_GCM_ARGS_INVALID(&info->cipher.aesgcm_enc);
        gSz     = info->cipher.aesgcm_enc.sz;
        gTagSz  = info->cipher.aesgcm_enc.authTagSz;
        gAadSz  = info->cipher.aesgcm_enc.authInSz;
    }
    else {
        badArgs = WC_HSE_GCM_ARGS_INVALID(&info->cipher.aesgcm_dec);
        gSz     = info->cipher.aesgcm_dec.sz;
        gTagSz  = info->cipher.aesgcm_dec.authTagSz;
        gAadSz  = info->cipher.aesgcm_dec.authInSz;
    }
    if (badArgs) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_aes_check_elig(aes, gSz, 0);
    if (ret != 0) {
        return ret;
    }
    hasSwKey = (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U;
    if (hasSwKey) {
        byte hOr = 0U;
        word32 hi;
        for (hi = 0U; hi < WC_AES_BLOCK_SIZE; hi++) {
            hOr |= aes->gcm.H[hi];
        }
        hasSwKey = (hOr != 0U);
    }
    /* Bound AAD bounce size; fall back to SW if GCM schedule exists. */
    if (gAadSz > WC_HSE_AEAD_CHUNK_SIZE && hasSwKey) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (gAadSz > WC_HSE_AEAD_CHUNK_SIZE) {
        return BAD_LENGTH_E;
    }
    if (!wc_HSE_IsValidGcmTagLen(gTagSz) && hasSwKey) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (!wc_HSE_IsValidGcmTagLen(gTagSz)) {
        return BAD_FUNC_ARG;
    }

    ret = wc_HSE_AcquireStreamChannel(aes->id[WC_HSE_ID_MU],
                                      WC_HSE_STREAM_NEEDED, &channel,
                                      &streamId);
    if (ret != 0) {
        if (!info->cipher.enc && info->cipher.aesgcm_dec.out != NULL &&
            gSz > 0U) {
            wc_ForceZero(info->cipher.aesgcm_dec.out, gSz);
        }
        return ret;
    }
    ret = wc_s32k3_aes_gcm_ex(aes, info, channel, streamId);
    s_aeadStreamDir[aes->id[WC_HSE_ID_MU]][streamId] = WC_HSE_AEAD_DIR_NONE;
    wc_HSE_ReleaseStreamChannel(aes->id[WC_HSE_ID_MU], WC_HSE_STREAM_NEEDED,
                                channel, streamId, ret);
    return ret;
}
#endif /* HAVE_AESGCM */

static Aes* wc_s32k3_cipher_aes(const wc_CryptoInfo* info)
{
    switch (info->cipher.type) {
#ifdef HAVE_AES_CBC
        case WC_CIPHER_AES_CBC:
            return info->cipher.aescbc.aes;
#endif
#ifdef HAVE_AESGCM
        case WC_CIPHER_AES_GCM:
            if (info->cipher.enc) {
                return info->cipher.aesgcm_enc.aes;
            }
            return info->cipher.aesgcm_dec.aes;
#endif
#ifdef HAVE_AESCCM
        case WC_CIPHER_AES_CCM:
            if (info->cipher.enc) {
                return info->cipher.aesccm_enc.aes;
            }
            return info->cipher.aesccm_dec.aes;
#endif
#ifdef WOLFSSL_AES_COUNTER
        case WC_CIPHER_AES_CTR:
            return info->cipher.aesctr.aes;
#endif
#ifdef WOLFSSL_AES_CFB
        case WC_CIPHER_AES_CFB:
            return info->cipher.aescfb.aes;
#endif
#ifdef WOLFSSL_AES_OFB
        case WC_CIPHER_AES_OFB:
            return info->cipher.aesofb.aes;
#endif
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
        case WC_CIPHER_AES_ECB:
            return info->cipher.aesecb.aes;
#endif
#ifdef HAVE_AES_KEYWRAP
        case WC_CIPHER_AES_KEYWRAP:
            return info->cipher.aeskeywrap.aes;
#endif
        default:
            return NULL;
    }
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_AES */
