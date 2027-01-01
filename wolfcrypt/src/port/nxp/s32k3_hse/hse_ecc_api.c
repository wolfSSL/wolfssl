/* hse_ecc_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE ECC (explicit-channel _ex
 * and auto-channel bounce/native entry points). Core ECC + CryptoCB live in
 * hse_ecc.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#ifdef WC_HSE_PUBLIC
/* =============================================================================
 *  File-Scoped Macros
 * ===========================================================================*/

#define WC_HSE_ECC_API_PUB      0
#define WC_HSE_ECC_API_PAIR     1
#define WC_HSE_ECC_NO_PRIV_LEN  0U
#define WC_HSE_ECC_VERIFY_ZERO  0


/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_HSE_EccLoadAuto(wc_HSE_Context_t* hseCtx, ecc_key* key,
                                   uint16_t keyFlags, int isPair);
static WC_NO_INLINE uint32_t wc_HSE_EccOp(const wc_HSE_Context_t* hseCtx,
    uint8_t mu, int requestedCh, uint8_t dir, const uint8_t* hash,
    uint32_t hashLen, void* sigA, uint32_t* lenA, void* sigB, uint32_t* lenB,
    int* result, void* heap, int mode, const ecc_key* key, uint32_t curveSize);
#ifdef WC_HSE_ZERO_COPY_ENABLED
static uint32_t wc_HSE_EccLoadNativeAuto(
    wc_HSE_Context_t* hseCtx, const uint8_t* pPubKey, uint32_t pubKeyLen,
    const uint8_t* pPrivKey, uint32_t privKeyLen, uint16_t keyFlags,
    int wolfCurveId);
#endif

/* =============================================================================
 *  Explicit-Channel (_ex) Public HAL Wrappers
 * ===========================================================================*/

uint32_t wc_HSE_LoadEccPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    ecc_key* key, uint16_t keyFlags, void* heap)
{
    return wc_HSE_EccLoadKey_Run(key, keyFlags, WC_HSE_ECC_API_PUB, heap,
        hseCtx, muInstance, requestedCh);
}

uint32_t wc_HSE_LoadEccKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                  uint8_t muInstance, int8_t requestedCh,
                                  ecc_key* key, uint16_t keyFlags, void* heap)
{
    return wc_HSE_EccLoadKey_Run(key, keyFlags, WC_HSE_ECC_API_PAIR, heap,
        hseCtx, muInstance, requestedCh);
}

uint32_t wc_HSE_EccVerify_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                             int8_t requestedCh, ecc_key* key,
                             const uint8_t* sig, uint32_t sigLen,
                             const uint8_t* hash, uint32_t hashLen,
                             int* result, void* heap)
{
    uint32_t inLen = sigLen;

    return wc_HSE_EccOp(hseCtx, muInstance, requestedCh, WC_HSE_AUTH_DIR_VERIFY,
        hash, hashLen, (void*)sig, &inLen, NULL, NULL, result, heap,
        WC_HSE_ECC_MODE_BOUNCE, key, 0U);
}

uint32_t wc_HSE_EccSign_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                           int8_t requestedCh, ecc_key* key,
                           const uint8_t* hash, uint32_t hashLen, uint8_t* sig,
                           uint32_t* sigLen, void* heap)
{
    return wc_HSE_EccOp(hseCtx, muInstance, requestedCh,
        WC_HSE_AUTH_DIR_GENERATE, hash, hashLen, sig, sigLen, NULL, NULL, NULL,
        heap, WC_HSE_ECC_MODE_BOUNCE, key, 0U);
}

uint32_t wc_HSE_GenerateEccKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      int wolfCurveId, uint16_t keyFlags,
                                      void* heap)
{
    return wc_HSE_GenerateEccKeyPairPub_ex(hseCtx, muInstance, requestedCh,
                                           wolfCurveId, keyFlags, NULL, heap);
}

uint32_t wc_HSE_ExportEccPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      ecc_key* key, void* heap)
{
    if (hseCtx == NULL || key == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return wc_HSE_ExportEccPub_Run(muInstance, requestedCh,
                                   wc_hse_context_get_keyhandle(hseCtx), key,
                                   NULL, heap);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ExportEccPublicKey_native_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t* pPubKey,
                                             uint32_t* pPubKeyLen, void* heap)
{
    wc_HSE_PublicExport_t* data = NULL;
    uint32_t handle;
    uint32_t capacity;
    uint32_t byteSz = 0U;
    uint32_t rsp;
    int curveId = 0;

    if (hseCtx == NULL || pPubKey == NULL || pPubKeyLen == NULL ||
        *pPubKeyLen == 0U || *pPubKeyLen > UINT16_MAX ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    handle = wc_hse_context_get_keyhandle(hseCtx);
    if (WC_HSE_IS_INVALID_KEY_HANDLE(handle)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    capacity = *pPubKeyLen;
    rsp = wc_HSE_ExportKey_ex(muInstance, requestedCh, handle,
        (uint16_t)capacity, 0U, pPubKey, &data, heap);
    if (rsp == WC_HSE_SRV_RSP_OK) {
        if (wc_HSE_EccKeyInfoToCurve(&data->info, &curveId, &byteSz) != 0 ||
            data->pubLen != 2U * byteSz) {
            wc_HSE_WipeDmaOutput(pPubKey, capacity);
            rsp = WC_HSE_SRV_RSP_GENERAL_ERROR;
        }
        else {
            *pPubKeyLen = data->pubLen;
        }
        WC_HSE_BUFFER_CLEANUP_EX(data, (uint32_t)sizeof(*data), heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK && rsp != WC_HSE_SRV_RSP_TIMEOUT) {
        *pPubKeyLen = 0U;
    }
    return rsp;
}

uint32_t wc_HSE_LoadEccPublicKey_native_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t* pPubKey,
                                           uint32_t pubKeyLen,
                                           uint16_t keyFlags, int wolfCurveId,
                                           void* heap)
{
    return wc_HSE_EccLoadRaw_Run(hseCtx, muInstance, requestedCh, pPubKey,
                                 pubKeyLen, NULL, WC_HSE_ECC_NO_PRIV_LEN,
                                 keyFlags, wolfCurveId, heap);
}

uint32_t wc_HSE_LoadEccKeyPair_native_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance,
                                         int8_t requestedCh,
                                         const uint8_t* pPubKey,
                                         uint32_t pubKeyLen,
                                         const uint8_t* pPrivKey,
                                         uint32_t privKeyLen,
                                         uint16_t keyFlags, int wolfCurveId,
                                         void* heap)
{
    if (pPrivKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return wc_HSE_EccLoadRaw_Run(hseCtx, muInstance, requestedCh, pPubKey,
                                 pubKeyLen, pPrivKey, privKeyLen, keyFlags,
                                 wolfCurveId, heap);
}

uint32_t wc_HSE_EccSign_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, uint32_t curveByteSize,
                                  const uint8_t* hash, uint32_t hashLen,
                                  uint8_t* pSigR, uint32_t* pSigRLen,
                                  uint8_t* pSigS, uint32_t* pSigSLen,
                                  void* heap)
{
    return wc_HSE_EccOp(hseCtx, muInstance, requestedCh,
        WC_HSE_AUTH_DIR_GENERATE, hash, hashLen, pSigR, pSigRLen, pSigS,
        pSigSLen, NULL, heap, WC_HSE_ECC_MODE_NATIVE, NULL, curveByteSize);
}

uint32_t wc_HSE_EccVerify_native_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    uint32_t curveByteSize, const uint8_t* hash,
                                    uint32_t hashLen, const uint8_t* pSigR,
                                    uint32_t* pSigRLen, const uint8_t* pSigS,
                                    uint32_t* pSigSLen, int* result, void* heap)
{
    return wc_HSE_EccOp(hseCtx, muInstance, requestedCh, WC_HSE_AUTH_DIR_VERIFY,
        hash, hashLen, (void*)pSigR, pSigRLen, (void*)pSigS, pSigSLen, result,
        heap, WC_HSE_ECC_MODE_NATIVE, NULL, curveByteSize);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* =============================================================================
 *  Auto-Channel Public HAL Wrappers
 * ===========================================================================*/

uint32_t wc_HSE_LoadEccPublicKey(wc_HSE_Context_t* hseCtx, ecc_key* key,
                                 uint16_t keyFlags)
{
    return wc_HSE_EccLoadAuto(hseCtx, key, keyFlags, WC_HSE_ECC_API_PUB);
}

uint32_t wc_HSE_LoadEccKeyPair(wc_HSE_Context_t* hseCtx, ecc_key* key,
                               uint16_t keyFlags)
{
    return wc_HSE_EccLoadAuto(hseCtx, key, keyFlags, WC_HSE_ECC_API_PAIR);
}

uint32_t wc_HSE_EccVerify(wc_HSE_Context_t* hseCtx, ecc_key* key,
                          const uint8_t* sig, uint32_t sigLen,
                          const uint8_t* hash, uint32_t hashLen, int* result)
{
    uint32_t inLen = sigLen;

    return wc_HSE_EccOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH,
        WC_HSE_AUTH_DIR_VERIFY, hash, hashLen, (void*)sig, &inLen, NULL, NULL,
        result, NULL, WC_HSE_ECC_MODE_BOUNCE, key, 0U);
}

uint32_t wc_HSE_EccSign(wc_HSE_Context_t* hseCtx, ecc_key* key,
                        const uint8_t* hash, uint32_t hashLen, uint8_t* sig,
                        uint32_t* sigLen)
{
    return wc_HSE_EccOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH,
        WC_HSE_AUTH_DIR_GENERATE, hash, hashLen, sig, sigLen, NULL, NULL, NULL,
        NULL, WC_HSE_ECC_MODE_BOUNCE, key, 0U);
}

uint32_t wc_HSE_GenerateEccKeyPair(wc_HSE_Context_t* hseCtx, int wolfCurveId,
                                   uint16_t keyFlags)
{
    int8_t   channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_GenerateEccKeyPair_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                       wolfCurveId, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_ExportEccPublicKey(wc_HSE_Context_t* hseCtx, ecc_key* key)
{
    int8_t   channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_ExportEccPublicKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                       NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ExportEccPublicKey_native(wc_HSE_Context_t* hseCtx,
                                          uint8_t* pPubKey,
                                          uint32_t* pPubKeyLen)
{
    int8_t   channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_ExportEccPublicKey_native_ex(hseCtx, WC_HSE_MU_DEFAULT,
                                              channel, pPubKey, pPubKeyLen,
                                              NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_LoadEccPublicKey_native(wc_HSE_Context_t* hseCtx,
                                        const uint8_t* pPubKey,
                                        uint32_t pubKeyLen, uint16_t keyFlags,
                                        int wolfCurveId)
{
    return wc_HSE_EccLoadNativeAuto(hseCtx, pPubKey, pubKeyLen, NULL,
                                    WC_HSE_ECC_NO_PRIV_LEN, keyFlags,
                                    wolfCurveId);
}

uint32_t wc_HSE_LoadEccKeyPair_native(wc_HSE_Context_t* hseCtx,
                                      const uint8_t* pPubKey,
                                      uint32_t pubKeyLen,
                                      const uint8_t* pPrivKey,
                                      uint32_t privKeyLen, uint16_t keyFlags,
                                      int wolfCurveId)
{
    if (pPrivKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return wc_HSE_EccLoadNativeAuto(hseCtx, pPubKey, pubKeyLen, pPrivKey,
                                    privKeyLen, keyFlags, wolfCurveId);
}

uint32_t wc_HSE_EccSign_native(wc_HSE_Context_t* hseCtx, uint32_t curveByteSize,
                               const uint8_t* hash, uint32_t hashLen,
                               uint8_t* pSigR, uint32_t* pSigRLen,
                               uint8_t* pSigS, uint32_t* pSigSLen)
{
    return wc_HSE_EccOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH,
        WC_HSE_AUTH_DIR_GENERATE, hash, hashLen, pSigR, pSigRLen, pSigS,
        pSigSLen, NULL, NULL, WC_HSE_ECC_MODE_NATIVE, NULL, curveByteSize);
}

uint32_t wc_HSE_EccVerify_native(wc_HSE_Context_t* hseCtx,
                                 uint32_t curveByteSize, const uint8_t* hash,
                                 uint32_t hashLen, const uint8_t* pSigR,
                                 uint32_t* pSigRLen, const uint8_t* pSigS,
                                 uint32_t* pSigSLen, int* result)
{
    return wc_HSE_EccOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH,
        WC_HSE_AUTH_DIR_VERIFY, hash, hashLen, (void*)pSigR, pSigRLen,
        (void*)pSigS, pSigSLen, result, NULL, WC_HSE_ECC_MODE_NATIVE, NULL,
        curveByteSize);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* WC_HSE_PUBLIC */

int wc_s32k3_ecc_free_ctx(ecc_key* key)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx != NULL) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)key->devCtx, key->heap);
        key->devCtx = NULL;
    }
    return 0;
}

#ifdef WC_HSE_PUBLIC
/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static uint32_t wc_HSE_EccLoadAuto(wc_HSE_Context_t* hseCtx, ecc_key* key,
                                   uint16_t keyFlags, int isPair)
{
    int8_t   channel;
    uint32_t ret;

    /* Derive missing public point before acquiring the MU channel so
     * ECC_TIMING_RESISTANT with an HSE-backed RNG cannot deadlock. */
    if (isPair && wc_HSE_EccEnsurePub(key, NULL) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_EccLoadKey_Run(key, keyFlags, isPair, NULL, hseCtx,
        WC_HSE_MU_DEFAULT, channel);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static WC_NO_INLINE uint32_t wc_HSE_EccOp(const wc_HSE_Context_t* hseCtx,
    uint8_t mu, int requestedCh, uint8_t dir, const uint8_t* hash,
    uint32_t hashLen, void* sigA, uint32_t* lenA, void* sigB, uint32_t* lenB,
    int* result, void* heap, int mode, const ecc_key* key, uint32_t curveSize)
{
    wc_HSE_EcdsaArgs_t args;
    int8_t channel;
    uint32_t rsp = WC_HSE_SRV_RSP_OK;

    if (result != NULL) {
        *result = WC_HSE_ECC_VERIFY_ZERO;
    }
    if (requestedCh == WC_HSE_PK_AUTO_CH) {
        rsp = wc_HSE_AcquireDefChannel(&channel);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            return rsp;
        }
    }
    else {
        channel = (int8_t)requestedCh;
    }

    XMEMSET(&args, 0, sizeof(args));
    args.hash         = hash;
    args.hashLen      = hashLen;
    args.sigA         = sigA;
    args.sigALen      = lenA;
    args.sigB         = sigB;
    args.sigBLen      = lenB;
    args.verifyResult = result;
    args.keyByteSize  = curveSize;
    args.authDir      = dir;
    args.dmaMode      = mode;
    if (mode == WC_HSE_ECC_MODE_BOUNCE) {
        if (hseCtx == NULL || key == NULL || hash == NULL || sigA == NULL ||
            lenA == NULL || wc_HSE_BadMuCh(mu, channel) ||
            (dir == WC_HSE_AUTH_DIR_VERIFY &&
             (*lenA == 0U || result == NULL))) {
            rsp = WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        else {
            rsp = wc_HSE_EccQueryKeyBits_ex(hseCtx, mu, channel, key,
                &args.keyByteSize, &args.keyBitLen, heap);
        }
    }
    if (rsp == WC_HSE_SRV_RSP_OK) {
        rsp = wc_HSE_Ecdsa_Run(hseCtx, mu, channel, &args, heap);
    }
    if (requestedCh == WC_HSE_PK_AUTO_CH) {
        wc_MU_ReleaseChannel(mu, channel);
    }
    return rsp;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
static uint32_t wc_HSE_EccLoadNativeAuto(
    wc_HSE_Context_t* hseCtx, const uint8_t* pPubKey, uint32_t pubKeyLen,
    const uint8_t* pPrivKey, uint32_t privKeyLen, uint16_t keyFlags,
    int wolfCurveId)
{
    int8_t   channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_EccLoadRaw_Run(hseCtx, WC_HSE_MU_DEFAULT, channel, pPubKey,
                                pubKeyLen, pPrivKey, privKeyLen, keyFlags,
                                wolfCurveId, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* WC_HSE_PUBLIC */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && HAVE_ECC && WOLFSSL_S32K3_ECC */
