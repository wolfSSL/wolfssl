/* hse_rsa_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE RSA (explicit-channel _ex
 * and auto-channel key, sign/verify, and raw cipher entry points). Core RSA
 * HAL engines and CryptoCB helpers live in hse_rsa.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)

#ifdef WC_HSE_PUBLIC
/* =============================================================================
 *  File-Scoped Macros
 * ===========================================================================*/

#define WC_HSE_RSA_API_PUB          0
#define WC_HSE_RSA_API_PAIR         1
#define WC_HSE_RSA_API_VERIFY_ZERO  0

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_HSE_RsaImportAuto(wc_HSE_Context_t* hseCtx, RsaKey* key,
                                     uint16_t keyFlags, int isPair);

static WC_NO_INLINE uint32_t wc_HSE_RsaOp(wc_HSE_Context_t* hseCtx,
    uint8_t mu, int requestedCh, const uint8_t* input, uint32_t len,
    uint8_t* out, uint32_t* outLen, int* result, int mode, void* heap,
    uint8_t sign, uint8_t dir, uint8_t hashAlgo);

/* =============================================================================
 *  Explicit-Channel (_ex) Public HAL Wrappers
 * ===========================================================================*/

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
uint32_t wc_HSE_ImportRsaPrivateKey_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       RsaKey* key, uint16_t keyFlags,
                                       void* heap)
{
    return wc_HSE_RsaLoadKey_Run(hseCtx, muInstance, requestedCh, key,
                                 keyFlags, WC_HSE_RSA_API_PAIR, heap);
}
#endif /* !WOLFSSL_RSA_PUBLIC_ONLY */

uint32_t wc_HSE_ImportRsaPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      RsaKey* key, uint16_t keyFlags,
                                      void* heap)
{
    return wc_HSE_RsaLoadKey_Run(hseCtx, muInstance, requestedCh, key,
                                 keyFlags, WC_HSE_RSA_API_PUB, heap);
}

uint32_t wc_HSE_GenerateRsaKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      uint32_t keyBitLen, long e,
                                      uint16_t keyFlags, void* heap)
{
    return wc_HSE_GenerateRsaKeyPairPub_ex(hseCtx, muInstance, requestedCh,
                                           keyBitLen, e, keyFlags, NULL, heap);
}

uint32_t wc_HSE_ExportRsaPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      RsaKey* key, void* heap)
{
    if (hseCtx == NULL || key == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return wc_HSE_ExportRsaPub_Run(muInstance, requestedCh,
                                   wc_hse_context_get_keyhandle(hseCtx), key,
                                   NULL, heap);
}

uint32_t wc_HSE_RsaSign_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                           int8_t requestedCh, const uint8_t* pHash,
                           uint32_t hashLen, uint8_t hashAlgo,
                           uint8_t* pSignature, uint32_t* pSignatureLen,
                           void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pHash, hashLen,
        pSignature, pSignatureLen, NULL, WC_HSE_RSA_MODE_AUTO, heap, 1,
        WC_HSE_AUTH_DIR_GENERATE, hashAlgo);
}

uint32_t wc_HSE_RsaSign_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                 int8_t requestedCh, const uint8_t* pHash,
                                 uint32_t hashLen, uint8_t hashAlgo,
                                 uint8_t* pSignature, uint32_t* pSignatureLen,
                                 void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pHash, hashLen,
        pSignature, pSignatureLen, NULL, WC_HSE_RSA_MODE_BOUNCE, heap, 1,
        WC_HSE_AUTH_DIR_GENERATE, hashAlgo);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaSign_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, const uint8_t* pHash,
                                  uint32_t hashLen, uint8_t hashAlgo,
                                  uint8_t* pSignature, uint32_t* pSignatureLen,
                                  void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pHash, hashLen,
        pSignature, pSignatureLen, NULL, WC_HSE_RSA_MODE_NATIVE, heap, 1,
        WC_HSE_AUTH_DIR_GENERATE, hashAlgo);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaVerify_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                             int8_t requestedCh, const uint8_t* pSignature,
                             uint32_t signatureLen, const uint8_t* pHash,
                             uint32_t hashLen, uint8_t hashAlgo, int* pResult,
                             void* heap)
{
    uint32_t inLen = signatureLen;

    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pHash, hashLen,
        (uint8_t*)pSignature, &inLen, pResult, WC_HSE_RSA_MODE_AUTO, heap, 1,
        WC_HSE_AUTH_DIR_VERIFY, hashAlgo);
}

uint32_t wc_HSE_RsaVerify_alloc_ex(wc_HSE_Context_t* hseCtx,
                                   uint8_t muInstance, int8_t requestedCh,
                                   const uint8_t* pSignature,
                                   uint32_t signatureLen, const uint8_t* pHash,
                                   uint32_t hashLen, uint8_t hashAlgo,
                                   int* pResult, void* heap)
{
    uint32_t inLen = signatureLen;

    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pHash, hashLen,
        (uint8_t*)pSignature, &inLen, pResult, WC_HSE_RSA_MODE_BOUNCE, heap, 1,
        WC_HSE_AUTH_DIR_VERIFY, hashAlgo);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaVerify_native_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    const uint8_t* pSignature,
                                    uint32_t signatureLen, const uint8_t* pHash,
                                    uint32_t hashLen, uint8_t hashAlgo,
                                    int* pResult, void* heap)
{
    uint32_t inLen = signatureLen;

    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pHash, hashLen,
        (uint8_t*)pSignature, &inLen, pResult, WC_HSE_RSA_MODE_NATIVE, heap, 1,
        WC_HSE_AUTH_DIR_VERIFY, hashAlgo);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPublicDecrypt_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    const uint8_t* pInput, uint32_t inputLen,
                                    uint8_t* pOut, uint32_t* pOutLen,
                                    int* pResult, void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pInput, inputLen, pOut,
        pOutLen, pResult, WC_HSE_RSA_MODE_AUTO, heap, 0,
        WC_HSE_CIPHER_DIR_ENCRYPT, 0U);
}

uint32_t wc_HSE_RsaPublicDecrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t* pInput,
                                          uint32_t inputLen, uint8_t* pOut,
                                          uint32_t* pOutLen, int* pResult,
                                          void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pInput, inputLen, pOut,
        pOutLen, pResult, WC_HSE_RSA_MODE_BOUNCE, heap, 0,
        WC_HSE_CIPHER_DIR_ENCRYPT, 0U);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaPublicDecrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t* pInput,
                                           uint32_t inputLen, uint8_t* pOut,
                                           uint32_t* pOutLen, int* pResult,
                                           void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pInput, inputLen, pOut,
        pOutLen, pResult, WC_HSE_RSA_MODE_NATIVE, heap, 0,
        WC_HSE_CIPHER_DIR_ENCRYPT, 0U);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPrivateEncrypt_ex(wc_HSE_Context_t* hseCtx,
                                     uint8_t muInstance, int8_t requestedCh,
                                     const uint8_t* pInput, uint32_t inputLen,
                                     uint8_t* pOut, uint32_t* pOutLen,
                                     void* heap)
{
    /* Bounce private-key output through the quarantined DMA buffer so a late
     * completion after timeout cannot write into freed caller memory. */
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pInput, inputLen, pOut,
        pOutLen, NULL, WC_HSE_RSA_MODE_BOUNCE, heap, 0,
        WC_HSE_CIPHER_DIR_DECRYPT, 0U);
}

uint32_t wc_HSE_RsaPrivateEncrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t* pInput,
                                           uint32_t inputLen, uint8_t* pOut,
                                           uint32_t* pOutLen, void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pInput, inputLen, pOut,
        pOutLen, NULL, WC_HSE_RSA_MODE_BOUNCE, heap, 0,
        WC_HSE_CIPHER_DIR_DECRYPT, 0U);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaPrivateEncrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                            uint8_t muInstance,
                                            int8_t requestedCh,
                                            const uint8_t* pInput,
                                            uint32_t inputLen, uint8_t* pOut,
                                            uint32_t* pOutLen, void* heap)
{
    return wc_HSE_RsaOp(hseCtx, muInstance, requestedCh, pInput, inputLen, pOut,
        pOutLen, NULL, WC_HSE_RSA_MODE_NATIVE, heap, 0,
        WC_HSE_CIPHER_DIR_DECRYPT, 0U);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* =============================================================================
 *  Auto-Channel Public HAL Wrappers & Context Release
 * ===========================================================================*/

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
uint32_t wc_HSE_ImportRsaPrivateKey(wc_HSE_Context_t* hseCtx, RsaKey* key,
                                    uint16_t keyFlags)
{
    return wc_HSE_RsaImportAuto(hseCtx, key, keyFlags, WC_HSE_RSA_API_PAIR);
}
#endif /* !WOLFSSL_RSA_PUBLIC_ONLY */

uint32_t wc_HSE_ImportRsaPublicKey(wc_HSE_Context_t* hseCtx, RsaKey* key,
                                   uint16_t keyFlags)
{
    return wc_HSE_RsaImportAuto(hseCtx, key, keyFlags, WC_HSE_RSA_API_PUB);
}

uint32_t wc_HSE_GenerateRsaKeyPair(wc_HSE_Context_t* hseCtx,
                                   uint32_t keyBitLen, long e,
                                   uint16_t keyFlags)
{
    int8_t   channel;
    uint32_t rsp = wc_HSE_AcquireDefChannel(&channel);

    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    rsp = wc_HSE_GenerateRsaKeyPair_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                       keyBitLen, e, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return rsp;
}

uint32_t wc_HSE_ExportRsaPublicKey(wc_HSE_Context_t* hseCtx, RsaKey* key)
{
    int8_t   channel;
    uint32_t rsp = wc_HSE_AcquireDefChannel(&channel);

    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    rsp = wc_HSE_ExportRsaPublicKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                       NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return rsp;
}

uint32_t wc_HSE_RsaSign(wc_HSE_Context_t* hseCtx, const uint8_t* pHash,
                        uint32_t hashLen, uint8_t hashAlgo,
                        uint8_t* pSignature, uint32_t* pSignatureLen)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pHash,
        hashLen, pSignature, pSignatureLen, NULL, WC_HSE_RSA_MODE_AUTO, NULL, 1,
        WC_HSE_AUTH_DIR_GENERATE, hashAlgo);
}

uint32_t wc_HSE_RsaSign_alloc(wc_HSE_Context_t* hseCtx, const uint8_t* pHash,
                              uint32_t hashLen, uint8_t hashAlgo,
                              uint8_t* pSignature, uint32_t* pSignatureLen)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pHash,
        hashLen, pSignature, pSignatureLen, NULL, WC_HSE_RSA_MODE_BOUNCE, NULL,
        1, WC_HSE_AUTH_DIR_GENERATE, hashAlgo);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaSign_native(wc_HSE_Context_t* hseCtx, const uint8_t* pHash,
                               uint32_t hashLen, uint8_t hashAlgo,
                               uint8_t* pSignature, uint32_t* pSignatureLen)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pHash,
        hashLen, pSignature, pSignatureLen, NULL, WC_HSE_RSA_MODE_NATIVE, NULL,
        1, WC_HSE_AUTH_DIR_GENERATE, hashAlgo);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaVerify(wc_HSE_Context_t* hseCtx, const uint8_t* pSignature,
                          uint32_t signatureLen, const uint8_t* pHash,
                          uint32_t hashLen, uint8_t hashAlgo, int* pResult)
{
    uint32_t inLen = signatureLen;

    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pHash,
        hashLen, (uint8_t*)pSignature, &inLen, pResult, WC_HSE_RSA_MODE_AUTO,
        NULL, 1, WC_HSE_AUTH_DIR_VERIFY, hashAlgo);
}

uint32_t wc_HSE_RsaVerify_alloc(wc_HSE_Context_t* hseCtx,
                                const uint8_t* pSignature,
                                uint32_t signatureLen, const uint8_t* pHash,
                                uint32_t hashLen, uint8_t hashAlgo,
                                int* pResult)
{
    uint32_t inLen = signatureLen;

    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pHash,
        hashLen, (uint8_t*)pSignature, &inLen, pResult, WC_HSE_RSA_MODE_BOUNCE,
        NULL, 1, WC_HSE_AUTH_DIR_VERIFY, hashAlgo);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaVerify_native(wc_HSE_Context_t* hseCtx,
                                 const uint8_t* pSignature,
                                 uint32_t signatureLen, const uint8_t* pHash,
                                 uint32_t hashLen, uint8_t hashAlgo,
                                 int* pResult)
{
    uint32_t inLen = signatureLen;

    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pHash,
        hashLen, (uint8_t*)pSignature, &inLen, pResult, WC_HSE_RSA_MODE_NATIVE,
        NULL, 1, WC_HSE_AUTH_DIR_VERIFY, hashAlgo);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPublicDecrypt(wc_HSE_Context_t* hseCtx,
                                 const uint8_t* pInput, uint32_t inputLen,
                                 uint8_t* pOut, uint32_t* pOutLen,
                                 int* pResult)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pInput,
        inputLen, pOut, pOutLen, pResult, WC_HSE_RSA_MODE_AUTO, NULL, 0,
        WC_HSE_CIPHER_DIR_ENCRYPT, 0U);
}

uint32_t wc_HSE_RsaPublicDecrypt_alloc(wc_HSE_Context_t* hseCtx,
                                       const uint8_t* pInput, uint32_t inputLen,
                                       uint8_t* pOut, uint32_t* pOutLen,
                                       int* pResult)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pInput,
        inputLen, pOut, pOutLen, pResult, WC_HSE_RSA_MODE_BOUNCE, NULL, 0,
        WC_HSE_CIPHER_DIR_ENCRYPT, 0U);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaPublicDecrypt_native(wc_HSE_Context_t* hseCtx,
                                        const uint8_t* pInput,
                                        uint32_t inputLen, uint8_t* pOut,
                                        uint32_t* pOutLen, int* pResult)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pInput,
        inputLen, pOut, pOutLen, pResult, WC_HSE_RSA_MODE_NATIVE, NULL, 0,
        WC_HSE_CIPHER_DIR_ENCRYPT, 0U);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPrivateEncrypt(wc_HSE_Context_t* hseCtx,
                                  const uint8_t* pInput, uint32_t inputLen,
                                  uint8_t* pOut, uint32_t* pOutLen)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pInput,
        inputLen, pOut, pOutLen, NULL, WC_HSE_RSA_MODE_BOUNCE, NULL, 0,
        WC_HSE_CIPHER_DIR_DECRYPT, 0U);
}

uint32_t wc_HSE_RsaPrivateEncrypt_alloc(wc_HSE_Context_t* hseCtx,
                                        const uint8_t* pInput,
                                        uint32_t inputLen, uint8_t* pOut,
                                        uint32_t* pOutLen)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pInput,
        inputLen, pOut, pOutLen, NULL, WC_HSE_RSA_MODE_BOUNCE, NULL, 0,
        WC_HSE_CIPHER_DIR_DECRYPT, 0U);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaPrivateEncrypt_native(wc_HSE_Context_t* hseCtx,
                                         const uint8_t* pInput,
                                         uint32_t inputLen, uint8_t* pOut,
                                         uint32_t* pOutLen)
{
    return wc_HSE_RsaOp(hseCtx, WC_HSE_MU_DEFAULT, WC_HSE_PK_AUTO_CH, pInput,
        inputLen, pOut, pOutLen, NULL, WC_HSE_RSA_MODE_NATIVE, NULL, 0,
        WC_HSE_CIPHER_DIR_DECRYPT, 0U);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* WC_HSE_PUBLIC */

int wc_s32k3_rsa_free_ctx(RsaKey* key)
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

static uint32_t wc_HSE_RsaImportAuto(wc_HSE_Context_t* hseCtx, RsaKey* key,
                                     uint16_t keyFlags, int isPair)
{
    int8_t   channel;
    uint32_t rsp = wc_HSE_AcquireDefChannel(&channel);

    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    rsp = wc_HSE_RsaLoadKey_Run(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                keyFlags, isPair, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return rsp;
}

static WC_NO_INLINE uint32_t wc_HSE_RsaOp(wc_HSE_Context_t* hseCtx,
    uint8_t mu, int requestedCh, const uint8_t* input, uint32_t len,
    uint8_t* out, uint32_t* outLen, int* result, int mode, void* heap,
    uint8_t sign, uint8_t dir, uint8_t hashAlgo)
{
    wc_HSE_RsaArgs_t args;
    int8_t channel;
    uint32_t rsp;

    if (result != NULL) {
        *result = WC_HSE_RSA_API_VERIFY_ZERO;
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
    args.input     = input;
    args.inputLen  = len;
    args.output    = out;
    args.outputLen = outLen;
    args.pResult   = result;
    args.sign      = sign;
    args.dir       = dir;
    args.hashAlgo  = hashAlgo;
    args.dmaMode   = mode;
    rsp = wc_HSE_RsaRun(hseCtx, mu, channel, &args, heap);
    if (requestedCh == WC_HSE_PK_AUTO_CH) {
        wc_MU_ReleaseChannel(mu, channel);
    }
    return rsp;
}
#endif /* WC_HSE_PUBLIC */

#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
