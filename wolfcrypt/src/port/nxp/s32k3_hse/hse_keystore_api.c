/* hse_keystore_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE key management
 * (auto-channel EraseKey, GetKeyBitLen, and AES key-import wrappers).
 * Core key engine and CryptoCB handlers live in hse_keystore.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_ECC) || defined(WOLFSSL_S32K3_KEYSTORE) || \
    defined(WOLFSSL_S32K3_KDF) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
#ifdef WC_HSE_PUBLIC
static uint32_t wc_HSE_ImportAesKey_AutoCh(wc_HSE_Context_t* hseCtx,
                                           const uint8_t* pKey,
                                           uint32_t keyLen, uint16_t keyFlags,
                                           int dmaMode);
#endif
#endif /* WOLFSSL_S32K3_AES || WOLFSSL_S32K3_CMAC */

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_EraseKey(uint32_t keyHandle)
{
    int8_t   channel;
    uint32_t ret;

    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
        return ret;
    }
    ret = wc_HSE_EraseKey_ex(WC_HSE_MU_DEFAULT, channel, keyHandle, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_GetKeyBitLen_ex(uint8_t muInstance, int8_t requestedCh,
                                uint32_t keyHandle, uint16_t* pKeyBitLen,
                                void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        response;

    if (pKeyBitLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMSET(&keyInfo, 0, sizeof(keyInfo));
    response = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh, keyHandle,
                                    &keyInfo, heap);
    if (response == WC_HSE_SRV_RSP_OK) {
        *pKeyBitLen = keyInfo.keyBitLen;
    }
    return response;
}

uint32_t wc_HSE_GetKeyBitLen(uint32_t keyHandle, uint16_t* pKeyBitLen)
{
    int8_t   channel;
    uint32_t ret;

    if (pKeyBitLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
        return ret;
    }
    ret = wc_HSE_GetKeyBitLen_ex(WC_HSE_MU_DEFAULT, channel, keyHandle,
                                 pKeyBitLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_ImportAesKey_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                int8_t requestedCh, const uint8_t* pKey,
                                uint32_t keyLen, uint16_t keyFlags, void* heap)
{
    return wc_HSE_ImportAesKey_Run(hseCtx, muInstance, requestedCh, pKey,
                                   keyLen, keyFlags, WC_HSE_DMA_MODE_AUTO,
                                   heap);
}
#endif /* WC_HSE_PUBLIC */

#if !defined(WC_HSE_NO_ALLOC) && defined(WC_HSE_PUBLIC)
uint32_t wc_HSE_ImportAesKey_alloc_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t* pKey, uint32_t keyLen,
                                      uint16_t keyFlags, void* heap)
{
    return wc_HSE_ImportAesKey_Run(hseCtx, muInstance, requestedCh, pKey,
                                   keyLen, keyFlags, WC_HSE_DMA_MODE_BOUNCE,
                                   heap);
}
#endif /* !WC_HSE_NO_ALLOC && WC_HSE_PUBLIC */

#ifdef WC_HSE_PUBLIC
#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ImportAesKey_native_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t* pKey, uint32_t keyLen,
                                       uint16_t keyFlags, void* heap)
{
    return wc_HSE_ImportAesKey_Run(hseCtx, muInstance, requestedCh, pKey,
                                   keyLen, keyFlags, WC_HSE_DMA_MODE_NATIVE,
                                   heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_ImportAesKey(wc_HSE_Context_t* hseCtx, const uint8_t* pKey,
                             uint32_t keyLen, uint16_t keyFlags)
{
    return wc_HSE_ImportAesKey_AutoCh(hseCtx, pKey, keyLen, keyFlags,
                                      WC_HSE_DMA_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_ImportAesKey_alloc(wc_HSE_Context_t* hseCtx,
                                   const uint8_t* pKey, uint32_t keyLen,
                                   uint16_t keyFlags)
{
    return wc_HSE_ImportAesKey_AutoCh(hseCtx, pKey, keyLen, keyFlags,
                                      WC_HSE_DMA_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ImportAesKey_native(wc_HSE_Context_t* hseCtx,
                                    const uint8_t* pKey, uint32_t keyLen,
                                    uint16_t keyFlags)
{
    return wc_HSE_ImportAesKey_AutoCh(hseCtx, pKey, keyLen, keyFlags,
                                      WC_HSE_DMA_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#ifdef WOLFSSL_S32K3_AES
int wc_S32K3_AesSetKey_HSE_ex(Aes* aes, const byte* key, word32 keylen,
                              const byte* iv, int8_t channel)
{
    wc_hseKeyHandle_t handle;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    int               skipImport;
    int               ret;
    uint32_t          rsp;

    if (aes == NULL || key == NULL || aes->devId != WOLFSSL_S32_DEVID) {
        return BAD_FUNC_ARG;
    }
    if (aes->idLen == 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (aes->idLen != WC_HSE_ID_MIN_LEN ||
        wc_HSE_KeyParseRef(aes->id, (word32)aes->idLen, &handle, &mu,
                           NULL) != 0) {
        return BAD_FUNC_ARG;
    }

    skipImport = (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U;
    if (!WC_HSE_AES_VALID_KEY_SZ(keylen)) {
        return skipImport ? BAD_FUNC_ARG
                          : WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    /* Clear any prior software AES/GCM key state before binding to HSE so
     * software-only paths fail closed on both success and import failure. */
    wc_ForceZero(aes->key, sizeof(aes->key));
    wc_ForceZero(aes->tmp, sizeof(aes->tmp));
#ifdef WOLF_CRYPTO_CB
    wc_ForceZero(aes->devKey, sizeof(aes->devKey));
#endif
#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_AES_CTS)
    aes->left = 0U;
#endif
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
    wc_ForceZero(aes->invokeCtr, sizeof(aes->invokeCtr));
    aes->nonceSz = 0U;
#endif
#ifdef HAVE_AESGCM
    wc_ForceZero(&aes->gcm, sizeof(aes->gcm));
#endif
#ifdef WOLFSSL_AESGCM_STREAM
    aes->gcmKeySet = 0U;
    aes->nonceSet  = 0U;
    aes->ctrSet    = 0U;
#endif
#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_CMAC)) && !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION)
    aes->tagLen    = WC_NO_TAG_ASSOCIATION;
#endif
    aes->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    aes->keyInstalled = 0;
    aes->keylen = 0;
    aes->rounds = 0U;
    ret = wc_HSE_KeyBindCtx(&aes->devCtx, handle, aes->heap);
    if (ret != 0) {
        return ret;
    }
    if (!skipImport) {
        rsp = wc_HSE_ImportAesKey_Run((wc_HSE_Context_t*)aes->devCtx, mu,
                                      channel, key, keylen,
                                      wc_HSE_IdGetFlags(aes->id),
                                      WC_HSE_DMA_MODE_AUTO, aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            wc_hse_context_free_ext((wc_HSE_Context_t*)aes->devCtx, aes->heap);
            aes->devCtx = NULL;
            return wc_HSE_MapRsp(rsp);
        }
    }

    if (iv != NULL) {
        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
    }
    else {
        XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
    }
    aes->keylen = (int)keylen;
    aes->rounds = 0U;
    return 0;
}

int wc_S32K3_AesSetKey_HSE(Aes* aes, const byte* key, word32 keylen,
                           const byte* iv)
{
    wc_hseKeyHandle_t handle;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    int8_t            channel;
    int               ret;

    if (aes == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->idLen == 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (aes->idLen != WC_HSE_ID_MIN_LEN ||
        wc_HSE_KeyParseRef(aes->id, (word32)aes->idLen, &handle, &mu,
                           NULL) != 0) {
        return BAD_FUNC_ARG;
    }
    if ((aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
        return wc_S32K3_AesSetKey_HSE_ex(aes, key, keylen, iv,
                                         WC_HSE_CHANNEL_ANY);
    }

    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_S32K3_AesSetKey_HSE_ex(aes, key, keylen, iv, channel);
    wc_MU_ReleaseChannel(mu, channel);
    return ret;
}
#endif /* WOLFSSL_S32K3_AES */
#endif /* WC_HSE_PUBLIC */

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#ifdef WC_HSE_PUBLIC
static uint32_t wc_HSE_ImportAesKey_AutoCh(wc_HSE_Context_t* hseCtx,
                                           const uint8_t* pKey,
                                           uint32_t keyLen, uint16_t keyFlags,
                                           int dmaMode)
{
    int8_t   channel;
    uint32_t ret;

    ret = (uint32_t)wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT,
                                         WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0U) {
        return ret;
    }
    ret = wc_HSE_ImportAesKey_Run(hseCtx, WC_HSE_MU_DEFAULT, channel, pKey,
                                  keyLen, keyFlags, dmaMode, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */
#endif /* WOLFSSL_S32K3_AES || WOLFSSL_S32K3_CMAC */

#endif /* AES || CMAC || ECC || KEYSTORE || KDF || RSA */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
