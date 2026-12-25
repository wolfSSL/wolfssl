/* hse_pk.c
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

/* S32K3 HSE public-key CryptoCB dispatcher (ECC / ECDH / RSA). */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    ((defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLF_CRYPTO_CB)

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
static WC_NO_INLINE int wc_s32k3_pk_ecc_get_size_key(const ecc_key* key,
                                                     int* keySizeOut);
static WC_NO_INLINE int wc_s32k3_pk_ecc_get_sig_size(const wc_CryptoInfo* info);
#ifdef HAVE_ECC_DHE
static WC_NO_INLINE int wc_s32k3_pk_ecc_keygen(wc_CryptoInfo* info);
static WC_NO_INLINE int wc_s32k3_pk_ecdh(wc_CryptoInfo* info);
#endif
#if defined(WC_S32_CRYPTOCB_ECDSA_SIGN) || defined(WC_S32_CRYPTOCB_ECDSA_VERIFY)
static WC_NO_INLINE int wc_s32k3_pk_ecdsa(wc_CryptoInfo* info, ecc_key* key,
    uint8_t dir);
#endif
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
static WC_NO_INLINE int wc_s32k3_pk_rsa_keygen(wc_CryptoInfo* info);
#endif
static WC_NO_INLINE int wc_s32k3_pk_rsa_get_size(const wc_CryptoInfo* info);
static WC_NO_INLINE int wc_s32k3_pk_rsa_op(wc_CryptoInfo* info);
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

int wc_S32K3_CryptoCb_Pk(wc_CryptoInfo* info)
{
    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (info->pk.type) {
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
#ifdef HAVE_ECC_DHE
        case WC_PK_TYPE_EC_KEYGEN:
            return wc_s32k3_pk_ecc_keygen(info);
#endif
#ifdef HAVE_ECC_SIGN
        case WC_PK_TYPE_ECDSA_SIGN:
#ifdef WC_S32_CRYPTOCB_ECDSA_SIGN
            return wc_s32k3_pk_ecdsa(info, info->pk.eccsign.key,
                WC_HSE_AUTH_DIR_GENERATE);
#else
            return wc_s32k3_ecc_sw_check(info->pk.eccsign.key);
#endif
#endif
#ifdef HAVE_ECC_VERIFY
        case WC_PK_TYPE_ECDSA_VERIFY:
            if (info->pk.eccverify.res != NULL) {
                *info->pk.eccverify.res = 0;
            }
#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
            return wc_s32k3_pk_ecdsa(info, info->pk.eccverify.key,
                WC_HSE_AUTH_DIR_VERIFY);
#else
            return wc_s32k3_ecc_sw_pub_check(info->pk.eccverify.key);
#endif
#endif
#ifdef HAVE_ECC_DHE
        case WC_PK_TYPE_ECDH:
            return wc_s32k3_pk_ecdh(info);
#endif
        case WC_PK_TYPE_EC_GET_SIZE:
            return wc_s32k3_pk_ecc_get_size_key(info->pk.ecc_get_size.key,
                                                info->pk.ecc_get_size.keySize);
        case WC_PK_TYPE_EC_GET_SIG_SIZE:
            return wc_s32k3_pk_ecc_get_sig_size(info);
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
        case WC_PK_TYPE_RSA_KEYGEN:
            return wc_s32k3_pk_rsa_keygen(info);
#endif
        case WC_PK_TYPE_RSA_GET_SIZE:
            return wc_s32k3_pk_rsa_get_size(info);
        case WC_PK_TYPE_RSA:
            return wc_s32k3_pk_rsa_op(info);
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

int wc_s32k3_pk_check_id(const byte* id, word32 idLen,
    wc_hseKeyHandle_t* outHandle, uint8_t* outMu)
{
    wc_hseKeyHandle_t handle = WC_HSE_INVALID_KEY_HANDLE;
    uint8_t           mu = WC_HSE_MU_DEFAULT;

    if (idLen == 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (idLen != (word32)WC_HSE_ID_MIN_LEN ||
        wc_HSE_KeyParseRef(id, idLen, &handle, &mu, NULL) != 0) {
        return BAD_FUNC_ARG;
    }
    if (outHandle != NULL) {
        *outHandle = handle;
    }
    if (outMu != NULL) {
        *outMu = mu;
    }
    return 0;
}

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
static WC_NO_INLINE int wc_s32k3_pk_ecc_get_size_key(const ecc_key* key,
                                                     int* keySizeOut)
{
    wc_hseKeyInfo_t   keyInfo;
    wc_hseKeyHandle_t keyHandle = WC_HSE_INVALID_KEY_HANDLE;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    uint32_t          hseRsp;
    int8_t            channel;
    int               ret;
    int               wolfCurveId = 0;
    uint32_t          keyByteSize = 0U;

    if (key == NULL || keySizeOut == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_pk_check_id(key->id, (word32)key->idLen, &keyHandle, &mu);
    if (ret != 0) {
        return ret;
    }
    if (key->devCtx != NULL &&
        ((const wc_HSE_Context_t*)key->devCtx)->hseContextValid ==
        WC_HSE_ECC_CTX_FAILED) {
        return WC_HW_E;
    }
    if (key->dp != NULL) {
        *keySizeOut = key->dp->size;
        return 0;
    }
    if (key->devCtx != NULL) {
        keyHandle = wc_hse_context_get_keyhandle(
            (const wc_HSE_Context_t*)key->devCtx);
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    hseRsp = wc_HSE_GetKeyInfo_ex(mu, channel, keyHandle, &keyInfo, key->heap);
    wc_MU_ReleaseChannel(mu, channel);
    ret = wc_HSE_MapRsp(hseRsp);
    if (ret == WC_NO_ERR_TRACE(WC_TIMEOUT_E)) {
        return ret;
    }
    if (ret != 0 ||
        wc_HSE_EccKeyInfoToCurve(&keyInfo, &wolfCurveId, &keyByteSize) != 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    (void)wolfCurveId;
    *keySizeOut = (int)keyByteSize;
    return 0;
}

static WC_NO_INLINE int wc_s32k3_pk_ecc_get_sig_size(const wc_CryptoInfo* info)
{
    int keySz = 0;
    int ret;

    if (info->pk.ecc_get_sig_size.key == NULL ||
        info->pk.ecc_get_sig_size.sigSize == NULL) {
        return BAD_FUNC_ARG;
    }
    if (info->pk.ecc_get_sig_size.key->dp != NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    ret = wc_s32k3_pk_ecc_get_size_key(info->pk.ecc_get_sig_size.key, &keySz);
    if (ret == 0) {
        *info->pk.ecc_get_sig_size.sigSize = wc_ecc_sig_size_calc(keySz);
    }
    return ret;
}

#ifdef HAVE_ECC_DHE
static WC_NO_INLINE int wc_s32k3_pk_ecc_keygen(wc_CryptoInfo* info)
{
    ecc_key* key = info->pk.eckg.key;
    int      ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_pk_check_id(key->id, (word32)key->idLen, NULL, NULL);
    if (ret != 0) {
        return ret;
    }
    return wc_s32k3_ecc_keygen_ex(info->pk.eckg.rng, key, info->pk.eckg.size,
                                  info->pk.eckg.curveId);
}

static WC_NO_INLINE int wc_s32k3_pk_ecdh(wc_CryptoInfo* info)
{
#if defined(WC_RETURN_ECDH_HSE_KEY_HANDLE) && defined(WOLFSSL_S32K3_ECDH)
    return wc_s32k3_ecc_shared_secret(info->pk.ecdh.private_key,
                                      info->pk.ecdh.public_key,
                                      info->pk.ecdh.out,
                                      info->pk.ecdh.outlen);
#else
    return wc_s32k3_ecc_sw_check(info->pk.ecdh.private_key);
#endif
}
#endif /* HAVE_ECC_DHE */

#if defined(WC_S32_CRYPTOCB_ECDSA_SIGN) || defined(WC_S32_CRYPTOCB_ECDSA_VERIFY)
static WC_NO_INLINE int wc_s32k3_pk_ecdsa(wc_CryptoInfo* info, ecc_key* key,
    uint8_t dir)
{
    uint8_t mu = WC_HSE_MU_DEFAULT;
    int8_t channel;
    int ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_pk_check_id(key->id, (word32)key->idLen, NULL, &mu);
    if (ret != 0) {
        return ret;
    }
#ifdef WC_S32_CRYPTOCB_ECDSA_SIGN
    if (dir == WC_HSE_AUTH_DIR_GENERATE &&
        (info->pk.eccsign.in == NULL || info->pk.eccsign.out == NULL ||
         info->pk.eccsign.outlen == NULL)) {
        return BAD_FUNC_ARG;
    }
#endif
#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
    if (dir == WC_HSE_AUTH_DIR_VERIFY &&
        (info->pk.eccverify.sig == NULL || info->pk.eccverify.siglen == 0U ||
         info->pk.eccverify.hash == NULL || info->pk.eccverify.res == NULL)) {
        return BAD_FUNC_ARG;
    }
#endif
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret == 0) {
        ret = wc_s32k3_ecdsa_op_ex(info, key, dir, channel);
        wc_MU_ReleaseChannel(mu, channel);
    }
    return ret;
}
#endif
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
static WC_NO_INLINE int wc_s32k3_pk_rsa_keygen(wc_CryptoInfo* info)
{
    RsaKey* key = info->pk.rsakg.key;
    int     ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_pk_check_id(key->id, (word32)key->idLen, NULL, NULL);
    if (ret != 0) {
        return ret;
    }
    return wc_s32k3_rsa_keygen_ex(info->pk.rsakg.rng, key,
                                  info->pk.rsakg.size, info->pk.rsakg.e);
}
#endif /* WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY */

static WC_NO_INLINE int wc_s32k3_pk_rsa_get_size(const wc_CryptoInfo* info)
{
    const RsaKey*     key = info->pk.rsa_get_size.key;
    int*              keySize = info->pk.rsa_get_size.keySize;
    wc_hseKeyInfo_t   keyInfo;
    wc_hseKeyHandle_t keyHandle = WC_HSE_INVALID_KEY_HANDLE;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    uint32_t          hseRsp;
    int8_t            channel;
    int               ret;

    if (key == NULL || keySize == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_pk_check_id(key->id, (word32)key->idLen, &keyHandle, &mu);
    if (ret != 0) {
        return ret;
    }
    if (key->devCtx != NULL &&
        ((const wc_HSE_Context_t*)key->devCtx)->hseContextValid ==
        WC_HSE_RSA_CTX_FAILED) {
        return MISSING_KEY;
    }
    if (!mp_iszero(&key->n)) {
        *keySize = mp_unsigned_bin_size(&key->n);
        return 0;
    }
    if (key->devCtx != NULL) {
        keyHandle = wc_hse_context_get_keyhandle(
            (const wc_HSE_Context_t*)key->devCtx);
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    hseRsp = wc_HSE_GetKeyInfo_ex(mu, channel, keyHandle, &keyInfo, key->heap);
    wc_MU_ReleaseChannel(mu, channel);
    ret = wc_HSE_MapRsp(hseRsp);
    if (ret == WC_NO_ERR_TRACE(WC_HW_E)) {
        return MISSING_KEY;
    }
    if (ret != 0) {
        return ret;
    }
    if ((keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PAIR &&
         keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PUB) ||
        (uint32_t)keyInfo.keyBitLen < (uint32_t)RSA_MIN_SIZE ||
        (uint32_t)keyInfo.keyBitLen > (uint32_t)RSA_MAX_SIZE ||
        (keyInfo.keyBitLen % WC_HSE_BITS_PER_BYTE) != 0U) {
        return BAD_FUNC_ARG;
    }
    *keySize = (int)(keyInfo.keyBitLen / WC_HSE_BITS_PER_BYTE);
    return 0;
}

static WC_NO_INLINE int wc_s32k3_pk_rsa_op(wc_CryptoInfo* info)
{
    RsaKey* key = info->pk.rsa.key;
    int     type = info->pk.rsa.type;
    uint8_t mu = WC_HSE_MU_DEFAULT;
    int     ret;
#if defined(WC_S32_CRYPTOCB_RSA_VERIFY) || defined(WC_S32_CRYPTOCB_RSA_SIGN)
    int8_t  channel;
    uint8_t dir;
#endif

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_pk_check_id(key->id, (word32)key->idLen, NULL, &mu);
    if (ret != 0) {
        return ret;
    }
    if (info->pk.rsa.in == NULL || info->pk.rsa.out == NULL ||
        info->pk.rsa.outLen == NULL || info->pk.rsa.inLen == 0U ||
        *info->pk.rsa.outLen == 0U) {
        return BAD_FUNC_ARG;
    }
    if (type == RSA_PUBLIC_DECRYPT || type == RSA_PUBLIC_ENCRYPT) {
#ifdef WC_S32_CRYPTOCB_RSA_VERIFY
        dir = WC_HSE_CIPHER_DIR_ENCRYPT;
#else
        if ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U ||
            (!mp_iszero(&key->n) && !mp_iszero(&key->e))) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        return MISSING_KEY;
#endif
    }
    else if (type == RSA_PRIVATE_ENCRYPT || type == RSA_PRIVATE_DECRYPT) {
#ifdef WC_S32_CRYPTOCB_RSA_SIGN
        dir = WC_HSE_CIPHER_DIR_DECRYPT;
#else
        if ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
        if (!mp_iszero(&key->d)) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
#endif
        return MISSING_KEY;
#endif
    }
    else {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
#if defined(WC_S32_CRYPTOCB_RSA_VERIFY) || defined(WC_S32_CRYPTOCB_RSA_SIGN)
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_rsa_check_in(key, info->pk.rsa.in, info->pk.rsa.inLen,
                                type, mu, channel);
    if (ret == 0) {
        ret = wc_s32k3_rsa_cipher_op_ex(info, channel, dir);
    }
    wc_MU_ReleaseChannel(mu, channel);
    return ret;
#endif
}
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

#endif /* WOLF_CRYPTO_CB */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && ((HAVE_ECC && ECC) || RSA) */
