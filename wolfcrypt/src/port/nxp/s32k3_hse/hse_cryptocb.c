/* hse_cryptocb.c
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

/* S32K3 HSE crypto-callback dispatcher and device registration helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLF_CRYPTO_CB)

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#ifdef WOLF_CRYPTO_CB_CMD
static int wc_S32K3_CryptoCb_RegisterCmd(int devIdArg);
static int wc_S32K3_CryptoCb_UnRegisterCmd(int devIdArg);
static int wc_S32K3_CryptoCb_Cmd(int devIdArg, const wc_CryptoInfo* infoArg);
#endif

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

int wc_S32_CryptoCb(int devIdArg, wc_CryptoInfo* infoArg, void* ctx)
{
    (void)ctx;
    (void)devIdArg;

    if (infoArg == NULL) {
        WOLFSSL_S32K3_DEBUG_PRINTF("Crypto CB called with NULL infoArg\r\n");
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_S32K3_DEBUG) && defined(WOLFSSL_S32K3_NO_RNG_PRINT)
    if (infoArg->algo_type != WC_ALGO_TYPE_RNG &&
        infoArg->algo_type != WC_ALGO_TYPE_SEED) {
        WOLFSSL_S32K3_DEBUG_PRINTF("Crypto CB called with algo_type: %d\r\n",
                                   infoArg->algo_type);
    }
#else
    WOLFSSL_S32K3_DEBUG_PRINTF("Crypto CB called with algo_type: %d\r\n",
                               infoArg->algo_type);
#endif

#ifdef DEBUG_CRYPTOCB
    wc_CryptoCb_InfoString(infoArg);
#endif

    switch (infoArg->algo_type) {
#ifdef WOLF_CRYPTO_CB_CMD
        case WC_ALGO_TYPE_NONE:
            return wc_S32K3_CryptoCb_Cmd(devIdArg, infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_RNG
        case WC_ALGO_TYPE_RNG:
        case WC_ALGO_TYPE_SEED:
#ifndef WOLFSSL_S32K3_NO_RNG_PRINT
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB RNG/SEED (%d) -> dispatcher devId=%d\r\n",
                infoArg->algo_type, WC_DEFAULT_RNG_DEVID);
#endif
            return WC_S32_CRYPTOCB_RNG(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_SHA
        case WC_ALGO_TYPE_HASH:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB HASH (%d) -> dispatcher devId=%d\r\n",
                infoArg->hash.type, WC_DEFAULT_SHA_DEVID);
            return WC_S32_CRYPTOCB_SHA(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_AES
        case WC_ALGO_TYPE_CIPHER:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB CIPHER (%d)\r\n", infoArg->cipher.type);
            return WC_S32_CRYPTOCB_AES(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_CMAC
        case WC_ALGO_TYPE_CMAC:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB CMAC (%d)\r\n", infoArg->cmac.type);
            return WC_S32_CRYPTOCB_CMAC(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_PK
        case WC_ALGO_TYPE_PK:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB PK (%d)\r\n", infoArg->pk.type);
            return WC_S32_CRYPTOCB_PK(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_SHE
        case WC_ALGO_TYPE_SHE:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB SHE (%d)\r\n", infoArg->she.type);
            return WC_S32_CRYPTOCB_SHE(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_SETKEY
        case WC_ALGO_TYPE_SETKEY:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB SETKEY (type=%d)\r\n", infoArg->setkey.type);
            return WC_S32_CRYPTOCB_SETKEY(devIdArg, infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_EXPORT_KEY
        case WC_ALGO_TYPE_EXPORT_KEY:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB EXPORT_KEY (type=%d)\r\n",
                infoArg->export_key.type);
            return WC_S32_CRYPTOCB_EXPORT_KEY(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_KEYSTORE
        case WC_ALGO_TYPE_KEYSTORE:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB KEYSTORE (type=%d)\r\n", infoArg->keystore.type);
            return WC_S32_CRYPTOCB_KEYSTORE(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_COPY
        case WC_ALGO_TYPE_COPY:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB COPY (algo=%d, type=%d)\r\n",
                infoArg->copy.algo, infoArg->copy.type);
            return WC_S32_CRYPTOCB_COPY(infoArg);
#endif
#ifdef WC_S32_CRYPTOCB_FREE
        case WC_ALGO_TYPE_FREE:
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "Crypto CB FREE (algo=%d, type=%d)\r\n",
                infoArg->free.algo, infoArg->free.type);
            return WC_S32_CRYPTOCB_FREE(infoArg);
#endif
        default:
            WOLFSSL_S32K3_SW_FALLBACK_PRINTF(
                "Crypto CB (%d) is not supported\r\n", infoArg->algo_type);
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

int wc_S32K3_CryptoCb_RegisterDevice(int devId)
{
    if (devId == INVALID_DEVID) {
        devId = WOLFSSL_S32_DEVID;
    }
    if (devId != WOLFSSL_S32_DEVID) {
        return BAD_FUNC_ARG;
    }
    return wc_CryptoCb_RegisterDevice(devId, wc_S32_CryptoCb, NULL);
}

void wc_S32K3_CryptoCb_UnRegisterDevice(int devId)
{
    if (devId == INVALID_DEVID) {
        devId = WOLFSSL_S32_DEVID;
    }
    if (devId != WOLFSSL_S32_DEVID) {
        return;
    }
    wc_CryptoCb_UnRegisterDevice(devId);
    return;
}

#if defined(WOLF_CRYPTO_CB_COPY)
int wc_S32K3_CryptoCb_Copy(wc_CryptoInfo* info)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_S32K3_SHA
    if (info->copy.algo == WC_ALGO_TYPE_HASH &&
        info->copy.type == WC_HASH_TYPE_SHA256) {
        ret = wc_s32k3_sha256_copy((wc_Sha256*)info->copy.src,
                                   (wc_Sha256*)info->copy.dst);
    }
#endif
    return ret;
}
#endif

#if defined(WOLF_CRYPTO_CB_FREE)
int wc_S32K3_CryptoCb_Free(wc_CryptoInfo* info)
{
    if (info == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_S32K3_SHA
    /* Free HSE context, then return CRYPTOCB_UNAVAILABLE so wolfSSL's
     * wc_Sha256Free() still runs to zeroize its software buffer. */
    if (info->free.algo == WC_ALGO_TYPE_HASH &&
        info->free.type == WC_HASH_TYPE_SHA256) {
        (void)wc_s32k3_sha256_free((wc_Sha256*)info->free.obj);
    }
#endif
#if defined(WOLFSSL_S32K3_AES)
    if (info->free.algo == WC_ALGO_TYPE_CIPHER &&
        info->free.type == WC_CIPHER_AES) {
        (void)wc_s32k3_aes_free((Aes*)info->free.obj);
    }
#endif
#ifdef WOLFSSL_S32K3_CMAC
    if (info->free.algo == WC_ALGO_TYPE_CMAC &&
        info->free.type == WC_CMAC_AES) {
        (void)wc_s32k3_cmac_free((Cmac*)info->free.obj);
    }
#endif
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    if (info->free.algo == WC_ALGO_TYPE_PK &&
        info->free.type == WC_PK_TYPE_EC_KEYGEN) {
        (void)wc_s32k3_ecc_free_ctx((ecc_key*)info->free.obj);
    }
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    if (info->free.algo == WC_ALGO_TYPE_PK &&
        info->free.type == WC_PK_TYPE_RSA) {
        (void)wc_s32k3_rsa_free_ctx((RsaKey*)info->free.obj);
    }
#endif
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#ifdef WOLF_CRYPTO_CB_CMD
static int wc_S32K3_CryptoCb_RegisterCmd(int devIdArg)
{
    int ret;

    if (devIdArg != WOLFSSL_S32_DEVID) {
        return BAD_FUNC_ARG;
    }
    ret = wc_HSE_TransportInit();
    if (ret != 0) {
        return ret;
    }
#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
    ret = wc_S32K3_RegisterRngDevices();
    if (ret != 0) {
        return ret;
    }
#endif
#ifdef WOLFSSL_S32K3_SHA
    ret = wc_S32K3_RegisterShaDevices();
    if (ret != 0) {
#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
        wc_S32K3_UnRegisterRngDevices();
#endif
        return ret;
    }
#endif
    return 0;
}

static int wc_S32K3_CryptoCb_UnRegisterCmd(int devIdArg)
{
    if (devIdArg != WOLFSSL_S32_DEVID) {
        return BAD_FUNC_ARG;
    }
    if (wc_hse_live_context_count() != 0U) {
        return WC_NO_ERR_TRACE(BUSY_E);
    }
#ifdef WOLFSSL_S32K3_SHA
    wc_S32K3_UnRegisterShaDevices();
#endif
#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
    wc_S32K3_UnRegisterRngDevices();
#endif
    WC_HSE_RECLAIM_ALL_ABANDONED();
    return 0;
}

static int wc_S32K3_CryptoCb_Cmd(int devIdArg, const wc_CryptoInfo* infoArg)
{
    switch (infoArg->cmd.type) {
        case WC_CRYPTOCB_CMD_TYPE_REGISTER:
            return wc_S32K3_CryptoCb_RegisterCmd(devIdArg);
        case WC_CRYPTOCB_CMD_TYPE_UNREGISTER:
            return wc_S32K3_CryptoCb_UnRegisterCmd(devIdArg);
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}
#endif /* WOLF_CRYPTO_CB_CMD */

#else
    #error "WOLF_CRYPTO_CB is not defined, S32K3 HSE Port is not supported"
#endif /* WOLF_CRYPTO_CB */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
