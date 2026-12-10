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

#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
static int wc_S32K3_IsChildRngDevId(int devId);
#define WC_HSE_IS_CHILD_RNG_DEVID(devId) wc_S32K3_IsChildRngDevId(devId)
#else
#define WC_HSE_IS_CHILD_RNG_DEVID(devId) 0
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

#ifdef WOLF_CRYPTO_CB_CMD
    if (infoArg->algo_type == WC_ALGO_TYPE_NONE) {
        if (infoArg->cmd.type == WC_CRYPTOCB_CMD_TYPE_REGISTER) {
            int initRet;
            if (WC_HSE_IS_CHILD_RNG_DEVID(devIdArg)) {
                return BAD_FUNC_ARG;
            }
            initRet = wc_HSE_TransportInit();
            if (initRet != 0) {
                return initRet;
            }
#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
            return wc_S32K3_RegisterRngDevices();
#else
            return 0;
#endif
        }
        else if (infoArg->cmd.type == WC_CRYPTOCB_CMD_TYPE_UNREGISTER) {
#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
            wc_S32K3_UnRegisterRngDevices();
#endif
            WC_HSE_RECLAIM_ALL_ABANDONED();
            return 0;
        }
        else {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
    }
#endif /* WOLF_CRYPTO_CB_CMD */

    switch (infoArg->algo_type) {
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
    if (WC_HSE_IS_CHILD_RNG_DEVID(devId)) {
        return BAD_FUNC_ARG;
    }
    return wc_CryptoCb_RegisterDevice(devId, wc_S32_CryptoCb, NULL);
}

void wc_S32K3_CryptoCb_UnRegisterDevice(int devId)
{
    if (devId == INVALID_DEVID) {
        devId = WOLFSSL_S32_DEVID;
    }
    if (WC_HSE_IS_CHILD_RNG_DEVID(devId)) {
        return;
    }
    wc_CryptoCb_UnRegisterDevice(devId);
    return;
}

#if defined(WOLF_CRYPTO_CB_COPY)
int wc_S32K3_CryptoCb_Copy(wc_CryptoInfo* info)
{
    (void)info;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

#if defined(WOLF_CRYPTO_CB_FREE)
int wc_S32K3_CryptoCb_Free(wc_CryptoInfo* info)
{
    (void)info;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
static int wc_S32K3_IsChildRngDevId(int devId)
{
    switch (devId) {
        case WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0:
        case WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1:
        case WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0:
        case WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1:
        case WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0:
        case WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1:
            return 1;
        default:
            return 0;
    }
}
#endif /* WOLFSSL_S32K3_TRNG && WOLFSSL_S32K3_RNG_MULTI_DEVID */

#else
    #error "WOLF_CRYPTO_CB is not defined, S32K3 HSE Port is not supported"
#endif /* WOLF_CRYPTO_CB */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
