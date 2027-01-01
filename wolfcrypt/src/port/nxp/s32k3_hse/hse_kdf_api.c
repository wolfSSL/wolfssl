/* hse_kdf_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE KDF (auto-channel
 * non-_ex wrappers). Core KDF _ex HAL lives in hse_kdf.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLFSSL_S32K3_KDF) && defined(WC_HSE_PUBLIC)

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

uint32_t wc_HSE_KdfExtract(wc_hseKeyHandle_t srcKeyHandle,
                           wc_hseKeyHandle_t targetKeyHandle,
                           uint8_t hashAlgo, const uint8_t* pSalt,
                           uint32_t saltLen)
{
    int8_t channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_KdfExtract_ex(WC_HSE_MU_DEFAULT, channel, srcKeyHandle,
                               targetKeyHandle, hashAlgo, pSalt, saltLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_KdfHkdfExpand(wc_hseKeyHandle_t srcKeyHandle,
                              wc_hseKeyHandle_t targetKeyHandle,
                              uint8_t hashAlgo, const uint8_t* pInfo,
                              uint32_t infoLen, uint16_t keyMatLen)
{
    int8_t channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_KdfHkdfExpand_ex(WC_HSE_MU_DEFAULT, channel, srcKeyHandle,
                                  targetKeyHandle, hashAlgo, pInfo, infoLen,
                                  keyMatLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_KdfSp800_56cOneStep(wc_hseKeyHandle_t srcKeyHandle,
                                    wc_hseKeyHandle_t targetKeyHandle,
                                    uint8_t hashAlgo,
                                    const uint8_t* pFixedInfo,
                                    uint32_t fixedInfoLen, uint16_t keyMatLen)
{
    int8_t channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_KdfSp800_56cOneStep_ex(WC_HSE_MU_DEFAULT, channel,
                                        srcKeyHandle, targetKeyHandle,
                                        hashAlgo, pFixedInfo, fixedInfoLen,
                                        keyMatLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_KeyDeriveCopyKey(wc_hseKeyHandle_t srcKeyHandle,
                                 uint16_t startOffset,
                                 wc_hseKeyHandle_t targetKeyHandle,
                                 uint8_t keyType, uint16_t keyBitLen,
                                 uint16_t keyFlags)
{
    int8_t channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_KeyDeriveCopyKey_ex(WC_HSE_MU_DEFAULT, channel, srcKeyHandle,
                                     startOffset, targetKeyHandle, keyType,
                                     keyBitLen, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_ImportHmacKey(wc_hseKeyHandle_t keyHandle, const uint8_t* pKey,
                              uint32_t keyLen, uint16_t keyFlags)
{
    int8_t channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_ImportHmacKey_ex(WC_HSE_MU_DEFAULT, channel, keyHandle, pKey,
                                  keyLen, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#endif /* WOLFSSL_S32K3_KDF && WC_HSE_PUBLIC */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
