/* hse_hash_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE Hash (Start/Update/Finish/
 * OnePass _ex, auto-channel, _alloc, and _native entry points). Core unified
 * Hash engine and wolfCrypt SHA-256 CryptoCB live in hse_hash.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_SHA) && defined(WC_HSE_PUBLIC)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

uint32_t wc_HSE_Hash_Start_ex(uint8_t muInstance, int8_t requestedCh,
                              uint8_t hashAlgo, uint8_t streamId, void* heap)
{
    return wc_HSE_HashStart(muInstance, requestedCh, hashAlgo, streamId, heap);
}

uint32_t wc_HSE_Hash_Start(uint8_t hashAlgo, uint8_t streamId)
{
    int8_t channel;
    uint32_t ret;

    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    ret = wc_HSE_HashStart(WC_HSE_MU_DEFAULT, channel, hashAlgo, streamId,
                           NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Hash_Start_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t hashAlgo, uint8_t streamId,
                                    void* heap)
{
    return wc_HSE_HashStart(muInstance, requestedCh, hashAlgo, streamId, heap);
}

uint32_t wc_HSE_Hash_Start_alloc(uint8_t hashAlgo, uint8_t streamId)
{
    return wc_HSE_Hash_Start(hashAlgo, streamId);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_Start_native_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t hashAlgo, uint8_t streamId,
                                     void* heap)
{
    return wc_HSE_HashStart(muInstance, requestedCh, hashAlgo, streamId, heap);
}

uint32_t wc_HSE_Hash_Start_native(uint8_t hashAlgo, uint8_t streamId)
{
    return wc_HSE_Hash_Start(hashAlgo, streamId);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Hash_Update_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t* pInput,
                               uint32_t inputLen, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_UPDATE,
                                           WC_HSE_HASH_ALGO_NULL, streamId,
                                           WC_HSE_DMA_MODE_AUTO),
                           pInput, inputLen, NULL, NULL, heap);
}

uint32_t wc_HSE_Hash_Update(uint8_t streamId, const uint8_t* pInput,
                            uint32_t inputLen)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_UPDATE, WC_HSE_HASH_ALGO_NULL,
                        streamId, WC_HSE_DMA_MODE_AUTO),
        pInput, inputLen, NULL, NULL);
}

uint32_t wc_HSE_Hash_Update_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t* pInput,
                                     uint32_t inputLen, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_UPDATE,
                                           WC_HSE_HASH_ALGO_NULL, streamId,
                                           WC_HSE_DMA_MODE_BOUNCE),
                           pInput, inputLen, NULL, NULL, heap);
}

uint32_t wc_HSE_Hash_Update_alloc(uint8_t streamId, const uint8_t* pInput,
                                  uint32_t inputLen)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_UPDATE, WC_HSE_HASH_ALGO_NULL,
                        streamId, WC_HSE_DMA_MODE_BOUNCE),
        pInput, inputLen, NULL, NULL);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_Update_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t* pInput,
                                      uint32_t inputLen, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_UPDATE,
                                           WC_HSE_HASH_ALGO_NULL, streamId,
                                           WC_HSE_DMA_MODE_NATIVE),
                           pInput, inputLen, NULL, NULL, heap);
}

uint32_t wc_HSE_Hash_Update_native(uint8_t streamId, const uint8_t* pInput,
                                   uint32_t inputLen)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_UPDATE, WC_HSE_HASH_ALGO_NULL,
                        streamId, WC_HSE_DMA_MODE_NATIVE),
        pInput, inputLen, NULL, NULL);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Hash_Finish_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t* pInput,
                               uint32_t inputLen, uint8_t* pHash,
                               uint32_t* pHashLen, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_FINISH,
                                           WC_HSE_HASH_ALGO_NULL, streamId,
                                           WC_HSE_DMA_MODE_AUTO),
                           pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_Finish(uint8_t streamId, const uint8_t* pInput,
                            uint32_t inputLen, uint8_t* pHash,
                            uint32_t* pHashLen)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_FINISH, WC_HSE_HASH_ALGO_NULL,
                        streamId, WC_HSE_DMA_MODE_AUTO),
        pInput, inputLen, pHash, pHashLen);
}

uint32_t wc_HSE_Hash_Finish_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t* pInput,
                                     uint32_t inputLen, uint8_t* pHash,
                                     uint32_t* pHashLen, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_FINISH,
                                           WC_HSE_HASH_ALGO_NULL, streamId,
                                           WC_HSE_DMA_MODE_BOUNCE),
                           pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_Finish_alloc(uint8_t streamId, const uint8_t* pInput,
                                  uint32_t inputLen, uint8_t* pHash,
                                  uint32_t* pHashLen)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_FINISH, WC_HSE_HASH_ALGO_NULL,
                        streamId, WC_HSE_DMA_MODE_BOUNCE),
        pInput, inputLen, pHash, pHashLen);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_Finish_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t* pInput,
                                      uint32_t inputLen, uint8_t* pHash,
                                      uint32_t* pHashLen, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_FINISH,
                                           WC_HSE_HASH_ALGO_NULL, streamId,
                                           WC_HSE_DMA_MODE_NATIVE),
                           pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_Finish_native(uint8_t streamId, const uint8_t* pInput,
                                   uint32_t inputLen, uint8_t* pHash,
                                   uint32_t* pHashLen)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_FINISH, WC_HSE_HASH_ALGO_NULL,
                        streamId, WC_HSE_DMA_MODE_NATIVE),
        pInput, inputLen, pHash, pHashLen);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Hash_OnePass_ex(uint8_t muInstance, int8_t requestedCh,
                                const uint8_t* pInput, uint32_t inputLen,
                                uint8_t* pHash, uint32_t* pHashLen,
                                uint8_t hashAlgo, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_ONE_PASS,
                                           hashAlgo, WC_HSE_STREAM_ID_UNUSED,
                                           WC_HSE_DMA_MODE_AUTO),
                           pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_OnePass(const uint8_t* pInput, uint32_t inputLen,
                             uint8_t* pHash, uint32_t* pHashLen,
                             uint8_t hashAlgo)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_ONE_PASS, hashAlgo,
                        WC_HSE_STREAM_ID_UNUSED, WC_HSE_DMA_MODE_AUTO),
        pInput, inputLen, pHash, pHashLen);
}

uint32_t wc_HSE_Hash_OnePass_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t* pInput, uint32_t inputLen,
                                      uint8_t* pHash, uint32_t* pHashLen,
                                      uint8_t hashAlgo, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_ONE_PASS,
                                           hashAlgo, WC_HSE_STREAM_ID_UNUSED,
                                           WC_HSE_DMA_MODE_BOUNCE),
                           pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_OnePass_alloc(const uint8_t* pInput, uint32_t inputLen,
                                   uint8_t* pHash, uint32_t* pHashLen,
                                   uint8_t hashAlgo)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_ONE_PASS, hashAlgo,
                        WC_HSE_STREAM_ID_UNUSED, WC_HSE_DMA_MODE_BOUNCE),
        pInput, inputLen, pHash, pHashLen);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_OnePass_native_ex(uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t* pInput, uint32_t inputLen,
                                       uint8_t* pHash, uint32_t* pHashLen,
                                       uint8_t hashAlgo, void* heap)
{
    return wc_HSE_Hash_Run(muInstance, requestedCh,
                           WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_ONE_PASS,
                                           hashAlgo, WC_HSE_STREAM_ID_UNUSED,
                                           WC_HSE_DMA_MODE_NATIVE),
                           pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_OnePass_native(const uint8_t* pInput, uint32_t inputLen,
                                    uint8_t* pHash, uint32_t* pHashLen,
                                    uint8_t hashAlgo)
{
    return wc_HSE_Hash_AutoChannel(
        WC_HSE_HASH_CFG(WC_HSE_HASH_ACCESS_ONE_PASS, hashAlgo,
                        WC_HSE_STREAM_ID_UNUSED, WC_HSE_DMA_MODE_NATIVE),
        pInput, inputLen, pHash, pHashLen);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_SHA */
