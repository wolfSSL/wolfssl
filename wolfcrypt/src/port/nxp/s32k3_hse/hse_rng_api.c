/* hse_rng_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE RNG (auto-channel and
 * _Fast/_Secure/_MostSecure class selectors). Core RNG + CryptoCB live in
 * hse_rng.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_TRNG)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

uint32_t wc_HSE_GetRandomNumbers(uint8_t *pOutput, uint32_t numBytes,
                                 uint8_t rngClass)
{
    return wc_HSE_RngAutoChannel(pOutput, numBytes, rngClass,
                                 WC_HSE_RNG_MODE_AUTO);
}

uint32_t wc_HSE_GetRandom_Fast_ex(uint8_t muInstance, int8_t requestedCh,
                                  uint8_t *pOutput, uint32_t numBytes,
                                  void* heap)
{
    return wc_HSE_GetRandomNumbers_ex(muInstance, requestedCh, pOutput,
                                      numBytes, WC_HSE_RNG_CLASS_DRG3, heap);
}

uint32_t wc_HSE_GetRandom_Fast(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers(pOutput, numBytes, WC_HSE_RNG_CLASS_DRG3);
}

uint32_t wc_HSE_GetRandom_Secure_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t *pOutput, uint32_t numBytes,
                                    void* heap)
{
    return wc_HSE_GetRandomNumbers_ex(muInstance, requestedCh, pOutput,
                                      numBytes, WC_HSE_RNG_CLASS_DRG4, heap);
}

uint32_t wc_HSE_GetRandom_Secure(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers(pOutput, numBytes, WC_HSE_RNG_CLASS_DRG4);
}

uint32_t wc_HSE_GetRandom_MostSecure_ex(uint8_t muInstance, int8_t requestedCh,
                                        uint8_t *pOutput, uint32_t numBytes,
                                        void* heap)
{
    return wc_HSE_GetRandomNumbers_ex(muInstance, requestedCh, pOutput,
                                      numBytes, WC_HSE_RNG_CLASS_PTG3, heap);
}

uint32_t wc_HSE_GetRandom_MostSecure(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers(pOutput, numBytes, WC_HSE_RNG_CLASS_PTG3);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandomNumbers_alloc(uint8_t *pOutput, uint32_t numBytes,
                                       uint8_t rngClass)
{
    return wc_HSE_RngAutoChannel(pOutput, numBytes, rngClass,
                                 WC_HSE_RNG_MODE_BOUNCE);
}

uint32_t wc_HSE_GetRandom_Fast_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                        uint8_t *pOutput, uint32_t numBytes,
                                        void* heap)
{
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh, pOutput,
                                            numBytes, WC_HSE_RNG_CLASS_DRG3,
                                            heap);
}

uint32_t wc_HSE_GetRandom_Fast_alloc(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_alloc(pOutput, numBytes,
                                         WC_HSE_RNG_CLASS_DRG3);
}

uint32_t wc_HSE_GetRandom_Secure_alloc_ex(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t *pOutput, uint32_t numBytes,
                                          void* heap)
{
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh, pOutput,
                                            numBytes, WC_HSE_RNG_CLASS_DRG4,
                                            heap);
}

uint32_t wc_HSE_GetRandom_Secure_alloc(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_alloc(pOutput, numBytes,
                                         WC_HSE_RNG_CLASS_DRG4);
}

uint32_t wc_HSE_GetRandom_MostSecure_alloc_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint8_t *pOutput,
                                              uint32_t numBytes, void* heap)
{
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh, pOutput,
                                            numBytes, WC_HSE_RNG_CLASS_PTG3,
                                            heap);
}

uint32_t wc_HSE_GetRandom_MostSecure_alloc(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_alloc(pOutput, numBytes,
                                         WC_HSE_RNG_CLASS_PTG3);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandomNumbers_native(uint8_t *pOutput, uint32_t numBytes,
                                        uint8_t rngClass)
{
    return wc_HSE_RngAutoChannel(pOutput, numBytes, rngClass,
                                 WC_HSE_RNG_MODE_NATIVE);
}

uint32_t wc_HSE_GetRandom_Fast_native_ex(uint8_t muInstance,
                                         int8_t requestedCh,
                                         uint8_t *pOutput, uint32_t numBytes,
                                         void* heap)
{
    return wc_HSE_GetRandomNumbers_native_ex(muInstance, requestedCh, pOutput,
                                             numBytes, WC_HSE_RNG_CLASS_DRG3,
                                             heap);
}

uint32_t wc_HSE_GetRandom_Fast_native(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_native(pOutput, numBytes,
                                          WC_HSE_RNG_CLASS_DRG3);
}

uint32_t wc_HSE_GetRandom_Secure_native_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint8_t *pOutput, uint32_t numBytes,
                                           void* heap)
{
    return wc_HSE_GetRandomNumbers_native_ex(muInstance, requestedCh, pOutput,
                                             numBytes, WC_HSE_RNG_CLASS_DRG4,
                                             heap);
}

uint32_t wc_HSE_GetRandom_Secure_native(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_native(pOutput, numBytes,
                                          WC_HSE_RNG_CLASS_DRG4);
}

uint32_t wc_HSE_GetRandom_MostSecure_native_ex(uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint8_t *pOutput,
                                               uint32_t numBytes, void* heap)
{
    return wc_HSE_GetRandomNumbers_native_ex(muInstance, requestedCh, pOutput,
                                             numBytes, WC_HSE_RNG_CLASS_PTG3,
                                             heap);
}

uint32_t wc_HSE_GetRandom_MostSecure_native(uint8_t *pOutput,
                                            uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_native(pOutput, numBytes,
                                          WC_HSE_RNG_CLASS_PTG3);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_TRNG */
