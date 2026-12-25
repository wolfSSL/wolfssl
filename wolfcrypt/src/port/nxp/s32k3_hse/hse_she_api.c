/* hse_she_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE SHE (explicit-channel
 * _ex and auto-channel wrappers). Core SHE engine and CryptoCB live in
 * hse_she.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE) && \
    defined(WC_HSE_PUBLIC)

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_HSE_SheGetId_AutoCh(const byte* challenge, byte* uid,
                                       byte* sreg, byte* mac, int dmaMode);
static uint32_t wc_HSE_SheLoadKey_AutoCh(uint8_t sheGroupIndex,
                                         const byte* m1, const byte* m2,
                                         const byte* m3, byte* m4,
                                         byte* m5, int dmaMode);

/* =============================================================================
 *  Explicit-Channel Public HAL Wrappers
 * ===========================================================================*/

uint32_t wc_HSE_SheGetId_ex(uint8_t muInstance, int8_t requestedCh,
                            const byte* challenge, byte* uid,
                            byte* sreg, byte* mac, void* heap)
{
    return wc_HSE_SheGetId_Run(muInstance, requestedCh, challenge, uid, sreg,
                               mac, WC_HSE_SHE_MODE_AUTO, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_SheGetId_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                  const byte* challenge, byte* uid,
                                  byte* sreg, byte* mac, void* heap)
{
    return wc_HSE_SheGetId_Run(muInstance, requestedCh, challenge, uid, sreg,
                               mac, WC_HSE_SHE_MODE_BOUNCE, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheGetId_native_ex(uint8_t muInstance, int8_t requestedCh,
                                   const byte* challenge, byte* uid,
                                   byte* sreg, byte* mac, void* heap)
{
    return wc_HSE_SheGetId_Run(muInstance, requestedCh, challenge, uid, sreg,
                               mac, WC_HSE_SHE_MODE_NATIVE, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_SheLoadKey_ex(uint8_t muInstance, int8_t requestedCh,
                              uint8_t sheGroupIndex,
                              const byte* m1, const byte* m2, const byte* m3,
                              byte* m4, byte* m5, void* heap)
{
    return wc_HSE_SheLoadKey_Run(muInstance, requestedCh, sheGroupIndex,
                                 m1, m2, m3, m4, m5, WC_HSE_SHE_MODE_AUTO,
                                 heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_SheLoadKey_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t sheGroupIndex,
                                    const byte* m1, const byte* m2,
                                    const byte* m3, byte* m4, byte* m5,
                                    void* heap)
{
    return wc_HSE_SheLoadKey_Run(muInstance, requestedCh, sheGroupIndex,
                                 m1, m2, m3, m4, m5, WC_HSE_SHE_MODE_BOUNCE,
                                 heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheLoadKey_native_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t sheGroupIndex,
                                     const byte* m1, const byte* m2,
                                     const byte* m3, byte* m4, byte* m5,
                                     void* heap)
{
    return wc_HSE_SheLoadKey_Run(muInstance, requestedCh, sheGroupIndex,
                                 m1, m2, m3, m4, m5, WC_HSE_SHE_MODE_NATIVE,
                                 heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* =============================================================================
 *  Auto-Channel Public HAL Wrappers
 * ===========================================================================*/

uint32_t wc_HSE_SheGetId(const byte* challenge, byte* uid,
                         byte* sreg, byte* mac)
{
    return wc_HSE_SheGetId_AutoCh(challenge, uid, sreg, mac,
                                  WC_HSE_SHE_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_SheGetId_alloc(const byte* challenge, byte* uid,
                               byte* sreg, byte* mac)
{
    return wc_HSE_SheGetId_AutoCh(challenge, uid, sreg, mac,
                                  WC_HSE_SHE_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheGetId_native(const byte* challenge, byte* uid,
                                byte* sreg, byte* mac)
{
    return wc_HSE_SheGetId_AutoCh(challenge, uid, sreg, mac,
                                  WC_HSE_SHE_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_SheLoadKey(uint8_t sheGroupIndex,
                           const byte* m1, const byte* m2, const byte* m3,
                           byte* m4, byte* m5)
{
    return wc_HSE_SheLoadKey_AutoCh(sheGroupIndex, m1, m2, m3, m4, m5,
                                    WC_HSE_SHE_MODE_AUTO);
}

/* =============================================================================
 *  Helper Functions (Auto-Channel Wrappers)
 * ===========================================================================*/

static uint32_t wc_HSE_SheGetId_AutoCh(const byte* challenge, byte* uid,
                                       byte* sreg, byte* mac, int dmaMode)
{
    int8_t   channel;
    uint32_t rsp = wc_HSE_AcquireDefChannel(&channel);

    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    rsp = wc_HSE_SheGetId_Run(WC_HSE_MU_DEFAULT, channel, challenge, uid,
                              sreg, mac, dmaMode, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return rsp;
}

static uint32_t wc_HSE_SheLoadKey_AutoCh(uint8_t sheGroupIndex,
                                         const byte* m1, const byte* m2,
                                         const byte* m3, byte* m4,
                                         byte* m5, int dmaMode)
{
    int8_t   channel;
    uint32_t rsp = wc_HSE_AcquireDefChannel(&channel);

    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    rsp = wc_HSE_SheLoadKey_Run(WC_HSE_MU_DEFAULT, channel, sheGroupIndex,
                                m1, m2, m3, m4, m5, dmaMode, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return rsp;
}

#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
