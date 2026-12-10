/* hse_cryptocb.h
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

/* Lightweight BSP-free crypto-callback interface for the NXP S32K3 HSE port.
 * Included by wc_port.c for wolfCrypt_Init() auto-registration without
 * pulling in NXP SDK or HSE firmware headers. */

#ifndef WOLFSSL_S32K3_HSE_CRYPTOCB_H
#define WOLFSSL_S32K3_HSE_CRYPTOCB_H

#include <wolfssl/wolfcrypt/settings.h>

#if defined(WOLFSSL_S32) && defined(WOLF_CRYPTO_CB)

#include <wolfssl/wolfcrypt/cryptocb.h>

#ifndef WC_HSE_LOCAL
    #define WC_HSE_LOCAL WOLFSSL_LOCAL
#endif
#ifndef WC_HSE_API
    #ifdef WC_HSE_PUBLIC
        #define WC_HSE_API WOLFSSL_API
    #else
        #define WC_HSE_API WC_HSE_LOCAL
    #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#if (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)) && \
    !defined(WOLFSSL_S32K3_HSE_LIFECYCLE_DECLARED)
#define WOLFSSL_S32K3_HSE_LIFECYCLE_DECLARED
/* Bring up / tear down S32K3 HSE transport (BSP-free declarations). Replaces
 * legacy out-of-tree wc_HSE_Init()/wc_HSE_DeInit(): wc_HSE_TransportInit()
 * returns 0 on success or a negative wolfCrypt error (WC_HW_E, BAD_MUTEX_E). */
WC_HSE_API int wc_HSE_TransportInit(void);
WC_HSE_API void wc_HSE_TransportDeInit(void);
WC_HSE_API unsigned int wc_HSE_IsInitialized(void);
#endif /* (BUILDING_WOLFSSL || WC_HSE_PUBLIC) && !LIFECYCLE_DECLARED */

/* Generic CryptoCB dispatcher for NXP S32K3 HSE (umbrella devId; REGISTER
 * rejects WOLFSSL_S32K3_DEVID_RNG_* child devIds with BAD_FUNC_ARG).
 * Returns 0, CRYPTOCB_UNAVAILABLE, or a negative wolfCrypt error code. */
WOLFSSL_API int wc_S32_CryptoCb(int devIdArg, wc_CryptoInfo* infoArg,
                                void* ctx);

/* Register umbrella S32K3 HSE device + child RNG devIds (atomic rollback).
 * INVALID_DEVID selects WOLFSSL_S32_DEVID; child devIds return BAD_FUNC_ARG.
 * Returns 0, ALREADY_E, WC_HW_E, BUFFER_E, or BAD_FUNC_ARG. */
WOLFSSL_API int wc_S32K3_CryptoCb_RegisterDevice(int devId);

/* Unregister umbrella S32K3 HSE device + child RNG devIds and sweep completed
 * quarantined MU channels. INVALID_DEVID selects WOLFSSL_S32_DEVID; child
 * devIds are ignored as a no-op. */
WOLFSSL_API void wc_S32K3_CryptoCb_UnRegisterDevice(int devId);

#ifndef WOLFSSL_S32K3_HSE_QUARANTINE_DECLARED
#define WOLFSSL_S32K3_HSE_QUARANTINE_DECLARED
/* Sweep all MU channels to reclaim completed timed-out requests; returns the
 * count of channels still quarantined (0 = all timed-out HSE DMA drained). */
WOLFSSL_API unsigned int wc_HSE_ReclaimAbandoned(void);
/* Check whether ptr (a heap hint or zero-copy output buffer) is still
 * referenced by a quarantined timed-out slot. Call wc_HSE_ReclaimAbandoned()
 * first to drain completed slots. Returns 1 (quarantined), 0 (safe to free),
 * or BAD_FUNC_ARG if ptr == NULL. */
WOLFSSL_API int wc_HSE_IsPtrQuarantined(const void* ptr);
#endif /* WOLFSSL_S32K3_HSE_QUARANTINE_DECLARED */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLF_CRYPTO_CB */

#endif /* WOLFSSL_S32K3_HSE_CRYPTOCB_H */
