/* s32k3_hse_port.h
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

#ifndef _WOLFSSL_S32K3_HSE_PORT_H_
#define _WOLFSSL_S32K3_HSE_PORT_H_

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#ifdef WOLFSSL_S32

#if !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB is not defined, S32K3 HSE Port is not supported"
#endif

#ifdef WOLFSSL_S32K3

#ifdef __cplusplus
extern "C" {
#endif

/* -----------------------------------------------------------------------------
 *  S32K3 Debug & Utility Macros
 * ---------------------------------------------------------------------------*/
#ifdef WOLFSSL_S32K3_DEBUG
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_S32K3_DEBUG is defined, but WOLFSSL_S32K3_PRINTF is not"
    #endif
    #define WOLFSSL_S32K3_DEBUG_PRINTF XPRINTF
#else
    #define WOLFSSL_S32K3_DEBUG_PRINTF(...) do { } while (0)
#endif

#if defined(WOLFSSL_S32K3_DEBUG) && !defined(WOLFSSL_S32K3_WARN_SW_FALLBACK)
    #define WOLFSSL_S32K3_WARN_SW_FALLBACK
#endif
#ifdef WOLFSSL_S32K3_WARN_SW_FALLBACK
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_S32K3_WARN_SW_FALLBACK requires WOLFSSL_S32K3_PRINTF"
    #endif
    #define WOLFSSL_S32K3_SW_FALLBACK_PRINTF XPRINTF
#else
    #define WOLFSSL_S32K3_SW_FALLBACK_PRINTF(...) do { } while (0)
#endif

#ifdef WOLFSSL_HSE_DEBUG
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_HSE_DEBUG requires WOLFSSL_S32K3_PRINTF to be defined"
    #endif
    #define WOLFSSL_HSE_DEBUG_PRINTF XPRINTF
#else
    #define WOLFSSL_HSE_DEBUG_PRINTF(...) do { } while (0)
#endif

#if defined(WOLFSSL_HSE_SRVRSP_DEBUG) || defined(WOLFSSL_HSE_DEBUG)
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_HSE_SRVRSP_DEBUG requires WOLFSSL_S32K3_PRINTF"
    #endif
    #define WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF XPRINTF
#else
    #define WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF(...) do { } while (0)
#endif

#ifdef WOLFSSL_S32K3_DEBUG_CRYPTOCB
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_S32K3_DEBUG_CRYPTOCB requires WOLFSSL_S32K3_PRINTF"
    #endif
    #define WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF XPRINTF
#else
    #define WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(...) do { } while (0)
#endif

/* RTC helpers (available when WOLFSSL_S32K3_RTC is enabled).
 * Raw 32-bit RTC counter is a free-running uptime counter (~37.3 h wrap at
 * 32 kHz; NOT calendar time). */
#ifdef WOLFSSL_S32K3_RTC
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <time.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    WOLFSSL_API uint32_t wc_s32k3_rtc_get_counter(void);
    /* Elapsed seconds since last reset=1 call (WOLFSSL_USER_CURRTIME). */
    WOLFSSL_API double wc_s32k3_current_time(int reset);
    /* Uptime seconds derived from raw 32-bit RTC ticks (not calendar time).
     * Writes *timer if non-NULL. */
    WOLFSSL_API time_t wc_s32k3_time(time_t* timer);
    #if !defined(WC_S32K3_NO_CURRENT_TIME) && !defined(current_time)
    WOLFSSL_API double current_time(int reset);
    #endif
#endif

/* HSE Core Context wrappers (heap=NULL; hidden unless WC_HSE_PUBLIC).
 * Return 0 on success, BAD_FUNC_ARG, or MEMORY_E. */
#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
WC_HSE_API int wc_hse_context_init(wc_HSE_Context_t** hseCtx,
                                uint32_t hseKeySlot,
                                uint32_t hseKeyGroup,
                                uint32_t hseKeyCatalog);
WC_HSE_API int wc_hse_context_free(wc_HSE_Context_t* hseCtx);
#endif

/* Hash streaming context allocation state (reserved for future HSE hash
 * offload backends). */
enum WcHashAllocHse {
    WC_HASH_HSE_NOT_ALLOC = 0, /* No HSE internal streaming buffer allocated */
    WC_HASH_HSE_ALLOC     = 1  /* HSE internal streaming buffer allocated */
};

/* Random Number Generator (RNG / SEED) - returns 0, BAD_FUNC_ARG, WC_HW_E,
 * BAD_MUTEX_E, WC_TIMEOUT_E, RNG_FAILURE_E, or CRYPTOCB_UNAVAILABLE. Non-NULL
 * heap hints must remain valid until timed-out HSE channels are reclaimed. */
#if defined(WOLFSSL_S32K3_TRNG)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Default-class RNG/SEED CryptoCB handler (WC_DEFAULT_RNG_CLASS). */
        WC_HSE_API int wc_S32K3_CryptoCb_Rng(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_RNG wc_S32K3_CryptoCb_Rng

        /* Per-tuple CryptoCB handler for WOLFSSL_S32K3_DEVID_RNG_* devIds. */
        WC_HSE_API int wc_S32K3_CryptoCb_RngPerTuple(int devId,
                                                     wc_CryptoInfo* info,
                                                     void* ctx);
        /* Register/unregister all per-tuple RNG child devIds (atomic rollback
         * on partial failure). */
        WC_HSE_API int wc_S32K3_RegisterRngDevices(void);
        WC_HSE_API void wc_S32K3_UnRegisterRngDevices(void);

        /* Multi-chunk (>512 B) TRNG entry points. wc_s32k3_trng() acquires a
         * channel on WC_DEFAULT_RNG_MU; _ex() takes caller-owned (mu, ch) and
         * an HSE rngClass (WC_HSE_RNG_CLASS_DRG3/DRG4/PTG3). */
        WC_HSE_API int wc_s32k3_trng(byte* output, word32 sz, void* heap);
        WC_HSE_API int wc_s32k3_trng_ex(byte* output, word32 sz,
                                        uint8_t rngClass, uint8_t mu,
                                        int8_t channel, void* heap);
    #endif
#else
    #undef WC_S32_CRYPTOCB_RNG
#endif

/* CryptoCB COPY/FREE placeholder hooks (return CRYPTOCB_UNAVAILABLE until
 * stateful HSE algorithm backends attach per-object contexts). */
#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
#if defined(WOLF_CRYPTO_CB_COPY)
    WC_HSE_API int wc_S32K3_CryptoCb_Copy(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_COPY wc_S32K3_CryptoCb_Copy
#endif

#if defined(WOLF_CRYPTO_CB_FREE)
    WC_HSE_API int wc_S32K3_CryptoCb_Free(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_FREE wc_S32K3_CryptoCb_Free
#endif
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32K3 */
#endif /* WOLFSSL_S32 */
#endif /* _WOLFSSL_S32K3_HSE_PORT_H_ */
