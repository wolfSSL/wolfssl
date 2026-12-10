/* hse_settings.h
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

/* Build settings for the NXP S32K3 HSE port (macro-only, no BSP headers).
 * Included early by settings.h; low-level HSE HAL APIs default to WC_HSE_LOCAL
 * unless WC_HSE_PUBLIC (or WOLFSSL_S32K3_HSE_PUBLIC) is defined. */

#ifndef _HSE_SETTINGS_H_
#define _HSE_SETTINGS_H_

/* Map WOLFSSL_S32K3_HSE_PUBLIC alias onto WC_HSE_PUBLIC.
 * WC_HSE_LOCAL and WC_HSE_API are resolved in hse_port.h after visibility.h. */
#if defined(WOLFSSL_S32K3_HSE_PUBLIC) && !defined(WC_HSE_PUBLIC)
    #define WC_HSE_PUBLIC
#endif

#if !defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)
    #define WOLFSSL_S32
#endif

/* If wolfSSL is built single-threaded, the HSE port can't have multiple
 * concurrent acquirers either - auto-enable WC_HSE_SINGLE_THREADED so
 * the channel/stream FIFO ticket-lock and per-MU mutex compile out. */
#if defined(SINGLE_THREADED) && !defined(WC_HSE_SINGLE_THREADED)
    #define WC_HSE_SINGLE_THREADED
#endif

/* Debug-ticket counters expose the FIFO ticket-lock state, which is
 * compiled out in single-threaded builds. Force them off so callers
 * don't reference symbols that no longer exist. */
#if defined(WC_HSE_SINGLE_THREADED) && defined(WOLFSSL_S32K3_DEBUG_TICKETS)
    #undef WOLFSSL_S32K3_DEBUG_TICKETS
#endif

/* S32 FAMILY LAYER */
#ifdef WOLFSSL_S32

/* Require WOLF_CRYPTO_CB for S32K3 HSE Port */
#ifndef WOLF_CRYPTO_CB
    #define WOLF_CRYPTO_CB
#endif

/* REGISTER/UNREGISTER cmd hooks (umbrella cb brings up HSE + child cbs). */
#ifndef WOLF_CRYPTO_CB_CMD
    #define WOLF_CRYPTO_CB_CMD
#endif

/* Free notifications (WC_ALGO_TYPE_FREE) reserved so stateful HSE backends
 * can release per-object device state at teardown (returns
 * CRYPTOCB_UNAVAILABLE for RNG-only builds). */
#ifndef WOLF_CRYPTO_CB_FREE
    #define WOLF_CRYPTO_CB_FREE
#endif

/* Enable HW mutex for port (required in multi-threaded builds). */
#ifndef WOLFSSL_CRYPT_HW_MUTEX
    #define WOLFSSL_CRYPT_HW_MUTEX 1
#elif !WOLFSSL_CRYPT_HW_MUTEX && !defined(SINGLE_THREADED)
    #error "S32K3 HSE requires WOLFSSL_CRYPT_HW_MUTEX != 0 in MT builds"
#endif

/* Cortex-M7 D-cache line size. */
#ifndef WC_HSE_CACHE_LINE_BYTES
    #define WC_HSE_CACHE_LINE_BYTES     32U
#endif

/* Align static-memory buckets to the D-cache line size so bucket headers and
 * DMA payloads sit on separate cache lines without +36 B over-allocation.
 * Under SESSION_CERTS without OPENSSL_EXTRA/WOLFSSL_CERT_EXT, round wolfSSL's
 * default LARGEST_MEM_BUCKET (23440 = 16 mod 32) up to 23456 (32B aligned). */
#if defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WC_HSE_DISABLE_CACHE_MANAGEMENT) && \
    !defined(WOLFSSL_STATIC_ALIGN)
    #define WOLFSSL_STATIC_ALIGN        32
    #if defined(SESSION_CERTS) && !defined(OPENSSL_EXTRA) && \
        !defined(WOLFSSL_CERT_EXT) && !defined(LARGEST_MEM_BUCKET)
        #define LARGEST_MEM_BUCKET      23456
    #endif
#endif

/* S32K3 Specific Settings */
#ifdef WOLFSSL_S32K3

/* Reserved for future streaming hash/cipher backends (single-stream). */
#ifndef SINGLE_STREAM_HSE
    #define SINGLE_STREAM_HSE
#endif

/* Printf Configuration (macro-only; prototypes live in settings.h after
 * visibility.h so assembly files and C++ builds stay clean). */
#ifdef WOLFSSL_S32K3_PRINTF
    #undef WOLFSSL_S32K3_PRINTF
    #define WOLFSSL_S32K3_PRINTF
    #ifndef XPRINTF
        #define XPRINTF wc_s32k3_printf
    #endif
#endif

/* Optional user XYIELD() hook for HSE wait loops (no-op in hse_mu.c if unset).
 * On mixed-priority RTOSes, use a sleeping yield (vTaskDelay(1) / k_msleep(1))
 * and set HSE_MU_TIMEOUT / WC_HSE_MU_IRQ_TIMEOUT in ticks (see README.md). */

/* S32K3_DEBUG_VERBOSE - Enable all debug macros (needs WOLFSSL_S32K3_PRINTF) */
#if defined(S32K3_DEBUG_VERBOSE) && defined(WOLFSSL_S32K3_PRINTF)
    #ifndef WOLFSSL_S32K3_DEBUG_CRYPTOCB
        #define WOLFSSL_S32K3_DEBUG_CRYPTOCB
    #endif
    #ifndef WOLFSSL_HSE_DEBUG
        #define WOLFSSL_HSE_DEBUG
    #endif
    #ifndef WOLFSSL_S32K3_DEBUG
        #define WOLFSSL_S32K3_DEBUG
    #endif
#endif

/* Algorithm selection: define WOLFSSL_S32K3 for all supported HSE algos
 * (currently TRNG/SEED), or define WOLFSSL_S32K3_TRNG / WC_NO_RNG explicitly.
 * WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS is internal, not for users. */

/* Start assuming all algorithms enabled */
#ifndef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #define WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
#endif

/* Check if user specified individual algorithms (clears ENABLE_ALL flag) */
#ifdef WOLFSSL_S32K3_TRNG
    #undef WOLFSSL_S32K3_TRNG
    #define WOLFSSL_S32K3_TRNG
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif

/* Disable S32K3 TRNG if wolfSSL RNG is not available */
#if defined(WOLFSSL_S32K3_TRNG) && defined(WC_NO_RNG)
    #undef WOLFSSL_S32K3_TRNG
#endif

/* Auto-enable All Algorithms (if none explicitly enabled) */
#ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #if !defined(WOLFSSL_S32K3_TRNG) && !defined(WC_NO_RNG)
        #define WOLFSSL_S32K3_TRNG
    #endif
    #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
#endif
/* =============================================================================
 * Algorithm Selection Logic - END
 * ===========================================================================*/

/* Optional vendor extension umbrella header for out-of-tree settings.
 * Auto-detected via __has_include() when present on the include path, or
 * selected explicitly via WC_S32K3_HSE_EXT_HEADER on legacy C89
 * preprocessors. */
#ifdef WC_S32K3_HSE_EXT_HEADER
    #include WC_S32K3_HSE_EXT_HEADER
#elif defined(__has_include)
    #if __has_include("wc_s32k3_hse_ext.h")
        #include "wc_s32k3_hse_ext.h"
    #endif
#endif

/* =============================================================================
 * HSE DMA Window and _native Entry Points
 * =============================================================================
 * Define both of these in user_settings.h to opt in:
 *   #define WC_HSE_DMA_REACHABLE_BASE  <first HSE-reachable address>
 *   #define WC_HSE_DMA_REACHABLE_END   <one past last HSE-reachable address>
 *
 * When both are defined, WC_HSE_ZERO_COPY_ENABLED enables wc_HSE_CanDma() and
 * true zero-copy DMA via *_native[_ex] (and auto-dispatch from the standard
 * HAL / CryptoCB paths) whenever caller buffers lie inside [BASE, END) (and
 * are 32B-aligned in MT builds when cache management is on). Callers must keep
 * DMA-eligible buffers live until the call completes (or drains on timeout).
 */
#if defined(WC_HSE_DMA_REACHABLE_BASE) && defined(WC_HSE_DMA_REACHABLE_END)
    #undef  WC_HSE_ZERO_COPY_ENABLED
    #define WC_HSE_ZERO_COPY_ENABLED
#elif defined(WC_HSE_ZERO_COPY_ENABLED)
    #error "WC_HSE_ZERO_COPY_ENABLED requires both DMA_REACHABLE_BASE and _END"
#endif

/* RTC support (macro-only; prototypes live in s32k3_hse_port.h). Enables
 * WOLFSSL_USER_CURRTIME for benchmarks; does NOT auto-wire XTIME because the
 * 32-bit RTC is an uptime counter (~37.3 h wrap), not calendar time. */
#ifdef WOLFSSL_S32K3_RTC
    #undef WOLFSSL_S32K3_RTC
    #define WOLFSSL_S32K3_RTC

    #ifndef RTC0_INST
        #define RTC0_INST               0U      /* RTC instance 0 */
    #endif
    #ifndef WC_S32K3_RTC_CLOCK_HZ
        #define WC_S32K3_RTC_CLOCK_HZ   32000UL /* 32 kHz SIRC */
    #endif

    #ifndef WOLFSSL_USER_CURRTIME
        #define WOLFSSL_USER_CURRTIME
    #endif
#endif

#endif /* WOLFSSL_S32K3 */

/* S32 Family - Generic CryptoCB Configuration */
#ifndef WOLFSSL_S32_DEVID
    #define WOLFSSL_S32_DEVID 9
#endif

#if !defined(WC_USE_DEVID) && !defined(WC_NO_DEFAULT_DEVID)
    #define WC_USE_DEVID WOLFSSL_S32_DEVID
#endif

/* ============================================================
 * Per-tuple CryptoCB devIds for runtime RNG class / MU selection
 * (RNG: 6 tuples = 3 classes x 2 MUs)
 * Each `#ifndef`-guarded so the integer can be overridden in
 * user_settings.h if the default value collides. */
#ifndef WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0
    #define WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0   11
#endif
#ifndef WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1
    #define WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1   12
#endif
#ifndef WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0
    #define WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0   13
#endif
#ifndef WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1
    #define WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1   14
#endif
#ifndef WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0
    #define WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0   15
#endif
#ifndef WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1
    #define WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1   16
#endif

#if (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1)
    #error "WOLFSSL_S32_DEVID must not collide with WOLFSSL_S32K3_DEVID_RNG_*"
#endif

/* CryptoCB table size: 1 umbrella + 6 RNG children = 7 slots, plus headroom
 * for future HSE devices and wolfCrypt's nested-registration test (9 free). */
#ifndef MAX_CRYPTO_DEVID_CALLBACKS
    #define MAX_CRYPTO_DEVID_CALLBACKS 16
#endif

#ifndef USE_WOLF_STRCASECMP
    #define USE_WOLF_STRCASECMP
#endif

#endif /* WOLFSSL_S32 */

#endif /* _HSE_SETTINGS_H_ */
