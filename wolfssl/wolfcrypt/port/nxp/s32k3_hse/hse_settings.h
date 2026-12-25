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

/* Free notifications (WC_ALGO_TYPE_FREE) let stateful HSE backends (e.g.
 * SHA-256 streaming) release per-object devCtx at teardown. */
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

/* S32K3 Specific Settings */
#ifdef WOLFSSL_S32K3

/* Optional user XYIELD() hook for HSE wait loops (no-op in hse_mu.c if unset).
 * On mixed-priority RTOSes, use a sleeping yield (vTaskDelay(1) / k_msleep(1))
 * and set HSE_INIT_TIMEOUT / HSE_MU_TIMEOUT / WC_HSE_MU_IRQ_TIMEOUT in ticks
 * (see README.md). */

/* S32K3_DEBUG_VERBOSE - Enable all port debug trace flags (requires
 * DEBUG_WOLFSSL for WOLFSSL_MSG_EX output). */
#ifdef S32K3_DEBUG_VERBOSE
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

/* Algorithm selection: define WOLFSSL_S32K3 for default HSE algos
 * (TRNG/SEED, SHA-256, AES, CMAC, ECC, RSA, SHE), or WOLFSSL_S32K3_* gates
 * (WOLFSSL_S32K3_KDF is explicit opt-in). WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
 * is internal, not for users. */

/* Optional vendor extension umbrella header for out-of-tree settings (explicit
 * opt-in via WC_S32K3_HSE_EXT_HEADER only). Included before explicit algorithm
 * selection, DMA-window, and allocation validation so extension headers can
 * supply algorithm gates, DMA bounds, or allocation policy macros. */
#ifdef WC_S32K3_HSE_EXT_HEADER
    #include WC_S32K3_HSE_EXT_HEADER
#endif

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

#ifdef WOLFSSL_S32K3_SHA
    #undef WOLFSSL_S32K3_SHA
    #define WOLFSSL_S32K3_SHA
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif

#ifdef WOLFSSL_S32K3_AES
    #undef WOLFSSL_S32K3_AES
    #define WOLFSSL_S32K3_AES
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif

#ifdef WOLFSSL_S32K3_CMAC
    #undef WOLFSSL_S32K3_CMAC
    #define WOLFSSL_S32K3_CMAC
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif

#ifdef WOLFSSL_S32K3_KEYSTORE
    #undef WOLFSSL_S32K3_KEYSTORE
    #define WOLFSSL_S32K3_KEYSTORE
#endif

#ifdef WOLFSSL_S32K3_ECC
    #undef WOLFSSL_S32K3_ECC
    #define WOLFSSL_S32K3_ECC
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif

#ifdef WOLFSSL_S32K3_RSA
    #undef WOLFSSL_S32K3_RSA
    #define WOLFSSL_S32K3_RSA
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif

#ifdef WOLFSSL_S32K3_KDF
    #undef WOLFSSL_S32K3_KDF
    #define WOLFSSL_S32K3_KDF
    #ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
        #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #endif
#endif
#ifdef WOLFSSL_S32K3_SHE
    #undef WOLFSSL_S32K3_SHE
    #define WOLFSSL_S32K3_SHE
    /* Additive gate: keep ENABLE_ALL intact so non-SHE algos stay on. */
#endif

/* Disable S32K3 algorithms if core wolfSSL dependency is disabled */
#if defined(WOLFSSL_S32K3_TRNG) && defined(WC_NO_RNG)
    #undef WOLFSSL_S32K3_TRNG
#endif
#if defined(WOLFSSL_S32K3_SHA) && defined(NO_SHA256)
    #undef WOLFSSL_S32K3_SHA
#endif
#if defined(WOLFSSL_S32K3_AES) && defined(NO_AES)
    #undef WOLFSSL_S32K3_AES
#endif
#if defined(WOLFSSL_S32K3_CMAC) && \
    ((!defined(WOLFSSL_CMAC) && !defined(HAVE_CMAC_KDF)) || defined(NO_AES))
    #undef WOLFSSL_S32K3_CMAC
#endif
#if defined(WOLFSSL_S32K3_ECC) && !defined(HAVE_ECC)
    #undef WOLFSSL_S32K3_ECC
#endif
#if defined(WOLFSSL_S32K3_RSA) && defined(NO_RSA)
    #undef WOLFSSL_S32K3_RSA
#endif
/* Preserve legacy explicit WOLFSSL_S32K3_SHE catalog-only selection before
 * clearing the backend gate when software SHE prerequisites are absent. */
#if defined(WOLFSSL_S32K3_SHE) && !defined(WC_HSE_CATALOG_SHE) && \
    !defined(WC_HSE_NO_CATALOG_SHE)
    #define WC_HSE_CATALOG_SHE
#endif
#if defined(WOLFSSL_S32K3_SHE) && (!defined(WOLFSSL_SHE) || \
    defined(NO_WC_SHE_IMPORT_M123) || defined(NO_AES) || \
    (!defined(WOLFSSL_CMAC) && !defined(HAVE_CMAC_KDF)) || \
    defined(NO_AES_CBC) || \
    (!defined(WOLFSSL_AES_DIRECT) && !defined(WOLFSSL_AES_COUNTER) && \
     !defined(WOLFSSL_AES_CFB) && !defined(WOLFSSL_AES_OFB) && \
     !defined(WOLFSSL_AES_XTS) && !defined(WOLFSSL_DTLS13)))
    #undef WOLFSSL_S32K3_SHE
#endif

/* =============================================================================
 * HSE DMA Window and _native Entry Points
 * =============================================================================
 * Define both of these in user_settings.h to opt in:
 *   #define WC_HSE_DMA_REACHABLE_BASE  <first HSE-reachable address>
 *   #define WC_HSE_DMA_REACHABLE_END   <one past last HSE-reachable address>
 *
 * When both are defined, WC_HSE_ZERO_COPY_ENABLED enables wc_HSE_CanDma() and
 * true zero-copy DMA via *_native[_ex] (and auto-dispatch from standard HAL /
 * WOLFSSL_S32K3_RNG_DIRECT paths) whenever caller buffers lie inside [BASE,
 * END) (and are 32B-aligned in MT builds when cache management is on). Callers
 * must keep DMA-eligible buffers live until the call completes (or drains).
 */
#if defined(WC_HSE_DMA_REACHABLE_BASE) && defined(WC_HSE_DMA_REACHABLE_END)
    #undef  WC_HSE_ZERO_COPY_ENABLED
    #define WC_HSE_ZERO_COPY_ENABLED
#elif defined(WC_HSE_ZERO_COPY_ENABLED)
    #error "WC_HSE_ZERO_COPY_ENABLED requires both DMA_REACHABLE_BASE and _END"
#endif

#if defined(WC_HSE_RNG_DIRECT_ZERO_COPY) && !defined(WC_HSE_ZERO_COPY_ENABLED)
    #error "WC_HSE_RNG_DIRECT_ZERO_COPY requires WC_HSE_DMA_REACHABLE_BASE/_END"
#endif

/* Reject SHA + WC_HSE_NO_ALLOC: streaming SHA allocates devCtx and bounces
 * port-owned outputs (hashLen, stream context) for timeout safety. */
#if defined(WOLFSSL_S32K3_SHA) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_SHA is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Reject CMAC + WC_HSE_NO_ALLOC: streaming CMAC allocates devCtx and bounces
 * port-owned buffers (stream context, tagLen, input) for timeout safety. */
#if defined(WOLFSSL_S32K3_CMAC) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_CMAC is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Reject ECC + WC_HSE_NO_ALLOC: ECC HAL/CryptoCB allocates devCtx and bounces
 * keyInfo, signature, and public-key buffers for timeout safety. */
#if defined(WOLFSSL_S32K3_ECC) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_ECC is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Reject AES + WC_HSE_NO_ALLOC without zero-copy and disabled cache mgmt:
 * bounce paths are compiled out, and strict 32B cache alignment rejects
 * 16B IVs, AES-128 keys, and <=16B GCM tags in place. */
#if defined(WOLFSSL_S32K3_AES) && defined(WC_HSE_NO_ALLOC) && \
    (!defined(WC_HSE_ZERO_COPY_ENABLED) || \
     !defined(WC_HSE_DISABLE_CACHE_MANAGEMENT) || \
     defined(WC_HSE_STRICT_CACHE_ALIGN))
    #error "WOLFSSL_S32K3_AES + WC_HSE_NO_ALLOC needs ZC, no-cache, !strict"
#endif

#if defined(WOLFSSL_S32K3_KEYSTORE) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_KEYSTORE is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Reject RSA + WC_HSE_NO_ALLOC: RSA HAL/CryptoCB allocates devCtx and
 * bounces key buffers and CryptoCB output so HSE timeouts cannot write into
 * wolfCrypt-owned memory after wc_RsaCleanup() frees it. */
#if defined(WOLFSSL_S32K3_RSA) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_RSA is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Reject SHE + WC_HSE_NO_ALLOC: SHE CryptoCB bounces stack/caller buffers so
 * HSE timeouts cannot DMA into popped stack or freed wc_SHE memory, and 1-16B
 * SHE buffers fail WC_HSE_STRICT_CACHE_ALIGN without bounce allocation. */
#if defined(WOLFSSL_S32K3_SHE) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_SHE is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Reject KDF + WC_HSE_NO_ALLOC: staging uses DMA bounce buffers for
 * timeout safety. */
#if defined(WOLFSSL_S32K3_KDF) && defined(WC_HSE_NO_ALLOC)
    #error "WOLFSSL_S32K3_KDF is incompatible with WC_HSE_NO_ALLOC"
#endif

/* Auto-enable All Algorithms (if none explicitly enabled) */
#ifdef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
    #if !defined(WOLFSSL_S32K3_TRNG) && !defined(WC_NO_RNG)
        #define WOLFSSL_S32K3_TRNG
    #endif
    #if !defined(WOLFSSL_S32K3_SHA) && !defined(NO_SHA256) && \
        !defined(WC_HSE_NO_ALLOC)
        #define WOLFSSL_S32K3_SHA
    #endif
    #if !defined(WOLFSSL_S32K3_AES) && !defined(NO_AES) && \
        !defined(WOLFSSL_NO_AES_KEY_SET_CHECK) && \
        !(defined(WC_HSE_NO_ALLOC) && \
          (!defined(WC_HSE_ZERO_COPY_ENABLED) || \
           !defined(WC_HSE_DISABLE_CACHE_MANAGEMENT) || \
           defined(WC_HSE_STRICT_CACHE_ALIGN)))
        #define WOLFSSL_S32K3_AES
    #endif
    #if !defined(WOLFSSL_S32K3_CMAC) && \
        (defined(WOLFSSL_CMAC) || defined(HAVE_CMAC_KDF)) && \
        !defined(NO_AES) && !defined(WC_HSE_NO_ALLOC) && \
        !defined(WOLFSSL_NO_AES_KEY_SET_CHECK)
        #define WOLFSSL_S32K3_CMAC
    #endif
    #if !defined(WOLFSSL_S32K3_ECC) && defined(HAVE_ECC) && \
        !defined(WC_HSE_NO_ALLOC) && !defined(NO_ECC_DHE) && \
        !defined(WOLF_CRYPTO_CB_ONLY_ECC)
        #define WOLFSSL_S32K3_ECC
    #endif
    #if !defined(WOLFSSL_S32K3_RSA) && !defined(NO_RSA) && \
        !defined(WC_HSE_NO_ALLOC) && !defined(WOLF_CRYPTO_CB_ONLY_RSA) && \
        !defined(WOLFSSL_NO_RSA_SW) && \
        !(defined(WOLFSSL_TINY_TLS13_CERT) && \
          !defined(WOLFSSL_TINY_TLS13_RSA_VERIFY))
        #define WOLFSSL_S32K3_RSA
    #endif
    #if !defined(WOLFSSL_S32K3_SHE) && defined(WOLFSSL_SHE) && \
        !defined(NO_WC_SHE_IMPORT_M123) && !defined(NO_AES) && \
        (defined(WOLFSSL_CMAC) || defined(HAVE_CMAC_KDF)) && \
        !defined(NO_AES_CBC) && \
        (defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER) || \
         defined(WOLFSSL_AES_CFB) || defined(WOLFSSL_AES_OFB) || \
         defined(WOLFSSL_AES_XTS) || defined(WOLFSSL_DTLS13)) && \
        !defined(WC_HSE_NO_ALLOC)
        #define WOLFSSL_S32K3_SHE
    #endif
    #undef WOLFSSL_S32K3_ENABLE_ALL_ALGORITHMS
#endif

#ifdef WOLFSSL_S32K3_SHA
    #ifndef WOLF_CRYPTO_CB_COPY
        #define WOLF_CRYPTO_CB_COPY
    #endif
    /* HSE keeps SHA-256 state in opaque exported blobs, not digest[]. */
    #undef WOLFSSL_NO_HASH_RAW
    #define WOLFSSL_NO_HASH_RAW
    #ifndef WC_HSE_SHA_CHUNK_SIZE
        #define WC_HSE_SHA_CHUNK_SIZE  2048U
    #endif
#endif

#ifdef WOLFSSL_S32K3_AES
    #ifndef WOLF_CRYPTO_CB_SETKEY
        #define WOLF_CRYPTO_CB_SETKEY
    #endif
    #ifndef WOLF_PRIVATE_KEY_ID
        #define WOLF_PRIVATE_KEY_ID
    #endif
    #ifndef WC_HSE_CBC_CHUNK_SIZE
        #define WC_HSE_CBC_CHUNK_SIZE  1792U
    #endif
    #ifndef WC_HSE_ECB_CHUNK_SIZE
        #define WC_HSE_ECB_CHUNK_SIZE  1792U
    #endif
    #ifndef WC_HSE_AEAD_CHUNK_SIZE
        #define WC_HSE_AEAD_CHUNK_SIZE 1792U
    #endif
    #ifdef WOLFSSL_NO_AES_KEY_SET_CHECK
        #error "WOLFSSL_S32K3_AES requires AES key-set check"
    #endif
#endif

#ifdef WOLFSSL_S32K3_CMAC
    #ifndef WOLF_PRIVATE_KEY_ID
        #define WOLF_PRIVATE_KEY_ID
    #endif
    /* Required so short CMAC messages (<= WC_HSE_FAST_CMAC_MAX_SIZE) buffer in
     * cmac->msg until Final for the HSE Fast CMAC one-shot path. */
    #ifndef WOLFSSL_HASH_KEEP
        #define WOLFSSL_HASH_KEEP
    #endif
    #ifndef WC_HSE_CMAC_INPUT_MAX_SIZE
        #define WC_HSE_CMAC_INPUT_MAX_SIZE 1792U
    #endif
    #ifndef WC_HSE_FAST_CMAC_MAX_SIZE
        #define WC_HSE_FAST_CMAC_MAX_SIZE  255U
    #endif
    #ifdef WOLFSSL_NO_AES_KEY_SET_CHECK
        #error "WOLFSSL_S32K3_CMAC requires AES key-set check"
    #endif
#endif

#ifdef WOLFSSL_S32K3_ECC
    #ifdef WC_TEST_FORMAT_KEY_CATALOGS
        #ifndef WC_TEST_NO_ECC_SIGN_VERIFY_ZERO_DIGEST
            #define WC_TEST_NO_ECC_SIGN_VERIFY_ZERO_DIGEST
        #endif
        /* For custom/unit HSE-only ECC harnesses. Note: full stock
         * wolfcrypt_test() also exercises raw-byte ECDH, which requires
         * defining WC_HSE_ECC_KEEP_SW_PRIV explicitly alongside
         * WC_TEST_FORMAT_KEY_CATALOGS (otherwise raw ECDH returns
         * MISSING_KEY when software private scalar is absent). */
        #ifndef WC_HSE_ECC_KEEP_SW_PRIV
            #ifndef WC_TEST_SKIP_ECC_PRIVATE_EXPORT
                #define WC_TEST_SKIP_ECC_PRIVATE_EXPORT
            #endif
            #ifndef WC_TEST_SKIP_ECC_CHECK_KEY
                #define WC_TEST_SKIP_ECC_CHECK_KEY
            #endif
        #endif
    #endif
    #ifndef WOLF_CRYPTO_CB_SETKEY
        #define WOLF_CRYPTO_CB_SETKEY
    #endif
    #ifndef WOLF_CRYPTO_CB_EXPORT_KEY
        #define WOLF_CRYPTO_CB_EXPORT_KEY
    #endif
    #ifndef WOLF_PRIVATE_KEY_ID
        #define WOLF_PRIVATE_KEY_ID
    #endif
    /* Mirror settings.h derivation (hse_settings.h runs before HAVE_ECC_SIGN
     * and HAVE_ECC_VERIFY are derived from HAVE_ECC). */
    #if defined(NO_ECC_SIGN) || \
        (defined(ECC_TIMING_RESISTANT) && defined(WC_NO_RNG))
        #ifndef WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN
            #define WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN
        #endif
    #endif
    #ifdef NO_ECC_VERIFY
        #ifndef WOLFSSL_S32K3_DO_NOT_USE_ECDSA_VERIFY
            #define WOLFSSL_S32K3_DO_NOT_USE_ECDSA_VERIFY
        #endif
    #endif
    #ifndef WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN
        #define WC_S32_CRYPTOCB_ECDSA_SIGN
    #endif
    #ifndef WOLFSSL_S32K3_DO_NOT_USE_ECDSA_VERIFY
        #define WC_S32_CRYPTOCB_ECDSA_VERIFY
    #endif
    #if defined(WC_HSE_ECC_KEEP_SW_PRIV) && defined(WOLFSSL_ECC_BLIND_K)
        #error "WC_HSE_ECC_KEEP_SW_PRIV cannot be used with WOLFSSL_ECC_BLIND_K"
    #endif
    #if defined(WC_HSE_ECC_KEEP_SW_PRIV) && \
        defined(WOLFSSL_S32K3_ECC_NATIVE_KEYGEN)
        #error "WC_HSE_ECC_KEEP_SW_PRIV needs S32K3_ECC_NATIVE_KEYGEN off"
    #endif
    #ifdef NO_ECC_DHE
        #error "WOLFSSL_S32K3_ECC is incompatible with NO_ECC_DHE"
    #endif
    #ifdef WOLF_CRYPTO_CB_ONLY_ECC
        #error "WOLFSSL_S32K3_ECC is incompatible with WOLF_CRYPTO_CB_ONLY_ECC"
    #endif
#endif

#if defined(WOLFSSL_S32K3_ECDH) && !defined(WOLFSSL_S32K3_ECC)
    #error "WOLFSSL_S32K3_ECDH requires WOLFSSL_S32K3_ECC"
#endif
#if defined(WOLFSSL_S32K3_ECDH) && !defined(WC_RETURN_ECDH_HSE_KEY_HANDLE)
    #error "WOLFSSL_S32K3_ECDH requires WC_RETURN_ECDH_HSE_KEY_HANDLE"
#endif

#ifdef WOLFSSL_S32K3_RSA
    #ifndef WOLF_CRYPTO_CB_SETKEY
        #define WOLF_CRYPTO_CB_SETKEY
    #endif
    #ifndef WOLF_CRYPTO_CB_EXPORT_KEY
        #define WOLF_CRYPTO_CB_EXPORT_KEY
    #endif
    #ifndef WOLF_PRIVATE_KEY_ID
        #define WOLF_PRIVATE_KEY_ID
    #endif
    #ifdef WOLF_CRYPTO_CB_ONLY_RSA
        #error "WOLFSSL_S32K3_RSA is incompatible with WOLF_CRYPTO_CB_ONLY_RSA"
    #endif
    #ifdef WOLFSSL_NO_RSA_SW
        #error "WOLFSSL_S32K3_RSA is incompatible with WOLFSSL_NO_RSA_SW"
    #endif
    #if defined(WC_HSE_RSA_KEEP_SW_PRIV) && \
        defined(WOLFSSL_S32K3_RSA_NATIVE_KEYGEN)
        #error "WC_HSE_RSA_KEEP_SW_PRIV needs S32K3_RSA_NATIVE_KEYGEN off"
    #endif
    #if defined(WOLFSSL_RSA_VERIFY_ONLY) || \
        defined(WOLFSSL_RSA_PUBLIC_ONLY) || \
        (defined(WOLFSSL_TINY_TLS13_CERT) && \
         defined(WOLFSSL_TINY_TLS13_RSA_VERIFY))
        #ifndef WOLFSSL_S32K3_DO_NOT_USE_RSA_SIGN
            #define WOLFSSL_S32K3_DO_NOT_USE_RSA_SIGN
        #endif
    #endif
    #ifndef WOLFSSL_S32K3_DO_NOT_USE_RSA_SIGN
        #define WC_S32_CRYPTOCB_RSA_SIGN
    #endif
    #ifndef WOLFSSL_S32K3_DO_NOT_USE_RSA_VERIFY
        #define WC_S32_CRYPTOCB_RSA_VERIFY
    #endif
    /* Outer retry budget for transient GENERAL_ERROR during native HSE RSA
     * keygen; compounds with MU-layer WC_HSE_RNG_RETRY_MAX (worst-case
     * WC_HSE_RSA_KEYGEN_RETRIES * WC_HSE_RNG_RETRY_MAX HSE attempts). */
    #ifndef WC_HSE_RSA_KEYGEN_RETRIES
        #define WC_HSE_RSA_KEYGEN_RETRIES       10U
    #endif
    #if (WC_HSE_RSA_KEYGEN_RETRIES <= 0)
        #error "WC_HSE_RSA_KEYGEN_RETRIES must be > 0"
    #endif
    /* Bare-metal busy-wait iterations between native RSA keygen retries when
     * XYIELD() is not defined (with XYIELD(), it is called once per retry). */
    #ifndef WC_HSE_RSA_KEYGEN_RETRY_DELAY
        #define WC_HSE_RSA_KEYGEN_RETRY_DELAY   1000000U
    #endif
#endif

#if (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_ECC) || \
     defined(WOLFSSL_S32K3_RSA) || defined(WOLFSSL_S32K3_KDF)) && \
    defined(WOLF_CRYPTO_CB_KEYSTORE) && !defined(WC_HSE_NO_ALLOC) && \
    !defined(WOLFSSL_S32K3_KEYSTORE)
    #define WOLFSSL_S32K3_KEYSTORE
#endif

#ifdef WOLFSSL_S32K3_KEYSTORE
    #ifndef WOLF_CRYPTO_CB_KEYSTORE
        #define WOLF_CRYPTO_CB_KEYSTORE
    #endif
    #ifndef WOLF_PRIVATE_KEY_ID
        #define WOLF_PRIVATE_KEY_ID
    #endif
#endif

#ifdef WOLFSSL_S32K3_SHE
    #ifndef WOLFSSL_SHE_EXTENDED
        #define WOLFSSL_SHE_EXTENDED
    #endif
    #ifndef WOLF_PRIVATE_KEY_ID
        #define WOLF_PRIVATE_KEY_ID
    #endif
    /* Select SHE-first key catalog layout unless explicitly opted out. */
    #if !defined(WC_HSE_CATALOG_SHE) && !defined(WC_HSE_NO_CATALOG_SHE)
        #define WC_HSE_CATALOG_SHE
    #endif
#endif
/* =============================================================================
 * Algorithm Selection Logic - END
 * ===========================================================================*/

#ifdef WC_TEST_FORMAT_KEY_CATALOGS
    #undef WC_TEST_FORMAT_KEY_CATALOGS
    #define WC_TEST_FORMAT_KEY_CATALOGS

    #if defined(FREERTOS) && !defined(WC_HSE_TEST_CATALOG_COMPACT) && \
        !defined(WC_HSE_NO_TEST_CATALOG_COMPACT)
        #define WC_HSE_TEST_CATALOG_COMPACT
    #endif

    /* RAM/NVM catalog group offsets when SHE groups precede other groups. */
    #ifdef WC_HSE_CATALOG_SHE
        #define WC_TEST_NVM_SHE_OFFSET  5
        #define WC_TEST_RAM_SHE_OFFSET  1
    #else
        #define WC_TEST_NVM_SHE_OFFSET  0
        #define WC_TEST_RAM_SHE_OFFSET  0
    #endif

    #define WC_HSE_TEST_CATALOG_NVM     1 /* == HSE_KEY_CATALOG_ID_NVM */
    #define WC_HSE_TEST_CATALOG_RAM     2 /* == HSE_KEY_CATALOG_ID_RAM */
    /* Little-endian WC_HSE_KF_USAGE_{ENCRYPT|DECRYPT|SIGN|VERIFY} (0x000F). */
    #define WC_HSE_TEST_FLAGS_ALL_OPS   0x0F
    /* Key-flag byte literals for test presets (little-endian uint16_t):
     *   0x04 = WC_HSE_KF_USAGE_SIGN,   0x08 = WC_HSE_KF_USAGE_VERIFY,
     *   0x10 = WC_HSE_KF_USAGE_EXCHANGE, hi 0x08 (0x0800) = EXPORTABLE */
    #define WC_HSE_TEST_FLAGS_SIGN_VFY  0x0C /* SIGN | VERIFY */
    #define WC_HSE_TEST_FLAGS_VERIFY    0x08 /* VERIFY */
    #define WC_HSE_TEST_FLAGS_EXCHANGE  0x10 /* EXCHANGE */
    #define WC_HSE_TEST_FLAGS_HI_NONE   0x00 /* high byte: none */
    #define WC_HSE_TEST_FLAGS_HI_EXP    0x08 /* high byte: ACCESS_EXPORTABLE */

    #ifndef WC_TEST_AES_CBC_ID
        #define WC_TEST_AES_CBC_ID \
            { WC_HSE_TEST_CATALOG_RAM, (0 + WC_TEST_RAM_SHE_OFFSET), 0, 0, \
              WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_NONE, 0 }
    #endif
    #ifndef WC_TEST_AES_GCM_ID
        #define WC_TEST_AES_GCM_ID \
            { WC_HSE_TEST_CATALOG_RAM, (0 + WC_TEST_RAM_SHE_OFFSET), 1, 0, \
              WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_NONE, 0 }
    #endif
    #ifndef WC_TEST_AES_ECB_ID
        #define WC_TEST_AES_ECB_ID \
            { WC_HSE_TEST_CATALOG_RAM, (0 + WC_TEST_RAM_SHE_OFFSET), 2, 0, \
              WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_NONE, 0 }
    #endif
    #ifndef WC_TEST_CMAC_ID
        #define WC_TEST_CMAC_ID \
            { WC_HSE_TEST_CATALOG_RAM, (0 + WC_TEST_RAM_SHE_OFFSET), 3, 0, \
              WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_NONE, 0 }
    #endif
    #if defined(WOLFSSL_S32K3_RSA)
    #if defined(USE_CERT_BUFFERS_2048)
        #ifndef WC_TEST_RSA_PRIV_ID
            #define WC_TEST_RSA_PRIV_ID \
                { WC_HSE_TEST_CATALOG_NVM, (0 + WC_TEST_NVM_SHE_OFFSET), 0, 0, \
                  WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_HSE_TEST_CATALOG_COMPACT
            #ifndef WC_TEST_RSA_PUB_ID
                #define WC_TEST_RSA_PUB_ID \
                    { WC_HSE_TEST_CATALOG_RAM, (5 + WC_TEST_RAM_SHE_OFFSET), \
                      0, 0, WC_HSE_TEST_FLAGS_ALL_OPS, \
                      WC_HSE_TEST_FLAGS_HI_EXP, 0 }
            #endif
        #endif
    #elif defined(USE_CERT_BUFFERS_4096) && \
          !defined(WC_HSE_TEST_CATALOG_COMPACT)
        #ifndef WC_TEST_RSA_PRIV_ID
            #define WC_TEST_RSA_PRIV_ID \
                { WC_HSE_TEST_CATALOG_NVM, (1 + WC_TEST_NVM_SHE_OFFSET), 0, 0, \
                  WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_TEST_RSA_PUB_ID
            #define WC_TEST_RSA_PUB_ID \
                { WC_HSE_TEST_CATALOG_RAM, (6 + WC_TEST_RAM_SHE_OFFSET), 0, 0, \
                  WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
    #endif
    #endif /* WOLFSSL_S32K3_RSA */

    #if defined(WOLFSSL_S32K3_RSA) && defined(WC_TEST_RSA_PRIV_ID)
        #ifndef WC_TEST_SKIP_RSA_PRIVATE_EXPORT
            #define WC_TEST_SKIP_RSA_PRIVATE_EXPORT
        #endif
    #endif

    /* Optional dedicated RSA keygen test presets on NVM slot 1 for tests
     * running wc_MakeRsaKey() alongside WC_TEST_RSA_PRIV_ID on slot 0 (NVM RSA
     * groups provision >= 2 slots; stock wolfCrypt test.c binds slot 0). */
    #ifndef WC_TEST_RSA_KEYGEN_2048_ID
        #define WC_TEST_RSA_KEYGEN_2048_ID \
            { WC_HSE_TEST_CATALOG_NVM, (0 + WC_TEST_NVM_SHE_OFFSET), 1, 0, \
              WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
    #endif
    #ifndef WC_HSE_TEST_CATALOG_COMPACT
        #ifndef WC_TEST_RSA_KEYGEN_4096_ID
            #define WC_TEST_RSA_KEYGEN_4096_ID \
                { WC_HSE_TEST_CATALOG_NVM, (1 + WC_TEST_NVM_SHE_OFFSET), 1, 0, \
                  WC_HSE_TEST_FLAGS_ALL_OPS, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
    #endif
    #ifndef WC_TEST_ECC_PAIR_P256_ID
        #define WC_TEST_ECC_PAIR_P256_ID \
            { WC_HSE_TEST_CATALOG_RAM, (1 + WC_TEST_RAM_SHE_OFFSET), 0, 0, \
              (WC_HSE_TEST_FLAGS_SIGN_VFY | WC_HSE_TEST_FLAGS_EXCHANGE), \
              WC_HSE_TEST_FLAGS_HI_EXP, 0 }
    #endif
    #ifndef WC_TEST_ECDH_PAIR_P256_ID
        #define WC_TEST_ECDH_PAIR_P256_ID \
            { WC_HSE_TEST_CATALOG_RAM, (1 + WC_TEST_RAM_SHE_OFFSET), 1, 0, \
              WC_HSE_TEST_FLAGS_EXCHANGE, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
    #endif
    #ifndef WC_HSE_TEST_CATALOG_COMPACT
        #ifndef WC_TEST_ECC_PUB_P256_ID
            #define WC_TEST_ECC_PUB_P256_ID \
                { WC_HSE_TEST_CATALOG_RAM, (2 + WC_TEST_RAM_SHE_OFFSET), 0, \
                  0, WC_HSE_TEST_FLAGS_VERIFY, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_TEST_ECC_PAIR_P521_ID
            #define WC_TEST_ECC_PAIR_P521_ID \
                { WC_HSE_TEST_CATALOG_RAM, (3 + WC_TEST_RAM_SHE_OFFSET), 0, \
                  0, (WC_HSE_TEST_FLAGS_SIGN_VFY | \
                  WC_HSE_TEST_FLAGS_EXCHANGE), WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_TEST_ECC_PUB_P521_ID
            #define WC_TEST_ECC_PUB_P521_ID \
                { WC_HSE_TEST_CATALOG_RAM, (4 + WC_TEST_RAM_SHE_OFFSET), 0, \
                  0, WC_HSE_TEST_FLAGS_VERIFY, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_TEST_ECDH_PUB_P256_ID
            #define WC_TEST_ECDH_PUB_P256_ID \
                { WC_HSE_TEST_CATALOG_RAM, (2 + WC_TEST_RAM_SHE_OFFSET), 1, \
                  0, WC_HSE_TEST_FLAGS_EXCHANGE, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_TEST_ECDH_PAIR_P521_ID
            #define WC_TEST_ECDH_PAIR_P521_ID \
                { WC_HSE_TEST_CATALOG_RAM, (3 + WC_TEST_RAM_SHE_OFFSET), 1, \
                  0, WC_HSE_TEST_FLAGS_EXCHANGE, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
        #ifndef WC_TEST_ECDH_PUB_P521_ID
            #define WC_TEST_ECDH_PUB_P521_ID \
                { WC_HSE_TEST_CATALOG_RAM, (4 + WC_TEST_RAM_SHE_OFFSET), 1, \
                  0, WC_HSE_TEST_FLAGS_EXCHANGE, WC_HSE_TEST_FLAGS_HI_EXP, 0 }
        #endif
    #endif /* !WC_HSE_TEST_CATALOG_COMPACT */
#endif

#endif /* WOLFSSL_S32K3 */

/* S32 Family - Generic CryptoCB Configuration */
#ifndef WOLFSSL_S32_DEVID
    #define WOLFSSL_S32_DEVID 9
#endif

#if !defined(WC_USE_DEVID) && !defined(WC_NO_DEFAULT_DEVID)
    #define WC_USE_DEVID WOLFSSL_S32_DEVID
#endif

/* Stock wolfcrypt she_test() LoadKey sub-test uses static UID vectors on an
 * id-less context; skip unless caller supplies WC_TEST_SHE_LOADKEY_ID. */
#if defined(WOLFSSL_S32K3_SHE) && defined(WC_USE_DEVID) && \
    !defined(WC_TEST_SHE_LOADKEY_ID)
    #ifndef NO_WC_SHE_LOADKEY_TEST
        #define NO_WC_SHE_LOADKEY_TEST
    #endif
#endif

/* ============================================================
 * Per-tuple CryptoCB devIds (RNG: 6 class x MU tuples; SHA-256: 2 MUs).
 * RNG child devIds are opt-in via WOLFSSL_S32K3_RNG_MULTI_DEVID (off by
 * default). Each `#ifndef`-guarded so the integer can be overridden in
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
#ifndef WOLFSSL_S32K3_DEVID_SHA_MU0
    #define WOLFSSL_S32K3_DEVID_SHA_MU0        17
#endif
#ifndef WOLFSSL_S32K3_DEVID_SHA_MU1
    #define WOLFSSL_S32K3_DEVID_SHA_MU1        18
#endif

#if (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0) || \
    (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1)
    #error "WOLFSSL_S32_DEVID must not collide with WOLFSSL_S32K3_DEVID_*"
#endif
#if defined(WOLFSSL_S32K3_SHA) && \
    ((WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_SHA_MU0) || \
     (WOLFSSL_S32_DEVID == WOLFSSL_S32K3_DEVID_SHA_MU1))
    #error "WOLFSSL_S32_DEVID must not collide with WOLFSSL_S32K3_DEVID_SHA_*"
#endif

#endif /* WOLFSSL_S32 */

#endif /* _HSE_SETTINGS_H_ */
