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
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#ifdef WOLFSSL_S32

#if !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB is not defined, S32K3 HSE Port is not supported"
#endif

#ifdef WOLFSSL_S32K3

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef WOLFSSL_S32K3_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* -----------------------------------------------------------------------------
 *  S32K3 Debug Trace Macros (routed via wolfSSL's WOLFSSL_MSG_EX logging)
 * ---------------------------------------------------------------------------*/
#ifdef WOLFSSL_S32K3_DEBUG
    #define WOLFSSL_S32K3_DEBUG_PRINTF WOLFSSL_MSG_EX
#else
    #define WOLFSSL_S32K3_DEBUG_PRINTF(...) do { } while (0)
#endif

#if defined(WOLFSSL_S32K3_DEBUG) && !defined(WOLFSSL_S32K3_WARN_SW_FALLBACK)
    #define WOLFSSL_S32K3_WARN_SW_FALLBACK
#endif
#ifdef WOLFSSL_S32K3_WARN_SW_FALLBACK
    #define WOLFSSL_S32K3_SW_FALLBACK_PRINTF WOLFSSL_MSG_EX
#else
    #define WOLFSSL_S32K3_SW_FALLBACK_PRINTF(...) do { } while (0)
#endif

#ifdef WOLFSSL_HSE_DEBUG
    #define WOLFSSL_HSE_DEBUG_PRINTF WOLFSSL_MSG_EX
#else
    #define WOLFSSL_HSE_DEBUG_PRINTF(...) do { } while (0)
#endif

#if defined(WOLFSSL_HSE_SRVRSP_DEBUG) || defined(WOLFSSL_HSE_DEBUG)
    #define WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF WOLFSSL_MSG_EX
#else
    #define WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF(...) do { } while (0)
#endif

#ifdef WOLFSSL_S32K3_DEBUG_CRYPTOCB
    #define WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF WOLFSSL_MSG_EX
#else
    #define WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(...) do { } while (0)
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

/* Legacy hash streaming context allocation marker kept for source
 * compatibility (SHA-256 tracks HSE ownership via devCtx != NULL). */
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
    #ifdef WOLFSSL_S32K3_RNG_MULTI_DEVID
        /* Register/unregister all per-tuple RNG child devIds (atomic rollback
         * on partial failure). Opt-in via WOLFSSL_S32K3_RNG_MULTI_DEVID. */
        WC_HSE_API int wc_S32K3_RegisterRngDevices(void);
        WC_HSE_API void wc_S32K3_UnRegisterRngDevices(void);
    #endif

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

/* SHA-256 CryptoCB/streaming API (devId != INVALID_DEVID). Returns 0 or wolf
 * err; acquisition/alloc/HSE Update errors poison ctx (BAD_FUNC_ARG leaves
 * prior state intact); non-NULL heap must outlive WC_TIMEOUT_E. */
#if defined(WOLFSSL_S32K3_SHA)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Default-MU SHA-256 CryptoCB handler (WC_DEFAULT_SHA_DEVID). */
        WC_HSE_API int wc_S32K3_CryptoCb_Sha(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_SHA wc_S32K3_CryptoCb_Sha

        /* Deep-copy (frees dst first) and release (frees devCtx only, returns
         * 0) helpers for HSE-backed wc_Sha256 streaming contexts. */
        WC_HSE_API int wc_s32k3_sha256_copy(wc_Sha256* src, wc_Sha256* dst);
        WC_HSE_API int wc_s32k3_sha256_free(wc_Sha256* sha256);

        /* Auto-acquire stream/channel on WC_DEFAULT_SHA_MU (requires prior
         * wc_HSE_TransportInit). */
        WC_HSE_API int wc_s32k3_sha256_update(wc_Sha256* sha256,
                                              const unsigned char* data,
                                              unsigned int len);
        WC_HSE_API int wc_s32k3_sha256_final(wc_Sha256* sha256,
                                             unsigned char* hash);

        /* Streaming update & final on caller-owned (mu, channel, streamId):
         * acquire stream before channel, release channel before stream. On
         * WC_TIMEOUT_E, release the channel and hold streamId until
         * wc_HSE_ReclaimAbandoned() == 0 before calling wc_HSE_ReleaseStream().
         * Returns 0 or wolfCrypt error (BAD_FUNC_ARG, BUFFER_E, BAD_MUTEX_E,
         * WC_HW_E, WC_TIMEOUT_E, MEMORY_E). */
        WC_HSE_API int wc_s32k3_sha256_update_ex(wc_Sha256* sha256,
                                                 const unsigned char* data,
                                                 unsigned int len, uint8_t mu,
                                                 int8_t channel,
                                                 int8_t streamId);
        WC_HSE_API int wc_s32k3_sha256_final_ex(wc_Sha256* sha256,
                                                unsigned char* hash,
                                                uint8_t mu, int8_t channel,
                                                int8_t streamId);

        /* Per-MU SHA-256 CryptoCB handler (SHA_MU0/_MU1; handles HASH, COPY,
         * FREE) and child-devId register/unregister (atomic rollback). */
        WC_HSE_API int wc_S32K3_CryptoCb_ShaPerMU(int devId,
                                                  wc_CryptoInfo* info,
                                                  void* ctx);
        WC_HSE_API int wc_S32K3_RegisterShaDevices(void);
        WC_HSE_API void wc_S32K3_UnRegisterShaDevices(void);
    #endif
#else
    #undef WC_S32_CRYPTOCB_SHA
#endif

/* CryptoCB COPY/FREE lifecycle handlers for stateful HSE contexts. */
#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
#if defined(WOLF_CRYPTO_CB_COPY)
    WC_HSE_API int wc_S32K3_CryptoCb_Copy(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_COPY wc_S32K3_CryptoCb_Copy
#endif

#if defined(WOLF_CRYPTO_CB_FREE)
    WC_HSE_API int wc_S32K3_CryptoCb_Free(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_FREE wc_S32K3_CryptoCb_Free
#endif

#if defined(WOLF_CRYPTO_CB_SETKEY) && defined(WOLFSSL_S32K3_AES)
    /* SetKey callback: RAM IMPORT sets SW_KEY & returns CRYPTOCB_UNAVAILABLE;
     * SKIP_IMPORT ignores key bytes & returns 0. Errors: BAD_FUNC_ARG,
     * MEMORY_E, acquire error, WC_HW_E, or WC_TIMEOUT_E. */
    WC_HSE_API int wc_S32K3_CryptoCb_SetKey(int devId, wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_SETKEY wc_S32K3_CryptoCb_SetKey
#endif
#if defined(WOLF_CRYPTO_CB_KEYSTORE) && defined(WOLFSSL_S32K3_KEYSTORE)
    /* KeyStore callback: IMPORT_PLAIN (AES), DELETE, and GET_INFO over 7-byte
     * WOLF_PRIVATE_KEY_ID or 4-byte wc_hseKeyHandle_t. */
    WC_HSE_API int wc_S32K3_CryptoCb_KeyStore(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_KEYSTORE wc_S32K3_CryptoCb_KeyStore
#endif
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */

/* AES (CBC / ECB / GCM) CryptoCB entry points. */
#if defined(WOLFSSL_S32K3_AES)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* AES cipher callback (CBC/ECB/GCM; requires bound devCtx; clears
         * keyInstalled on SKIP_IMPORT). Returns 0, CRYPTOCB_UNAVAILABLE,
         * BAD_FUNC_ARG, BAD_LENGTH_E, BAD_MUTEX_E, WC_HW_E, TIMEOUT, AUTH_E. */
        WC_HSE_API int wc_S32K3_CryptoCb_Aes(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_AES wc_S32K3_CryptoCb_Aes

        /* Direct HSE-only AES key setup (bypasses software key schedule).
         * Requires aes initialized via wc_AesInit_Id() with a 7-byte HSE ID,
         * non-NULL key (even when SKIP_IMPORT is set), and 16/24/32-byte
         * keylen. Clears any prior software key/GCM state and
         * WC_HSE_CTRL_SW_KEY, binds devCtx, imports into HSE unless
         * SKIP_IMPORT is set, and updates IV/keylen/rounds. _ex uses a
         * caller-owned MU channel without releasing it. Returns 0,
         * BAD_FUNC_ARG, CRYPTOCB_UNAVAILABLE (unbound or unsupported keylen
         * without SKIP_IMPORT), MEMORY_E, WC_TIMEOUT_E, or WC_HW_E. */
        WC_HSE_API int wc_S32K3_AesSetKey_HSE(Aes* aes, const byte* key,
                                              word32 keylen, const byte* iv);
        WC_HSE_API int wc_S32K3_AesSetKey_HSE_ex(Aes* aes, const byte* key,
                                                 word32 keylen, const byte* iv,
                                                 int8_t channel);
    #endif
#else
    #undef WC_S32_CRYPTOCB_AES
    #undef WC_S32_CRYPTOCB_SETKEY
#endif

/* AES-CMAC CryptoCB and streaming/Fast-CMAC entry points. */
#ifdef WOLFSSL_S32K3_CMAC
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* CMAC CryptoCB (Init, Update, Final). Keyed one-shots (key != NULL)
         * decline with CRYPTOCB_UNAVAILABLE for software fallback without
         * reading Cmac; HSE one-shot uses wc_InitCmac_Id() then key == NULL,
         * keySz == 0. Returns 0, CRYPTOCB_UNAVAILABLE, BAD_FUNC_ARG /
         * BAD_STATE_E, MEMORY_E, or HW err. */
        WC_HSE_API int wc_S32K3_CryptoCb_Cmac(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_CMAC wc_S32K3_CryptoCb_Cmac

        /* Streaming CMAC update (do not mix wc_CMAC_Grow on HSE Cmac; fails
         * closed with WC_HW_E after error). */
        WC_HSE_API int wc_s32k3_cmac_update(Cmac* cmac, const byte* in,
                                            word32 inSz);

        /* Streaming/OnePass final (*outSz in [WC_CMAC_TAG_MIN_SZ, 16]; resets
         * buffer on success; keeps devCtx for wc_CmacFree). */
        WC_HSE_API int wc_s32k3_cmac_stream_final(Cmac* cmac, byte* out,
                                                  word32* outSz);

        #if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
        /* Fast CMAC final (*outSz in [WC_CMAC_TAG_MIN_SZ, 16]; returns
         * BAD_STATE_E if context already transitioned to streaming). */
        WC_HSE_API int wc_s32k3_cmac_fast_final(Cmac* cmac, byte* out,
                                                word32* outSz);
        #endif
    #endif
#else
    #undef WC_S32_CRYPTOCB_CMAC
#endif

/* Release aes->devCtx while preserving the HSE key slot (call
 * wc_HSE_EraseKey to scrub). Returns BAD_FUNC_ARG if aes is NULL. */
#if (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
WC_HSE_API int wc_s32k3_aes_free(Aes* aes);
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32K3 */
#endif /* WOLFSSL_S32 */
#endif /* _WOLFSSL_S32K3_HSE_PORT_H_ */
