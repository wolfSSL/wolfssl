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
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    #include <wolfssl/wolfcrypt/rsa.h>
#endif
#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)
    #include <wolfssl/wolfcrypt/wc_she.h>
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

#if defined(WOLF_CRYPTO_CB_SETKEY) && \
    (defined(WOLFSSL_S32K3_AES) || \
     (defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
    /* SetKey callback (AES, ECC, RSA): AES RAM IMPORT sets SW_KEY & returns
     * CRYPTOCB_UNAVAILABLE; ECC/RSA idLen == 0 returns CRYPTOCB_UNAVAILABLE;
     * ECC IMPORT validates pubkey (wc_ecc_check_key), loads RAM slot &
     * populates pubkey (+ priv/SW_KEY under KEEP_SW_PRIV); RSA IMPORT loads
     * HSE slot and copies n/e into obj; SKIP_IMPORT validates keyType and
     * bitlen (plus curve for ECC) via GET_KEY_INFO and clears stale public
     * components (no EXPORT_KEY; public data is fetched lazily on export).
     * Errors: BAD_FUNC_ARG, MEMORY_E, ECC_BAD_ARG_E, ECC_CURVE_OID_E,
     * WC_KEY_SIZE_E, MP_VAL, wc_ecc_check_key errors, acq/HW/TIMEOUT. */
    WC_HSE_API int wc_S32K3_CryptoCb_SetKey(int devId, wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_SETKEY wc_S32K3_CryptoCb_SetKey
#else
    #undef WC_S32_CRYPTOCB_SETKEY
#endif
#if defined(WOLF_CRYPTO_CB_KEYSTORE) && defined(WOLFSSL_S32K3_KEYSTORE)
    /* KeyStore callback over 7-byte WOLF_PRIVATE_KEY_ID or 4-byte
     * wc_hseKeyHandle_t: IMPORT_PLAIN (AES and CMAC under WOLFSSL_S32K3_AES;
     * HMAC and DERIVE under WOLFSSL_S32K3_KDF), DELETE, GET_INFO, plus DERIVE,
     * DERIVE_KDF (optional const wc_HSE_KdfCtx_t* in ctx for RAM SHARED_SECRET
     * scratch slots), and COPY under WOLFSSL_S32K3_KDF.
     * Returns 0, CRYPTOCB_UNAVAILABLE, BAD_FUNC_ARG, WC_TIMEOUT_E, or
     * WC_HW_E. */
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

/* Public Key (ECC / RSA) CryptoCB dispatcher and ECC / RSA entry points. */
#if (defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* PK CryptoCB (ECC keygen/sign/verify/ECDH/get-size/get-sig-size, RSA
         * keygen/raw modexp/get-size; declines WC_PK_TYPE_RSA_PKCS so
         * wolfCrypt performs PKCS#1 v1.5/OAEP/PSS padding; range-checks raw
         * RSA inputs against key->n when populated and > 1 on decrypt). Fails
         * closed on HSE-only ECC keys and on RSA private ops with empty SW d
         * when RSA sign offload is disabled (MISSING_KEY). Returns 0,
         * CRYPTOCB_UNAVAILABLE, BAD_FUNC_ARG, BUFFER_E, ECC_BAD_ARG_E,
         * ECC_CURVE_OID_E, WC_KEY_SIZE_E, RSA_OUT_OF_RANGE_E, MP_VAL,
         * NOT_COMPILED_IN, MISSING_KEY, MEMORY_E, acq/HW/TO, or SW keygen. */
        WC_HSE_API int wc_S32K3_CryptoCb_Pk(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_PK wc_S32K3_CryptoCb_Pk
    #endif
#else
    #undef WC_S32_CRYPTOCB_PK
#endif

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Free host devCtx (preserves HSE key slots; call wc_HSE_EraseKey()
         * explicitly if a RAM slot must be erased). Returns BAD_FUNC_ARG if
         * key is NULL, otherwise 0. */
        WC_HSE_API int wc_s32k3_ecc_free_ctx(ecc_key* key);
        #if defined(WC_RETURN_ECDH_HSE_KEY_HANDLE) && \
            defined(HAVE_ECC_DHE) && defined(WOLFSSL_S32K3_ECDH)
        /* Key-handle ECDH (*outlen == 4, target RAM handle in out[0..3]; peer
         * must share active S32K3 devId & 7B id; declines INVALID_DEVID or
         * foreign devId). Acquires channel on private_key->id[MU]. Returns 0,
         * BAD_FUNC_ARG, ECC_BAD_ARG_E (if both dp set & curves differ),
         * MEMORY_E, CRYPTOCB_UNAVAILABLE, MISSING_KEY, acq err, WC_HW_E,
         * WC_TIMEOUT_E. */
        WC_HSE_API int wc_s32k3_ecc_shared_secret(ecc_key* private_key,
                                                  ecc_key* public_key,
                                                  byte* out, word32* outlen);
        /* Caller-owned channel on private_key->id[MU]; same return codes. */
        WC_HSE_API int wc_s32k3_ecc_shared_secret_ex(ecc_key* private_key,
                                                     ecc_key* public_key,
                                                     byte* out, word32* outlen,
                                                     int8_t channel);
        #endif
    #endif
#endif

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Pre-hashed RSASSA-PKCS1-v1.5 verify wrapper (requires VERIFY flag;
         * acquires channel on key->id[MU]; declines non-HSE devId so foreign
         * keys are untouched and wc_FreeRsaKey runs the CryptoCB FREE hook to
         * release devCtx). hashLen must be 20, 28, 32, 48, or 64 bytes
         * (verifies standard non-truncated SHA-1/SHA-2 DigestInfo encodings
         * only). Always sets *result = 0 on entry (when non-NULL); returns 0
         * with *result = 1 on match, or SIG_VERIFY_E with *result = 0 on
         * VERIFY_FAILED. Errors: BAD_FUNC_ARG (NULL/zero args or unsupported
         * hashLen), CRYPTOCB_UNAVAILABLE (non-HSE devId or idLen != 7),
         * MISSING_KEY (failed slot binding), MEMORY_E, acq/HW/TIMEOUT.
         * Under WC_HSE_ZERO_COPY_ENABLED, DMA-eligible sig/hash buffers stay
         * HSE-owned after WC_TIMEOUT_E until channel reclaim completes. */
        WC_HSE_API int wc_s32k3_rsa_verify_wrapper(const byte* sig,
                                                   word32 sigLen,
                                                   const byte* hash,
                                                   word32 hashLen, RsaKey* key,
                                                   int* result);
        /* Free host devCtx (preserves HSE key slots; call wc_HSE_EraseKey()
         * explicitly if a RAM or NVM slot must be erased). Returns
         * BAD_FUNC_ARG if key is NULL, otherwise 0. */
        WC_HSE_API int wc_s32k3_rsa_free_ctx(RsaKey* key);
    #endif
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

/* SHE (Secure Hardware Extension) CryptoCB entry point.
 * Requires info->algo_type == WC_ALGO_TYPE_SHE and wc_SHE_Init_Id() with
 * idLen == WC_HSE_ID_MIN_LEN (7) bytes: id[CATALOG] (NVM groups 0-4, with
 * group 0 slot WC_S32K3_SHE_BOOT_MAC_SLOT for BOOT_MAC, or RAM group 0-4
 * slot 0 = RAM_KEY where id[GROUP] selects auth-key sheGroupIndex),
 * id[GROUP], id[SLOT], id[MU]; contexts without a 7-byte id return
 * CRYPTOCB_UNAVAILABLE (SW fallback for M1-M5; GET_UID has no SW fallback
 * unless WC_SHE_SW_DEFAULT is defined).
 * - GENERATE_M1M2M3: derives target key ID from id[]; non-zero targetKeyId
 *   and authKeyId are decoded from canonical WC_S32K3_SHE_*_ID (target must
 *   match id[]; for RAM_KEY, authKeyId's group must match id[GROUP]; HSE
 *   enforces the full cross-key authorization matrix on SHE_LOAD_KEY). flags
 *   is NXP's 6-bit FID (WC_HSE_SHE_FLAG_*, NOT core 4-bit WC_SHE_FLAG_*).
 *   M2P header and group KDF overrides are scoped to the call and restored.
 * - GENERATE_M4M5: validates id[] slot against imported M1 target key ID
 *   (and RAM_KEY non-zero group against KEY_1..50 authID; any non-zero
 *   targetKeyId must match id[], returning BAD_FUNC_ARG on mismatch) and
 *   requires wc_SHE_ImportM1M2M3() first (else BAD_STATE_E). Ignores
 *   uid/authKeyId/newKey/counter, commits the imported M1-M3 into HSE via
 *   quarantined SHE_LOAD_KEY, and returns HSE's M4/M5 proof (prefer
 *   wc_SHE_LoadKey_Verify_Id()).
 * - GET_UID: requires an id-bound context and ctx pointing to a 16-byte
 *   challenge (BAD_FUNC_ARG if NULL); returns unauthenticated 15-byte UID
 *   (SREG and MAC discarded).
 * Returns 0, BAD_FUNC_ARG, BAD_STATE_E, WC_HW_E, WC_TIMEOUT_E, BAD_MUTEX_E,
 * CRYPTOCB_UNAVAILABLE (GET_COUNTER, EXPORT_KEY, or non-7-byte id contexts),
 * or software wc_SHE_GenerateM1M2M3() errors (e.g. MEMORY_E, AES/CMAC). */
#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        WC_HSE_API int wc_S32K3_CryptoCb_SHE(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_SHE wc_S32K3_CryptoCb_SHE
    #endif
#else
    #undef WC_S32_CRYPTOCB_SHE
#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32K3 */
#endif /* WOLFSSL_S32 */
#endif /* _WOLFSSL_S32K3_HSE_PORT_H_ */
