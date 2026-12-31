/* sha512.c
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

/*
 * SHA-512/384 Build Options:
 *
 * Core:
 * WOLFSSL_SHA512:           Enable SHA-512 support                default: off
 * WOLFSSL_SHA384:           Enable SHA-384 support                default: off
 * WOLFSSL_NOSHA512_224:     Disable SHA-512/224 variant           default: off
 * WOLFSSL_NOSHA512_256:     Disable SHA-512/256 variant           default: off
 *
 * Performance:
 * USE_SLOW_SHA512:          Disable SHA-512 loop unrolling        default: off
 * USE_SLOW_SHA2:            Disable SHA-2 loop unrolling          default: off
 * WOLFSSL_HASH_FLAGS:       Enable hash flags for state tracking  default: off
 * WOLFSSL_HASH_KEEP:        Keep hash input data for reuse        default: off
 * WOLFSSL_SMALL_STACK_CACHE: Cache hash state on small stack      default: off
 * WC_NO_INTERNAL_FUNCTION_POINTERS: Disable internal func ptrs   default: off
 *
 * Hardware Acceleration (SHA-512-specific):
 * WC_ASYNC_ENABLE_SHA512:   Enable async SHA-512 operations       default: off
 * WC_ASYNC_ENABLE_SHA384:   Enable async SHA-384 operations       default: off
 * WOLFSSL_KCAPI_HASH:       Linux kernel crypto API for hashing  default: off
 * WOLFSSL_SE050_HASH:       SE050 hardware hashing               default: off
 * WOLFSSL_SILABS_SHA384:    Silicon Labs SHA-384 acceleration    default: off
 * WOLFSSL_SILABS_SHA512:    Silicon Labs SHA-512 acceleration    default: off
 * NO_IMX6_CAAM_HASH:        Disable i.MX6 CAAM hash             default: off
 * NO_WOLFSSL_ESP32_CRYPT_HASH: Disable ESP32 hash acceleration   default: off
 * WOLFSSL_ARMASM_CRYPTO_SHA512: ARM crypto SHA-512 instructions  default: off
 * STM32_HASH_SHA384:        STM32 hardware SHA-384               default: off
 * STM32_HASH_SHA512:        STM32 hardware SHA-512               default: off
 * WOLFSSL_SHA512_HASHTYPE:  SHA-512 hash type for hw dispatch    default: off
 * MAX3266X_SHA:             MAX3266X hardware SHA                 default: off
 * PSOC6_HASH_SHA2:          PSoC6 hardware SHA-2                 default: off
 * WOLFSSL_RENESAS_RSIP:     Renesas RSIP SHA acceleration        default: off
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_SHA512_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if (defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)) && \
    defined(WOLF_CRYPTO_CB_ONLY_SHA512) && defined(WOLFSSL_RISCV_ASM)
    #error "WOLF_CRYPTO_CB_ONLY_SHA512 is incompatible with SHA-512 hardware" \
           " acceleration backends"
#endif

#if (defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384))

/* determine if we are using Espressif SHA hardware acceleration */
#undef WOLFSSL_USE_ESP32_CRYPT_HASH_HW
#if defined(WOLFSSL_ESP32_CRYPT) && !defined(NO_WOLFSSL_ESP32_CRYPT_HASH)
    #include "sdkconfig.h"
    /* Define a single keyword for simplicity & readability.
     *
     * By default the HW acceleration is on for ESP32 Chipsets,
     * but individual components can be turned off. See user_settings.h
     */
    #define TAG "wc_sha_512"
    #define WOLFSSL_USE_ESP32_CRYPT_HASH_HW
#else
    #undef WOLFSSL_USE_ESP32_CRYPT_HASH_HW
#endif

#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$m")
        #pragma const_seg(".fipsB$m")
    #endif
#endif

#include <wolfssl/wolfcrypt/sha512.h>
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    #include <wolfssl/wolfcrypt/fips_test.h>
#endif
#include <wolfssl/wolfcrypt/cpuid.h>
#include <wolfssl/wolfcrypt/hash.h>

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#ifdef WOLFSSL_IMXRT1170_CAAM
    #include <wolfssl/wolfcrypt/port/caam/wolfcaam_fsl_nxp.h>
#endif

/* deprecated USE_SLOW_SHA2 (replaced with USE_SLOW_SHA512) */
#if defined(USE_SLOW_SHA2) && !defined(USE_SLOW_SHA512)
    #define USE_SLOW_SHA512
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#if FIPS_VERSION3_GE(6,0,0)
    const unsigned int wolfCrypt_FIPS_sha512_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000015 };
    int wolfCrypt_FIPS_SHA512_sanity(void)
    {
        return 0;
    }
#endif


#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    #include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
#endif

#if defined(MAX3266X_SHA)
    /* Already brought in by sha512.h */
    /* #include <wolfssl/wolfcrypt/port/maxim/max3266x.h> */
#endif

#if defined(WOLFSSL_PSOC6_CRYPTO)
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>
#endif

#if defined(WC_C_DYNAMIC_FALLBACK) && \
        defined(WOLFSSL_AESNI) && !defined(USE_INTEL_SPEEDUP)
    /* AES-NI can be enabled with WC_C_DYNAMIC_FALLBACK, but without the rest of
     * USE_INTEL_SPEEDUP, in which case we need to disable the dynamic
     * fallback.
     */
    #undef WC_C_DYNAMIC_FALLBACK
#endif

/* Caller-owned transient scratch for the C transform: the 16-entry message
 * schedule window, so one ForceZero when the public call returns wipes it,
 * instead of a per-block wipe inside the transform.  The working variables T
 * stay a local of the transform: through a pointer they cannot be kept in
 * registers across the 80 rounds (measured ~9% on the C transform), so they
 * keep their small per-block wipe.  Natural alignment suffices; only the C
 * transform uses this. */
typedef struct Sha512TScratch {
    word64 W[16];
} Sha512TScratch;

/* External W providers size by the header constant; keep them in lockstep. */
wc_static_assert(sizeof(Sha512TScratch) == WC_SHA512_TSCRATCH_SIZE);

/* Scratch provisioning for the callers that drive the C transform.  The
 * declared pointer is named sha512TScr.  Under WOLFSSL_SMALL_STACK_CACHE the
 * scratch is the front of the per-context cache allocated at init (the
 * wc_Sha512Transform() backup block sits after it) and is wiped at Free, so
 * WIPE is a no-op there, preserving that configuration's zero per-call
 * cost. */
#if defined(WOLFSSL_SMALL_STACK_CACHE)
    #define WC_SHA512_TSCRATCH_DECL(s) \
        Sha512TScratch* sha512TScr = (Sha512TScratch*)(s)->W
    #define WC_SHA512_TSCRATCH_BEGIN(s) \
        do { if (sha512TScr == NULL) return BAD_FUNC_ARG; } while (0)
    #define WC_SHA512_TSCRATCH_WIPE(s) WC_DO_NOTHING /* wiped at Free */
#else
    /* Stack in big-stack builds, heap under WOLFSSL_SMALL_STACK, per the
     * WC_DECLARE_VAR family (one allocation per public call -- the previous
     * code allocated and freed per block under WOLFSSL_SMALL_STACK). */
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* Zero first: the registration call takes const void*, and a
         * pointer to an uninitialized object trips -Wmaybe-uninitialized
         * under -Werror; a deterministic start also suits the checker. */
        #define WC_SHA512_TSCRATCH_MZ_ADD()                       \
            do {                                                             \
                XMEMSET(sha512TScr, 0, sizeof(Sha512TScratch));                   \
                wc_MemZero_Add("Sha512 transform scratch", sha512TScr,      \
                               sizeof(Sha512TScratch));                       \
            } while (0)
        #define WC_SHA512_TSCRATCH_MZ_CHECK() \
            wc_MemZero_Check(sha512TScr, sizeof(Sha512TScratch))
    #else
        #define WC_SHA512_TSCRATCH_MZ_ADD() WC_DO_NOTHING
        #define WC_SHA512_TSCRATCH_MZ_CHECK() WC_DO_NOTHING
    #endif
    #define WC_SHA512_TSCRATCH_DECL(s) \
        WC_DECLARE_VAR(sha512TScr, Sha512TScratch, 1, (s)->heap)
    #define WC_SHA512_TSCRATCH_BEGIN(s)                                      \
        do {                                                                 \
            WC_ALLOC_VAR_EX(sha512TScr, Sha512TScratch, 1, (s)->heap,        \
                            DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);       \
            WC_SHA512_TSCRATCH_MZ_ADD();                                     \
        } while (0)
    #define WC_SHA512_TSCRATCH_WIPE(s)                                       \
        do {                                                                 \
            ForceZero(sha512TScr, sizeof(Sha512TScratch));                   \
            WC_SHA512_TSCRATCH_MZ_CHECK();                                   \
            WC_FREE_VAR_EX(sha512TScr, (s)->heap, DYNAMIC_TYPE_TMP_BUFFER);  \
        } while (0)
#endif

#if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP)
    #if defined(__GNUC__) && ((__GNUC__ < 4) || \
                              (__GNUC__ == 4 && __GNUC_MINOR__ <= 8))
        #undef  NO_AVX2_SUPPORT
        #define NO_AVX2_SUPPORT
    #endif
    #if defined(__clang__) && ((__clang_major__ < 3) || \
                               (__clang_major__ == 3 && __clang_minor__ <= 5))
        #define NO_AVX2_SUPPORT
    #elif defined(__clang__) && defined(NO_AVX2_SUPPORT)
        #undef NO_AVX2_SUPPORT
    #endif

    #define HAVE_INTEL_AVX1
    #ifndef NO_AVX2_SUPPORT
        #define HAVE_INTEL_AVX2
    #endif
#endif

#if defined(HAVE_INTEL_AVX1)
    /* #define DEBUG_XMM  */
#endif

#if defined(HAVE_INTEL_AVX2)
    #define HAVE_INTEL_RORX
    /* #define DEBUG_YMM  */
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_SHA512
/* WOLF_CRYPTO_CB_ONLY_SHA512 strips the software SHA-512 implementation and
 * routes every operation (SHA-512, SHA-384, SHA-512/224, SHA-512/256) through
 * the crypto callback. It is mutually exclusive with any in-tree SHA-512
 * hardware/asm backend: keep this list in sync with the backend dispatch
 * chains in sha512.c. The RISC-V asm guard lives before the outer file guard;
 * these guards live before the dispatch chain so they are evaluated before a
 * hardware backend wins the #elif chain (in which case the
 * WOLF_CRYPTO_CB_ONLY_SHA512 branch itself is never compiled). */
#if (defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_HASH) && \
        !defined(WOLFSSL_QNX_CAAM)) || \
    defined(WOLFSSL_SILABS_SHA512) || \
    defined(WOLFSSL_KCAPI_HASH) || \
    (defined(WOLFSSL_RENESAS_RSIP) && \
        !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)) || \
    defined(MAX3266X_SHA) || \
    (defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)) || \
    defined(STM32_HASH_SHA512) || \
    defined(PSOC6_HASH_SHA2) || \
    defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) || \
    defined(WOLFSSL_ARMASM) || \
    defined(WOLFSSL_RISCV_ASM) || \
    (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
        (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2)))
    #error "WOLF_CRYPTO_CB_ONLY_SHA512 is incompatible with SHA-512 hardware" \
           " acceleration backends"
#endif
#if defined(HAVE_FIPS)
    #error "WOLF_CRYPTO_CB_ONLY_SHA512 is incompatible with FIPS builds"
#endif
/* WOLFSSL_HASH_KEEP accumulates all Update data into sha->msg and passes it
 * all to hardware in Final. That pattern is driven by port-specific backends
 * (e.g. CAAM) which are already excluded above; the crypto-callback Update
 * path dispatches each chunk directly to the callback instead, so the two
 * mechanisms are incompatible. */
#ifdef WOLFSSL_HASH_KEEP
    #error "WOLF_CRYPTO_CB_ONLY_SHA512 is incompatible with WOLFSSL_HASH_KEEP"
#endif
#endif /* WOLF_CRYPTO_CB_ONLY_SHA512 */

#if defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_HASH) && \
    !defined(WOLFSSL_QNX_CAAM)
    /* functions defined in wolfcrypt/src/port/caam/caam_sha.c */

#elif defined(WOLFSSL_SILABS_SHA512)
    /* functions defined in wolfcrypt/src/port/silabs/silabs_hash.c */

#elif defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */

#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#elif defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */

#elif defined(STM32_HASH_SHA512)

    /* Supports CubeMX HAL or Standard Peripheral Library */

    int wc_InitSha512_ex(wc_Sha512* sha512, void* heap, int devId)
    {
        if (sha512 == NULL)
            return BAD_FUNC_ARG;

        (void)devId;
        (void)heap;

        XMEMSET(sha512, 0, sizeof(wc_Sha512));
        wc_Stm32_Hash_Init(&sha512->stmCtx);
#if defined(WOLFSSL_SHA512_HASHTYPE)
        sha512->hashType = WC_HASH_TYPE_SHA512;
#endif
        return 0;
    }

    int wc_Sha512Update(wc_Sha512* sha512, const byte* data, word32 len)
    {
        int ret = 0;

        if (sha512 == NULL) {
            return BAD_FUNC_ARG;
        }
        if (data == NULL && len == 0) {
            /* valid, but do nothing */
            return 0;
        }
        if (data == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hash_Update(&sha512->stmCtx,
                HASH_ALGOSELECTION_SHA512, data, len, WC_SHA512_BLOCK_SIZE);
            wolfSSL_CryptHwMutexUnLock();
        }
        return ret;
    }

    int wc_Sha512Final(wc_Sha512* sha512, byte* hash)
    {
        int ret = 0;

        if (sha512 == NULL || hash == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hash_Final(&sha512->stmCtx,
                HASH_ALGOSELECTION_SHA512, hash, WC_SHA512_DIGEST_SIZE);
            wolfSSL_CryptHwMutexUnLock();
        }

        (void)wc_InitSha512_ex(sha512, NULL, INVALID_DEVID); /* reset state */

        return ret;
    }
#elif defined(PSOC6_HASH_SHA2)
    /* Functions defined in wolfcrypt/src/port/cypress/psoc6_crypto.c */

#elif defined(WOLF_CRYPTO_CB_ONLY_SHA512)

static int Sha512_CbReset(wc_Sha512* sha512, const word64* initDigest,
    int hashType)
{
    int i;

    if (sha512 == NULL)
        return BAD_FUNC_ARG;

    for (i = 0; i < 8; i++)
        sha512->digest[i] = initDigest[i];

    sha512->buffLen = 0;
    XMEMSET(sha512->buffer, 0, sizeof(sha512->buffer));
    sha512->loLen = 0;
    sha512->hiLen = 0;
#ifdef WOLFSSL_HASH_FLAGS
    sha512->flags = 0;
#endif
#if defined(WOLFSSL_SHA512_HASHTYPE)
    sha512->hashType = hashType;
#else
    (void)hashType;
#endif
    return 0;
}

static int Sha512_CbInit(wc_Sha512* sha512, const word64* initDigest,
    void* heap, int devId, int hashType)
{
    int ret;

    /* Zero the whole struct first so fields not touched by the callback path
     * (e.g. asyncDev, W, devCtx) never expose uninitialized stack data to a
     * callback; the admin fields below are then set explicitly. */
    if (sha512 != NULL)
        XMEMSET(sha512, 0, sizeof(*sha512));

    ret = Sha512_CbReset(sha512, initDigest, hashType);
    if (ret != 0)
        return ret;

    sha512->heap = heap;
    sha512->devId = devId;
    sha512->devCtx = NULL;

    return 0;
}

#ifdef WOLFSSL_SHA512

static const word64 sha512Init[8] = {
    W64LIT(0x6a09e667f3bcc908), W64LIT(0xbb67ae8584caa73b),
    W64LIT(0x3c6ef372fe94f82b), W64LIT(0xa54ff53a5f1d36f1),
    W64LIT(0x510e527fade682d1), W64LIT(0x9b05688c2b3e6c1f),
    W64LIT(0x1f83d9abfb41bd6b), W64LIT(0x5be0cd19137e2179)
};

static int Sha512_CbFinal(wc_Sha512* sha512, byte* hash, size_t digestSz)
{
    if (sha512 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Sha512Hash(sha512, NULL, 0, hash, digestSz);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
    }
    return NO_VALID_DEVID;
}

int wc_InitSha512_ex(wc_Sha512* sha512, void* heap, int devId)
{
    return Sha512_CbInit(sha512, sha512Init, heap, devId,
                         WC_HASH_TYPE_SHA512);
}

int wc_InitSha512(wc_Sha512* sha512)
{
    int devId = INVALID_DEVID;

#ifdef WOLF_CRYPTO_CB
    devId = wc_CryptoCb_DefaultDevID();
#endif
    return wc_InitSha512_ex(sha512, NULL, devId);
}

int wc_Sha512Update(wc_Sha512* sha512, const byte* data, word32 len)
{
    if (sha512 == NULL)
        return BAD_FUNC_ARG;
    if (data == NULL && len == 0)
        return 0;
    if (data == NULL)
        return BAD_FUNC_ARG;

    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Sha512Hash(sha512, data, len, NULL, 0);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
    }
    return NO_VALID_DEVID;
}

int wc_Sha512Final(wc_Sha512* sha512, byte* hash)
{
    return Sha512_CbFinal(sha512, hash, WC_SHA512_DIGEST_SIZE);
}

void wc_Sha512Free(wc_Sha512* sha512)
{
#ifdef WOLF_CRYPTO_CB_FREE
    int ret = 0;
#endif

    if (sha512 == NULL)
        return;

#ifdef WOLF_CRYPTO_CB_FREE
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Free(sha512->devId, WC_ALGO_TYPE_HASH,
                         WC_HASH_TYPE_SHA512, 0, (void*)sha512);
        /* If they want the standard free, they can call it themselves */
        /* via their callback setting devId to INVALID_DEVID */
        /* otherwise assume the callback handled it */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return;
        /* fall-through when unavailable */
    }

    /* silence compiler warning */
    (void)ret;
#endif /* WOLF_CRYPTO_CB_FREE */

    ForceZero(sha512, sizeof(*sha512));
}

int wc_Sha512GetHash(wc_Sha512* sha512, byte* hash)
{
    int ret;
    WC_DECLARE_VAR(tmpSha512, wc_Sha512, 1, 0);

    if (sha512 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    WC_CALLOC_VAR_EX(tmpSha512, wc_Sha512, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Sha512Copy(sha512, tmpSha512);
    if (ret == 0) {
        ret = wc_Sha512Final(tmpSha512, hash);
        wc_Sha512Free(tmpSha512);
    }

    WC_FREE_VAR_EX(tmpSha512, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

int wc_Sha512Copy(wc_Sha512* src, wc_Sha512* dst)
{
    int ret = 0;

    if (src == NULL || dst == NULL || src == dst)
        return BAD_FUNC_ARG;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_COPY)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (src->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Copy(src->devId, WC_ALGO_TYPE_HASH,
                               WC_HASH_TYPE_SHA512, (void*)src, (void*)dst);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when the callback is unavailable */
    }
    ret = 0; /* discard CRYPTOCB_UNAVAILABLE before the plain struct copy */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_COPY */

    wc_Sha512Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha512));

#ifdef WOLFSSL_HASH_FLAGS
    dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif

    return ret;
}

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha512SetFlags(wc_Sha512* sha512, word32 flags)
{
    if (sha512)
        sha512->flags = flags;
    return 0;
}
int wc_Sha512GetFlags(wc_Sha512* sha512, word32* flags)
{
    if (sha512 && flags)
        *flags = sha512->flags;
    return 0;
}
#endif /* WOLFSSL_HASH_FLAGS */

#if !defined(WOLFSSL_NOSHA512_224) && !defined(HAVE_SELFTEST)

static const word64 sha512_224Init[8] = {
    W64LIT(0x8c3d37c819544da2), W64LIT(0x73e1996689dcd4d6),
    W64LIT(0x1dfab7ae32ff9c82), W64LIT(0x679dd514582f9fcf),
    W64LIT(0x0f6d2b697bd44da8), W64LIT(0x77e36f7304c48942),
    W64LIT(0x3f9d85a86a1d36c8), W64LIT(0x1112e6ad91d692a1)
};

int wc_InitSha512_224_ex(wc_Sha512* sha512, void* heap, int devId)
{
    return Sha512_CbInit(sha512, sha512_224Init, heap, devId,
                         WC_HASH_TYPE_SHA512_224);
}

int wc_InitSha512_224(wc_Sha512* sha512)
{
    int devId = INVALID_DEVID;

#ifdef WOLF_CRYPTO_CB
    devId = wc_CryptoCb_DefaultDevID();
#endif
    return wc_InitSha512_224_ex(sha512, NULL, devId);
}

int wc_Sha512_224Update(wc_Sha512* sha512, const byte* data, word32 len)
{
    return wc_Sha512Update(sha512, data, len);
}

int wc_Sha512_224Final(wc_Sha512* sha512, byte* hash)
{
    return Sha512_CbFinal(sha512, hash, WC_SHA512_224_DIGEST_SIZE);
}

void wc_Sha512_224Free(wc_Sha512* sha512)
{
    wc_Sha512Free(sha512);
}

int wc_Sha512_224Copy(wc_Sha512* src, wc_Sha512* dst)
{
    return wc_Sha512Copy(src, dst);
}

int wc_Sha512_224GetHash(wc_Sha512* sha512, byte* hash)
{
    int ret;
    WC_DECLARE_VAR(tmpSha512, wc_Sha512, 1, 0);

    if (sha512 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    WC_CALLOC_VAR_EX(tmpSha512, wc_Sha512, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Sha512_224Copy(sha512, tmpSha512);
    if (ret == 0) {
        ret = wc_Sha512_224Final(tmpSha512, hash);
        wc_Sha512_224Free(tmpSha512);
    }

    WC_FREE_VAR_EX(tmpSha512, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha512_224SetFlags(wc_Sha512* sha512, word32 flags)
{
    return wc_Sha512SetFlags(sha512, flags);
}
int wc_Sha512_224GetFlags(wc_Sha512* sha512, word32* flags)
{
    return wc_Sha512GetFlags(sha512, flags);
}
#endif /* WOLFSSL_HASH_FLAGS */

#endif /* !WOLFSSL_NOSHA512_224 && !HAVE_SELFTEST */

#if !defined(WOLFSSL_NOSHA512_256) && !defined(HAVE_SELFTEST)

static const word64 sha512_256Init[8] = {
    W64LIT(0x22312194fc2bf72c), W64LIT(0x9f555fa3c84c64c2),
    W64LIT(0x2393b86b6f53b151), W64LIT(0x963877195940eabd),
    W64LIT(0x96283ee2a88effe3), W64LIT(0xbe5e1e2553863992),
    W64LIT(0x2b0199fc2c85b8aa), W64LIT(0x0eb72ddc81c52ca2)
};

int wc_InitSha512_256_ex(wc_Sha512* sha512, void* heap, int devId)
{
    return Sha512_CbInit(sha512, sha512_256Init, heap, devId,
                         WC_HASH_TYPE_SHA512_256);
}

int wc_InitSha512_256(wc_Sha512* sha512)
{
    int devId = INVALID_DEVID;

#ifdef WOLF_CRYPTO_CB
    devId = wc_CryptoCb_DefaultDevID();
#endif
    return wc_InitSha512_256_ex(sha512, NULL, devId);
}

int wc_Sha512_256Update(wc_Sha512* sha512, const byte* data, word32 len)
{
    return wc_Sha512Update(sha512, data, len);
}

int wc_Sha512_256Final(wc_Sha512* sha512, byte* hash)
{
    return Sha512_CbFinal(sha512, hash, WC_SHA512_256_DIGEST_SIZE);
}

void wc_Sha512_256Free(wc_Sha512* sha512)
{
    wc_Sha512Free(sha512);
}

int wc_Sha512_256Copy(wc_Sha512* src, wc_Sha512* dst)
{
    return wc_Sha512Copy(src, dst);
}

int wc_Sha512_256GetHash(wc_Sha512* sha512, byte* hash)
{
    int ret;
    WC_DECLARE_VAR(tmpSha512, wc_Sha512, 1, 0);

    if (sha512 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    WC_CALLOC_VAR_EX(tmpSha512, wc_Sha512, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Sha512_256Copy(sha512, tmpSha512);
    if (ret == 0) {
        ret = wc_Sha512_256Final(tmpSha512, hash);
        wc_Sha512_256Free(tmpSha512);
    }

    WC_FREE_VAR_EX(tmpSha512, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha512_256SetFlags(wc_Sha512* sha512, word32 flags)
{
    return wc_Sha512SetFlags(sha512, flags);
}
int wc_Sha512_256GetFlags(wc_Sha512* sha512, word32* flags)
{
    return wc_Sha512GetFlags(sha512, flags);
}
#endif /* WOLFSSL_HASH_FLAGS */

#endif /* !WOLFSSL_NOSHA512_256 && !HAVE_SELFTEST */

#endif /* WOLFSSL_SHA512 */

#ifdef WOLFSSL_SHA384

static const word64 sha384Init[8] = {
    W64LIT(0xcbbb9d5dc1059ed8), W64LIT(0x629a292a367cd507),
    W64LIT(0x9159015a3070dd17), W64LIT(0x152fecd8f70e5939),
    W64LIT(0x67332667ffc00b31), W64LIT(0x8eb44a8768581511),
    W64LIT(0xdb0c2e0d64f98fa7), W64LIT(0x47b5481dbefa4fa4)
};

int wc_InitSha384_ex(wc_Sha384* sha384, void* heap, int devId)
{
    return Sha512_CbInit(sha384, sha384Init, heap, devId,
                         WC_HASH_TYPE_SHA384);
}

int wc_InitSha384(wc_Sha384* sha384)
{
    int devId = INVALID_DEVID;

#ifdef WOLF_CRYPTO_CB
    devId = wc_CryptoCb_DefaultDevID();
#endif
    return wc_InitSha384_ex(sha384, NULL, devId);
}

int wc_Sha384Update(wc_Sha384* sha384, const byte* data, word32 len)
{
    if (sha384 == NULL)
        return BAD_FUNC_ARG;
    if (data == NULL && len == 0)
        return 0;
    if (data == NULL)
        return BAD_FUNC_ARG;

    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Sha384Hash(sha384, data, len, NULL);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
    }
    return NO_VALID_DEVID;
}

int wc_Sha384Final(wc_Sha384* sha384, byte* hash)
{
    if (sha384 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Sha384Hash(sha384, NULL, 0, hash);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
    }
    return NO_VALID_DEVID;
}

void wc_Sha384Free(wc_Sha384* sha384)
{
#ifdef WOLF_CRYPTO_CB_FREE
    int ret = 0;
#endif

    if (sha384 == NULL)
        return;

#ifdef WOLF_CRYPTO_CB_FREE
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Free(sha384->devId, WC_ALGO_TYPE_HASH,
                         WC_HASH_TYPE_SHA384, 0, (void*)sha384);
        /* If they want the standard free, they can call it themselves */
        /* via their callback setting devId to INVALID_DEVID */
        /* otherwise assume the callback handled it */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return;
        /* fall-through when unavailable */
    }

    /* silence compiler warning */
    (void)ret;
#endif /* WOLF_CRYPTO_CB_FREE */

    ForceZero(sha384, sizeof(*sha384));
}

int wc_Sha384GetHash(wc_Sha384* sha384, byte* hash)
{
    int ret;
    WC_DECLARE_VAR(tmpSha384, wc_Sha384, 1, 0);

    if (sha384 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    WC_CALLOC_VAR_EX(tmpSha384, wc_Sha384, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Sha384Copy(sha384, tmpSha384);
    if (ret == 0) {
        ret = wc_Sha384Final(tmpSha384, hash);
        wc_Sha384Free(tmpSha384);
    }

    WC_FREE_VAR_EX(tmpSha384, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

int wc_Sha384Copy(wc_Sha384* src, wc_Sha384* dst)
{
    int ret = 0;

    if (src == NULL || dst == NULL || src == dst)
        return BAD_FUNC_ARG;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_COPY)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (src->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Copy(src->devId, WC_ALGO_TYPE_HASH,
                               WC_HASH_TYPE_SHA384, (void*)src, (void*)dst);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when the callback is unavailable */
    }
    ret = 0; /* discard CRYPTOCB_UNAVAILABLE before the plain struct copy */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_COPY */

    wc_Sha384Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha384));

#ifdef WOLFSSL_HASH_FLAGS
    dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif

    return ret;
}

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha384SetFlags(wc_Sha384* sha384, word32 flags)
{
    if (sha384)
        sha384->flags = flags;
    return 0;
}
int wc_Sha384GetFlags(wc_Sha384* sha384, word32* flags)
{
    if (sha384 && flags)
        *flags = sha384->flags;
    return 0;
}
#endif /* WOLFSSL_HASH_FLAGS */

#endif /* WOLFSSL_SHA384 */
#else

#ifdef WOLFSSL_SHA512

#if (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
     (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))) || \
    defined(WOLFSSL_ARMASM)
static void Sha512_SetTransform(void);
#endif

static int InitSha512(wc_Sha512* sha512)
{
    if (sha512 == NULL)
        return BAD_FUNC_ARG;

    sha512->digest[0] = W64LIT(0x6a09e667f3bcc908);
    sha512->digest[1] = W64LIT(0xbb67ae8584caa73b);
    sha512->digest[2] = W64LIT(0x3c6ef372fe94f82b);
    sha512->digest[3] = W64LIT(0xa54ff53a5f1d36f1);
    sha512->digest[4] = W64LIT(0x510e527fade682d1);
    sha512->digest[5] = W64LIT(0x9b05688c2b3e6c1f);
    sha512->digest[6] = W64LIT(0x1f83d9abfb41bd6b);
    sha512->digest[7] = W64LIT(0x5be0cd19137e2179);

    sha512->buffLen = 0;
    XMEMSET(sha512->buffer, 0, sizeof(sha512->buffer));
    sha512->loLen   = 0;
    sha512->hiLen   = 0;
#ifdef WC_HASH_CHECK_VARIANT
    sha512->digestSz = WC_SHA512_DIGEST_SIZE;
#endif

#if (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
     (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))) || \
    defined(WOLFSSL_ARMASM)
    Sha512_SetTransform();
#endif

#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)

    /* HW needs to be carefully initialized, taking into account soft copy.
    ** If already in use; copy may revert to SW as needed. */
    esp_sha_init(&(sha512->ctx), WC_HASH_TYPE_SHA512);
#endif

#ifdef WOLFSSL_HASH_FLAGS
    sha512->flags = 0;
#endif
#if defined(WOLFSSL_SHA512_HASHTYPE)
    sha512->hashType = WC_HASH_TYPE_SHA512;
#endif /* WOLFSSL_SHA512_HASHTYPE */

    return 0;
}

#if !defined(WOLFSSL_HASH_KEEP)

/* Reset a hash context to its freshly initialized state, reusing its existing
 * allocations.  Like the Final functions, Reset does not destroy sensitive
 * internal state; use the matching Free function for teardown at end of life.
 */
int wc_Sha512Reset(wc_Sha512* sha512) {
    if (sha512 == NULL)
        return BAD_FUNC_ARG;
#ifdef WOLF_CRYPTO_CB
    /* A device may hang state off devCtx that InitSha512() cannot restart.
     * Free and re-init so the callback gets its teardown and setup. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        void* heap = sha512->heap;
        int devId = sha512->devId;
        int ret;
    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
        /* Init_ex starts the object on the SE05x: keep where it hashes. */
        byte useSWCrypt = sha512->useSWCrypt;
    #endif
        wc_Sha512Free(sha512);
        ret = wc_InitSha512_ex(sha512, heap, devId);
    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
        sha512->useSWCrypt = useSWCrypt;
    #endif
        return ret;
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512) && \
    defined(HAVE_INTEL_QA)
    /* QAT caches updates in asyncDev, which InitSha512() cannot discard. */
    {
        int ret = IntelQaSymHashReset(&sha512->asyncDev);
        if (ret != 0)
            return ret;
    }
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* Drop the message an SE05x object buffered; useSWCrypt stays. */
    se050_hash_free(&sha512->se050Ctx);
#endif
    return InitSha512(sha512);
}
#define WC_SHA512RESET_DEFINED
#endif /* !WOLFSSL_HASH_KEEP */

#if !defined(WOLFSSL_NOSHA512_224) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)

/**
 * Initialize given wc_Sha512 structure with value specific to sha512/224.
 * Note that sha512/224 has different initial hash value from sha512.
 * The initial hash value consists of eight 64bit words. They are given
 * in FIPS180-4.
 */
static int InitSha512_224(wc_Sha512* sha512)
{
    if (sha512 == NULL)
        return BAD_FUNC_ARG;

    sha512->digest[0] = W64LIT(0x8c3d37c819544da2);
    sha512->digest[1] = W64LIT(0x73e1996689dcd4d6);
    sha512->digest[2] = W64LIT(0x1dfab7ae32ff9c82);
    sha512->digest[3] = W64LIT(0x679dd514582f9fcf);
    sha512->digest[4] = W64LIT(0x0f6d2b697bd44da8);
    sha512->digest[5] = W64LIT(0x77e36f7304c48942);
    sha512->digest[6] = W64LIT(0x3f9d85a86a1d36c8);
    sha512->digest[7] = W64LIT(0x1112e6ad91d692a1);

    sha512->buffLen = 0;
    XMEMSET(sha512->buffer, 0, sizeof(sha512->buffer));
    sha512->loLen   = 0;
    sha512->hiLen   = 0;
#ifdef WC_HASH_CHECK_VARIANT
    sha512->digestSz = WC_SHA512_224_DIGEST_SIZE;
#endif

#if (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
     (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))) || \
    defined(WOLFSSL_ARMASM)
    Sha512_SetTransform();
#endif

#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    /* HW needs to be carefully initialized, taking into account soft copy.
    ** If already in use; copy may revert to SW as needed.
    **
    ** Note for original ESP32, there's no HW for SHA512/224
    */
    esp_sha_init(&(sha512->ctx), WC_HASH_TYPE_SHA512_224);
#endif

#ifdef WOLFSSL_HASH_FLAGS
    sha512->flags = 0;
#endif
#if defined(WOLFSSL_SHA512_HASHTYPE)
    sha512->hashType = WC_HASH_TYPE_SHA512_224;
#endif /* WOLFSSL_SHA512_HASHTYPE */
    return 0;
}

#if !defined(WOLFSSL_HASH_KEEP)
int wc_Sha512_224Reset(wc_Sha512* sha512) {
    if (sha512 == NULL)
        return BAD_FUNC_ARG;
#ifdef WOLF_CRYPTO_CB
    /* A device may hang state off devCtx that InitSha512_224() cannot restart.
     * Free and re-init so the callback gets its teardown and setup. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        void* heap = sha512->heap;
        int devId = sha512->devId;
        wc_Sha512_224Free(sha512);
        return wc_InitSha512_224_ex(sha512, heap, devId);
    }
#endif
    return InitSha512_224(sha512);
}
#define WC_SHA512_224RESET_DEFINED
#endif /* !WOLFSSL_HASH_KEEP */
#endif /* !WOLFSSL_NOSHA512_224 && !FIPS ... */

#if !defined(WOLFSSL_NOSHA512_256) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
/**
 * Initialize given wc_Sha512 structure with value specific to sha512/256.
 * Note that sha512/256 has different initial hash value from sha512.
 * The initial hash value consists of eight 64bit words. They are given
 * in FIPS180-4.
 */
static int InitSha512_256(wc_Sha512* sha512)
{
    if (sha512 == NULL)
        return BAD_FUNC_ARG;

    sha512->digest[0] = W64LIT(0x22312194fc2bf72c);
    sha512->digest[1] = W64LIT(0x9f555fa3c84c64c2);
    sha512->digest[2] = W64LIT(0x2393b86b6f53b151);
    sha512->digest[3] = W64LIT(0x963877195940eabd);
    sha512->digest[4] = W64LIT(0x96283ee2a88effe3);
    sha512->digest[5] = W64LIT(0xbe5e1e2553863992);
    sha512->digest[6] = W64LIT(0x2b0199fc2c85b8aa);
    sha512->digest[7] = W64LIT(0x0eb72ddc81c52ca2);

    sha512->buffLen = 0;
    XMEMSET(sha512->buffer, 0, sizeof(sha512->buffer));
    sha512->loLen   = 0;
    sha512->hiLen   = 0;
#ifdef WC_HASH_CHECK_VARIANT
    sha512->digestSz = WC_SHA512_256_DIGEST_SIZE;
#endif

#if (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
     (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))) || \
    defined(WOLFSSL_ARMASM)
    Sha512_SetTransform();
#endif

#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    /* HW needs to be carefully initialized, taking into account soft copy.
    ** If already in use; copy may revert to SW as needed.
    **
    ** Note for original ESP32, there's no HW for SHA512/2256.
    */
    esp_sha_init(&(sha512->ctx), WC_HASH_TYPE_SHA512_256);
#endif

#ifdef WOLFSSL_HASH_FLAGS
    sha512->flags = 0;
#endif
#if defined(WOLFSSL_SHA512_HASHTYPE)
    sha512->hashType = WC_HASH_TYPE_SHA512_256;
#endif /* WOLFSSL_SHA512_HASHTYPE */
    return 0;
}

#if !defined(WOLFSSL_HASH_KEEP)
int wc_Sha512_256Reset(wc_Sha512* sha512) {
    if (sha512 == NULL)
        return BAD_FUNC_ARG;
#ifdef WOLF_CRYPTO_CB
    /* A device may hang state off devCtx that InitSha512_256() cannot restart.
     * Free and re-init so the callback gets its teardown and setup. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        void* heap = sha512->heap;
        int devId = sha512->devId;
        wc_Sha512_256Free(sha512);
        return wc_InitSha512_256_ex(sha512, heap, devId);
    }
#endif
    return InitSha512_256(sha512);
}
#define WC_SHA512_256RESET_DEFINED
#endif /* !WOLFSSL_HASH_KEEP */
#endif /* !WOLFSSL_NOSHA512_256 && !FIPS... */

#endif /* WOLFSSL_SHA512 */

/* Hardware Acceleration */
#if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
    (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))

    /*****
    Intel AVX1/AVX2 Macro Control Structure

    #if defined(HAVE_INTEL_SPEEDUP)
        #define HAVE_INTEL_AVX1
        #define HAVE_INTEL_AVX2
    #endif

    int InitSha512(wc_Sha512* sha512) {
         Save/Recover XMM, YMM
         ...

         Check Intel AVX cpuid flags
    }

    #if defined(HAVE_INTEL_AVX1)|| defined(HAVE_INTEL_AVX2)
      Transform_Sha512_AVX1(); # Function prototype
      Transform_Sha512_AVX2(); #
    #endif

      _Transform_Sha512() {     # Native Transform Function body

      }

      int Sha512Update() {
         Save/Recover XMM, YMM
         ...
      }

      int Sha512Final() {
         Save/Recover XMM, YMM
         ...
      }


    #if defined(HAVE_INTEL_AVX1)

       XMM Instructions/INLINE asm Definitions

    #endif

    #if defined(HAVE_INTEL_AVX2)

       YMM Instructions/INLINE asm Definitions

    #endif

    #if defined(HAVE_INTEL_AVX1)

      int Transform_Sha512_AVX1() {
          Stitched Message Sched/Round
      }

    #endif

    #if defined(HAVE_INTEL_AVX2)

      int Transform_Sha512_AVX2() {
          Stitched Message Sched/Round
      }
    #endif

    */


    /* Each platform needs to query info type 1 from cpuid to see if aesni is
     * supported. Also, let's setup a macro for proper linkage w/o ABI conflicts
     */

#ifdef __cplusplus
    extern "C" {
#endif

    #if defined(HAVE_INTEL_AVX1)
        extern int Transform_Sha512_AVX1(wc_Sha512 *sha512);
        extern int Transform_Sha512_AVX1_Len(wc_Sha512 *sha512, word32 len);
    #endif
    #if defined(HAVE_INTEL_AVX2)
        extern int Transform_Sha512_AVX2(wc_Sha512 *sha512);
        extern int Transform_Sha512_AVX2_Len(wc_Sha512 *sha512, word32 len);
        #if defined(HAVE_INTEL_RORX)
            extern int Transform_Sha512_AVX1_RORX(wc_Sha512 *sha512);
            extern int Transform_Sha512_AVX1_RORX_Len(wc_Sha512 *sha512,
                                                      word32 len);
            extern int Transform_Sha512_AVX2_RORX(wc_Sha512 *sha512);
            extern int Transform_Sha512_AVX2_RORX_Len(wc_Sha512 *sha512,
                                                      word32 len);
        #endif
    #endif

#ifdef __cplusplus
    }  /* extern "C" */
#endif

    static cpuid_flags_atomic_t intel_flags = WC_CPUID_ATOMIC_INITIALIZER;

#if defined(WC_C_DYNAMIC_FALLBACK) && !defined(WC_NO_INTERNAL_FUNCTION_POINTERS)
    #define WC_NO_INTERNAL_FUNCTION_POINTERS
#endif

    static int _Transform_Sha512(wc_Sha512 *sha512);
    static int _Transform_Sha512_scr(wc_Sha512 *sha512,
                                     Sha512TScratch* WC_RESTRICT scr);

#ifdef WC_NO_INTERNAL_FUNCTION_POINTERS

    enum sha_methods { SHA512_UNSET = 0, SHA512_AVX1, SHA512_AVX2,
                       SHA512_AVX1_RORX, SHA512_AVX2_RORX, SHA512_C };

    /* note that all write access to this static variable must be idempotent,
     * as arranged by Sha512_SetTransform(), else it will be susceptible to
     * data races.
     */
    static enum sha_methods sha_method = SHA512_UNSET;

    #ifdef WC_C_DYNAMIC_FALLBACK
        /* With the AVX backend, wc_Sha512.buffer is in big endian even though
         * the host is little endian.  For WC_C_DYNAMIC_FALLBACK, which requires
         * alternating between AVX and C, we activate WC_SHA512_RAW_BE_BUFFER,
         * which brings in the below shims for just-in-time byte swapping on
         * each call to the C back end.  This keeps the buffers big endian at
         * all times.
         *
         * Callers test WC_SHA512_RAW_BE_BUFFER rather than
         * WC_C_DYNAMIC_FALLBACK directly: the latter is a global setting whose
         * only prerequisite is WC_HAVE_VECTOR_SPEEDUPS, so it can be set in
         * configurations that never compile these adapters (WOLFSSL_SP_ASM
         * only, 32-bit x86 --enable-intelasm, ...), and suppressing the
         * caller-side byte-reversal there would leave nothing to compensate.
         */
        #define WC_SHA512_RAW_BE_BUFFER
    #endif

    #ifdef WC_SHA512_RAW_BE_BUFFER

    static WC_INLINE int Transform_Sha512_C_from_raw_scr(wc_Sha512 *sha512,
        const byte* data, Sha512TScratch* WC_RESTRICT scr)
    {
        /* data may be unaligned caller input: stage it in the aligned
         * context buffer before word-wise byte reversal. */
        if (data != (const byte*)sha512->buffer)
            XMEMCPY(sha512->buffer, data, WC_SHA512_BLOCK_SIZE);
    #ifdef LITTLE_ENDIAN_ORDER
        ByteReverseWords64(sha512->buffer, sha512->buffer,
                           WC_SHA512_BLOCK_SIZE);
    #endif
        return _Transform_Sha512_scr(sha512, scr);
    }

    static WC_INLINE int Transform_Sha512_C_from_raw(wc_Sha512 *sha512)
    {
        int ret;
        WC_SHA512_TSCRATCH_DECL(sha512);
        WC_SHA512_TSCRATCH_BEGIN(sha512);
        ret = Transform_Sha512_C_from_raw_scr(sha512,
                  (const byte*)sha512->buffer, sha512TScr);
        WC_SHA512_TSCRATCH_WIPE(sha512);
        return ret;
    }

    static WC_INLINE int Transform_Sha512_Len_C_from_raw(wc_Sha512 *sha512,
                                                         word32 len)
    {
        const byte* data = sha512->data;
        int ret = 0;
        WC_SHA512_TSCRATCH_DECL(sha512);

        WC_SHA512_TSCRATCH_BEGIN(sha512);
        while (len >= WC_SHA512_BLOCK_SIZE) {
            ret = Transform_Sha512_C_from_raw_scr(sha512, data, sha512TScr);
            if (ret != 0)
                break;
            data += WC_SHA512_BLOCK_SIZE;
            len  -= WC_SHA512_BLOCK_SIZE;
        }
        WC_SHA512_TSCRATCH_WIPE(sha512);

        return ret;
    }
    #endif /* WC_SHA512_RAW_BE_BUFFER */

    static void Sha512_SetTransform(void)
    {
        if (sha_method != SHA512_UNSET)
            return;

        /* Note that, with WC_C_DYNAMIC_FALLBACK, sha_method records CPU
         * capability only.  Whether vector registers are actually usable is
         * determined independently at each transform via
         * SAVE_VECTOR_REGISTERS2(), allowing a context to move freely between
         * vectorized and C transforms call by call.
         */

        cpuid_get_flags_atomic(&intel_flags);

    #if defined(HAVE_INTEL_AVX2)
        if (IS_INTEL_AVX2(intel_flags)) {
        #ifdef HAVE_INTEL_RORX
            if (IS_INTEL_BMI2(intel_flags)) {
                sha_method = SHA512_AVX2_RORX;
            }
            else
        #endif
            {
                sha_method = SHA512_AVX2;
            }
        }
        else
    #endif
    #if defined(HAVE_INTEL_AVX1)
        if (IS_INTEL_AVX1(intel_flags)) {
        #ifdef HAVE_INTEL_RORX
            if (IS_INTEL_BMI2(intel_flags)) {
                sha_method = SHA512_AVX1_RORX;
            }
            else
        #endif
            {
                sha_method = SHA512_AVX1;
            }
        }
        else
    #endif
        {
            sha_method = SHA512_C;
        }
    }

    static WC_INLINE int Transform_Sha512(wc_Sha512 *sha512) {
        int ret;
    #ifdef WC_C_DYNAMIC_FALLBACK
        if ((sha_method == SHA512_C) ||
            (SAVE_VECTOR_REGISTERS2() != 0))
        {
            return Transform_Sha512_C_from_raw(sha512);
        }
    #else
        if (sha_method == SHA512_C) {
            #ifdef WC_SHA512_RAW_BE_BUFFER
            /* not currently reachable */
            return Transform_Sha512_C_from_raw(sha512);
            #else
            return _Transform_Sha512(sha512);
            #endif
        }
        SAVE_VECTOR_REGISTERS(return _svr_ret;);
    #endif
        switch (sha_method) {
        case SHA512_AVX2:
            ret = Transform_Sha512_AVX2(sha512);
            break;
        case SHA512_AVX2_RORX:
            ret = Transform_Sha512_AVX2_RORX(sha512);
            break;
        case SHA512_AVX1:
            ret = Transform_Sha512_AVX1(sha512);
            break;
        case SHA512_AVX1_RORX:
            ret = Transform_Sha512_AVX1_RORX(sha512);
            break;
        case SHA512_C:
        case SHA512_UNSET:
        default:
            #ifdef WC_SHA512_RAW_BE_BUFFER
            /* not reachable -- the C path exits above, before vector register
             * save -- but must stay layout-correct. */
            ret = Transform_Sha512_C_from_raw(sha512);
            #else
            ret = _Transform_Sha512(sha512);
            #endif
            break;
        }
        RESTORE_VECTOR_REGISTERS();
        return ret;
    }

    static WC_INLINE int Transform_Sha512_Len(wc_Sha512 *sha512, word32 len) {
        int ret;
    #ifdef WC_C_DYNAMIC_FALLBACK
        if ((sha_method == SHA512_C) ||
            (SAVE_VECTOR_REGISTERS2() != 0))
        {
            return Transform_Sha512_Len_C_from_raw(sha512, len);
        }
    #else
        SAVE_VECTOR_REGISTERS(return _svr_ret;);
    #endif
        switch (sha_method) {
        case SHA512_AVX2:
            ret = Transform_Sha512_AVX2_Len(sha512, len);
            break;
        case SHA512_AVX2_RORX:
            ret = Transform_Sha512_AVX2_RORX_Len(sha512, len);
            break;
        case SHA512_AVX1:
            ret = Transform_Sha512_AVX1_Len(sha512, len);
            break;
        case SHA512_AVX1_RORX:
            ret = Transform_Sha512_AVX1_RORX_Len(sha512, len);
            break;
        case SHA512_C:
        case SHA512_UNSET:
        default:
            #ifdef WC_SHA512_RAW_BE_BUFFER
            /* not reachable -- the C path exits above, before vector register
             * save -- but must stay correct. */
            ret = Transform_Sha512_Len_C_from_raw(sha512, len);
            #else
            ret = 0;
            #endif
            break;
        }
        RESTORE_VECTOR_REGISTERS();
        return ret;
    }

#else /* !WC_NO_INTERNAL_FUNCTION_POINTERS */

    static int (*Transform_Sha512_p)(wc_Sha512* sha512) = _Transform_Sha512;
    static int (*Transform_Sha512_Len_p)(wc_Sha512* sha512, word32 len) = NULL;
    static int transform_check = 0;
    #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
    static int Transform_Sha512_is_vectorized = 0;
    #endif

    static WC_INLINE int Transform_Sha512(wc_Sha512 *sha512) {
        int ret;
    #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
        if (Transform_Sha512_is_vectorized)
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
    #endif
        ret = (*Transform_Sha512_p)(sha512);
    #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
        if (Transform_Sha512_is_vectorized)
            RESTORE_VECTOR_REGISTERS();
    #endif
        return ret;
    }
    static WC_INLINE int Transform_Sha512_Len(wc_Sha512 *sha512, word32 len) {
        int ret;
    #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
        if (Transform_Sha512_is_vectorized)
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
    #endif
        ret = (*Transform_Sha512_Len_p)(sha512, len);
    #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
        if (Transform_Sha512_is_vectorized)
            RESTORE_VECTOR_REGISTERS();
    #endif
        return ret;
    }

    static void Sha512_SetTransform(void)
    {
        if (transform_check)
            return;

        cpuid_get_flags_atomic(&intel_flags);

    #if defined(HAVE_INTEL_AVX2)
        if (IS_INTEL_AVX2(intel_flags)) {
        #ifdef HAVE_INTEL_RORX
            if (IS_INTEL_BMI2(intel_flags)) {
                Transform_Sha512_p = Transform_Sha512_AVX2_RORX;
                Transform_Sha512_Len_p = Transform_Sha512_AVX2_RORX_Len;
            #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
                Transform_Sha512_is_vectorized = 1;
            #endif
            }
            else
        #endif
            {
                Transform_Sha512_p = Transform_Sha512_AVX2;
                Transform_Sha512_Len_p = Transform_Sha512_AVX2_Len;
            #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
                Transform_Sha512_is_vectorized = 1;
            #endif
            }
        }
        else
    #endif
    #if defined(HAVE_INTEL_AVX1)
        if (IS_INTEL_AVX1(intel_flags)) {
        #ifdef HAVE_INTEL_RORX
            if (IS_INTEL_BMI2(intel_flags)) {
                Transform_Sha512_p = Transform_Sha512_AVX1_RORX;
                Transform_Sha512_Len_p = Transform_Sha512_AVX1_RORX_Len;
            #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
                Transform_Sha512_is_vectorized = 1;
            #endif
            }
            else
        #endif
            {
                Transform_Sha512_p = Transform_Sha512_AVX1;
                Transform_Sha512_Len_p = Transform_Sha512_AVX1_Len;
            #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
                Transform_Sha512_is_vectorized = 1;
            #endif
            }
        }
        else
    #endif
        {
            Transform_Sha512_p = _Transform_Sha512;
            Transform_Sha512_Len_p = NULL;
        #ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
            Transform_Sha512_is_vectorized = 0;
        #endif
        }

        transform_check = 1;
    }

#endif /* !WC_NO_INTERNAL_FUNCTION_POINTERS */

#elif defined(WOLFSSL_ARMASM)

#ifdef __aarch64__

/* AArch64: choose the SHA-512 crypto extension, NEON or the software
 * implementation at runtime based on CPU features, so a core that lacks the
 * crypto extension and/or NEON still has a working SHA-512. */
#define NEED_SOFT_SHA512

static int transform_check = 0;
static cpuid_flags_atomic_t cpuid_flags = WC_CPUID_ATOMIC_INITIALIZER;

static int _Transform_Sha512(wc_Sha512* sha512);
static int _Transform_Sha512_scr(wc_Sha512* sha512,
                                 Sha512TScratch* WC_RESTRICT scr);
static int Transform_Sha512_C(wc_Sha512* sha512, const byte* data);
static int Transform_Sha512_Len_C(wc_Sha512* sha512, const byte* data,
    word32 len);

/* Initialize to the software fallback so the pointers are never NULL if they
 * are read before Sha512_SetTransform() has published the selected variant. */
static int (*Transform_Sha512_p)(wc_Sha512* sha512, const byte* data)
    = Transform_Sha512_C;
static int (*Transform_Sha512_Len_p)(wc_Sha512* sha512, const byte* data,
    word32 len) = Transform_Sha512_Len_C;

/* Software fallback adapters in the asm (sha512, data[, len]) form. The asm
 * transforms consume raw big-endian input and byte-reverse internally, so the
 * software path mirrors that by reversing the block before _Transform_Sha512()
 * (which reads host-endian words from sha512->buffer). */
static int Transform_Sha512_C(wc_Sha512* sha512, const byte* data)
{
    if (data != (const byte*)sha512->buffer)
        XMEMCPY(sha512->buffer, data, WC_SHA512_BLOCK_SIZE);
#ifdef LITTLE_ENDIAN_ORDER
    ByteReverseWords64(sha512->buffer, sha512->buffer, WC_SHA512_BLOCK_SIZE);
#endif
    return _Transform_Sha512(sha512);
}
static int Transform_Sha512_Len_C(wc_Sha512* sha512, const byte* data,
    word32 len)
{
    int ret = 0;

    while (len >= WC_SHA512_BLOCK_SIZE) {
        ret = Transform_Sha512_C(sha512, data);
        if (ret != 0)
            break;
        data += WC_SHA512_BLOCK_SIZE;
        len  -= WC_SHA512_BLOCK_SIZE;
    }

    return ret;
}

/* The SHA-512 crypto instructions operate on SIMD registers, so the assembly
 * only defines these when NEON is available - see armv8-sha512-asm.S and the
 * prototype guard in sha512.h. */
/* Both transforms below run on v0-v31 and save d8-d15
 * (port/arm/armv8-sha512-asm.S), so a kernel module must bracket them. */
#if defined(__aarch64__) && defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    #define WC_SHA512_ARM64_SVR_BEGIN()                                     \
        do { int _svr_ret = SAVE_VECTOR_REGISTERS2();                       \
             if (_svr_ret != 0) return _svr_ret; } while (0)
    #define WC_SHA512_ARM64_SVR_END()  RESTORE_VECTOR_REGISTERS()
#else
    #define WC_SHA512_ARM64_SVR_BEGIN() WC_DO_NOTHING
    #define WC_SHA512_ARM64_SVR_END()   WC_DO_NOTHING
#endif

#if defined(WOLFSSL_ARMASM_CRYPTO_SHA512) && !defined(WOLFSSL_ARMASM_NO_NEON)
static int Transform_Sha512_crypto_aarch64(wc_Sha512* sha512, const byte* data)
{
    WC_SHA512_ARM64_SVR_BEGIN();
    Transform_Sha512_Len_crypto(sha512, data, WC_SHA512_BLOCK_SIZE);
    WC_SHA512_ARM64_SVR_END();
    return 0;
}
static int Transform_Sha512_Len_crypto_aarch64(wc_Sha512* sha512,
    const byte* data, word32 len)
{
    WC_SHA512_ARM64_SVR_BEGIN();
    Transform_Sha512_Len_crypto(sha512, data, len);
    WC_SHA512_ARM64_SVR_END();
    return 0;
}
#endif
#ifndef WOLFSSL_ARMASM_NO_NEON
static int Transform_Sha512_neon_aarch64(wc_Sha512* sha512, const byte* data)
{
    WC_SHA512_ARM64_SVR_BEGIN();
    Transform_Sha512_Len_neon(sha512, data, WC_SHA512_BLOCK_SIZE);
    WC_SHA512_ARM64_SVR_END();
    return 0;
}
static int Transform_Sha512_Len_neon_aarch64(wc_Sha512* sha512,
    const byte* data, word32 len)
{
    WC_SHA512_ARM64_SVR_BEGIN();
    Transform_Sha512_Len_neon(sha512, data, len);
    WC_SHA512_ARM64_SVR_END();
    return 0;
}
#endif

static WC_INLINE int Transform_Sha512(wc_Sha512 *sha512, const byte* data)
{
    return (*Transform_Sha512_p)(sha512, data);
}
static WC_INLINE int Transform_Sha512_Len(wc_Sha512 *sha512, const byte* data,
    word32 len)
{
    return (*Transform_Sha512_Len_p)(sha512, data, len);
}

static void Sha512_SetTransform(void)
{
    if (transform_check)
        return;

    cpuid_get_flags_atomic(&cpuid_flags);

#if defined(WOLFSSL_ARMASM_CRYPTO_SHA512) && !defined(WOLFSSL_ARMASM_NO_NEON)
    if (IS_AARCH64_SHA512(cpuid_flags)) {
        Transform_Sha512_p     = Transform_Sha512_crypto_aarch64;
        Transform_Sha512_Len_p = Transform_Sha512_Len_crypto_aarch64;
    }
    else
#endif
#ifndef WOLFSSL_ARMASM_NO_NEON
    if (IS_AARCH64_ASIMD(cpuid_flags)) {
        Transform_Sha512_p     = Transform_Sha512_neon_aarch64;
        Transform_Sha512_Len_p = Transform_Sha512_Len_neon_aarch64;
    }
    else
#endif
    {
        Transform_Sha512_p     = Transform_Sha512_C;
        Transform_Sha512_Len_p = Transform_Sha512_Len_C;
    }

    transform_check = 1;
}

#else /* !__aarch64__ : 32-bit Arm (Thumb2 / ARMv7) */

static int transform_check = 0;

#if !defined(WOLFSSL_ARMASM_THUMB2) && !defined(WOLFSSL_ARMASM_SHA512_NO_NEON)
/* The 32-bit Arm NEON transform runs on the d registers, so a kernel module
 * must hold the vector registers around it. */
#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
    #define WC_SHA512_ARM32_SVR_BEGIN()                                     \
        do { int _svr_ret = SAVE_VECTOR_REGISTERS2();                       \
             if (_svr_ret != 0) return _svr_ret; } while (0)
    #define WC_SHA512_ARM32_SVR_END()  RESTORE_VECTOR_REGISTERS()
#else
    #define WC_SHA512_ARM32_SVR_BEGIN() WC_DO_NOTHING
    #define WC_SHA512_ARM32_SVR_END()   WC_DO_NOTHING
#endif
static int Transform_Sha512_neon(wc_Sha512* sha512, const byte* data)
{
    WC_SHA512_ARM32_SVR_BEGIN();
    Transform_Sha512_Len_neon(sha512, data, WC_SHA512_BLOCK_SIZE);
    WC_SHA512_ARM32_SVR_END();
    return 0;
}
static int Transform_Sha512_Len_neon_arm32(wc_Sha512* sha512,
    const byte* data, word32 len)
{
    WC_SHA512_ARM32_SVR_BEGIN();
    Transform_Sha512_Len_neon(sha512, data, len);
    WC_SHA512_ARM32_SVR_END();
    return 0;
}
#endif
#if defined(WOLFSSL_ARMASM_THUMB2) || defined(WOLFSSL_ARMASM_SHA512_NO_NEON)
static int Transform_Sha512_base(wc_Sha512* sha512, const byte* data)
{
    Transform_Sha512_Len_base(sha512, data, WC_SHA512_BLOCK_SIZE);
    return 0;
}
static int Transform_Sha512_Len_base_arm32(wc_Sha512* sha512,
    const byte* data, word32 len)
{
    Transform_Sha512_Len_base(sha512, data, len);
    return 0;
}
#endif

static int (*Transform_Sha512_p)(wc_Sha512* sha512, const byte* data) = NULL;
static int (*Transform_Sha512_Len_p)(wc_Sha512* sha512, const byte* data,
    word32 len) = NULL;

static WC_INLINE int Transform_Sha512(wc_Sha512 *sha512, const byte* data)
{
    return (*Transform_Sha512_p)(sha512, data);
}
static WC_INLINE int Transform_Sha512_Len(wc_Sha512 *sha512, const byte* data,
    word32 len)
{
    return (*Transform_Sha512_Len_p)(sha512, data, len);
}

static void Sha512_SetTransform(void)
{
    if (transform_check)
        return;

#if !defined(WOLFSSL_ARMASM_THUMB2) && !defined(WOLFSSL_ARMASM_SHA512_NO_NEON)
    {
        Transform_Sha512_p = Transform_Sha512_neon;
        Transform_Sha512_Len_p = Transform_Sha512_Len_neon_arm32;
    }
#else
    {
        Transform_Sha512_p = Transform_Sha512_base;
        Transform_Sha512_Len_p = Transform_Sha512_Len_base_arm32;
    }
#endif

    transform_check = 1;
}

#endif /* __aarch64__ */

#elif defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)

/* Scalar (base instruction) SHA-512 transform for big-endian PowerPC (32- and
 * 64-bit).  The asm loads the message words directly, so no byte reversal is
 * needed and the (sha512, data, len) form is used just like the ARM assembly. */
extern void Transform_Sha512_Len(wc_Sha512* sha512, const byte* data,
    word32 len);

#if defined(WOLFSSL_PPC64_ASM) && defined(WOLFSSL_PPC64_ASM_CRYPTO)
/* POWER8+ has a vector SHA-512 sigma instruction (vshasigmad).  When built
 * in, select that implementation at run time if the CPU supports it.
 *
 * A run-time flag with direct calls is used rather than a function pointer:
 * an indirect call would require an ELFv1 function descriptor, whereas direct
 * calls work under both the ELFv1 and ELFv2 ABIs. */
extern void Transform_Sha512_Len_crypto(wc_Sha512* sha512, const byte* data,
    word32 len);

/* Resolved dispatch decision, accessed with the wolfSSL atomic APIs so the
 * lazy one-time detection is free of data races.  WC_CPUID_INITIALIZER means
 * "not yet determined"; the write is idempotent (all callers compute the same
 * value from the atomic master flags), so a benign concurrent double-write is
 * harmless. */
static wolfSSL_Atomic_Uint sha512_use_crypto =
    WOLFSSL_ATOMIC_INITIALIZER(WC_CPUID_INITIALIZER);

/* Detect CPU support via the central cpuid module on first use. */
static WC_INLINE void SHA512_TRANSFORM_LEN(wc_Sha512* sha512, const byte* data,
    word32 len)
{
    unsigned int use_crypto = WOLFSSL_ATOMIC_LOAD(sha512_use_crypto);

    if (use_crypto == WC_CPUID_INITIALIZER) {
        use_crypto = (unsigned int)(IS_PPC64_VEC_CRYPTO(cpuid_get_flags()) != 0);
        WOLFSSL_ATOMIC_STORE(sha512_use_crypto, use_crypto);
    }

    if (use_crypto)
        Transform_Sha512_Len_crypto(sha512, data, len);
    else
        Transform_Sha512_Len(sha512, data, len);
}
/* SHA512_TRANSFORM_LEN is a function here, not a macro, so signal that a
 * dispatcher is provided - otherwise the generic fallback below sees
 * !defined(SHA512_TRANSFORM_LEN) and shadows it with a base-only macro. */
#define SHA512_HAVE_TRANSFORM_LEN
#else
#define SHA512_TRANSFORM_LEN(s, d, l)   Transform_Sha512_Len((s), (d), (l))
#define SHA512_HAVE_TRANSFORM_LEN
#endif

static WC_INLINE int Transform_Sha512(wc_Sha512* sha512, const byte* data)
{
    SHA512_TRANSFORM_LEN(sha512, data, WC_SHA512_BLOCK_SIZE);
    return 0;
}

#define Sha512_SetTransform()   WC_DO_NOTHING

#elif defined(WOLFSSL_RISCV_ASM)

static WC_INLINE int Transform_Sha512(wc_Sha512* sha512, const byte* data)
{
#if defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM)
    Transform_Sha512_Len_riscv_vector(sha512, data, WC_SHA512_BLOCK_SIZE);
#elif defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
    Transform_Sha512_Len_riscv_crypto(sha512, data, WC_SHA512_BLOCK_SIZE);
#else
    Transform_Sha512_Len_riscv(sha512, data, WC_SHA512_BLOCK_SIZE);
#endif
    return 0;
}
static WC_INLINE int Transform_Sha512_Len(wc_Sha512* sha512, const byte* data,
    word32 len)
{
#if defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM)
    Transform_Sha512_Len_riscv_vector(sha512, data, len);
#elif defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
    Transform_Sha512_Len_riscv_crypto(sha512, data, len);
#else
    Transform_Sha512_Len_riscv(sha512, data, len);
#endif
    return 0;
}

#else
    #define Transform_Sha512(sha512) _Transform_Sha512(sha512)

#endif

/* For platforms that share the (sha512, data, len) block-loop call below but
 * don't provide their own dispatcher (e.g. ARM), call the length transform
 * directly. */
#if (defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
     defined(WOLFSSL_PPC32_ASM)) && \
    !defined(SHA512_TRANSFORM_LEN) && !defined(SHA512_HAVE_TRANSFORM_LEN)
#define SHA512_TRANSFORM_LEN(s, d, l)   Transform_Sha512_Len((s), (d), (l))
#endif

#ifdef WOLFSSL_SHA512

static int InitSha512_Family(wc_Sha512* sha512, void* heap, int devId,
                             int (*initfp)(wc_Sha512*))
{
    int ret = 0;

    if (sha512 == NULL) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(sha512, 0, sizeof(*sha512));

    sha512->heap = heap;
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* The software implementation stays compiled in: wc_Sha512Update() and
     * wc_Sha512Final() send the object to the SE05x unless useSWCrypt (zero
     * here) gets set. */
    (void)se050_hash_init(&sha512->se050Ctx, heap);
#endif
#ifdef WOLFSSL_SMALL_STACK_CACHE
    /* This allocation combines the customary W buffer used by
     * _Transform_Sha512() with additional buffer space used by
     * wc_Sha512Transform().
     */
    sha512->W = (word64 *)XMALLOC(sizeof(Sha512TScratch) + WC_SHA512_BLOCK_SIZE,
                                  sha512->heap, DYNAMIC_TYPE_DIGEST);
    if (sha512->W == NULL)
        return MEMORY_E;
#endif
#ifdef WOLF_CRYPTO_CB
    sha512->devId = devId;
    sha512->devCtx = NULL;
#endif

#ifdef WOLFSSL_HASH_KEEP
    sha512->msg  = NULL;
    sha512->len  = 0;
    sha512->used = 0;
#endif

    /* call the initialization function pointed to by initfp */
    ret = initfp(sha512);

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512)
    if (ret == 0) {
        ret = wolfAsync_DevCtxInit(&sha512->asyncDev,
                        WOLFSSL_ASYNC_MARKER_SHA512, sha512->heap, devId);
    }
#else
    (void)devId;
#endif /* WOLFSSL_ASYNC_CRYPT */
#ifdef WOLFSSL_IMXRT1170_CAAM
    if (ret == 0)
        ret = wc_CAAM_HashInit(&sha512->hndl, &sha512->ctx, WC_HASH_TYPE_SHA512);
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    if (ret != 0) {
        XFREE(sha512->W, sha512->heap, DYNAMIC_TYPE_DIGEST);
        sha512->W = NULL;
    }
#endif

    return ret;
} /* InitSha512_Family */

int wc_InitSha512_ex(wc_Sha512* sha512, void* heap, int devId)
{
#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    if (sha512->ctx.mode != ESP32_SHA_INIT) {
        ESP_LOGV(TAG, "Set ctx mode from prior value: "
                      "%d", sha512->ctx.mode);
    }
    /* We know this is a fresh, uninitialized item, so set to INIT */
    sha512->ctx.mode = ESP32_SHA_INIT;
#endif


    return InitSha512_Family(sha512, heap, devId, InitSha512);
}

#if !defined(WOLFSSL_NOSHA512_224) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
int wc_InitSha512_224_ex(wc_Sha512* sha512, void* heap, int devId)
{
#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    /* No SHA512/224 HW support is available, set to SW. */
    sha512->ctx.mode = ESP32_SHA_SW; /* no SHA224 HW, so always SW */
#endif
    return InitSha512_Family(sha512, heap, devId, InitSha512_224);
}
#endif /* !WOLFSSL_NOSHA512_224 ... */

#if !defined(WOLFSSL_NOSHA512_256) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
int wc_InitSha512_256_ex(wc_Sha512* sha512, void* heap, int devId)
{
#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    /* No SHA512/256 HW support is available on ESP32, set to SW. */
    sha512->ctx.mode = ESP32_SHA_SW;
#endif
    return InitSha512_Family(sha512, heap, devId, InitSha512_256);
}
#endif /* !WOLFSSL_NOSHA512_256 ... */

#endif /* WOLFSSL_SHA512 */

#if (!defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_PPC64_ASM) && \
     !defined(WOLFSSL_PPC32_ASM) && !defined(WOLFSSL_RISCV_ASM)) || \
    defined(NEED_SOFT_SHA512)

static const word64 K512[80] = {
    W64LIT(0x428a2f98d728ae22), W64LIT(0x7137449123ef65cd),
    W64LIT(0xb5c0fbcfec4d3b2f), W64LIT(0xe9b5dba58189dbbc),
    W64LIT(0x3956c25bf348b538), W64LIT(0x59f111f1b605d019),
    W64LIT(0x923f82a4af194f9b), W64LIT(0xab1c5ed5da6d8118),
    W64LIT(0xd807aa98a3030242), W64LIT(0x12835b0145706fbe),
    W64LIT(0x243185be4ee4b28c), W64LIT(0x550c7dc3d5ffb4e2),
    W64LIT(0x72be5d74f27b896f), W64LIT(0x80deb1fe3b1696b1),
    W64LIT(0x9bdc06a725c71235), W64LIT(0xc19bf174cf692694),
    W64LIT(0xe49b69c19ef14ad2), W64LIT(0xefbe4786384f25e3),
    W64LIT(0x0fc19dc68b8cd5b5), W64LIT(0x240ca1cc77ac9c65),
    W64LIT(0x2de92c6f592b0275), W64LIT(0x4a7484aa6ea6e483),
    W64LIT(0x5cb0a9dcbd41fbd4), W64LIT(0x76f988da831153b5),
    W64LIT(0x983e5152ee66dfab), W64LIT(0xa831c66d2db43210),
    W64LIT(0xb00327c898fb213f), W64LIT(0xbf597fc7beef0ee4),
    W64LIT(0xc6e00bf33da88fc2), W64LIT(0xd5a79147930aa725),
    W64LIT(0x06ca6351e003826f), W64LIT(0x142929670a0e6e70),
    W64LIT(0x27b70a8546d22ffc), W64LIT(0x2e1b21385c26c926),
    W64LIT(0x4d2c6dfc5ac42aed), W64LIT(0x53380d139d95b3df),
    W64LIT(0x650a73548baf63de), W64LIT(0x766a0abb3c77b2a8),
    W64LIT(0x81c2c92e47edaee6), W64LIT(0x92722c851482353b),
    W64LIT(0xa2bfe8a14cf10364), W64LIT(0xa81a664bbc423001),
    W64LIT(0xc24b8b70d0f89791), W64LIT(0xc76c51a30654be30),
    W64LIT(0xd192e819d6ef5218), W64LIT(0xd69906245565a910),
    W64LIT(0xf40e35855771202a), W64LIT(0x106aa07032bbd1b8),
    W64LIT(0x19a4c116b8d2d0c8), W64LIT(0x1e376c085141ab53),
    W64LIT(0x2748774cdf8eeb99), W64LIT(0x34b0bcb5e19b48a8),
    W64LIT(0x391c0cb3c5c95a63), W64LIT(0x4ed8aa4ae3418acb),
    W64LIT(0x5b9cca4f7763e373), W64LIT(0x682e6ff3d6b2b8a3),
    W64LIT(0x748f82ee5defb2fc), W64LIT(0x78a5636f43172f60),
    W64LIT(0x84c87814a1f0ab72), W64LIT(0x8cc702081a6439ec),
    W64LIT(0x90befffa23631e28), W64LIT(0xa4506cebde82bde9),
    W64LIT(0xbef9a3f7b2c67915), W64LIT(0xc67178f2e372532b),
    W64LIT(0xca273eceea26619c), W64LIT(0xd186b8c721c0c207),
    W64LIT(0xeada7dd6cde0eb1e), W64LIT(0xf57d4f7fee6ed178),
    W64LIT(0x06f067aa72176fba), W64LIT(0x0a637dc5a2c898a6),
    W64LIT(0x113f9804bef90dae), W64LIT(0x1b710b35131c471b),
    W64LIT(0x28db77f523047d84), W64LIT(0x32caab7b40c72493),
    W64LIT(0x3c9ebe0a15c9bebc), W64LIT(0x431d67c49c100d4c),
    W64LIT(0x4cc5d4becb3e42b6), W64LIT(0x597f299cfc657e2a),
    W64LIT(0x5fcb6fab3ad6faec), W64LIT(0x6c44198c4a475817)
};

#define blk0(i) (W[i] = sha512->buffer[i])

#define blk2(i) (\
               W[ (i)     & 15] += \
            s1(W[((i)-2)  & 15])+ \
               W[((i)-7)  & 15] + \
            s0(W[((i)-15) & 15])  \
        )

#define Ch(x,y,z)  ((z) ^ ((x) & ((y) ^ (z))))
#define Maj(x,y,z) (((x) & (y)) | ((z) & ((x) | (y))))

#define a(i) T[(0-(i)) & 7]
#define b(i) T[(1-(i)) & 7]
#define c(i) T[(2-(i)) & 7]
#define d(i) T[(3-(i)) & 7]
#define e(i) T[(4-(i)) & 7]
#define f(i) T[(5-(i)) & 7]
#define g(i) T[(6-(i)) & 7]
#define h(i) T[(7-(i)) & 7]

#define S0(x) (rotrFixed64(x,28) ^ rotrFixed64(x,34) ^ rotrFixed64(x,39))
#define S1(x) (rotrFixed64(x,14) ^ rotrFixed64(x,18) ^ rotrFixed64(x,41))
#define s0(x) (rotrFixed64(x,1)  ^ rotrFixed64(x,8)  ^ ((x)>>7))
#define s1(x) (rotrFixed64(x,19) ^ rotrFixed64(x,61) ^ ((x)>>6))

#define R(i) \
    h(i) += S1(e(i)) + Ch(e(i),f(i),g(i)) + K[(i)+j] + (j ? blk2(i) : blk0(i)); \
    d(i) += h(i); \
    h(i) += S0(a(i)) + Maj(a(i),b(i),c(i))

static int _Transform_Sha512_scr(wc_Sha512* sha512,
                                 Sha512TScratch* WC_RESTRICT scr)
{
    const word64* K = K512;
    word32 j;
    word64 T[8];
    word64* WC_RESTRICT W = scr->W;

    /* Copy digest to working vars */
    XMEMCPY(T, sha512->digest, sizeof(T));

#ifdef USE_SLOW_SHA512
    /* over twice as small, but 50% slower */
    /* 80 operations, not unrolled */
    for (j = 0; j < 80; j += 16) {
        int m;
        for (m = 0; m < 16; m++) { /* braces needed here for macros {} */
            R(m);
        }
    }
#else
    /* 80 operations, partially loop unrolled */
    for (j = 0; j < 80; j += 16) {
        R( 0); R( 1); R( 2); R( 3);
        R( 4); R( 5); R( 6); R( 7);
        R( 8); R( 9); R(10); R(11);
        R(12); R(13); R(14); R(15);
    }
#endif /* USE_SLOW_SHA512 */

    /* Add the working vars back into digest */
    sha512->digest[0] += a(0);
    sha512->digest[1] += b(0);
    sha512->digest[2] += c(0);
    sha512->digest[3] += d(0);
    sha512->digest[4] += e(0);
    sha512->digest[5] += f(0);
    sha512->digest[6] += g(0);
    sha512->digest[7] += h(0);

    /* W is the caller's Sha512TScratch, wiped with one ForceZero when the
     * public call returns.  T is wiped here: keeping it register-resident
     * requires it to be a local, and its wipe is one cache line. */
    ForceZero(T, sizeof(T));
    return 0;
}

/* Compatibility entry with per-call scratch, for the dispatch arms,
 * function-pointer tables, and single-block callers, all of whose signatures
 * stay unchanged.  Bulk callers hoist one scratch across their block loop and
 * call _Transform_Sha512_scr() directly, so the wipe runs once per public
 * call rather than once per block. */
static WC_MAYBE_UNUSED int _Transform_Sha512(wc_Sha512* sha512)
{
    int ret;
    WC_SHA512_TSCRATCH_DECL(sha512);
    WC_SHA512_TSCRATCH_BEGIN(sha512);
    ret = _Transform_Sha512_scr(sha512, sha512TScr);
    WC_SHA512_TSCRATCH_WIPE(sha512);
    return ret;
}
#endif


/* FIPS 180-4 Figure 1: a message is under 2^128 bits, so under 2^125 bytes and
 * the high word of the byte count stays under 2^61. */
#define SHA512_MSG_HI_LIMIT ((word64)1 << 61)

static WC_INLINE int AddLength(wc_Sha512* sha512, word32 len)
{
    word64 lo = sha512->loLen + len;
    word64 hi = sha512->hiLen + ((lo < sha512->loLen) ? 1 : 0);

#if WC_MAX_INPUT_SZ < WOLFSSL_MAX_32BIT
    if (len > WC_MAX_INPUT_SZ) {
        return BAD_FUNC_ARG;
    }
#endif
    if (hi >= SHA512_MSG_HI_LIMIT) {
        return BAD_FUNC_ARG;
    }
    sha512->loLen = lo;
    sha512->hiLen = hi;
    return 0;
}

static WC_INLINE int Sha512Update(wc_Sha512* sha512, const byte* data, word32 len)
{
    int ret = 0;
    /* do block size increments */
    byte* local = (byte*)sha512->buffer;

    /* check that internal buffLen is valid */
    if (sha512->buffLen >= WC_SHA512_BLOCK_SIZE)
        return BUFFER_E;

    if (len == 0)
        return 0;

    ret = AddLength(sha512, len);
    if (ret != 0)
        return ret;

    if (sha512->buffLen > 0) {
        word32 add = min(len, WC_SHA512_BLOCK_SIZE - sha512->buffLen);
        if (add > 0) {
            XMEMCPY(&local[sha512->buffLen], data, add);

            sha512->buffLen += add;
            data            += add;
            len             -= add;
        }

        if (sha512->buffLen == WC_SHA512_BLOCK_SIZE) {
    #if defined(LITTLE_ENDIAN_ORDER) && \
            !defined(WC_SHA512_RAW_BE_BUFFER) && \
            (!defined(WOLFSSL_ESP32_CRYPT) || \
             defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
             defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)) && \
            !defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_PPC64_ASM) && \
            !defined(WOLFSSL_RISCV_ASM)
        #if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
                (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))
            if (!IS_INTEL_AVX1(intel_flags) && !IS_INTEL_AVX2(intel_flags))
        #endif
            {
        #ifdef WOLFSSL_WIDE_BYTE
                WordsFromBytesBE64(sha512->buffer,
                    (const byte*)sha512->buffer, WC_SHA512_BLOCK_SIZE / 8);
        #else
                ByteReverseWords64(sha512->buffer, sha512->buffer,
                                                         WC_SHA512_BLOCK_SIZE);
        #endif
            }
    #endif
    #if defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
        defined(WOLFSSL_PPC32_ASM) || defined(WOLFSSL_RISCV_ASM)
            ret = Transform_Sha512(sha512, (const byte*)sha512->buffer);
    #elif !defined(WOLFSSL_ESP32_CRYPT) || \
           defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
           defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
            ret = Transform_Sha512(sha512);
    #else
            if (sha512->ctx.mode == ESP32_SHA_INIT) {
                esp_sha_try_hw_lock(&sha512->ctx);
            }
            if (sha512->ctx.mode == ESP32_SHA_SW) {
                ByteReverseWords64(sha512->buffer, sha512->buffer,
                                                         WC_SHA512_BLOCK_SIZE);
                ret = Transform_Sha512(sha512);
            }
            else {
                ret = esp_sha512_process(sha512);
            }
    #endif
            if (ret == 0)
                sha512->buffLen = 0;
            else
                len = 0;
        }
    }

#if defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
    defined(WOLFSSL_PPC32_ASM) || defined(WOLFSSL_RISCV_ASM)
    if (len >= WC_SHA512_BLOCK_SIZE) {
        word32 blocksLen = len & ~((word32)WC_SHA512_BLOCK_SIZE-1);

#if defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
        SHA512_TRANSFORM_LEN(sha512, data, blocksLen);
#else
        ret = Transform_Sha512_Len(sha512, data, blocksLen);
        if (ret != 0)
            return ret;
#endif
        data += blocksLen;
        len  -= blocksLen;
    }
#else
#if (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
     (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2)))

    #ifdef WC_NO_INTERNAL_FUNCTION_POINTERS
    if (sha_method != SHA512_C)
    #else
    if (Transform_Sha512_Len_p != NULL)
    #endif

    {
        word32 blocksLen = len & ~((word32)WC_SHA512_BLOCK_SIZE-1);

        if (blocksLen > 0) {
            sha512->data = data;
            /* Byte reversal performed in function if required. */
            ret = Transform_Sha512_Len(sha512, blocksLen);
            if (ret == 0) {
                data += blocksLen;
                len  -= blocksLen;
            }
        }
    }
    else
#endif
#if !defined(LITTLE_ENDIAN_ORDER) || (defined(WOLFSSL_X86_64_BUILD) && \
        defined(USE_INTEL_SPEEDUP) && (defined(HAVE_INTEL_AVX1) || \
        defined(HAVE_INTEL_AVX2)))
    {
        WC_SHA512_TSCRATCH_DECL(sha512);

        WC_SHA512_TSCRATCH_BEGIN(sha512);
        while (len >= WC_SHA512_BLOCK_SIZE) {
            XMEMCPY(local, data, WC_SHA512_BLOCK_SIZE);

            data += WC_SHA512_BLOCK_SIZE;
            len  -= WC_SHA512_BLOCK_SIZE;

        #if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
            (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2)) && \
            !defined(WC_SHA512_RAW_BE_BUFFER)
            if (!IS_INTEL_AVX1(intel_flags) && !IS_INTEL_AVX2(intel_flags))
            {
                ByteReverseWords64(sha512->buffer, sha512->buffer,
                                                          WC_SHA512_BLOCK_SIZE);
            }
        #endif
            /* Byte reversal performed in function if required: under
             * WC_SHA512_RAW_BE_BUFFER the in-loop reversal above is compiled
             * out and the from_raw adapter owns it. */
        #ifdef WC_SHA512_RAW_BE_BUFFER
            ret = Transform_Sha512_C_from_raw_scr(sha512,
                      (const byte*)sha512->buffer, sha512TScr);
        #else
            ret = _Transform_Sha512_scr(sha512, sha512TScr);
        #endif
            if (ret != 0)
                break;
        }
        WC_SHA512_TSCRATCH_WIPE(sha512);
    }
#else
    {
    #if !defined(WOLFSSL_ESP32_CRYPT) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
        WC_SHA512_TSCRATCH_DECL(sha512);

        WC_SHA512_TSCRATCH_BEGIN(sha512);
    #endif
        while (len >= WC_SHA512_BLOCK_SIZE) {
            XMEMCPY(local, data, WC_SHA512_BLOCK_SIZE);

            data += WC_SHA512_BLOCK_SIZE;
            len  -= WC_SHA512_BLOCK_SIZE;
    #if !defined(WOLFSSL_ESP32_CRYPT) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
        #ifdef WOLFSSL_WIDE_BYTE
            WordsFromBytesBE64(sha512->buffer, (const byte*)sha512->buffer,
                WC_SHA512_BLOCK_SIZE / 8);
        #else
            ByteReverseWords64(sha512->buffer, sha512->buffer,
                                                       WC_SHA512_BLOCK_SIZE);
        #endif
    #endif
    #if !defined(WOLFSSL_ESP32_CRYPT) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
            ret = _Transform_Sha512_scr(sha512, sha512TScr);
    #else
            if(sha512->ctx.mode == ESP32_SHA_INIT) {
                esp_sha_try_hw_lock(&sha512->ctx);
            }
            if (sha512->ctx.mode == ESP32_SHA_SW) {
                ByteReverseWords64(sha512->buffer, sha512->buffer,
                                                          WC_SHA512_BLOCK_SIZE);
                ret = Transform_Sha512(sha512);
            }
            else {
                ret = esp_sha512_process(sha512);
            }
    #endif
            if (ret != 0)
                break;
        } /* while (len >= WC_SHA512_BLOCK_SIZE) */
    #if !defined(WOLFSSL_ESP32_CRYPT) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
         defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
        WC_SHA512_TSCRATCH_WIPE(sha512);
    #endif
    }
#endif
#endif

    if (ret == 0 && len > 0) {
        XMEMCPY(local, data, len);
        sha512->buffLen = len;
    }

    return ret;
}

#ifdef WOLFSSL_SHA512

int wc_Sha512Update(wc_Sha512* sha512, const byte* data, word32 len)
{
    if (sha512 == NULL) {
        return BAD_FUNC_ARG;
    }
    if (data == NULL && len == 0) {
        /* valid, but do nothing */
        return 0;
    }
    if (data == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    if (!sha512->useSWCrypt) {
        return se050_hash_update(&sha512->se050Ctx, data, len);
    }
#endif
#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Sha512Hash(sha512, data, len, NULL, 0);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512)
    if (sha512->asyncDev.marker == WOLFSSL_ASYNC_MARKER_SHA512) {
    #if defined(HAVE_INTEL_QA)
        return IntelQaSymSha512(&sha512->asyncDev, NULL, data, len);
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

    return Sha512Update(sha512, data, len);
}

#endif /* WOLFSSL_SHA512 */

#endif /* WOLFSSL_IMX6_CAAM || WOLFSSL_SILABS_SHA512 */

#ifndef WOLF_CRYPTO_CB_ONLY_SHA512

#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_RENESAS_RSIP) && \
   !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/renesas/renesas_fspsm_sha.c */
#elif defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */
#elif defined(STM32_HASH_SHA512)
#elif defined(PSOC6_HASH_SHA2)
#else

static WC_INLINE int Sha512Final(wc_Sha512* sha512)
{
    int ret = 0;
    byte* local;

    if (sha512 == NULL) {
        return BAD_FUNC_ARG;
    }

    local = (byte*)sha512->buffer;

    /* we'll add a 0x80 byte at the end,
    ** so make sure we have appropriate buffer length. */
    if (sha512->buffLen > WC_SHA512_BLOCK_SIZE - 1) {
        return BAD_STATE_E;
    } /* buffLen check */

    local[sha512->buffLen++] = 0x80;  /* add 1 */

    /* pad with zeros */
    if (sha512->buffLen > WC_SHA512_PAD_SIZE) {
        if (sha512->buffLen < WC_SHA512_BLOCK_SIZE ) {
            XMEMSET(&local[sha512->buffLen], 0,
                WC_SHA512_BLOCK_SIZE - sha512->buffLen);
        }

        sha512->buffLen += WC_SHA512_BLOCK_SIZE - sha512->buffLen;
#if defined(LITTLE_ENDIAN_ORDER) && !defined(WC_SHA512_RAW_BE_BUFFER)
    #if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
        (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))
        if (!IS_INTEL_AVX1(intel_flags) && !IS_INTEL_AVX2(intel_flags))
    #endif
        {

        #if (!defined(WOLFSSL_ESP32_CRYPT) || \
              defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
              defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)) && \
             !defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_PPC64_ASM) && \
             !defined(WOLFSSL_RISCV_ASM)
            #ifdef WOLFSSL_WIDE_BYTE
            WordsFromBytesBE64(sha512->buffer, (const byte*)sha512->buffer,
                WC_SHA512_BLOCK_SIZE / 8);
            #else
            ByteReverseWords64(sha512->buffer,sha512->buffer,
                                                         WC_SHA512_BLOCK_SIZE);
            #endif
        #endif
        }

#endif /* LITTLE_ENDIAN_ORDER */
#if defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
    defined(WOLFSSL_PPC32_ASM) || defined(WOLFSSL_RISCV_ASM)
        ret = Transform_Sha512(sha512, (const byte*)sha512->buffer);
        if (ret != 0)
            return ret;
#else
    #if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
       !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
        if (sha512->ctx.mode == ESP32_SHA_INIT) {
            esp_sha_try_hw_lock(&sha512->ctx);
        }
        if (sha512->ctx.mode == ESP32_SHA_SW) {
            ByteReverseWords64(sha512->buffer,sha512->buffer,
                                                         WC_SHA512_BLOCK_SIZE);
            ret = Transform_Sha512(sha512);
        }
        else {
            ret = esp_sha512_process(sha512);
        }
    #else
        ret = Transform_Sha512(sha512);
    #endif
        if (ret != 0) {
            return ret;
        }
#endif

        sha512->buffLen = 0;
    } /* (sha512->buffLen > WC_SHA512_PAD_SIZE) pad with zeros */

    XMEMSET(&local[sha512->buffLen], 0, WC_SHA512_PAD_SIZE - sha512->buffLen);

    /* put lengths in bits */
    sha512->hiLen = (sha512->loLen >>
                        (CHAR_BIT * sizeof(sha512->loLen) - 3)) +
                                                         (sha512->hiLen << 3);
    sha512->loLen = sha512->loLen << 3;

    /* store lengths */
#ifdef WOLFSSL_WIDE_BYTE
    /* CHAR_BIT != 8: 'local' indexes octet cells, not the word64 layout (the
     * buffer[BLOCK/sizeof(word64) - 2/-1] indices assume 16 words per block,
     * which is wrong when sizeof(word64) != 8).  Place the 128-bit bit-length
     * as 16 big-endian octets at the pad offset, then load all 16 big-endian
     * schedule words octet-wise. */
    local[WC_SHA512_PAD_SIZE +  0] = (byte)((sha512->hiLen >> 56) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  1] = (byte)((sha512->hiLen >> 48) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  2] = (byte)((sha512->hiLen >> 40) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  3] = (byte)((sha512->hiLen >> 32) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  4] = (byte)((sha512->hiLen >> 24) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  5] = (byte)((sha512->hiLen >> 16) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  6] = (byte)((sha512->hiLen >>  8) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  7] = (byte)((sha512->hiLen      ) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  8] = (byte)((sha512->loLen >> 56) & 0xFF);
    local[WC_SHA512_PAD_SIZE +  9] = (byte)((sha512->loLen >> 48) & 0xFF);
    local[WC_SHA512_PAD_SIZE + 10] = (byte)((sha512->loLen >> 40) & 0xFF);
    local[WC_SHA512_PAD_SIZE + 11] = (byte)((sha512->loLen >> 32) & 0xFF);
    local[WC_SHA512_PAD_SIZE + 12] = (byte)((sha512->loLen >> 24) & 0xFF);
    local[WC_SHA512_PAD_SIZE + 13] = (byte)((sha512->loLen >> 16) & 0xFF);
    local[WC_SHA512_PAD_SIZE + 14] = (byte)((sha512->loLen >>  8) & 0xFF);
    local[WC_SHA512_PAD_SIZE + 15] = (byte)((sha512->loLen      ) & 0xFF);
    WordsFromBytesBE64(sha512->buffer, (const byte*)sha512->buffer,
        WC_SHA512_BLOCK_SIZE / 8);
#else
#if defined(LITTLE_ENDIAN_ORDER) && !defined(WC_SHA512_RAW_BE_BUFFER)
    #if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
        (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))
        if (!IS_INTEL_AVX1(intel_flags) && !IS_INTEL_AVX2(intel_flags))
    #endif
    #if (!defined(WOLFSSL_ESP32_CRYPT) || \
          defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
          defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)) && \
         !defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_PPC64_ASM) && \
         !defined(WOLFSSL_RISCV_ASM)
            ByteReverseWords64(sha512->buffer, sha512->buffer, WC_SHA512_PAD_SIZE);
    #endif
#endif
    /* ! length ordering dependent on digest endian type ! */

#if !defined(WOLFSSL_ESP32_CRYPT) || \
     defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
     defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    sha512->buffer[WC_SHA512_BLOCK_SIZE / sizeof(word64) - 2] = sha512->hiLen;
    sha512->buffer[WC_SHA512_BLOCK_SIZE / sizeof(word64) - 1] = sha512->loLen;
#endif
#endif /* WOLFSSL_WIDE_BYTE */

#if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
    (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))
    #ifdef WC_SHA512_RAW_BE_BUFFER
    /* raw-buffer convention -- the length words must be big-endian in the
     * stream regardless of which transform consumes the final block. */
    #else
    if (IS_INTEL_AVX1(intel_flags) || IS_INTEL_AVX2(intel_flags))
    #endif
    {
        ByteReverseWords64(&(sha512->buffer[WC_SHA512_BLOCK_SIZE / sizeof(word64) - 2]),
                           &(sha512->buffer[WC_SHA512_BLOCK_SIZE / sizeof(word64) - 2]),
                           WC_SHA512_BLOCK_SIZE - WC_SHA512_PAD_SIZE);
    }
#elif defined(WOLFSSL_ARMASM) || defined(WOLFSSL_RISCV_ASM)
    #define SHA512_PAD_LEN_64  (WC_SHA512_PAD_SIZE / sizeof(word64))
    {
        ByteReverseWords64(&(sha512->buffer[SHA512_PAD_LEN_64]),
                           &(sha512->buffer[SHA512_PAD_LEN_64]),
                           WC_SHA512_BLOCK_SIZE - WC_SHA512_PAD_SIZE);
    }
#elif defined(WOLFSSL_PPC64_ASM) && defined(LITTLE_ENDIAN_ORDER)
    /* The PPC64 assembly loads the message with byte-reversed loads on
     * little-endian, treating the whole block as a big-endian byte stream.  The
     * 128-bit length just stored is in native (little-endian) word order, so
     * reverse it here to keep the block a consistent big-endian stream. */
    {
        ByteReverseWords64(
            &(sha512->buffer[WC_SHA512_PAD_SIZE / sizeof(word64)]),
            &(sha512->buffer[WC_SHA512_PAD_SIZE / sizeof(word64)]),
            WC_SHA512_BLOCK_SIZE - WC_SHA512_PAD_SIZE);
    }
#endif

#if defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
    defined(WOLFSSL_PPC32_ASM) || defined(WOLFSSL_RISCV_ASM)
    ret = Transform_Sha512(sha512, (const byte*)sha512->buffer);
    if (ret != 0)
        return ret;
#else
#if !defined(WOLFSSL_ESP32_CRYPT) || \
      defined(NO_WOLFSSL_ESP32_CRYPT_HASH) || \
      defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    ret = Transform_Sha512(sha512);
#else
    if(sha512->ctx.mode == ESP32_SHA_INIT) {
        /* typically for tiny block: first = last */
        esp_sha_try_hw_lock(&sha512->ctx);
    }
    if (sha512->ctx.mode == ESP32_SHA_SW) {
        ByteReverseWords64(sha512->buffer,
                           sha512->buffer,
                           WC_SHA512_BLOCK_SIZE);
        sha512->buffer[WC_SHA512_BLOCK_SIZE / sizeof(word64) - 2] = sha512->hiLen;
        sha512->buffer[WC_SHA512_BLOCK_SIZE / sizeof(word64) - 1] = sha512->loLen;
        ret = Transform_Sha512(sha512);
    }
    else {
        ret = esp_sha512_digest_process(sha512, 1);
    }
#endif

    if (ret != 0)
        return ret;
#endif

    /* CHAR_BIT != 8: leave digest in host word order; the *Final functions
     * emit big-endian octets via BytesFromWordsBE64 (no in-place reverse). */
    #if defined(LITTLE_ENDIAN_ORDER) && !defined(WOLFSSL_WIDE_BYTE)
        ByteReverseWords64(sha512->digest, sha512->digest,
            WC_SHA512_DIGEST_SIZE);
    #endif


    return 0;
}

#endif /* WOLFSSL_KCAPI_HASH */

#ifdef WOLFSSL_SHA512

#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#elif defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */
#elif defined(STM32_HASH_SHA512)
#elif defined(PSOC6_HASH_SHA2)
#elif defined(WOLFSSL_SILABS_SHA512)
#else

static int Sha512FinalRaw(wc_Sha512* sha512, byte* hash, word32 digestSz)
{
    if (sha512 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WC_HASH_CHECK_VARIANT
    if (sha512->digestSz != digestSz) {
        return BAD_STATE_E;
    }
#endif

#if defined(WOLFSSL_WIDE_BYTE)
    BytesFromWordsBE64(hash, sha512->digest, digestSz);
#elif defined(LITTLE_ENDIAN_ORDER)
    if ((digestSz & 0x7) == 0)
        ByteReverseWords64((word64 *)hash, sha512->digest, digestSz);
    else {
        /* Reverse into a copy so the state is never left reversed. */
        word64 digest[WC_SHA512_DIGEST_SIZE / sizeof(word64)];

        ByteReverseWords64(digest, sha512->digest, WC_SHA512_DIGEST_SIZE);
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("Sha512FinalRaw digest", digest, sizeof(digest));
    #endif
        XMEMCPY(hash, digest, digestSz);
        ForceZero(digest, sizeof(digest));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(digest, sizeof(digest));
    #endif
    }
#else
    XMEMCPY(hash, sha512->digest, digestSz);
#endif

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* FIPS 180-4 sec 6: the chaining value without padding is not a digest:
     * computed, with the non-approved indication. */
    return WC_FIPS_SERVICE_INDICATION;
#else
    return 0;
#endif
}

int wc_Sha512FinalRaw(wc_Sha512* sha512, byte* hash)
{
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* The SE05x hash only buffers the message: no state to read out. */
    if ((sha512 != NULL) && (hash != NULL) && !sha512->useSWCrypt) {
        return NOT_COMPILED_IN;
    }
#endif
    return Sha512FinalRaw(sha512, hash, WC_SHA512_DIGEST_SIZE);
}

static int Sha512_Family_Final(wc_Sha512* sha512, byte* hash, size_t digestSz,
                               int (*initfp)(wc_Sha512*))
{
    int ret;

    if (sha512 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WC_HASH_CHECK_VARIANT
    if (sha512->digestSz != digestSz) {
        return BAD_STATE_E;
    }
#endif

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Sha512Hash(sha512, NULL, 0, hash, digestSz);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512)
    if (sha512->asyncDev.marker == WOLFSSL_ASYNC_MARKER_SHA512) {
    #if defined(HAVE_INTEL_QA)
        return IntelQaSymSha512(&sha512->asyncDev, hash, NULL, digestSz);
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

    ret = Sha512Final(sha512);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_WIDE_BYTE
    BytesFromWordsBE64(hash, sha512->digest, (word32)digestSz);
#else
    XMEMCPY(hash, sha512->digest, digestSz);
#endif

    /* initialize Sha512 structure for the next use */
    return initfp(sha512);
}

#ifndef STM32_HASH_SHA512
int wc_Sha512Final(wc_Sha512* sha512, byte* hash)
{
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    if ((sha512 != NULL) && (hash != NULL) && !sha512->useSWCrypt) {
        /* Resets the context on success.  On failure the buffered message
         * stays for wc_Sha512Free() to wipe and release. */
        return se050_hash_final(&sha512->se050Ctx, hash, WC_SHA512_DIGEST_SIZE,
                                kAlgorithm_SSS_SHA512);
    }
#endif
    return Sha512_Family_Final(sha512, hash, WC_SHA512_DIGEST_SIZE, InitSha512);
}
#endif

#endif /* WOLFSSL_KCAPI_HASH */

#if defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */

#else
int wc_InitSha512(wc_Sha512* sha512)
{
    int devId = INVALID_DEVID;

#ifdef WOLF_CRYPTO_CB
    devId = wc_CryptoCb_DefaultDevID();
#endif
    return wc_InitSha512_ex(sha512, NULL, devId);
}

void wc_Sha512Free(wc_Sha512* sha512)
{
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    int ret = 0;
#endif

    if (sha512 == NULL)
        return;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha512->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Free(sha512->devId, WC_ALGO_TYPE_HASH,
                         WC_HASH_TYPE_SHA512, 0, (void*)sha512);
        /* If they want the standard free, they can call it themselves */
        /* via their callback setting devId to INVALID_DEVID */
        /* otherwise assume the callback handled it */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return;
        /* fall-through when unavailable */
    }

    /* silence compiler warning */
    (void)ret;

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_FREE */

#if defined(WOLFSSL_ESP32) && \
    !defined(NO_WOLFSSL_ESP32_CRYPT_HASH)  && \
    !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    esp_sha_release_unfinished_lock(&sha512->ctx);
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    if (sha512->W != NULL) {
        ForceZero(sha512->W, sizeof(Sha512TScratch) + WC_SHA512_BLOCK_SIZE);
        XFREE(sha512->W, sha512->heap, DYNAMIC_TYPE_DIGEST);
        sha512->W = NULL;
    }
#endif

#if defined(WOLFSSL_KCAPI_HASH)
    KcapiHashFree(&sha512->kcapi);
#endif

#if defined(WOLFSSL_HASH_KEEP) ||\
   (defined(WOLFSSL_RENESAS_RSIP) && (WOLFSSL_RENESAS_RZFSP_VER >= 220))
    if (sha512->msg != NULL) {
        ForceZero(sha512->msg, sha512->len);
        XFREE(sha512->msg, sha512->heap, DYNAMIC_TYPE_TMP_BUFFER);
        sha512->msg = NULL;
    }
#endif


#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512)
    wolfAsync_DevCtxFree(&sha512->asyncDev, WOLFSSL_ASYNC_MARKER_SHA512);
#endif /* WOLFSSL_ASYNC_CRYPT */

#if defined(PSOC6_HASH_SHA2)
    wc_Psoc6_Sha_Free();
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    se050_hash_free(&sha512->se050Ctx);
#endif

    ForceZero(sha512, sizeof(*sha512));
}

#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) \
    && !defined(WOLFSSL_KCAPI_HASH)
/* Apply SHA512 transformation to the data                */
/* @param sha  a pointer to wc_Sha512 structure           */
/* @param data data to be applied SHA512 transformation   */
/* @return 0 on successful, otherwise non-zero on failure */
int wc_Sha512Transform(wc_Sha512* sha, const unsigned char* data)
{
    int ret;
    /* aligned copy of data, or backup of sha->buffer */
    WC_DECLARE_VAR(buffer, word64, WC_SHA512_BLOCK_SIZE  / sizeof(word64),
        0);

    /* sanity check */
    if (sha == NULL || data == NULL) {
        return BAD_FUNC_ARG;
    }
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* The SE05x hash keeps no digest state to transform. */
    if (!sha->useSWCrypt) {
        return NOT_COMPILED_IN;
    }
#endif


#if defined(WOLFSSL_SMALL_STACK_CACHE)
    if (sha->W == NULL)
        return BAD_FUNC_ARG;
    /* Skip over the initial `W' buffer at the start (used by
     * _Transform_Sha512()).
     */
    buffer = (word64*)((byte*)sha->W + sizeof(Sha512TScratch));
#elif defined(WOLFSSL_SMALL_STACK)
    buffer = (word64*)XMALLOC(WC_SHA512_BLOCK_SIZE, sha->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (buffer == NULL)
        return MEMORY_E;
#endif
#if defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(buffer, 0, WC_SHA512_BLOCK_SIZE);
    wc_MemZero_Add("wc_Sha512Transform buffer", buffer, WC_SHA512_BLOCK_SIZE);
#endif

    /* data is const: never modify the caller's block. */
#if (defined(WOLFSSL_ARMASM) && defined(WOLFSSL_ARM_ARCH) && \
     (WOLFSSL_ARM_ARCH < 6)) || \
    (defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM))
    /* ARMv5 LDR and RISC-V vl8re64.v loads need an aligned copy. */
    XMEMCPY(buffer, data, WC_SHA512_BLOCK_SIZE);
    ret = Transform_Sha512(sha, (const byte*)buffer);
#elif defined(WOLFSSL_ARMASM) && defined(__aarch64__)
    /* The C CPU step writes sha->buffer, which may hold pending input. */
    XMEMCPY(buffer, sha->buffer, WC_SHA512_BLOCK_SIZE);
    ret = Transform_Sha512(sha, data);
    XMEMCPY(sha->buffer, buffer, WC_SHA512_BLOCK_SIZE);
#elif defined(WOLFSSL_ARMASM) || defined(WOLFSSL_RISCV_ASM) || \
      defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
    /* The asm reads data as Sha512Update passes it: unreversed. */
    ret = Transform_Sha512(sha, data);
#else
    XMEMCPY(buffer, sha->buffer, WC_SHA512_BLOCK_SIZE);
    XMEMCPY(sha->buffer, data, WC_SHA512_BLOCK_SIZE);
#if defined(LITTLE_ENDIAN_ORDER) && !defined(WC_SHA512_RAW_BE_BUFFER)
#if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
    (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))
    if (!IS_INTEL_AVX1(intel_flags) && !IS_INTEL_AVX2(intel_flags))
#endif
    {
        ByteReverseWords64(sha->buffer, sha->buffer, WC_SHA512_BLOCK_SIZE);
    }
#endif

    ret = Transform_Sha512(sha);

    XMEMCPY(sha->buffer, buffer, WC_SHA512_BLOCK_SIZE);
#endif
    ForceZero(buffer, WC_SHA512_BLOCK_SIZE);
#if defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_SMALL_STACK)
    wc_MemZero_Check(buffer, WC_SHA512_BLOCK_SIZE);
#endif
#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    XFREE(buffer, sha->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* FIPS 180-4 sec 6: one raw compression of one caller-supplied block is
     * not a digest of anything: computed, with the non-approved
     * indication. */
    ret = WC_FIPS_SERVICE_RESULT(ret);
#endif
    return ret;
}
#endif /* OPENSSL_EXTRA */
#endif /* !MAX3266X_SHA */
#endif /* WOLFSSL_SHA512 */


/* -------------------------------------------------------------------------- */
/* SHA384 */
/* -------------------------------------------------------------------------- */
#ifdef WOLFSSL_SHA384

#if defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_HASH) && \
    !defined(WOLFSSL_QNX_CAAM)
    /* functions defined in wolfcrypt/src/port/caam/caam_sha.c */
#elif defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    int wc_InitSha384_ex(wc_Sha384* sha384, void* heap, int devId)
    {
        if (sha384 == NULL) {
            return BAD_FUNC_ARG;
        }
        /* Only se050Ctx hashes, but Free and Copy read the other fields,
         * such as the W scratch pointer. */
        XMEMSET(sha384, 0, sizeof(*sha384));
        sha384->heap = heap;
    #ifdef WOLF_CRYPTO_CB
        sha384->devId = devId;
    #else
        (void)devId;
    #endif
        return se050_hash_init(&sha384->se050Ctx, heap);
    }
    int wc_Sha384Update(wc_Sha384* sha384, const byte* data, word32 len)
    {
        if (sha384 == NULL) {
            return BAD_FUNC_ARG;
        }
        if (data == NULL && len == 0) {
            /* valid, but do nothing */
            return 0;
        }
        if (data == NULL) {
            return BAD_FUNC_ARG;
        }

        return se050_hash_update(&sha384->se050Ctx, data, len);

    }
    int wc_Sha384Final(wc_Sha384* sha384, byte* hash)
    {
        int ret = 0;
        if (sha384 == NULL || hash == NULL) {
            return BAD_FUNC_ARG;
        }
        ret = se050_hash_final(&sha384->se050Ctx, hash, WC_SHA384_DIGEST_SIZE,
                               kAlgorithm_SSS_SHA384);
        return ret;
    }

#elif defined(WOLFSSL_SILABS_SHA384)
    /* functions defined in wolfcrypt/src/port/silabs/silabs_hash.c */

#elif defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */

#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#elif defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */
#elif defined(STM32_HASH_SHA384)

    int wc_InitSha384_ex(wc_Sha384* sha384, void* heap, int devId)
    {
        if (sha384 == NULL)
            return BAD_FUNC_ARG;

        (void)devId;
        (void)heap;

        XMEMSET(sha384, 0, sizeof(wc_Sha384));
        wc_Stm32_Hash_Init(&sha384->stmCtx);
        return 0;
    }

    int wc_Sha384Update(wc_Sha384* sha384, const byte* data, word32 len)
    {
        int ret = 0;

        if (sha384 == NULL) {
            return BAD_FUNC_ARG;
        }
        if (data == NULL && len == 0) {
            /* valid, but do nothing */
            return 0;
        }
        if (data == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hash_Update(&sha384->stmCtx,
                HASH_ALGOSELECTION_SHA384, data, len, WC_SHA384_BLOCK_SIZE);
            wolfSSL_CryptHwMutexUnLock();
        }
        return ret;
    }

    int wc_Sha384Final(wc_Sha384* sha384, byte* hash)
    {
        int ret = 0;

        if (sha384 == NULL || hash == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hash_Final(&sha384->stmCtx,
                HASH_ALGOSELECTION_SHA384, hash, WC_SHA384_DIGEST_SIZE);
            wolfSSL_CryptHwMutexUnLock();
        }

        (void)wc_InitSha384(sha384); /* reset state */

        return ret;
    }

#elif defined(PSOC6_HASH_SHA2)
    /* implemented in wolfcrypt/src/port/cypress/psoc6_crypto.c */

#else

static int InitSha384(wc_Sha384* sha384)
{
    if (sha384 == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
    if (sha384->W == NULL) {
        /* This allocation combines the customary W buffer used by
         * _Transform_Sha512() with additional buffer space used by
         * wc_Sha512Transform().
         */
        sha384->W = (word64 *)XMALLOC(sizeof(Sha512TScratch) + WC_SHA512_BLOCK_SIZE,
                                      sha384->heap, DYNAMIC_TYPE_DIGEST);
        if (sha384->W == NULL)
            return MEMORY_E;
    }
#endif

    sha384->digest[0] = W64LIT(0xcbbb9d5dc1059ed8);
    sha384->digest[1] = W64LIT(0x629a292a367cd507);
    sha384->digest[2] = W64LIT(0x9159015a3070dd17);
    sha384->digest[3] = W64LIT(0x152fecd8f70e5939);
    sha384->digest[4] = W64LIT(0x67332667ffc00b31);
    sha384->digest[5] = W64LIT(0x8eb44a8768581511);
    sha384->digest[6] = W64LIT(0xdb0c2e0d64f98fa7);
    sha384->digest[7] = W64LIT(0x47b5481dbefa4fa4);

    sha384->buffLen = 0;
    XMEMSET(sha384->buffer, 0, sizeof(sha384->buffer));
    sha384->loLen   = 0;
    sha384->hiLen   = 0;
#ifdef WC_HASH_CHECK_VARIANT
    sha384->digestSz = WC_SHA384_DIGEST_SIZE;
#endif

#if (defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
     (defined(HAVE_INTEL_AVX1) || defined(HAVE_INTEL_AVX2))) || \
    defined(WOLFSSL_ARMASM)
    Sha512_SetTransform();
#endif

#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW)  && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384)
    /* HW needs to be carefully initialized, taking into account soft copy.
    ** If already in use; copy may revert to SW as needed. */
    esp_sha_init(&(sha384->ctx), WC_HASH_TYPE_SHA384);
#endif

#ifdef WOLFSSL_HASH_FLAGS
    sha384->flags = 0;
#endif

#ifdef HAVE_ARIA
    sha384->hSession = NULL;
#endif

#ifdef WOLFSSL_HASH_KEEP
    sha384->msg  = NULL;
    sha384->len  = 0;
    sha384->used = 0;
#endif

    return 0;
}

#if !defined(WOLFSSL_HASH_KEEP)
int wc_Sha384Reset(wc_Sha384* sha384) {
    if (sha384 == NULL)
        return BAD_FUNC_ARG;
#ifdef WOLF_CRYPTO_CB
    /* A device may hang state off devCtx that InitSha384() cannot restart.
     * Free and re-init so the callback gets its teardown and setup. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        void* heap = sha384->heap;
        int devId = sha384->devId;
        wc_Sha384Free(sha384);
        return wc_InitSha384_ex(sha384, heap, devId);
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384) && \
    defined(HAVE_INTEL_QA)
    /* QAT caches updates in asyncDev, which InitSha384() cannot discard. */
    {
        int ret = IntelQaSymHashReset(&sha384->asyncDev);
        if (ret != 0)
            return ret;
    }
#endif
    return InitSha384(sha384);
}
#define WC_SHA384RESET_DEFINED
#endif /* !WOLFSSL_HASH_KEEP */

int wc_Sha384Update(wc_Sha384* sha384, const byte* data, word32 len)
{

    if (sha384 == NULL) {
        return BAD_FUNC_ARG;
    }
    if (data == NULL && len == 0) {
        /* valid, but do nothing */
        return 0;
    }
    if (data == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Sha384Hash(sha384, data, len, NULL);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384)
    if (sha384->asyncDev.marker == WOLFSSL_ASYNC_MARKER_SHA384) {
    #if defined(HAVE_INTEL_QA)
        return IntelQaSymSha384(&sha384->asyncDev, NULL, data, len);
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

    return Sha512Update((wc_Sha512*)sha384, data, len);
}


int wc_Sha384FinalRaw(wc_Sha384* sha384, byte* hash)
{
    if (sha384 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WC_HASH_CHECK_VARIANT
    if (sha384->digestSz != WC_SHA384_DIGEST_SIZE) {
        return BAD_STATE_E;
    }
#endif

#if defined(WOLFSSL_WIDE_BYTE)
    BytesFromWordsBE64(hash, sha384->digest, WC_SHA384_DIGEST_SIZE);
#elif defined(LITTLE_ENDIAN_ORDER)
    ByteReverseWords64((word64 *)hash, sha384->digest, WC_SHA384_DIGEST_SIZE);
#else
    XMEMCPY(hash, sha384->digest, WC_SHA384_DIGEST_SIZE);
#endif

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* FIPS 180-4 sec 6: the chaining value without padding is not a digest:
     * computed, with the non-approved indication. */
    return WC_FIPS_SERVICE_INDICATION;
#else
    return 0;
#endif
}

int wc_Sha384Final(wc_Sha384* sha384, byte* hash)
{
    int ret;

    if (sha384 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WC_HASH_CHECK_VARIANT
    if (sha384->digestSz != WC_SHA384_DIGEST_SIZE) {
        return BAD_STATE_E;
    }
#endif

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Sha384Hash(sha384, NULL, 0, hash);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384)
    if (sha384->asyncDev.marker == WOLFSSL_ASYNC_MARKER_SHA384) {
    #if defined(HAVE_INTEL_QA)
        return IntelQaSymSha384(&sha384->asyncDev, hash, NULL,
                                            WC_SHA384_DIGEST_SIZE);
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

    ret = Sha512Final((wc_Sha512*)sha384);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_WIDE_BYTE
    BytesFromWordsBE64(hash, sha384->digest, WC_SHA384_DIGEST_SIZE);
#else
    XMEMCPY(hash, sha384->digest, WC_SHA384_DIGEST_SIZE);
#endif

    return InitSha384(sha384);  /* reset state */
}

int wc_InitSha384_ex(wc_Sha384* sha384, void* heap, int devId)
{
    int ret;

    if (sha384 == NULL) {
        return BAD_FUNC_ARG;
    }

    sha384->heap = heap;
#ifdef WOLFSSL_SMALL_STACK_CACHE
    sha384->W = NULL;
#endif
#ifdef WOLF_CRYPTO_CB
    sha384->devId = devId;
    sha384->devCtx = NULL;
#endif
#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW)  && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384)
    if (sha384->ctx.mode != ESP32_SHA_INIT) {
        ESP_LOGV(TAG, "Set ctx mode from prior value: "
                           "%d", sha384->ctx.mode);
    }
    /* We know this is a fresh, uninitialized item, so set to INIT */
    sha384->ctx.mode = ESP32_SHA_INIT;
#endif


    ret = InitSha384(sha384);
    if (ret != 0) {
        return ret;
    }

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384)
    ret = wolfAsync_DevCtxInit(&sha384->asyncDev, WOLFSSL_ASYNC_MARKER_SHA384,
                                                           sha384->heap, devId);
#else
    (void)devId;
#endif /* WOLFSSL_ASYNC_CRYPT */
#ifdef WOLFSSL_IMXRT1170_CAAM
     ret = wc_CAAM_HashInit(&sha384->hndl, &sha384->ctx, WC_HASH_TYPE_SHA384);
#endif
    return ret;
}

#endif /* WOLFSSL_IMX6_CAAM || WOLFSSL_SILABS_SHA384 || WOLFSSL_KCAPI_HASH */

#if defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */

#else
int wc_InitSha384(wc_Sha384* sha384)
{
    int devId = INVALID_DEVID;

#ifdef WOLF_CRYPTO_CB
    devId = wc_CryptoCb_DefaultDevID();
#endif
    return wc_InitSha384_ex(sha384, NULL, devId);
}

void wc_Sha384Free(wc_Sha384* sha384)
{
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    int ret = 0;
#endif

    if (sha384 == NULL)
        return;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha384->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Free(sha384->devId, WC_ALGO_TYPE_HASH,
                         WC_HASH_TYPE_SHA384, 0, (void*)sha384);
        /* If they want the standard free, they can call it themselves */
        /* via their callback setting devId to INVALID_DEVID */
        /* otherwise assume the callback handled it */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return;
        /* fall-through when unavailable */
    }

    /* silence compiler warning */
    (void)ret;

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_FREE */

#if defined(WOLFSSL_ESP32) && !defined(NO_WOLFSSL_ESP32_CRYPT_HASH)  && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384)
    esp_sha_release_unfinished_lock(&sha384->ctx);
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    if (sha384->W != NULL) {
        ForceZero(sha384->W, sizeof(Sha512TScratch) + WC_SHA512_BLOCK_SIZE);
        XFREE(sha384->W, sha384->heap, DYNAMIC_TYPE_DIGEST);
        sha384->W = NULL;
    }
#endif

#if defined(WOLFSSL_KCAPI_HASH)
    KcapiHashFree(&sha384->kcapi);
#endif

#if defined(WOLFSSL_HASH_KEEP) || \
   (defined(WOLFSSL_RENESAS_RSIP) && (WOLFSSL_RENESAS_RZFSP_VER >= 220))
    if (sha384->msg != NULL) {
        ForceZero(sha384->msg, sha384->len);
        XFREE(sha384->msg, sha384->heap, DYNAMIC_TYPE_TMP_BUFFER);
        sha384->msg = NULL;
    }
#endif

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    se050_hash_free(&sha384->se050Ctx);
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384)
    wolfAsync_DevCtxFree(&sha384->asyncDev, WOLFSSL_ASYNC_MARKER_SHA384);
#endif /* WOLFSSL_ASYNC_CRYPT */

#ifdef HAVE_ARIA
    if (sha384->hSession != NULL) {
        MC_CloseSession(sha384->hSession);
        sha384->hSession = NULL;
    }
#endif


    ForceZero(sha384, sizeof(*sha384));
}

#endif
#endif /* WOLFSSL_SHA384 */

#ifdef WOLFSSL_SHA512

#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */

#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#elif defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */

#else

static int Sha512_Family_GetHash(wc_Sha512* sha512, byte* hash,
                                 int (*finalfp)(wc_Sha512*, byte*))
{
    int ret;
    WC_DECLARE_VAR(tmpSha512, wc_Sha512, 1, 0);

    if (sha512 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    WC_CALLOC_VAR_EX(tmpSha512, wc_Sha512, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("Sha512_Family_GetHash tmpSha512", tmpSha512,
        sizeof(*tmpSha512));
#endif

    /* copy this sha512 into tmpSha */
    ret = wc_Sha512Copy(sha512, tmpSha512);
    if (ret == 0) {
        ret = finalfp(tmpSha512, hash);
        wc_Sha512Free(tmpSha512);
    }

    ForceZero(tmpSha512, sizeof(*tmpSha512));
#if defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_SMALL_STACK)
    wc_MemZero_Check(tmpSha512, sizeof(*tmpSha512));
#endif

    WC_FREE_VAR_EX(tmpSha512, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

int wc_Sha512GetHash(wc_Sha512* sha512, byte* hash)
{
    return Sha512_Family_GetHash(sha512, hash, wc_Sha512Final);
}

int wc_Sha512Copy(wc_Sha512* src, wc_Sha512* dst)
{
    int ret = 0;

    if (src == NULL || dst == NULL || src == dst) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_COPY)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (src->devId != INVALID_DEVID)
    #endif
    {
        /* Cast the source and destination to be void to keep the abstraction */
        ret = wc_CryptoCb_Copy(src->devId, WC_ALGO_TYPE_HASH,
                               WC_HASH_TYPE_SHA512, (void*)src, (void*)dst);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
    ret = 0; /* Reset ret to 0 to avoid returning the callback error code */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_COPY */

    /* Free dst resources before copy to prevent memory leaks (e.g., msg
     * buffer, W cache, hardware contexts). XMEMCPY overwrites dst. */
    wc_Sha512Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha512));
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* The SE050 hash buffers the whole message: give the copy a buffer of
     * its own instead of sharing the source's, which the first Final or Free
     * of either object would release under the other. */
  #ifdef WOLFSSL_SMALL_STACK_CACHE
    /* If the copy fails, dst must not keep the source's scratch buffer. */
    dst->W = NULL;
  #endif
    ret = se050_hash_copy(&src->se050Ctx, &dst->se050Ctx);
    if (ret != 0) {
        return ret;
    }
#endif
#ifdef WOLFSSL_SMALL_STACK_CACHE
    /* This allocation combines the customary W buffer used by
     * _Transform_Sha512() with additional buffer space used by
     * wc_Sha512Transform().
     */
    dst->W = (word64 *)XMALLOC(sizeof(Sha512TScratch) + WC_SHA512_BLOCK_SIZE,
                               dst->heap, DYNAMIC_TYPE_DIGEST);
    if (dst->W == NULL) {
    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
        se050_hash_free(&dst->se050Ctx);
    #endif
        ForceZero(dst, sizeof(wc_Sha512));
        return MEMORY_E;
    }
#endif

#if defined(WOLFSSL_SILABS_SE_TYPES) && defined(WOLFSSL_SILABS_SE_ACCEL_3) && \
    defined(WOLFSSL_SILABS_SHA512)
    dst->silabsCtx.hash_ctx.cmd_ctx = &dst->silabsCtx.cmd_ctx;
    dst->silabsCtx.hash_ctx.hash_type_ctx = &dst->silabsCtx.hash_type_ctx;
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512)
    ret = wolfAsync_DevCopy(&src->asyncDev, &dst->asyncDev);
#endif

#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
    #if defined(CONFIG_IDF_TARGET_ESP32)
    if (ret == 0) {
        ret = esp_sha512_ctx_copy(src, dst);
    }
    #elif defined(CONFIG_IDF_TARGET_ESP32C2) || \
          defined(CONFIG_IDF_TARGET_ESP8684) || \
          defined(CONFIG_IDF_TARGET_ESP32C3) || \
          defined(CONFIG_IDF_TARGET_ESP32C6)
        ESP_LOGV(TAG, "No SHA-512 HW on the ESP32-C3");

    #elif defined(CONFIG_IDF_TARGET_ESP32S2) || \
          defined(CONFIG_IDF_TARGET_ESP32S3)
        if (ret == 0) {
            ret = esp_sha512_ctx_copy(src, dst);
        }
    #else
        ESP_LOGW(TAG, "No SHA384 HW or not yet implemented for %s",
                       CONFIG_IDF_TARGET);
    #endif

#endif /* WOLFSSL_USE_ESP32_CRYPT_HASH_HW */

#if defined(WOLFSSL_TI_AM64X_R5) && !defined(WOLFSSL_TI_AM64X_NO_SHA)
    dst->devCtx = NULL;
#endif

#ifdef WOLFSSL_HASH_FLAGS
     dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif

#if defined(WOLFSSL_HASH_KEEP)
    if (src->msg != NULL) {
        dst->msg = (byte*)XMALLOC(src->len, dst->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (dst->msg == NULL) {
        #ifdef WOLFSSL_SMALL_STACK_CACHE
            XFREE(dst->W, dst->heap, DYNAMIC_TYPE_DIGEST);
        #endif
        #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA512) && \
            defined(HAVE_INTEL_QA)
            wolfAsync_DevCtxFree(&dst->asyncDev, WOLFSSL_ASYNC_MARKER_SHA512);
        #endif
            ForceZero(dst, sizeof(wc_Sha512));
            return MEMORY_E;
        }
        XMEMCPY(dst->msg, src->msg, src->len);
    }
#endif


#if defined(PSOC6_HASH_SHA2)
    wc_Psoc6_Sha1_Sha2_Init(dst, WC_PSOC6_SHA512, 0);
#endif

    return ret;
}

#endif /* WOLFSSL_KCAPI_HASH */

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha512SetFlags(wc_Sha512* sha512, word32 flags)
{
    if (sha512) {
        sha512->flags = flags;
    }
    return 0;
}
int wc_Sha512GetFlags(wc_Sha512* sha512, word32* flags)
{
    if (sha512 && flags) {
        *flags = sha512->flags;
    }
    return 0;
}
#endif /* WOLFSSL_HASH_FLAGS */

#if !defined(WOLFSSL_NOSHA512_224) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)

#if defined(STM32_HASH_SHA512_224)

int wc_InitSha512_224_ex(wc_Sha512* sha512, void* heap, int devId)
{
    if (sha512 == NULL)
        return BAD_FUNC_ARG;

    (void)devId;
    (void)heap;

    XMEMSET(sha512, 0, sizeof(wc_Sha512));
    wc_Stm32_Hash_Init(&sha512->stmCtx);
#if defined(WOLFSSL_SHA512_HASHTYPE)
    sha512->hashType = WC_HASH_TYPE_SHA512_224;
#endif
    return 0;
}

int wc_Sha512_224Update(wc_Sha512* sha512, const byte* data, word32 len)
{
    int ret = 0;

    if (sha512 == NULL) {
        return BAD_FUNC_ARG;
    }
    if (data == NULL && len == 0) {
        /* valid, but do nothing */
        return 0;
    }
    if (data == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        ret = wc_Stm32_Hash_Update(&sha512->stmCtx,
            HASH_ALGOSELECTION_SHA512_224, data, len, WC_SHA512_224_BLOCK_SIZE);
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_Sha512_224Final(wc_Sha512* sha512, byte* hash)
{
    int ret = 0;

    if (sha512 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        ret = wc_Stm32_Hash_Final(&sha512->stmCtx,
            HASH_ALGOSELECTION_SHA512_224, hash, WC_SHA512_224_DIGEST_SIZE);
        wolfSSL_CryptHwMutexUnLock();
    }

    (void)wc_InitSha512_224(sha512); /* reset state */

    return ret;
}
#elif defined(PSOC6_HASH_SHA2)
    /* functions defined in wolfcrypt/src/port/cypress/psoc6_crypto.c */
#endif
int wc_InitSha512_224(wc_Sha512* sha)
{
    return wc_InitSha512_224_ex(sha, NULL, INVALID_DEVID);
}
#if !defined(STM32_HASH_SHA512_224) && !defined(PSOC6_HASH_SHA2)
int wc_Sha512_224Update(wc_Sha512* sha, const byte* data, word32 len)
{
    return wc_Sha512Update(sha, data, len);
}
#endif
#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#elif defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
#elif defined(STM32_HASH_SHA512_224)
#elif defined(PSOC6_HASH_SHA2)
    /* functions defined in wolfcrypt/src/port/cypress/psoc6_crypto.c */

#else
int wc_Sha512_224FinalRaw(wc_Sha512* sha, byte* hash)
{
    return Sha512FinalRaw(sha, hash, WC_SHA512_224_DIGEST_SIZE);
}

int wc_Sha512_224Final(wc_Sha512* sha512, byte* hash)
{
    return Sha512_Family_Final(sha512, hash, WC_SHA512_224_DIGEST_SIZE,
                               InitSha512_224);
}
#endif /* else none of the above: WOLFSSL_KCAPI_HASH, WOLFSSL_SE050 */

void wc_Sha512_224Free(wc_Sha512* sha)
{
    wc_Sha512Free(sha);
}

#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)

#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#else
int wc_Sha512_224GetHash(wc_Sha512* sha512, byte* hash)
{
    return Sha512_Family_GetHash(sha512, hash, wc_Sha512_224Final);
}

int wc_Sha512_224Copy(wc_Sha512* src, wc_Sha512* dst)
{
    return wc_Sha512Copy(src, dst);
}
#endif /* else none of the above: WOLFSSL_KCAPI_HASH, WOLFSSL_SE050 */

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha512_224SetFlags(wc_Sha512* sha, word32 flags)
{
    return wc_Sha512SetFlags(sha, flags);
}
int wc_Sha512_224GetFlags(wc_Sha512* sha, word32* flags)
{
    return wc_Sha512GetFlags(sha, flags);
}
#endif /* WOLFSSL_HASH_FLAGS */

#if defined(OPENSSL_EXTRA) || defined(HAVE_CURL)
int wc_Sha512_224Transform(wc_Sha512* sha, const unsigned char* data)
{
    return wc_Sha512Transform(sha, data);
}
#endif /* OPENSSL_EXTRA */


#endif /* !WOLFSSL_NOSHA512_224 && !FIPS ... */

#if !defined(WOLFSSL_NOSHA512_256) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
#if defined(STM32_HASH_SHA512_256)

    int wc_InitSha512_256_ex(wc_Sha512* sha512, void* heap, int devId)
    {
        if (sha512 == NULL)
            return BAD_FUNC_ARG;

        (void)devId;
        (void)heap;

        XMEMSET(sha512, 0, sizeof(wc_Sha512));
        wc_Stm32_Hash_Init(&sha512->stmCtx);
#if defined(WOLFSSL_SHA512_HASHTYPE)
        sha512->hashType = WC_HASH_TYPE_SHA512_256;
#endif
        return 0;
    }

    int wc_Sha512_256Update(wc_Sha512* sha512, const byte* data, word32 len)
    {
        int ret = 0;

        if (sha512 == NULL) {
            return BAD_FUNC_ARG;
        }
        if (data == NULL && len == 0) {
            /* valid, but do nothing */
            return 0;
        }
        if (data == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hash_Update(&sha512->stmCtx,
                HASH_ALGOSELECTION_SHA512_256, data, len, WC_SHA512_256_BLOCK_SIZE);
            wolfSSL_CryptHwMutexUnLock();
        }
        return ret;
    }

    int wc_Sha512_256Final(wc_Sha512* sha512, byte* hash)
    {
        int ret = 0;

        if (sha512 == NULL || hash == NULL) {
            return BAD_FUNC_ARG;
        }

        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hash_Final(&sha512->stmCtx,
                HASH_ALGOSELECTION_SHA512_256, hash, WC_SHA512_256_DIGEST_SIZE);
            wolfSSL_CryptHwMutexUnLock();
        }

        (void)wc_InitSha512_256(sha512); /* reset state */

        return ret;
    }
#elif defined(PSOC6_HASH_SHA2)
    /* functions defined in wolfcrypt/src/port/cypress/psoc6_crypto.c */
#endif
int wc_InitSha512_256(wc_Sha512* sha)
{
    return wc_InitSha512_256_ex(sha, NULL, INVALID_DEVID);
}
#if !defined(STM32_HASH_SHA512_256) && !defined(PSOC6_HASH_SHA2)
int wc_Sha512_256Update(wc_Sha512* sha, const byte* data, word32 len)
{
    return wc_Sha512Update(sha, data, len);
}
#endif
#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#elif defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
#elif defined(STM32_HASH_SHA512_256)
#elif defined(PSOC6_HASH_SHA2)
    /* functions defined in wolfcrypt/src/port/cypress/psoc6_crypto.c */
#else
int wc_Sha512_256FinalRaw(wc_Sha512* sha, byte* hash)
{
    return Sha512FinalRaw(sha, hash, WC_SHA512_256_DIGEST_SIZE);
}

int wc_Sha512_256Final(wc_Sha512* sha512, byte* hash)
{
    return Sha512_Family_Final(sha512, hash, WC_SHA512_256_DIGEST_SIZE,
                               InitSha512_256);
}
#endif

void wc_Sha512_256Free(wc_Sha512* sha)
{
    wc_Sha512Free(sha);
}

#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/Renesas/renesas_fspsm_sha.c */

#else
int wc_Sha512_256GetHash(wc_Sha512* sha512, byte* hash)
{
    return Sha512_Family_GetHash(sha512, hash, wc_Sha512_256Final);
}
int wc_Sha512_256Copy(wc_Sha512* src, wc_Sha512* dst)
{
    return wc_Sha512Copy(src, dst);
}
#endif

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha512_256SetFlags(wc_Sha512* sha, word32 flags)
{
    return wc_Sha512SetFlags(sha, flags);
}
int wc_Sha512_256GetFlags(wc_Sha512* sha, word32* flags)
{
    return wc_Sha512GetFlags(sha, flags);
}
#endif /* WOLFSSL_HASH_FLAGS */

#if defined(OPENSSL_EXTRA) || defined(HAVE_CURL)
int wc_Sha512_256Transform(wc_Sha512* sha, const unsigned char* data)
{
    return wc_Sha512Transform(sha, data);
}
#endif /* OPENSSL_EXTRA */


#endif /* !WOLFSSL_NOSHA512_256 && !FIPS ... */

#endif /* WOLFSSL_SHA512 */

#ifdef WOLFSSL_SHA384

#if defined(WOLFSSL_KCAPI_HASH)
    /* functions defined in wolfcrypt/src/port/kcapi/kcapi_hash.c */
#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* functions defined in wolfcrypt/src/port/renesas/renesas_fspsm_sha.c */
#elif defined(MAX3266X_SHA)
    /* Functions defined in wolfcrypt/src/port/maxim/max3266x.c */

#else

int wc_Sha384GetHash(wc_Sha384* sha384, byte* hash)
{
    int ret;
    WC_DECLARE_VAR(tmpSha384, wc_Sha384, 1, 0);

    if (sha384 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    WC_CALLOC_VAR_EX(tmpSha384, wc_Sha384, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_Sha384GetHash tmpSha384", tmpSha384,
        sizeof(*tmpSha384));
#endif

    /* copy this sha384 into tmpSha */
    ret = wc_Sha384Copy(sha384, tmpSha384);
    if (ret == 0) {
        ret = wc_Sha384Final(tmpSha384, hash);
        wc_Sha384Free(tmpSha384);
    }

    ForceZero(tmpSha384, sizeof(*tmpSha384));
#if defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_SMALL_STACK)
    wc_MemZero_Check(tmpSha384, sizeof(*tmpSha384));
#endif

    WC_FREE_VAR_EX(tmpSha384, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

int wc_Sha384Copy(wc_Sha384* src, wc_Sha384* dst)
{
    int ret = 0;

    if (src == NULL || dst == NULL || src == dst) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_COPY)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (src->devId != INVALID_DEVID)
    #endif
    {
        /* Cast the source and destination to be void to keep the abstraction */
        ret = wc_CryptoCb_Copy(src->devId, WC_ALGO_TYPE_HASH,
                               WC_HASH_TYPE_SHA384, (void*)src, (void*)dst);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
    ret = 0; /* Reset ret to 0 to avoid returning the callback error code */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_COPY */

    /* Free dst resources before copy to prevent memory leaks (e.g., msg
     * buffer, W cache, hardware contexts). XMEMCPY overwrites dst. */
    wc_Sha384Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha384));
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* The SE050 hash buffers the whole message: give the copy a buffer of
     * its own instead of sharing the source's, which the first Final or Free
     * of either object would release under the other. */
  #ifdef WOLFSSL_SMALL_STACK_CACHE
    /* If the copy fails, dst must not keep the source's scratch buffer. */
    dst->W = NULL;
  #endif
    ret = se050_hash_copy(&src->se050Ctx, &dst->se050Ctx);
    if (ret != 0) {
        return ret;
    }
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    /* This allocation combines the customary W buffer used by
     * _Transform_Sha512() with additional buffer space used by
     * wc_Sha512Transform().
     */
    dst->W = (word64 *)XMALLOC(sizeof(Sha512TScratch) + WC_SHA384_BLOCK_SIZE,
                               dst->heap, DYNAMIC_TYPE_DIGEST);
    if (dst->W == NULL) {
    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
        se050_hash_free(&dst->se050Ctx);
    #endif
        ForceZero(dst, sizeof(wc_Sha384));
        return MEMORY_E;
    }
#endif

#if defined(WOLFSSL_SILABS_SE_TYPES) && defined(WOLFSSL_SILABS_SE_ACCEL_3) && \
    defined(WOLFSSL_SILABS_SHA384)
    dst->silabsCtx.hash_ctx.cmd_ctx = &dst->silabsCtx.cmd_ctx;
    dst->silabsCtx.hash_ctx.hash_type_ctx = &dst->silabsCtx.hash_type_ctx;
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384)
    ret = wolfAsync_DevCopy(&src->asyncDev, &dst->asyncDev);
#endif

#if defined(WOLFSSL_USE_ESP32_CRYPT_HASH_HW) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384)
    #if defined(CONFIG_IDF_TARGET_ESP32)
        esp_sha384_ctx_copy(src, dst);
    #elif defined(CONFIG_IDF_TARGET_ESP32C2) || \
          defined(CONFIG_IDF_TARGET_ESP8684) || \
          defined(CONFIG_IDF_TARGET_ESP32C3) || \
          defined(CONFIG_IDF_TARGET_ESP32C6)
        ESP_LOGV(TAG, "No SHA-384 HW on the ESP32-C3");
    #elif defined(CONFIG_IDF_TARGET_ESP32S2) || \
          defined(CONFIG_IDF_TARGET_ESP32S3)
        esp_sha384_ctx_copy(src, dst);
    #else
        ESP_LOGW(TAG, "No SHA384 HW or not yet implemented for %s",
                       CONFIG_IDF_TARGET);
    #endif
#endif

#ifdef HAVE_ARIA
    dst->hSession = NULL;
    if((src->hSession != NULL) && (MC_CopySession(src->hSession, &(dst->hSession)) != MC_OK)) {
    #ifdef WOLFSSL_SMALL_STACK_CACHE
        XFREE(dst->W, dst->heap, DYNAMIC_TYPE_DIGEST);
    #endif
    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384) && \
        defined(HAVE_INTEL_QA)
        wolfAsync_DevCtxFree(&dst->asyncDev, WOLFSSL_ASYNC_MARKER_SHA384);
    #endif
        ForceZero(dst, sizeof(wc_Sha384));
        return MEMORY_E;
    }
#endif

#ifdef WOLFSSL_HASH_FLAGS
     dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif

#if defined(WOLFSSL_HASH_KEEP)
    if (src->msg != NULL) {
        dst->msg = (byte*)XMALLOC(src->len, dst->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (dst->msg == NULL) {
        #ifdef WOLFSSL_SMALL_STACK_CACHE
            XFREE(dst->W, dst->heap, DYNAMIC_TYPE_DIGEST);
        #endif
        #ifdef HAVE_ARIA
            if (dst->hSession != NULL)
                MC_CloseSession(dst->hSession);
        #endif
        #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA384) && \
            defined(HAVE_INTEL_QA)
            wolfAsync_DevCtxFree(&dst->asyncDev, WOLFSSL_ASYNC_MARKER_SHA384);
        #endif
            ForceZero(dst, sizeof(wc_Sha384));
            return MEMORY_E;
        }
        XMEMCPY(dst->msg, src->msg, src->len);
    }
#endif


#if defined(PSOC6_HASH_SHA2)
    wc_Psoc6_Sha1_Sha2_Init(dst, WC_PSOC6_SHA384, 0);
#endif

    return ret;
}

#endif /* WOLFSSL_KCAPI_HASH */

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha384SetFlags(wc_Sha384* sha384, word32 flags)
{
    if (sha384) {
        sha384->flags = flags;
    }
    return 0;
}
int wc_Sha384GetFlags(wc_Sha384* sha384, word32* flags)
{
    if (sha384 && flags) {
        *flags = sha384->flags;
    }
    return 0;
}
#endif

#endif /* WOLFSSL_SHA384 */

#ifdef WOLFSSL_HASH_KEEP
/* Some hardware have issues with update, this function stores the data to be
 * hashed into an array. Once ready, the Final operation is called on all of the
 * data to be hashed at once.
 * returns 0 on success
 */
int wc_Sha512_Grow(wc_Sha512* sha512, const byte* in, int inSz)
{
    return _wc_Hash_Grow(&(sha512->msg), &(sha512->used), &(sha512->len), in,
                        inSz, sha512->heap);
}
#ifdef WOLFSSL_SHA384
int wc_Sha384_Grow(wc_Sha384* sha384, const byte* in, int inSz)
{
    return _wc_Hash_Grow(&(sha384->msg), &(sha384->used), &(sha384->len), in,
                        inSz, sha384->heap);
}
#endif /* WOLFSSL_SHA384 */
#endif /* WOLFSSL_HASH_KEEP */

#endif /* !WOLF_CRYPTO_CB_ONLY_SHA512 */

/* Fallback implementations of the Reset functions, for all configurations other
 * than plain software.  Continues with the established heap and devId.
 */

#ifdef WOLF_CRYPTO_CB
    #define WC_SHA512_RESET_DEVID(sha) ((sha)->devId)
#else
    #define WC_SHA512_RESET_DEVID(sha) (INVALID_DEVID)
#endif
#define WC_SHA512_RESET_FALLBACK_IMPLEMENT(flavor)              \
    int wc_##flavor##Reset(wc_##flavor *sha) {                  \
        void *heap;                                             \
        int devId;                                              \
                                                                \
        if (sha == NULL)                                        \
            return BAD_FUNC_ARG;                                \
                                                                \
        heap = sha->heap;                                       \
        devId = WC_SHA512_RESET_DEVID(sha);                     \
                                                                \
        wc_##flavor##Free(sha);                                 \
        return wc_Init##flavor##_ex(sha, heap, devId);          \
    }

#if defined(WOLFSSL_SHA512) && !defined(WC_SHA512RESET_DEFINED)
    WC_SHA512_RESET_FALLBACK_IMPLEMENT(Sha512)
#endif

#if defined(WOLFSSL_SHA512) && !defined(WOLFSSL_NOSHA512_224) && \
    !defined(WC_SHA512_224RESET_DEFINED) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
    WC_SHA512_RESET_FALLBACK_IMPLEMENT(Sha512_224)
#endif

#if defined(WOLFSSL_SHA512) && !defined(WOLFSSL_NOSHA512_256) && \
    !defined(WC_SHA512_256RESET_DEFINED) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
    WC_SHA512_RESET_FALLBACK_IMPLEMENT(Sha512_256)
#endif

#if defined(WOLFSSL_SHA384) && !defined(WC_SHA384RESET_DEFINED)
    WC_SHA512_RESET_FALLBACK_IMPLEMENT(Sha384)
#endif

#endif /* WOLFSSL_SHA512 || WOLFSSL_SHA384 */
