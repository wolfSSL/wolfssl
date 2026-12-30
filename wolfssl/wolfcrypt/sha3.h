/* sha3.h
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


#ifndef WOLF_CRYPT_SHA3_H
#define WOLF_CRYPT_SHA3_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef WOLFSSL_SHA3

#ifdef HAVE_FIPS
    /* for fips @wc_fips */
    #include <wolfssl/wolfcrypt/fips.h>
#endif

#ifdef __cplusplus
    extern "C" {
#endif

#if FIPS_VERSION3_GE(6,0,0)
    extern const unsigned int wolfCrypt_FIPS_sha3_ro_sanity[2];
    WOLFSSL_LOCAL int wolfCrypt_FIPS_SHA3_sanity(void);
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif

#ifdef STM32_HASH
    #include <wolfssl/wolfcrypt/port/st/stm32.h>
#endif

/* in bytes */
/* Digest and block sizes are macros (like the other hash headers, e.g.
 * sha256.h) rather than enum values so they are visible to the preprocessor -
 * e.g. the WC_MIN_DIGEST_SIZE selection in hash.h evaluates them in #if. */
#define WC_SHA3_224_DIGEST_SIZE  28
#define WC_SHA3_256_DIGEST_SIZE  32
#define WC_SHA3_384_DIGEST_SIZE  48
#define WC_SHA3_512_DIGEST_SIZE  64

#if !defined(HAVE_SELFTEST) || \
    defined(HAVE_SELFTEST_VERSION) && (HAVE_SELFTEST_VERSION >= 2)
/* These values are used for HMAC, not SHA-3 directly.
 * They come from from FIPS PUB 202. */
#define WC_SHA3_128_BLOCK_SIZE   168
#define WC_SHA3_224_BLOCK_SIZE   144
#define WC_SHA3_256_BLOCK_SIZE   136
#define WC_SHA3_384_BLOCK_SIZE   104
#define WC_SHA3_512_BLOCK_SIZE   72
#else
/* For SELFTEST version < 2, define WC_SHA3_128_BLOCK_SIZE
 * for Kyber/Dilithium */
#define WC_SHA3_128_BLOCK_SIZE   168
#endif

enum {
    /* SHAKE-128 */
    WC_SHA3_128_COUNT        = 21,

    WC_SHA3_224              = WC_HASH_TYPE_SHA3_224,
    WC_SHA3_224_COUNT        = 18,

    WC_SHA3_256              = WC_HASH_TYPE_SHA3_256,
    WC_SHA3_256_COUNT        = 17,

    WC_SHA3_384              = WC_HASH_TYPE_SHA3_384,
    WC_SHA3_384_COUNT        = 13,

    WC_SHA3_512              = WC_HASH_TYPE_SHA3_512,
    WC_SHA3_512_COUNT        =  9,

    #ifdef WOLFSSL_SHAKE128
        WC_SHAKE128          = WC_HASH_TYPE_SHAKE128,
    #endif
    #ifdef WOLFSSL_SHAKE256
        WC_SHAKE256          = WC_HASH_TYPE_SHAKE256,
    #endif

    KMAC_FIPS_MIN_KEY = 14,   /* 112 bit key length minimum, per SP 800-185
                               * section 8.4.1. */

    KMAC_FIPS_MIN_OUTPUT = 4  /* 32 bit output length minimum, per SP 800-185
                               * section 8.4.2, which further establishes that
                               * 4-7 byte output requires "careful risk
                               * analysis", and is permitted here to delegate
                               * that analysis to the caller. */
};

#ifndef NO_OLD_WC_NAMES
    #define SHA3_224             WC_SHA3_224
    #define SHA3_224_DIGEST_SIZE WC_SHA3_224_DIGEST_SIZE
    #define SHA3_256             WC_SHA3_256
    #define SHA3_256_DIGEST_SIZE WC_SHA3_256_DIGEST_SIZE
    #define SHA3_384             WC_SHA3_384
    #define SHA3_384_DIGEST_SIZE WC_SHA3_384_DIGEST_SIZE
    #define SHA3_512             WC_SHA3_512
    #define SHA3_512_DIGEST_SIZE WC_SHA3_512_DIGEST_SIZE
    #define Sha3 wc_Sha3
    #ifdef WOLFSSL_SHAKE128
        #define SHAKE128             WC_SHAKE128
    #endif
    #ifdef WOLFSSL_SHAKE256
        #define SHAKE256             WC_SHAKE256
    #endif
#endif



#ifdef WOLFSSL_XILINX_CRYPT
    #include "wolfssl/wolfcrypt/port/xilinx/xil-sha3.h"
#elif defined(WOLFSSL_AFALG_XILINX_SHA3)
    #include <wolfssl/wolfcrypt/port/af_alg/afalg_hash.h>
#else

#if defined(WOLFSSL_PSOC6_CRYPTO)
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>

    #include "cy_crypto_core_sha.h"
    #include "cy_device_headers.h"
    #include "cy_crypto_common.h"
    #include "cy_crypto_core.h"
#endif

/* Number of 64-bit words in the temporary state n used by the generic C
 * Keccak permutation: 25 hold the state part way through the rounds.  CPUs
 * without 64-bit registers use 6 more for the column values and a temporary,
 * so that the compiler does not spill them to the stack. */
#ifdef WC_64BIT_CPU
    #define WC_SHA3_N_WORDS     25
#else
    #define WC_SHA3_N_WORDS     31
#endif

/* WC_SHA3_HAVE_N: the wc_Sha3 object carries the temporary state n used by
 * the generic C Keccak permutation.  Only defined when that permutation is
 * called directly on the object by sha3.c - not for WOLFSSL_SHA3_SMALL,
 * WC_SHA3_SPLIT64 (auto-enabled for little-endian WOLFSSL_WIDE_BYTE),
 * WC_SHA3_USER_BLOCK, assembly builds (block called through a function
 * pointer or implemented in assembly) or hardware-only SHA-3.  Must mirror
 * the selection in sha3.c, which checks it.  A source file that undefines
 * assembly macros (e.g. under WC_MLKEM_NO_ASM) must include this header
 * first so that every translation unit sees the same wc_Sha3 layout. */
#if !defined(WOLFSSL_SHA3_SMALL) && !defined(WC_SHA3_USER_BLOCK) && \
    !defined(WC_SHA3_SPLIT64) && \
    !(defined(WOLFSSL_WIDE_BYTE) && !defined(BIG_ENDIAN_ORDER)) && \
    !defined(PSOC6_HASH_SHA3) && \
    (!defined(STM32_HASH_SHA3) || defined(WOLFSSL_SHAKE128) || \
     defined(WOLFSSL_SHAKE256)) && \
    (defined(WC_SHA3_NO_ASM) || \
     (!defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_RISCV_ASM) && \
      !defined(WOLFSSL_PPC64_ASM) && !defined(WOLFSSL_PPC32_ASM) && \
      (!defined(USE_INTEL_SPEEDUP) || defined(WOLFSSL_X86_BUILD))))
    #define WC_SHA3_HAVE_N
#endif

/* Sha3 digest */
struct wc_Sha3 {
#if defined(PSOC6_HASH_SHA3)
    cy_stc_crypto_sha_state_t hash_state;
    cy_stc_crypto_v2_sha3_buffers_t sha_buffers;
    bool init_done;
#else
    /* State data that is processed for each block. */
    word64 s[25];
    /* Unprocessed message data. */
    byte   t[200];
#ifdef WC_SHA3_HAVE_N
    /* Temporary state used part way through the block operation. */
    word64 n[WC_SHA3_N_WORDS];
#endif
    /* Index into unprocessed data to place next message byte. */
    word32 i;

    void*  heap;

#ifdef WOLF_CRYPTO_CB
    int    devId;
    void*  devCtx;
    int    hashType;
#ifdef WOLF_CRYPTO_CB_SHAKE_XOF
    /* Whether the device or software has the current SHAKE stream. */
    byte   devStream;
#endif
#endif

#ifdef WC_C_DYNAMIC_FALLBACK
    void (*sha3_block)(word64 *s);
    void (*sha3_block_n)(word64 *s, const byte* data, word32 n,
        word64 c);
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    WC_ASYNC_DEV asyncDev;
#endif /* WOLFSSL_ASYNC_CRYPT */
#ifdef WOLFSSL_HASH_FLAGS
    word32 flags; /* enum wc_HashFlags in hash.h */
#endif
#if defined(STM32_HASH_SHA3)
    STM32_HASH_Context stmCtx;
#endif
#endif
};

#ifndef WC_SHA3_TYPE_DEFINED
    typedef struct wc_Sha3 wc_Sha3;
    #define WC_SHA3_TYPE_DEFINED
#endif

#endif

#if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)
    #ifndef WC_SHAKE_TYPE_DEFINED
        typedef wc_Sha3 wc_Shake;
        #define WC_SHAKE_TYPE_DEFINED
    #endif
#endif

#ifndef WOLFSSL_NOSHA3_224
WOLFSSL_API int wc_InitSha3_224(wc_Sha3* sha3, void* heap, int devId);
WOLFSSL_API int wc_Sha3_224_Update(wc_Sha3* sha3, const byte* data, word32 len);
WOLFSSL_API int wc_Sha3_224_Final(wc_Sha3* sha3, byte* hash);
WOLFSSL_API void wc_Sha3_224_Free(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_224_Reset(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_224_GetHash(wc_Sha3* sha3, byte* hash);
WOLFSSL_API int wc_Sha3_224_Copy(wc_Sha3* src, wc_Sha3* dst);
#endif

#ifndef WOLFSSL_NOSHA3_256
WOLFSSL_API int wc_InitSha3_256(wc_Sha3* sha3, void* heap, int devId);
WOLFSSL_API int wc_Sha3_256_Update(wc_Sha3* sha3, const byte* data, word32 len);
WOLFSSL_API int wc_Sha3_256_Final(wc_Sha3* sha3, byte* hash);
WOLFSSL_API void wc_Sha3_256_Free(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_256_Reset(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_256_GetHash(wc_Sha3* sha3, byte* hash);
WOLFSSL_API int wc_Sha3_256_Copy(wc_Sha3* src, wc_Sha3* dst);
#endif

#ifndef WOLFSSL_NOSHA3_384
WOLFSSL_API int wc_InitSha3_384(wc_Sha3* sha3, void* heap, int devId);
WOLFSSL_API int wc_Sha3_384_Update(wc_Sha3* sha3, const byte* data, word32 len);
WOLFSSL_API int wc_Sha3_384_Final(wc_Sha3* sha3, byte* hash);
WOLFSSL_API void wc_Sha3_384_Free(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_384_Reset(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_384_GetHash(wc_Sha3* sha3, byte* hash);
WOLFSSL_API int wc_Sha3_384_Copy(wc_Sha3* src, wc_Sha3* dst);
#endif

#ifndef WOLFSSL_NOSHA3_512
WOLFSSL_API int wc_InitSha3_512(wc_Sha3* sha3, void* heap, int devId);
WOLFSSL_API int wc_Sha3_512_Update(wc_Sha3* sha3, const byte* data, word32 len);
WOLFSSL_API int wc_Sha3_512_Final(wc_Sha3* sha3, byte* hash);
WOLFSSL_API void wc_Sha3_512_Free(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_512_Reset(wc_Sha3* sha3);
WOLFSSL_API int wc_Sha3_512_GetHash(wc_Sha3* sha3, byte* hash);
WOLFSSL_API int wc_Sha3_512_Copy(wc_Sha3* src, wc_Sha3* dst);
#endif

#ifdef WOLFSSL_SHAKE128
WOLFSSL_API int wc_InitShake128(wc_Shake* shake, void* heap, int devId);
WOLFSSL_API int wc_Shake128_Update(wc_Shake* shake, const byte* data, word32 len);
WOLFSSL_API int wc_Shake128_Final(wc_Shake* shake, byte* hash, word32 hashLen);
WOLFSSL_API int wc_Shake128_Absorb(wc_Shake* shake, const byte* data,
    word32 len);
WOLFSSL_API int wc_Shake128_SqueezeBlocks(wc_Shake* shake, byte* out,
    word32 blockCnt);
WOLFSSL_API void wc_Shake128_Free(wc_Shake* shake);
WOLFSSL_API int wc_Shake128_Reset(wc_Shake* shake);
WOLFSSL_API int wc_Shake128_Copy(wc_Shake* src, wc_Sha3* dst);
#endif

#ifdef WOLFSSL_SHAKE256
WOLFSSL_API int wc_InitShake256(wc_Shake* shake, void* heap, int devId);
WOLFSSL_API int wc_Shake256_Update(wc_Shake* shake, const byte* data, word32 len);
WOLFSSL_API int wc_Shake256_Final(wc_Shake* shake, byte* hash, word32 hashLen);
WOLFSSL_API int wc_Shake256_Absorb(wc_Shake* shake, const byte* data,
    word32 len);
WOLFSSL_API int wc_Shake256_SqueezeBlocks(wc_Shake* shake, byte* out,
    word32 blockCnt);
WOLFSSL_API void wc_Shake256_Free(wc_Shake* shake);
WOLFSSL_API int wc_Shake256_Reset(wc_Shake* shake);
WOLFSSL_API int wc_Shake256_Copy(wc_Shake* src, wc_Sha3* dst);
#endif

#ifdef WOLFSSL_HASH_FLAGS
    WOLFSSL_API int wc_Sha3_SetFlags(wc_Sha3* sha3, word32 flags);
    WOLFSSL_API int wc_Sha3_GetFlags(wc_Sha3* sha3, word32* flags);
#endif

#if defined(WOLFSSL_KMAC) || defined(WOLFSSL_CSHAKE)
/* KMAC (KECCAK Message Authentication Code) and its cSHAKE substrate,
 * NIST SP 800-185. KMAC is built on cSHAKE, so enabling KMAC (WOLFSSL_KMAC)
 * also enables cSHAKE; cSHAKE may be enabled on its own with WOLFSSL_CSHAKE.
 * Both are built on the SHAKE XOF - the 128-bit variants require SHAKE128 and
 * the 256-bit variants require SHAKE256. */
#if defined(WOLFSSL_KMAC) && !defined(WOLFSSL_CSHAKE)
    #define WOLFSSL_CSHAKE
#endif

/* KMAC and cSHAKE use the software KECCAK sponge directly (Sha3Update/
 * Sha3Final), which is not available on pure-hardware SHA-3 ports. PSOC6
 * offers hardware SHAKE but no software KECCAK, so they cannot be built there;
 * fail early with a clear message rather than an obscure link error. */
#if defined(PSOC6_HASH_SHA3)
    #error "WOLFSSL_KMAC/WOLFSSL_CSHAKE not supported with PSOC6 hardware SHA-3"
#endif

/* cSHAKE variants follow the enabled SHAKE variants. */
#if defined(WOLFSSL_SHAKE128) && !defined(WOLFSSL_CSHAKE128)
    #define WOLFSSL_CSHAKE128
#endif
#if defined(WOLFSSL_SHAKE256) && !defined(WOLFSSL_CSHAKE256)
    #define WOLFSSL_CSHAKE256
#endif
#if !defined(WOLFSSL_CSHAKE128) && !defined(WOLFSSL_CSHAKE256)
    #error "WOLFSSL_KMAC/WOLFSSL_CSHAKE requires SHAKE128 and/or SHAKE256"
#endif

/* KMAC variants follow the enabled cSHAKE variants. */
#ifdef WOLFSSL_KMAC
    #if defined(WOLFSSL_CSHAKE128) && !defined(WOLFSSL_KMAC128)
        #define WOLFSSL_KMAC128
    #endif
    #if defined(WOLFSSL_CSHAKE256) && !defined(WOLFSSL_KMAC256)
        #define WOLFSSL_KMAC256
    #endif
#endif

/* cSHAKE state - a SHAKE (KECCAK) sponge, the block rate, and the pad byte
 * (0x04 when customized, 0x1f when it reduces to plain SHAKE). */
struct wc_Cshake {
    wc_Shake shake;
    word32   count;
    byte     pad;
};

#ifndef WC_CSHAKE_TYPE_DEFINED
    typedef struct wc_Cshake wc_Cshake;
    #define WC_CSHAKE_TYPE_DEFINED
#endif

#ifdef WOLFSSL_KMAC
/* KMAC state - wraps a SHAKE (KECCAK) sponge plus the block rate. */
struct wc_Kmac {
    wc_Shake shake;
    /* Number of 64-bit words in a KECCAK block (rate / 8) - selects the
     * KMAC128 (SHAKE128) or KMAC256 (SHAKE256) variant. */
    word32   count;
};

#ifndef WC_KMAC_TYPE_DEFINED
    typedef struct wc_Kmac wc_Kmac;
    #define WC_KMAC_TYPE_DEFINED
#endif
#endif /* WOLFSSL_KMAC */

#ifdef WOLFSSL_KMAC128
WOLFSSL_API int wc_InitKmac128(wc_Kmac* kmac, const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, void* heap, int devId);
WOLFSSL_API int wc_Kmac128_Update(wc_Kmac* kmac, const byte* in, word32 inLen);
WOLFSSL_API int wc_Kmac128_Final(wc_Kmac* kmac, byte* out, word32 outLen);
WOLFSSL_API int wc_Kmac128_FinalXof(wc_Kmac* kmac, byte* out, word32 outLen);
WOLFSSL_API int wc_Kmac128_Copy(wc_Kmac* src, wc_Kmac* dst);
WOLFSSL_API void wc_Kmac128_Free(wc_Kmac* kmac);
WOLFSSL_API int wc_Kmac128Hash(const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, const byte* in, word32 inLen,
    byte* out, word32 outLen);
WOLFSSL_API int wc_Kmac128HashXof(const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, const byte* in, word32 inLen,
    byte* out, word32 outLen);
#endif

#ifdef WOLFSSL_KMAC256
WOLFSSL_API int wc_InitKmac256(wc_Kmac* kmac, const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, void* heap, int devId);
WOLFSSL_API int wc_Kmac256_Update(wc_Kmac* kmac, const byte* in, word32 inLen);
WOLFSSL_API int wc_Kmac256_Final(wc_Kmac* kmac, byte* out, word32 outLen);
WOLFSSL_API int wc_Kmac256_FinalXof(wc_Kmac* kmac, byte* out, word32 outLen);
WOLFSSL_API int wc_Kmac256_Copy(wc_Kmac* src, wc_Kmac* dst);
WOLFSSL_API void wc_Kmac256_Free(wc_Kmac* kmac);
WOLFSSL_API int wc_Kmac256Hash(const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, const byte* in, word32 inLen,
    byte* out, word32 outLen);
WOLFSSL_API int wc_Kmac256HashXof(const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, const byte* in, word32 inLen,
    byte* out, word32 outLen);
#endif

#ifdef WOLFSSL_CSHAKE128
WOLFSSL_API int wc_InitCshake128(wc_Cshake* cshake, const byte* name,
    word32 nameLen, const byte* custom, word32 customLen, void* heap,
    int devId);
WOLFSSL_API int wc_Cshake128_Update(wc_Cshake* cshake, const byte* in,
    word32 inLen);
WOLFSSL_API int wc_Cshake128_Final(wc_Cshake* cshake, byte* out, word32 outLen);
WOLFSSL_API int wc_Cshake128_Copy(wc_Cshake* src, wc_Cshake* dst);
WOLFSSL_API void wc_Cshake128_Free(wc_Cshake* cshake);
WOLFSSL_API int wc_Cshake128(const byte* name, word32 nameLen,
    const byte* custom, word32 customLen, const byte* in, word32 inLen,
    byte* out, word32 outLen);
#endif

#ifdef WOLFSSL_CSHAKE256
WOLFSSL_API int wc_InitCshake256(wc_Cshake* cshake, const byte* name,
    word32 nameLen, const byte* custom, word32 customLen, void* heap,
    int devId);
WOLFSSL_API int wc_Cshake256_Update(wc_Cshake* cshake, const byte* in,
    word32 inLen);
WOLFSSL_API int wc_Cshake256_Final(wc_Cshake* cshake, byte* out, word32 outLen);
WOLFSSL_API int wc_Cshake256_Copy(wc_Cshake* src, wc_Cshake* dst);
WOLFSSL_API void wc_Cshake256_Free(wc_Cshake* cshake);
WOLFSSL_API int wc_Cshake256(const byte* name, word32 nameLen,
    const byte* custom, word32 customLen, const byte* in, word32 inLen,
    byte* out, word32 outLen);
#endif
#endif /* WOLFSSL_KMAC || WOLFSSL_CSHAKE */

WOLFSSL_LOCAL void BlockSha3(word64 *s);

#ifdef WC_SHA3_NO_ASM
    /* asm speedups disabled */
    #if defined(USE_INTEL_SPEEDUP) && \
        !(defined(WC_MLKEM_NO_ASM) && defined(WC_SLHDSA_NO_ASM))
        /* native ML-KEM and SLH-DSA use this directly. */
        WOLFSSL_LOCAL void sha3_blocksx4_avx2(word64* s);
    #endif
#elif defined(USE_INTEL_SPEEDUP)
    /* Choose between the single-instance AVX2 and BMI2 Keccak-f[1600] block
     * functions.  Measured (Ethereum "Optimizing Keccak"; OpenSSL
     * keccak1600-x86_64.pl): AVX2 is ~13-17% faster than BMI2 on Intel
     * Haswell..Skylake, tied on Ice Lake, but ~2x SLOWER on AMD Zen, so AVX2
     * is Intel-only.  On Intel Arrow Lake and Lunar Lake AVX2 is slower
     * than BMI2 and C, so it is also skipped on CPUs marked
     * CPUID_SLOW_AVX2_SHA3.
     * (Single-stream AVX-512 is vpermt2q-bound and slower than BMI2
     * everywhere measured, so it is not built.)
     * Every caller of sha3_block_avx2()/sha3_block_n_avx2() must select with
     * this and not with IS_INTEL_AVX2() alone.
     * sha3.c and ML-DSA put BMI2 ahead of AVX2 because the BMI2 block needs
     * no vector-register save (and measures faster in ML-DSA on Intel).
     * Overrides: WOLFSSL_SHA3_AVX2 forces AVX2 on any vendor with it;
     *            WOLFSSL_SHA3_NO_AVX2 never uses AVX2. */
#if defined(WOLFSSL_SHA3_NO_AVX2)
    #define SHA3_USE_AVX2(f) 0
#elif defined(WOLFSSL_SHA3_AVX2)
    #define SHA3_USE_AVX2(f) IS_INTEL_AVX2(f)
#else
    #define SHA3_USE_AVX2(f) \
        (IS_INTEL_AVX2(f) && IS_CPU_INTEL(f) && !IS_CPU_SLOW_AVX2_SHA3(f))
#endif
    /* sha3_block_bmi2()/sha3_block_n_bmi2() also use BMI1 (ANDN). */
    #define SHA3_USE_BMI2(f) (IS_INTEL_BMI1(f) && IS_INTEL_BMI2(f))

    WOLFSSL_LOCAL void sha3_block_n_bmi2(word64* s, const byte* data, word32 n,
        word64 c);
    WOLFSSL_LOCAL void sha3_block_bmi2(word64* s);
    WOLFSSL_LOCAL void sha3_block_n_avx2(word64* s, const byte* data, word32 n,
        word64 c);
    WOLFSSL_LOCAL void sha3_block_avx2(word64* s);
    WOLFSSL_LOCAL void sha3_blocksx4_avx2(word64* s);
#ifdef WOLFSSL_HAVE_XMSS
/* The four-way form of sha3_xmss_blocksx8_avx512(), same parameters.  Sixteen
 * 256-bit registers cannot hold twenty-five state words, so this one fills
 * the caller's state in memory and permutes it in place. */
    WOLFSSL_LOCAL void sha3_xmss_blocksx4_avx2(word64* st, const word64* a,
        const word64* b, const word32* idxv, word32 ctl);
#endif
#ifdef WOLFSSL_HAVE_LMS
/* The four-way forms of sha3_lms_blocksx8_avx512() and
 * sha3_lms_chainx8_avx512(), same parameters. */
    WOLFSSL_LOCAL void sha3_lms_blocksx4_avx2(word64* st, const word64* tmpl,
        const word32* idxv, const word32* jv, word32 ctl);
    WOLFSSL_LOCAL void sha3_lms_chainx4_avx2(word64* st, const word64* tmpl,
        const word32* idxv, word32 max);
#endif
    WOLFSSL_LOCAL void sha3_blocksx4_out_avx2(word64* s, byte* out,
        word32 len);
    WOLFSSL_LOCAL void sha3_blocksx8_out_avx512(word64* s, byte* out,
        word32 len);

/* Multi-buffer SHAKE: absorb and squeeze several independent short messages
 * at once, one per lane of the interleaved Keccak state that
 * sha3_blocksx4_avx2()/sha3_blocksx8_avx512() permute.
 *
 * This is the SHAKE counterpart of the multi-buffer SHA-256 in sha256.h and
 * exists for the same callers: the WOTS+ chains of one LMS or XMSS one-time
 * signature are independent of each other, so a batch of them can be advanced
 * together.  There is deliberately no public API - the declarations are
 * WOLFSSL_LOCAL and only LMS and XMSS use them.
 *
 * As with SHA-256 the lane count is a property of the CPU, so it is a runtime
 * value; WC_SHAKE_N_WAY_MAX_CNT is only for sizing buffers.
 */
/* The condition must stay in step with the guard the generator puts around
 * sha3_blocksx4_avx2()/sha3_blocksx8_avx512() in sha3_asm.S - which now lists
 * LMS and XMSS among the schemes that need them - and there is no point
 * building any of it when neither SHAKE size is available for those schemes
 * to use. */
#if !defined(WOLFSSL_NO_SHAKE_N_WAY) && defined(WOLFSSL_X86_64_BUILD) && \
    (defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)) && \
    (defined(WOLFSSL_HAVE_LMS) || defined(WOLFSSL_HAVE_XMSS))

#define WC_SHAKE_N_WAY
/* Widest batch this build can run. */
#ifdef NO_AVX512_SUPPORT
    #define WC_SHAKE_N_WAY_MAX_CNT    4
#else
    #define WC_SHAKE_N_WAY_MAX_CNT    8
#endif
/* Words of interleaved Keccak state one batch needs. */
#define WC_SHAKE_N_WAY_MAX_STATE_W    (WC_SHAKE_N_WAY_MAX_CNT * 25)

/* The permutations themselves are declared above; LMS and XMSS absorb into
 * the interleaved state and squeeze out of it directly, as ML-KEM and SLH-DSA
 * do.  Measured against one-at-a-time SHAKE-256 on a Zen 5: eight-way 7.1x,
 * four-way 2.6x - there is no SHA-NI equivalent for Keccak to lose to, so a
 * caller takes the widest width the CPU has.
 */
#endif /* multi-buffer SHAKE */
#ifndef NO_AVX512_SUPPORT
    WOLFSSL_LOCAL void sha3_blocksx8_avx512(word64* s);
#ifdef WOLFSSL_HAVE_XMSS
/* XMSS with SHAKE and n = 32, eight chains at a time.  Both hashes of a chain
 * step are 96-byte messages - one permutation at either rate - so one
 * function serves both, the mode selecting how the message words are filled.
 *
 * st     - eight interleaved states; in mode 1 words 0..3 are the chain
 *          value on entry.  The 32-byte digest is left in words 0..3.
 * a, b   - mode 0: padding || SEED (eight words, alike in every lane) and the
 *          ADRS template (four words); mode 1: KEY and BM, interleaved.
 * idxv   - per-lane chain address, then per-lane hash address; mode 0 only.
 * ctl    - mode in the low byte, index of the final rate word (20 for
 *          SHAKE-128, 16 for SHAKE-256) in the next.
 */
    WOLFSSL_LOCAL void sha3_xmss_blocksx8_avx512(word64* st, const word64* a,
        const word64* b, const word32* idxv, word32 ctl);
#endif
#ifdef WOLFSSL_HAVE_LMS
/* LM-OTS with SHAKE-256 and a 32-byte hash, eight chains at a time.  The
 * message is I || u32str(q) || u16str(i) || u8str(j) || tmp, one permutation
 * at SHAKE-256's rate.  The digest comes out at words 0..3 and goes back in
 * shifted up seven bytes, so a chain value never becomes bytes in between.
 *
 * st    - eight interleaved states; words 0..3 are the chain value in and
 *         out.  Not read when deriving x from the seed.
 * tmpl  - I and q as three words, with the fields that vary left clear, then
 *         the seed as four more (used only when deriving x).
 * idxv  - per-lane chain index.
 * jv    - per-lane iteration index; unused when deriving x.
 * ctl   - bit 0 derives x from the seed (j = 0xff) instead of stepping.
 * max   - iterations to run, j counting from 0, every lane in step.
 */
    WOLFSSL_LOCAL void sha3_lms_blocksx8_avx512(word64* st,
        const word64* tmpl, const word32* idxv, const word32* jv, word32 ctl);
    WOLFSSL_LOCAL void sha3_lms_chainx8_avx512(word64* st, const word64* tmpl,
        const word32* idxv, word32 max);
#endif
    WOLFSSL_LOCAL void sha3_128_blocksx8_seed_avx512(word64* s, byte* seed);
    WOLFSSL_LOCAL void sha3_256_blocksx8_seed_avx512(word64* s, byte* seed);
    /* 64-byte seed variant - absorbs state words 0..7, nonce in word 8. */
    WOLFSSL_LOCAL void sha3_256_blocksx8_seed_64_avx512(word64* s, byte* seed);
#endif

    WOLFSSL_LOCAL void sha3_128_blocksx4_seed_avx2(word64* s, byte* seed);
    WOLFSSL_LOCAL void sha3_256_blocksx4_seed_avx2(word64* s, byte* seed);

    WOLFSSL_LOCAL void sha3_256_blocksx4_seed_64_avx2(word64* s, byte* seed);
#elif defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        WOLFSSL_LOCAL void BlockSha3_crypto(word64 *s);
    #endif
    WOLFSSL_LOCAL void BlockSha3_base(word64 *s);
#elif defined(WOLFSSL_PPC64_ASM)
    #ifdef WOLFSSL_PPC64_ASM_POWER8
        WOLFSSL_LOCAL void BlockSha3_power8(word64 *s);
    #endif
    WOLFSSL_LOCAL void BlockSha3_base(word64 *s);
#endif


/* Three-way batched Keccak for ML-KEM and ML-DSA. Declared outside the
 * WC_SHA3_NO_ASM selection above: AArch64 keeps these even under it, because
 * armv8-sha3-asm is not suppressed by WC_SHA3_NO_ASM. The AArch32 NEON file
 * is suppressed, so that branch follows it. */
#if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_MLDSA)
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    WOLFSSL_LOCAL void sha3_blocksx3_neon(word64* s);
    WOLFSSL_LOCAL void sha3_128_blocksx3_seed_neon(word64* s, byte* seed);
    WOLFSSL_LOCAL void sha3_256_blocksx3_seed_neon(word64* s, byte* seed);
    WOLFSSL_LOCAL void sha3_256_blocksx3_seed_64_neon(word64* s, byte* seed);
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        WOLFSSL_LOCAL void sha3_blocksx3_crypto(word64* s);
        WOLFSSL_LOCAL void sha3_128_blocksx3_seed_crypto(word64* s, byte* seed);
        WOLFSSL_LOCAL void sha3_256_blocksx3_seed_crypto(word64* s, byte* seed);
        WOLFSSL_LOCAL void sha3_256_blocksx3_seed_64_crypto(word64* s,
            byte* seed);
    #endif
#elif defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_ARMASM_THUMB2) && \
      !defined(WOLFSSL_ARMASM_SHA3_NO_NEON) && !defined(WC_SHA3_NO_ASM)
    WOLFSSL_LOCAL void sha3_blocksx3_neon(word64* s);
    WOLFSSL_LOCAL void sha3_128_blocksx3_seed_neon(word64* s, byte* seed);
    WOLFSSL_LOCAL void sha3_256_blocksx3_seed_neon(word64* s, byte* seed);
    WOLFSSL_LOCAL void sha3_256_blocksx3_seed_64_neon(word64* s, byte* seed);
#endif
#endif

/* AArch32 without NEON, ARMv6 and later, and Thumb-2 with WC_SHA3_THUMB2_IL:
 * a bit-interleaved Keccak with lazy rotations. The state is 50 word32 - the
 * even then the odd bits of each lane. wc_Sha3/wc_Shake objects hold it in
 * their s[] (sha3.c), so nothing outside sha3.c may read or write s[] as
 * standard lanes. WC_SHA3_NO_IL, and WOLFSSL_SHA3_SMALL for Thumb-2, keep the
 * standard layout and BlockSha3 throughout. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WC_SHA3_NO_ASM) && defined(LITTLE_ENDIAN_ORDER) && \
    !defined(HAVE_FIPS) && !defined(WC_SHA3_NO_IL)
#if defined(WOLFSSL_ARMASM_THUMB2) && defined(WC_SHA3_THUMB2_IL) && \
    !defined(WOLFSSL_SHA3_SMALL)
    #define WC_SHA3_IL

    WOLFSSL_LOCAL void sha3_il_block_thumb2(word32* s);
    /* s ^= the first n lanes of in (standard layout, 4-byte aligned). */
    WOLFSSL_LOCAL void sha3_il_xor_thumb2(word32* s, const word32* in,
        unsigned int n);
    /* out = the first n lanes of s, standard layout (4-byte aligned). out and s
     * may be the same. */
    WOLFSSL_LOCAL void sha3_il_get_thumb2(word32* out, const word32* s,
        unsigned int n);
#elif !defined(WOLFSSL_ARMASM_THUMB2) && \
      defined(WOLFSSL_ARMASM_SHA3_NO_NEON) && \
      defined(WOLFSSL_ARM_ARCH) && (WOLFSSL_ARM_ARCH >= 6)
    #define WC_SHA3_IL

    WOLFSSL_LOCAL void sha3_il_block_arm32(word32* s);
    /* s ^= the first n lanes of in (standard layout, 4-byte aligned). */
    WOLFSSL_LOCAL void sha3_il_xor_arm32(word32* s, const word32* in,
        unsigned int n);
    /* out = the first n lanes of s, standard layout (4-byte aligned). */
    WOLFSSL_LOCAL void sha3_il_get_arm32(word32* out, const word32* s,
        unsigned int n);
#endif
#endif


#ifdef __cplusplus
    } /* extern "C" */
#endif
#endif /* WOLFSSL_SHA3 */
#endif /* WOLF_CRYPT_SHA3_H */

