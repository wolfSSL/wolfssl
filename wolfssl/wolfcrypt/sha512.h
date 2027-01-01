/* sha512.h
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

/*!
    \file wolfssl/wolfcrypt/sha512.h
*/


#ifndef WOLF_CRYPT_SHA512_H
#define WOLF_CRYPT_SHA512_H

#include <wolfssl/wolfcrypt/types.h>

#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)


#if FIPS_VERSION3_GE(2,0,0)
    #include <wolfssl/wolfcrypt/fips.h>
#endif /* HAVE_FIPS_VERSION >= 2 */

#ifndef WC_HAVE_SHA2_NO_SMALL_STACK
    #define WC_HAVE_SHA2_NO_SMALL_STACK
#endif

#ifdef __cplusplus
    extern "C" {
#endif

#if FIPS_VERSION3_GE(6,0,0)
    extern const unsigned int wolfCrypt_FIPS_sha512_ro_sanity[2];
    WOLFSSL_LOCAL int wolfCrypt_FIPS_SHA512_sanity(void);
#endif

/* avoid redefinition of structs */
#if !defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))

#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif
#ifdef WOLFSSL_ESP32_CRYPT
    #include <wolfssl/wolfcrypt/port/Espressif/esp32-crypt.h>
#endif
#if defined(WOLFSSL_SILABS_SE_TYPES)
    #include <wolfssl/wolfcrypt/port/silabs/silabs_hash.h>
#endif
#if defined(WOLFSSL_PSOC6_CRYPTO)
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>

    #include "cy_crypto_core_sha.h"
    #include "cy_device_headers.h"
    #include "cy_crypto_common.h"
    #include "cy_crypto_core.h"
#endif

#if defined(WOLFSSL_KCAPI_HASH)
    #include <wolfssl/wolfcrypt/port/kcapi/kcapi_hash.h>
#endif

#if defined(WOLFSSL_IMXRT1170_CAAM)
    #include "fsl_device_registers.h"
    #include "fsl_caam.h"
#endif

#ifdef STM32_HASH
    #include <wolfssl/wolfcrypt/port/st/stm32.h>
#endif

/* no raw hash access when software transform is stripped */
#if defined(WOLF_CRYPTO_CB_ONLY_SHA512)
#undef  WOLFSSL_NO_HASH_RAW
#define WOLFSSL_NO_HASH_RAW
#endif

#define SHA512_NOINLINE WC_NO_INLINE

#ifdef WOLFSSL_SHA512

#if !defined(NO_OLD_SHA_NAMES)
    #define SHA512             WC_SHA512
#endif

#if !defined(NO_OLD_WC_NAMES)
    #define Sha512             wc_Sha512
    #define SHA512_BLOCK_SIZE  WC_SHA512_BLOCK_SIZE
    #define SHA512_DIGEST_SIZE WC_SHA512_DIGEST_SIZE
    #define SHA512_PAD_SIZE    WC_SHA512_PAD_SIZE
#endif

#endif /* WOLFSSL_SHA512 */

/* in bytes */
#ifdef WOLFSSL_SHA512
    #define WC_SHA512              WC_HASH_TYPE_SHA512
    #ifndef WOLFSSL_NOSHA512_224
    #define WC_SHA512_224          WC_HASH_TYPE_SHA512_224
    #endif
    #ifndef WOLFSSL_NOSHA512_256
    #define WC_SHA512_256          WC_HASH_TYPE_SHA512_256
    #endif
#endif
    #define WC_SHA512_BLOCK_SIZE   128
    #define WC_SHA512_DIGEST_SIZE   64
    #define WC_SHA512_PAD_SIZE     112

    /* Size, in bytes, of the C transform's caller-owned scratch
     * (Sha512TScratch in sha512.c): the 16-entry message schedule window.
     * External providers of wc_Sha512.W under WOLFSSL_SMALL_STACK_CACHE
     * size their allocation as this plus the wc_Sha512Transform() backup
     * block; sha512.c statically asserts this matches the struct.  The
     * macro's name is itself interface: external integrators -- notably
     * wolfBoot's static allocator -- size their buffers by it and gate
     * on its presence, so do not rename it. */
    #define WC_SHA512_TSCRATCH_SIZE (16 * sizeof(word64))

    #define WC_SHA512_224_BLOCK_SIZE  WC_SHA512_BLOCK_SIZE
    #define WC_SHA512_224_DIGEST_SIZE 28
    #define WC_SHA512_224_PAD_SIZE    WC_SHA512_PAD_SIZE

    #define WC_SHA512_256_BLOCK_SIZE  WC_SHA512_BLOCK_SIZE
    #define WC_SHA512_256_DIGEST_SIZE 32
    #define WC_SHA512_256_PAD_SIZE    WC_SHA512_PAD_SIZE


#if defined(WOLFSSL_IMX6_CAAM) && !defined(WOLFSSL_QNX_CAAM)
    #include "wolfssl/wolfcrypt/port/caam/wolfcaam_sha.h"
#elif defined(WOLFSSL_RENESAS_RSIP) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    #include "wolfssl/wolfcrypt/port/Renesas/renesas_fspsm_internal.h"

#else
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    #include "wolfssl/wolfcrypt/port/nxp/se050_port.h"
#endif
#ifdef HAVE_ARIA
    #include "mcapi.h"
    #include "mcapi_error.h"
#endif
#if defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)
    #include "wolfssl/wolfcrypt/port/maxim/max3266x.h"
#endif

/* wc_Sha512 digest */
struct wc_Sha512 {
#if defined(PSOC6_HASH_SHA2)
    cy_stc_crypto_sha_state_t hash_state;
    cy_stc_crypto_v2_sha512_buffers_t sha_buffers;
    void*   heap;
#else
    word64  digest[WC_SHA512_DIGEST_SIZE / sizeof(word64)];
    word64  buffer[WC_SHA512_BLOCK_SIZE  / sizeof(word64)];
    word32  buffLen;   /* in bytes          */
    word64  loLen;     /* length in bytes   */
    word64  hiLen;     /* length in bytes   */
    void*   heap;
#ifdef USE_INTEL_SPEEDUP
    const byte* data;
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_ASYNC_DEV asyncDev;
#endif /* WOLFSSL_ASYNC_CRYPT */
#if defined(WOLFSSL_SMALL_STACK_CACHE) && !defined(WC_SHA2_NO_SMALL_STACK)
    word64* W;
#endif

#if defined(WOLFSSL_ESP32_CRYPT) && \
   !defined(NO_WOLFSSL_ESP32_CRYPT_HASH) && \
    (!defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512) || \
     !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384))
    WC_ESP32SHA ctx;
#endif
#if defined(WOLFSSL_SILABS_SE_TYPES)
    wc_silabs_sha_t silabsCtx;
#endif
#ifdef WOLFSSL_KCAPI_HASH
    wolfssl_KCAPI_Hash kcapi;
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* SHA-512 objects hash on the SE05x unless useSWCrypt is set, which the
     * Hash DRBG does to keep its state off the bus.  SHA-384 always uses the
     * SE05x. */
    SE050_HASH_Context se050Ctx;
    byte   useSWCrypt; /* Use SW hash instead of SE050 */
#endif
#if defined(WOLFSSL_HASH_KEEP)
    byte*  msg;
    word32 used;
    word32 len;
#endif
#ifdef WOLF_CRYPTO_CB
    int    devId;
    void*  devCtx; /* generic crypto callback context */
#endif
#ifdef WOLFSSL_HASH_FLAGS
    word32 flags; /* enum wc_HashFlags in hash.h */
#endif
#ifdef WOLFSSL_IMXRT1170_CAAM
    caam_hash_ctx_t ctx;
    caam_handle_t hndl;
#endif
#ifdef HAVE_ARIA
    MC_HSESSION hSession;
#endif
#if defined(STM32_HASH_SHA512)
    STM32_HASH_Context stmCtx;
#endif
#if defined(WOLFSSL_SHA512_HASHTYPE)
    int hashType; /* used to determine which SHA512 is used */
#endif /* WOLFSSL_SHA512_HASHTYPE */
#ifdef WC_HASH_CHECK_VARIANT
    word32 digestSz; /* digest size of the variant set by Init */
#endif
#endif /* WOLFSSL_PSOC6_CRYPTO */
};


#ifndef WC_SHA512_TYPE_DEFINED
    typedef struct wc_Sha512 wc_Sha512;
    typedef struct wc_Sha512 wc_Sha512_224;
    typedef struct wc_Sha512 wc_Sha512_256;

#define WC_SHA512_TYPE_DEFINED
#endif
#endif /* WOLFSSL_IMX6_CAAM && !WOLFSSL_QNX_CAAM */

#endif /* HAVE_FIPS */

/* SHA-384 reuses the SHA-512 transform, so these internal functions are
 * needed whenever either algorithm is enabled. */
#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)

#ifdef WOLFSSL_ARMASM
#if !defined(WOLFSSL_ARMASM_SHA512_NO_NEON)
WOLFSSL_LOCAL void Transform_Sha512_Len_neon(wc_Sha512* sha512,
    const byte* data, word32 len);
#ifdef WOLFSSL_ARMASM_CRYPTO_SHA512
WOLFSSL_LOCAL void Transform_Sha512_Len_crypto(wc_Sha512* sha512,
    const byte* data, word32 len);
#endif
#endif
#ifndef __aarch64__
WOLFSSL_LOCAL void Transform_Sha512_Len_base(wc_Sha512* sha512,
    const byte* data, word32 len);
#endif
#endif /* WOLFSSL_ARMASM */

#if defined(WOLFSSL_RISCV_ASM)
WOLFSSL_LOCAL void Transform_Sha512_Len_riscv(wc_Sha512* sha512,
    const byte* data, word32 len);
WOLFSSL_LOCAL void Transform_Sha512_Len_riscv_crypto(wc_Sha512* sha512,
    const byte* data, word32 len);
WOLFSSL_LOCAL void Transform_Sha512_Len_riscv_vector(wc_Sha512* sha512,
    const byte* data, word32 len);
#endif
#endif /* WOLFSSL_SHA512 || WOLFSSL_SHA384 */

#if defined(WOLFSSL_SHA512)
WOLFSSL_API int wc_InitSha512(wc_Sha512* sha);
WOLFSSL_API int wc_InitSha512_ex(wc_Sha512* sha, void* heap, int devId);
WOLFSSL_API int wc_Sha512Update(wc_Sha512* sha, const byte* data, word32 len);
#if !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha512FinalRaw(wc_Sha512* sha512, byte* hash);
#endif
WOLFSSL_API int wc_Sha512Final(wc_Sha512* sha512, byte* hash);
WOLFSSL_API void wc_Sha512Free(wc_Sha512* sha);
WOLFSSL_API int wc_Sha512Reset(wc_Sha512* sha);

/* Multi-buffer SHA-512: compress eight independent message blocks at once,
 * one per 64-bit lane of an AVX-512 register.  XMSS drives this directly, the
 * way ML-KEM and SLH-DSA drive the multi-way Keccak in sha3.h - there is no
 * wrapper API, so the caller owns the interleaved state, the CPUID check and
 * the vector-register save.
 *
 * state is lane-interleaved: word i of message m is state[i * 8 + m], which
 * is what the round code needs in a register.  data is eight consecutive
 * 128-byte blocks.  The compressed block is added into state, so a caller
 * starts it from the SHA-512 initial value or from a shared prefix's
 * chaining value and calls once per block.
 *
 * Only this width is built.  Measured per 128-byte block on a Zen 5:
 * eight-way AVX-512 18.1 ns against 98.8 ns for Transform_Sha512_AVX2_RORX,
 * a 5.5x gain - there is no SHA-NI for SHA-512 to lose to.  A four-way AVX2
 * version was written and measured at only 1.25x, since AVX2 has no vprorq,
 * no vpternlogq and no embedded broadcast and cannot hold the schedule in
 * sixteen registers, so it is not carried.
 *
 * The condition must stay in step with the guard the generator puts around
 * Transform_Sha512_x8_AVX512 in sha512_asm.S.
 */
/* NO_AVX2_SUPPORT matters as well: the generator nests the AVX-512 block
 * inside HAVE_INTEL_AVX2 in sha512_asm.S, so dropping AVX2 drops these too.
 * The WC_SHA256_N_WAY guard in sha256.h tests the same thing. */
#if defined(WOLFSSL_X86_64_BUILD) && defined(USE_INTEL_SPEEDUP) && \
    !defined(NO_AVX2_SUPPORT) && \
    !defined(NO_AVX512_SUPPORT) && !defined(WOLFSSL_NO_SHA512_N_WAY) && \
    defined(WOLFSSL_SHA512) && defined(WOLFSSL_HAVE_XMSS)

#define WC_SHA512_N_WAY
/* Messages compressed at once - the 64-bit lane count of a zmm. */
#define WC_SHA512_N_WAY_CNT       8
/* Bytes of message data one call consumes. */
#define WC_SHA512_N_WAY_BLK_SZ    (WC_SHA512_N_WAY_CNT * WC_SHA512_BLOCK_SIZE)

WOLFSSL_LOCAL void Transform_Sha512_x8_AVX512(word64* state,
    const byte* data);
#ifndef NO_AVX512BW_SUPPORT
/* The same kernel, byte-swapping the message with vpshufb instead of the
 * four-instruction form the AVX-512F-only version uses - about 1%.  Call it
 * only after IS_INTEL_AVX512_BW(). */
WOLFSSL_LOCAL void Transform_Sha512_x8_AVX512_BW(word64* state,
    const byte* data);
#endif

#ifdef WOLFSSL_HAVE_XMSS
/* XMSS with SHA-512 and n = 64, eight chains at a time.  The same two hashes
 * the SHA-256 sets use, a block wider: PRF is the single block holding ADRS,
 * continuing from the state padding || SEED leaves behind, and F is two
 * blocks of values already held lane-interleaved.
 *
 * out   - WC_SHA512_N_WAY_CNT * 8 words, lane-interleaved.
 * mid   - the eight-word state left by padding || SEED.
 * adrs  - ADRS as four host-order words: the halves alike in every lane.
 * chainv, hashv - per-lane chain and hash address.
 * st    - the chain value, lane-interleaved, in and out.
 * key, bm - lane-interleaved, as PRF left them.
 */
WOLFSSL_LOCAL void Transform_Sha512_x8_XmssPrf_AVX512(word64* out,
    const word64* mid, const word64* adrs, const word32* chainv,
    const word32* hashv);
WOLFSSL_LOCAL void Transform_Sha512_x8_XmssF_AVX512(word64* st,
    const word64* key, const word64* bm);
#endif

#endif /* multi-buffer SHA-512 */

WOLFSSL_API int wc_Sha512GetHash(wc_Sha512* sha512, byte* hash);
WOLFSSL_API int wc_Sha512Copy(wc_Sha512* src, wc_Sha512* dst);

#if defined(WOLFSSL_HASH_KEEP)
    WOLFSSL_API int wc_Sha512_Grow(wc_Sha512* sha512, const byte* in, int inSz);
#endif
#ifdef WOLFSSL_HASH_FLAGS
    WOLFSSL_API int wc_Sha512SetFlags(wc_Sha512* sha512, word32 flags);
    WOLFSSL_API int wc_Sha512GetFlags(wc_Sha512* sha512, word32* flags);
#endif

#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha512Transform(wc_Sha512* sha, const unsigned char* data);
#endif

#if !defined(WOLFSSL_NOSHA512_224) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
WOLFSSL_API int wc_InitSha512_224(wc_Sha512* sha);
WOLFSSL_API int wc_InitSha512_224_ex(wc_Sha512* sha, void* heap, int devId);
WOLFSSL_API int wc_Sha512_224Update(wc_Sha512* sha, const byte* data, word32 len);
#if !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha512_224FinalRaw(wc_Sha512* sha512, byte* hash);
#endif
WOLFSSL_API int wc_Sha512_224Final(wc_Sha512* sha512, byte* hash);
WOLFSSL_API void wc_Sha512_224Free(wc_Sha512* sha);
WOLFSSL_API int wc_Sha512_224Reset(wc_Sha512* sha);
WOLFSSL_API int wc_Sha512_224GetHash(wc_Sha512* sha512, byte* hash);
WOLFSSL_API int wc_Sha512_224Copy(wc_Sha512* src, wc_Sha512* dst);
#ifdef WOLFSSL_HASH_FLAGS
    WOLFSSL_API int wc_Sha512_224SetFlags(wc_Sha512* sha512, word32 flags);
    WOLFSSL_API int wc_Sha512_224GetFlags(wc_Sha512* sha512, word32* flags);
#endif

#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha512_224Transform(wc_Sha512* sha,
                                                const unsigned char* data);
#endif /* OPENSSL_EXTRA */
#endif /* !WOLFSSL_NOSHA512_224 && !FIPS ... */

#if !defined(WOLFSSL_NOSHA512_256) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
WOLFSSL_API int wc_InitSha512_256(wc_Sha512* sha);
WOLFSSL_API int wc_InitSha512_256_ex(wc_Sha512* sha, void* heap, int devId);
WOLFSSL_API int wc_Sha512_256Update(wc_Sha512* sha, const byte* data, word32 len);
#if !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha512_256FinalRaw(wc_Sha512* sha512, byte* hash);
#endif
WOLFSSL_API int wc_Sha512_256Final(wc_Sha512* sha512, byte* hash);
WOLFSSL_API void wc_Sha512_256Free(wc_Sha512* sha);
WOLFSSL_API int wc_Sha512_256Reset(wc_Sha512* sha);
WOLFSSL_API int wc_Sha512_256GetHash(wc_Sha512* sha512, byte* hash);
WOLFSSL_API int wc_Sha512_256Copy(wc_Sha512* src, wc_Sha512* dst);
#ifdef WOLFSSL_HASH_FLAGS
    WOLFSSL_API int wc_Sha512_256SetFlags(wc_Sha512* sha512, word32 flags);
    WOLFSSL_API int wc_Sha512_256GetFlags(wc_Sha512* sha512, word32* flags);
#endif

#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha512_256Transform(wc_Sha512* sha,
                                                const unsigned char* data);
#endif /* OPENSSL_EXTRA */
#endif /* !WOLFSSL_NOSHA512_256 && !FIPS ... */

#endif /* WOLFSSL_SHA512 */

#if defined(WOLFSSL_SHA384)

/* avoid redefinition of structs */
#if !defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))

#if !defined(NO_OLD_SHA_NAMES)
    #define SHA384             WC_SHA384
#endif

#if !defined(NO_OLD_WC_NAMES)
    #define Sha384             wc_Sha384
    #define SHA384_BLOCK_SIZE  WC_SHA384_BLOCK_SIZE
    #define SHA384_DIGEST_SIZE WC_SHA384_DIGEST_SIZE
    #define SHA384_PAD_SIZE    WC_SHA384_PAD_SIZE
#endif

/* in bytes */
    #define WC_SHA384              WC_HASH_TYPE_SHA384
    #define WC_SHA384_BLOCK_SIZE   WC_SHA512_BLOCK_SIZE
    #define WC_SHA384_DIGEST_SIZE  48
    #define WC_SHA384_PAD_SIZE     WC_SHA512_PAD_SIZE


#ifndef WC_SHA384_TYPE_DEFINED
    typedef struct wc_Sha512 wc_Sha384;
    #define WC_SHA384_TYPE_DEFINED
#endif
#endif /* HAVE_FIPS */

WOLFSSL_API int wc_InitSha384(wc_Sha384* sha);
WOLFSSL_API int wc_InitSha384_ex(wc_Sha384* sha, void* heap, int devId);
WOLFSSL_API int wc_Sha384Update(wc_Sha384* sha, const byte* data, word32 len);
#if !defined(WOLF_CRYPTO_CB_ONLY_SHA512)
WOLFSSL_API int wc_Sha384FinalRaw(wc_Sha384* sha384, byte* hash);
#endif
WOLFSSL_API int wc_Sha384Final(wc_Sha384* sha384, byte* hash);
WOLFSSL_API void wc_Sha384Free(wc_Sha384* sha);
WOLFSSL_API int wc_Sha384Reset(wc_Sha384* sha);

WOLFSSL_API int wc_Sha384GetHash(wc_Sha384* sha384, byte* hash);
WOLFSSL_API int wc_Sha384Copy(wc_Sha384* src, wc_Sha384* dst);

#if defined(WOLFSSL_HASH_KEEP)
    WOLFSSL_API int wc_Sha384_Grow(wc_Sha384* sha384, const byte* in, int inSz);
#endif
#ifdef WOLFSSL_HASH_FLAGS
    WOLFSSL_API int wc_Sha384SetFlags(wc_Sha384* sha384, word32 flags);
    WOLFSSL_API int wc_Sha384GetFlags(wc_Sha384* sha384, word32* flags);
#endif

#endif /* WOLFSSL_SHA384 */

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_SHA512 || WOLFSSL_SHA384 */
#endif /* WOLF_CRYPT_SHA512_H */
