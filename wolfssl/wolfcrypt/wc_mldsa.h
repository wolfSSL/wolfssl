/* wc_mldsa.h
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
    \file wolfssl/wolfcrypt/wc_mldsa.h
*/

/* Interfaces for ML-DSA (FIPS 204), the NIST-standardized form of the
 * post-quantum signature algorithm formerly known as Dilithium.
 *
 * This header declares the canonical wc_MlDsaKey / wc_MlDsaKey_* API. New
 * code must include this header directly.
 *
 * Backwards-compatibility for the pre-standardization names is delivered
 * by a single TEMPORARY shim, <wolfssl/wolfcrypt/dilithium.h>, that will
 * be removed in a future release. The shim provides:
 *
 *   - Bi-directional propagation of the legacy / canonical sub-config
 *     build-gate names (WOLFSSL_DILITHIUM_* <-> WOLFSSL_MLDSA_*,
 *     WC_DILITHIUM_* <-> WC_MLDSA_*). Suppressible by defining
 *     WOLFSSL_NO_DILITHIUM_LEGACY_GATES. The parent gate
 *     (HAVE_DILITHIUM <-> WOLFSSL_HAVE_MLDSA) is mapped earlier in
 *     <wolfssl/wolfcrypt/settings.h> and is always active.
 *
 *   - Macro / static-inline aliases for the legacy type and function
 *     names (dilithium_key, wc_dilithium_params, wc_dilithium_*,
 *     wc_Dilithium_*). Suppressible by defining
 *     WOLFSSL_NO_DILITHIUM_LEGACY_NAMES. */

#ifndef WOLF_CRYPT_WC_MLDSA_H
#define WOLF_CRYPT_WC_MLDSA_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

/* When WOLFSSL_MLDSA_FIPS204_DRAFT is enabled the legacy (pre-FIPS 204)
 * no-context sign/verify API is required to handle draft-format signatures. */
#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT) && \
    !defined(WOLFSSL_MLDSA_NO_CTX)
    #define WOLFSSL_MLDSA_NO_CTX
#endif

/* TEMPORARY: pull in the legacy compatibility shim so its forward-arm
 * sub-config gate translation (legacy WOLFSSL_DILITHIUM_* /
 * WC_DILITHIUM_* -> canonical WOLFSSL_MLDSA_* / WC_MLDSA_*) and the
 * derivation of secondary canonical gates (WOLFSSL_MLDSA_VERIFY_ONLY,
 * _PUBLIC_KEY, _PRIVATE_KEY, _CHECK_KEY) run before this header's
 * struct definition and conditional declarations are parsed. Required
 * because this header is reachable via <asn.h> / <asn_public.h>
 * without going through dilithium.h, and any gate that affects
 * wc_MlDsaKey struct layout (e.g. WOLFSSL_MLDSA_DYNAMIC_KEYS) must be
 * normalized to its canonical spelling in every TU before the struct
 * is parsed -- otherwise TUs disagree about sizeof / field offsets.
 *
 * The recursive #include of this file from dilithium.h is a no-op
 * (header guard above is already set); dilithium.h's reverse arm and
 * legacy aliases see the derived gates because the derivation in
 * dilithium.h runs before that recursive include returns.
 *
 * To be removed alongside <wolfssl/wolfcrypt/dilithium.h> when the
 * legacy compatibility shim is dropped. */
#include <wolfssl/wolfcrypt/dilithium.h>

/* The pre-FIPS 204 no-context API is not in the FIPS module boundary. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    !(defined(WOLFSSL_FIPS_DEV) && defined(WOLFSSL_EXPERIMENTAL_SETTINGS)) && \
    (defined(WOLFSSL_MLDSA_NO_CTX) || defined(WOLFSSL_MLDSA_FIPS204_DRAFT))
    #error "WOLFSSL_MLDSA_NO_CTX or WOLFSSL_MLDSA_FIPS204_DRAFT is not allowed in FIPS v7 or later."
#endif

/* Unconditional so the key layout does not depend on include order. */
#if (defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM) || \
     defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
     defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A)) && \
    !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)
    #define WOLFSSL_MLDSA_SIGN_SMALL_MEM
#endif
/* Allocates its buffers unless WOLFSSL_MLDSA_VERIFY_NO_MALLOC is also set. */
#if defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) && \
    !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)
    #define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
#endif

#if defined(WOLFSSL_HAVE_MLDSA)

#if defined(WOLFSSL_SHA3) && defined(V5_NONFIPS_SHAKE)
    #include <wolfssl/wolfcrypt/shake.h>
#endif
#include <wolfssl/wolfcrypt/sha3.h>
#ifndef WOLFSSL_MLDSA_VERIFY_ONLY
    #include <wolfssl/wolfcrypt/random.h>
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif

#if defined(WC_MLDSA_CACHE_PRIV_VECTORS) && \
        !defined(WC_MLDSA_CACHE_MATRIX_A)
    #define WC_MLDSA_CACHE_MATRIX_A
#endif
#if defined(WC_MLDSA_CACHE_PUB_VECTORS) && \
        !defined(WC_MLDSA_CACHE_MATRIX_A)
    #define WC_MLDSA_CACHE_MATRIX_A
#endif

/* wc_MlDsaKey_MakePublicKey() is available. */
#if !defined(WOLFSSL_MLDSA_ASSIGN_KEY) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
    #define WC_MLDSA_HAVE_MAKE_PUBLIC_KEY
#endif

#ifdef __cplusplus
    extern "C" {
#endif

#if FIPS_VERSION3_GE(7,0,0)
    extern const unsigned int wolfCrypt_FIPS_mldsa_ro_sanity[2];
    WOLFSSL_LOCAL int wolfCrypt_FIPS_MLDSA_sanity(void);
#endif

/* Macros Definitions */

#ifndef WOLFSSL_MLDSA_ALIGNMENT
    #if defined(__aarch64__)
        #define WOLFSSL_MLDSA_ALIGNMENT     8
    #elif defined(__arm__)
        #define WOLFSSL_MLDSA_ALIGNMENT     4
    #elif !defined(WOLFSSL_AESNI) && defined(WOLFSSL_GENERAL_ALIGNMENT)
        #define WOLFSSL_MLDSA_ALIGNMENT     WOLFSSL_GENERAL_ALIGNMENT
    #else
        #define WOLFSSL_MLDSA_ALIGNMENT     8
    #endif
#endif /* WOLFSSL_MLDSA_ALIGNMENT */

/* ML-DSA-44 (NIST security category 2). */
#define WC_MLDSA_44_KEY_SIZE              2560
#define WC_MLDSA_44_SIG_SIZE              2420
#define WC_MLDSA_44_PUB_KEY_SIZE          1312
#define WC_MLDSA_44_PRV_KEY_SIZE          \
    (WC_MLDSA_44_PUB_KEY_SIZE + WC_MLDSA_44_KEY_SIZE)
/* Buffer sizes large enough to store exported DER-encoded keys. */
#define WC_MLDSA_44_PUB_KEY_DER_SIZE      1334
#define WC_MLDSA_44_PRV_KEY_DER_SIZE      2588
#define WC_MLDSA_44_BOTH_KEY_DER_SIZE     3904
/* PEM size with the header "-----BEGIN PRIVATE KEY-----" and the
 * footer "-----END PRIVATE KEY-----". */
#define WC_MLDSA_44_BOTH_KEY_PEM_SIZE     5344

/* ML-DSA-65 (NIST security category 3). */
#define WC_MLDSA_65_KEY_SIZE              4032
#define WC_MLDSA_65_SIG_SIZE              3309
#define WC_MLDSA_65_PUB_KEY_SIZE          1952
#define WC_MLDSA_65_PRV_KEY_SIZE          \
    (WC_MLDSA_65_PUB_KEY_SIZE + WC_MLDSA_65_KEY_SIZE)
#define WC_MLDSA_65_PUB_KEY_DER_SIZE      1974
#define WC_MLDSA_65_PRV_KEY_DER_SIZE      4060
#define WC_MLDSA_65_BOTH_KEY_DER_SIZE     6016
#define WC_MLDSA_65_BOTH_KEY_PEM_SIZE     8204

/* ML-DSA-87 (NIST security category 5). */
#define WC_MLDSA_87_KEY_SIZE              4896
#define WC_MLDSA_87_SIG_SIZE              4627
#define WC_MLDSA_87_PUB_KEY_SIZE          2592
#define WC_MLDSA_87_PRV_KEY_SIZE          \
    (WC_MLDSA_87_PUB_KEY_SIZE + WC_MLDSA_87_KEY_SIZE)
#define WC_MLDSA_87_PUB_KEY_DER_SIZE      2614
#define WC_MLDSA_87_PRV_KEY_DER_SIZE      4924
#define WC_MLDSA_87_BOTH_KEY_DER_SIZE     7520
#define WC_MLDSA_87_BOTH_KEY_PEM_SIZE     10267


/* Modulus. */
#define MLDSA_Q                     0x7fe001
/* Number of bits in modulus. */
#define MLDSA_Q_BITS                23
/* Number of elements in polynomial. */
#define MLDSA_N                     256

/* Number of dropped bits. */
#define MLDSA_D                     13
/* Maximum value of dropped bits. */
#define MLDSA_D_MAX                 ((sword32)1 << MLDSA_D)
/* Half maximum value. */
#define MLDSA_D_MAX_HALF            ((sword32)1 << (MLDSA_D - 1))
/* Number of undropped bits. */
#define MLDSA_U                     (MLDSA_Q_BITS - MLDSA_D)

/* Bits in coefficient range of y, GAMMA1, of 2^17 is 17. */
#define MLDSA_GAMMA1_BITS_17        17
/* Coefficient range of y, GAMMA1, of 2^17. */
#define MLDSA_GAMMA1_17             ((sword32)1 << 17)
/* # encoding bits of y is GAMMA1 + 1. */
#define MLDSA_GAMMA1_17_ENC_BITS    18
/* Coefficient range of y, GAMMA1, of 2^17. */
/* Bits in coefficient range of y, GAMMA1, of 2^19 is 19. */
#define MLDSA_GAMMA1_BITS_19        19
/* Coefficient range of y, GAMMA1, of 2^19. */
#define MLDSA_GAMMA1_19             ((sword32)1 << 19)
/* # encoding bits of y is GAMMA1 + 1. */
#define MLDSA_GAMMA1_19_ENC_BITS    20

/* Low-order rounding range, GAMMA2, is Q divided by 88. */
#define MLDSA_Q_LOW_88              ((MLDSA_Q - 1) / 88)
/* Absolute low-order rounding range, GAMMA2, is Q divided by 88. */
#define MLDSA_Q_LOW_88_2            (((MLDSA_Q - 1) / 88) * 2)
/* # encoding bits of w1 when range is 88. */
#define MLDSA_Q_HI_88_ENC_BITS      6
/* Low-order rounding range, GAMMA2, is Q divided by 32. */
#define MLDSA_Q_LOW_32              ((MLDSA_Q - 1) / 32)
/* Absolute low-order rounding range, GAMMA2, is Q divided by 32. */
#define MLDSA_Q_LOW_32_2            (((MLDSA_Q - 1) / 32) * 2)
/* # encoding bits of w1 when range is 32. */
#define MLDSA_Q_HI_32_ENC_BITS      4

/* Private key range, eta, of 2. */
#define MLDSA_ETA_2                 2
/* Bits needed to encode values in range -2..2 as a positive number. */
#define MLDSA_ETA_2_BITS            3
/* Extract count of valid values. */
#define MLDSA_ETA_2_MOD             15
/* Private key range, eta, of 4. */
#define MLDSA_ETA_4                 4
/* Bits needed to encode values in range -4..4 as a positive number. */
#define MLDSA_ETA_4_BITS            4
/* Extract count of valid values. */
#define MLDSA_ETA_4_MOD             9

/* Number of bytes in a polynomial in memory. */
#define MLDSA_POLY_SIZE             (MLDSA_N * sizeof(sword32))

#ifndef WOLFSSL_NO_ML_DSA_44

/* Fist dimension of A, k, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_K              4
/* Second dimension of A, l, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_L              4
/* Private key range, ETA, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_ETA            MLDSA_ETA_2
/* Number of bits in private key for ML-DSA-44. */
#define PARAMS_ML_DSA_44_ETA_BITS       MLDSA_ETA_2_BITS
/* Collision strength of c-tilde, LAMBDA, in bits for ML-DSA-44. */
#define PARAMS_ML_DSA_44_LAMBDA         128
/* # +/-1's in polynomial c, TAU, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_TAU            39
/* BETA = TAU * ETA for ML-DSA-44. */
#define PARAMS_ML_DSA_44_BETA           \
(PARAMS_ML_DSA_44_TAU * PARAMS_ML_DSA_44_ETA)
/* Max # 1's in the hint h, OMEGA, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_OMEGA          80
/* Bits in coefficient range of y, GAMMA1, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_GAMMA1_BITS    MLDSA_GAMMA1_BITS_17
/* Ccoefficient range of y, GAMMA1, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_GAMMA1         \
    ((sword32)1 << PARAMS_ML_DSA_44_GAMMA1_BITS)
/* Low-order rounding range, GAMMA2, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_GAMMA2         MLDSA_Q_LOW_88
/* Bits in high-order rounding range, GAMMA2, for ML-DSA-44. */
#define PARAMS_ML_DSA_44_GAMMA2_HI_BITS 6
/* Encoding size of w1 in bytes for ML-DSA-44.
 * K * N / 8 * 6 - 6 bits as max value is 43 in high bits. */
#define PARAMS_ML_DSA_44_W1_ENC_SZ      \
    (PARAMS_ML_DSA_44_K * MLDSA_N / 8 * PARAMS_ML_DSA_44_GAMMA2_HI_BITS)
/* Size of memory used for matrix a in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_A_SIZE         \
    (PARAMS_ML_DSA_44_K * PARAMS_ML_DSA_44_L * MLDSA_POLY_SIZE)
/* Size of memory used for vector s1 in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_S1_SIZE        \
    (PARAMS_ML_DSA_44_L * MLDSA_POLY_SIZE)
/* Encoding size of s1 in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_S1_ENC_SIZE    \
    (PARAMS_ML_DSA_44_S1_SIZE / sizeof(sword32) * PARAMS_ML_DSA_44_ETA_BITS / 8)
/* Size of memory used for vector s2 in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_S2_SIZE        \
    (PARAMS_ML_DSA_44_K * MLDSA_POLY_SIZE)
/* Encoding size of s2 in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_S2_ENC_SIZE    \
    (PARAMS_ML_DSA_44_S2_SIZE / sizeof(sword32) * PARAMS_ML_DSA_44_ETA_BITS / 8)
/* Encoding size of z in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_Z_ENC_SIZE     \
    (PARAMS_ML_DSA_44_S1_SIZE / sizeof(sword32) / 8 * \
     (PARAMS_ML_DSA_44_GAMMA1_BITS + 1))
/* Encoding size of public key in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_PK_SIZE        \
    (MLDSA_PUB_SEED_SZ + PARAMS_ML_DSA_44_K * MLDSA_N * MLDSA_U / 8)
/* Encoding size of signature in bytes for ML-DSA-44. */
#define PARAMS_ML_DSA_44_SIG_SIZE       \
    ((PARAMS_ML_DSA_44_LAMBDA / 4) +    \
     PARAMS_ML_DSA_44_L * MLDSA_N/8 * (PARAMS_ML_DSA_44_GAMMA1_BITS + 1) + \
     PARAMS_ML_DSA_44_OMEGA + PARAMS_ML_DSA_44_K)

#endif /* WOLFSSL_NO_ML_DSA_44 */

#ifndef WOLFSSL_NO_ML_DSA_65

/* Fist dimension of A, k, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_K              6
/* Second dimension of A, l, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_L              5
/* Private key range, ETA, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_ETA            MLDSA_ETA_4
/* Number of bits in private key for ML-DSA-65. */
#define PARAMS_ML_DSA_65_ETA_BITS       MLDSA_ETA_4_BITS
/* Collision strength of c-tilde, LAMBDA, in bits for ML-DSA-65. */
#define PARAMS_ML_DSA_65_LAMBDA         192
/* # +/-1's in polynomial c, TAU, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_TAU            49
/* BETA = TAU * ETA for ML-DSA-65. */
#define PARAMS_ML_DSA_65_BETA           \
    (PARAMS_ML_DSA_65_TAU * PARAMS_ML_DSA_65_ETA)
/* Max # 1's in the hint h, OMEGA, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_OMEGA          55
/* Bits in coefficient range of y, GAMMA1, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_GAMMA1_BITS    MLDSA_GAMMA1_BITS_19
/* Coefficient range of y, GAMMA1, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_GAMMA1         \
    ((sword32)1 << PARAMS_ML_DSA_65_GAMMA1_BITS)
/* Low-order rounding range, GAMMA2, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_GAMMA2         MLDSA_Q_LOW_32
/* Bits in high-order rounding range, GAMMA2, for ML-DSA-65. */
#define PARAMS_ML_DSA_65_GAMMA2_HI_BITS 4
/* Encoding size of w1 in bytes for ML-DSA-65.
 * K * N / 8 * 4 - 4 bits as max value is 15 in high bits. */
#define PARAMS_ML_DSA_65_W1_ENC_SZ      \
    (PARAMS_ML_DSA_65_K * MLDSA_N / 8 * PARAMS_ML_DSA_65_GAMMA2_HI_BITS)
/* Size of memory used for matrix a in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_A_SIZE         \
    (PARAMS_ML_DSA_65_K * PARAMS_ML_DSA_65_L * MLDSA_POLY_SIZE)
/* Size of memory used for vector s1 in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_S1_SIZE        \
    (PARAMS_ML_DSA_65_L * MLDSA_POLY_SIZE)
/* Encoding size of s1 in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_S1_ENC_SIZE    \
    (PARAMS_ML_DSA_65_S1_SIZE / sizeof(sword32) * PARAMS_ML_DSA_65_ETA_BITS / 8)
/* Size of memory used for vector s2 in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_S2_SIZE        \
    (PARAMS_ML_DSA_65_K * MLDSA_POLY_SIZE)
/* Encoding size of s2 in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_S2_ENC_SIZE    \
    (PARAMS_ML_DSA_65_S2_SIZE / sizeof(sword32) * PARAMS_ML_DSA_65_ETA_BITS / 8)
/* Encoding size of z in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_Z_ENC_SIZE     \
    (PARAMS_ML_DSA_65_S1_SIZE / sizeof(sword32) / 8 * \
     (PARAMS_ML_DSA_65_GAMMA1_BITS + 1))
/* Encoding size of public key in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_PK_SIZE        \
    (MLDSA_PUB_SEED_SZ + PARAMS_ML_DSA_65_K * MLDSA_N * MLDSA_U / 8)
/* Encoding size of signature in bytes for ML-DSA-65. */
#define PARAMS_ML_DSA_65_SIG_SIZE       \
    ((PARAMS_ML_DSA_65_LAMBDA / 4) +    \
     PARAMS_ML_DSA_65_L * MLDSA_N/8 * (PARAMS_ML_DSA_65_GAMMA1_BITS + 1) + \
     PARAMS_ML_DSA_65_OMEGA + PARAMS_ML_DSA_65_K)

#endif /* WOLFSSL_NO_ML_DSA_65 */

#ifndef WOLFSSL_NO_ML_DSA_87

/* Fist dimension of A, k, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_K              8
/* Second dimension of A, l, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_L              7
/* Private key range, ETA, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_ETA            MLDSA_ETA_2
/* Number of bits in private key for ML-DSA-87. */
#define PARAMS_ML_DSA_87_ETA_BITS       MLDSA_ETA_2_BITS
/* Collision strength of c-tilde, LAMBDA, in bits for ML-DSA-87. */
#define PARAMS_ML_DSA_87_LAMBDA         256
/* # +/-1's in polynomial c, TAU, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_TAU            60
/* BETA = TAU * ETA for ML-DSA-87. */
#define PARAMS_ML_DSA_87_BETA           \
    (PARAMS_ML_DSA_87_TAU * PARAMS_ML_DSA_87_ETA)
/* Max # 1's in the hint h, OMEGA, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_OMEGA          75
/* Bits in coefficient range of y, GAMMA1, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_GAMMA1_BITS    MLDSA_GAMMA1_BITS_19
/* Ccoefficient range of y, GAMMA1, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_GAMMA1         \
    ((sword32)1 << PARAMS_ML_DSA_87_GAMMA1_BITS)
/* Low-order rounding range, GAMMA2, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_GAMMA2         MLDSA_Q_LOW_32
/* Bits in high-order rounding range, GAMMA2, for ML-DSA-87. */
#define PARAMS_ML_DSA_87_GAMMA2_HI_BITS 4
/* Encoding size of w1 in bytes for ML-DSA-87.
 * K * N / 8 * 4 - 4 bits as max value is 15 in high bits. */
#define PARAMS_ML_DSA_87_W1_ENC_SZ      \
    (PARAMS_ML_DSA_87_K * MLDSA_N / 8 * PARAMS_ML_DSA_87_GAMMA2_HI_BITS)
/* Size of memory used for matrix A in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_A_SIZE         \
    (PARAMS_ML_DSA_87_K * PARAMS_ML_DSA_87_L * MLDSA_POLY_SIZE)
/* Size of memory used for vector s1 in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_S1_SIZE        \
    (PARAMS_ML_DSA_87_L * MLDSA_POLY_SIZE)
/* Encoding size of s1 in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_S1_ENC_SIZE    \
    (PARAMS_ML_DSA_87_S1_SIZE / sizeof(sword32) * PARAMS_ML_DSA_87_ETA_BITS / 8)
/* Size of memory used for vector s2 in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_S2_SIZE        \
    (PARAMS_ML_DSA_87_K * MLDSA_POLY_SIZE)
/* Encoding size of s2 in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_S2_ENC_SIZE    \
    (PARAMS_ML_DSA_87_S2_SIZE / sizeof(sword32) * PARAMS_ML_DSA_87_ETA_BITS / 8)
/* Encoding size of z in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_Z_ENC_SIZE     \
    (PARAMS_ML_DSA_87_S1_SIZE / sizeof(sword32) / 8 * \
     (PARAMS_ML_DSA_87_GAMMA1_BITS + 1))
/* Encoding size of public key in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_PK_SIZE        \
    (MLDSA_PUB_SEED_SZ + PARAMS_ML_DSA_87_K * MLDSA_N * MLDSA_U / 8)
/* Encoding size of signature in bytes for ML-DSA-87. */
#define PARAMS_ML_DSA_87_SIG_SIZE       \
    ((PARAMS_ML_DSA_87_LAMBDA / 4) +    \
     PARAMS_ML_DSA_87_L * MLDSA_N/8 * (PARAMS_ML_DSA_87_GAMMA1_BITS + 1) + \
     PARAMS_ML_DSA_87_OMEGA + PARAMS_ML_DSA_87_K)

#endif /* WOLFSSL_NO_ML_DSA_87 */


#ifndef WOLFSSL_NO_ML_DSA_87

#define MLDSA_MAX_W1_ENC_SZ         PARAMS_ML_DSA_87_W1_ENC_SZ
/* Maximum collision strength of c-tilde in bytes. */
#define MLDSA_MAX_LAMBDA            PARAMS_ML_DSA_87_LAMBDA
#define MLDSA_MAX_TAU               PARAMS_ML_DSA_87_TAU

/* Maximum count of elements of a vector with dimension K. */
#define MLDSA_MAX_K_VECTOR_COUNT     \
    (PARAMS_ML_DSA_87_K * MLDSA_N)
/* Maximum count of elements of a vector with dimension L. */
#define MLDSA_MAX_L_VECTOR_COUNT     \
    (PARAMS_ML_DSA_87_L * MLDSA_N)
/* Maximum count of elements of a matrix with dimension KxL. */
#define MLDSA_MAX_MATRIX_COUNT        \
    (PARAMS_ML_DSA_87_K * PARAMS_ML_DSA_87_L * MLDSA_N)

#elif !defined(WOLFSSL_NO_ML_DSA_65)

/* Maximum w1 encoding size in bytes. */
#define MLDSA_MAX_W1_ENC_SZ         PARAMS_ML_DSA_65_W1_ENC_SZ
/* Maximum collision strength of c-tilde in bytes. */
#define MLDSA_MAX_LAMBDA            PARAMS_ML_DSA_65_LAMBDA
#define MLDSA_MAX_TAU               PARAMS_ML_DSA_65_TAU

/* Maximum count of elements of a vector with dimension K. */
#define MLDSA_MAX_K_VECTOR_COUNT     \
    (PARAMS_ML_DSA_65_K * MLDSA_N)
/* Maximum count of elements of a vector with dimension L. */
#define MLDSA_MAX_L_VECTOR_COUNT     \
    (PARAMS_ML_DSA_65_L * MLDSA_N)
/* Maximum count of elements of a matrix with dimension KxL. */
#define MLDSA_MAX_MATRIX_COUNT        \
    (PARAMS_ML_DSA_65_K * PARAMS_ML_DSA_65_L * MLDSA_N)

#else

/* Maximum w1 encoding size in bytes. */
#define MLDSA_MAX_W1_ENC_SZ         PARAMS_ML_DSA_44_W1_ENC_SZ
/* Maximum collision strength of c-tilde in bytes. */
#define MLDSA_MAX_LAMBDA            PARAMS_ML_DSA_44_LAMBDA
#define MLDSA_MAX_TAU               PARAMS_ML_DSA_44_TAU

/* Maximum count of elements of a vector with dimension K. */
#define MLDSA_MAX_K_VECTOR_COUNT     \
    (PARAMS_ML_DSA_44_K * MLDSA_N)
/* Maximum count of elements of a vector with dimension L. */
#define MLDSA_MAX_L_VECTOR_COUNT     \
    (PARAMS_ML_DSA_44_L * MLDSA_N)
/* Maximum count of elements of a matrix with dimension KxL. */
#define MLDSA_MAX_MATRIX_COUNT        \
    (PARAMS_ML_DSA_44_K * PARAMS_ML_DSA_44_L * MLDSA_N)

#endif

/* Length of K in bytes. */
#define MLDSA_K_SZ                  32
/* Length of TR in bytes. */
#define MLDSA_TR_SZ                 64
/* Length of public key seed in bytes when expanding a. */
#define MLDSA_PUB_SEED_SZ           32
/* Length of private key seed in bytes when generating a key. */
#define MLDSA_PRIV_SEED_SZ          64

/* Length of seed when creating vector c. */
#define MLDSA_SEED_SZ               32
/* Length of seeds created when making a key. */
#define MLDSA_SEEDS_SZ              128

/* Length of MU in bytes. */
#define MLDSA_MU_SZ                 64
/* Length of random in bytes when generating a signature. */
#define MLDSA_RND_SZ                32
/* Length of private random in bytes when generating a signature. */
#define MLDSA_PRIV_RAND_SEED_SZ     64

/* 5 blocks, each block 21 * 8 bytes = 840 bytes.
 * Minimum required is 256 * 3 = 768. */
#define MLDSA_GEN_A_NBLOCKS         5
/* Number of bytes to generate with Shake128 when generating A. */
#define MLDSA_GEN_A_BYTES           \
    (MLDSA_GEN_A_NBLOCKS * WC_SHA3_128_COUNT * 8)
/* Number of bytes to a block of SHAKE-128 when generating A. */
#define MLDSA_GEN_A_BLOCK_BYTES     (WC_SHA3_128_COUNT * 8)

/* Number of bytes to a block of SHAKE-256 when generating c. */
#define MLDSA_GEN_C_BLOCK_BYTES     (WC_SHA3_256_COUNT * 8)


#ifndef WOLFSSL_MLDSA_SMALL
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
    /* A block SHAKE-128 output plus one for reading 4 bytes at a time. */
    #define MLDSA_REJ_NTT_POLY_H_SIZE    (MLDSA_GEN_A_BYTES + 1)
#else
    /* A block SHAKE-128 output. */
    #define MLDSA_REJ_NTT_POLY_H_SIZE    MLDSA_GEN_A_BYTES
#endif /* LITTLE_ENDIAN_ORDER && WOLFSSL_MLDSA_ALIGNMENT == 0 */
#else
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
    /* A block SHAKE-128 output plus one for reading 4 bytes at a time. */
    #define MLDSA_REJ_NTT_POLY_H_SIZE    (MLDSA_GEN_A_BLOCK_BYTES + 1)
#else
    /* A block SHAKE-128 output. */
    #define MLDSA_REJ_NTT_POLY_H_SIZE    MLDSA_GEN_A_BLOCK_BYTES
#endif /* LITTLE_ENDIAN_ORDER && WOLFSSL_MLDSA_ALIGNMENT == 0 */
#endif

#ifndef WOLFSSL_NO_ML_DSA_87

#define MLDSA_MAX_KEY_SIZE     WC_MLDSA_87_KEY_SIZE
#define MLDSA_MAX_SIG_SIZE     WC_MLDSA_87_SIG_SIZE
#define MLDSA_MAX_PUB_KEY_SIZE WC_MLDSA_87_PUB_KEY_SIZE
#define MLDSA_MAX_PRV_KEY_SIZE WC_MLDSA_87_PRV_KEY_SIZE
/* Buffer sizes large enough to store exported DER encoded keys */
#define MLDSA_MAX_PUB_KEY_DER_SIZE WC_MLDSA_87_PUB_KEY_DER_SIZE
#define MLDSA_MAX_PRV_KEY_DER_SIZE WC_MLDSA_87_PRV_KEY_DER_SIZE
#define MLDSA_MAX_BOTH_KEY_DER_SIZE WC_MLDSA_87_BOTH_KEY_DER_SIZE
/* PEM size with the header "-----BEGIN ML_DSA_LEVEL5 PRIVATE KEY-----" and
 * the footer "-----END ML_DSA_LEVEL5 PRIVATE KEY-----" */
#define MLDSA_MAX_BOTH_KEY_PEM_SIZE WC_MLDSA_87_BOTH_KEY_PEM_SIZE

#elif !defined(WOLFSSL_NO_ML_DSA_65)

#define MLDSA_MAX_KEY_SIZE     WC_MLDSA_65_KEY_SIZE
#define MLDSA_MAX_SIG_SIZE     WC_MLDSA_65_SIG_SIZE
#define MLDSA_MAX_PUB_KEY_SIZE WC_MLDSA_65_PUB_KEY_SIZE
#define MLDSA_MAX_PRV_KEY_SIZE WC_MLDSA_65_PRV_KEY_SIZE
/* Buffer sizes large enough to store exported DER encoded keys */
#define MLDSA_MAX_PUB_KEY_DER_SIZE WC_MLDSA_65_PUB_KEY_DER_SIZE
#define MLDSA_MAX_PRV_KEY_DER_SIZE WC_MLDSA_65_PRV_KEY_DER_SIZE
#define MLDSA_MAX_BOTH_KEY_DER_SIZE WC_MLDSA_65_BOTH_KEY_DER_SIZE
/* PEM size with the header "-----BEGIN PRIVATE KEY-----" and
 * the footer "-----END PRIVATE KEY-----" */
#define MLDSA_MAX_BOTH_KEY_PEM_SIZE WC_MLDSA_65_BOTH_KEY_PEM_SIZE

#elif !defined(WOLFSSL_NO_ML_DSA_44)

#define MLDSA_MAX_KEY_SIZE     WC_MLDSA_44_KEY_SIZE
#define MLDSA_MAX_SIG_SIZE     WC_MLDSA_44_SIG_SIZE
#define MLDSA_MAX_PUB_KEY_SIZE WC_MLDSA_44_PUB_KEY_SIZE
#define MLDSA_MAX_PRV_KEY_SIZE WC_MLDSA_44_PRV_KEY_SIZE
/* Buffer sizes large enough to store exported DER encoded keys */
#define MLDSA_MAX_PUB_KEY_DER_SIZE WC_MLDSA_44_PUB_KEY_DER_SIZE
#define MLDSA_MAX_PRV_KEY_DER_SIZE WC_MLDSA_44_PRV_KEY_DER_SIZE
#define MLDSA_MAX_BOTH_KEY_DER_SIZE WC_MLDSA_44_BOTH_KEY_DER_SIZE
/* PEM size with the header "-----BEGIN PRIVATE KEY-----" and
 * the footer "-----END PRIVATE KEY-----" */
#define MLDSA_MAX_BOTH_KEY_PEM_SIZE WC_MLDSA_44_BOTH_KEY_PEM_SIZE

#else

#error ML-DSA: All levels disabled.

#endif


#ifdef WOLF_PRIVATE_KEY_ID
#define MLDSA_MAX_ID_LEN    32
#define MLDSA_MAX_LABEL_LEN 32
#endif

/* Structs */

typedef struct wc_MlDsaParams {
    byte level;
    byte k;
    byte l;
    byte eta;
    byte eta_bits;
    byte tau;
    byte beta;
    byte omega;
    word16 lambda;
    byte gamma1_bits;
    sword32 gamma2;
    word32 w1EncSz;
    word16 aSz;
    word16 s1Sz;
    word16 s1EncSz;
    word16 s2Sz;
    word16 s2EncSz;
    word16 zEncSz;
    word16 pkSz;
    word16 sigSz;
} wc_MlDsaParams;

#ifndef WOLFSSL_NO_DILITHIUM_LEGACY_NAMES
typedef struct wc_MlDsaParams MlDsaParams;
#endif

/* Small memory verify keeps c sparse unless NTT(t1) is cached or A is
 * precomputed: without the SHAKE128 sampling of A, rebuilding NTT(c) for every
 * row is a large share of the verify time. */
#if defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM) && \
    !defined(WC_MLDSA_CACHE_PUB_VECTORS) && \
    !defined(WOLFSSL_MLDSA_VERIFY_PRECOMP_A)
    #define MLDSA_VERIFY_SPARSE_C
#endif
/* POLY64 applies to the small memory verify but not the smallest. */
#if defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM) && \
    defined(WOLFSSL_MLDSA_SMALL_MEM_POLY64) && \
    !defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM)
    #define MLDSA_VERIFY_POLY64
#endif
/* Small memory verify samples A straight into w unless it sums in 64 bits. */
#if defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM) && !defined(MLDSA_VERIFY_POLY64)
    #define MLDSA_VERIFY_FUSED_A
#endif
/* With neither A nor a sparse c to expand, w1 is encoded into the block. */
#if defined(MLDSA_VERIFY_FUSED_A) && !defined(MLDSA_VERIFY_SPARSE_C) && \
    !defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM)
    #define MLDSA_VERIFY_W1_IN_BLOCK
#endif
#if defined(MLDSA_VERIFY_W1_IN_BLOCK) && !defined(WOLFSSL_NO_ML_DSA_44)
    /* A row of ML-DSA-44 w1 is larger than a SHAKE-128 block. */
    #define MLDSA_VERIFY_BLOCK_SZ   (MLDSA_N * MLDSA_Q_HI_88_ENC_BITS / 8)
#elif defined(MLDSA_VERIFY_FUSED_A)
    #define MLDSA_VERIFY_BLOCK_SZ   MLDSA_GEN_A_BLOCK_BYTES
#else
    #define MLDSA_VERIFY_BLOCK_SZ   MLDSA_REJ_NTT_POLY_H_SIZE
#endif

#ifdef WC_MLDSA_NONBLOCK
/* Resumable state for a non-blocking ML-DSA operation. Attach one to a key with
 * wc_MlDsaKey_set_nonblock(); the operation then runs one chunk per call,
 * returning MP_WOULDBLOCK at each yield point until it returns a final result.
 * Only the small-memory build (WOLFSSL_MLDSA_*_SMALL_MEM) is supported.
 *
 * Re-invoke the same function with the same arguments until it stops returning
 * MP_WOULDBLOCK. The context records which operation owns it and what that
 * operation was started with: calling a different operation, or the same one
 * with other arguments, releases what was in flight and starts over. So does
 * importing or decoding a key into the key. A resumed operation whose message
 * or signature buffer was rewritten in place since it started returns
 * BAD_STATE_E, as does wc_MlDsaKey_SetParams() while an operation is in
 * flight. A key generation from an RNG has no arguments to tell it from the
 * one in flight, so it resumes that one: re-attach the context to start
 * another.
 *
 * With the software async device (WOLFSSL_ASYNC_CRYPT_SW) and a key opened on
 * it, the operation instead returns WC_PENDING_E once and the poll runs it to
 * completion: finish it with wc_AsyncWait(..., WC_ASYNC_FLAG_NONE) and do not
 * call it again, as for X25519. */
typedef struct wc_MlDsaNonBlock {
    void*  work;    /* working allocation kept alive across yields */
    const void* in; /* message the operation was started with */
    const void* out; /* signature buffer the operation was started with */
    word32 workSz;  /* size of work, for release on abandon or free */
    word32 inLen;   /* length of the message at in */
    int    state;   /* operation phase cursor */
    word16 kappa;   /* sign: rejection nonce carried across attempts */
    word16 row;     /* per-row loop cursor (keygen/verify/sign matrix row) */
    byte   hintPos; /* verify: running hint offset across the row loop */
    byte   op;      /* operation that owns the context, 0 when idle */
    byte   fromRng; /* its randomness was drawn here, not passed in */
    /* What the operation is bound to. keygen: seed. sign: rnd||mu.
     * verify: digest of the signature||mu. */
    byte   seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
    wc_Shake* shake; /* verify: w1 hash in work that is set up, or NULL */
} wc_MlDsaNonBlock;
#endif /* WC_MLDSA_NONBLOCK */

/* WC_MLDSA_CACHE_TR: cache tr = H(pk) in the key, so verification does not
 * hash the public key, 1312 to 2592 bytes, every time. Ignored with
 * WOLFSSL_MLDSA_ASSIGN_KEY, where the public key is caller memory that may
 * change under the key. */
#if defined(WC_MLDSA_CACHE_TR) && defined(WOLFSSL_MLDSA_ASSIGN_KEY)
    #undef WC_MLDSA_CACHE_TR
#endif

struct wc_MlDsaKey {
    /* Set when this object holds the public key bytes in p. A key generated
     * on a crypto-callback device has none here and leaves it clear. */
    byte pubKeySet;
    byte prvKeySet;
    byte level; /* 2,3 or 5 */
#ifdef WOLF_PRIVATE_KEY_ID
    /* Set by InitId/InitLabel: the level is a placeholder until the device
     * says which key it holds. Cleared by wc_MlDsaKey_SetParams(). */
    byte devLevelOpen;
#endif
#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS)
    word32 kSz; /* allocated size of secret key buffer */
#endif

    void* heap; /* heap hint */

#ifdef WOLF_CRYPTO_CB
    void* devCtx;
    int   devId;
#endif
#ifdef WOLF_PRIVATE_KEY_ID
    byte id[MLDSA_MAX_ID_LEN];
    int  idLen;
    char label[MLDSA_MAX_LABEL_LEN];
    int  labelLen;
#endif

#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS)
    byte* p;    /* heap-allocated, right-sized public key */
    byte* k;    /* heap-allocated, right-sized secret key */
#elif !defined(WOLFSSL_MLDSA_ASSIGN_KEY)
#ifdef USE_INTEL_SPEEDUP
    byte p[MLDSA_MAX_PUB_KEY_SIZE+8];
#if !defined(WOLFSSL_MLDSA_VERIFY_ONLY)
    byte k[MLDSA_MAX_KEY_SIZE+8];
#endif
#else
    byte p[MLDSA_MAX_PUB_KEY_SIZE];
#if !defined(WOLFSSL_MLDSA_VERIFY_ONLY)
    byte k[MLDSA_MAX_KEY_SIZE];
#endif
#endif
#else
    const byte* p;
    const byte* k;
#endif

    const wc_MlDsaParams* params;
    wc_Shake shake;
#ifdef WC_MLDSA_CACHE_TR
    /* tr = H(pk): kept from key generation or the first verification so
     * later verifications need not hash the public key again. */
    byte tr[MLDSA_TR_SZ];
    byte trSet;
#endif
#ifdef WC_MLDSA_NONBLOCK
    wc_MlDsaNonBlock* nb;  /* non-NULL selects resumable operation */
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_ASYNC_DEV asyncDev;
#endif
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
    /* Caller-supplied matrix A, expanded off-target and typically flash
     * resident.  NULL means expand it here as usual.  Read only, never freed:
     * it must outlive the key.  aPreLen and aPreRho record what it was bound
     * to, so a later SetParams or key import cannot leave a stale matrix in
     * use - see mldsa_precomp_a(). */
    const sword32* aPre;
    word32 aPreLen;
    byte aPreRho[MLDSA_PUB_SEED_SZ];
#endif
#ifndef WC_MLDSA_FIXED_ARRAY
#ifdef WC_MLDSA_CACHE_MATRIX_A
    sword32* a;
    byte aSet;
    byte aRho[MLDSA_PUB_SEED_SZ]; /* public seed of cached matrix a */
#endif
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
    sword32* s1;
    sword32* s2;
    sword32* t0;
    byte privVecsSet;
#endif
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
    sword32* t1;
    byte pubVecSet;
#endif
#else
#ifdef WC_MLDSA_CACHE_MATRIX_A
    sword32 a[MLDSA_MAX_MATRIX_COUNT];
    byte aSet;
    byte aRho[MLDSA_PUB_SEED_SZ]; /* public seed of cached matrix a */
#endif
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
    sword32 s1[MLDSA_MAX_L_VECTOR_COUNT];
    sword32 s2[MLDSA_MAX_K_VECTOR_COUNT];
    sword32 t0[MLDSA_MAX_K_VECTOR_COUNT];
    byte privVecsSet;
#endif
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
    sword32 t1[MLDSA_MAX_K_VECTOR_COUNT];
    byte pubVecSet;
#endif
#endif
#if defined(WOLFSSL_MLDSA_VERIFY_NO_MALLOC) && \
    defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)
#ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
    sword32 z[MLDSA_N];                  /* one z poly, streamed per use */
#else
    sword32 z[MLDSA_MAX_L_VECTOR_COUNT];
#endif
#ifdef MLDSA_VERIFY_SPARSE_C
    byte cSparse[2 * MLDSA_MAX_TAU];     /* positions then signs of c */
#else
    sword32 c[MLDSA_N];
#endif
    sword32 w[MLDSA_N];
#if !defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) && \
    !defined(MLDSA_VERIFY_W1_IN_BLOCK)
    /* NTT(c) and a row of w1, or a polynomial of A when summing in 64 bits.
     * Not named t1 as WC_MLDSA_CACHE_PUB_VECTORS has a member of that name. */
    sword32 vt1[MLDSA_N];
#endif
#ifdef MLDSA_VERIFY_POLY64
    sword64 t64[MLDSA_N];
#endif
    wc_Shake w1Shake;                    /* hashes mu and w1 a poly at a time */
    byte h[MLDSA_VERIFY_BLOCK_SZ];
#endif /* WOLFSSL_MLDSA_VERIFY_NO_MALLOC &&
        * WOLFSSL_MLDSA_VERIFY_SMALL_MEM */
};

#ifndef WC_MLDSAKEY_TYPE_DEFINED
    typedef struct wc_MlDsaKey wc_MlDsaKey;
    #define WC_MLDSAKEY_TYPE_DEFINED
#endif
#ifndef WOLFSSL_NO_DILITHIUM_LEGACY_NAMES
#ifndef WC_DILITHIUMKEY_TYPE_DEFINED
    typedef struct wc_MlDsaKey dilithium_key;
    #define WC_DILITHIUMKEY_TYPE_DEFINED
#endif
#ifndef WC_MLDSAKEY_LEGACY_TYPE_DEFINED
    typedef struct wc_MlDsaKey MlDsaKey;
    #define WC_MLDSAKEY_LEGACY_TYPE_DEFINED
#endif
#endif

/* Functions */

#ifndef WOLFSSL_MLDSA_VERIFY_ONLY
WOLFSSL_API
int wc_MlDsaKey_MakeKey(wc_MlDsaKey* key, WC_RNG* rng);
WOLFSSL_API
int wc_MlDsaKey_MakeKeyFromSeed(wc_MlDsaKey* key, const byte* seed);
#ifdef WC_MLDSA_HAVE_MAKE_PUBLIC_KEY
WOLFSSL_API
int wc_MlDsaKey_MakePublicKey(wc_MlDsaKey* key);
#endif

/* Legacy sign API without context parameter (pre-FIPS 204).
 * Only available when WOLFSSL_MLDSA_NO_CTX is defined.
 * New code should use wc_MlDsaKey_SignCtx() with ctx=NULL/ctxLen=0
 * for FIPS 204 compliant signing with an empty context. */
#ifdef WOLFSSL_MLDSA_NO_CTX
WOLFSSL_API
int wc_MlDsaKey_Sign(wc_MlDsaKey* key, byte* sig, word32* sigLen,
    const byte* msg, word32 msgLen, WC_RNG* rng);
#endif /* WOLFSSL_MLDSA_NO_CTX */
WOLFSSL_API
int wc_MlDsaKey_SignCtx(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    byte* sig, word32* sigLen, const byte* msg, word32 msgLen, WC_RNG* rng);
WOLFSSL_API
int wc_MlDsaKey_SignCtxHash(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    byte* sig, word32* sigLen, const byte* hash, word32 hashLen,
    int hashAlg, WC_RNG* rng);
/* Legacy seed-based sign API without context parameter (pre-FIPS 204).
 * Only available when WOLFSSL_MLDSA_NO_CTX is defined.
 * New code should use wc_MlDsaKey_SignCtxWithSeed() instead. */
#ifdef WOLFSSL_MLDSA_NO_CTX
WOLFSSL_API
int wc_MlDsaKey_SignWithSeed(wc_MlDsaKey* key, byte* sig, word32* sigLen,
    const byte* msg, word32 msgLen, const byte* seed);
#endif /* WOLFSSL_MLDSA_NO_CTX */
WOLFSSL_API
int wc_MlDsaKey_SignCtxWithSeed(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    byte* sig, word32* sigLen, const byte* msg, word32 msgLen,
    const byte* seed);
WOLFSSL_API
int wc_MlDsaKey_SignCtxHashWithSeed(wc_MlDsaKey* key, const byte* ctx,
    byte ctxLen, byte* sig, word32* sigLen, const byte* hash,
    word32 hashLen, int hashAlg, const byte* seed);
WOLFSSL_API
int wc_MlDsaKey_SignMuWithSeed(wc_MlDsaKey* key, byte* sig, word32* sigLen,
    const byte* mu, word32 muLen, const byte* seed);
#endif /* !WOLFSSL_MLDSA_VERIFY_ONLY */
/* Legacy verify API without context parameter (pre-FIPS 204).
 * Only available when WOLFSSL_MLDSA_NO_CTX is defined.
 * New code should use wc_MlDsaKey_VerifyCtx() with ctx=NULL/ctxLen=0
 * for FIPS 204 compliant verification with an empty context. */
#ifdef WOLFSSL_MLDSA_NO_CTX
WOLFSSL_API
int wc_MlDsaKey_Verify(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* msg, word32 msgLen, int* res);
#endif /* WOLFSSL_MLDSA_NO_CTX */
WOLFSSL_API
int wc_MlDsaKey_VerifyCtx(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* ctx, byte ctxLen, const byte* msg, word32 msgLen, int* res);
WOLFSSL_API
int wc_MlDsaKey_VerifyCtxHash(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* ctx, byte ctxLen, const byte* hash, word32 hashLen,
    int hashAlg, int* res);
WOLFSSL_API
int wc_MlDsaKey_VerifyMu(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* mu, word32 muLen, int* res);
WOLFSSL_API
int wc_MlDsaKey_GenMu(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    const byte* msg, word32 msgLen, byte* mu, word32 muLen);

#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
/* Supply a matrix A expanded off-target for this key's rho, so verify can skip
 * the SHAKE128 rejection sampling that otherwise dominates it.  a holds
 * k * l * MLDSA_N sword32 in row-major (r, s) order, exactly as ExpandA
 * produces them, and must remain valid for the life of the key.
 *
 * SECURITY: A is derived from the public key and must be protected exactly as
 * the public key is - an attacker able to substitute it can influence
 * verification.  rho is checked against the imported key to catch a mismatched
 * or stale matrix, so import the public key first.
 *
 * Returns 0, BAD_FUNC_ARG on NULL or a bad length, PUBLIC_KEY_E when no
 * public key is imported yet or rho does not match the imported key. */
WOLFSSL_API
int wc_MlDsaKey_SetPrecompA(wc_MlDsaKey* key, const sword32* a, word32 aLen,
    const byte* rho, word32 rhoLen);
#endif

#ifndef WC_NO_CONSTRUCTORS
WOLFSSL_API
wc_MlDsaKey* wc_MlDsaKey_New(void* heap, int devId);
WOLFSSL_API
int wc_MlDsaKey_Delete(wc_MlDsaKey* key, wc_MlDsaKey** key_p);
#endif /* !WC_NO_CONSTRUCTORS */

WOLFSSL_API
int wc_MlDsaKey_Init(wc_MlDsaKey* key, void* heap, int devId);

#ifdef WC_MLDSA_NONBLOCK
WOLFSSL_API
int wc_MlDsaKey_set_nonblock(wc_MlDsaKey* key, wc_MlDsaNonBlock* nb);
#endif

#ifdef WOLF_PRIVATE_KEY_ID
WOLFSSL_API
int wc_MlDsaKey_InitId(wc_MlDsaKey* key, const unsigned char* id, int len,
    void* heap, int devId);
WOLFSSL_API
int wc_MlDsaKey_InitLabel(wc_MlDsaKey* key, const char* label, void* heap,
    int devId);
#endif

WOLFSSL_API
int wc_MlDsaKey_SetParams(wc_MlDsaKey* key, byte level);
WOLFSSL_API
int wc_MlDsaKey_GetParams(wc_MlDsaKey* key, byte* level);
WOLFSSL_API
void wc_MlDsaKey_Free(wc_MlDsaKey* key);

#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
WOLFSSL_API
int wc_MlDsaKey_Size(wc_MlDsaKey* key);
#endif
#if defined(WOLFSSL_MLDSA_PRIVATE_KEY) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY)
WOLFSSL_API
int wc_MlDsaKey_PrivSize(wc_MlDsaKey* key);
#endif
#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
WOLFSSL_API
int wc_MlDsaKey_PubSize(wc_MlDsaKey* key);
#endif
#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
WOLFSSL_API
int wc_MlDsaKey_SigSize(wc_MlDsaKey* key);
#endif

#ifdef WOLFSSL_MLDSA_CHECK_KEY
WOLFSSL_API
int wc_MlDsaKey_CheckKey(wc_MlDsaKey* key);
#endif

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
WOLFSSL_API
int wc_MlDsaKey_ImportPubRaw(wc_MlDsaKey* key, const byte* in, word32 inLen);
#endif
#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
WOLFSSL_API
int wc_MlDsaKey_ImportPrivRaw(wc_MlDsaKey* key, const byte* priv, word32 privSz);
WOLFSSL_API
int wc_MlDsaKey_ImportKey(wc_MlDsaKey* key, const byte* priv, word32 privSz,
    const byte* pub, word32 pubSz);
#endif

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
WOLFSSL_API
int wc_MlDsaKey_ExportPubRaw(wc_MlDsaKey* key, byte* out, word32* outLen);
#endif
#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
WOLFSSL_API
int wc_MlDsaKey_ExportPrivRaw(wc_MlDsaKey* key, byte* out, word32* outLen);
#endif
#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
WOLFSSL_API
int wc_MlDsaKey_ExportKey(wc_MlDsaKey* key, byte* priv, word32 *privSz,
    byte* pub, word32 *pubSz);
#endif

WOLFSSL_LOCAL int mldsa_get_oid_sum(wc_MlDsaKey* key, int* keyFormat);

#ifndef WOLFSSL_MLDSA_NO_ASN1
#if defined(WOLFSSL_MLDSA_PRIVATE_KEY)
WOLFSSL_API int wc_MlDsaKey_PrivateKeyDecode(wc_MlDsaKey* key, const byte* input,
    word32 inSz, word32* inOutIdx);
#endif
#endif /* WOLFSSL_MLDSA_NO_ASN1 */
#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
WOLFSSL_API int wc_MlDsaKey_PublicKeyDecode(wc_MlDsaKey* key, const byte* input,
    word32 inSz, word32* inOutIdx);
#endif

#ifndef WOLFSSL_MLDSA_NO_ASN1
#if defined(WOLFSSL_MLDSA_PUBLIC_KEY) && defined(WC_ENABLE_ASYM_KEY_EXPORT)
WOLFSSL_API int wc_MlDsaKey_PublicKeyToDer(wc_MlDsaKey* key, byte* output,
    word32 inLen, int withAlg);
#endif
#if defined(WOLFSSL_MLDSA_PRIVATE_KEY) && defined(WOLFSSL_MLDSA_PUBLIC_KEY)
WOLFSSL_API int wc_MlDsaKey_KeyToDer(wc_MlDsaKey* key, byte* output,
    word32 inLen);
#endif
#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
WOLFSSL_API int wc_MlDsaKey_PrivateKeyToDer(wc_MlDsaKey* key, byte* output,
    word32 inLen);
#endif
#endif /* WOLFSSL_MLDSA_NO_ASN1 */

#ifdef USE_INTEL_SPEEDUP
/* AVX512 assembly for ML-DSA is built (and dispatched at runtime on capable
 * CPUs) whenever the Intel speedups are enabled and AVX512 is not opted out.
 * Matches the HAVE_INTEL_AVX512 guard around the generated assembly. */
#if !defined(NO_AVX512_SUPPORT) && !defined(WC_MLDSA_NO_AVX2)
    #define WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    /* AVX512VBMI (vpermb) functions are built (matching the auto-enabled
     * HAVE_INTEL_AVX512_VBMI guard around the generated assembly) and
     * dispatched at runtime when CPUID reports VBMI. Opt out with
     * NO_AVX512_VBMI_SUPPORT if the toolchain's assembler cannot emit VBMI.
     * Nested here because the VBMI routines are AVX512 code: opting out of
     * AVX512 must drop them too. */
    #ifndef NO_AVX512_VBMI_SUPPORT
        #define WOLFSSL_MLDSA_HAVE_INTEL_AVX512_VBMI
    #endif
#endif

WOLFSSL_LOCAL void wc_mldsa_poly_red_avx2(sword32* a);

WOLFSSL_LOCAL void wc_mldsa_ntt_avx2(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_ntt_small_avx2(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_ntt_small_full_avx2(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_ntt_full_avx2(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_invntt_avx2(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_invntt_full_avx2(sword32* r);

WOLFSSL_LOCAL void wc_mldsa_mul_avx2(sword32* r, const sword32* a,
    const sword32* b);
/* 16-bit NTT modulo 769 for c*s1 and c*s2 when signing. */
WOLFSSL_LOCAL void wc_mldsa_ntt16_avx2(sword16* r, const sword32* a);
WOLFSSL_LOCAL void wc_mldsa_mul_invntt16_avx2(sword32* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void wc_mldsa_mul_vec_4_avx2(sword32* r, const sword32* a,
    const sword32* b);
WOLFSSL_LOCAL void wc_mldsa_mul_vec_5_avx2(sword32* r, const sword32* a,
    const sword32* b);
WOLFSSL_LOCAL void wc_mldsa_mul_vec_7_avx2(sword32* r, const sword32* a,
    const sword32* b);

WOLFSSL_LOCAL void wc_mldsa_redistribute_21_rand_avx2(word64* s, byte* r0,
    byte* r1, byte* r2, byte* r3);
/* First pass over a freshly squeezed buffer. Requires len = MLDSA_N and
 * rLen = GEN_MATRIX_SIZE: the AVX2 wide path assumes that much input and
 * reads past a shorter buffer. Returns the count sampled, which may be
 * short of len - the caller squeezes another block and calls
 * wc_mldsa_rej_uniform_avx2() below to top up. */
WOLFSSL_LOCAL int wc_mldsa_rej_uniform_n_avx2(sword32* a, word32 len,
    const byte* r, word32 rLen);
/* Refill pass, called with rLen = SHA3_128_BYTES (one block) and len set
 * to the coefficients still needed. Honours rLen exactly. */
WOLFSSL_LOCAL int wc_mldsa_rej_uniform_avx2(sword32* a, word32 len,
    const byte* r, word32 rLen);

WOLFSSL_LOCAL void wc_mldsa_redistribute_17_rand_avx2(word64* s, byte* r0,
    byte* r1, byte* r2, byte* r3);
WOLFSSL_LOCAL void wc_mldsa_extract_coeffs_eta2_avx2(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);
WOLFSSL_LOCAL void wc_mldsa_extract_coeffs_eta4_avx2(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);

WOLFSSL_LOCAL void wc_mldsa_vec_encode_eta_2_avx2(const sword32* s, byte d,
    byte* p);
WOLFSSL_LOCAL void wc_mldsa_vec_encode_eta_4_avx2(const sword32* s, byte d,
    byte* p);
WOLFSSL_LOCAL void wc_mldsa_decode_eta_2_avx2(const byte* p, sword32* s);
WOLFSSL_LOCAL void wc_mldsa_decode_eta_4_avx2(const byte* p, sword32* s);

WOLFSSL_LOCAL void wc_mldsa_encode_w1_88_avx2(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void wc_mldsa_encode_w1_32_avx2(const sword32* w1, byte* w1e);

WOLFSSL_LOCAL void wc_mldsa_vec_encode_t0_t1_avx2(const sword32* t, byte d,
    byte* t0, byte* t1);
WOLFSSL_LOCAL void wc_mldsa_decode_t0_avx2(const byte* t0, sword32* t);
WOLFSSL_LOCAL void wc_mldsa_decode_t1_avx2(const byte* t1, sword32* t);

WOLFSSL_LOCAL void wc_mldsa_decode_gamma1_17_avx2(const byte* s, sword32* z);
WOLFSSL_LOCAL void wc_mldsa_decode_gamma1_19_avx2(const byte* s, sword32* z);
WOLFSSL_LOCAL void wc_mldsa_encode_gamma1_17_avx2(const sword32* z, byte* s);
WOLFSSL_LOCAL void wc_mldsa_encode_gamma1_19_avx2(const sword32* z, byte* s);

WOLFSSL_LOCAL void wc_mldsa_decompose_q88_avx2(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void wc_mldsa_decompose_q32_avx2(const sword32* r, byte k,
    sword32* r0, sword32* r1);

WOLFSSL_LOCAL void wc_mldsa_use_hint_88_avx2(sword32* w1, const byte* h);
WOLFSSL_LOCAL void wc_mldsa_use_hint_32_avx2(sword32* w1, byte k,
    const byte* h);

WOLFSSL_LOCAL int wc_mldsa_vec_check_low_avx2(const sword32* a, byte l,
    sword32 hi);

WOLFSSL_LOCAL void wc_mldsa_poly_add_avx2(sword32* r, const sword32* a);
WOLFSSL_LOCAL void wc_mldsa_poly_sub_avx2(sword32* r, const sword32* a);
WOLFSSL_LOCAL void wc_mldsa_poly_make_pos_avx2(sword32* a);

#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
/* The AVX512 transforms do two polynomials per call and order the
 * coefficients exactly as the AVX2 transforms do, so the two are
 * interchangeable and an odd polynomial can be left to the AVX2 code. */
WOLFSSL_LOCAL int wc_mldsa_make_hint_88_avx512(const sword32* s,
    const sword32* w1, unsigned int omega, byte* h, byte* idx);
WOLFSSL_LOCAL int wc_mldsa_make_hint_32_avx512(const sword32* s,
    const sword32* w1, unsigned int omega, byte* h, byte* idx);
WOLFSSL_LOCAL void wc_mldsa_use_hint_88_avx512(sword32* w1, const byte* h);
WOLFSSL_LOCAL void wc_mldsa_use_hint_32_avx512(sword32* w1, byte k,
    const byte* h);

/* As the AVX2 pair above, but one implementation serves both call
 * shapes and honours rLen in either. */
WOLFSSL_LOCAL int wc_mldsa_rej_uniform_n_avx512(sword32* a, word32 len,
    const byte* r, word32 rLen);
WOLFSSL_LOCAL int wc_mldsa_rej_uniform_avx512(sword32* a, word32 len,
    const byte* r, word32 rLen);

WOLFSSL_LOCAL void wc_mldsa_redistribute_21_rand_x8_avx512(const word64* s,
    byte* out, word32 stride);
WOLFSSL_LOCAL void wc_mldsa_redistribute_17_rand_x8_avx512(const word64* s,
    byte* out, word32 stride);
WOLFSSL_LOCAL void wc_mldsa_extract_coeffs_eta2_avx512(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);
WOLFSSL_LOCAL void wc_mldsa_extract_coeffs_eta4_avx512(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);

/* x2 codecs: one call encodes/decodes two polynomials, each 256-bit half of
 * every vector holding one of them. Output is identical to the AVX2 routines
 * run on each polynomial, so the two forms are interchangeable. */
WOLFSSL_LOCAL void wc_mldsa_decode_gamma1_17_x2_avx512(const byte* sA,
    const byte* sB, sword32* zA, sword32* zB);
WOLFSSL_LOCAL void wc_mldsa_decode_gamma1_19_x2_avx512(const byte* sA,
    const byte* sB, sword32* zA, sword32* zB);
WOLFSSL_LOCAL void wc_mldsa_decode_t0_x2_avx512(const byte* t0A,
    const byte* t0B, sword32* tA, sword32* tB);
WOLFSSL_LOCAL void wc_mldsa_decode_t1_x2_avx512(const byte* t1A,
    const byte* t1B, sword32* tA, sword32* tB);
WOLFSSL_LOCAL void wc_mldsa_decode_eta_2_x2_avx512(const byte* pA,
    const byte* pB, sword32* sA, sword32* sB);
WOLFSSL_LOCAL void wc_mldsa_decode_eta_4_x2_avx512(const byte* pA,
    const byte* pB, sword32* sA, sword32* sB);
WOLFSSL_LOCAL void wc_mldsa_encode_w1_88_x2_avx512(const sword32* w1A,
    const sword32* w1B, byte* w1eA, byte* w1eB);
WOLFSSL_LOCAL void wc_mldsa_encode_eta_2_x2_avx512(const sword32* sA,
    const sword32* sB, byte* pA, byte* pB);
WOLFSSL_LOCAL void wc_mldsa_encode_t0_t1_x2_avx512(const sword32* tA,
    const sword32* tB, byte* t0A, byte* t0B, byte* t1A, byte* t1B);

/* Sixteen gamma1 values are a whole number of dwords, so these encoders pack
 * one polynomial per call rather than pairing them up. */
WOLFSSL_LOCAL void wc_mldsa_encode_eta_4_avx512(const sword32* s, byte* p);
WOLFSSL_LOCAL void wc_mldsa_encode_w1_32_avx512(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void wc_mldsa_encode_gamma1_17_avx512(const sword32* z, byte* s);
WOLFSSL_LOCAL void wc_mldsa_encode_gamma1_19_avx512(const sword32* z, byte* s);

WOLFSSL_LOCAL void wc_mldsa_ntt_1p_avx512(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_ntt_small_1p_avx512(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_ntt_small_full_1p_avx512(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_ntt_full_1p_avx512(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_invntt_1p_avx512(sword32* r);
WOLFSSL_LOCAL void wc_mldsa_invntt_full_1p_avx512(sword32* r);

WOLFSSL_LOCAL void wc_mldsa_poly_red_avx512(sword32* a);

WOLFSSL_LOCAL void wc_mldsa_mul_avx512(sword32* r, const sword32* a,
    const sword32* b);
WOLFSSL_LOCAL void wc_mldsa_mul_vec_4_avx512(sword32* r, const sword32* a,
    const sword32* b);
WOLFSSL_LOCAL void wc_mldsa_mul_vec_5_avx512(sword32* r, const sword32* a,
    const sword32* b);
WOLFSSL_LOCAL void wc_mldsa_mul_vec_7_avx512(sword32* r, const sword32* a,
    const sword32* b);
/* 16-bit NTT modulo 769 for c*s1 and c*s2 when signing. The x2 forms do two
 * polynomials for the cost of one. */
WOLFSSL_LOCAL void wc_mldsa_ntt16_avx512(sword16* r, const sword32* a);
WOLFSSL_LOCAL void wc_mldsa_ntt16_x2_avx512(sword16* rA, const sword32* aA,
    sword16* rB, const sword32* aB);
WOLFSSL_LOCAL void wc_mldsa_mul_invntt16_avx512(sword32* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void wc_mldsa_mul_invntt16_x2_avx512(sword32* rA, sword32* rB,
    const sword16* a, const sword16* bA, const sword16* bB);

WOLFSSL_LOCAL void wc_mldsa_decompose_q88_avx512(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void wc_mldsa_decompose_q32_avx512(const sword32* r, byte k,
    sword32* r0, sword32* r1);

WOLFSSL_LOCAL int wc_mldsa_vec_check_low_avx512(const sword32* a, byte l,
    sword32 hi);

WOLFSSL_LOCAL void wc_mldsa_poly_add_avx512(sword32* r, const sword32* a);
WOLFSSL_LOCAL void wc_mldsa_poly_sub_avx512(sword32* r, const sword32* a);
WOLFSSL_LOCAL void wc_mldsa_poly_make_pos_avx512(sword32* a);
#endif /* WOLFSSL_MLDSA_HAVE_INTEL_AVX512 */

#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512_VBMI
/* vpermb gathers the encoded bytes across the whole register, so these encode
 * one polynomial per call rather than pairing two as the AVX512 forms do.
 * Output is identical to the AVX2 and AVX512 routines. */
WOLFSSL_LOCAL void wc_mldsa_encode_w1_88_avx512_vbmi(const sword32* w1,
    byte* w1e);
WOLFSSL_LOCAL void wc_mldsa_encode_t0_t1_avx512_vbmi(const sword32* t,
    byte* t0, byte* t1);
#endif /* WOLFSSL_MLDSA_HAVE_INTEL_AVX512_VBMI */
#endif

/* RISC-V 64-bit. The transforms work in place and leave coefficients in
 * natural order; results are bit-identical to the C code. Scalar (RV64GC)
 * without WOLFSSL_RISCV_VECTOR, vector (RVV 1.0, any VLEN >= 128) with it.
 * The transforms and multiplies are in both. */
#if defined(WOLFSSL_RISCV_ASM)
WOLFSSL_LOCAL void mldsa_riscv64_ntt(sword32* r);
WOLFSSL_LOCAL void mldsa_riscv64_invntt(sword32* r);
WOLFSSL_LOCAL void mldsa_riscv64_mul(sword32* r, sword32* a, sword32* b);
/* One row of the matrix-vector product: r = sum of m[j] * v[j], j < l. */
WOLFSSL_LOCAL void mldsa_riscv64_mul_vec(sword32* r, const sword32* m,
    const sword32* v, unsigned int l);
/* 23-bit uniform rejection sampling: at most len values from rLen bytes;
 * returns how many. p[0..len-1] may be written past the values returned. */
WOLFSSL_LOCAL unsigned int mldsa_riscv64_rej_uniform(sword32* p,
    unsigned int len, const byte* r, unsigned int rLen);
#endif
/* RISC-V 64-bit vector only. */
#if defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_RISCV_VECTOR)
/* The rest have the semantics of the AArch32 NEON functions of the same
 * name below. */
WOLFSSL_LOCAL void mldsa_riscv64_decompose_q88(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void mldsa_riscv64_decompose_q32(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void mldsa_riscv64_use_hint_q88(sword32* w1);
WOLFSSL_LOCAL void mldsa_riscv64_use_hint_q32(sword32* w1);
WOLFSSL_LOCAL void mldsa_riscv64_poly_add(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_riscv64_poly_sub(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_riscv64_poly_make_pos(sword32* a);
WOLFSSL_LOCAL void mldsa_riscv64_poly_red(sword32* a);
WOLFSSL_LOCAL int mldsa_riscv64_vec_check_low(const sword32* a, byte l,
    sword32 hi);
WOLFSSL_LOCAL void mldsa_riscv64_decode_eta_2(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_riscv64_decode_eta_4(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_riscv64_decode_t1(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_riscv64_decode_t0(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_riscv64_decode_gamma1_17(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_riscv64_decode_gamma1_19(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_riscv64_encode_w1_88(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void mldsa_riscv64_encode_w1_32(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void mldsa_riscv64_encode_gamma1_17(const sword32* z, byte* s);
WOLFSSL_LOCAL void mldsa_riscv64_encode_gamma1_19(const sword32* z, byte* s);
/* Key generation: s as eta - s in 3 or 4 bits; t as Power2Round's t0 (13
 * bits) and t1 (10 bits). One polynomial per call. */
WOLFSSL_LOCAL void mldsa_riscv64_encode_eta_2(const sword32* s, byte* p);
WOLFSSL_LOCAL void mldsa_riscv64_encode_eta_4(const sword32* s, byte* p);
WOLFSSL_LOCAL void mldsa_riscv64_encode_t0(const sword32* t, byte* p);
WOLFSSL_LOCAL void mldsa_riscv64_encode_t1(const sword32* t, byte* p);
/* Signing: c*s1 and c*s2 by a 16-bit NTT modulo 769, in the ML-KEM shape. */
WOLFSSL_LOCAL void mldsa_riscv64_ntt16_pack(sword16* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_riscv64_ntt16_ntt(sword16* r);
WOLFSSL_LOCAL void mldsa_riscv64_ntt16_invntt(sword16* r);
WOLFSSL_LOCAL void mldsa_riscv64_ntt16_basemul(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mldsa_riscv64_ntt16_widen(sword32* r, const sword16* a);
WOLFSSL_LOCAL void mldsa_riscv64_extract_coeffs_eta2(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);
WOLFSSL_LOCAL void mldsa_riscv64_extract_coeffs_eta4(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);
/* Returns the new count, or -1 when it would pass omega: then nothing past
 * omega is written. */
WOLFSSL_LOCAL int mldsa_riscv64_make_hint(const sword32* s, const sword32* w1,
    byte* h, int idx, int omega, sword32 gamma2);
#endif

/* AArch32 NEON. Every ML-DSA operation the AArch64 assembly covers is here
 * too; only the FEAT_RDM (sqrdmlsh) flavours have no AArch32 counterpart, and
 * the transforms leave coefficients in natural order so one entry point
 * serves where AArch64 needs both a plain and a "full" form. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && !defined(WOLFSSL_ARMASM_NO_NEON)
WOLFSSL_LOCAL void mldsa_mul_neon(sword32* r, sword32* a, sword32* b);
/* Transforms in place, leaving coefficients in natural order. */
WOLFSSL_LOCAL void mldsa_ntt_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_invntt_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_decompose_q88_neon(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void mldsa_decompose_q32_neon(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void mldsa_use_hint_q88_neon(sword32* w1);
WOLFSSL_LOCAL void mldsa_use_hint_q32_neon(sword32* w1);
WOLFSSL_LOCAL void mldsa_poly_add_neon(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_poly_sub_neon(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_poly_make_pos_neon(sword32* a);
WOLFSSL_LOCAL void mldsa_poly_red_neon(sword32* a);
WOLFSSL_LOCAL int mldsa_vec_check_low_neon(const sword32* a, byte l,
    sword32 hi);
WOLFSSL_LOCAL void mldsa_decode_eta_2_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_eta_4_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_t1_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_t0_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_gamma1_17_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_gamma1_19_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_encode_w1_88_neon(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void mldsa_encode_w1_32_neon(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void mldsa_encode_gamma1_17_neon(const sword32* z, byte* s);
WOLFSSL_LOCAL void mldsa_encode_gamma1_19_neon(const sword32* z, byte* s);
WOLFSSL_LOCAL void mldsa_mul_vec_4_neon(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_mul_vec_5_neon(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_mul_vec_7_neon(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_extract_coeffs_eta2_neon(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);
WOLFSSL_LOCAL void mldsa_extract_coeffs_eta4_neon(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);

/* MakeHint over one polynomial. h is the write position, idx the running
 * count. Returns the new count, or -1 when it passed omega. */
WOLFSSL_LOCAL int mldsa_make_hint_neon(const sword32* s, const sword32* w1,
    byte* h, int idx, int omega, sword32 gamma2);

/* Rejection sample 23-bit values below q. Returns the number written. */
WOLFSSL_LOCAL unsigned int mldsa_rej_uniform_neon(sword32* p, unsigned int len,
    const byte* r, unsigned int rLen);
#endif

/* AArch32 without NEON (Cortex-R, ARMv6 and older): general-purpose
 * registers only. Same contracts as the NEON functions of the same name, and
 * bit-for-bit the C reference results. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && defined(WOLFSSL_ARMASM_NO_NEON)
WOLFSSL_LOCAL void mldsa_mul_arm32(sword32* r, sword32* a, sword32* b);
/* Transforms in place, leaving coefficients in natural order. */
WOLFSSL_LOCAL void mldsa_ntt_arm32(sword32* r);
WOLFSSL_LOCAL void mldsa_invntt_arm32(sword32* r);
WOLFSSL_LOCAL void mldsa_poly_add_arm32(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_poly_sub_arm32(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_poly_make_pos_arm32(sword32* a);
WOLFSSL_LOCAL void mldsa_poly_red_arm32(sword32* a);
WOLFSSL_LOCAL int mldsa_vec_check_low_arm32(const sword32* a, byte l,
    sword32 hi);
WOLFSSL_LOCAL void mldsa_mul_vec_4_arm32(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_mul_vec_5_arm32(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_mul_vec_7_arm32(sword32* r, const sword32* m,
    const sword32* v);
/* Rejection sample 23-bit values below q. r is 4-byte aligned and rLen a
 * multiple of 24. Returns the number written, at most len. */
WOLFSSL_LOCAL unsigned int mldsa_rej_uniform_arm32(sword32* p,
    unsigned int len, const byte* r, unsigned int rLen);
#if defined(WOLFSSL_ARM_ARCH) && (WOLFSSL_ARM_ARCH >= 6)
/* Signing's c*s1 and c*s2 modulo 769 with ARMv6 DSP multiplies: exact,
 * since no coefficient of the product exceeds tau * eta < 769 / 2.
 * Polynomials in this transform's domain are 256 sword16. */
/* r = NTT(a), a's coefficients at most 4 in size. r may alias a. */
WOLFSSL_LOCAL void mldsa_small_ntt_arm32(sword16* r, const sword32* a);
/* cp = c with each pair's odd coefficient premultiplied by its root. */
WOLFSSL_LOCAL void mldsa_small_prep_arm32(sword16* cp, const sword16* c);
WOLFSSL_LOCAL void mldsa_small_basemul_arm32(sword16* r, const sword16* a,
    const sword16* c, const sword16* cp);
/* r = the product as 256 sword32, from a, the base multiplication's 256
 * sword16, which is used as workspace. */
WOLFSSL_LOCAL void mldsa_small_invntt_arm32(sword32* r, sword16* a);
#endif
#endif

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
#ifndef WC_SHA3_NO_ASM
WOLFSSL_LOCAL unsigned int mldsa_rej_uniform_neon(sword32* p, unsigned int len,
    const byte* r, unsigned int rLen);
#endif

/* The plain transforms leave the coefficients lane-permuted; the _full ones
 * use the standard order. See the flavor-selection note in wc_mldsa.c. */
WOLFSSL_LOCAL void mldsa_ntt_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_ntt_full_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_invntt_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_invntt_full_neon(sword32* r);
#ifndef WOLFSSL_AARCH64_NO_SQRDMLSH
/* Same transforms, using the ARMv8.1 rounding-doubling multiply-subtract to
 * fold the Montgomery reduction into one instruction. Chosen at run time on
 * CPUs reporting FEAT_RDM. */
WOLFSSL_LOCAL void mldsa_ntt_sqrdmlsh_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_ntt_full_sqrdmlsh_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_invntt_sqrdmlsh_neon(sword32* r);
WOLFSSL_LOCAL void mldsa_invntt_full_sqrdmlsh_neon(sword32* r);
#endif

WOLFSSL_LOCAL void mldsa_mul_neon(sword32* r, sword32* a, sword32* b);
#ifndef WOLFSSL_AARCH64_NO_SQRDMLSH
WOLFSSL_LOCAL void mldsa_mul_sqrdmlsh_neon(sword32* r, sword32* a, sword32* b);
#endif

/* One row of the matrix-vector product: the l products are accumulated at 64
 * bits and Montgomery reduced once, matching mldsa_matrix_mul_c(). */
WOLFSSL_LOCAL void mldsa_mul_vec_4_neon(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_mul_vec_5_neon(sword32* r, const sword32* m,
    const sword32* v);
WOLFSSL_LOCAL void mldsa_mul_vec_7_neon(sword32* r, const sword32* m,
    const sword32* v);

/* Decompose one polynomial. GAMMA2 picks the variant, as it does in the C. */
WOLFSSL_LOCAL void mldsa_decompose_q88_neon(const sword32* r, sword32* r0,
    sword32* r1);
WOLFSSL_LOCAL void mldsa_decompose_q32_neon(const sword32* r, sword32* r0,
    sword32* r1);

/* UseHint for every coefficient no hint touches: convert to the positive
 * range, decompose and keep the high part, in place. */
WOLFSSL_LOCAL void mldsa_use_hint_q88_neon(sword32* w1);
WOLFSSL_LOCAL void mldsa_use_hint_q32_neon(sword32* w1);

/* Unpack MLDSA_N bit-packed fields into 32-bit coefficients. */
WOLFSSL_LOCAL void mldsa_decode_eta_2_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_eta_4_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_t1_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_t0_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_gamma1_17_neon(const byte* p, sword32* z);
WOLFSSL_LOCAL void mldsa_decode_gamma1_19_neon(const byte* p, sword32* z);

/* Pack MLDSA_N high-part values into the w1 encoding. */
WOLFSSL_LOCAL void mldsa_encode_w1_88_neon(const sword32* w1, byte* w1e);
WOLFSSL_LOCAL void mldsa_encode_w1_32_neon(const sword32* w1, byte* w1e);

/* Pack MLDSA_N values into the gamma1 encoding. */
WOLFSSL_LOCAL void mldsa_encode_gamma1_17_neon(const sword32* z, byte* s);
WOLFSSL_LOCAL void mldsa_encode_gamma1_19_neon(const sword32* z, byte* s);

/* 1 when every value of every polynomial is inside -(hi-1)..(hi-1). */
WOLFSSL_LOCAL int mldsa_vec_check_low_neon(const sword32* a, byte l,
    sword32 hi);

/* Coefficient-wise add, subtract, and add q to the negative values. */
WOLFSSL_LOCAL void mldsa_poly_add_neon(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_poly_sub_neon(sword32* r, const sword32* a);
WOLFSSL_LOCAL void mldsa_poly_make_pos_neon(sword32* a);

/* Barrett reduce every coefficient of a polynomial. */
WOLFSSL_LOCAL void mldsa_poly_red_neon(sword32* a);

/* Rejection sample nibbles into -eta..eta, appending from *cnt. */
WOLFSSL_LOCAL void mldsa_extract_coeffs_eta2_neon(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);
WOLFSSL_LOCAL void mldsa_extract_coeffs_eta4_neon(const byte* z,
    unsigned int zLen, sword32* s, unsigned int* cnt);

/* MakeHint over one polynomial. h is the write position, idx the running
 * count. Returns the new count, or -1 when it passed omega. */
WOLFSSL_LOCAL int mldsa_make_hint_neon(const sword32* s, const sword32* w1,
    byte* h, int idx, int omega, sword32 gamma2);
#endif


#define WC_ML_DSA_DRAFT         10

#define WC_ML_DSA_44            2
#define WC_ML_DSA_65            3
#define WC_ML_DSA_87            5
#define WC_ML_DSA_44_DRAFT      (2 + WC_ML_DSA_DRAFT)
#define WC_ML_DSA_65_DRAFT      (3 + WC_ML_DSA_DRAFT)
#define WC_ML_DSA_87_DRAFT      (5 + WC_ML_DSA_DRAFT)


WOLFSSL_API int wc_MlDsaKey_GetPrivLen(wc_MlDsaKey* key, int* len);
WOLFSSL_API int wc_MlDsaKey_GetPubLen(wc_MlDsaKey* key, int* len);
WOLFSSL_API int wc_MlDsaKey_GetSigLen(wc_MlDsaKey* key, int* len);

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    !defined(WOLFSSL_MLDSA_NO_VERIFY)
#ifndef WOLFSSL_NO_ML_DSA_44
WOLFSSL_TEST_VIS int wc_mldsa_encode_w1_88(const sword32* w1, byte* w1e);
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
WOLFSSL_TEST_VIS int wc_mldsa_encode_w1_32(const sword32* w1, byte* w1e);
#endif
#endif

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
WOLFSSL_TEST_VIS int wc_mldsa_vec_encode_eta(const sword32* s, byte d,
    byte eta, byte* p);
WOLFSSL_TEST_VIS int wc_mldsa_vec_encode_t0_t1(const sword32* t, byte d,
    byte* t0, byte* t1);
#endif

#if defined(WOLFSSL_MLDSA_TEST_REJ_NTT_FAIL) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
WOLFSSL_TEST_VIS int wc_mldsa_test_rej_ntt_fail(int n);
#endif

#ifdef __cplusplus
    }    /* extern "C" */
#endif

/* Native implementation core (internal). The public wc_MlDsaKey_* functions
 * in wc_mldsa.c wrap it with cryptocb dispatch and argument checking. With
 * WOLF_CRYPTO_CB_ONLY_MLDSA the native core is not compiled: all operations go
 * through the crypto callback. */
#ifndef WOLF_CRYPTO_CB_ONLY_MLDSA
/* Signals that native key generation, signing and verifying are available.
 * Tests gate on this rather than on the build switch, so a test says what it
 * needs rather than which configuration removed it. */
#define WC_MLDSA_HAVE_NATIVE
#endif

#endif /* WOLFSSL_HAVE_MLDSA */
#endif /* WOLF_CRYPT_WC_MLDSA_H */
