/* wc_mlkem_poly.c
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

/* Implementation based on FIPS 203:
 *   https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
 *
 * Original implementation based on NIST 3rd Round submission package.
 * See link at:
 *   https://csrc.nist.gov/Projects/post-quantum-cryptography/
 *   post-quantum-cryptography-standardization/round-3-submissions
 */

/* Implementation of the functions that operate on polynomials or vectors of
 * polynomials.
 */

/* Possible ML-KEM options:
 *
 * WOLFSSL_HAVE_MLKEM                                         Default: OFF
 *   Enables this code, wolfSSL implementation, to be built.
 *
 * WOLFSSL_WC_ML_KEM_512                                      Default: OFF
 *   Enables the ML-KEM 512 parameter implementations.
 * WOLFSSL_WC_ML_KEM_768                                      Default: OFF
 *   Enables the ML-KEM 768 parameter implementations.
 * WOLFSSL_WC_ML_KEM_1024                                     Default: OFF
 *   Enables the ML-KEM 1024 parameter implementations.
 * WOLFSSL_KYBER512                                           Default: OFF
 *   Enables the KYBER512 parameter implementations.
 * WOLFSSL_KYBER768                                           Default: OFF
 *   Enables the KYBER768 parameter implementations.
 * WOLFSSL_KYBER1024                                          Default: OFF
 *   Enables the KYBER1024 parameter implementations.
 *
 * USE_INTEL_SPEEDUP                                          Default: OFF
 *   Compiles in Intel x64 specific implementations that are faster.
 * WOLFSSL_MLKEM_NO_LARGE_CODE                                Default: OFF
 *   Compiles smaller, fast code size with a speed trade-off.
 * WOLFSSL_MLKEM_SMALL                                        Default: OFF
 *   Compiles to small code size with a speed trade-off.
 * WOLFSSL_SMALL_STACK                                        Default: OFF
 *   Use less stack by dynamically allocating local variables.
 *
 * WOLFSSL_MLKEM_NTT_UNROLL                                   Default: OFF
 *   Enable an alternative NTT implementation that may be faster on some
 *   platforms and is smaller in code size.
 * WOLFSSL_MLKEM_INVNTT_UNROLL                                Default: OFF
 *   Enables an alternative inverse NTT implementation that may be faster on
 *   some platforms and is smaller in code size.
 * WOLFSSL_RISCV_SHA3_SCALAR_BATCH                            Default: OFF
 *   With the RISC-V vector assembly, generate the matrix and noise with the
 *   scalar Keccak permutation, one state at a time, instead of one state per
 *   64-bit vector element. Faster on cores whose vector logic, shift and
 *   rotate operations are slow, such as two-cycle units without Zvkb.
 *   configure: --enable-riscv-asm=zv,...,sha3-scalar-batch
 * WOLFSSL_RISCV_SHA3_HYBRID_BATCH                            Default: OFF
 *   Adds to WOLFSSL_RISCV_SHA3_SCALAR_BATCH (which it needs): batches with
 *   enough states go through a kernel holding VLEN / 64 states in vector
 *   elements and 6 in scalar registers, the instructions interleaved, for
 *   cores that issue a scalar and a vector instruction together. Used from
 *   VLEN 256 (SHA3_RISCV64_HYBRID_MIN_V vector states, default 4).
 *   configure: --enable-riscv-asm=zv,...,sha3-hybrid-batch
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_WC_MLKEM_POLY_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifdef WOLFSSL_HAVE_MLKEM

#if FIPS_VERSION3_GE(7,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$nb")
        #pragma const_seg(".fipsB$nb")
    #endif
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLKEM
/* Only the encode/decode helpers and the hash/PRF object lifecycle are needed:
 * every operation that uses the lattice math is serviced by a crypto callback.
 * These are set for this file alone, so the public API in wc_mlkem.c keeps
 * every entry point.
 *
 * This has to sit below the include above: that is what reads settings.h and
 * user_settings.h, so a build that sets WOLF_CRYPTO_CB_ONLY_MLKEM there
 * rather than on the command line would otherwise not be seen here at all. */
#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
    #define WOLFSSL_MLKEM_NO_MAKE_KEY
#endif
#ifndef WOLFSSL_MLKEM_NO_ENCAPSULATE
    #define WOLFSSL_MLKEM_NO_ENCAPSULATE
#endif
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    #define WOLFSSL_MLKEM_NO_DECAPSULATE
#endif
#endif /* WOLF_CRYPTO_CB_ONLY_MLKEM */

#ifdef WC_MLKEM_NO_ASM
    #undef USE_INTEL_SPEEDUP
    #undef WOLFSSL_ARMASM
    #undef WOLFSSL_RISCV_ASM
#endif
#ifdef WOLFSSL_X86_BUILD
    #undef USE_INTEL_SPEEDUP
#endif

#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/cpuid.h>
#include <wolfssl/wolfcrypt/memory.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#if (defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && \
     !defined(WOLFSSL_MLKEM_NO_MAKE_KEY)) || \
    (defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
     (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
      !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)))
static int mlkem_gen_matrix_i_acc(MLKEM_PRF_T* prf, sword16* r, sword16* a,
    unsigned int aStride, const sword16* v, int k, byte* seed, int i,
    int transposed);
static int mlkem_get_noise_i(MLKEM_PRF_T* prf, int k, sword16* vec2,
    byte* seed, int i, int make);
static int mlkem_get_noise_eta2_c(MLKEM_PRF_T* prf, sword16* p,
    const byte* seed);
#endif

/* Declared in wc_mlkem.c to stop compiler optimizer from simplifying. */
extern sword16 wc_mlkem_opt_blocker(void);

#if defined(USE_INTEL_SPEEDUP) || (defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM))
static cpuid_flags_t cpuid_flags = WC_CPUID_INITIALIZER;

static WC_INLINE cpuid_flags_t mlkem_poly_cpuid_flags(void)
{
    if (cpuid_flags == WC_CPUID_INITIALIZER)
        cpuid_get_flags_ex(&cpuid_flags);
    return cpuid_flags;
}
#endif

/* Half of Q plus one. Converted message bit value of 1. */
#define MLKEM_Q_1_HALF      ((MLKEM_Q + 1) / 2)
/* Half of Q */
#define MLKEM_Q_HALF        (MLKEM_Q / 2)


/* q^-1 mod 2^16 (inverse of 3329 mod 65536) */
#define MLKEM_QINV       62209

/* Used in Barrett Reduction:
 *    r = a mod q
 * => r = a - ((V * a) >> 26) * q), as V based on 2^26
 * V is the multiplier that gets the quotient after shifting.
 */
#define MLKEM_V          (((1UL << 26) + (MLKEM_Q / 2)) / MLKEM_Q)

/* Used in converting to Montgomery form.
 * f is the normalizer = 2^k % m.
 * 16-bit value cast to sword32 in use.
 */
#define MLKEM_F          (((word64)1 << 32) % MLKEM_Q)

/* Number of bytes in an output block of SHA-3-128 */
#define SHA3_128_BYTES   (WC_SHA3_128_COUNT * 8)
/* Number of bytes in an output block of SHA-3-256 */
#define SHA3_256_BYTES   (WC_SHA3_256_COUNT * 8)

/* Number of blocks to generate for matrix. */
#define GEN_MATRIX_NBLOCKS \
    ((12 * MLKEM_N / 8 * (1 << 12) / MLKEM_Q + XOF_BLOCK_SIZE) / XOF_BLOCK_SIZE)
/* Number of bytes to generate for matrix. */
#define GEN_MATRIX_SIZE     GEN_MATRIX_NBLOCKS * XOF_BLOCK_SIZE


/* Number of random bytes to generate for ETA3. */
#define ETA3_RAND_SIZE     ((3 * MLKEM_N) / 4)
/* Number of random bytes to generate for ETA2. */
#define ETA2_RAND_SIZE     ((2 * MLKEM_N) / 4)


/* Montgomery reduce a.
 *
 * @param  [in]  a  32-bit value to be reduced.
 * @return  Montgomery reduction result.
 */
#define MLKEM_MONT_RED(a) \
    (sword16)(((a) - (sword32)(((sword16)((sword16)(a) * \
                                (sword16)MLKEM_QINV)) * \
                               (sword32)MLKEM_Q)) >> 16)

/* Barrett reduce a. r = a mod q.
 *
 * Converted division to multiplication.
 *
 * @param  [in]  a  16-bit value to be reduced to range of q.
 * @return  Modulo result.
 */
#define MLKEM_BARRETT_RED(a) \
    (sword16)((sword16)(a) - (sword16)((sword16)( \
        ((sword32)((sword32)MLKEM_V * (sword16)(a))) >> 26) * (word16)MLKEM_Q))


/* Zetas for NTT. */
const sword16 zetas[MLKEM_N / 2] = {
    2285, 2571, 2970, 1812, 1493, 1422,  287,  202,
    3158,  622, 1577,  182,  962, 2127, 1855, 1468,
     573, 2004,  264,  383, 2500, 1458, 1727, 3199,
    2648, 1017,  732,  608, 1787,  411, 3124, 1758,
    1223,  652, 2777, 1015, 2036, 1491, 3047, 1785,
     516, 3321, 3009, 2663, 1711, 2167,  126, 1469,
    2476, 3239, 3058,  830,  107, 1908, 3082, 2378,
    2931,  961, 1821, 2604,  448, 2264,  677, 2054,
    2226,  430,  555,  843, 2078,  871, 1550,  105,
     422,  587,  177, 3094, 3038, 2869, 1574, 1653,
    3083,  778, 1159, 3182, 2552, 1483, 2727, 1119,
    1739,  644, 2457,  349,  418,  329, 3173, 3254,
     817, 1097,  603,  610, 1322, 2044, 1864,  384,
    2114, 3193, 1218, 1994, 2455,  220, 2142, 1670,
    2144, 1799, 2051,  794, 1819, 2475, 2459,  478,
    3221, 3021,  996,  991,  958, 1869, 1522, 1628
};


/* RISC-V 64-bit: the polynomial glue of key generation, encapsulation and
 * decapsulation (add and reduce, to Montgomery form) in assembly, scalar or
 * vector (riscv-64-mlkem-asm). */
#if defined(WOLFSSL_RISCV_ASM)
    #define MLKEM_RISCV_POLY_OPS
#endif

#if !defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_RISCV_ASM)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Number-Theoretic Transform.
 *
 * FIPS 203, Algorithm 9: NTT(f)
 * Computes the NTT representation f_hat of the given polynomial f element of
 * R_q.
 *   1: f_hat <- f
 *   2: i <- 1
 *   3: for (len <- 128; len >= 2; len <- len/2)
 *   4:     for (start <- 0; start < 256; start <- start + 2.len)
 *   5:         zeta <- zetas^BitRev_7(i) mod q
 *   6:         i <- i + 1
 *   7:         for (j <- start; j < start + len; j++)
 *   8:             t <- zeta.f[j+len]
 *   9:             f_hat[j+len] <- f_hat[j] - t
 *  10:             f_hat[j] <- f_hat[j] + t
 *  11:         end for
 *  12:     end for
 *  13: end for
 *  14: return f_hat
 *
 * @param  [in, out]  r  Polynomial to transform.
 */
static void mlkem_ntt(sword16* r)
{
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int len;
    unsigned int k;
    unsigned int j;

    /* Step 2 */
    k = 1;
    /* Step 3 */
    for (len = MLKEM_N / 2; len >= 2; len >>= 1) {
        unsigned int start;
        /* Step 4 */
        for (start = 0; start < MLKEM_N; start = j + len) {
            /* Step 5, 6*/
            sword16 zeta = zetas[k++];
            /* Step 7 */
            for (j = start; j < start + len; ++j) {
                /* Step 8 */
                sword32 p = (sword32)zeta * r[j + len];
                sword16 t = MLKEM_MONT_RED(p);
                sword16 rj = r[j];
                /* Step 9 */
                r[j + len] = (sword16)(rj - t);
                /* Step 10 */
                r[j] = (sword16)(rj + t);
            }
        }
    }

    /* Reduce coefficients with quick algorithm. */
    for (j = 0; j < MLKEM_N; ++j) {
        r[j] = MLKEM_BARRETT_RED(r[j]);
    }
#elif defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
    /* Take out the first iteration. */
    unsigned int len;
    unsigned int k = 1;
    unsigned int j;
    unsigned int start;
    sword16 zeta = zetas[k++];

    for (j = 0; j < MLKEM_N / 2; ++j) {
        sword32 p = (sword32)zeta * r[j + MLKEM_N / 2];
        sword16 t = MLKEM_MONT_RED(p);
        sword16 rj = r[j];
        r[j + MLKEM_N / 2] = (sword16)(rj - t);
        r[j] = (sword16)(rj + t);
    }
    for (len = MLKEM_N / 4; len >= 2; len >>= 1) {
        for (start = 0; start < MLKEM_N; start = j + len) {
            zeta = zetas[k++];
            for (j = start; j < start + len; ++j) {
                sword32 p = (sword32)zeta * r[j + len];
                sword16 t = MLKEM_MONT_RED(p);
                sword16 rj = r[j];
                r[j + len] = (sword16)(rj - t);
                r[j] = (sword16)(rj + t);
            }
        }
    }

    /* Reduce coefficients with quick algorithm. */
    for (j = 0; j < MLKEM_N; ++j) {
        r[j] = MLKEM_BARRETT_RED(r[j]);
    }
#elif defined(WOLFSSL_MLKEM_NTT_UNROLL)
    /* Unroll len loop (Step 3). */
    unsigned int k = 1;
    unsigned int j;
    unsigned int start;
    sword16 zeta = zetas[k++];

    /* len = 128 */
    for (j = 0; j < MLKEM_N / 2; ++j) {
        sword32 p = (sword32)zeta * r[j + MLKEM_N / 2];
        sword16 t = MLKEM_MONT_RED(p);
        sword16 rj = r[j];
        r[j + MLKEM_N / 2] = rj - t;
        r[j] = rj + t;
    }
    /* len = 64 */
    for (start = 0; start < MLKEM_N; start += 2 * 64) {
        zeta = zetas[k++];
        for (j = 0; j < 64; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 64];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 64] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 32 */
    for (start = 0; start < MLKEM_N; start += 2 * 32) {
        zeta = zetas[k++];
        for (j = 0; j < 32; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 32];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 32] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 16 */
    for (start = 0; start < MLKEM_N; start += 2 * 16) {
        zeta = zetas[k++];
        for (j = 0; j < 16; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 16];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 16] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 8 */
    for (start = 0; start < MLKEM_N; start += 2 * 8) {
        zeta = zetas[k++];
        for (j = 0; j < 8; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 8];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 8] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 4 */
    for (start = 0; start < MLKEM_N; start += 2 * 4) {
        zeta = zetas[k++];
        for (j = 0; j < 4; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 4];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 4] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 2 */
    for (start = 0; start < MLKEM_N; start += 2 * 2) {
        zeta = zetas[k++];
        for (j = 0; j < 2; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 2];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 2] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* Reduce coefficients with quick algorithm. */
    for (j = 0; j < MLKEM_N; ++j) {
        r[j] = MLKEM_BARRETT_RED(r[j]);
    }
#else
    /* Unroll len (2, 3, 2) and start loops. */
    unsigned int j;
    sword16 t0;
    sword16 t1;
    sword16 t2;
    sword16 t3;

    /* len = 128,64 */
    sword16 zeta128 = zetas[1];
    sword16 zeta64_0 = zetas[2];
    sword16 zeta64_1 = zetas[3];
    for (j = 0; j < MLKEM_N / 8; j++) {
        sword16 r0 = r[j +   0];
        sword16 r1 = r[j +  32];
        sword16 r2 = r[j +  64];
        sword16 r3 = r[j +  96];
        sword16 r4 = r[j + 128];
        sword16 r5 = r[j + 160];
        sword16 r6 = r[j + 192];
        sword16 r7 = r[j + 224];

        t0 = MLKEM_MONT_RED((sword32)zeta128 * r4);
        t1 = MLKEM_MONT_RED((sword32)zeta128 * r5);
        t2 = MLKEM_MONT_RED((sword32)zeta128 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta128 * r7);
        r4 = (sword16)(r0 - t0);
        r5 = (sword16)(r1 - t1);
        r6 = (sword16)(r2 - t2);
        r7 = (sword16)(r3 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r2 = (sword16)(r2 + t2);
        r3 = (sword16)(r3 + t3);

        t0 = MLKEM_MONT_RED((sword32)zeta64_0 * r2);
        t1 = MLKEM_MONT_RED((sword32)zeta64_0 * r3);
        t2 = MLKEM_MONT_RED((sword32)zeta64_1 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta64_1 * r7);
        r2 = (sword16)(r0 - t0);
        r3 = (sword16)(r1 - t1);
        r6 = (sword16)(r4 - t2);
        r7 = (sword16)(r5 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r4 = (sword16)(r4 + t2);
        r5 = (sword16)(r5 + t3);

        r[j +   0] = r0;
        r[j +  32] = r1;
        r[j +  64] = r2;
        r[j +  96] = r3;
        r[j + 128] = r4;
        r[j + 160] = r5;
        r[j + 192] = r6;
        r[j + 224] = r7;
    }

    /* len = 32,16,8 */
    for (j = 0; j < MLKEM_N; j += 64) {
        unsigned int i;
        sword16 zeta32   = zetas[ 4 + j / 64 + 0];
        sword16 zeta16_0 = zetas[ 8 + j / 32 + 0];
        sword16 zeta16_1 = zetas[ 8 + j / 32 + 1];
        sword16 zeta8_0  = zetas[16 + j / 16 + 0];
        sword16 zeta8_1  = zetas[16 + j / 16 + 1];
        sword16 zeta8_2  = zetas[16 + j / 16 + 2];
        sword16 zeta8_3  = zetas[16 + j / 16 + 3];
        for (i = 0; i < 8; i++) {
            sword16 r0 = r[j + i +  0];
            sword16 r1 = r[j + i +  8];
            sword16 r2 = r[j + i + 16];
            sword16 r3 = r[j + i + 24];
            sword16 r4 = r[j + i + 32];
            sword16 r5 = r[j + i + 40];
            sword16 r6 = r[j + i + 48];
            sword16 r7 = r[j + i + 56];

            t0 = MLKEM_MONT_RED((sword32)zeta32 * r4);
            t1 = MLKEM_MONT_RED((sword32)zeta32 * r5);
            t2 = MLKEM_MONT_RED((sword32)zeta32 * r6);
            t3 = MLKEM_MONT_RED((sword32)zeta32 * r7);
            r4 = (sword16)(r0 - t0);
            r5 = (sword16)(r1 - t1);
            r6 = (sword16)(r2 - t2);
            r7 = (sword16)(r3 - t3);
            r0 = (sword16)(r0 + t0);
            r1 = (sword16)(r1 + t1);
            r2 = (sword16)(r2 + t2);
            r3 = (sword16)(r3 + t3);

            t0 = MLKEM_MONT_RED((sword32)zeta16_0 * r2);
            t1 = MLKEM_MONT_RED((sword32)zeta16_0 * r3);
            t2 = MLKEM_MONT_RED((sword32)zeta16_1 * r6);
            t3 = MLKEM_MONT_RED((sword32)zeta16_1 * r7);
            r2 = (sword16)(r0 - t0);
            r3 = (sword16)(r1 - t1);
            r6 = (sword16)(r4 - t2);
            r7 = (sword16)(r5 - t3);
            r0 = (sword16)(r0 + t0);
            r1 = (sword16)(r1 + t1);
            r4 = (sword16)(r4 + t2);
            r5 = (sword16)(r5 + t3);

            t0 = MLKEM_MONT_RED((sword32)zeta8_0 * r1);
            t1 = MLKEM_MONT_RED((sword32)zeta8_1 * r3);
            t2 = MLKEM_MONT_RED((sword32)zeta8_2 * r5);
            t3 = MLKEM_MONT_RED((sword32)zeta8_3 * r7);
            r1 = (sword16)(r0 - t0);
            r3 = (sword16)(r2 - t1);
            r5 = (sword16)(r4 - t2);
            r7 = (sword16)(r6 - t3);
            r0 = (sword16)(r0 + t0);
            r2 = (sword16)(r2 + t1);
            r4 = (sword16)(r4 + t2);
            r6 = (sword16)(r6 + t3);

            r[j + i +  0] = r0;
            r[j + i +  8] = r1;
            r[j + i + 16] = r2;
            r[j + i + 24] = r3;
            r[j + i + 32] = r4;
            r[j + i + 40] = r5;
            r[j + i + 48] = r6;
            r[j + i + 56] = r7;
        }
    }

    /* len = 4,2 and Final reduction */
    for (j = 0; j < MLKEM_N; j += 8) {
        sword16 zeta4  = zetas[32 + j / 8 + 0];
        sword16 zeta2_0 = zetas[64 + j / 4 + 0];
        sword16 zeta2_1 = zetas[64 + j / 4 + 1];
        sword16 r0 = r[j + 0];
        sword16 r1 = r[j + 1];
        sword16 r2 = r[j + 2];
        sword16 r3 = r[j + 3];
        sword16 r4 = r[j + 4];
        sword16 r5 = r[j + 5];
        sword16 r6 = r[j + 6];
        sword16 r7 = r[j + 7];

        t0 = MLKEM_MONT_RED((sword32)zeta4 * r4);
        t1 = MLKEM_MONT_RED((sword32)zeta4 * r5);
        t2 = MLKEM_MONT_RED((sword32)zeta4 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta4 * r7);
        r4 = (sword16)(r0 - t0);
        r5 = (sword16)(r1 - t1);
        r6 = (sword16)(r2 - t2);
        r7 = (sword16)(r3 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r2 = (sword16)(r2 + t2);
        r3 = (sword16)(r3 + t3);

        t0 = MLKEM_MONT_RED((sword32)zeta2_0 * r2);
        t1 = MLKEM_MONT_RED((sword32)zeta2_0 * r3);
        t2 = MLKEM_MONT_RED((sword32)zeta2_1 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta2_1 * r7);
        r2 = (sword16)(r0 - t0);
        r3 = (sword16)(r1 - t1);
        r6 = (sword16)(r4 - t2);
        r7 = (sword16)(r5 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r4 = (sword16)(r4 + t2);
        r5 = (sword16)(r5 + t3);

        r[j + 0] = MLKEM_BARRETT_RED(r0);
        r[j + 1] = MLKEM_BARRETT_RED(r1);
        r[j + 2] = MLKEM_BARRETT_RED(r2);
        r[j + 3] = MLKEM_BARRETT_RED(r3);
        r[j + 4] = MLKEM_BARRETT_RED(r4);
        r[j + 5] = MLKEM_BARRETT_RED(r5);
        r[j + 6] = MLKEM_BARRETT_RED(r6);
        r[j + 7] = MLKEM_BARRETT_RED(r7);
    }
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Zetas for inverse NTT. */
const sword16 zetas_inv[MLKEM_N / 2] = {
    1701, 1807, 1460, 2371, 2338, 2333,  308,  108,
    2851,  870,  854, 1510, 2535, 1278, 1530, 1185,
    1659, 1187, 3109,  874, 1335, 2111,  136, 1215,
    2945, 1465, 1285, 2007, 2719, 2726, 2232, 2512,
      75,  156, 3000, 2911, 2980,  872, 2685, 1590,
    2210,  602, 1846,  777,  147, 2170, 2551,  246,
    1676, 1755,  460,  291,  235, 3152, 2742, 2907,
    3224, 1779, 2458, 1251, 2486, 2774, 2899, 1103,
    1275, 2652, 1065, 2881,  725, 1508, 2368,  398,
     951,  247, 1421, 3222, 2499,  271,   90,  853,
    1860, 3203, 1162, 1618,  666,  320,    8, 2813,
    1544,  282, 1838, 1293, 2314,  552, 2677, 2106,
    1571,  205, 2918, 1542, 2721, 2597, 2312,  681,
     130, 1602, 1871,  829, 2946, 3065, 1325, 2756,
    1861, 1474, 1202, 2367, 3147, 1752, 2707,  171,
    3127, 3042, 1907, 1836, 1517,  359,  758, 1441
};

/* Inverse Number-Theoretic Transform.
 *
 * FIPS 203, Algorithm 10: NTT^-1(f_hat)
 * Computes the polynomial f element of R_q that corresponds to the given NTT
 * representation f element of T_q.
 *   1: f <- f_hat
 *   2: i <- 127
 *   3: for (len <- 2; len <= 128 ; len <- 2.len)
 *   4:     for (start <- 0; start < 256; start <- start + 2.len)
 *   5:         zeta <- zetas^BitRev_7(i) mod q
 *   6:         i <- i - 1
 *   7:         for (j <- start; j < start + len; j++)
 *   8:             t <- f[j]
 *   9:             f[j] <- t + f[j + len]
 *  10:             f[j + len] <- zeta.(f[j+len] - t)
 *  11:         end for
 *  12:     end for
 *  13: end for
 *  14: f <- f.3303 mod q
 *  15: return f
 *
 * @param  [in, out]  r  Polynomial to transform.
 */
static void mlkem_invntt(sword16* r)
{
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int len;
    unsigned int k;
    unsigned int j;
    sword16 zeta;

    /* Step 2 - table reversed */
    k = 0;
    /* Step 3 */
    for (len = 2; len <= MLKEM_N / 2; len <<= 1) {
        unsigned int start;
        /* Step 4 */
        for (start = 0; start < MLKEM_N; start = j + len) {
            /* Step 5, 6 */
            zeta = zetas_inv[k++];
            /* Step 7 */
            for (j = start; j < start + len; ++j) {
                sword32 p;
                /* Step 8 */
                sword16 rj = r[j];
                sword16 rjl = r[j + len];
                /* Step 9 */
                sword16 t = (sword16)(rj + rjl);
                r[j] = MLKEM_BARRETT_RED(t);
                /* Step 10 */
                rjl = (sword16)(rj - rjl);
                p = (sword32)zeta * rjl;
                r[j + len] = MLKEM_MONT_RED(p);
            }
        }
    }

    /* Step 14 */
    zeta = zetas_inv[127];
    for (j = 0; j < MLKEM_N; ++j) {
        sword32 p = (sword32)zeta * r[j];
        r[j] = MLKEM_MONT_RED(p);
    }
#elif defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
    /* Take out last iteration. */
    unsigned int len;
    unsigned int k;
    unsigned int j;
    sword16 zeta;
    sword16 zeta2;

    k = 0;
    for (len = 2; len <= MLKEM_N / 4; len <<= 1) {
        unsigned int start;
        for (start = 0; start < MLKEM_N; start = j + len) {
            zeta = zetas_inv[k++];
            for (j = start; j < start + len; ++j) {
                sword32 p;
                sword16 rj = r[j];
                sword16 rjl = r[j + len];
                sword16 t = (sword16)(rj + rjl);
                r[j] = MLKEM_BARRETT_RED(t);
                rjl = (sword16)(rj - rjl);
                p = (sword32)zeta * rjl;
                r[j + len] = MLKEM_MONT_RED(p);
            }
        }
    }

    zeta = zetas_inv[126];
    zeta2 = zetas_inv[127];
    for (j = 0; j < MLKEM_N / 2; ++j) {
        sword32 p;
        sword16 rj = r[j];
        sword16 rjl = r[j + MLKEM_N / 2];
        sword16 t = (sword16)(rj + rjl);
        rjl = (sword16)(rj - rjl);
        p = (sword32)zeta * rjl;
        r[j] = (sword16)t;
        r[j + MLKEM_N / 2] = MLKEM_MONT_RED(p);

        p = (sword32)zeta2 * r[j];
        r[j] = MLKEM_MONT_RED(p);
        p = (sword32)zeta2 * r[j + MLKEM_N / 2];
        r[j + MLKEM_N / 2] = MLKEM_MONT_RED(p);
    }
#elif defined(WOLFSSL_MLKEM_INVNTT_UNROLL)
    /* Unroll len loop (Step 3). */
    unsigned int k;
    unsigned int j;
    unsigned int start;
    sword16 zeta;
    sword16 zeta2;

    k = 0;
    /* len = 2 */
    for (start = 0; start < MLKEM_N; start += 2 * 2) {
        zeta = zetas_inv[k++];
        for (j = 0; j < 2; ++j) {
            sword32 p;
            sword16 rj = r[start + j];
            sword16 rjl = r[start + j + 2];
            sword16 t = rj + rjl;
            r[start + j] = t;
            rjl = rj - rjl;
            p = (sword32)zeta * rjl;
            r[start + j + 2] = MLKEM_MONT_RED(p);
        }
    }
    /* len = 4 */
    for (start = 0; start < MLKEM_N; start += 2 * 4) {
        zeta = zetas_inv[k++];
        for (j = 0; j < 4; ++j) {
            sword32 p;
            sword16 rj = r[start + j];
            sword16 rjl = r[start + j + 4];
            sword16 t = rj + rjl;
            r[start + j] = MLKEM_BARRETT_RED(t);
            rjl = rj - rjl;
            p = (sword32)zeta * rjl;
            r[start + j + 4] = MLKEM_MONT_RED(p);
        }
    }
    /* len = 8 */
    for (start = 0; start < MLKEM_N; start += 2 * 8) {
        zeta = zetas_inv[k++];
        for (j = 0; j < 8; ++j) {
            sword32 p;
            sword16 rj = r[start + j];
            sword16 rjl = r[start + j + 8];
            sword16 t = rj + rjl;
            /* Reduce. */
            r[start + j] = MLKEM_BARRETT_RED(t);
            rjl = rj - rjl;
            p = (sword32)zeta * rjl;
            r[start + j + 8] = MLKEM_MONT_RED(p);
        }
    }
    /* len = 16 */
    for (start = 0; start < MLKEM_N; start += 2 * 16) {
        zeta = zetas_inv[k++];
        for (j = 0; j < 16; ++j) {
            sword32 p;
            sword16 rj = r[start + j];
            sword16 rjl = r[start + j + 16];
            sword16 t = rj + rjl;
            r[start + j] = t;
            rjl = rj - rjl;
            p = (sword32)zeta * rjl;
            r[start + j + 16] = MLKEM_MONT_RED(p);
        }
    }
    /* len = 32 */
    for (start = 0; start < MLKEM_N; start += 2 * 32) {
        zeta = zetas_inv[k++];
        for (j = 0; j < 32; ++j) {
            sword32 p;
            sword16 rj = r[start + j];
            sword16 rjl = r[start + j + 32];
            sword16 t = rj + rjl;
            r[start + j] = t;
            rjl = rj - rjl;
            p = (sword32)zeta * rjl;
            r[start + j + 32] = MLKEM_MONT_RED(p);
        }
    }
    /* len = 64 */
    for (start = 0; start < MLKEM_N; start += 2 * 64) {
        zeta = zetas_inv[k++];
        for (j = 0; j < 64; ++j) {
            sword32 p;
            sword16 rj = r[start + j];
            sword16 rjl = r[start + j + 64];
            sword16 t = rj + rjl;
            /* Reduce. */
            r[start + j] = MLKEM_BARRETT_RED(t);
            rjl = rj - rjl;
            p = (sword32)zeta * rjl;
            r[start + j + 64] = MLKEM_MONT_RED(p);
        }
    }
    /* len = 128, 256 */
    zeta = zetas_inv[126];
    zeta2 = zetas_inv[127];
    for (j = 0; j < MLKEM_N / 2; ++j) {
        sword32 p;
        sword16 rj = r[j];
        sword16 rjl = r[j + MLKEM_N / 2];
        sword16 t = rj + rjl;
        rjl = rj - rjl;
        p = (sword32)zeta * rjl;
        r[j] = t;
        r[j + MLKEM_N / 2] = MLKEM_MONT_RED(p);

        p = (sword32)zeta2 * r[j];
        r[j] = MLKEM_MONT_RED(p);
        p = (sword32)zeta2 * r[j + MLKEM_N / 2];
        r[j + MLKEM_N / 2] = MLKEM_MONT_RED(p);
    }
#else
    /* Unroll len (2, 3, 3) and start loops. */
    unsigned int j;
    sword16 t0;
    sword16 t1;
    sword16 t2;
    sword16 t3;
    sword16 zeta64_0;
    sword16 zeta64_1;
    sword16 zeta128;
    sword16 zeta256;
    sword32 p;

    for (j = 0; j < MLKEM_N; j += 8) {
        sword16 zeta2_0 = zetas_inv[ 0 + j / 4 + 0];
        sword16 zeta2_1 = zetas_inv[ 0 + j / 4 + 1];
        sword16 zeta4   = zetas_inv[64 + j / 8 + 0];
        sword16 r0 = r[j + 0];
        sword16 r1 = r[j + 1];
        sword16 r2 = r[j + 2];
        sword16 r3 = r[j + 3];
        sword16 r4 = r[j + 4];
        sword16 r5 = r[j + 5];
        sword16 r6 = r[j + 6];
        sword16 r7 = r[j + 7];

        p = (sword32)zeta2_0 * (sword16)(r0 - r2);
        t0 = MLKEM_MONT_RED(p);
        p = (sword32)zeta2_0 * (sword16)(r1 - r3);
        t1 = MLKEM_MONT_RED(p);
        p = (sword32)zeta2_1 * (sword16)(r4 - r6);
        t2 = MLKEM_MONT_RED(p);
        p = (sword32)zeta2_1 * (sword16)(r5 - r7);
        t3 = MLKEM_MONT_RED(p);
        r0 = (sword16)(r0 + r2);
        r1 = (sword16)(r1 + r3);
        r4 = (sword16)(r4 + r6);
        r5 = (sword16)(r5 + r7);
        r2 = t0;
        r3 = t1;
        r6 = t2;
        r7 = t3;

        p = (sword32)zeta4 * (sword16)(r0 - r4);
        t0 = MLKEM_MONT_RED(p);
        p = (sword32)zeta4 * (sword16)(r1 - r5);
        t1 = MLKEM_MONT_RED(p);
        p = (sword32)zeta4 * (sword16)(r2 - r6);
        t2 = MLKEM_MONT_RED(p);
        p = (sword32)zeta4 * (sword16)(r3 - r7);
        t3 = MLKEM_MONT_RED(p);
        r0 = MLKEM_BARRETT_RED(r0 + r4);
        r1 = MLKEM_BARRETT_RED(r1 + r5);
        r2 = (sword16)(r2 + r6);
        r3 = (sword16)(r3 + r7);
        r4 = t0;
        r5 = t1;
        r6 = t2;
        r7 = t3;

        r[j + 0] = r0;
        r[j + 1] = r1;
        r[j + 2] = r2;
        r[j + 3] = r3;
        r[j + 4] = r4;
        r[j + 5] = r5;
        r[j + 6] = r6;
        r[j + 7] = r7;
    }

    for (j = 0; j < MLKEM_N; j += 64) {
        unsigned int i;
        sword16 zeta8_0  = zetas_inv[ 96 + j / 16 + 0];
        sword16 zeta8_1  = zetas_inv[ 96 + j / 16 + 1];
        sword16 zeta8_2  = zetas_inv[ 96 + j / 16 + 2];
        sword16 zeta8_3  = zetas_inv[ 96 + j / 16 + 3];
        sword16 zeta16_0 = zetas_inv[112 + j / 32 + 0];
        sword16 zeta16_1 = zetas_inv[112 + j / 32 + 1];
        sword16 zeta32   = zetas_inv[120 + j / 64 + 0];
        for (i = 0; i < 8; i++) {
            sword16 r0 = r[j + i +  0];
            sword16 r1 = r[j + i +  8];
            sword16 r2 = r[j + i + 16];
            sword16 r3 = r[j + i + 24];
            sword16 r4 = r[j + i + 32];
            sword16 r5 = r[j + i + 40];
            sword16 r6 = r[j + i + 48];
            sword16 r7 = r[j + i + 56];

            p = (sword32)zeta8_0 * (sword16)(r0 - r1);
            t0 = MLKEM_MONT_RED(p);
            p = (sword32)zeta8_1 * (sword16)(r2 - r3);
            t1 = MLKEM_MONT_RED(p);
            p = (sword32)zeta8_2 * (sword16)(r4 - r5);
            t2 = MLKEM_MONT_RED(p);
            p = (sword32)zeta8_3 * (sword16)(r6 - r7);
            t3 = MLKEM_MONT_RED(p);
            r0 = MLKEM_BARRETT_RED(r0 + r1);
            r2 = MLKEM_BARRETT_RED(r2 + r3);
            r4 = MLKEM_BARRETT_RED(r4 + r5);
            r6 = MLKEM_BARRETT_RED(r6 + r7);
            r1 = t0;
            r3 = t1;
            r5 = t2;
            r7 = t3;

            p = (sword32)zeta16_0 * (sword16)(r0 - r2);
            t0 = MLKEM_MONT_RED(p);
            p = (sword32)zeta16_0 * (sword16)(r1 - r3);
            t1 = MLKEM_MONT_RED(p);
            p = (sword32)zeta16_1 * (sword16)(r4 - r6);
            t2 = MLKEM_MONT_RED(p);
            p = (sword32)zeta16_1 * (sword16)(r5 - r7);
            t3 = MLKEM_MONT_RED(p);
            r0 = (sword16)(r0 + r2);
            r1 = (sword16)(r1 + r3);
            r4 = (sword16)(r4 + r6);
            r5 = (sword16)(r5 + r7);
            r2 = t0;
            r3 = t1;
            r6 = t2;
            r7 = t3;

            p = (sword32)zeta32 * (sword16)(r0 - r4);
            t0 = MLKEM_MONT_RED(p);
            p = (sword32)zeta32 * (sword16)(r1 - r5);
            t1 = MLKEM_MONT_RED(p);
            p = (sword32)zeta32 * (sword16)(r2 - r6);
            t2 = MLKEM_MONT_RED(p);
            p = (sword32)zeta32 * (sword16)(r3 - r7);
            t3 = MLKEM_MONT_RED(p);
            r0 = (sword16)(r0 + r4);
            r1 = (sword16)(r1 + r5);
            r2 = (sword16)(r2 + r6);
            r3 = (sword16)(r3 + r7);
            r4 = t0;
            r5 = t1;
            r6 = t2;
            r7 = t3;

            r[j + i +  0] = r0;
            r[j + i +  8] = r1;
            r[j + i + 16] = r2;
            r[j + i + 24] = r3;
            r[j + i + 32] = r4;
            r[j + i + 40] = r5;
            r[j + i + 48] = r6;
            r[j + i + 56] = r7;
        }
    }

    zeta64_0 = zetas_inv[124];
    zeta64_1 = zetas_inv[125];
    zeta128  = zetas_inv[126];
    zeta256  = zetas_inv[127];
    for (j = 0; j < MLKEM_N / 8; j++) {
        sword16 r0 = r[j +   0];
        sword16 r1 = r[j +  32];
        sword16 r2 = r[j +  64];
        sword16 r3 = r[j +  96];
        sword16 r4 = r[j + 128];
        sword16 r5 = r[j + 160];
        sword16 r6 = r[j + 192];
        sword16 r7 = r[j + 224];

        p = (sword32)zeta64_0 * (sword16)(r0 - r2);
        t0 = MLKEM_MONT_RED(p);
        p = (sword32)zeta64_0 * (sword16)(r1 - r3);
        t1 = MLKEM_MONT_RED(p);
        p = (sword32)zeta64_1 * (sword16)(r4 - r6);
        t2 = MLKEM_MONT_RED(p);
        p = (sword32)zeta64_1 * (sword16)(r5 - r7);
        t3 = MLKEM_MONT_RED(p);
        r0 = MLKEM_BARRETT_RED(r0 + r2);
        r1 = MLKEM_BARRETT_RED(r1 + r3);
        r4 = MLKEM_BARRETT_RED(r4 + r6);
        r5 = MLKEM_BARRETT_RED(r5 + r7);
        r2 = t0;
        r3 = t1;
        r6 = t2;
        r7 = t3;

        p = (sword32)zeta128 * (sword16)(r0 - r4);
        t0 = MLKEM_MONT_RED(p);
        p = (sword32)zeta128 * (sword16)(r1 - r5);
        t1 = MLKEM_MONT_RED(p);
        p = (sword32)zeta128 * (sword16)(r2 - r6);
        t2 = MLKEM_MONT_RED(p);
        p = (sword32)zeta128 * (sword16)(r3 - r7);
        t3 = MLKEM_MONT_RED(p);
        r0 = (sword16)(r0 + r4);
        r1 = (sword16)(r1 + r5);
        r2 = (sword16)(r2 + r6);
        r3 = (sword16)(r3 + r7);
        r4 = t0;
        r5 = t1;
        r6 = t2;
        r7 = t3;

        p = (sword32)zeta256 * r0;
        r0 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r1;
        r1 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r2;
        r2 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r3;
        r3 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r4;
        r4 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r5;
        r5 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r6;
        r6 = MLKEM_MONT_RED(p);
        p = (sword32)zeta256 * r7;
        r7 = MLKEM_MONT_RED(p);

        r[j +   0] = r0;
        r[j +  32] = r1;
        r[j +  64] = r2;
        r[j +  96] = r3;
        r[j + 128] = r4;
        r[j + 160] = r5;
        r[j + 192] = r6;
        r[j + 224] = r7;
    }
#endif
}
#endif

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Multiplication of polynomials in Zq[X]/(X^2-zeta).
 *
 * Used for multiplication of elements in Rq in NTT domain.
 *
 * FIPS 203, Algorithm 12: BaseCaseMultiply(a0, a1, b0, b1, zeta)
 * Computes the product of two degree-one polynomials with respect to a
 * quadratic modulus.
 *   1: c0 <- a0.b0 + a1.b1.zeta
 *   2: c1 <- a0.b1 + a1.b0
 *   3: return (c0, c1)
 *
 * @param  [out]  r     Result polynomial.
 * @param  [in]   a     First factor.
 * @param  [in]   b     Second factor.
 * @param  [in]   zeta  Integer defining the reduction polynomial.
 */
static void mlkem_basemul(sword16* r, const sword16* a, const sword16* b,
    sword16 zeta)
{
    sword16 r0;
    sword16 a0 = a[0];
    sword16 a1 = a[1];
    sword16 b0 = b[0];
    sword16 b1 = b[1];
    sword32 p1;
    sword32 p2;

    /* Step 1 */
    p1   = (sword32)a0 * b0;
    p2   = (sword32)a1 * b1;
    r0   = MLKEM_MONT_RED(p2);
    p2   = (sword32)zeta * r0;
    p2  += p1;
    r[0] = MLKEM_MONT_RED(p2);

    /* Step 2 */
    p1   = (sword32)a0 * b1;
    p2   = (sword32)a1 * b0;
    p1  += p2;
    r[1] = MLKEM_MONT_RED(p1);
}

/* Base case multiply added into r: the products of the secret vector stay in
 * registers instead of a stack array (ISO/IEC 19790:2012 7.9.7).
 *
 * r never aliases a or b; saying so keeps the accumulate loop vectorised.
 */
static void mlkem_basemul_add(sword16* WC_RESTRICT r,
    const sword16* WC_RESTRICT a, const sword16* WC_RESTRICT b,
    sword16 zeta)
{
    sword16 r0;
    sword16 t;
    sword16 a0 = a[0];
    sword16 a1 = a[1];
    sword16 b0 = b[0];
    sword16 b1 = b[1];
    sword32 p1;
    sword32 p2;

    /* Step 1 */
    p1   = (sword32)a0 * b0;
    p2   = (sword32)a1 * b1;
    r0   = MLKEM_MONT_RED(p2);
    p2   = (sword32)zeta * r0;
    p2  += p1;
    t    = MLKEM_MONT_RED(p2);
    r[0] = (sword16)(r[0] + t);

    /* Step 2 */
    p1   = (sword32)a0 * b1;
    p2   = (sword32)a1 * b0;
    p1  += p2;
    t    = MLKEM_MONT_RED(p1);
    r[1] = (sword16)(r[1] + t);
}

/* Multiply two polynomials in NTT domain. r = a * b.
 *
 * FIPS 203, Algorithm 11: MultiplyNTTs(f_hat, g_hat)
 * Computes the product (in the ring T_q) of two NTT representations.
 *   1: for (i <- 0; i < 128; i++)
 *   2:     (h_hat[2i],h_hat[2i+1]) <-
 *              BaseCaseMultiply(f_hat[2i],f_hat[2i+1],g_hat[2i],g_hat[2i+1],
 *                               zetas^(BitRev_7(i)+1))
 *   3: end for
 *   4: return h_hat
 *
 * @param  [out]  r  Result polynomial.
 * @param  [in]   a  First polynomial multiplier.
 * @param  [in]   b  Second polynomial multiplier.
 */
static void mlkem_basemul_mont(sword16* r, const sword16* a, const sword16* b)
{
    const sword16* zeta = zetas + 64;

#if defined(WOLFSSL_MLKEM_SMALL)
    /* Two multiplications per loop. */
    unsigned int i;
    /* Step 1 */
    for (i = 0; i < MLKEM_N; i += 4, zeta++) {
        /* Step 2 */
        mlkem_basemul(r + i + 0, a + i + 0, b + i + 0, zeta[0]);
        mlkem_basemul(r + i + 2, a + i + 2, b + i + 2, (sword16)(-zeta[0]));
    }
#elif defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
    /* Four multiplications per loop. */
    unsigned int i;
    for (i = 0; i < MLKEM_N; i += 8, zeta += 2) {
        mlkem_basemul(r + i + 0, a + i + 0, b + i + 0, zeta[0]);
        mlkem_basemul(r + i + 2, a + i + 2, b + i + 2, (sword16)(-zeta[0]));
        mlkem_basemul(r + i + 4, a + i + 4, b + i + 4, zeta[1]);
        mlkem_basemul(r + i + 6, a + i + 6, b + i + 6, (sword16)(-zeta[1]));
    }
#else
    /* Eight multiplications per loop. */
    unsigned int i;
    for (i = 0; i < MLKEM_N; i += 16, zeta += 4) {
        mlkem_basemul(r + i +  0, a + i +  0, b + i +  0, zeta[0]);
        mlkem_basemul(r + i +  2, a + i +  2, b + i +  2, (sword16)(-zeta[0]));
        mlkem_basemul(r + i +  4, a + i +  4, b + i +  4, zeta[1]);
        mlkem_basemul(r + i +  6, a + i +  6, b + i +  6, (sword16)(-zeta[1]));
        mlkem_basemul(r + i +  8, a + i +  8, b + i +  8, zeta[2]);
        mlkem_basemul(r + i + 10, a + i + 10, b + i + 10, (sword16)(-zeta[2]));
        mlkem_basemul(r + i + 12, a + i + 12, b + i + 12, zeta[3]);
        mlkem_basemul(r + i + 14, a + i + 14, b + i + 14, (sword16)(-zeta[3]));
    }
#endif
}

/* Multiply two polynomials in NTT domain and add to result. r += a * b.
 *
 * FIPS 203, Algorithm 11: MultiplyNTTs(f_hat, g_hat)
 * Computes the product (in the ring T_q) of two NTT representations.
 *   1: for (i <- 0; i < 128; i++)
 *   2:     (h_hat[2i],h_hat[2i+1]) <-
 *              BaseCaseMultiply(f_hat[2i],f_hat[2i+1],g_hat[2i],g_hat[2i+1],
 *                               zetas^(BitRev_7(i)+1))
 *   3: end for
 *   4: return h_hat
 * Add h_hat to r.
 *
 * @param  [in, out]  r  Result polynomial.
 * @param  [in]       a  First polynomial multiplier.
 * @param  [in]       b  Second polynomial multiplier.
 */
static void mlkem_basemul_mont_add(sword16* WC_RESTRICT r,
    const sword16* WC_RESTRICT a, const sword16* WC_RESTRICT b)
{
    const sword16* zeta = zetas + 64;

#if defined(WOLFSSL_MLKEM_SMALL)
    /* Two multiplications per loop. */
    unsigned int i;
    for (i = 0; i < MLKEM_N; i += 4, zeta++) {
        mlkem_basemul_add(r + i + 0, a + i + 0, b + i + 0, zeta[0]);
        mlkem_basemul_add(r + i + 2, a + i + 2, b + i + 2,
            (sword16)(-zeta[0]));
    }
#elif defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
    /* Four multiplications per loop. */
    unsigned int i;
    for (i = 0; i < MLKEM_N; i += 8, zeta += 2) {
        mlkem_basemul_add(r + i + 0, a + i + 0, b + i + 0, zeta[0]);
        mlkem_basemul_add(r + i + 2, a + i + 2, b + i + 2,
            (sword16)(-zeta[0]));
        mlkem_basemul_add(r + i + 4, a + i + 4, b + i + 4, zeta[1]);
        mlkem_basemul_add(r + i + 6, a + i + 6, b + i + 6,
            (sword16)(-zeta[1]));
    }
#else
    /* Eight multiplications per loop. */
    unsigned int i;
    for (i = 0; i < MLKEM_N; i += 16, zeta += 4) {
        mlkem_basemul_add(r + i + 0, a + i + 0, b + i + 0, zeta[0]);
        mlkem_basemul_add(r + i + 2, a + i + 2, b + i + 2,
            (sword16)(-zeta[0]));
        mlkem_basemul_add(r + i + 4, a + i + 4, b + i + 4, zeta[1]);
        mlkem_basemul_add(r + i + 6, a + i + 6, b + i + 6,
            (sword16)(-zeta[1]));
        mlkem_basemul_add(r + i + 8, a + i + 8, b + i + 8, zeta[2]);
        mlkem_basemul_add(r + i + 10, a + i + 10, b + i + 10,
            (sword16)(-zeta[2]));
        mlkem_basemul_add(r + i + 12, a + i + 12, b + i + 12, zeta[3]);
        mlkem_basemul_add(r + i + 14, a + i + 14, b + i + 14,
            (sword16)(-zeta[3]));
    }
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if (!defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM)) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Pointwise multiply elements of a and b, into r, and multiply by 2^-16.
 *
 * @param  [out]  r  Result polynomial.
 * @param  [in]   a  First vector polynomial to multiply with.
 * @param  [in]   b  Second vector polynomial to multiply with.
 * @param  [in]   k  Number of polynomials in vector.
 */
static void mlkem_pointwise_acc_mont(sword16* r, const sword16* a,
    const sword16* b, unsigned int k)
{
    unsigned int i;

    mlkem_basemul_mont(r, a, b);
#ifdef WOLFSSL_MLKEM_SMALL
    for (i = 1; i < k; ++i) {
        mlkem_basemul_mont_add(r, a + i * MLKEM_N, b + i * MLKEM_N);
    }
#else
    for (i = 1; i < k - 1; ++i) {
        mlkem_basemul_mont_add(r, a + i * MLKEM_N, b + i * MLKEM_N);
    }
    mlkem_basemul_mont_add(r, a + (k - 1) * MLKEM_N, b + (k - 1) * MLKEM_N);
#endif
}
#endif /* (!WOLFSSL_MLKEM_NO_MAKE_KEY && !WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) ||
        * !WOLFSSL_MLKEM_NO_ENCAPSULATE || !WOLFSSL_MLKEM_NO_DECAPSULATE */

/******************************************************************************/

/* Initialize ML-KEM implementation.
 */
void mlkem_init(void)
{
#if defined(USE_INTEL_SPEEDUP) || (defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM))
    cpuid_get_flags_ex(&cpuid_flags);
#endif
}

/******************************************************************************/

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)

/* The three-way Keccak helpers have a NEON implementation and one using the
 * SHA-3 crypto extension instructions (EOR3/RAX1/XAR/BCAX). Those instructions
 * are OPTIONAL in ARMv8.2 and are absent on Cortex-A55 parts such as the NXP
 * i.MX95, so the choice has to be made from the CPU ID flags at run time -- the
 * same way sha3.c selects between BlockSha3_crypto and BlockSha3_base.
 * Selecting at build time made ML-KEM abort with SIGILL on any aarch64 CPU
 * without FEAT_SHA3 whenever wolfSSL was configured
 * --enable-armasm=sha3-crypto, even though SHA-3 itself fell back correctly.
 */
#ifdef WOLFSSL_ARMASM_CRYPTO_SHA3

static void mlkem_sha3_blocksx3(word64* state)
{
    if (IS_AARCH64_SHA3(mlkem_poly_cpuid_flags())) {
        sha3_blocksx3_crypto(state);
    }
    else {
        sha3_blocksx3_neon(state);
    }
}

static void mlkem_shake128_blocksx3_seed(word64* state, byte* seed)
{
    if (IS_AARCH64_SHA3(mlkem_poly_cpuid_flags())) {
        sha3_128_blocksx3_seed_crypto(state, seed);
    }
    else {
        sha3_128_blocksx3_seed_neon(state, seed);
    }
}

static void mlkem_shake256_blocksx3_seed(word64* state, byte* seed)
{
    if (IS_AARCH64_SHA3(mlkem_poly_cpuid_flags())) {
        sha3_256_blocksx3_seed_crypto(state, seed);
    }
    else {
        sha3_256_blocksx3_seed_neon(state, seed);
    }
}

#else

#define mlkem_sha3_blocksx3             sha3_blocksx3_neon
#define mlkem_shake128_blocksx3_seed    sha3_128_blocksx3_seed_neon
#define mlkem_shake256_blocksx3_seed    sha3_256_blocksx3_seed_neon

#endif /* WOLFSSL_ARMASM_CRYPTO_SHA3 */

#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
/* Generate a public-private key pair from randomly generated data.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   16: s_hat <- NTT(s)
 *   17: e_hat <- NTT(e)
 *   18: t_hat <- A_hat o s_hat + e_hat
 *   ...
 *
 * @param  [in, out]  s  Private key vector of polynomials.
 * @param  [out]      t  Public key vector of polynomials.
 * @param  [in, out]  e  Error values as a vector of polynomials. Modified.
 * @param  [in]       a  Random values in an array of vectors of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
int mlkem_keygen(sword16* s, sword16* t, sword16* e, const sword16* a, int k)
{
    int i;
    /* Every routine below is NEON asm (armv8-mlkem-asm.S): one claim. */
    int svr_ret = SAVE_VECTOR_REGISTERS2();
    if (svr_ret != 0) {
        return svr_ret;
    }

#ifndef WOLFSSL_AARCH64_NO_SQRDMLSH
    if (IS_AARCH64_RDM(mlkem_poly_cpuid_flags())) {
        /* Transform private key. All of result used in public key calculation.
         * Step 16: s_hat = NTT(s) */
        for (i = 0; i < k; ++i) {
            mlkem_ntt_sqrdmlsh(s + i * MLKEM_N);
        }

        /* For each polynomial in the vectors.
         * Step 17, Step 18: Calculate public from A_hat, s_hat and e_hat. */
        for (i = 0; i < k; ++i) {
            /* Multiply a by private into public polynomial.
             * Step 18: ... A_hat o s_hat ... */
            mlkem_pointwise_acc_mont(t + i * MLKEM_N, a + i * k * MLKEM_N, s,
                (unsigned int)k);
            /* Convert public polynomial to Montgomery form.
             * Step 18: ... MontRed(A_hat o s_hat) ... */
            mlkem_to_mont_sqrdmlsh(t + i * MLKEM_N);
            /* Transform error values polynomial.
             * Step 17: e_hat = NTT(e) */
            mlkem_ntt_sqrdmlsh(e + i * MLKEM_N);
            /* Add errors to public key and reduce.
             * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
            mlkem_add_reduce(t + i * MLKEM_N, e + i * MLKEM_N);
        }
    }
    else
#endif
    {
        /* Transform private key. All of result used in public key calculation.
         * Step 16: s_hat = NTT(s) */
        for (i = 0; i < k; ++i) {
            mlkem_ntt(s + i * MLKEM_N);
        }

        /* For each polynomial in the vectors.
         * Step 17, Step 18: Calculate public from A_hat, s_hat and e_hat. */
        for (i = 0; i < k; ++i) {
            /* Multiply a by private into public polynomial.
             * Step 18: ... A_hat o s_hat ... */
            mlkem_pointwise_acc_mont(t + i * MLKEM_N, a + i * k * MLKEM_N, s,
                (unsigned int)k);
            /* Convert public polynomial to Montgomery form.
             * Step 18: ... MontRed(A_hat o s_hat) ... */
            mlkem_to_mont(t + i * MLKEM_N);
            /* Transform error values polynomial.
             * Step 17: e_hat = NTT(e) */
            mlkem_ntt(e + i * MLKEM_N);
            /* Add errors to public key and reduce.
             * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
            mlkem_add_reduce(t + i * MLKEM_N, e + i * MLKEM_N);
        }
    }
    RESTORE_VECTOR_REGISTERS();
    return 0;
}
#endif /* WOLFSSL_MLKEM_NO_MAKE_KEY */

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Encapsulate message.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE, m, r)
 *   ...
 *   Step 18: y_hat <- NTT(y)
 *   Step 19: u <- InvNTT(A_hat_trans o y_hat) + e_1
 *   ...
 *   Step 21: v <- InvNTT(t_hat_trans o y_hat) + e_2 + mu
 *   ...
 *
 * @param  [in]       t   Public key vector of polynomials.
 * @param  [out]      u   Vector of polynomials.
 * @param  [out]      v   Polynomial.
 * @param  [in]       a   Array of vector of polynomials.
 * @param  [in, out]  y   Vector of polynomials.
 * @param  [in]       e1  Error Vector of polynomials.
 * @param  [in]       e2  Error polynomial.
 * @param  [in]       m   Message polynomial.
 * @param  [in]       k   Number of polynomials in vector.
 */
int mlkem_encapsulate(const sword16* t, sword16* u, sword16* v,
    const sword16* a, sword16* y, const sword16* e1, const sword16* e2,
    const sword16* m, int k)
{
    int i;
    /* Every routine below is NEON asm (armv8-mlkem-asm.S): one claim. */
    int svr_ret = SAVE_VECTOR_REGISTERS2();
    if (svr_ret != 0) {
        return svr_ret;
    }

#ifndef WOLFSSL_AARCH64_NO_SQRDMLSH
    if (IS_AARCH64_RDM(mlkem_poly_cpuid_flags())) {
        /* Transform y. All of result used in calculation of u and v.
         * Step 18: y_hat <- NTT(y) */
        for (i = 0; i < k; ++i) {
            mlkem_ntt_sqrdmlsh(y + i * MLKEM_N);
        }

        /* For each polynomial in the vectors.
         * Step 19: u <- InvNTT(A_hat_trans o y_hat) + e_1 */
        for (i = 0; i < k; ++i) {
            /* Multiply at by y into u polynomial.
             * Step 19: ... A_hat_trans o y_hat ... */
            mlkem_pointwise_acc_mont(u + i * MLKEM_N, a + i * k * MLKEM_N, y,
                (unsigned int)k);
            /* Inverse transform u polynomial.
             * Step 19: ... InvNTT(A_hat_trans o y_hat) ... */
            mlkem_invntt_sqrdmlsh(u + i * MLKEM_N);
            /* Add errors to u and reduce.
             * Step 19: u <- InvNTT(A_hat_trans o y_hat) + e_1 */
            mlkem_add_reduce(u + i * MLKEM_N, e1 + i * MLKEM_N);
        }

        /* Multiply public key by y into v polynomial.
         * Step 21: ... t_hat_trans o y_hat ... */
        mlkem_pointwise_acc_mont(v, t, y, (unsigned int)k);
        /* Inverse transform v.
         * Step 21: ... InvNTT(t_hat_trans o y_hat) ... */
        mlkem_invntt_sqrdmlsh(v);
    }
    else
#endif
    {
        /* Transform y. All of result used in calculation of u and v.
         * Step 18: y_hat <- NTT(y) */
        for (i = 0; i < k; ++i) {
            mlkem_ntt(y + i * MLKEM_N);
        }

        /* For each polynomial in the vectors.
         * Step 19: u <- InvNTT(A_hat_trans o y_hat) + e_1 */
        for (i = 0; i < k; ++i) {
            /* Multiply at by y into u polynomial.
             * Step 19: ... A_hat_trans o y_hat ... */
            mlkem_pointwise_acc_mont(u + i * MLKEM_N, a + i * k * MLKEM_N, y,
                (unsigned int)k);
            /* Inverse transform u polynomial.
             * Step 19: ... InvNTT(A_hat_trans o y_hat) ... */
            mlkem_invntt(u + i * MLKEM_N);
            /* Add errors to u and reduce.
             * Step 19: u <- InvNTT(A_hat_trans o y_hat) + e_1 */
            mlkem_add_reduce(u + i * MLKEM_N, e1 + i * MLKEM_N);
        }

        /* Multiply public key by y into v polynomial.
         * Step 21: ... t_hat_trans o y_hat ... */
        mlkem_pointwise_acc_mont(v, t, y, (unsigned int)k);
        /* Inverse transform v.
         * Step 21: ... InvNTT(t_hat_trans o y_hat) ... */
        mlkem_invntt(v);
    }
    /* Add errors and message to v and reduce.
     * Step 21: v <- InvNTT(t_hat_trans o y_hat) + e_2 + mu */
    mlkem_add3_reduce(v, e2, m);
    RESTORE_VECTOR_REGISTERS();
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_ENCAPSULATE || !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Decapsulate message.
 *
 * FIPS 203, Algorithm 15: K-PKE.Decrypt(dk_PKE,c)
 * Uses the decryption key to decrypt a ciphertext.
 *   ...
 *   6: w <- v' - InvNTT(s_hat_trans o NTT(u'))
 *   ...
 *
 * @param  [in]       s  Decryption key as vector of polynomials.
 * @param  [out]      w  Message polynomial.
 * @param  [in, out]  u  Vector of polynomials containing error.
 * @param  [in]       v  Encapsulated message polynomial.
 * @param  [in]       k  Number of polynomials in vector.
 */
int mlkem_decapsulate(const sword16* s, sword16* w, sword16* u,
    const sword16* v, int k)
{
    int i;
    /* Every routine below is NEON asm (armv8-mlkem-asm.S): one claim. */
    int svr_ret = SAVE_VECTOR_REGISTERS2();
    if (svr_ret != 0) {
        return svr_ret;
    }

#ifndef WOLFSSL_AARCH64_NO_SQRDMLSH
    if (IS_AARCH64_RDM(mlkem_poly_cpuid_flags())) {
        /* Transform u. All of result used in calculation of w.
         * Step 6: ... NTT(u') */
        for (i = 0; i < k; ++i) {
            mlkem_ntt_sqrdmlsh(u + i * MLKEM_N);
        }

        /* Multiply private key by u into w polynomial.
         * Step 6: ... s_hat_trans o NTT(u') */
        mlkem_pointwise_acc_mont(w, s, u, (unsigned int)k);
        /* Inverse transform w.
         * Step 6: ... InvNTT(s_hat_trans o NTT(u')) */
        mlkem_invntt_sqrdmlsh(w);
    }
    else
#endif
    {
        /* Transform u. All of result used in calculation of w.
         * Step 6: ... NTT(u') */
        for (i = 0; i < k; ++i) {
            mlkem_ntt(u + i * MLKEM_N);
        }

        /* Multiply private key by u into w polynomial.
         * Step 6: ... s_hat_trans o NTT(u') */
        mlkem_pointwise_acc_mont(w, s, u, (unsigned int)k);
        /* Inverse transform w.
         * Step 6: ... InvNTT(s_hat_trans o NTT(u')) */
        mlkem_invntt(w);
    }
    /* Subtract errors (in w) out of v and reduce into w.
     * Step 6: w <- v' - InvNTT(s_hat_trans o NTT(u')) */
    mlkem_rsub_reduce(w, v);
    RESTORE_VECTOR_REGISTERS();
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */

#else

#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY

#if !defined(WOLFSSL_MLKEM_SMALL) && !defined(WOLFSSL_MLKEM_NO_LARGE_CODE) && \
    !defined(MLKEM_RISCV_POLY_OPS)
/* Number-Theoretic Transform.
 *
 * FIPS 203, Algorithm 9: NTT(f)
 * Computes the NTT representation f_hat of the given polynomial f element of
 * R_q.
 *   1: f_hat <- f
 *   2: i <- 1
 *   3: for (len <- 128; len >= 2; len <- len/2)
 *   4:     for (start <- 0; start < 256; start <- start + 2.len)
 *   5:         zeta <- zetas^BitRev_7(i) mod q
 *   6:         i <- i + 1
 *   7:         for (j <- start; j < start + len; j++)
 *   8:             t <- zeta.f[j+len]
 *   9:             f_hat[j+len] <- f_hat[j] - t
 *  10:             f_hat[j] <- f_hat[j] + t
 *  11:         end for
 *  12:     end for
 *  13: end for
 *  14: return f_hat
 *
 * @param [in, out]  r  Polynomial to transform.
 * @param [in, out]  a  Polynomial to add NTT result to.
 */
static void mlkem_ntt_add_to(sword16* r, sword16* a)
{
#if defined(WOLFSSL_MLKEM_NTT_UNROLL)
    /* Unroll len loop (Step 3). */
    unsigned int k = 1;
    unsigned int j;
    unsigned int start;
    sword16 zeta = zetas[k++];

    /* len = 128 */
    for (j = 0; j < MLKEM_N / 2; ++j) {
        sword32 p = (sword32)zeta * r[j + MLKEM_N / 2];
        sword16 t = MLKEM_MONT_RED(p);
        sword16 rj = r[j];
        r[j + MLKEM_N / 2] = rj - t;
        r[j] = rj + t;
    }
    /* len = 64 */
    for (start = 0; start < MLKEM_N; start += 2 * 64) {
        zeta = zetas[k++];
        for (j = 0; j < 64; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 64];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 64] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 32 */
    for (start = 0; start < MLKEM_N; start += 2 * 32) {
        zeta = zetas[k++];
        for (j = 0; j < 32; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 32];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 32] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 16 */
    for (start = 0; start < MLKEM_N; start += 2 * 16) {
        zeta = zetas[k++];
        for (j = 0; j < 16; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 16];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 16] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 8 */
    for (start = 0; start < MLKEM_N; start += 2 * 8) {
        zeta = zetas[k++];
        for (j = 0; j < 8; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 8];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 8] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 4 */
    for (start = 0; start < MLKEM_N; start += 2 * 4) {
        zeta = zetas[k++];
        for (j = 0; j < 4; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 4];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 4] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* len = 2 */
    for (start = 0; start < MLKEM_N; start += 2 * 2) {
        zeta = zetas[k++];
        for (j = 0; j < 2; ++j) {
            sword32 p = (sword32)zeta * r[start + j + 2];
            sword16 t = MLKEM_MONT_RED(p);
            sword16 rj = r[start + j];
            r[start + j + 2] = rj - t;
            r[start + j] = rj + t;
        }
    }
    /* Reduce coefficients with quick algorithm. */
    for (j = 0; j < MLKEM_N; ++j) {
        sword16 t = a[j] + r[j];
        a[j] = MLKEM_BARRETT_RED(t);
    }
#else /* !WOLFSSL_MLKEM_NTT_UNROLL */
    /* Unroll len (2, 3, 2) and start loops. */
    unsigned int j;
    sword16 t0;
    sword16 t1;
    sword16 t2;
    sword16 t3;

    /* len = 128,64 */
    sword16 zeta128 = zetas[1];
    sword16 zeta64_0 = zetas[2];
    sword16 zeta64_1 = zetas[3];
    for (j = 0; j < MLKEM_N / 8; j++) {
        sword16 r0 = r[j +   0];
        sword16 r1 = r[j +  32];
        sword16 r2 = r[j +  64];
        sword16 r3 = r[j +  96];
        sword16 r4 = r[j + 128];
        sword16 r5 = r[j + 160];
        sword16 r6 = r[j + 192];
        sword16 r7 = r[j + 224];

        t0 = MLKEM_MONT_RED((sword32)zeta128 * r4);
        t1 = MLKEM_MONT_RED((sword32)zeta128 * r5);
        t2 = MLKEM_MONT_RED((sword32)zeta128 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta128 * r7);
        r4 = (sword16)(r0 - t0);
        r5 = (sword16)(r1 - t1);
        r6 = (sword16)(r2 - t2);
        r7 = (sword16)(r3 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r2 = (sword16)(r2 + t2);
        r3 = (sword16)(r3 + t3);

        t0 = MLKEM_MONT_RED((sword32)zeta64_0 * r2);
        t1 = MLKEM_MONT_RED((sword32)zeta64_0 * r3);
        t2 = MLKEM_MONT_RED((sword32)zeta64_1 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta64_1 * r7);
        r2 = (sword16)(r0 - t0);
        r3 = (sword16)(r1 - t1);
        r6 = (sword16)(r4 - t2);
        r7 = (sword16)(r5 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r4 = (sword16)(r4 + t2);
        r5 = (sword16)(r5 + t3);

        r[j +   0] = r0;
        r[j +  32] = r1;
        r[j +  64] = r2;
        r[j +  96] = r3;
        r[j + 128] = r4;
        r[j + 160] = r5;
        r[j + 192] = r6;
        r[j + 224] = r7;
    }

    /* len = 32,16,8 */
    for (j = 0; j < MLKEM_N; j += 64) {
        unsigned int i;
        sword16 zeta32   = zetas[ 4 + j / 64 + 0];
        sword16 zeta16_0 = zetas[ 8 + j / 32 + 0];
        sword16 zeta16_1 = zetas[ 8 + j / 32 + 1];
        sword16 zeta8_0  = zetas[16 + j / 16 + 0];
        sword16 zeta8_1  = zetas[16 + j / 16 + 1];
        sword16 zeta8_2  = zetas[16 + j / 16 + 2];
        sword16 zeta8_3  = zetas[16 + j / 16 + 3];
        for (i = 0; i < 8; i++) {
            sword16 r0 = r[j + i +  0];
            sword16 r1 = r[j + i +  8];
            sword16 r2 = r[j + i + 16];
            sword16 r3 = r[j + i + 24];
            sword16 r4 = r[j + i + 32];
            sword16 r5 = r[j + i + 40];
            sword16 r6 = r[j + i + 48];
            sword16 r7 = r[j + i + 56];

            t0 = MLKEM_MONT_RED((sword32)zeta32 * r4);
            t1 = MLKEM_MONT_RED((sword32)zeta32 * r5);
            t2 = MLKEM_MONT_RED((sword32)zeta32 * r6);
            t3 = MLKEM_MONT_RED((sword32)zeta32 * r7);
            r4 = (sword16)(r0 - t0);
            r5 = (sword16)(r1 - t1);
            r6 = (sword16)(r2 - t2);
            r7 = (sword16)(r3 - t3);
            r0 = (sword16)(r0 + t0);
            r1 = (sword16)(r1 + t1);
            r2 = (sword16)(r2 + t2);
            r3 = (sword16)(r3 + t3);

            t0 = MLKEM_MONT_RED((sword32)zeta16_0 * r2);
            t1 = MLKEM_MONT_RED((sword32)zeta16_0 * r3);
            t2 = MLKEM_MONT_RED((sword32)zeta16_1 * r6);
            t3 = MLKEM_MONT_RED((sword32)zeta16_1 * r7);
            r2 = (sword16)(r0 - t0);
            r3 = (sword16)(r1 - t1);
            r6 = (sword16)(r4 - t2);
            r7 = (sword16)(r5 - t3);
            r0 = (sword16)(r0 + t0);
            r1 = (sword16)(r1 + t1);
            r4 = (sword16)(r4 + t2);
            r5 = (sword16)(r5 + t3);

            t0 = MLKEM_MONT_RED((sword32)zeta8_0 * r1);
            t1 = MLKEM_MONT_RED((sword32)zeta8_1 * r3);
            t2 = MLKEM_MONT_RED((sword32)zeta8_2 * r5);
            t3 = MLKEM_MONT_RED((sword32)zeta8_3 * r7);
            r1 = (sword16)(r0 - t0);
            r3 = (sword16)(r2 - t1);
            r5 = (sword16)(r4 - t2);
            r7 = (sword16)(r6 - t3);
            r0 = (sword16)(r0 + t0);
            r2 = (sword16)(r2 + t1);
            r4 = (sword16)(r4 + t2);
            r6 = (sword16)(r6 + t3);

            r[j + i +  0] = r0;
            r[j + i +  8] = r1;
            r[j + i + 16] = r2;
            r[j + i + 24] = r3;
            r[j + i + 32] = r4;
            r[j + i + 40] = r5;
            r[j + i + 48] = r6;
            r[j + i + 56] = r7;
        }
    }

    /* len = 4,2 and Final reduction */
    for (j = 0; j < MLKEM_N; j += 8) {
        sword16 zeta4  = zetas[32 + j / 8 + 0];
        sword16 zeta2_0 = zetas[64 + j / 4 + 0];
        sword16 zeta2_1 = zetas[64 + j / 4 + 1];
        sword16 r0 = r[j + 0];
        sword16 r1 = r[j + 1];
        sword16 r2 = r[j + 2];
        sword16 r3 = r[j + 3];
        sword16 r4 = r[j + 4];
        sword16 r5 = r[j + 5];
        sword16 r6 = r[j + 6];
        sword16 r7 = r[j + 7];

        t0 = MLKEM_MONT_RED((sword32)zeta4 * r4);
        t1 = MLKEM_MONT_RED((sword32)zeta4 * r5);
        t2 = MLKEM_MONT_RED((sword32)zeta4 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta4 * r7);
        r4 = (sword16)(r0 - t0);
        r5 = (sword16)(r1 - t1);
        r6 = (sword16)(r2 - t2);
        r7 = (sword16)(r3 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r2 = (sword16)(r2 + t2);
        r3 = (sword16)(r3 + t3);

        t0 = MLKEM_MONT_RED((sword32)zeta2_0 * r2);
        t1 = MLKEM_MONT_RED((sword32)zeta2_0 * r3);
        t2 = MLKEM_MONT_RED((sword32)zeta2_1 * r6);
        t3 = MLKEM_MONT_RED((sword32)zeta2_1 * r7);
        r2 = (sword16)(r0 - t0);
        r3 = (sword16)(r1 - t1);
        r6 = (sword16)(r4 - t2);
        r7 = (sword16)(r5 - t3);
        r0 = (sword16)(r0 + t0);
        r1 = (sword16)(r1 + t1);
        r4 = (sword16)(r4 + t2);
        r5 = (sword16)(r5 + t3);

        r0 = (sword16)(r0 + a[j + 0]);
        r1 = (sword16)(r1 + a[j + 1]);
        r2 = (sword16)(r2 + a[j + 2]);
        r3 = (sword16)(r3 + a[j + 3]);
        r4 = (sword16)(r4 + a[j + 4]);
        r5 = (sword16)(r5 + a[j + 5]);
        r6 = (sword16)(r6 + a[j + 6]);
        r7 = (sword16)(r7 + a[j + 7]);

        a[j + 0] = MLKEM_BARRETT_RED(r0);
        a[j + 1] = MLKEM_BARRETT_RED(r1);
        a[j + 2] = MLKEM_BARRETT_RED(r2);
        a[j + 3] = MLKEM_BARRETT_RED(r3);
        a[j + 4] = MLKEM_BARRETT_RED(r4);
        a[j + 5] = MLKEM_BARRETT_RED(r5);
        a[j + 6] = MLKEM_BARRETT_RED(r6);
        a[j + 7] = MLKEM_BARRETT_RED(r7);
    }
#endif /* !WOLFSSL_MLKEM_NTT_UNROLL */
}
#endif /* !WOLFSSL_MLKEM_SMALL && !WOLFSSL_MLKEM_NO_LARGE_CODE */

#ifndef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
/* Generate a public-private key pair from randomly generated data.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   16: s_hat <- NTT(s)
 *   17: e_hat <- NTT(e)
 *   18: t_hat <- A_hat o s_hat + e_hat
 *   ...
 *
 * @param  [in, out]  s  Private key vector of polynomials.
 * @param  [out]      t  Public key vector of polynomials.
 * @param  [in, out]  e  Error values as a vector of polynomials. Modified.
 * @param  [in]       a  Random values in an array of vectors of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
static void mlkem_keygen_c(sword16* s, sword16* t, sword16* e, const sword16* a,
    int k)
{
    int i;

    /* Transform private key. All of result used in public key calculation
     * Step 16: s_hat = NTT(s) */
    for (i = 0; i < k; ++i) {
        mlkem_ntt(s + i * MLKEM_N);
    }

    /* For each polynomial in the vectors.
     * Step 17, Step 18: Calculate public from A_hat, s_hat and e_hat. */
    for (i = 0; i < k; ++i) {
#ifndef MLKEM_RISCV_POLY_OPS
        int j;
#endif

        /* Multiply a by private into public polynomial.
         * Step 18: ... A_hat o s_hat ... */
        mlkem_pointwise_acc_mont(t + i * MLKEM_N, a + i * k * MLKEM_N, s,
            (unsigned int)k);
        /* Convert public polynomial to Montgomery form.
         * Step 18: ... MontRed(A_hat o s_hat) ... */
#ifdef MLKEM_RISCV_POLY_OPS
        mlkem_riscv64_to_mont(t + i * MLKEM_N);
#else
        for (j = 0; j < MLKEM_N; ++j) {
            sword32 n = t[i * MLKEM_N + j] * (sword32)MLKEM_F;
            t[i * MLKEM_N + j] = MLKEM_MONT_RED(n);
        }
#endif
        /* Transform error values polynomial.
         * Step 17: e_hat = NTT(e) */
#if defined(MLKEM_RISCV_POLY_OPS)
        mlkem_ntt(e + i * MLKEM_N);
        /* Add errors to public key and reduce.
         * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
        mlkem_riscv64_add_reduce(t + i * MLKEM_N, e + i * MLKEM_N);
#elif defined(WOLFSSL_MLKEM_SMALL) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
        mlkem_ntt(e + i * MLKEM_N);
        /* Add errors to public key and reduce.
         * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
        for (j = 0; j < MLKEM_N; ++j) {
            sword16 n = (sword16)(t[i * MLKEM_N + j] + e[i * MLKEM_N + j]);
            t[i * MLKEM_N + j] = MLKEM_BARRETT_RED(n);
        }
#else
        /* Add errors to public key and reduce.
         * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
        mlkem_ntt_add_to(e + i * MLKEM_N, t + i * MLKEM_N);
#endif
    }
}

/* Generate a public-private key pair from randomly generated data.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   16: s_hat <- NTT(s)
 *   17: e_hat <- NTT(e)
 *   18: t_hat <- A_hat o s_hat + e_hat
 *   ...
 *
 * @param  [in, out]  s  Private key vector of polynomials.
 * @param  [out]      t  Public key vector of polynomials.
 * @param  [in, out]  e  Error values as a vector of polynomials. Modified.
 * @param  [in]       a  Random values in an array of vectors of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
int mlkem_keygen(sword16* s, sword16* t, sword16* e, const sword16* a, int k)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        /* Alg 13: Steps 16-18 */
        mlkem_keygen_avx512(s, t, e, a, k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        /* Alg 13: Steps 16-18 */
        mlkem_keygen_avx2(s, t, e, a, k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        /* Alg 13: Steps 16-18 */
        mlkem_keygen_c(s, t, e, a, k);
    }

    return 0;
}

#else /* WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM */

/* Generate a public-private key pair from randomly generated data.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   3: for (i <- 0; i < k; i++)                         > generate matrix A_hat
 *   ... (generate A[i])
 *   7: end for
 *   ...
 *  13:      e[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 *  16: s_hat <- NTT(s)
 *  17: e_hat <- NTT(e)
 *  18: t_hat <- A_hat o s_hat + e_hat
 *   ...
 *
 * Split into mlkem_keygen_ntt_priv(), run once, and mlkem_keygen_seeds_row(),
 * run for each row of the public vector, so a non-blocking caller can yield
 * between rows. On a row failure the caller wipes t.
 */

/* Transform the private vector in place. All of the result is used in the
 * public key calculation. Step 16: s_hat = NTT(s). Runs once, before the
 * per-row loop; a non-blocking caller must not repeat it.
 *
 * @param  [in, out]  s  Private key vector of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
void mlkem_keygen_ntt_priv(sword16* s, int k)
{
    int i;

    for (i = 0; i < k; ++i) {
        mlkem_ntt(s + i * MLKEM_N);
    }
}

/* One row of public key generation. Step 17, Step 18: calculate public vector
 * polynomial i from A_hat, s_hat and e_hat. s must already be NTT transformed
 * by mlkem_keygen_ntt_priv(). On failure t is left for the caller to wipe.
 *
 * @param  [in]       s      Private key vector of polynomials, NTT form.
 * @param  [out]      t      Public key vector of polynomials.
 * @param  [in, out]  prf    XOF object.
 * @param  [out]      tp     Temporary polynomial. Must not alias s or t.
 * @param  [out]      cacheA Matrix to keep the generated A in. May be NULL.
 * @param  [in]       k      Number of polynomials in vector.
 * @param  [in]       rho    Random seed to generate matrix A from.
 * @param  [in, out]  sigma  Random seed to generate noise from.
 * @param  [in]       i      Row to calculate.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 * @return  Other negative value when a hash error occurred.
 */
int mlkem_keygen_seeds_row(sword16* s, sword16* t, MLKEM_PRF_T* prf,
    sword16* tp, sword16* cacheA, int k, byte* rho, byte* sigma, int i)
{
    int ret;
#ifndef MLKEM_RISCV_POLY_OPS
    int j;
#endif
    sword16* e = tp;
    sword16* a = (cacheA != NULL) ? cacheA : tp;
    unsigned int aStride = (cacheA != NULL) ? MLKEM_N : 0;

    /* Generate a vector of matrix A, a polynomial at a time, multiplying
     * each into the public polynomial.
     * Steps 4-6: generate A[i]
     * Step 18: ... A_hat o s_hat ... */
    ret = mlkem_gen_matrix_i_acc(prf, t + i * MLKEM_N,
        a + (unsigned int)i * (unsigned int)k * aStride, aStride, s, k,
        rho, i, 0);
    if (ret == 0) {
        /* Convert public polynomial to Montgomery form.
         * Step 18: ... MontRed(A_hat o s_hat) ... */
#ifdef MLKEM_RISCV_POLY_OPS
        mlkem_riscv64_to_mont(t + i * MLKEM_N);
#else
        for (j = 0; j < MLKEM_N; ++j) {
            sword32 n = t[i * MLKEM_N + j] * (sword32)MLKEM_F;
            t[i * MLKEM_N + j] = MLKEM_MONT_RED(n);
        }
#endif

        /* Generate noise using PRF.
         * Step 13: e[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N)) */
        ret = mlkem_get_noise_i(prf, k, e, sigma, i, 1);
    }
    if (ret == 0) {
        /* Transform error values polynomial.
         * Step 17: e_hat = NTT(e) */
#if defined(MLKEM_RISCV_POLY_OPS)
        mlkem_ntt(e);
        /* Add errors to public key and reduce.
         * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
        mlkem_riscv64_add_reduce(t + i * MLKEM_N, e);
#elif defined(WOLFSSL_MLKEM_SMALL) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
        mlkem_ntt(e);
        /* Add errors to public key and reduce.
         * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
        for (j = 0; j < MLKEM_N; ++j) {
            sword16 n = (sword16)(t[i * MLKEM_N + j] + e[j]);
            t[i * MLKEM_N + j] = MLKEM_BARRETT_RED(n);
        }
#else
        /* Add errors to public key and reduce.
         * Step 18: t_hat = BarrettRed(MontRed(A_hat o s_hat) + e_hat) */
        mlkem_ntt_add_to(e, t + i * MLKEM_N);
#endif
    }

    return ret;
}

#endif /* WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM */
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY */

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
/* Encapsulate message.
 *
 * @param  [in]       pub  Public key vector of polynomials.
 * @param  [out]      u    Vector of polynomials.
 * @param  [out]      v    Polynomial.
 * @param  [in]       a    Array of vector of polynomials.
 * @param  [in, out]  y    Vector of polynomials.
 * @param  [in]       e1   Error Vector of polynomials.
 * @param  [in]       e2   Error polynomial.
 * @param  [in]       m    Message polynomial.
 * @param  [in]       k    Number of polynomials in vector.
 */
static void mlkem_encapsulate_c(const sword16* pub, sword16* u, sword16* v,
    const sword16* a, sword16* y, const sword16* e1, const sword16* e2,
    const sword16* m, int k)
{
    int i;

    /* Transform y. All of result used in calculation of u and v. */
    for (i = 0; i < k; ++i) {
        mlkem_ntt(y + i * MLKEM_N);
    }

    /* For each polynomial in the vectors. */
    for (i = 0; i < k; ++i) {
        int j;

        /* Multiply at by y into u polynomial. */
        mlkem_pointwise_acc_mont(u + i * MLKEM_N, a + i * k * MLKEM_N, y,
            (unsigned int)k);
        /* Inverse transform u polynomial. */
        mlkem_invntt(u + i * MLKEM_N);
        /* Add errors to u and reduce. */
#if defined(MLKEM_RISCV_POLY_OPS)
        mlkem_riscv64_add_reduce(u + i * MLKEM_N, e1 + i * MLKEM_N);
        (void)j;
#elif defined(WOLFSSL_MLKEM_SMALL) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
        for (j = 0; j < MLKEM_N; ++j) {
            sword16 t = (sword16)(u[i * MLKEM_N + j] + e1[i * MLKEM_N + j]);
            u[i * MLKEM_N + j] = MLKEM_BARRETT_RED(t);
        }
#else
        for (j = 0; j < MLKEM_N; j += 8) {
            sword16 t0 = (sword16)(u[i * MLKEM_N + j + 0] +
                                   e1[i * MLKEM_N + j + 0]);
            sword16 t1 = (sword16)(u[i * MLKEM_N + j + 1] +
                                   e1[i * MLKEM_N + j + 1]);
            sword16 t2 = (sword16)(u[i * MLKEM_N + j + 2] +
                                   e1[i * MLKEM_N + j + 2]);
            sword16 t3 = (sword16)(u[i * MLKEM_N + j + 3] +
                                   e1[i * MLKEM_N + j + 3]);
            sword16 t4 = (sword16)(u[i * MLKEM_N + j + 4] +
                                   e1[i * MLKEM_N + j + 4]);
            sword16 t5 = (sword16)(u[i * MLKEM_N + j + 5] +
                                   e1[i * MLKEM_N + j + 5]);
            sword16 t6 = (sword16)(u[i * MLKEM_N + j + 6] +
                                   e1[i * MLKEM_N + j + 6]);
            sword16 t7 = (sword16)(u[i * MLKEM_N + j + 7] +
                                   e1[i * MLKEM_N + j + 7]);
            u[i * MLKEM_N + j + 0] = MLKEM_BARRETT_RED(t0);
            u[i * MLKEM_N + j + 1] = MLKEM_BARRETT_RED(t1);
            u[i * MLKEM_N + j + 2] = MLKEM_BARRETT_RED(t2);
            u[i * MLKEM_N + j + 3] = MLKEM_BARRETT_RED(t3);
            u[i * MLKEM_N + j + 4] = MLKEM_BARRETT_RED(t4);
            u[i * MLKEM_N + j + 5] = MLKEM_BARRETT_RED(t5);
            u[i * MLKEM_N + j + 6] = MLKEM_BARRETT_RED(t6);
            u[i * MLKEM_N + j + 7] = MLKEM_BARRETT_RED(t7);
        }
#endif
    }

    /* Multiply public key by y into v polynomial. */
    mlkem_pointwise_acc_mont(v, pub, y, (unsigned int)k);
    /* Inverse transform v. */
    mlkem_invntt(v);
    /* Add errors and message to v and reduce. */
#ifdef MLKEM_RISCV_POLY_OPS
    mlkem_riscv64_add3_reduce(v, e2, m);
#else
    for (i = 0; i < MLKEM_N; ++i) {
        sword16 t = (sword16)(v[i] + e2[i] + m[i]);
        v[i] = MLKEM_BARRETT_RED(t);
    }
#endif
}

/* Encapsulate message.
 *
 * @param  [in]       pub  Public key vector of polynomials.
 * @param  [out]      u    Vector of polynomials.
 * @param  [out]      v    Polynomial.
 * @param  [in]       a    Array of vector of polynomials.
 * @param  [in, out]  y    Vector of polynomials.
 * @param  [in]       e1   Error Vector of polynomials.
 * @param  [in]       e2   Error polynomial.
 * @param  [in]       m    Message polynomial.
 * @param  [in]       k    Number of polynomials in vector.
 */
int mlkem_encapsulate(const sword16* pub, sword16* u, sword16* v,
    const sword16* a, sword16* y, const sword16* e1, const sword16* e2,
    const sword16* m, int k)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_encapsulate_avx512(pub, u, v, a, y, e1, e2, m, k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_encapsulate_avx2(pub, u, v, a, y, e1, e2, m, k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_encapsulate_c(pub, u, v, a, y, e1, e2, m, k);
    }

    return 0;
}

#else

/* Encapsulate message and encode the cipher text a polynomial of u at a time.
 *
 * Split into mlkem_encapsulate_ntt_y(), run once,
 * mlkem_encapsulate_seeds_row(), run for each polynomial of u, and
 * mlkem_encapsulate_seeds_tail() for v, so a non-blocking caller can yield
 * between rows. With cmp set, the blocks of the cipher text are compared
 * against cmp as they are produced instead of being written out, and the
 * result of every block is accumulated into cmpFail; only the tail may report
 * it through fail.
 */

/* Number of bytes a polynomial of u is compressed into. */
static unsigned int mlkem_u_block_sz(int k)
{
    unsigned int blockSz = MLKEM_POLY_COMPRESSED_SZ(MLKEM_COMP_10BITS);

#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
    if (k == WC_ML_KEM_1024_K) {
        blockSz = MLKEM_POLY_COMPRESSED_SZ(MLKEM_COMP_11BITS);
    }
#else
    (void)k;
#endif

    return blockSz;
}

/* Transform the noise vector y in place. All of the result is used in the
 * calculation of u and v. Runs once, before the per-row loop; a non-blocking
 * caller must not repeat it. */
void mlkem_encapsulate_ntt_y(sword16* y, int k)
{
    int i;

    for (i = 0; i < k; ++i) {
        mlkem_ntt(y + i * MLKEM_N);
    }
}

/* One row of the cipher text first component: u[i] = A_hat_trans[i] o y + e1[i]
 * encoded into block i of c, or compared against block i of cmp with the
 * result accumulated into cmpFail. y must already be NTT transformed by
 * mlkem_encapsulate_ntt_y().
 *
 * @param  [in, out]  prf      XOF object.
 * @param  [out]      c        Cipher text, or one block of it when comparing.
 * @param  [in]       cmp      Cipher text to compare against. May be NULL.
 * @param  [in, out]  cmpFail  OR of the block compare results so far.
 * @param  [out]      u        Polynomial.
 * @param  [out]      tp       Temporary polynomial. Must not alias u or y.
 * @param  [in]       y        Vector of polynomials, NTT form.
 * @param  [in]       k        Number of polynomials in vector.
 * @param  [in]       seed     Random seed to generate matrix A from.
 * @param  [in, out]  coins    Random seed to generate noise from.
 * @param  [in]       cacheA   Cached matrix A to transpose in place of
 *                             generating it. May be NULL.
 * @param  [out]      fillA    Matrix to keep the generated polynomials of A
 *                             in, laid out as key generation leaves them. May
 *                             be NULL. Ignored when cacheA is not NULL.
 * @param  [in]       i        Row to calculate.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 * @return  Other negative value when a hash error occurred.
 */
int mlkem_encapsulate_seeds_row(MLKEM_PRF_T* prf, byte* c, const byte* cmp,
    int* cmpFail, sword16* u, sword16* tp, sword16* y, int k, byte* seed,
    byte* coins, const sword16* cacheA, sword16* fillA, int i)
{
    int ret = 0;
    int j;
    sword16* a = tp;
    sword16* e1 = tp;
    unsigned int blockSz = mlkem_u_block_sz(k);
    byte* cb = c;
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    int blockFail = 0;
#endif

    if ((c == NULL) || ((cmp != NULL) && (cmpFail == NULL))) {
        ret = BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_MLKEM_NO_DECAPSULATE
    if (cmp != NULL) {
        ret = BAD_FUNC_ARG;
    }
#endif
    if ((ret == 0) && (cmp == NULL)) {
        /* Compared cipher text is encoded one block at a time into c. */
        cb = c + (unsigned int)i * blockSz;
    }

    if (ret != 0) {
        /* Bad arguments. */
    }
    else if (cacheA != NULL) {
        /* A_trans[i,j] is A[j,i] of the cached matrix. */
        for (j = 0; j < k; j++) {
            const sword16* aij = cacheA +
                ((unsigned int)j * (unsigned int)k + (unsigned int)i) *
                MLKEM_N;
            if (j == 0) {
                mlkem_basemul_mont(u, aij, y);
            }
            else {
                mlkem_basemul_mont_add(u, aij, y + j * MLKEM_N);
            }
        }
    }
    else {
        sword16* arow = a;
        unsigned int aStride = 0;

        if (fillA != NULL) {
            arow = fillA + (unsigned int)i * MLKEM_N;
            aStride = (unsigned int)k * MLKEM_N;
        }
        /* Generate a vector of matrix A, a polynomial at a time,
         * multiplying each into the u polynomial. */
        ret = mlkem_gen_matrix_i_acc(prf, u, arow, aStride, y, k, seed, i, 1);
    }
    if (ret == 0) {
        /* Inverse transform u polynomial. */
        mlkem_invntt(u);

        /* Generate noise using PRF. */
        ret = mlkem_get_noise_i(prf, k, e1, coins, i, 0);
    }
    if (ret == 0) {
        /* Add errors to u and reduce. */
#if defined(MLKEM_RISCV_POLY_OPS)
        mlkem_riscv64_add_reduce(u, e1);
#elif defined(WOLFSSL_MLKEM_SMALL) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
        for (j = 0; j < MLKEM_N; ++j) {
            sword16 t = (sword16)(u[j] + e1[j]);
            u[j] = MLKEM_BARRETT_RED(t);
        }
#else
        for (j = 0; j < MLKEM_N; j += 8) {
            sword16 t0 = (sword16)(u[j + 0] + e1[j + 0]);
            sword16 t1 = (sword16)(u[j + 1] + e1[j + 1]);
            sword16 t2 = (sword16)(u[j + 2] + e1[j + 2]);
            sword16 t3 = (sword16)(u[j + 3] + e1[j + 3]);
            sword16 t4 = (sword16)(u[j + 4] + e1[j + 4]);
            sword16 t5 = (sword16)(u[j + 5] + e1[j + 5]);
            sword16 t6 = (sword16)(u[j + 6] + e1[j + 6]);
            sword16 t7 = (sword16)(u[j + 7] + e1[j + 7]);
            u[j + 0] = MLKEM_BARRETT_RED(t0);
            u[j + 1] = MLKEM_BARRETT_RED(t1);
            u[j + 2] = MLKEM_BARRETT_RED(t2);
            u[j + 3] = MLKEM_BARRETT_RED(t3);
            u[j + 4] = MLKEM_BARRETT_RED(t4);
            u[j + 5] = MLKEM_BARRETT_RED(t5);
            u[j + 6] = MLKEM_BARRETT_RED(t6);
            u[j + 7] = MLKEM_BARRETT_RED(t7);
        }
#endif

        /* Encode the polynomial of u into a block of cipher text.
         * Step 22: c_1 <- ByteEncode_d_u(Compress_d_u(u)) */
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if (k == WC_ML_KEM_512_K) {
            ret = mlkem_vec_compress_10(cb, u, 1);
        }
#endif
#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
        if (k == WC_ML_KEM_768_K) {
            ret = mlkem_vec_compress_10(cb, u, 1);
        }
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
        if (k == WC_ML_KEM_1024_K) {
            ret = mlkem_vec_compress_11(cb, u, 1);
        }
#endif
    }
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    if ((ret == 0) && (cmp != NULL)) {
        ret = mlkem_cmp(cb, cmp + (unsigned int)i * blockSz, (int)blockSz,
            &blockFail);
        *cmpFail |= blockFail;
    }
    ForceZero(&blockFail, sizeof(blockFail));
#else
    (void)cmpFail;
#endif

    return ret;
}

/* Cipher text second component: v = pub o y + e2 + Decompress(msg), encoded
 * into the last block of c or compared against the last block of cmp. With
 * cmp set, fail is the result of every block compared, including cmpFail from
 * the rows. y must be NTT transformed; it is reused in place to hold the
 * decompressed message.
 *
 * @param  [in]       pub      Public key vector of polynomials.
 * @param  [in, out]  prf      XOF object.
 * @param  [out]      c        Cipher text, or one block of it when comparing.
 * @param  [in]       cmp      Cipher text to compare against. May be NULL.
 * @param  [out]      fail     Set to 0 on a match and -1 on a mismatch of any
 *                             block. Only used when cmp is set.
 * @param  [in]       cmpFail  OR of the row compare results.
 * @param  [in, out]  u        Polynomial. Holds v.
 * @param  [out]      tp       Temporary polynomial. Must not alias u or y.
 * @param  [in, out]  y        Vector of polynomials, NTT form.
 * @param  [in]       k        Number of polynomials in vector.
 * @param  [in]       msg      Message to encapsulate.
 * @param  [in, out]  coins    Random seed to generate noise from.
 * @return  0 on success.
 * @return  Other negative value when a hash error occurred.
 */
int mlkem_encapsulate_seeds_tail(const sword16* pub, MLKEM_PRF_T* prf,
    byte* c, const byte* cmp, int* fail, int cmpFail, sword16* u, sword16* tp,
    sword16* y, int k, const byte* msg, byte* coins)
{
    int ret = 0;
#ifndef MLKEM_RISCV_POLY_OPS
    int i;
#endif
    sword16* e2 = tp;
    sword16* v = u;
    sword16* m = y;
    unsigned int uSz = (unsigned int)k * mlkem_u_block_sz(k);
    unsigned int blockSz = 0;
    byte* cb = c;
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    int blockFail = 0;
#endif

    if ((c == NULL) || ((cmp != NULL) && (fail == NULL))) {
        ret = BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_MLKEM_NO_DECAPSULATE
    if (cmp != NULL) {
        ret = BAD_FUNC_ARG;
    }
#endif
    if (ret == 0) {
        if (cmp == NULL) {
            cb = c + uSz;
        }

        /* Multiply public key by y into v polynomial. */
        mlkem_pointwise_acc_mont(v, pub, y, (unsigned int)k);
        /* Inverse transform v. */
        mlkem_invntt(v);

        ret = mlkem_from_msg(m, msg);
    }
    if (ret == 0) {
        /* Generate noise using PRF. */
        coins[WC_ML_KEM_SYM_SZ] = WC_OCTET(2 * k);
        ret = mlkem_get_noise_eta2_c(prf, e2, coins);
    }
    if (ret == 0) {
        /* Add errors and message to v and reduce. */
    #if defined(MLKEM_RISCV_POLY_OPS)
        mlkem_riscv64_add3_reduce(v, e2, m);
    #elif defined(WOLFSSL_MLKEM_SMALL) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE)
        for (i = 0; i < MLKEM_N; ++i) {
            sword16 t = (sword16)(v[i] + e2[i] + m[i]);
            v[i] = MLKEM_BARRETT_RED(t);
        }
    #else
        for (i = 0; i < MLKEM_N; i += 8) {
            sword16 t0 = (sword16)(v[i + 0] + e2[i + 0] + m[i + 0]);
            sword16 t1 = (sword16)(v[i + 1] + e2[i + 1] + m[i + 1]);
            sword16 t2 = (sword16)(v[i + 2] + e2[i + 2] + m[i + 2]);
            sword16 t3 = (sword16)(v[i + 3] + e2[i + 3] + m[i + 3]);
            sword16 t4 = (sword16)(v[i + 4] + e2[i + 4] + m[i + 4]);
            sword16 t5 = (sword16)(v[i + 5] + e2[i + 5] + m[i + 5]);
            sword16 t6 = (sword16)(v[i + 6] + e2[i + 6] + m[i + 6]);
            sword16 t7 = (sword16)(v[i + 7] + e2[i + 7] + m[i + 7]);
            v[i + 0] = MLKEM_BARRETT_RED(t0);
            v[i + 1] = MLKEM_BARRETT_RED(t1);
            v[i + 2] = MLKEM_BARRETT_RED(t2);
            v[i + 3] = MLKEM_BARRETT_RED(t3);
            v[i + 4] = MLKEM_BARRETT_RED(t4);
            v[i + 5] = MLKEM_BARRETT_RED(t5);
            v[i + 6] = MLKEM_BARRETT_RED(t6);
            v[i + 7] = MLKEM_BARRETT_RED(t7);
        }
    #endif

        /* Encode v into the last block of cipher text.
         * Step 23: c_2 <- ByteEncode_d_v(Compress_d_v(v)) */
    #if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if (k == WC_ML_KEM_512_K) {
            ret = mlkem_compress_4(cb, v);
            blockSz = MLKEM_POLY_COMPRESSED_SZ(MLKEM_COMP_4BITS);
        }
    #endif
    #if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
        if (k == WC_ML_KEM_768_K) {
            ret = mlkem_compress_4(cb, v);
            blockSz = MLKEM_POLY_COMPRESSED_SZ(MLKEM_COMP_4BITS);
        }
    #endif
    #if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
        if (k == WC_ML_KEM_1024_K) {
            ret = mlkem_compress_5(cb, v);
            blockSz = MLKEM_POLY_COMPRESSED_SZ(MLKEM_COMP_5BITS);
        }
    #endif
    }
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    if ((ret == 0) && (cmp != NULL)) {
        ret = mlkem_cmp(cb, cmp + uSz, (int)blockSz, &blockFail);
        if (ret == 0) {
            /* Only a comparison of every block may clear the caller's fail. */
            *fail = cmpFail | blockFail;
        }
    }
    ForceZero(&cmpFail, sizeof(cmpFail));
    ForceZero(&blockFail, sizeof(blockFail));
#else
    (void)fail;
    (void)cmpFail;
    (void)blockSz;
#endif
    /* Step 24: return c <- (c_1||c_2) */

    return ret;
}
#endif
#endif /* !WOLFSSL_MLKEM_NO_ENCAPSULATE || !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE

/* Decapsulate message.
 *
 * FIPS 203, Algorithm 15: K-PKE.Decrypt(dk_PKE,c)
 * Uses the decryption key to decrypt a ciphertext.
 *   ...
 *   6: w <- v' - InvNTT(s_hat_trans o NTT(u'))
 *   ...
 *
 * @param  [in]       s  Private key vector of polynomials.
 * @param  [out]      w  Message polynomial.
 * @param  [in, out]  u  Vector of polynomials containing error.
 * @param  [in]       v  Encapsulated message polynomial.
 * @param  [in]       k  Number of polynomials in vector.
 */
static void mlkem_decapsulate_c(const sword16* s, sword16* w, sword16* u,
    const sword16* v, int k)
{
    int i;

    /* Transform u. All of result used in calculation of w.
     * Step 6: ... NTT(u') */
    for (i = 0; i < k; ++i) {
        mlkem_ntt(u + i * MLKEM_N);
    }

    /* Multiply private key by u into w polynomial.
     * Step 6: ... s_hat_trans o NTT(u') */
    mlkem_pointwise_acc_mont(w, s, u, (unsigned int)k);
    /* Inverse transform w.
     * Step 6: ... InvNTT(s_hat_trans o NTT(u')) */
    mlkem_invntt(w);
    /* Subtract errors (in w) out of v and reduce into w.
     * Step 6: w <- v' - InvNTT(s_hat_trans o NTT(u')) */
#ifdef MLKEM_RISCV_POLY_OPS
    mlkem_riscv64_rsub_reduce(w, v);
#else
    for (i = 0; i < MLKEM_N; ++i) {
        sword16 t = (sword16)(v[i] - w[i]);
        w[i] = MLKEM_BARRETT_RED(t);
    }
#endif
}

/* Decapsulate message.
 *
 * FIPS 203, Algorithm 15: K-PKE.Decrypt(dk_PKE,c)
 * Uses the decryption key to decrypt a ciphertext.
 *   ...
 *   6: w <- v' - InvNTT(s_hat_trans o NTT(u'))
 *   ...
 *
 * @param  [in]       s  Private key vector of polynomials.
 * @param  [out]      w  Message polynomial.
 * @param  [in, out]  u  Vector of polynomials containing error.
 * @param  [in]       v  Encapsulated message polynomial.
 * @param  [in]       k  Number of polynomials in vector.
 */
int mlkem_decapsulate(const sword16* s, sword16* w, sword16* u,
    const sword16* v, int k)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decapsulate_avx512(s, w, u, v, k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decapsulate_avx2(s, w, u, v, k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_decapsulate_c(s, w, u, v, k);
    }

    return 0;
}

#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && \
    !defined(WOLFSSL_ARMASM_SHA3_NO_NEON) && !defined(WC_SHA3_NO_ASM)

/* AArch32 has the same three-way batched Keccak, but no SHA-3 instruction
 * extension, so there is only the NEON implementation and nothing to select
 * at run time. */
#define mlkem_sha3_blocksx3             sha3_blocksx3_neon
#define mlkem_shake128_blocksx3_seed    sha3_128_blocksx3_seed_neon
#define mlkem_shake256_blocksx3_seed    sha3_256_blocksx3_seed_neon

#endif

/* Targets carrying the three-way batched Keccak in assembly, with the
 * rejection sampler that goes alongside it. */
#if defined(WOLFSSL_ARMASM) && defined(__aarch64__)
    #define MLKEM_ASM_BLOCKSX3
    #define MLKEM_REJ_UNIFORM_ASM   mlkem_rej_uniform_neon
#elif defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_ARMASM_THUMB2) && \
      !defined(WOLFSSL_ARMASM_SHA3_NO_NEON) && !defined(WC_SHA3_NO_ASM)
    #define MLKEM_ASM_BLOCKSX3
    #define MLKEM_REJ_UNIFORM_ASM   mlkem_arm32_rej_uniform
#elif defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_RISCV_VECTOR) && \
      !defined(WC_SHA3_NO_ASM)
    /* Batched lanes as the ARM targets, but any number of states per call
     * (MLKEM_RISCV_BLOCKSXN): the matrix and noise helpers are RISC-V ones. */
    #define MLKEM_ASM_BLOCKSX3
    #define MLKEM_RISCV_BLOCKSXN
    #define MLKEM_REJ_UNIFORM_ASM   mlkem_riscv64_rej_uniform
#endif

#ifdef MLKEM_RISCV_BLOCKSXN
/* Most Keccak states made in one call. A vector pass holds VLEN / 64 states,
 * so 8 fills every pass up to VLEN = 512 while keeping the states to 1600
 * bytes of stack. */
#define MLKEM_RISCV_XN_MAX   8
#endif

/* Encoding, decoding, compression and decompression in assembly. Each
 * mlkem_*_c routine below is then the assembly one. The assembly leaves the
 * polynomials being compressed unmodified (they are temporaries); the key
 * encoding reduces them in place as the C does. */
#if defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_RISCV_VECTOR) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
    #define MLKEM_PACK_ASM
#endif

/* Centered binomial distribution sampling in assembly. */
#if defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_RISCV_VECTOR)
    #define MLKEM_CBD_ASM
    #define mlkem_cbd_eta2          mlkem_riscv64_cbd_eta2
    #define mlkem_cbd_eta3          mlkem_riscv64_cbd_eta3
#endif

/* Small-memory key generation and encapsulation build the matrix and the
 * noise one polynomial at a time through the SHAKE API, so they keep the C
 * XOF, PRF and CBD helpers even on a target with the batched Keccak.
 * Decapsulation re-encrypts on the encapsulation path, so it needs them too.
 * Intel and AArch64 refuse small memory with assembly (wc_mlkem.c); AArch32
 * and RISC-V allow it. */
#if (defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && \
     !defined(WOLFSSL_MLKEM_NO_MAKE_KEY)) || \
    (defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
     (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
      !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)))
    #define MLKEM_SMALL_MEM_C_PATHS
#endif

/* Whether the hashing may run on a Keccak state of its own. A crypto callback
 * device has to see it, which then goes through the SHA-3 API on the key's
 * objects and leaves the batched Keccak lanes unused. The check is per
 * algorithm type, so a hash device that declines SHAKE still takes the API
 * path. */
#if !defined(WOLF_CRYPTO_CB)
    #define MLKEM_PRF_SW_ONLY(prf)      1
#else
    #define MLKEM_PRF_SW_ONLY(prf)      \
        (!wc_CryptoCb_HasHashDevice((prf)->devId))
#endif
/* Absorb and squeeze reach the device only with SHAKE XOF dispatch. */
#ifdef WOLF_CRYPTO_CB_SHAKE_XOF
    #define MLKEM_XOF_SW_ONLY(prf)      MLKEM_PRF_SW_ONLY(prf)
#else
    #define MLKEM_XOF_SW_ONLY(prf)      1
#endif
#if defined(WOLF_CRYPTO_CB) && \
    (defined(USE_INTEL_SPEEDUP) || defined(MLKEM_ASM_BLOCKSX3))
    /* Both the assembly and the API forms are built. */
    #define MLKEM_HASH_CB_SWITCH
#endif


/******************************************************************************/

#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)

/* Rejection sampling used by the matrix generators. Dispatches to the fastest
 * available left-pack variant, all producing identical output for the
 * multiple-of-3 input lengths the matrix generator uses:
 *   VBMI + VBMI2 : vpermb decode + vpcompressw   (_avx512_vbmi_vbmi2)
 *   VBMI2        : vpermd decode + vpcompressw    (_avx512_vbmi2)
 *   VBMI         : vpermb decode + vpcompressd    (_avx512_vbmi)
 *   AVX512F/BW   : vpermd decode + vpcompressd    (_avx512)
 *   otherwise    : the AVX2 sampler
 * Only vpcompressw is AVX512-VBMI2; parts without it (e.g. Skylake-X, Cascade
 * Lake) still get an AVX512F/BW sampler rather than falling back to AVX2. */
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
static WC_INLINE unsigned int mlkem_rej_uniform_n_ins(sword16* p,
    unsigned int len, const byte* r, unsigned int rLen)
{
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI2
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
        if (IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags()) &&
                IS_INTEL_AVX512_VBMI2(mlkem_poly_cpuid_flags())) {
            return mlkem_rej_uniform_n_avx512_vbmi_vbmi2(p, len, r, rLen);
        }
#endif
        if (IS_INTEL_AVX512_VBMI2(mlkem_poly_cpuid_flags())) {
            return mlkem_rej_uniform_n_avx512_vbmi2(p, len, r, rLen);
        }
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
        if (IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
            return mlkem_rej_uniform_n_avx512_vbmi(p, len, r, rLen);
        }
#endif
        return mlkem_rej_uniform_n_avx512(p, len, r, rLen);
    }
    return mlkem_rej_uniform_n_avx2(p, len, r, rLen);
}
static WC_INLINE unsigned int mlkem_rej_uniform_ins(sword16* p,
    unsigned int len, const byte* r, unsigned int rLen)
{
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI2
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
        if (IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags()) &&
                IS_INTEL_AVX512_VBMI2(mlkem_poly_cpuid_flags())) {
            return mlkem_rej_uniform_avx512_vbmi_vbmi2(p, len, r, rLen);
        }
#endif
        if (IS_INTEL_AVX512_VBMI2(mlkem_poly_cpuid_flags())) {
            return mlkem_rej_uniform_avx512_vbmi2(p, len, r, rLen);
        }
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
        if (IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
            return mlkem_rej_uniform_avx512_vbmi(p, len, r, rLen);
        }
#endif
        return mlkem_rej_uniform_avx512(p, len, r, rLen);
    }
    return mlkem_rej_uniform_avx2(p, len, r, rLen);
}
#else
#define mlkem_rej_uniform_n_ins  mlkem_rej_uniform_n_avx2
#define mlkem_rej_uniform_ins    mlkem_rej_uniform_avx2
#endif

/* Keccak-x4 output redistribution: dispatch to AVX512 when available. */
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#define MLKEM_REDIST_INS(N)                                                    \
static WC_INLINE void mlkem_redistribute_##N##_rand_ins(const word64* s,       \
    byte* r0, byte* r1, byte* r2, byte* r3)                                    \
{                                                                              \
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {                                       \
        mlkem_redistribute_##N##_rand_avx512(s, r0, r1, r2, r3);               \
        return;                                                                \
    }                                                                          \
    mlkem_redistribute_##N##_rand_avx2(s, r0, r1, r2, r3);                     \
}
MLKEM_REDIST_INS(8)
MLKEM_REDIST_INS(16)
MLKEM_REDIST_INS(17)
MLKEM_REDIST_INS(21)
#else
#define mlkem_redistribute_8_rand_ins   mlkem_redistribute_8_rand_avx2
#define mlkem_redistribute_16_rand_ins  mlkem_redistribute_16_rand_avx2
#define mlkem_redistribute_17_rand_ins  mlkem_redistribute_17_rand_avx2
#define mlkem_redistribute_21_rand_ins  mlkem_redistribute_21_rand_avx2
#endif

/* CBD noise sampling: dispatch to AVX512 when available. */
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
static WC_INLINE void mlkem_cbd_eta2_ins(sword16* p, const byte* r)
{
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        mlkem_cbd_eta2_avx512(p, r);
        return;
    }
    mlkem_cbd_eta2_avx2(p, r);
}
static WC_INLINE void mlkem_cbd_eta3_ins(sword16* p, const byte* r)
{
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        mlkem_cbd_eta3_avx512(p, r);
        return;
    }
    mlkem_cbd_eta3_avx2(p, r);
}
#else
#define mlkem_cbd_eta2_ins  mlkem_cbd_eta2_avx2
#define mlkem_cbd_eta3_ins  mlkem_cbd_eta3_avx2
#endif

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_k2_avx2(sword16* a, byte* seed, int transposed)
{
    int i;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * GEN_MATRIX_SIZE + 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 3] = 0xff;

    if (!transposed) {
        state[4*4 + 0] = 0x1f0000 + 0x000;
        state[4*4 + 1] = 0x1f0000 + 0x001;
        state[4*4 + 2] = 0x1f0000 + 0x100;
        state[4*4 + 3] = 0x1f0000 + 0x101;
    }
    else {
        state[4*4 + 0] = 0x1f0000 + 0x000;
        state[4*4 + 1] = 0x1f0000 + 0x100;
        state[4*4 + 2] = 0x1f0000 + 0x001;
        state[4*4 + 3] = 0x1f0000 + 0x101;
    }

    sha3_128_blocksx4_seed_avx2(state, seed);
    mlkem_redistribute_21_rand_ins(state, rand + 0 * GEN_MATRIX_SIZE,
        rand + 1 * GEN_MATRIX_SIZE, rand + 2 * GEN_MATRIX_SIZE,
        rand + 3 * GEN_MATRIX_SIZE);
    for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
        sha3_blocksx4_avx2(state);
        mlkem_redistribute_21_rand_ins(state, rand + i + 0 * GEN_MATRIX_SIZE,
            rand + i + 1 * GEN_MATRIX_SIZE, rand + i + 2 * GEN_MATRIX_SIZE,
            rand + i + 3 * GEN_MATRIX_SIZE);
    }

    /* Sample random bytes to create a polynomial. */
    p = rand;
    ctr0 = mlkem_rej_uniform_n_ins(a + 0 * MLKEM_N, MLKEM_N, p,
        GEN_MATRIX_SIZE);
    p += GEN_MATRIX_SIZE;
    ctr1 = mlkem_rej_uniform_n_ins(a + 1 * MLKEM_N, MLKEM_N, p,
        GEN_MATRIX_SIZE);
    p += GEN_MATRIX_SIZE;
    ctr2 = mlkem_rej_uniform_n_ins(a + 2 * MLKEM_N, MLKEM_N, p,
        GEN_MATRIX_SIZE);
    p += GEN_MATRIX_SIZE;
    ctr3 = mlkem_rej_uniform_n_ins(a + 3 * MLKEM_N, MLKEM_N, p,
        GEN_MATRIX_SIZE);
    /* Create more blocks if too many rejected. */
    while ((ctr0 < MLKEM_N) || (ctr1 < MLKEM_N) || (ctr2 < MLKEM_N) ||
           (ctr3 < MLKEM_N)) {
        sha3_blocksx4_avx2(state);
        mlkem_redistribute_21_rand_ins(state, rand + 0 * GEN_MATRIX_SIZE,
            rand + 1 * GEN_MATRIX_SIZE, rand + 2 * GEN_MATRIX_SIZE,
            rand + 3 * GEN_MATRIX_SIZE);

        p = rand;
        ctr0 += mlkem_rej_uniform_ins(a + 0 * MLKEM_N + ctr0, MLKEM_N - ctr0,
            p, XOF_BLOCK_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr1 += mlkem_rej_uniform_ins(a + 1 * MLKEM_N + ctr1, MLKEM_N - ctr1,
            p, XOF_BLOCK_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr2 += mlkem_rej_uniform_ins(a + 2 * MLKEM_N + ctr2, MLKEM_N - ctr2,
            p, XOF_BLOCK_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr3 += mlkem_rej_uniform_ins(a + 3 * MLKEM_N + ctr3, MLKEM_N - ctr3,
            p, XOF_BLOCK_SIZE);
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a 2x2 matrix (or transpose) of uniform integers
 * mod q using the eight-way AVX-512 SHA3 core. Only four of the eight lanes
 * are used - the register-resident eight-way permutation is still faster than
 * the memory-based four-way one, so wasting four lanes is a net win.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_k2_avx512(sword16* a, byte* seed, int transposed)
{
    int i;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[8 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 8];
#endif
    unsigned int ctr[4];

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(8 * GEN_MATRIX_SIZE + 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 8, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[8 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 3] = 0xff;

    /* Four used lanes hold the 2x2 matrix; lanes 4..7 are unused. */
    for (i = 0; i < 4; i++) {
        int row = i / 2;
        int col = i % 2;
        if (!transposed) {
            state[4*8 + i] = (word32)(0x1f0000 + (row << 8) + col);
        }
        else {
            state[4*8 + i] = (word32)(0x1f0000 + (col << 8) + row);
        }
    }
    for (i = 4; i < 8; i++) {
        state[4*8 + i] = 0x1f0000;
    }

    sha3_128_blocksx8_seed_avx512(state, seed);
    mlkem_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
    for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
        sha3_blocksx8_avx512(state);
        mlkem_redistribute_21_rand_x8_avx512(state, rand + i, GEN_MATRIX_SIZE);
    }

    for (i = 0; i < 4; i++) {
        ctr[i] = mlkem_rej_uniform_n_ins(a + i * MLKEM_N, MLKEM_N,
            rand + i * GEN_MATRIX_SIZE, GEN_MATRIX_SIZE);
    }
    while ((ctr[0] < MLKEM_N) || (ctr[1] < MLKEM_N) || (ctr[2] < MLKEM_N) ||
           (ctr[3] < MLKEM_N)) {
        sha3_blocksx8_avx512(state);
        mlkem_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
        for (i = 0; i < 4; i++) {
            ctr[i] += mlkem_rej_uniform_ins(a + i * MLKEM_N + ctr[i],
                MLKEM_N - ctr[i], rand + i * GEN_MATRIX_SIZE, XOF_BLOCK_SIZE);
        }
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif /* WOLFSSL_MLKEM_HAVE_INTEL_AVX512 */
#endif

#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_k3_avx2(sword16* a, byte* seed, int transposed)
{
    int i;
    int k;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * GEN_MATRIX_SIZE + 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 3] = 0xff;

    for (k = 0; k < 2; k++) {
        for (i = 0; i < 4; i++) {
            if (!transposed) {
                state[4*4 + i] = (word32)(0x1f0000 + (((k*4+i)/3) << 8) +
                                          ((k*4+i)%3));
            }
            else {
                state[4*4 + i] = (word32)(0x1f0000 + (((k*4+i)%3) << 8) +
                                          ((k*4+i)/3));

            }
        }

        sha3_128_blocksx4_seed_avx2(state, seed);
        mlkem_redistribute_21_rand_ins(state,
            rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
            rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx4_avx2(state);
            mlkem_redistribute_21_rand_ins(state,
                rand + i + 0 * GEN_MATRIX_SIZE, rand + i + 1 * GEN_MATRIX_SIZE,
                rand + i + 2 * GEN_MATRIX_SIZE, rand + i + 3 * GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create a polynomial. */
        p = rand;
        ctr0 = mlkem_rej_uniform_n_ins(a + 0 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr1 = mlkem_rej_uniform_n_ins(a + 1 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr2 = mlkem_rej_uniform_n_ins(a + 2 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr3 = mlkem_rej_uniform_n_ins(a + 3 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLKEM_N) || (ctr1 < MLKEM_N) || (ctr2 < MLKEM_N) ||
               (ctr3 < MLKEM_N)) {
            sha3_blocksx4_avx2(state);
            mlkem_redistribute_21_rand_ins(state, rand + 0 * GEN_MATRIX_SIZE,
                rand + 1 * GEN_MATRIX_SIZE, rand + 2 * GEN_MATRIX_SIZE,
                rand + 3 * GEN_MATRIX_SIZE);

            p = rand;
            ctr0 += mlkem_rej_uniform_ins(a + 0 * MLKEM_N + ctr0,
                MLKEM_N - ctr0, p, XOF_BLOCK_SIZE);
            p += GEN_MATRIX_SIZE;
            ctr1 += mlkem_rej_uniform_ins(a + 1 * MLKEM_N + ctr1,
                MLKEM_N - ctr1, p, XOF_BLOCK_SIZE);
            p += GEN_MATRIX_SIZE;
            ctr2 += mlkem_rej_uniform_ins(a + 2 * MLKEM_N + ctr2,
                MLKEM_N - ctr2, p, XOF_BLOCK_SIZE);
            p += GEN_MATRIX_SIZE;
            ctr3 += mlkem_rej_uniform_ins(a + 3 * MLKEM_N + ctr3,
                MLKEM_N - ctr3, p, XOF_BLOCK_SIZE);
        }

        a += 4 * MLKEM_N;
    }

    readUnalignedWords64(state, seed, 4);
    /* Transposed value same as not. */
    state[4] = 0x1f0000 + (2 << 8) + 2;
    XMEMSET(state + 5, 0, sizeof(*state) * (25 - 5));
    state[20] = W64LIT(0x8000000000000000);
    for (i = 0; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
#ifndef WC_SHA3_NO_ASM
        if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
            sha3_block_bmi2(state);
        }
        else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0) {
                WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return svr_ret;
            }
            sha3_block_avx2(state);
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* !WC_SHA3_NO_ASM */
        {
            BlockSha3(state);
        }
        XMEMCPY(rand + i, state, SHA3_128_BYTES);
    }
    ctr0 = mlkem_rej_uniform_n_ins(a, MLKEM_N, rand, GEN_MATRIX_SIZE);
    while (ctr0 < MLKEM_N) {
#ifndef WC_SHA3_NO_ASM
        if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
            sha3_block_bmi2(state);
        }
        else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0) {
                WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return svr_ret;
            }
            sha3_block_avx2(state);
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* !WC_SHA3_NO_ASM */
        {
            BlockSha3(state);
        }
        XMEMCPY(rand, state, SHA3_128_BYTES);
        ctr0 += mlkem_rej_uniform_ins(a + ctr0, MLKEM_N - ctr0, rand,
            XOF_BLOCK_SIZE);
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}

#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a 3x3 matrix (or transpose) of uniform integers
 * mod q using eight-way AVX-512 SHA3. The first eight polynomials are produced
 * in one eight-way batch; the ninth uses a single SHA3 state.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_k3_avx512(sword16* a, byte* seed, int transposed)
{
    int i;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[8 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 8];
#endif
    unsigned int ctr[8];

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(8 * GEN_MATRIX_SIZE + 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 8, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[8 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 3] = 0xff;

    /* First eight polynomials - row-major indices 0..7 of the 3x3 matrix
     * (through (2,1)) - in one eight-way batch. */
    for (i = 0; i < 8; i++) {
        int row = i / 3;
        int col = i % 3;
        if (!transposed) {
            state[4*8 + i] = (word32)(0x1f0000 + (row << 8) + col);
        }
        else {
            state[4*8 + i] = (word32)(0x1f0000 + (col << 8) + row);
        }
    }

    sha3_128_blocksx8_seed_avx512(state, seed);
    mlkem_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
    for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
        sha3_blocksx8_avx512(state);
        mlkem_redistribute_21_rand_x8_avx512(state, rand + i, GEN_MATRIX_SIZE);
    }

    for (i = 0; i < 8; i++) {
        ctr[i] = mlkem_rej_uniform_n_ins(a + i * MLKEM_N, MLKEM_N,
            rand + i * GEN_MATRIX_SIZE, GEN_MATRIX_SIZE);
    }
    while ((ctr[0] < MLKEM_N) || (ctr[1] < MLKEM_N) || (ctr[2] < MLKEM_N) ||
           (ctr[3] < MLKEM_N) || (ctr[4] < MLKEM_N) || (ctr[5] < MLKEM_N) ||
           (ctr[6] < MLKEM_N) || (ctr[7] < MLKEM_N)) {
        sha3_blocksx8_avx512(state);
        mlkem_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
        for (i = 0; i < 8; i++) {
            ctr[i] += mlkem_rej_uniform_ins(a + i * MLKEM_N + ctr[i],
                MLKEM_N - ctr[i], rand + i * GEN_MATRIX_SIZE, XOF_BLOCK_SIZE);
        }
    }
    a += 8 * MLKEM_N;

    /* Ninth polynomial (row 2, column 2) - single SHA3 state. Transposed
     * value same as not. */
    readUnalignedWords64(state, seed, 4);
    state[4] = 0x1f0000 + (2 << 8) + 2;
    XMEMSET(state + 5, 0, sizeof(*state) * (25 - 5));
    state[20] = W64LIT(0x8000000000000000);
    for (i = 0; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
#ifndef WC_SHA3_NO_ASM
        if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
            sha3_block_bmi2(state);
        }
        else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0) {
                WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return svr_ret;
            }
            sha3_block_avx2(state);
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* !WC_SHA3_NO_ASM */
        {
            BlockSha3(state);
        }
        XMEMCPY(rand + i, state, SHA3_128_BYTES);
    }
    ctr[0] = mlkem_rej_uniform_n_ins(a, MLKEM_N, rand, GEN_MATRIX_SIZE);
    while (ctr[0] < MLKEM_N) {
#ifndef WC_SHA3_NO_ASM
        if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
            sha3_block_bmi2(state);
        }
        else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0) {
                WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return svr_ret;
            }
            sha3_block_avx2(state);
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* !WC_SHA3_NO_ASM */
        {
            BlockSha3(state);
        }
        XMEMCPY(rand, state, SHA3_128_BYTES);
        ctr[0] += mlkem_rej_uniform_ins(a + ctr[0], MLKEM_N - ctr[0], rand,
            XOF_BLOCK_SIZE);
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif /* WOLFSSL_MLKEM_HAVE_INTEL_AVX512 */
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_k4_avx2(sword16* a, byte* seed, int transposed)
{
    int i;
    int k;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * GEN_MATRIX_SIZE + 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 3] = 0xff;

    for (k = 0; k < 4; k++) {
        for (i = 0; i < 4; i++) {
            if (!transposed) {
                state[4*4 + i] = (word32)(0x1f0000 + (k << 8) + i);
            }
            else {
                state[4*4 + i] = (word32)(0x1f0000 + (i << 8) + k);
            }
        }

        sha3_128_blocksx4_seed_avx2(state, seed);
        mlkem_redistribute_21_rand_ins(state,
            rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
            rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx4_avx2(state);
            mlkem_redistribute_21_rand_ins(state,
                rand + i + 0 * GEN_MATRIX_SIZE, rand + i + 1 * GEN_MATRIX_SIZE,
                rand + i + 2 * GEN_MATRIX_SIZE, rand + i + 3 * GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create a polynomial. */
        p = rand;
        ctr0 = mlkem_rej_uniform_n_ins(a + 0 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr1 = mlkem_rej_uniform_n_ins(a + 1 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr2 = mlkem_rej_uniform_n_ins(a + 2 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr3 = mlkem_rej_uniform_n_ins(a + 3 * MLKEM_N, MLKEM_N, p,
            GEN_MATRIX_SIZE);
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLKEM_N) || (ctr1 < MLKEM_N) || (ctr2 < MLKEM_N) ||
               (ctr3 < MLKEM_N)) {
            sha3_blocksx4_avx2(state);
            mlkem_redistribute_21_rand_ins(state, rand + 0 * GEN_MATRIX_SIZE,
                rand + 1 * GEN_MATRIX_SIZE, rand + 2 * GEN_MATRIX_SIZE,
                rand + 3 * GEN_MATRIX_SIZE);

            p = rand;
            ctr0 += mlkem_rej_uniform_ins(a + 0 * MLKEM_N + ctr0,
                MLKEM_N - ctr0, p, XOF_BLOCK_SIZE);
            p += GEN_MATRIX_SIZE;
            ctr1 += mlkem_rej_uniform_ins(a + 1 * MLKEM_N + ctr1,
                MLKEM_N - ctr1, p, XOF_BLOCK_SIZE);
            p += GEN_MATRIX_SIZE;
            ctr2 += mlkem_rej_uniform_ins(a + 2 * MLKEM_N + ctr2,
                MLKEM_N - ctr2, p, XOF_BLOCK_SIZE);
            p += GEN_MATRIX_SIZE;
            ctr3 += mlkem_rej_uniform_ins(a + 3 * MLKEM_N + ctr3,
                MLKEM_N - ctr3, p, XOF_BLOCK_SIZE);
        }

        a += 4 * MLKEM_N;
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a 4x4 matrix (or transpose) of uniform integers
 * mod q using eight-way AVX-512 SHA3. The 16 polynomials are produced in two
 * batches of eight.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_k4_avx512(sword16* a, byte* seed, int transposed)
{
    int i;
    int b;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[8 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 8];
#endif
    unsigned int ctr[8];

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(8 * GEN_MATRIX_SIZE + 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 8, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[8 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 3] = 0xff;

    for (b = 0; b < 2; b++) {
        for (i = 0; i < 8; i++) {
            int row = (b * 8 + i) / 4;
            int col = (b * 8 + i) % 4;
            if (!transposed) {
                state[4*8 + i] = (word32)(0x1f0000 + (row << 8) + col);
            }
            else {
                state[4*8 + i] = (word32)(0x1f0000 + (col << 8) + row);
            }
        }

        sha3_128_blocksx8_seed_avx512(state, seed);
        mlkem_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx8_avx512(state);
            mlkem_redistribute_21_rand_x8_avx512(state, rand + i,
                GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create the polynomials. */
        for (i = 0; i < 8; i++) {
            ctr[i] = mlkem_rej_uniform_n_ins(a + i * MLKEM_N, MLKEM_N,
                rand + i * GEN_MATRIX_SIZE, GEN_MATRIX_SIZE);
        }
        /* Create more blocks if too many rejected. */
        while ((ctr[0] < MLKEM_N) || (ctr[1] < MLKEM_N) || (ctr[2] < MLKEM_N) ||
               (ctr[3] < MLKEM_N) || (ctr[4] < MLKEM_N) || (ctr[5] < MLKEM_N) ||
               (ctr[6] < MLKEM_N) || (ctr[7] < MLKEM_N)) {
            sha3_blocksx8_avx512(state);
            mlkem_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
            for (i = 0; i < 8; i++) {
                ctr[i] += mlkem_rej_uniform_ins(a + i * MLKEM_N + ctr[i],
                    MLKEM_N - ctr[i], rand + i * GEN_MATRIX_SIZE,
                    XOF_BLOCK_SIZE);
            }
        }

        a += 8 * MLKEM_N;
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif /* WOLFSSL_MLKEM_HAVE_INTEL_AVX512 */
#endif /* WOLFSSL_KYBER1024 || WOLFSSL_WC_ML_KEM_1024 */
#if !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_MLKEM_NO_DECAPSULATE) && \
    !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)
/* Number of SHAKE-256 blocks absorbed for J(z || c) with a cipher text of
 * ctSz bytes. */
#define MLKEM_J_BLOCKS(ctSz) \
    ((WC_ML_KEM_SYM_SZ + (ctSz)) / SHA3_256_BYTES + 1)
/* Most SHAKE-256 blocks absorbed for J(z || c). */
#define MLKEM_J_MAX_BLOCKS  MLKEM_J_BLOCKS(WC_ML_KEM_MAX_CIPHER_TEXT_SIZE)

/* J's blocks fill whole rounds of the matrix schedule. */
#ifdef WOLFSSL_WC_ML_KEM_512
wc_static_assert(MLKEM_J_BLOCKS(WC_ML_KEM_512_CIPHER_TEXT_SIZE) %
    GEN_MATRIX_NBLOCKS == 0);
#endif
#ifdef WOLFSSL_WC_ML_KEM_768
wc_static_assert(MLKEM_J_BLOCKS(WC_ML_KEM_768_CIPHER_TEXT_SIZE) %
    GEN_MATRIX_NBLOCKS == 0);
#endif
#ifdef WOLFSSL_WC_ML_KEM_1024
wc_static_assert(MLKEM_J_BLOCKS(WC_ML_KEM_1024_CIPHER_TEXT_SIZE) %
    GEN_MATRIX_NBLOCKS == 0);
#endif

/* Bytes kept of y[i]: two SHAKE-256 blocks, as the eta3 sampler expects. */
#define MLKEM_J_NOISE_Y_SZ  (2 * SHA3_256_BYTES)
/* Noise kept: y[0], y[1], e_1[0], e_1[1]. The eta2 sampler reads at most
 * 25 words of a block. */
#define MLKEM_J_NOISE_SZ \
    (2 * MLKEM_J_NOISE_Y_SZ + 2 * SHA3_256_BYTES + 25 * 8)
#ifdef WOLFSSL_SMALL_STACK
/* Bytes of the one allocation: state, rand, J's input and the noise. */
#define MLKEM_J_ALLOC_SZ \
    (sizeof(word64) * 25 * 4 + 4 * GEN_MATRIX_SIZE + 4 + \
     MLKEM_J_MAX_BLOCKS * SHA3_256_BYTES + MLKEM_J_NOISE_SZ)
#endif

/* Each free lane of the ML-KEM-512 schedule generates y[i] and e_1[i]: J's
 * rounds have three matrix lanes each, leaving exactly two lanes free for the
 * two y/e_1 pairs. */
#ifdef WOLFSSL_WC_ML_KEM_512
wc_static_assert(GEN_MATRIX_NBLOCKS == 3);
wc_static_assert(MLKEM_J_BLOCKS(WC_ML_KEM_512_CIPHER_TEXT_SIZE) /
    GEN_MATRIX_NBLOCKS * 3 - WC_ML_KEM_512_K * WC_ML_KEM_512_K == 2);
#endif
/* Noise stream numbers with k = 2 (ML-KEM-512): y[i] is i, e_1[i] is 2 + i
 * and e_2 is 4. */
#define MLKEM_J_NOISE_E1_N  2
#define MLKEM_J_NOISE_E2_N  4

/* Start a SHAKE-256 noise stream, PRF(r, n), in one lane.
 *
 * @param  [in, out]  state  Four-way Keccak state.
 * @param  [in]       l      Lane.
 * @param  [in]       rW     Noise seed as words.
 * @param  [in]       n      Noise stream number.
 */
static void mlkem_j_noise_lane(word64* state, unsigned int l,
    const word64* rW, unsigned int n)
{
    unsigned int i;

    for (i = 0; i < 25; i++) {
        state[4 * i + l] = 0;
    }
    for (i = 0; i < 4; i++) {
        state[4 * i + l] = rW[i];
    }
    state[4 * 4 + l] = 0x1f00 + n;
    state[4 * (WC_SHA3_256_COUNT - 1) + l] = W64LIT(0x8000000000000000);
}

/* Generate the matrix (or transpose) and derive the implicit rejection
 * secret J(z || c) together.
 *
 * Every matrix stream takes GEN_MATRIX_NBLOCKS SHAKE-128 blocks and J takes
 * a whole number of rounds of that many SHAKE-256 permutations. Each round
 * of the four-way Keccak, lane 0 absorbs J while it lasts and every other
 * lane generates the next matrix polynomial:
 *   ML-KEM-512:   6 four-way permutations for  3 four-way and  6 single,
 *   ML-KEM-768:   9 four-way permutations for  6 four-way and 12 single,
 *   ML-KEM-1024: 15 four-way permutations for 12 four-way and 12 single.
 * A stream that needs more blocks is finished on a single-state copy of its
 * lane (it happens for about one in a hundred streams).
 *
 * With ML-KEM-512, two lanes are free for the last round: when noise is asked
 * for, each generates y[i] (two SHAKE-256 blocks) and then e_1[i] (one block)
 * in them, and only e_2 takes a single-state permutation: six four-way and
 * one single permutation for all of the re-encryption's hashing, in place of
 * five four-way and seven single.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r), Steps 4-8 and
 * FIPS 203, Algorithm 18: ML-KEM.Decaps_internal(dk,c), Step 7
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   k           Number of dimensions. k x k polynomials.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @param  [in]   z           Implicit rejection value.
 * @param  [in]   ct          Cipher text.
 * @param  [in]   ctSz        Length of cipher text in bytes. J's blocks must
 *                            be a multiple of GEN_MATRIX_NBLOCKS.
 * @param  [out]  ss          J(z || c), WC_ML_KEM_SS_SZ bytes.
 * @param  [out]  vec1        y, eta1 = 3. NULL when noise is not generated
 *                            here. Only with k of WC_ML_KEM_512_K.
 * @param  [out]  vec2        e_1, eta2 = 2.
 * @param  [out]  poly        e_2, eta2 = 2.
 * @param  [in]   r           Seed for the noise: WC_ML_KEM_SYM_SZ bytes.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_j_avx2(sword16* a, unsigned int k, byte* seed,
    int transposed, const byte* z, const byte* ct, word32 ctSz, byte* ss,
    sword16* vec1, sword16* vec2, sword16* poly, const byte* r)
{
    unsigned int jBlocks = MLKEM_J_BLOCKS(ctSz);
    unsigned int jLen = jBlocks * SHA3_256_BYTES;
    unsigned int streams = k * k;
    unsigned int next = 0;
    unsigned int t = 0;
    unsigned int blk;
    unsigned int i;
    unsigned int l;
    int ls[4];
    /* Noise generated in each lane: 0 or 1 for y[i] then e_1[i]. */
    int ns[4];
    unsigned int nNext = 0;
    word64 seedW[4];
    word64 rW[4];
#ifdef WOLFSSL_SMALL_STACK
    byte* rand = NULL;
    word64* state = NULL;
    byte* jIn = NULL;
    byte* noise = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 4];
    byte jIn[MLKEM_J_MAX_BLOCKS * SHA3_256_BYTES];
    byte noise[MLKEM_J_NOISE_SZ];
#endif

#ifdef WOLFSSL_SMALL_STACK
    /* One allocation: state first for its alignment. */
    state = (word64*)XMALLOC(MLKEM_J_ALLOC_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (state == NULL) {
        return MEMORY_E;
    }
    rand = (byte*)(state + 25 * 4);
    jIn = rand + 4 * GEN_MATRIX_SIZE + 4;
    noise = jIn + MLKEM_J_MAX_BLOCKS * SHA3_256_BYTES;
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 3] = 0xff;

    /* J input: z || c, padded for SHAKE-256 (domain 0x1f, final bit). */
    XMEMCPY(jIn, z, WC_ML_KEM_SYM_SZ);
    XMEMCPY(jIn + WC_ML_KEM_SYM_SZ, ct, ctSz);
    XMEMSET(jIn + WC_ML_KEM_SYM_SZ + ctSz, 0,
        jLen - (WC_ML_KEM_SYM_SZ + ctSz));
    jIn[WC_ML_KEM_SYM_SZ + ctSz] = 0x1f;
    jIn[jLen - 1] |= 0x80;

    readUnalignedWords64(seedW, seed, 4);
    if (vec1 != NULL) {
        readUnalignedWords64(rW, r, 4);
    }
    XMEMSET(state, 0, sizeof(word64) * 25 * 4);

    while ((t < jBlocks) || (next < streams)) {
        /* Lane 0 is J's until it is absorbed. */
        unsigned int first = (t < jBlocks) ? 1 : 0;

        /* Start the next matrix polynomial in each free lane. */
        for (l = 0; l < 4; l++) {
            ls[l] = -1;
            ns[l] = -1;
            if (l < first) {
                continue;
            }
            if (next >= streams) {
                /* Free lane. Only ML-KEM-512 has any: two in its last
                 * round, each generating y[nNext] (N = nNext) and then
                 * e_1[nNext]. */
                if (vec1 != NULL) {
                    ns[l] = (int)nNext++;
                    mlkem_j_noise_lane(state, l, rW, (unsigned int)ns[l]);
                }
                continue;
            }
            ls[l] = (int)next;
            for (i = 0; i < 25; i++) {
                state[4 * i + l] = 0;
            }
            for (i = 0; i < 4; i++) {
                state[4 * i + l] = seedW[i];
            }
            if (!transposed) {
                state[4 * 4 + l] = (word32)(0x1f0000 + ((next / k) << 8) +
                                            (next % k));
            }
            else {
                state[4 * 4 + l] = (word32)(0x1f0000 + ((next % k) << 8) +
                                            (next / k));
            }
            state[4 * 20 + l] = W64LIT(0x8000000000000000);
            next++;
        }

        for (blk = 0; blk < GEN_MATRIX_NBLOCKS; blk++) {
            if (first) {
                /* Lane 0: absorb the next block of z || c. */
                for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                    state[4 * i] ^= readUnalignedWord64(
                        jIn + t * SHA3_256_BYTES + i * 8);
                }
            }
            sha3_blocksx4_avx2(state);
            for (l = 0; l < 4; l++) {
                if (ns[l] >= 0) {
                    byte* np = noise + (unsigned int)ns[l] * MLKEM_J_NOISE_Y_SZ;

                    if (blk == 0) {
                        /* First block of y[i]. */
                        for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                            writeUnalignedWord64(np + i * 8, state[4 * i + l]);
                        }
                    }
                    else if (blk == 1) {
                        /* Rest of y[i]. */
                        for (i = 0; i < 8; i++) {
                            writeUnalignedWord64(np + SHA3_256_BYTES + i * 8,
                                state[4 * i + l]);
                        }
                        /* Start e_1[i] (N = 2 + i). */
                        mlkem_j_noise_lane(state, l, rW,
                            MLKEM_J_NOISE_E1_N + (unsigned int)ns[l]);
                    }
                    else {
                        /* e_1[i]: one block. */
                        np = noise + 2 * MLKEM_J_NOISE_Y_SZ +
                             (unsigned int)ns[l] * SHA3_256_BYTES;
                        for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                            writeUnalignedWord64(np + i * 8, state[4 * i + l]);
                        }
                    }
                }
            }
            if (first && (++t == jBlocks)) {
                /* J(z || c): first bytes of lane 0. */
                for (i = 0; i < WC_ML_KEM_SS_SZ / 8; i++) {
                    writeUnalignedWord64(ss + i * 8, state[4 * i]);
                }
            }
            /* Output of a J or idle lane is scratch. */
            mlkem_redistribute_21_rand_ins(state,
                rand + 0 * GEN_MATRIX_SIZE + blk * SHA3_128_BYTES,
                rand + 1 * GEN_MATRIX_SIZE + blk * SHA3_128_BYTES,
                rand + 2 * GEN_MATRIX_SIZE + blk * SHA3_128_BYTES,
                rand + 3 * GEN_MATRIX_SIZE + blk * SHA3_128_BYTES);
        }

        /* Sample each lane's polynomial. */
        for (l = 0; l < 4; l++) {
            sword16* p;
            unsigned int ctr;

            if (ns[l] >= 0) {
                mlkem_cbd_eta3_ins(vec1 + (unsigned int)ns[l] * MLKEM_N,
                    noise + (unsigned int)ns[l] * MLKEM_J_NOISE_Y_SZ);
                mlkem_cbd_eta2_ins(vec2 + (unsigned int)ns[l] * MLKEM_N,
                    noise + 2 * MLKEM_J_NOISE_Y_SZ +
                    (unsigned int)ns[l] * SHA3_256_BYTES);
            }
            if (ls[l] < 0) {
                continue;
            }
            p = a + (unsigned int)ls[l] * MLKEM_N;
            ctr = mlkem_rej_uniform_n_ins(p, MLKEM_N,
                rand + l * GEN_MATRIX_SIZE, GEN_MATRIX_SIZE);
            if (ctr < MLKEM_N) {
                /* Too many rejected: continue this stream alone. */
                word64 one[25];

                for (i = 0; i < 25; i++) {
                    one[i] = state[4 * i + l];
                }
                while (ctr < MLKEM_N) {
                    if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
                        sha3_block_bmi2(one);
                    }
                    else if (SHA3_USE_AVX2(mlkem_poly_cpuid_flags())) {
                        /* Vector registers already saved by caller. */
                        sha3_block_avx2(one);
                    }
                    else {
                        BlockSha3(one);
                    }
                    XMEMCPY(rand + l * GEN_MATRIX_SIZE, one, SHA3_128_BYTES);
                    ctr += mlkem_rej_uniform_ins(p + ctr, MLKEM_N - ctr,
                        rand + l * GEN_MATRIX_SIZE, XOF_BLOCK_SIZE);
                }
            }
        }
    }

    if (vec1 != NULL) {
        /* e_2 (N = 4): the one single-state permutation. */
        word64* one = state;

        XMEMSET(one, 0, sizeof(word64) * 25);
        for (i = 0; i < 4; i++) {
            one[i] = rW[i];
        }
        one[4] = 0x1f00 + MLKEM_J_NOISE_E2_N;
        one[WC_SHA3_256_COUNT - 1] = W64LIT(0x8000000000000000);
        if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
            sha3_block_bmi2(one);
        }
        else if (SHA3_USE_AVX2(mlkem_poly_cpuid_flags())) {
            /* Vector registers already saved by caller. */
            sha3_block_avx2(one);
        }
        else {
            BlockSha3(one);
        }
        mlkem_cbd_eta2_ins(poly, (byte*)one);
    }

    /* z, J and the noise are secret; the J and noise lanes' output went
     * through rand. */
    ForceZero(jIn, jLen);
    ForceZero(state, sizeof(word64) * 25 * 4);
    ForceZero(rand, 4 * GEN_MATRIX_SIZE);
    ForceZero(noise, MLKEM_J_NOISE_SZ);
    ForceZero(rW, sizeof(rW));

    /* rand, jIn and noise are in state's allocation. */
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* !WOLFSSL_NO_ML_KEM && !WOLFSSL_MLKEM_NO_DECAPSULATE &&
        * !WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM */

#if defined(WOLFSSL_MLKEM_HAVE_INTEL_AVX512) && defined(MLKEM_GEN_NOISE_MATRIX)
#if !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_MLKEM_NO_DECAPSULATE) && \
    !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)
/* J(z || c) can be derived in the eight-way schedule. */
#define MLKEM_J8_HAVE_J
#endif

/* Bytes kept per noise stream in the eight-way schedule: room for the two
 * blocks of an eta3 stream. */
#define MLKEM_J8_NOISE_STRIDE   (2 * SHA3_256_BYTES)
/* Noise buffer: up to 2k + 1 streams, and room for the samplers to read 25
 * words of the last block. */
#define MLKEM_J8_NOISE_SZ \
    ((2 * WC_ML_KEM_MAX_K + 1) * MLKEM_J8_NOISE_STRIDE + 25 * 8)
#ifdef WOLFSSL_SMALL_STACK
/* Bytes of J's input, when it is derived here. */
#ifdef MLKEM_J8_HAVE_J
    #define MLKEM_J8_J_IN_SZ    (MLKEM_J_MAX_BLOCKS * SHA3_256_BYTES)
#else
    #define MLKEM_J8_J_IN_SZ    0
#endif
/* Bytes of the one allocation: state, rand, J's input and the noise. */
#define MLKEM_J8_ALLOC_SZ \
    (sizeof(word64) * 25 * 8 + 8 * GEN_MATRIX_SIZE + 4 + MLKEM_J8_J_IN_SZ + \
     MLKEM_J8_NOISE_SZ)
#endif

/* Start a SHAKE-256 noise stream, PRF(r, n), in one lane of the eight-way
 * state.
 *
 * @param  [in, out]  state  Eight-way Keccak state.
 * @param  [in]       l      Lane.
 * @param  [in]       rW     Noise seed as words.
 * @param  [in]       n      Noise stream number.
 */
static void mlkem_j8_noise_lane(word64* state, unsigned int l,
    const word64* rW, unsigned int n)
{
    unsigned int i;

    for (i = 0; i < 25; i++) {
        state[8 * i + l] = 0;
    }
    for (i = 0; i < 4; i++) {
        state[8 * i + l] = rW[i];
    }
    state[8 * 4 + l] = 0x1f00 + n;
    state[8 * (WC_SHA3_256_COUNT - 1) + l] = W64LIT(0x8000000000000000);
}

/* One single-state Keccak permutation.
 *
 * @param  [in, out]  s  Keccak state.
 */
static void mlkem_j8_block(word64* s)
{
    if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
        sha3_block_bmi2(s);
    }
    else if (SHA3_USE_AVX2(mlkem_poly_cpuid_flags())) {
        /* Vector registers already saved by caller. */
        sha3_block_avx2(s);
    }
    else {
        BlockSha3(s);
    }
}

/* Generate the noise and the matrix (or transpose), and optionally derive the
 * implicit rejection secret J(z || c), with the eight-way Keccak.
 *
 * Each round is up to GEN_MATRIX_NBLOCKS eight-way permutations. With J,
 * lane 0 absorbs it while it lasts. The other lanes generate the next matrix
 * polynomials and, once the matrix is started, the noise streams. Noise for
 * key generation is s[i] (n = i) and e[i] (n = k + i), all eta1. Noise for
 * encryption is y[i] (n = i, eta1), e_1[i] (n = k + i) and e_2 (n = 2k). A
 * noise stream is one SHAKE-256 block (two with eta1 = 3, ML-KEM-512), so a
 * lane runs several in a round. When a single matrix stream or J is all that
 * is left, it is finished on a single-state copy of its lane:
 *                key generation     encryption         decapsulation
 *   ML-KEM-512:  3 eight-way        3 eight-way        3 eight-way + 3 single
 *                (was 5)            (was 5)            (was 5 + 6)
 *   ML-KEM-768:  -                  -                  6 eight-way + 3 single
 *                                                      (was 4 + 12)
 *   ML-KEM-1024: -                  -                  9 eight-way + 3 single
 *                                                      (was 7 + 13)
 * A matrix stream that needs more blocks is finished on a single-state copy
 * of its lane.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d), Steps 3-15,
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r), Steps 4-17 and
 * FIPS 203, Algorithm 18: ML-KEM.Decaps_internal(dk,c), Step 7
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   k           Number of dimensions. k x k polynomials.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @param  [in]   z           Implicit rejection value. Not used without ct.
 * @param  [in]   ct          Cipher text. NULL when J is not derived.
 * @param  [in]   ctSz        Length of cipher text in bytes.
 * @param  [out]  ss          J(z || c), WC_ML_KEM_SS_SZ bytes.
 * @param  [out]  vec1        s or y: eta1 = 3 when k is 2, otherwise 2.
 * @param  [out]  vec2        e (eta1) when poly is NULL, otherwise e_1
 *                            (eta2 = 2).
 * @param  [out]  poly        e_2, eta2 = 2. NULL for key generation.
 * @param  [in]   r           Seed for the noise: WC_ML_KEM_SYM_SZ bytes.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_j_avx512(sword16* a, unsigned int k, byte* seed,
    int transposed, const byte* z, const byte* ct, word32 ctSz, byte* ss,
    sword16* vec1, sword16* vec2, sword16* poly, const byte* r)
{
#ifdef MLKEM_J8_HAVE_J
    unsigned int jBlocks = (ct != NULL) ? MLKEM_J_BLOCKS(ctSz) : 0;
    unsigned int jLen = jBlocks * SHA3_256_BYTES;
#else
    unsigned int jBlocks = 0;
#endif
    unsigned int streams = k * k;
    unsigned int nStreams = (poly != NULL) ? (2 * k + 1) : (2 * k);
    /* Blocks in an eta1 stream: eta1 = 3 takes two. */
    unsigned int eta1Blocks = (k == 2) ? 2 : 1;
    /* Streams up to here are eta1: y, or s and e. */
    unsigned int eta1Streams = (poly != NULL) ? k : (2 * k);
    unsigned int next = 0;
    unsigned int nNext = 0;
    unsigned int t = 0;
    unsigned int blk;
    unsigned int i;
    unsigned int l;
    int ls[8];
    /* Noise stream running in each lane, and its blocks done. */
    int ns[8];
    unsigned int nb[8];
    word64 seedW[4];
    word64 rW[4];
    word64 one[25];
#ifdef WOLFSSL_SMALL_STACK
    byte* rand = NULL;
    word64* state = NULL;
#ifdef MLKEM_J8_HAVE_J
    byte* jIn = NULL;
#endif
    byte* noise = NULL;
#else
    byte rand[8 * GEN_MATRIX_SIZE + 4];
    word64 state[25 * 8];
#ifdef MLKEM_J8_HAVE_J
    byte jIn[MLKEM_J_MAX_BLOCKS * SHA3_256_BYTES];
#endif
    byte noise[MLKEM_J8_NOISE_SZ];
#endif

#ifndef MLKEM_J8_HAVE_J
    (void)z;
    (void)ct;
    (void)ctSz;
    (void)ss;
#endif

#ifdef WOLFSSL_SMALL_STACK
    /* One allocation: state first for its alignment. */
    state = (word64*)XMALLOC(MLKEM_J8_ALLOC_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (state == NULL) {
        return MEMORY_E;
    }
    rand = (byte*)(state + 25 * 8);
#ifdef MLKEM_J8_HAVE_J
    jIn = rand + 8 * GEN_MATRIX_SIZE + 4;
#endif
    noise = rand + 8 * GEN_MATRIX_SIZE + 4 + MLKEM_J8_J_IN_SZ;
#endif

    /* Loading 64 bits, only using 48 bits. Loading 4 bytes more than used. */
    rand[8 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 1] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 2] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 3] = 0xff;

#ifdef MLKEM_J8_HAVE_J
    if (jBlocks > 0) {
        /* J input: z || c, padded for SHAKE-256 (domain 0x1f, final bit). */
        XMEMCPY(jIn, z, WC_ML_KEM_SYM_SZ);
        XMEMCPY(jIn + WC_ML_KEM_SYM_SZ, ct, ctSz);
        XMEMSET(jIn + WC_ML_KEM_SYM_SZ + ctSz, 0,
            jLen - (WC_ML_KEM_SYM_SZ + ctSz));
        jIn[WC_ML_KEM_SYM_SZ + ctSz] = 0x1f;
        jIn[jLen - 1] |= 0x80;
    }
#endif
    /* The samplers may read past the last noise block. */
    XMEMSET(noise, 0, MLKEM_J8_NOISE_SZ);

    readUnalignedWords64(seedW, seed, 4);
    readUnalignedWords64(rW, r, 4);
    XMEMSET(state, 0, sizeof(word64) * 25 * 8);

    /* Eight-way rounds while there is matrix or noise to generate. A noise
     * stream only starts when it fits in the round, so none is left running
     * at the end of one. */
    while ((next < streams) || (nNext < nStreams)) {
        /* Lane 0 is J's until it is absorbed. */
        unsigned int first = (t < jBlocks) ? 1 : 0;

        for (l = 0; l < 8; l++) {
            ls[l] = -1;
            ns[l] = -1;
            nb[l] = 0;
            if (l < first) {
                continue;
            }
            if (next < streams) {
                /* Start the next matrix polynomial. */
                ls[l] = (int)next;
                for (i = 0; i < 25; i++) {
                    state[8 * i + l] = 0;
                }
                for (i = 0; i < 4; i++) {
                    state[8 * i + l] = seedW[i];
                }
                if (!transposed) {
                    state[8 * 4 + l] = (word32)(0x1f0000 +
                        ((next / k) << 8) + (next % k));
                }
                else {
                    state[8 * 4 + l] = (word32)(0x1f0000 +
                        ((next % k) << 8) + (next / k));
                }
                state[8 * 20 + l] = W64LIT(0x8000000000000000);
                next++;
            }
            else if (nNext < nStreams) {
                /* Start the next noise stream. */
                ns[l] = (int)nNext++;
                mlkem_j8_noise_lane(state, l, rW, (unsigned int)ns[l]);
            }
        }

        for (blk = 0; blk < GEN_MATRIX_NBLOCKS; blk++) {
            unsigned int busy = 0;
            unsigned int last = 0;

        #ifdef MLKEM_J8_HAVE_J
            if (first) {
                /* Lane 0: absorb the next block of z || c. */
                for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                    state[8 * i] ^= readUnalignedWord64(
                        jIn + t * SHA3_256_BYTES + i * 8);
                }
            }
        #endif
            sha3_blocksx8_avx512(state);
            for (l = 0; l < 8; l++) {
                unsigned int nLen;
                byte* np;

                if (ns[l] < 0) {
                    continue;
                }
                /* Keep this block of the noise stream. */
                np = noise + (unsigned int)ns[l] * MLKEM_J8_NOISE_STRIDE +
                     nb[l] * SHA3_256_BYTES;
                for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                    writeUnalignedWord64(np + i * 8, state[8 * i + l]);
                }
                nLen = ((unsigned int)ns[l] < eta1Streams) ? eta1Blocks : 1;
                if (++nb[l] < nLen) {
                    continue;
                }
                /* Stream done: start the next if it fits in the round. */
                ns[l] = -1;
                if (nNext < nStreams) {
                    nLen = (nNext < eta1Streams) ? eta1Blocks : 1;
                    if (blk + nLen < GEN_MATRIX_NBLOCKS) {
                        ns[l] = (int)nNext++;
                        nb[l] = 0;
                        mlkem_j8_noise_lane(state, l, rW, (unsigned int)ns[l]);
                    }
                }
            }
        #ifdef MLKEM_J8_HAVE_J
            if (first && (++t == jBlocks)) {
                /* J(z || c): first bytes of lane 0. */
                for (i = 0; i < WC_ML_KEM_SS_SZ / 8; i++) {
                    writeUnalignedWord64(ss + i * 8, state[8 * i]);
                }
                first = 0;
            }
        #endif
            /* Output of a J, noise or idle lane is scratch. */
            mlkem_redistribute_21_rand_x8_avx512(state,
                rand + blk * SHA3_128_BYTES, GEN_MATRIX_SIZE);

            /* Lanes still running into the next block of this round. */
            for (l = 0; l < 8; l++) {
                if ((ls[l] >= 0) || (ns[l] >= 0)) {
                    busy++;
                    last = l;
                }
            }
            if ((blk + 1 == GEN_MATRIX_NBLOCKS) || first) {
                continue;
            }
            if (busy == 0) {
                /* Nothing left for this round. */
                break;
            }
            if ((busy == 1) && (ls[last] >= 0)) {
                /* Only one matrix stream left running: finish its blocks
                 * alone. All matrix streams have started, as a round with
                 * one left gives every free lane a matrix stream. Noise not
                 * yet started, if any, starts in the next round. */
                for (i = 0; i < 25; i++) {
                    one[i] = state[8 * i + last];
                }
                for (blk++; blk < GEN_MATRIX_NBLOCKS; blk++) {
                    mlkem_j8_block(one);
                    XMEMCPY(rand + last * GEN_MATRIX_SIZE +
                        blk * SHA3_128_BYTES, one, SHA3_128_BYTES);
                }
                /* Any more blocks continue from this state. */
                for (i = 0; i < 25; i++) {
                    state[8 * i + last] = one[i];
                }
                break;
            }
        }

        /* Sample each lane's polynomial. */
        for (l = 0; l < 8; l++) {
            sword16* p;
            unsigned int ctr;

            if (ls[l] < 0) {
                continue;
            }
            p = a + (unsigned int)ls[l] * MLKEM_N;
            ctr = mlkem_rej_uniform_n_ins(p, MLKEM_N,
                rand + l * GEN_MATRIX_SIZE, GEN_MATRIX_SIZE);
            if (ctr < MLKEM_N) {
                /* Too many rejected: continue this stream alone. */
                for (i = 0; i < 25; i++) {
                    one[i] = state[8 * i + l];
                }
                while (ctr < MLKEM_N) {
                    mlkem_j8_block(one);
                    XMEMCPY(rand + l * GEN_MATRIX_SIZE, one, SHA3_128_BYTES);
                    ctr += mlkem_rej_uniform_ins(p + ctr, MLKEM_N - ctr,
                        rand + l * GEN_MATRIX_SIZE, XOF_BLOCK_SIZE);
                }
            }
        }
    }

#ifdef MLKEM_J8_HAVE_J
    if (t < jBlocks) {
        /* Only J left: finish it on a single state. */
        for (i = 0; i < 25; i++) {
            one[i] = state[8 * i];
        }
        for (; t < jBlocks; t++) {
            for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                one[i] ^= readUnalignedWord64(jIn + t * SHA3_256_BYTES +
                    i * 8);
            }
            mlkem_j8_block(one);
        }
        for (i = 0; i < WC_ML_KEM_SS_SZ / 8; i++) {
            writeUnalignedWord64(ss + i * 8, one[i]);
        }
    }
#endif

    /* Sample the noise. */
    for (i = 0; i < nStreams; i++) {
        sword16* p;

        if (i < k) {
            p = vec1 + i * MLKEM_N;
        }
        else if (i < 2 * k) {
            p = vec2 + (i - k) * MLKEM_N;
        }
        else {
            p = poly;
        }
        if ((k == 2) && (i < eta1Streams)) {
            mlkem_cbd_eta3_ins(p, noise + i * MLKEM_J8_NOISE_STRIDE);
        }
        else {
            mlkem_cbd_eta2_ins(p, noise + i * MLKEM_J8_NOISE_STRIDE);
        }
    }

    /* z, J and the noise are secret; the J and noise lanes' output went
     * through rand. */
#ifdef MLKEM_J8_HAVE_J
    if (jBlocks > 0) {
        ForceZero(jIn, jLen);
    }
#endif
    ForceZero(state, sizeof(word64) * 25 * 8);
    ForceZero(one, sizeof(one));
    ForceZero(rand, 8 * GEN_MATRIX_SIZE);
    ForceZero(noise, MLKEM_J8_NOISE_SZ);
    ForceZero(rW, sizeof(rW));

    /* rand, jIn and noise are in state's allocation. */
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* WOLFSSL_MLKEM_HAVE_INTEL_AVX512 && MLKEM_GEN_NOISE_MATRIX */

#elif defined(MLKEM_RISCV_BLOCKSXN) && \
    (!defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) || \
     !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM))
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * The k * k SHAKE-128 streams are made up to MLKEM_RISCV_XN_MAX at a time,
 * all permuted together until every polynomial of the batch is full.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   k           Number of rows and columns.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 */
static int mlkem_gen_matrix_riscv64(sword16* a, int k, byte* seed,
    int transposed)
{
    word64 state[MLKEM_RISCV_XN_MAX * 25];
    unsigned int ctr[MLKEM_RISCV_XN_MAX];
    int e;
    int i;
    int n;
    word32 more;

    for (e = 0; e < k * k; e += n) {
        n = k * k - e;
        if (n > MLKEM_RISCV_XN_MAX) {
            n = MLKEM_RISCV_XN_MAX;
        }
        for (i = 0; i < n; i++) {
            word64 r = (word64)((e + i) / k);
            word64 c = (word64)((e + i) % k);
            if (!transposed) {
                state[i * 25 + 4] = 0x1f0000 + (r << 8) + c;
            }
            else {
                state[i * 25 + 4] = 0x1f0000 + (c << 8) + r;
            }
            ctr[i] = 0;
        }

        sha3_128_blocksxn_seed_riscv64(state, seed, (unsigned int)n);
        for (;;) {
            /* Sample random bytes to fill each polynomial. */
            more = 0;
            for (i = 0; i < n; i++) {
                if (ctr[i] < MLKEM_N) {
                    ctr[i] += MLKEM_REJ_UNIFORM_ASM(
                        a + (e + i) * MLKEM_N + ctr[i], MLKEM_N - ctr[i],
                        (byte*)(state + i * 25), XOF_BLOCK_SIZE);
                    if (ctr[i] < MLKEM_N) {
                        more |= (word32)1 << i;
                    }
                }
            }
            if (!more) {
                break;
            }
            /* Squeeze the next block of the streams not yet full. */
            sha3_blocksxn_mask_riscv64(state, (unsigned int)n, more);
        }
    }

    return 0;
}

#define mlkem_gen_matrix_k2_arm(a, seed, t) \
    mlkem_gen_matrix_riscv64(a, WC_ML_KEM_512_K, seed, t)
#define mlkem_gen_matrix_k3_arm(a, seed, t) \
    mlkem_gen_matrix_riscv64(a, WC_ML_KEM_768_K, seed, t)
#define mlkem_gen_matrix_k4_arm(a, seed, t) \
    mlkem_gen_matrix_riscv64(a, WC_ML_KEM_1024_K, seed, t)
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#elif defined(MLKEM_ASM_BLOCKSX3) && \
    (!defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) || \
     !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM))
/* Only mlkem_gen_matrix() calls these, and it is not built when both key
 * generation and encapsulation use the small-memory paths. */
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 */
static int mlkem_gen_matrix_k2_arm(sword16* a, byte* seed, int transposed)
{
    word64 state[3 * 25];
    word64* st = (word64*)state;
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;

    if (!transposed) {
        state[0*25 + 4] = 0x1f0000 + (0 << 8) + 0;
        state[1*25 + 4] = 0x1f0000 + (0 << 8) + 1;
        state[2*25 + 4] = 0x1f0000 + (1 << 8) + 0;
    }
    else {
        state[0*25 + 4] = 0x1f0000 + (0 << 8) + 0;
        state[1*25 + 4] = 0x1f0000 + (1 << 8) + 0;
        state[2*25 + 4] = 0x1f0000 + (0 << 8) + 1;
    }

    mlkem_shake128_blocksx3_seed(state, seed);
    /* Sample random bytes to create a polynomial. */
    p = (byte*)st;
    ctr0 = MLKEM_REJ_UNIFORM_ASM(a + 0 * MLKEM_N, MLKEM_N, p, XOF_BLOCK_SIZE);
    p += 25 * 8;
    ctr1 = MLKEM_REJ_UNIFORM_ASM(a + 1 * MLKEM_N, MLKEM_N, p, XOF_BLOCK_SIZE);
    p += 25 * 8;
    ctr2 = MLKEM_REJ_UNIFORM_ASM(a + 2 * MLKEM_N, MLKEM_N, p, XOF_BLOCK_SIZE);
    while ((ctr0 < MLKEM_N) || (ctr1 < MLKEM_N) || (ctr2 < MLKEM_N)) {
        mlkem_sha3_blocksx3(st);

        p = (byte*)st;
        ctr0 += MLKEM_REJ_UNIFORM_ASM(a + 0 * MLKEM_N + ctr0, MLKEM_N - ctr0,
            p, XOF_BLOCK_SIZE);
        p += 25 * 8;
        ctr1 += MLKEM_REJ_UNIFORM_ASM(a + 1 * MLKEM_N + ctr1, MLKEM_N - ctr1,
            p, XOF_BLOCK_SIZE);
        p += 25 * 8;
        ctr2 += MLKEM_REJ_UNIFORM_ASM(a + 2 * MLKEM_N + ctr2, MLKEM_N - ctr2,
            p, XOF_BLOCK_SIZE);
    }

    a += 3 * MLKEM_N;

    readUnalignedWords64(state, seed, 4);
    /* Transposed value same as not. */
    state[4] = 0x1f0000 + (1 << 8) + 1;
    XMEMSET(state + 5, 0, sizeof(*state) * (25 - 5));
    state[20] = W64LIT(0x8000000000000000);
    BlockSha3(state);
    p = (byte*)state;
    ctr0 = MLKEM_REJ_UNIFORM_ASM(a, MLKEM_N, p, XOF_BLOCK_SIZE);
    while (ctr0 < MLKEM_N) {
        BlockSha3(state);
        ctr0 += MLKEM_REJ_UNIFORM_ASM(a + ctr0, MLKEM_N - ctr0, p,
            XOF_BLOCK_SIZE);
    }

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 */
static int mlkem_gen_matrix_k3_arm(sword16* a, byte* seed, int transposed)
{
    int i;
    int k;
    word64 state[3 * 25];
    word64* st = (word64*)state;
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;

    for (k = 0; k < 3; k++) {
        for (i = 0; i < 3; i++) {
            if (!transposed) {
                state[i*25 + 4] = 0x1f0000 + ((k << 8) + i);
            }
            else {
                state[i*25 + 4] = 0x1f0000 + ((i << 8) + k);
            }
        }

        mlkem_shake128_blocksx3_seed(state, seed);
        /* Sample random bytes to create a polynomial. */
        p = (byte*)st;
        ctr0 = MLKEM_REJ_UNIFORM_ASM(a + 0 * MLKEM_N, MLKEM_N, p,
            XOF_BLOCK_SIZE);
        p += 25 * 8;
        ctr1 = MLKEM_REJ_UNIFORM_ASM(a + 1 * MLKEM_N, MLKEM_N, p,
            XOF_BLOCK_SIZE);
        p += 25 * 8;
        ctr2 = MLKEM_REJ_UNIFORM_ASM(a + 2 * MLKEM_N, MLKEM_N, p,
            XOF_BLOCK_SIZE);
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLKEM_N) || (ctr1 < MLKEM_N) || (ctr2 < MLKEM_N)) {
            mlkem_sha3_blocksx3(st);

            p = (byte*)st;
            ctr0 += MLKEM_REJ_UNIFORM_ASM(a + 0 * MLKEM_N + ctr0,
                MLKEM_N - ctr0, p, XOF_BLOCK_SIZE);
            p += 25 * 8;
            ctr1 += MLKEM_REJ_UNIFORM_ASM(a + 1 * MLKEM_N + ctr1,
                MLKEM_N - ctr1, p, XOF_BLOCK_SIZE);
            p += 25 * 8;
            ctr2 += MLKEM_REJ_UNIFORM_ASM(a + 2 * MLKEM_N + ctr2,
                MLKEM_N - ctr2, p, XOF_BLOCK_SIZE);
        }

        a += 3 * MLKEM_N;
    }

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @return  0 on success.
 */
static int mlkem_gen_matrix_k4_arm(sword16* a, byte* seed, int transposed)
{
    int i;
    int k;
    word64 state[3 * 25];
    word64* st = (word64*)state;
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;

    for (k = 0; k < 5; k++) {
        for (i = 0; i < 3; i++) {
            byte bi = ((k * 3) + i) / 4;
            byte bj = ((k * 3) + i) % 4;
            if (!transposed) {
                state[i*25 + 4] = 0x1f0000 + (bi << 8) + bj;
            }
            else {
                state[i*25 + 4] = 0x1f0000 + (bj << 8) + bi;
            }
        }

        mlkem_shake128_blocksx3_seed(state, seed);
        /* Sample random bytes to create a polynomial. */
        p = (byte*)st;
        ctr0 = MLKEM_REJ_UNIFORM_ASM(a + 0 * MLKEM_N, MLKEM_N, p,
            XOF_BLOCK_SIZE);
        p += 25 * 8;
        ctr1 = MLKEM_REJ_UNIFORM_ASM(a + 1 * MLKEM_N, MLKEM_N, p,
            XOF_BLOCK_SIZE);
        p += 25 * 8;
        ctr2 = MLKEM_REJ_UNIFORM_ASM(a + 2 * MLKEM_N, MLKEM_N, p,
            XOF_BLOCK_SIZE);
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLKEM_N) || (ctr1 < MLKEM_N) || (ctr2 < MLKEM_N)) {
            mlkem_sha3_blocksx3(st);

            p = (byte*)st;
            ctr0 += MLKEM_REJ_UNIFORM_ASM(a + 0 * MLKEM_N + ctr0,
                MLKEM_N - ctr0, p, XOF_BLOCK_SIZE);
            p += 25 * 8;
            ctr1 += MLKEM_REJ_UNIFORM_ASM(a + 1 * MLKEM_N + ctr1,
                MLKEM_N - ctr1, p, XOF_BLOCK_SIZE);
            p += 25 * 8;
            ctr2 += MLKEM_REJ_UNIFORM_ASM(a + 2 * MLKEM_N + ctr2,
                MLKEM_N - ctr2, p, XOF_BLOCK_SIZE);
        }

        a += 3 * MLKEM_N;
    }

    readUnalignedWords64(state, seed, 4);
    /* Transposed value same as not. */
    state[4] = 0x1f0000 + (3 << 8) + 3;
    XMEMSET(state + 5, 0, sizeof(*state) * (25 - 5));
    state[20] = W64LIT(0x8000000000000000);
    BlockSha3(state);
    p = (byte*)state;
    ctr0 = MLKEM_REJ_UNIFORM_ASM(a, MLKEM_N, p, XOF_BLOCK_SIZE);
    while (ctr0 < MLKEM_N) {
        BlockSha3(state);
        ctr0 += MLKEM_REJ_UNIFORM_ASM(a + ctr0, MLKEM_N - ctr0, p,
            XOF_BLOCK_SIZE);
    }

    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif
#endif /* USE_INTEL_SPEEDUP */

#if !defined(MLKEM_ASM_BLOCKSX3) || defined(MLKEM_SMALL_MEM_C_PATHS) || \
    defined(MLKEM_HASH_CB_SWITCH)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Absorb the seed data for squeezing out pseudo-random data.
 *
 * FIPS 203, Section 4.1:
 * 1. XOF.init() = SHAKE128.Init().
 * 2. XOF.Absorb(ctx,str) = SHAKE128.Absorb(ctx,str).
 *
 * @param  [in, out]  shake128  SHAKE-128 object.
 * @param  [in]       seed      Data to absorb.
 * @param  [in]       len       Length of data to absorb in bytes.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mlkem_xof_absorb(wc_Shake* shake128, const byte* seed, int len)
{
    int ret;

    ret = wc_Shake128_Reset(shake128);
    if (ret == 0) {
        ret = wc_Shake128_Absorb(shake128, seed, (word32)len);
    }

    return ret;
}

/* Squeeze the state to produce pseudo-random data.
 *
 * FIPS 203, Section 4.1:
 * 3. XOF.Squeeze(ctx,l) = SHAKE128.Squeeze(ctx,8.l).
 *
 * @param  [in, out]  shake128  SHAKE-128 object.
 * @param  [out]      out       Buffer to write to.
 * @param  [in]       blocks    Number of blocks to write.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mlkem_xof_squeezeblocks(wc_Shake* shake128, byte* out, int blocks)
{
    return wc_Shake128_SqueezeBlocks(shake128, out, (word32)blocks);
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

/* New/Initialize SHA-3 object.
 *
 * FIPS 203, Section 4.1:
 * H(s) := SHA3-256(s)
 *
 * @param  [in, out]  hash    SHA-3 object.
 * @param  [in]       heap    Dynamic memory allocator hint.
 * @param  [in]       devId   Device id.
 * @return  0 on success always.
 */
int mlkem_hash_new(wc_Sha3* hash, void* heap, int devId)
{
    return wc_InitSha3_256(hash, heap, devId);
}

/* Free SHA-3 object.
 *
 * FIPS 203, Section 4.1:
 * H(s) := SHA3-256(s)
 *
 * @param  [in, out]  hash  SHA-3 object.
 */
void mlkem_hash_free(wc_Sha3* hash)
{
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
    /* G() leaves it typed SHA3-512; free it as created. */
    hash->hashType = WC_HASH_TYPE_SHA3_256;
#endif
    wc_Sha3_256_Free(hash);
}

/* Hash data using SHA3-256 with SHA-3 object.
 *
 * FIPS 203, Section 4.1:
 * H(s) := SHA3-256(s)
 *
 * @param  [in, out]  hash     SHA-3 object.
 * @param  [in]       data     Data to be hashed.
 * @param  [in]       dataLen  Length of data in bytes.
 * @param  [out]      out      Hash of data.
 * @return  0 on success.
 */
int mlkem_hash256(wc_Sha3* hash, const byte* data, word32 dataLen, byte* out)
{
    int ret;

    /* Process all data. */
    ret = wc_Sha3_256_Update(hash, data, dataLen);
    if (ret == 0) {
        /* Calculate Hash of data passed in and re-initialize. */
        ret = wc_Sha3_256_Final(hash, out);
    }

    return ret;
}

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Hash one or two blocks of data using SHA3-512 with SHA-3 object.
 *
 * FIPS 203, Section 4.1:
 * G(s) := SHA3-512(s)
 *
 * @param  [in, out]  hash      SHA-3 object.
 * @param  [in]       data1     First block of data to be hashed.
 * @param  [in]       data1Len  Length of first block of data in bytes.
 * @param  [in]       data2     Second block of data to be hashed. May be NULL.
 * @param  [in]       data2Len  Length of second block of data in bytes.
 * @param  [out]      out       Hash of all data.
 * @return  0 on success.
 */
int mlkem_hash512(wc_Sha3* hash, const byte* data1, word32 data1Len,
    const byte* data2, word32 data2Len, byte* out)
{
    int ret;

    /* Process first block of data. */
    ret = wc_Sha3_512_Update(hash, data1, data1Len);
    /* Check if there is a second block of data. */
    if ((ret == 0) && (data2 != NULL) && (data2Len > 0)) {
        /* Process second block of data. */
        ret = wc_Sha3_512_Update(hash, data2, data2Len);
    }
    if (ret == 0) {
        /* Calculate Hash of data passed in and re-initialize. */
        ret = wc_Sha3_512_Final(hash, out);
    }

    return ret;
}

/* Reset SHAKE-256 object, keeping its heap hint and device id.
 *
 * @param  [in, out]  prf  SHAKE-256 object created with mlkem_prf_new().
 * @return  0 on success.
 * @return  Other negative value when resetting the object fails.
 */
int mlkem_prf_reset(wc_Shake* prf)
{
    return wc_Shake256_Reset(prf);
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

/* New/Initialize SHAKE-256 object.
 *
 * FIPS 203, Section 4.1, 4.3:
 * PRF_eta(s,b) := SHAKE256(s||b,8.64.eta)
 *
 * @param  [in, out]  prf    SHAKE-256 object.
 * @param  [in]       heap   Dynamic memory allocator hint.
 * @param  [in]       devId  Device id.
 * @return  0 on success always.
 */
int mlkem_prf_new(wc_Shake* prf, void* heap, int devId)
{
    return wc_InitShake256(prf, heap, devId);
}

/* Free SHAKE-256 object.
 *
 * FIPS 203, Section 4.1, 4.3:
 * PRF_eta(s,b) := SHAKE256(s||b,8.64.eta)
 *
 * @param  [in, out]  prf  SHAKE-256 object.
 */
void mlkem_prf_free(wc_Shake* prf)
{
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
    /* Matrix generation leaves it typed SHAKE-128; free it as created. */
    prf->hashType = WC_HASH_TYPE_SHAKE256;
#endif
    wc_Shake256_Free(prf);
}

#if !defined(MLKEM_ASM_BLOCKSX3) || defined(MLKEM_SMALL_MEM_C_PATHS) || \
    defined(MLKEM_HASH_CB_SWITCH)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
#if !defined(USE_INTEL_SPEEDUP) || defined(MLKEM_HASH_CB_SWITCH)
/* mlkem_prf() through the SHAKE-256 API. */
static int mlkem_prf_api(wc_Shake* shake256, byte* out, unsigned int outLen,
    const byte* key)
{
    int ret;

    /* Process all data. */
    ret = wc_Shake256_Update(shake256, key, WC_ML_KEM_SYM_SZ + 1);
    if (ret == 0) {
        /* Calculate Hash of data passed in and re-initialize. */
        ret = wc_Shake256_Final(shake256, out, outLen);
    }

    return ret;
}
#endif

/* Create pseudo-random data from the key using SHAKE-256.
 *
 * FIPS 203, Section 4.1, 4.3:
 * PRF_eta(s,b) := SHAKE256(s||b,8.64.eta)
 *
 * @param  [in, out]  shake256  SHAKE-256 object.
 * @param  [out]      out       Buffer to write to.
 * @param  [in]       outLen    Number of bytes to write.
 * @param  [in]       key       Data to derive from. Must be:
 *                                WC_ML_KEM_SYM_SZ + 1 bytes in length.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mlkem_prf(wc_Shake* shake256, byte* out, unsigned int outLen,
    const byte* key)
{
#ifdef USE_INTEL_SPEEDUP
    word64 state[25];

#ifdef MLKEM_HASH_CB_SWITCH
    if (!MLKEM_PRF_SW_ONLY(shake256))
        return mlkem_prf_api(shake256, out, outLen, key);
#endif
    (void)shake256;

    /* Put first WC_ML_KEM_SYM_SZ bytes of key into blank state. */
    readUnalignedWords64(state, key, WC_ML_KEM_SYM_SZ / sizeof(word64));
    /* Last byte in with end of content marker. */
    state[WC_ML_KEM_SYM_SZ / 8] = 0x1f00 | key[WC_ML_KEM_SYM_SZ];
    /* Set rest of state to 0. */
    XMEMSET(state + WC_ML_KEM_SYM_SZ / 8 + 1, 0,
        (25 - WC_ML_KEM_SYM_SZ / 8 - 1) * sizeof(word64));
    /* ... except for rate marker. */
    state[WC_SHA3_256_COUNT - 1] = W64LIT(0x8000000000000000);

    /* Generate as much output as is required. */
    while (outLen > 0) {
        /* Get as much of an output block as is needed. */
        unsigned int len = min(outLen, WC_SHA3_256_BLOCK_SIZE);

        /* Perform a block operation on the state for next block of output. */
#ifndef WC_SHA3_NO_ASM
        if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
            sha3_block_bmi2(state);
        }
        else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0) {
                ForceZero(state, sizeof(state));
                return svr_ret;
            }
            sha3_block_avx2(state);
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* !WC_SHA3_NO_ASM */
        {
            BlockSha3(state);
        }

        /* Copy the state as output. */
        XMEMCPY(out, state, len);
        /* Update output pointer and length. */
        out += len;
        outLen -= len;
    }

    /* state holds secret PRF output. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
    return 0;
#else
    return mlkem_prf_api(shake256, out, outLen, key);
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#ifdef WOLFSSL_MLKEM_KYBER
#ifdef USE_INTEL_SPEEDUP
/* Create pseudo-random key from the seed using SHAKE-256.
 *
 * @param  [in]  seed      Data to derive from.
 * @param  [in]  seedLen   Length of data to derive from in bytes.
 * @param  [out] out       Buffer to write to.
 * @param  [in]  outLen    Number of bytes to derive.
 * @return  0 on success, or the error from a refused vector-register save.
 */
int mlkem_kdf(const byte* seed, int seedLen, byte* out, int outLen)
{
    word64 state[25];
    word32 len64 = seedLen / 8;

    readUnalignedWords64(state, seed, len64);
    state[len64] = 0x1f;
    XMEMSET(state + len64 + 1, 0, (25 - len64 - 1) * sizeof(word64));
    state[WC_SHA3_256_COUNT - 1] = W64LIT(0x8000000000000000);

#ifndef WC_SHA3_NO_ASM
    if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
        sha3_block_bmi2(state);
    }
    else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0) {
            ForceZero(state, sizeof(state));
            return svr_ret;
        }
        sha3_block_avx2(state);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        BlockSha3(state);
    }
    XMEMCPY(out, state, outLen);

    /* state holds secret KDF output. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
    return 0;
}
#endif

#if defined(WOLFSSL_ARMASM) && defined(__aarch64__)
/* Create pseudo-random key from the seed using SHAKE-256.
 *
 * @param  [in]  seed      Data to derive from.
 * @param  [in]  seedLen   Length of data to derive from in bytes.
 * @param  [out] out       Buffer to write to.
 * @param  [in]  outLen    Number of bytes to derive.
 * @return  0 on success always.
 */
int mlkem_kdf(const byte* seed, int seedLen, byte* out, int outLen)
{
    word64 state[25];
    word32 len64 = seedLen / 8;

    readUnalignedWords64(state, seed, len64);
    state[len64] = 0x1f;
    XMEMSET(state + len64 + 1, 0, (25 - len64 - 1) * sizeof(word64));
    state[WC_SHA3_256_COUNT - 1] = W64LIT(0x8000000000000000);

    BlockSha3(state);
    XMEMCPY(out, state, outLen);

    /* state holds secret KDF output. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
    return 0;
}
#endif
#endif

#if defined(MLKEM_RISCV_BLOCKSXN) && defined(MLKEM_GEN_NOISE_MATRIX)
/* Keccak states in the pool of mlkem_gen_noise_matrix_j_riscv64(). J and up
 * to 15 matrix streams: all of ML-KEM-768's, all but one of ML-KEM-1024's. */
#define MLKEM_RISCV_J_SLOTS     16

/* What a state of the pool is generating. */
#define MLKEM_RISCV_J_FREE      0
#define MLKEM_RISCV_J_J         1
#define MLKEM_RISCV_J_MATRIX    2
#define MLKEM_RISCV_J_NOISE     3

/* Number of Keccak states a pass of sha3_blocksxn_riscv64() holds: VLEN / 64,
 * or one with WOLFSSL_RISCV_SHA3_SCALAR_BATCH (states permuted in turn).
 *
 * @return  States per pass.
 */
static WC_INLINE unsigned int mlkem_riscv64_xn_lanes(void)
{
#ifdef WOLFSSL_RISCV_SHA3_SCALAR_BATCH
    return 1;
#else
    return sha3_riscv64_vlen64();
#endif
}

/* Start a SHAKE stream from a 32-byte seed and a nonce word.
 *
 * @param  [out]  s      Keccak state.
 * @param  [in]   seedW  Seed as words.
 * @param  [in]   nonce  Word after the seed: nonce bytes and domain bits.
 * @param  [in]   pad    Last lane of the rate: 20 for SHAKE-128, 16 for
 *                       SHAKE-256.
 */
static void mlkem_riscv64_start_stream(word64* s, const word64* seedW,
    word64 nonce, unsigned int pad)
{
    XMEMSET(s, 0, 25 * sizeof(word64));
    s[0] = seedW[0];
    s[1] = seedW[1];
    s[2] = seedW[2];
    s[3] = seedW[3];
    s[4] = nonce;
    s[pad] = W64LIT(0x8000000000000000);
}

/* Generate noise and the matrix (or transpose), and derive J(z || c) when
 * asked, sharing vector Keccak passes.
 *
 * A vector pass permutes VLEN / 64 states for the cost of one, so the streams
 * are kept in a pool permuted together, a round at a time. J's blocks
 * (9 for ML-KEM-768) depend on each other, so J starts at once with every
 * matrix stream it has room for; the noise streams, needing one block each
 * (two with eta1 = 3, ML-KEM-512), fill the rest of the last pass of a round
 * and then states that have finished. Finished states are compacted out so
 * each round permutes as few passes as it can. After the matrix, J is mostly
 * absorbing alone, with the free lanes of its passes taking what noise is
 * left.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d), Steps 3-15,
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r), Steps 4-17 and
 * FIPS 203, Algorithm 18: ML-KEM.Decaps_internal(dk,c), Step 7
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   k           Number of dimensions. k x k polynomials.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   transposed  Whether A or A^T is generated.
 * @param  [in]   z           Implicit rejection value. NULL with ct.
 * @param  [in]   ct          Cipher text. NULL when J is not derived.
 * @param  [in]   ctSz        Length of cipher text in bytes.
 * @param  [out]  ss          J(z || c), WC_ML_KEM_SS_SZ bytes. NULL with ct.
 * @param  [out]  vec1        s or y.
 * @param  [out]  vec2        e or e_1: eta1 without poly, otherwise eta2.
 * @param  [out]  poly        e_2. NULL for key generation.
 * @param  [in]   r           Seed for the noise: WC_ML_KEM_SYM_SZ bytes.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_noise_matrix_j_riscv64(sword16* a, int k, byte* seed,
    int transposed, const byte* z, const byte* ct, word32 ctSz, byte* ss,
    sword16* vec1, sword16* vec2, sword16* poly, const byte* r)
{
    unsigned int jLen = WC_ML_KEM_SYM_SZ + ctSz;
    unsigned int jBlocks = jLen / SHA3_256_BYTES + 1;
    unsigned int jt = 0;
    unsigned int mCnt = (unsigned int)(k * k);
    unsigned int nCnt = (unsigned int)(2 * k + ((poly != NULL) ? 1 : 0));
    unsigned int nextM = 0;
    unsigned int nextN = 0;
    unsigned int lanes = mlkem_riscv64_xn_lanes();
    unsigned int used = (ct != NULL) ? 1 : 0;
    /* Most states used at once: those to zeroize. */
    unsigned int most = used;
    unsigned int sl;
    unsigned int i;
    /* Noise streams with eta1 = 3 (ML-KEM-512) take two blocks: vec1, and
     * vec2 too without poly. */
    unsigned int twoBlk = 0;
    byte kind[MLKEM_RISCV_J_SLOTS];
    byte idx[MLKEM_RISCV_J_SLOTS];
    byte blk[MLKEM_RISCV_J_SLOTS];
    word16 ctr[MLKEM_RISCV_J_SLOTS];
    word64 seedW[4];
    word64 rW[4];
    byte last[SHA3_256_BYTES];
#ifdef WOLFSSL_SMALL_STACK
    word64* state;
#else
    word64 state[MLKEM_RISCV_J_SLOTS * 25];
#endif
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
    /* Streams with eta1 = 3: at most 2 * k = 4 of them. */
    byte rand3[2 * WC_ML_KEM_512_K * ETA3_RAND_SIZE];

    if (k == WC_ML_KEM_512_K) {
        twoBlk = (poly != NULL) ? (unsigned int)k : 2 * (unsigned int)k;
    }
#endif

#ifdef WOLFSSL_SMALL_STACK
    state = (word64*)XMALLOC(MLKEM_RISCV_J_SLOTS * 25 * sizeof(word64), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (state == NULL) {
        return MEMORY_E;
    }
#endif
    readUnalignedWords64(seedW, seed, 4);
    readUnalignedWords64(rW, r, 4);

    if (ct != NULL) {
        /* Last block of z || c, padded for SHAKE-256 (domain 0x1f, final
         * bit). */
        i = jLen - (jBlocks - 1) * SHA3_256_BYTES;
        XMEMCPY(last, ct + ctSz - i, i);
        XMEMSET(last + i, 0, SHA3_256_BYTES - i);
        last[i] = 0x1f;
        last[SHA3_256_BYTES - 1] |= 0x80;

        /* State 0 is J's. */
        XMEMSET(state, 0, 25 * sizeof(word64));
        kind[0] = MLKEM_RISCV_J_J;
    }

    for (;;) {
        /* Start pending streams in finished states and new ones: matrix
         * and two-block noise streams in every state there is, other noise
         * streams only to the end of the last pass. */
        for (sl = 0; ((nextM < mCnt) || (nextN < nCnt)) &&
                (sl < MLKEM_RISCV_J_SLOTS); sl++) {
            word64* st = state + sl * 25;

            if (sl == used) {
                if ((nextM >= mCnt) && (nextN >= twoBlk) &&
                        ((nextN >= nCnt) || ((sl > 0) && (sl % lanes == 0)))) {
                    break;
                }
                kind[sl] = MLKEM_RISCV_J_FREE;
                used++;
            }
            if (kind[sl] != MLKEM_RISCV_J_FREE) {
                continue;
            }
            if (nextM < mCnt) {
                word64 rr = (word64)(nextM / (unsigned int)k);
                word64 cc = (word64)(nextM % (unsigned int)k);

                mlkem_riscv64_start_stream(st, seedW, transposed ?
                    (0x1f0000 + (cc << 8) + rr) : (0x1f0000 + (rr << 8) + cc),
                    WC_SHA3_128_COUNT - 1);
                kind[sl] = MLKEM_RISCV_J_MATRIX;
                idx[sl] = (byte)nextM++;
                ctr[sl] = 0;
            }
            else if (nextN < nCnt) {
                mlkem_riscv64_start_stream(st, rW, 0x1f00 + (word64)nextN,
                    WC_SHA3_256_COUNT - 1);
                kind[sl] = MLKEM_RISCV_J_NOISE;
                idx[sl] = (byte)nextN++;
                blk[sl] = 0;
            }
        }
        while ((used > 0) && (kind[used - 1] == MLKEM_RISCV_J_FREE)) {
            used--;
        }
        if (used == 0) {
            break;
        }
        if (used > most) {
            most = used;
        }

        if ((ct != NULL) && (kind[0] == MLKEM_RISCV_J_J)) {
            /* Absorb the next block of z || c. */
            const byte* in;

            if (jt == 0) {
                /* z, then the start of c: no pointer before c is formed. */
                for (i = 0; i < WC_ML_KEM_SYM_SZ / 8; i++) {
                    state[i] ^= readUnalignedWord64(z + i * 8);
                }
                for (; i < WC_SHA3_256_COUNT; i++) {
                    state[i] ^= readUnalignedWord64(ct + i * 8 -
                        WC_ML_KEM_SYM_SZ);
                }
            }
            else {
                if (jt == jBlocks - 1) {
                    in = last;
                }
                else {
                    in = ct + jt * SHA3_256_BYTES - WC_ML_KEM_SYM_SZ;
                }
                for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                    state[i] ^= readUnalignedWord64(in + i * 8);
                }
            }
        }

    #ifdef WOLFSSL_RISCV_SHA3_SCALAR_BATCH
        /* States freed below the last one in use are holes: one permutation
         * each saved. */
        {
            word32 live = 0;

            for (sl = 0; sl < used; sl++) {
                if (kind[sl] != MLKEM_RISCV_J_FREE) {
                    live |= (word32)1 << sl;
                }
            }
            sha3_blocksxn_mask_riscv64(state, used, live);
        }
    #else
        /* Holes ride along in lanes the pass has anyway. */
        sha3_blocksxn_riscv64(state, used);
    #endif

        /* Use each state's block. */
        for (sl = 0; sl < used; sl++) {
            word64* st = state + sl * 25;
            sword16* p;

            switch (kind[sl]) {
            case MLKEM_RISCV_J_J:
                if (++jt == jBlocks) {
                    XMEMCPY(ss, st, WC_ML_KEM_SS_SZ);
                    kind[sl] = MLKEM_RISCV_J_FREE;
                }
                break;
            case MLKEM_RISCV_J_MATRIX:
                p = a + idx[sl] * MLKEM_N;
                ctr[sl] = (word16)(ctr[sl] + MLKEM_REJ_UNIFORM_ASM(p + ctr[sl],
                    MLKEM_N - ctr[sl], (byte*)st, XOF_BLOCK_SIZE));
                if (ctr[sl] == MLKEM_N) {
                    kind[sl] = MLKEM_RISCV_J_FREE;
                }
                break;
            case MLKEM_RISCV_J_NOISE:
                i = idx[sl];
                p = (i < (unsigned int)k) ? vec1 + i * MLKEM_N :
                    (i < 2 * (unsigned int)k) ? vec2 + (i - k) * MLKEM_N : poly;
            #if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
                if (i < twoBlk) {
                    /* eta1 = 3: two blocks. */
                    if (blk[sl]++ == 0) {
                        XMEMCPY(rand3 + i * ETA3_RAND_SIZE, st,
                            SHA3_256_BYTES);
                        break;
                    }
                    XMEMCPY(rand3 + i * ETA3_RAND_SIZE + SHA3_256_BYTES, st,
                        ETA3_RAND_SIZE - SHA3_256_BYTES);
                    mlkem_cbd_eta3(p, rand3 + i * ETA3_RAND_SIZE);
                }
                else
            #endif
                {
                    mlkem_cbd_eta2(p, (byte*)st);
                }
                kind[sl] = MLKEM_RISCV_J_FREE;
                break;
            default:
                break;
            }
        }

        /* Fill holes from the end when nothing is waiting to start. J, in
         * state 0 while it lasts, is never moved. */
        if ((nextM >= mCnt) && (nextN >= nCnt)) {
            for (sl = 0; sl < used; sl++) {
                if (kind[sl] != MLKEM_RISCV_J_FREE) {
                    continue;
                }
                while ((used > sl) && (kind[used - 1] == MLKEM_RISCV_J_FREE)) {
                    used--;
                }
                if (used <= sl + 1) {
                    break;
                }
                used--;
                XMEMCPY(state + sl * 25, state + used * 25,
                    25 * sizeof(word64));
                kind[sl] = kind[used];
                idx[sl] = idx[used];
                blk[sl] = blk[used];
                ctr[sl] = ctr[used];
                kind[used] = MLKEM_RISCV_J_FREE;
            }
        }
        while ((used > 0) && (kind[used - 1] == MLKEM_RISCV_J_FREE)) {
            used--;
        }
    }

    /* The states hold secret noise and z. */
    ForceZero(state, most * 25 * sizeof(word64));
    ForceZero(rW, sizeof(rW));
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
    ForceZero(rand3, sizeof(rand3));
#endif
#ifdef WOLFSSL_SMALL_STACK
    XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return 0;
}
#endif /* MLKEM_RISCV_BLOCKSXN && MLKEM_GEN_NOISE_MATRIX */

#ifndef WOLFSSL_NO_ML_KEM
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Derive the secret from z and cipher text.
 *
 * @param [in, out]  prf   SHAKE-256 object.
 * @param [in]       z     Implicit rejection value.
 * @param [in]       ct    Cipher text.
 * @param [in]       ctSz  Length of cipher text in bytes.
 * @param [out]      ss    Shared secret.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  Other negative value when a hash error occurred.
 */
int mlkem_derive_secret(wc_Shake* prf, const byte* z, const byte* ct,
    word32 ctSz, byte* ss)
{
    int ret;

    ret = mlkem_prf_reset(prf);
#ifdef USE_INTEL_SPEEDUP
    if ((ret == 0) && MLKEM_PRF_SW_ONLY(prf)) {
        XMEMCPY(prf->t, z, WC_ML_KEM_SYM_SZ);
        XMEMCPY(prf->t + WC_ML_KEM_SYM_SZ, ct,
            WC_SHA3_256_COUNT * 8 - WC_ML_KEM_SYM_SZ);
        prf->i = WC_ML_KEM_SYM_SZ + WC_SHA3_256_COUNT * 8 - WC_ML_KEM_SYM_SZ;
        ct += WC_SHA3_256_COUNT * 8 - WC_ML_KEM_SYM_SZ;
        ctSz -= WC_SHA3_256_COUNT * 8 - WC_ML_KEM_SYM_SZ;
    }
    else
#endif
    if (ret == 0) {
        ret = wc_Shake256_Update(prf, z, WC_ML_KEM_SYM_SZ);
    }
    if (ret == 0) {
        ret = wc_Shake256_Update(prf, ct, ctSz);
    }
    if (ret == 0) {
        ret = wc_Shake256_Final(prf, ss, WC_ML_KEM_SS_SZ);
    }

    return ret;
}
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM

/* Generate the re-encryption's noise and matrix (or transpose), and derive
 * the implicit rejection secret J(z || c).
 *
 * The same as mlkem_get_noise(), mlkem_gen_matrix() and then
 * mlkem_derive_secret(); with AVX-512 the noise, matrix and J are hashed in
 * the same eight-way Keccak calls. With AVX2 the matrix and J are hashed in
 * the same four-way Keccak calls, and with ML-KEM-512 the noise too.
 *
 * @param [in, out]  prf         XOF and SHAKE-256 object.
 * @param [out]      vec1       y.
 * @param [out]      vec2       e_1.
 * @param [out]      poly       e_2.
 * @param [in, out]  r          Noise seed: WC_ML_KEM_SYM_SZ bytes and one
 *                              more for the stream number.
 * @param [out]      a           Matrix of uniform integers.
 * @param [in]       k           Number of dimensions. k x k polynomials.
 * @param [in]       seed        Bytes to seed XOF generation.
 * @param [in]       transposed  Whether A or A^T is generated.
 * @param [in]       z           Implicit rejection value.
 * @param [in]       ct          Cipher text.
 * @param [in]       ctSz        Length of cipher text in bytes: the ML-KEM
 *                               cipher text size for k.
 * @param [out]      ss          J(z || c).
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  Other negative value when a hash error occurred.
 */
int mlkem_gen_noise_matrix_derive_secret(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* r, sword16* a, int k, byte* seed,
    int transposed, const byte* z, const byte* ct, word32 ctSz, byte* ss)
{
    int ret = 0;

#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    /* MLKEM_XOF_SW_ONLY() is 1 or the same as MLKEM_PRF_SW_ONLY(). */
    if (MLKEM_PRF_SW_ONLY(prf) &&
            USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        /* Noise, matrix and J in one eight-way schedule. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_matrix_j_avx512(a, (unsigned int)k, seed,
                transposed, z, ct, ctSz, ss, vec1, vec2, poly, r);
            RESTORE_VECTOR_REGISTERS();
        }
        return ret;
    }
    #endif
    /* AVX-512 with a software PRF has already returned. */
    if (MLKEM_PRF_SW_ONLY(prf) && IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        /* Only ML-KEM-512 leaves lanes free for the noise. */
        int noiseHere = 0;
    #ifdef WOLFSSL_WC_ML_KEM_512
        noiseHere = (k == WC_ML_KEM_512_K);
    #endif
        if (!noiseHere) {
            ret = mlkem_get_noise(prf, k, vec1, vec2, poly, r);
        }
        if (ret == 0) {
            ret = SAVE_VECTOR_REGISTERS2();
        }
        if (ret == 0) {
            ret = mlkem_gen_matrix_j_avx2(a, (unsigned int)k, seed,
                transposed, z, ct, ctSz, ss, noiseHere ? vec1 : NULL, vec2,
                poly, r);
            RESTORE_VECTOR_REGISTERS();
        }
        return ret;
    }
#elif defined(MLKEM_RISCV_BLOCKSXN)
    if (MLKEM_PRF_SW_ONLY(prf)) {
        /* Noise, matrix and J in shared vector Keccak passes. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_noise_matrix_j_riscv64(a, k, seed, transposed, z,
                ct, ctSz, ss, vec1, vec2, poly, r);
            RESTORE_VECTOR_REGISTERS();
        }
        return ret;
    }
#endif

    ret = mlkem_get_noise(prf, k, vec1, vec2, poly, r);
    if (ret == 0) {
        ret = mlkem_gen_matrix(prf, a, k, seed, transposed);
    }
    if (ret == 0) {
        ret = mlkem_derive_secret(prf, z, ct, ctSz, ss);
    }
    return ret;
}
#endif /* !WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM */
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#ifdef MLKEM_GEN_NOISE_MATRIX
/* Generate noise and the matrix (or transpose).
 *
 * The same as mlkem_get_noise() and then mlkem_gen_matrix(); with AVX-512
 * and ML-KEM-512 they are hashed in the same eight-way Keccak calls: the
 * matrix leaves half the lanes free. ML-KEM-768 would save one single-state
 * permutation, no more than the generic schedule costs, and ML-KEM-1024's
 * matrix fills whole eight-way rounds already.
 *
 * @param [in, out]  prf         XOF and SHAKE-256 object.
 * @param [out]      vec1        s or y.
 * @param [out]      vec2        e or e_1.
 * @param [out]      poly        e_2. NULL for key generation.
 * @param [in, out]  r           Noise seed: WC_ML_KEM_SYM_SZ bytes and one
 *                               more for the stream number.
 * @param [out]      a           Matrix of uniform integers.
 * @param [in]       k           Number of dimensions. k x k polynomials.
 * @param [in]       seed        Bytes to seed XOF generation.
 * @param [in]       transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  Other negative value when a hash error occurred.
 */
int mlkem_gen_noise_matrix(MLKEM_PRF_T* prf, sword16* vec1, sword16* vec2,
    sword16* poly, byte* r, sword16* a, int k, byte* seed, int transposed)
{
    int ret = 0;

#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM) && \
    defined(WOLFSSL_MLKEM_HAVE_INTEL_AVX512)
    /* MLKEM_XOF_SW_ONLY() is 1 or the same as MLKEM_PRF_SW_ONLY(). */
    if ((k == 2) && MLKEM_PRF_SW_ONLY(prf) &&
            USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_matrix_j_avx512(a, (unsigned int)k, seed,
                transposed, NULL, NULL, 0, NULL, vec1, vec2, poly, r);
            RESTORE_VECTOR_REGISTERS();
        }
        return ret;
    }
#elif defined(MLKEM_RISCV_BLOCKSXN)
    /* ML-KEM-512 key generation's four matrix and four two-block noise
     * streams fill whole passes of fewer than eight states either way: there
     * the separate calls, seeding the states in registers, are cheaper. */
    if (MLKEM_PRF_SW_ONLY(prf) && ((k != WC_ML_KEM_512_K) || (poly != NULL) ||
            (mlkem_riscv64_xn_lanes() >= 8))) {
        /* Noise and matrix in shared vector Keccak passes. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_noise_matrix_j_riscv64(a, k, seed, transposed,
                NULL, NULL, 0, NULL, vec1, vec2, poly, r);
            RESTORE_VECTOR_REGISTERS();
        }
        return ret;
    }
#endif

    ret = mlkem_get_noise(prf, k, vec1, vec2, poly, r);
    if (ret == 0) {
        ret = mlkem_gen_matrix(prf, a, k, seed, transposed);
    }
    return ret;
}
#endif /* MLKEM_GEN_NOISE_MATRIX */

#if (!defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_RISCV_ASM)) || \
    (defined(__aarch64__) && defined(MLKEM_HASH_CB_SWITCH))
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Rejection sampling on uniform random bytes to generate uniform random
 * integers mod q.
 *
 * FIPS 203, Algorithm 7: SampleNTT(B)
 * Takes a 32-byte seed and two indices as input and outputs a pseudorandom
 * element of T_q.
 *   ...
 *   4: while j < 256 do
 *   5:     (ctx,C) <- XOF.Squeeze(ctx,3)
 *   6:     d1 <- C[0] + 256.(C[1] mod 16)
 *   7:     d2 <- lower(C[1] / 16) + 16.C[2]
 *   8:     if d1 < q then
 *   9:         a_hat[j] <- d1
 *  10:         j <- j + 1
 *  11:     end if
 *  12:     if d2 < q and j < 256 then
 *  13:         a_hat[j] <- d2
 *  14:         j <- j + 1
 *  15:     end if
 *  16: end while
 *  ...
 *
 * @param  [out]  p     Uniform random integers mod q.
 * @param  [in]   len   Maximum number of integers.
 * @param  [in]   r     Uniform random bytes buffer.
 * @param  [in]   rLen  Length of random data in buffer.
 * @return  Number of integers sampled.
 */
static unsigned int mlkem_rej_uniform_c(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen)
{
    unsigned int i;
    unsigned int j;

#if defined(WOLFSSL_MLKEM_SMALL) || !defined(WC_64BIT_CPU) || \
    defined(BIG_ENDIAN_ORDER) || defined(WOLFSSL_WIDE_BYTE)
    /* Keep sampling until max number of integers reached or buffer is used up.
     * Step 4. */
    for (i = 0, j = 0; (i < len) && (j <= rLen - 3); j += 3) {
        /* Step 5 - Now using 3 bytes of what the caller generated. */
        /* Use 24 bits (3 bytes) as two 12 bits integers. */
        /* Step 6. */
        sword16 v0 = ((r[0] >> 0) | ((word16)r[1] << 8)) & 0xFFF;
        /* Step 7. */
        sword16 v1 = ((r[1] >> 4) | ((word16)r[2] << 4)) & 0xFFF;

        /* Reject first 12-bit integer if greater than or equal to q.
         * Step 8 */
        if (v0 < MLKEM_Q) {
            /* Steps 9-10 */
            p[i++] = v0;
        }
        /* Check second if we don't have enough integers yet.
         * Reject second 12-bit integer if greater than or equal to q.
         * Step 12 */
        if ((i < len) && (v1 < MLKEM_Q)) {
            /* Steps 13-14 */
            p[i++] = v1;
        }

        /* Move over used bytes. */
        r += 3;
    }
#else
    /* Unroll loops. Minimal work per loop. */
    unsigned int minJ;

    /* Calculate minimum number of 6 byte data blocks to get all required
     * numbers assuming no rejections. */
    minJ = len / 4 * 6;
    if (minJ > rLen)
        minJ = rLen;
    i = 0;
    for (j = 0; j < minJ; j += 6) {
        /* Use 48 bits (6 bytes) as four 12-bit integers. */
        word64 r_word = readUnalignedWord64(r);
        sword16 v0 =  r_word        & 0xfff;
        sword16 v1 = (r_word >> 12) & 0xfff;
        sword16 v2 = (r_word >> 24) & 0xfff;
        sword16 v3 = (r_word >> 36) & 0xfff;

        p[i] = v0;
        i += (v0 < MLKEM_Q);
        p[i] = v1;
        i += (v1 < MLKEM_Q);
        p[i] = v2;
        i += (v2 < MLKEM_Q);
        p[i] = v3;
        i += (v3 < MLKEM_Q);

        /* Move over used bytes. */
        r += 6;
    }
    /* Check whether we have all the numbers we need. */
    if (j < rLen) {
        /* Keep trying until we have fewer than 4 numbers to find or data is
         * used up. */
        for (; (i + 4 < len) && (j < rLen); j += 6) {
            /* Use 48 bits (6 bytes) as four 12-bit integers. */
            word64 r_word = readUnalignedWord64(r);
            sword16 v0 =  r_word        & 0xfff;
            sword16 v1 = (r_word >> 12) & 0xfff;
            sword16 v2 = (r_word >> 24) & 0xfff;
            sword16 v3 = (r_word >> 36) & 0xfff;

            p[i] = v0;
            i += (v0 < MLKEM_Q);
            p[i] = v1;
            i += (v1 < MLKEM_Q);
            p[i] = v2;
            i += (v2 < MLKEM_Q);
            p[i] = v3;
            i += (v3 < MLKEM_Q);

            /* Move over used bytes. */
            r += 6;
        }
        /* Keep trying until we have all the numbers we need or the data is used
         * up. */
        for (; (i < len) && (j < rLen); j += 6) {
            /* Use 48 bits (6 bytes) as four 12-bit integers. */
            word64 r_word = readUnalignedWord64(r);
            sword16 v0 =  r_word        & 0xfff;
            sword16 v1 = (r_word >> 12) & 0xfff;
            sword16 v2 = (r_word >> 24) & 0xfff;
            sword16 v3 = (r_word >> 36) & 0xfff;

            /* Reject first 12-bit integer if greater than or equal to q. */
            if (v0 < MLKEM_Q) {
                p[i++] = v0;
            }
            /* Check second if we don't have enough integers yet.
             * Reject second 12-bit integer if greater than or equal to q. */
            if ((i < len) && (v1 < MLKEM_Q)) {
                p[i++] = v1;
            }
            /* Check third if we don't have enough integers yet.
             * Reject third 12-bit integer if greater than or equal to q. */
            if ((i < len) && (v2 < MLKEM_Q)) {
                p[i++] = v2;
            }
            /* Check fourth if we don't have enough integers yet.
             * Reject fourth 12-bit integer if greater than or equal to q. */
            if ((i < len) && (v3 < MLKEM_Q)) {
                p[i++] = v3;
            }

            /* Move over used bytes. */
            r += 6;
        }
    }
#endif

    return i;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if !defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) || \
    !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)

#if !defined(MLKEM_ASM_BLOCKSX3) || defined(MLKEM_HASH_CB_SWITCH)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   3: for (i <- 0; i < k; i++)
 *   4:     for (j <- 0; j < k; j++)
 *   5:         A_hat[i,j] <- SampleNTT(rho||j||i)
 *   6:     end for
 *   7: end for
 *   ...
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *   4: for (i <- 0; i < k; i++)
 *   5:     for (j <- 0; j < k; j++)
 *   6:         A_hat[i,j] <- SampleNTT(rho||j||i)  (Transposed is rho||i||j)
 *   7:     end for
 *   8: end for
 *   ...
 * FIPS 203, Algorithm 7: SampleNTT(B)
 * Takes a 32-byte seed and two indices as input and outputs a pseudorandom
 * element of T_q.
 *   1: ctx <- XOF.init()
 *   2: ctx <- XOF.Absorb(ctx,B)
 *   3: j <- 0
 *   4: while j < 256 do
 *   5:     (ctx,C) <- XOF.Squeeze(ctx,3)
 *   ...
 *  16: end while
 *  17: return a_hat
 *
 * @param  [in, out]  prf         XOF object.
 * @param  [out]      a           Matrix of uniform integers.
 * @param  [in]       k           Number of dimensions. k x k polynomials.
 * @param  [in]       seed        Bytes to seed XOF generation.
 * @param  [in]       transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_c(MLKEM_PRF_T* prf, sword16* a, int k, byte* seed,
    int transposed)
{
#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
    byte* rand;
#else
    byte rand[GEN_MATRIX_SIZE + 2];
#endif
    byte extSeed[WC_ML_KEM_SYM_SZ + 2];
    int ret = 0;
    int i;

    /* Copy seed into buffer that has space for i and j to be appended. */
    XMEMCPY(extSeed, seed, WC_ML_KEM_SYM_SZ);

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
    /* Allocate large amount of memory to hold random bytes to be sampled. */
    rand = (byte*)XMALLOC(GEN_MATRIX_SIZE + 2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (rand == NULL) {
        ret = MEMORY_E;
    }
#endif

#if !defined(WOLFSSL_MLKEM_SMALL) && defined(WC_64BIT_CPU)
    /* Loading 64 bits, only using 48 bits. Loading 2 bytes more than used. */
    if (ret == 0) {
        rand[GEN_MATRIX_SIZE+0] = 0xff;
        rand[GEN_MATRIX_SIZE+1] = 0xff;
    }
#endif

    /* Generate each vector of polynomials.
     * Alg 13, Step 3. Alg 14, Step 4. */
    for (i = 0; (ret == 0) && (i < k); i++, a += k * MLKEM_N) {
        int j;
        /* Generate each polynomial in vector from seed with indices.
         * Alg 13, Step 4. Alg 14, Step 5. */
        for (j = 0; (ret == 0) && (j < k); j++) {
            if (transposed) {
                /* Alg 14, Step 6: .. rho||i||j ... */
                extSeed[WC_ML_KEM_SYM_SZ + 0] = (byte)i;
                extSeed[WC_ML_KEM_SYM_SZ + 1] = (byte)j;
            }
            else {
                /* Alg 13, Step 5: .. rho||j||i ... */
                extSeed[WC_ML_KEM_SYM_SZ + 0] = (byte)j;
                extSeed[WC_ML_KEM_SYM_SZ + 1] = (byte)i;
            }
            /* Absorb the index specific seed.
             * Alg 7, Step 1-2 */
            ret = mlkem_xof_absorb(prf, extSeed, sizeof(extSeed));
            if (ret == 0) {
                /* Create data based on the seed.
                 * Alg 7, Step 5. Generating enough to, on average, be able to
                 * get enough valid values. */
                ret = mlkem_xof_squeezeblocks(prf, rand, GEN_MATRIX_NBLOCKS);
            }
            if (ret == 0) {
                unsigned int ctr;

                /* Sample random bytes to create a polynomial.
                 * Alg 7, Step 3 - implicitly counter is 0.
                 * Alg 7, Step 4-16. */
                ctr = mlkem_rej_uniform_c(a + j * MLKEM_N, MLKEM_N, rand,
                    GEN_MATRIX_SIZE);
                /* Create more blocks if too many rejected.
                 * Alg 7, Step 4. */
                while ((ret == 0) && (ctr < MLKEM_N)) {
                    /* Alg 7, Step 5. */
                    ret = mlkem_xof_squeezeblocks(prf, rand, 1);
                    if (ret == 0) {
                        /* Alg 7, Step 4-16. */
                        ctr += mlkem_rej_uniform_c(a + j * MLKEM_N + ctr,
                            MLKEM_N - ctr, rand, XOF_BLOCK_SIZE);
                    }
                }
            }
        }
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
    /* Dispose of temporary buffer. */
    XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d), Steps 3-7
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r), Steps 4-8
 *
 * @param  [in, out]  prf         XOF object.
 * @param  [out]      a           Matrix of uniform integers.
 * @param  [in]       k           Number of dimensions. k x k polynomials.
 * @param  [in]       seed        Bytes to seed XOF generation.
 * @param  [in]       transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
int mlkem_gen_matrix(MLKEM_PRF_T* prf, sword16* a, int k, byte* seed,
    int transposed)
{
    int ret;

#ifdef MLKEM_HASH_CB_SWITCH
    if (!MLKEM_XOF_SW_ONLY(prf))
        return mlkem_gen_matrix_c(prf, a, k, seed, transposed);
#endif
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
    if (k == WC_ML_KEM_512_K) {
#if defined(MLKEM_ASM_BLOCKSX3)
        /* SHAKE-128 and the rejection sampler are NEON asm in this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_matrix_k2_arm(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
#else
    #if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_gen_matrix_k2_avx512(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_gen_matrix_k2_avx2(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            ret = mlkem_gen_matrix_c(prf, a, WC_ML_KEM_512_K, seed, transposed);
        }
#endif
    }
    else
#endif
#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
    if (k == WC_ML_KEM_768_K) {
#if defined(MLKEM_ASM_BLOCKSX3)
        /* SHAKE-128 and the rejection sampler are NEON asm in this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_matrix_k3_arm(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
#else
    #if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_gen_matrix_k3_avx512(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_gen_matrix_k3_avx2(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            ret = mlkem_gen_matrix_c(prf, a, WC_ML_KEM_768_K, seed, transposed);
        }
#endif
    }
    else
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
    if (k == WC_ML_KEM_1024_K) {
#if defined(MLKEM_ASM_BLOCKSX3)
        /* SHAKE-128 and the rejection sampler are NEON asm in this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_gen_matrix_k4_arm(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
#else
    #if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_gen_matrix_k4_avx512(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_gen_matrix_k4_avx2(a, seed, transposed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            ret = mlkem_gen_matrix_c(prf, a, WC_ML_KEM_1024_K, seed,
                transposed);
        }
#endif
    }
    else
#endif
    {
        ret = BAD_STATE_E;
    }

    (void)prf;

    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#endif

#if (defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && \
     !defined(WOLFSSL_MLKEM_NO_MAKE_KEY)) || \
    (defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
     (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
      !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)))

/* Deterministically generate a vector of a matrix (or transpose) of uniform
 * integers mod q and multiply it into a vector of polynomials.
 *
 * Seed used with XOF to generate random bytes.
 *
 * Each polynomial of the vector of the matrix is multiplied into the result as
 * soon as it has been generated.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 * ...
 * 4:     for (j <- 0; j < k; j++)
 * 5:         A_hat[i,j] <- SampleNTT(rho||j||i)
 * 6:     end for
 * ...
 * 18: t_hat <- A_hat o s_hat + e_hat
 * ...
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 * ...
 * 5:     for (j <- 0; j < k; j++)
 * 6:         A_hat[i,j] <- SampleNTT(rho||j||i)  (Transposed is rho||i||j)
 * 7:     end for
 * ...
 * 18: u <- InvNTT(A_hat_trans o y_hat) + e_1
 * ...
 *
 * @param  [in, out]  prf         XOF object.
 * @param  [out]      r           Polynomial holding the multiplied result.
 * @param  [out]      a           Polynomial of uniform integers. Scratch when
 *                                aStride is 0, otherwise the vector to keep
 *                                the generated polynomials in.
 * @param  [in]       aStride     Number of elements between polynomials of a.
 *                                0 to generate each into the same polynomial.
 * @param  [in]       v           Vector of polynomials to multiply with.
 * @param  [in]       k           Number of dimensions. k x k polynomials.
 * @param  [in]       seed        Bytes to seed XOF generation.
 * @param  [in]       i           Index of vector to generate.
 * @param  [in]       transposed  Whether A or A^T is generated.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_gen_matrix_i_acc(MLKEM_PRF_T* prf, sword16* r, sword16* a,
    unsigned int aStride, const sword16* v, int k, byte* seed, int i,
    int transposed)
{
#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
    byte* rand;
#else
    byte rand[GEN_MATRIX_SIZE + 2];
#endif
    byte extSeed[WC_ML_KEM_SYM_SZ + 2];
    int ret = 0;
    int j;

    XMEMCPY(extSeed, seed, WC_ML_KEM_SYM_SZ);

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
    /* Allocate large amount of memory to hold random bytes to be sampled. */
    rand = (byte*)XMALLOC(GEN_MATRIX_SIZE + 2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (rand == NULL) {
        ret = MEMORY_E;
    }
#endif

#if !defined(WOLFSSL_MLKEM_SMALL) && defined(WC_64BIT_CPU)
    /* Loading 64 bits, only using 48 bits. Loading 2 bytes more than used. */
    if (ret == 0) {
        rand[GEN_MATRIX_SIZE+0] = 0xff;
        rand[GEN_MATRIX_SIZE+1] = 0xff;
    }
#endif

    /* Generate each polynomial in vector from seed with indices.
     * Alg 13, Step 4. Alg 14, Step 5. */
    for (j = 0; (ret == 0) && (j < k); j++) {
        if (transposed) {
            /* Alg 14, Step 6: .. rho||i||j ... */
            extSeed[WC_ML_KEM_SYM_SZ + 0] = (byte)i;
            extSeed[WC_ML_KEM_SYM_SZ + 1] = (byte)j;
        }
        else {
            /* Alg 13, Step 5: .. rho||j||i ... */
            extSeed[WC_ML_KEM_SYM_SZ + 0] = (byte)j;
            extSeed[WC_ML_KEM_SYM_SZ + 1] = (byte)i;
        }
        /* Absorb the index specific seed.
         * Alg 7, Step 1-2 */
        ret = mlkem_xof_absorb(prf, extSeed, sizeof(extSeed));
        if (ret == 0) {
            /* Create data based on the seed.
             * Alg 7, Step 5. Generating enough to, on average, be able to get
             * enough valid values. */
            ret = mlkem_xof_squeezeblocks(prf, rand, GEN_MATRIX_NBLOCKS);
        }
        if (ret == 0) {
            unsigned int ctr;
            sword16* aj = a + (unsigned int)j * aStride;

            /* Sample random bytes to create a polynomial.
             * Alg 7, Step 3 - implicitly counter is 0.
             * Alg 7, Step 4-16. */
            ctr = mlkem_rej_uniform_c(aj, MLKEM_N, rand, GEN_MATRIX_SIZE);
            /* Create more blocks if too many rejected.
             * Alg 7, Step 4. */
            while ((ret == 0) && (ctr < MLKEM_N)) {
                /* Alg 7, Step 5. */
                ret = mlkem_xof_squeezeblocks(prf, rand, 1);
                if (ret == 0) {
                    /* Alg 7, Step 4-16. */
                    ctr += mlkem_rej_uniform_c(aj + ctr, MLKEM_N - ctr, rand,
                        XOF_BLOCK_SIZE);
                }
            }

            if (ret == 0) {
                /* Multiply the polynomial of the matrix into the result.
                 * Alg 13, Step 18: ... A_hat o s_hat ...
                 * Alg 14, Step 18: ... A_hat_trans o y_hat ... */
                if (j == 0) {
                    mlkem_basemul_mont(r, aj, v);
                }
                else {
                    mlkem_basemul_mont_add(r, aj, v + j * MLKEM_N);
                }
            }
        }
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
    /* Dispose of temporary buffer. */
    XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

#endif


/******************************************************************************/

/* Subtract one 2 bit value from another out of a larger number.
 *
 * FIPS 203, Algorithm 8: SamplePolyCBD_eta(B)
 * Takes a seed as input and outputs a pseudorandom sample from the distribution
 * D_eta(R_q).
 *
 * @param  [in]  d  Value containing sequential 2 bit values.
 * @param  [in]  i  Start index of the two values in 2 bits each.
 * @return  Difference of the two values with range -2..2.
 */
#define ETA2_SUB(d, i) \
    (sword16)(((sword16)(((d) >> ((i) * 4 + 0)) & 0x3)) - \
              ((sword16)(((d) >> ((i) * 4 + 2)) & 0x3)))

#if (!defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
     !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
     !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)) && !defined(MLKEM_CBD_ASM)
/* Compute polynomial with coefficients distributed according to a centered
 * binomial distribution with parameter eta2 from uniform random bytes.
 *
 * FIPS 203, Algorithm 8: SamplePolyCBD_eta(B)
 * Takes a seed as input and outputs a pseudorandom sample from the distribution
 * D_eta(R_q).
 *
 * @param [out]  p  Polynomial computed.
 * @param [in]   r  Random bytes.
 */
static void mlkem_cbd_eta2(sword16* p, const byte* r)
{
    unsigned int i;

#ifndef WORD64_AVAILABLE
    /* Calculate eight integer coefficients at a time. */
    for (i = 0; i < MLKEM_N; i += 8) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
    #endif
        /* Take the next 4 bytes, little endian, as a 32 bit value. */
    #ifdef BIG_ENDIAN_ORDER
        word32 t = ByteReverseWord32(readUnalignedWord32(r));
    #else
        word32 t = readUnalignedWord32(r);
    #endif
        word32 d;
        /* Add second bits to first. */
        d  = (t >> 0) & 0x55555555;
        d += (t >> 1) & 0x55555555;
        /* Values 0, 1 or 2 in consecutive 2 bits.
         * 0 - 1/4, 1 - 2/4, 2 - 1/4. */

    #ifdef WOLFSSL_MLKEM_SMALL
        for (j = 0; j < 8; j++) {
            p[i + j] = ETA2_SUB(d, j);
        }
    #else
        p[i + 0] = ETA2_SUB(d, 0);
        p[i + 1] = ETA2_SUB(d, 1);
        p[i + 2] = ETA2_SUB(d, 2);
        p[i + 3] = ETA2_SUB(d, 3);
        p[i + 4] = ETA2_SUB(d, 4);
        p[i + 5] = ETA2_SUB(d, 5);
        p[i + 6] = ETA2_SUB(d, 6);
        p[i + 7] = ETA2_SUB(d, 7);
    #endif
        /* -2 - 1/16, -1 - 4/16, 0 - 6/16, 1 - 4/16, 2 - 1/16  */

        /* Move over used bytes. */
        r += 4;
    }
#else
    /* Calculate sixteen integer coefficients at a time. */
    for (i = 0; i < MLKEM_N; i += 16) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
    #endif
        /* Take the next 8 bytes, little endian, as a 64 bit value. */
    #ifdef BIG_ENDIAN_ORDER
        word64 t = ByteReverseWord64(readUnalignedWord64(r));
    #else
        word64 t = readUnalignedWord64(r);
    #endif
        word64 d;
        /* Add second bits to first. */
        d  = (t >> 0) & 0x5555555555555555L;
        d += (t >> 1) & 0x5555555555555555L;
        /* Values 0, 1 or 2 in consecutive 2 bits.
         * 0 - 1/4, 1 - 2/4, 2 - 1/4. */

    #ifdef WOLFSSL_MLKEM_SMALL
        for (j = 0; j < 16; j++) {
            p[i + j] = ETA2_SUB(d, j);
        }
    #else
        p[i +  0] = ETA2_SUB(d,  0);
        p[i +  1] = ETA2_SUB(d,  1);
        p[i +  2] = ETA2_SUB(d,  2);
        p[i +  3] = ETA2_SUB(d,  3);
        p[i +  4] = ETA2_SUB(d,  4);
        p[i +  5] = ETA2_SUB(d,  5);
        p[i +  6] = ETA2_SUB(d,  6);
        p[i +  7] = ETA2_SUB(d,  7);
        p[i +  8] = ETA2_SUB(d,  8);
        p[i +  9] = ETA2_SUB(d,  9);
        p[i + 10] = ETA2_SUB(d, 10);
        p[i + 11] = ETA2_SUB(d, 11);
        p[i + 12] = ETA2_SUB(d, 12);
        p[i + 13] = ETA2_SUB(d, 13);
        p[i + 14] = ETA2_SUB(d, 14);
        p[i + 15] = ETA2_SUB(d, 15);
    #endif
        /* -2 - 1/16, -1 - 4/16, 0 - 6/16, 1 - 4/16, 2 - 1/16  */

        /* Move over used bytes. */
        r += 8;
    }
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
/* Subtract one 3 bit value from another out of a larger number.
 *
 * FIPS 203, Algorithm 8: SamplePolyCBD_eta(B)
 * Takes a seed as input and outputs a pseudorandom sample from the distribution
 * D_eta(R_q).
 *
 * @param  [in]  d  Value containing sequential 3 bit values.
 * @param  [in]  i  Start index of the two values in 3 bits each.
 * @return  Difference of the two values with range -3..3.
 */
#define ETA3_SUB(d, i) \
    (sword16)(((sword16)(((d) >> ((i) * 6 + 0)) & 0x7)) - \
              ((sword16)(((d) >> ((i) * 6 + 3)) & 0x7)))

#if (!defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
     !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
     !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)) && !defined(MLKEM_CBD_ASM)
/* Compute polynomial with coefficients distributed according to a centered
 * binomial distribution with parameter eta3 from uniform random bytes.
 *
 * FIPS 203, Algorithm 8: SamplePolyCBD_eta(B)
 * Takes a seed as input and outputs a pseudorandom sample from the distribution
 * D_eta(R_q).
 *
 * @param [out]  p  Polynomial computed.
 * @param [in]   r  Random bytes.
 */
static void mlkem_cbd_eta3(sword16* p, const byte* r)
{
    unsigned int i;

#if defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE) || \
    defined(BIG_ENDIAN_ORDER) || defined(WOLFSSL_WIDE_BYTE)
#ifndef WORD64_AVAILABLE
    /* Calculate four integer coefficients at a time. */
    for (i = 0; i < MLKEM_N; i += 4) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
    #endif
        /* Take the next 3 bytes, little endian, as a 24 bit value. */
        word32 t = (((word32)(r[0])) <<  0) |
                   (((word32)(r[1])) <<  8) |
                   (((word32)(r[2])) << 16);
        word32 d;
        /* Add second and third bits to first. */
        d  = (t >> 0) & 0x00249249;
        d += (t >> 1) & 0x00249249;
        d += (t >> 2) & 0x00249249;
        /* Values 0, 1, 2 or 3 in consecutive 3 bits.
         * 0 - 1/8, 1 - 3/8, 2 - 3/8, 3 - 1/8. */

    #ifdef WOLFSSL_MLKEM_SMALL
        for (j = 0; j < 4; j++) {
            p[i + j] = ETA3_SUB(d, j);
        }
    #else
        p[i + 0] = ETA3_SUB(d, 0);
        p[i + 1] = ETA3_SUB(d, 1);
        p[i + 2] = ETA3_SUB(d, 2);
        p[i + 3] = ETA3_SUB(d, 3);
    #endif
        /* -3-1/64, -2-6/64, -1-15/64, 0-20/64, 1-15/64, 2-6/64, 3-1/64 */

        /* Move over used bytes. */
        r += 3;
    }
#else
    /* Calculate eight integer coefficients at a time. */
    for (i = 0; i < MLKEM_N; i += 8) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
    #endif
        /* Take the next 6 bytes, little endian, as a 48 bit value. */
        word64 t = (((word64)(r[0])) <<  0) |
                   (((word64)(r[1])) <<  8) |
                   (((word64)(r[2])) << 16) |
                   (((word64)(r[3])) << 24) |
                   (((word64)(r[4])) << 32) |
                   (((word64)(r[5])) << 40);
        word64 d;
        /* Add second and third bits to first. */
        d  = (t >> 0) & 0x0000249249249249L;
        d += (t >> 1) & 0x0000249249249249L;
        d += (t >> 2) & 0x0000249249249249L;
        /* Values 0, 1, 2 or 3 in consecutive 3 bits.
         * 0 - 1/8, 1 - 3/8, 2 - 3/8, 3 - 1/8. */

    #ifdef WOLFSSL_MLKEM_SMALL
        for (j = 0; j < 8; j++) {
            p[i + j] = ETA3_SUB(d, j);
        }
    #else
        p[i + 0] = ETA3_SUB(d, 0);
        p[i + 1] = ETA3_SUB(d, 1);
        p[i + 2] = ETA3_SUB(d, 2);
        p[i + 3] = ETA3_SUB(d, 3);
        p[i + 4] = ETA3_SUB(d, 4);
        p[i + 5] = ETA3_SUB(d, 5);
        p[i + 6] = ETA3_SUB(d, 6);
        p[i + 7] = ETA3_SUB(d, 7);
    #endif
        /* -3-1/64, -2-6/64, -1-15/64, 0-20/64, 1-15/64, 2-6/64, 3-1/64 */

        /* Move over used bytes. */
        r += 6;
    }
#endif /* WORD64_AVAILABLE */
#else
    /* Calculate eight integer coefficients at a time. */
    for (i = 0; i < MLKEM_N; i += 16) {
        word32 r0 = readUnalignedWord32(r);
        word32 r1 = readUnalignedWord32(r + 4);
        word32 r2 = readUnalignedWord32(r + 8);
        /* Take the next 12 bytes, little endian, as 24 bit values. */
        word32 t0 =   r0                      & 0xffffff;
        word32 t1 = ((r0 >> 24) | (r1 <<  8)) & 0xffffff;
        word32 t2 = ((r1 >> 16) | (r2 << 16)) & 0xffffff;
        word32 t3 =   r2 >>  8                          ;
        word32 d0;
        word32 d1;
        word32 d2;
        word32 d3;

        /* Add second and third bits to first. */
        d0  = (t0 >> 0) & 0x00249249;
        d0 += (t0 >> 1) & 0x00249249;
        d0 += (t0 >> 2) & 0x00249249;
        d1  = (t1 >> 0) & 0x00249249;
        d1 += (t1 >> 1) & 0x00249249;
        d1 += (t1 >> 2) & 0x00249249;
        d2  = (t2 >> 0) & 0x00249249;
        d2 += (t2 >> 1) & 0x00249249;
        d2 += (t2 >> 2) & 0x00249249;
        d3  = (t3 >> 0) & 0x00249249;
        d3 += (t3 >> 1) & 0x00249249;
        d3 += (t3 >> 2) & 0x00249249;
        /* Values 0, 1, 2 or 3 in consecutive 3 bits.
         * 0 - 1/8, 1 - 3/8, 2 - 3/8, 3 - 1/8. */

        p[i +  0] = ETA3_SUB(d0, 0);
        p[i +  1] = ETA3_SUB(d0, 1);
        p[i +  2] = ETA3_SUB(d0, 2);
        p[i +  3] = ETA3_SUB(d0, 3);
        p[i +  4] = ETA3_SUB(d1, 0);
        p[i +  5] = ETA3_SUB(d1, 1);
        p[i +  6] = ETA3_SUB(d1, 2);
        p[i +  7] = ETA3_SUB(d1, 3);
        p[i +  8] = ETA3_SUB(d2, 0);
        p[i +  9] = ETA3_SUB(d2, 1);
        p[i + 10] = ETA3_SUB(d2, 2);
        p[i + 11] = ETA3_SUB(d2, 3);
        p[i + 12] = ETA3_SUB(d3, 0);
        p[i + 13] = ETA3_SUB(d3, 1);
        p[i + 14] = ETA3_SUB(d3, 2);
        p[i + 15] = ETA3_SUB(d3, 3);
        /* -3-1/64, -2-6/64, -1-15/64, 0-20/64, 1-15/64, 2-6/64, 3-1/64 */

        /* Move over used bytes. */
        r += 12;
    }
#endif /* WOLFSSL_SMALL_STACK || WOLFSSL_MLKEM_NO_LARGE_CODE ||
        * BIG_ENDIAN_ORDER */
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if !defined(MLKEM_ASM_BLOCKSX3) || defined(MLKEM_SMALL_MEM_C_PATHS) || \
    defined(MLKEM_HASH_CB_SWITCH)

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   9:     s[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 *  13:     e[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  10:     y[i] <- SamplePolyCBD_eta_1(PRF_eta_1(r, N))
 *   ...
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      p     Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @param  [in]       eta1  Size of noise/error integers.
 * @return  0 on success.
 */
static int mlkem_get_noise_eta1_c(MLKEM_PRF_T* prf, sword16* p,
    const byte* seed, byte eta1)
{
    int ret;

    (void)eta1;

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
    if (eta1 == MLKEM_CBD_ETA3) {
        byte rand[ETA3_RAND_SIZE];

        /* Calculate random bytes from seed with PRF. */
        ret = mlkem_prf(prf, rand, sizeof(rand), seed);
        if (ret == 0) {
            /* Sample for values in range -3..3 from 3 bits of random. */
            mlkem_cbd_eta3(p, rand);
         }
        /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
        ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(rand, sizeof(rand));
#endif
    }
    else
#endif
    {
        byte rand[ETA2_RAND_SIZE];

        /* Calculate random bytes from seed with PRF. */
        ret = mlkem_prf(prf, rand, sizeof(rand), seed);
        if (ret == 0) {
            /* Sample for values in range -2..2 from 2 bits of random. */
            mlkem_cbd_eta2(p, rand);
        }
        /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
        ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(rand, sizeof(rand));
#endif
    }

    return ret;
}

/* Get noise/error by calculating random bytes and sampling to a binomial
 * distribution. Values -2..2
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  14:     e1[i] <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *  17:     e2 <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      p     Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_eta2_c(MLKEM_PRF_T* prf, sword16* p,
    const byte* seed)
{
    int ret;
    byte rand[ETA2_RAND_SIZE];

    /* Calculate random bytes from seed with PRF. */
    ret = mlkem_prf(prf, rand, sizeof(rand), seed);
    if (ret == 0) {
        mlkem_cbd_eta2(p, rand);
    }

    /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
    ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand, sizeof(rand));
#endif
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#endif

#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
#define PRF_RAND_SZ   (2 * SHA3_256_BYTES)

#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768) || \
    defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  14:     e1[i] <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *  17:     e2 <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *
 * @param  [out]  rand  Random number byte array.
 * @param  [in]   seed  Seed to generate random from.
 * @param  [in]   o     Offset of seed count.
 */
static void mlkem_get_noise_x4_eta2_avx2(byte* rand, byte* seed, byte o)
{
    int i;
    word64 state[25 * 4];

    for (i = 0; i < 4; i++) {
        state[4*4 + i] = (word32)(0x1f00 + i + o);
    }

    sha3_256_blocksx4_seed_avx2(state, seed);
    mlkem_redistribute_16_rand_ins(state, rand + 0 * ETA2_RAND_SIZE,
        rand + 1 * ETA2_RAND_SIZE, rand + 2 * ETA2_RAND_SIZE,
        rand + 3 * ETA2_RAND_SIZE);

    /* state is secret-seeded; caller zeroizes rand. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get eight lanes of ETA2 random bytes using eight-way AVX-512 SHA3. Lane j
 * uses seed count j and its output is written to rand + j * ETA2_RAND_SIZE.
 *
 * @param  [out]  rand  Random number byte array (8 * ETA2_RAND_SIZE bytes).
 * @param  [in]   seed  Seed to generate random from.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_get_noise_x8_eta2_avx512(byte* rand, byte* seed)
{
    int i;
    WC_DECLARE_VAR(state, word64, 25 * 8, 0);

    WC_ALLOC_VAR_EX(state, word64, 25 * 8, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    for (i = 0; i < 8; i++) {
        state[4*8 + i] = (word32)(0x1f00 + i);
    }

    sha3_256_blocksx8_seed_avx512(state, seed);
    mlkem_redistribute_16_rand_x8_avx512(state, rand, ETA2_RAND_SIZE);

    /* state is secret-seeded; caller zeroizes rand. */
    ForceZero(state, sizeof(word64) * 25 * 8);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif
#endif

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512) || \
    defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get noise/error by calculating random bytes and sampling to a binomial
 * distribution. Values -2..2
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  14:     e1[i] <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *  17:     e2 <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      p     Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_eta2_avx2(MLKEM_PRF_T* prf, sword16* p,
    const byte* seed)
{
    word64 state[25];

    (void)prf;

    /* Put first WC_ML_KEM_SYM_SZ bytes of key into blank state. */
    readUnalignedWords64(state, seed, WC_ML_KEM_SYM_SZ / sizeof(word64));
    /* Last byte in with end of content marker. */
    state[WC_ML_KEM_SYM_SZ / 8] = 0x1f00 | seed[WC_ML_KEM_SYM_SZ];
    /* Set rest of state to 0. */
    XMEMSET(state + WC_ML_KEM_SYM_SZ / 8 + 1, 0,
        (25 - WC_ML_KEM_SYM_SZ / 8 - 1) * sizeof(word64));
    /* ... except for rate marker. */
    state[WC_SHA3_256_COUNT - 1] = W64LIT(0x8000000000000000);

    /* Perform a block operation on the state for next block of output. */
#ifndef WC_SHA3_NO_ASM
    if (SHA3_USE_BMI2(mlkem_poly_cpuid_flags())) {
        sha3_block_bmi2(state);
    }
    else if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0) {
            ForceZero(state, sizeof(state));
            return svr_ret;
        }
        sha3_block_avx2(state);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif /* !WC_SHA3_NO_ASM */
    {
        BlockSha3(state);
    }
    mlkem_cbd_eta2_ins(p, (byte*)state);

    /* state holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   9:     s[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 *  13:     e[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  10:     y[i] <- SamplePolyCBD_eta_1(PRF_eta_1(r, N))
 *   ...
 *
 * @param  [out]  rand  Random number byte array.
 * @param  [in]   seed  Seed to generate random from.
 */
static void mlkem_get_noise_x4_eta3_avx2(byte* rand, byte* seed)
{
    word64 state[25 * 4];
    int i;

    state[4*4 + 0] = 0x1f00 + 0;
    state[4*4 + 1] = 0x1f00 + 1;
    state[4*4 + 2] = 0x1f00 + 2;
    state[4*4 + 3] = 0x1f00 + 3;

    sha3_256_blocksx4_seed_avx2(state, seed);
    mlkem_redistribute_17_rand_ins(state, rand + 0 * PRF_RAND_SZ,
        rand + 1 * PRF_RAND_SZ, rand + 2 * PRF_RAND_SZ,
        rand + 3 * PRF_RAND_SZ);
    i = SHA3_256_BYTES;
    sha3_blocksx4_avx2(state);
    mlkem_redistribute_8_rand_ins(state, rand + i + 0 * PRF_RAND_SZ,
        rand + i + 1 * PRF_RAND_SZ, rand + i + 2 * PRF_RAND_SZ,
        rand + i + 3 * PRF_RAND_SZ);

    /* state is secret-seeded; caller zeroizes rand. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in, out]  seed  Seed to use when calculating random.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_get_noise_k2_avx2(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* seed)
{
    int ret = 0;
    WC_DECLARE_VAR(rand, byte, 4 * PRF_RAND_SZ, 0);

    WC_ALLOC_VAR_EX(rand, byte, 4 * PRF_RAND_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    mlkem_get_noise_x4_eta3_avx2(rand, seed);
    mlkem_cbd_eta3_ins(vec1          , rand + 0 * PRF_RAND_SZ);
    mlkem_cbd_eta3_ins(vec1 + MLKEM_N, rand + 1 * PRF_RAND_SZ);
    if (poly == NULL) {
        mlkem_cbd_eta3_ins(vec2          , rand + 2 * PRF_RAND_SZ);
        mlkem_cbd_eta3_ins(vec2 + MLKEM_N, rand + 3 * PRF_RAND_SZ);
    }
    else {
        mlkem_cbd_eta2_ins(vec2          , rand + 2 * PRF_RAND_SZ);
        mlkem_cbd_eta2_ins(vec2 + MLKEM_N, rand + 3 * PRF_RAND_SZ);

        seed[WC_ML_KEM_SYM_SZ] = 4;
        ret = mlkem_get_noise_eta2_avx2(prf, poly, seed);
    }

    /* rand holds secret noise. */
    ForceZero(rand, 4 * PRF_RAND_SZ);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get eight lanes of ETA3-length random bytes using eight-way AVX-512 SHA3.
 * Lane j uses seed count j; its output (two blocks) is written to
 * rand + j * PRF_RAND_SZ. ETA2 samplers may read the same lanes (they consume
 * fewer bytes of the identical SHAKE stream).
 *
 * @param  [out]  rand  Random number byte array (8 * PRF_RAND_SZ bytes).
 * @param  [in]   seed  Seed to generate random from.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_get_noise_x8_eta3_avx512(byte* rand, byte* seed)
{
    int i;
    WC_DECLARE_VAR(state, word64, 25 * 8, 0);

    WC_ALLOC_VAR_EX(state, word64, 25 * 8, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    for (i = 0; i < 8; i++) {
        state[4*8 + i] = (word32)(0x1f00 + i);
    }

    sha3_256_blocksx8_seed_avx512(state, seed);
    mlkem_redistribute_17_rand_x8_avx512(state, rand, PRF_RAND_SZ);
    sha3_blocksx8_avx512(state);
    mlkem_redistribute_8_rand_x8_avx512(state, rand + SHA3_256_BYTES,
        PRF_RAND_SZ);

    /* state is secret-seeded; caller zeroizes rand. */
    ForceZero(state, sizeof(word64) * 25 * 8);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution, using eight-way AVX-512 SHA3. The ETA3 vector lanes and (for
 * encapsulation) the extra ETA2 polynomial share one eight-way batch - the
 * ETA2 samples read fewer bytes of the same SHAKE-256 stream, so the extra
 * polynomial no longer needs a separate single-lane hash.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_get_noise_k2_avx512(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* seed)
{
    int ret;
    WC_DECLARE_VAR(rand, byte, 8 * PRF_RAND_SZ, 0);

    (void)prf;

    WC_ALLOC_VAR_EX(rand, byte, 8 * PRF_RAND_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = mlkem_get_noise_x8_eta3_avx512(rand, seed);
    if (ret == 0) {
        mlkem_cbd_eta3_ins(vec1          , rand + 0 * PRF_RAND_SZ);
        mlkem_cbd_eta3_ins(vec1 + MLKEM_N, rand + 1 * PRF_RAND_SZ);
        if (poly == NULL) {
            mlkem_cbd_eta3_ins(vec2          , rand + 2 * PRF_RAND_SZ);
            mlkem_cbd_eta3_ins(vec2 + MLKEM_N, rand + 3 * PRF_RAND_SZ);
        }
        else {
            mlkem_cbd_eta2_ins(vec2          , rand + 2 * PRF_RAND_SZ);
            mlkem_cbd_eta2_ins(vec2 + MLKEM_N, rand + 3 * PRF_RAND_SZ);
            mlkem_cbd_eta2_ins(poly          , rand + 4 * PRF_RAND_SZ);
        }
    }

    /* rand holds secret noise. */
    ForceZero(rand, 8 * PRF_RAND_SZ);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif
#endif

#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_k3_avx2(sword16* vec1, sword16* vec2, sword16* poly,
    byte* seed)
{
    byte rand[4 * ETA2_RAND_SIZE];

    mlkem_get_noise_x4_eta2_avx2(rand, seed, 0);
    mlkem_cbd_eta2_ins(vec1              , rand + 0 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec1 + 1 * MLKEM_N, rand + 1 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec1 + 2 * MLKEM_N, rand + 2 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec2              , rand + 3 * ETA2_RAND_SIZE);
    mlkem_get_noise_x4_eta2_avx2(rand, seed, 4);
    mlkem_cbd_eta2_ins(vec2 + 1 * MLKEM_N, rand + 0 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec2 + 2 * MLKEM_N, rand + 1 * ETA2_RAND_SIZE);
    if (poly != NULL) {
        mlkem_cbd_eta2_ins(poly, rand + 2 * ETA2_RAND_SIZE);
    }

    /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
    ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand, sizeof(rand));
#endif
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution, using eight-way AVX-512 SHA3. Eight ETA2 lanes are produced
 * in one batch; up to seven are consumed (six when poly is NULL).
 *
 * @param  [out]  vec1  First Vector of polynomials.
 * @param  [out]  vec2  Second Vector of polynomials.
 * @param  [out]  poly  Polynomial.
 * @param  [in]   seed  Seed to use when calculating random.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_get_noise_k3_avx512(sword16* vec1, sword16* vec2,
    sword16* poly, byte* seed)
{
    int ret;
    WC_DECLARE_VAR(rand, byte, 8 * ETA2_RAND_SIZE, 0);

    WC_ALLOC_VAR_EX(rand, byte, 8 * ETA2_RAND_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);

    ret = mlkem_get_noise_x8_eta2_avx512(rand, seed);
    if (ret == 0) {
        mlkem_cbd_eta2_ins(vec1              , rand + 0 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec1 + 1 * MLKEM_N, rand + 1 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec1 + 2 * MLKEM_N, rand + 2 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2              , rand + 3 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2 + 1 * MLKEM_N, rand + 4 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2 + 2 * MLKEM_N, rand + 5 * ETA2_RAND_SIZE);
        if (poly != NULL) {
            mlkem_cbd_eta2_ins(poly, rand + 6 * ETA2_RAND_SIZE);
        }
    }

    /* rand holds secret noise. */
    ForceZero(rand, 8 * ETA2_RAND_SIZE);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif
#endif

#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in, out]  seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_k4_avx2(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* seed)
{
    int ret = 0;
    byte rand[4 * ETA2_RAND_SIZE];

    (void)prf;

    mlkem_get_noise_x4_eta2_avx2(rand, seed, 0);
    mlkem_cbd_eta2_ins(vec1              , rand + 0 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec1 + 1 * MLKEM_N, rand + 1 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec1 + 2 * MLKEM_N, rand + 2 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec1 + 3 * MLKEM_N, rand + 3 * ETA2_RAND_SIZE);
    mlkem_get_noise_x4_eta2_avx2(rand, seed, 4);
    mlkem_cbd_eta2_ins(vec2              , rand + 0 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec2 + 1 * MLKEM_N, rand + 1 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec2 + 2 * MLKEM_N, rand + 2 * ETA2_RAND_SIZE);
    mlkem_cbd_eta2_ins(vec2 + 3 * MLKEM_N, rand + 3 * ETA2_RAND_SIZE);
    if (poly != NULL) {
        seed[WC_ML_KEM_SYM_SZ] = 8;
        ret = mlkem_get_noise_eta2_avx2(prf, poly, seed);
    }

    /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
    ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand, sizeof(rand));
#endif
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution, using eight-way AVX-512 SHA3. The eight ETA2 vector lanes are
 * produced in one batch; the extra polynomial uses a single SHA3 state.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in, out]  seed  Seed to use when calculating random.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 *          WOLFSSL_SMALL_STACK is defined.
 */
static int mlkem_get_noise_k4_avx512(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* seed)
{
    int ret;
    WC_DECLARE_VAR(rand, byte, 8 * ETA2_RAND_SIZE, 0);

    (void)prf;

    WC_ALLOC_VAR_EX(rand, byte, 8 * ETA2_RAND_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);

    ret = mlkem_get_noise_x8_eta2_avx512(rand, seed);
    if (ret == 0) {
        mlkem_cbd_eta2_ins(vec1              , rand + 0 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec1 + 1 * MLKEM_N, rand + 1 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec1 + 2 * MLKEM_N, rand + 2 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec1 + 3 * MLKEM_N, rand + 3 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2              , rand + 4 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2 + 1 * MLKEM_N, rand + 5 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2 + 2 * MLKEM_N, rand + 6 * ETA2_RAND_SIZE);
        mlkem_cbd_eta2_ins(vec2 + 3 * MLKEM_N, rand + 7 * ETA2_RAND_SIZE);
        if (poly != NULL) {
            seed[WC_ML_KEM_SYM_SZ] = 8;
            ret = mlkem_get_noise_eta2_avx2(prf, poly, seed);
        }
    }

    /* rand holds secret noise. */
    ForceZero(rand, 8 * ETA2_RAND_SIZE);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif
#endif
#endif /* USE_INTEL_SPEEDUP */

#if defined(MLKEM_RISCV_BLOCKSXN)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * All the SHAKE-256 streams are made together, up to MLKEM_RISCV_XN_MAX at a
 * time: vec1 has nonces 0..k-1, vec2 k..2k-1 and poly 2k. eta1 is 3 for
 * ML-KEM-512 (two blocks of output) and 2 otherwise; vec2 uses eta1 when
 * there is no poly (key generation) and eta2 = 2 otherwise.
 *
 * @param  [in]   k     Number of polynomials in a vector.
 * @param  [out]  vec1  First vector of polynomials.
 * @param  [out]  vec2  Second vector of polynomials.
 * @param  [out]  poly  Polynomial. May be NULL.
 * @param  [in]   seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_riscv64(int k, sword16* vec1, sword16* vec2,
    sword16* poly, byte* seed)
{
    word64 state[MLKEM_RISCV_XN_MAX * 25];
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
    /* Only ML-KEM-512 has eta = 3: at most 2 * k = 4 such polynomials. */
    byte rand3[2 * WC_ML_KEM_512_K * ETA3_RAND_SIZE];
    word32 has3;
#endif
    int m = 2 * k + ((poly != NULL) ? 1 : 0);
    int e;
    int i;
    int n;

    for (e = 0; e < m; e += n) {
        n = m - e;
        if (n > MLKEM_RISCV_XN_MAX) {
            n = MLKEM_RISCV_XN_MAX;
        }
        for (i = 0; i < n; i++) {
            state[i * 25 + 4] = 0x1f00 + (word64)(e + i);
        }
        sha3_256_blocksxn_seed_riscv64(state, seed, (unsigned int)n);

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        has3 = 0;
#endif
        for (i = 0; i < n; i++) {
            int idx = e + i;
            sword16* p = (idx < k) ? vec1 + idx * MLKEM_N :
                         (idx < 2 * k) ? vec2 + (idx - k) * MLKEM_N : poly;
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
            if ((k == WC_ML_KEM_512_K) &&
                    ((idx < k) || ((idx < 2 * k) && (poly == NULL)))) {
                /* Needs more than one block - keep the first. */
                XMEMCPY(rand3 + idx * ETA3_RAND_SIZE, state + i * 25,
                    SHA3_256_BYTES);
                has3 |= (word32)1 << i;
                continue;
            }
#endif
            mlkem_cbd_eta2(p, (byte*)(state + i * 25));
        }
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if (has3) {
            /* Second block of the streams with eta1 = 3 only. */
            sha3_blocksxn_mask_riscv64(state, (unsigned int)n, has3);
            for (i = 0; i < n; i++) {
                int idx = e + i;
                if ((idx < k) || ((idx < 2 * k) && (poly == NULL))) {
                    sword16* p = (idx < k) ? vec1 + idx * MLKEM_N :
                                             vec2 + (idx - k) * MLKEM_N;
                    XMEMCPY(rand3 + idx * ETA3_RAND_SIZE + SHA3_256_BYTES,
                        state + i * 25, ETA3_RAND_SIZE - SHA3_256_BYTES);
                    mlkem_cbd_eta3(p, rand3 + idx * ETA3_RAND_SIZE);
                }
            }
        }
#endif
    }

    /* state and rand3 hold secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand3", rand3, sizeof(rand3));
#endif
    ForceZero(rand3, sizeof(rand3));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand3, sizeof(rand3));
#endif
#endif
    return 0;
}

#define mlkem_get_noise_k2_arm(vec1, vec2, poly, seed) \
    mlkem_get_noise_riscv64(WC_ML_KEM_512_K, vec1, vec2, poly, seed)
#define mlkem_get_noise_k3_arm(vec1, vec2, poly, seed) \
    mlkem_get_noise_riscv64(WC_ML_KEM_768_K, vec1, vec2, poly, seed)
#define mlkem_get_noise_k4_arm(vec1, vec2, poly, seed) \
    mlkem_get_noise_riscv64(WC_ML_KEM_1024_K, vec1, vec2, poly, seed)
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#elif defined(MLKEM_ASM_BLOCKSX3)

#define PRF_RAND_SZ   (2 * SHA3_256_BYTES)

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  14:     e1[i] <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *  17:     e2 <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *
 * @param  [out]  rand  Random number word64 array. Used as the SHAKE-256
 *                      state - the random is squeezed into it in place.
 * @param  [in]   seed  Seed to generate random from.
 * @param  [in]   o     Offset of seed count.
 */
static void mlkem_get_noise_x3_eta2_arm(word64* rand, byte* seed, byte o)
{
    /* Only rand[i*25 + 4] is set here - the rest of the state is zeroed in
     * registers by the assembly. */
    rand[0*25 + 4] = 0x1f00 + 0 + o;
    rand[1*25 + 4] = 0x1f00 + 1 + o;
    rand[2*25 + 4] = 0x1f00 + 2 + o;

    mlkem_shake256_blocksx3_seed(rand, seed);
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   9:     s[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 *  13:     e[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  10:     y[i] <- SamplePolyCBD_eta_1(PRF_eta_1(r, N))
 *   ...
 *
 * @param  [out]  rand  Random number byte array.
 * @param  [in]   seed  Seed to generate random from.
 * @param  [in]   o     Offset of seed count.
 */
static void mlkem_get_noise_x3_eta3_arm(byte* rand, byte* seed, byte o)
{
    /* Only state[i*25 + 4] is read by the assembly - the rest of the state is
     * zeroed in registers there. */
    word64 state[3 * 25];

    state[0*25 + 4] = 0x1f00 + 0 + o;
    state[1*25 + 4] = 0x1f00 + 1 + o;
    state[2*25 + 4] = 0x1f00 + 2 + o;

    mlkem_shake256_blocksx3_seed(state, seed);
    XMEMCPY(rand + 0 * ETA3_RAND_SIZE, state + 0*25, SHA3_256_BYTES);
    XMEMCPY(rand + 1 * ETA3_RAND_SIZE, state + 1*25, SHA3_256_BYTES);
    XMEMCPY(rand + 2 * ETA3_RAND_SIZE, state + 2*25, SHA3_256_BYTES);
    mlkem_sha3_blocksx3(state);
    rand += SHA3_256_BYTES;
    XMEMCPY(rand + 0 * ETA3_RAND_SIZE, state + 0*25,
        ETA3_RAND_SIZE - SHA3_256_BYTES);
    XMEMCPY(rand + 1 * ETA3_RAND_SIZE, state + 1*25,
        ETA3_RAND_SIZE - SHA3_256_BYTES);
    XMEMCPY(rand + 2 * ETA3_RAND_SIZE, state + 2*25,
        ETA3_RAND_SIZE - SHA3_256_BYTES);

    /* state is secret-seeded; caller zeroizes rand. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes.
 *
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *  13:     e[i] <- SamplePolyCBD_eta_1(PRF_eta_1(sigma, N))
 *   ...
 *
 * @param  [out]  rand  Random number byte array.
 * @param  [in]   seed  Seed to generate random from.
 * @param  [in]   o     Offset of seed count.
 */
static void mlkem_get_noise_eta3_arm(byte* rand, byte* seed, byte o)
{
    /* ETA3_RAND_SIZE is larger than the SHAKE-256 rate - two squeezes are
     * needed, so the state cannot be squeezed in place over the output. */
    word64 state[25];

    readUnalignedWords64(state, seed, 4);
    state[4] = 0x1f00 + o;
    XMEMSET(state + 5, 0, sizeof(*state) * (25 - 5));
    state[16] = W64LIT(0x8000000000000000);
    BlockSha3(state);
    XMEMCPY(rand                 , state, SHA3_256_BYTES);
    BlockSha3(state);
    XMEMCPY(rand + SHA3_256_BYTES, state, ETA3_RAND_SIZE - SHA3_256_BYTES);

    /* state is secret-seeded; caller zeroizes rand. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly state", state, sizeof(state));
#endif
    ForceZero(state, sizeof(state));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(state, sizeof(state));
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_k2_arm(sword16* vec1, sword16* vec2,
    sword16* poly, byte* seed)
{
    int ret = 0;
    word64 rand[3 * 25];

    mlkem_get_noise_x3_eta3_arm((byte*)rand, seed, 0);
    mlkem_cbd_eta3(vec1          , (byte*)rand + 0 * ETA3_RAND_SIZE);
    mlkem_cbd_eta3(vec1 + MLKEM_N, (byte*)rand + 1 * ETA3_RAND_SIZE);
    if (poly == NULL) {
        mlkem_cbd_eta3(vec2          , (byte*)rand + 2 * ETA3_RAND_SIZE);
        mlkem_get_noise_eta3_arm((byte*)rand, seed, 3);
        mlkem_cbd_eta3(vec2 + MLKEM_N, (byte*)rand                     );
    }
    else {
        mlkem_get_noise_x3_eta2_arm(rand, seed, 2);
        mlkem_cbd_eta2(vec2          , (byte*)rand + 0 * 25 * 8);
        mlkem_cbd_eta2(vec2 + MLKEM_N, (byte*)rand + 1 * 25 * 8);
        mlkem_cbd_eta2(poly          , (byte*)rand + 2 * 25 * 8);
    }

    /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
    ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand, sizeof(rand));
#endif
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE,m,r)
 *   ...
 *  14:     e1[i] <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *  17:     e2 <- SamplePolyCBD_eta_2(PRF_eta_2(r, N))
 *   ...
 *
 * @param  [out]  rand  Random number word64 array.
 * @param  [in]   seed  Seed to generate random from.
 * @param  [in]   o     Offset of seed count.
 */
static void mlkem_get_noise_eta2_arm(word64* rand, byte* seed, byte o)
{
    readUnalignedWords64(rand, seed, 4);
    /* Transposed value same as not. */
    rand[4] = 0x1f00 + o;
    XMEMSET(rand + 5, 0, sizeof(*rand) * (25 - 5));
    rand[16] = W64LIT(0x8000000000000000);
    BlockSha3(rand);
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_k3_arm(sword16* vec1, sword16* vec2,
     sword16* poly, byte* seed)
{
    word64 rand[3 * 25];

    mlkem_get_noise_x3_eta2_arm(rand, seed, 0);
    mlkem_cbd_eta2(vec1              , (byte*)rand + 0 * 25 * 8);
    mlkem_cbd_eta2(vec1 + 1 * MLKEM_N, (byte*)rand + 1 * 25 * 8);
    mlkem_cbd_eta2(vec1 + 2 * MLKEM_N, (byte*)rand + 2 * 25 * 8);
    mlkem_get_noise_x3_eta2_arm(rand, seed, 3);
    mlkem_cbd_eta2(vec2              , (byte*)rand + 0 * 25 * 8);
    mlkem_cbd_eta2(vec2 + 1 * MLKEM_N, (byte*)rand + 1 * 25 * 8);
    mlkem_cbd_eta2(vec2 + 2 * MLKEM_N, (byte*)rand + 2 * 25 * 8);
    if (poly != NULL) {
        mlkem_get_noise_eta2_arm(rand, seed, 6);
        mlkem_cbd_eta2(poly              , (byte*)rand + 0 * 25 * 8);
    }

    /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
    ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand, sizeof(rand));
#endif
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in]       seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_k4_arm(sword16* vec1, sword16* vec2,
    sword16* poly, byte* seed)
{
    int ret = 0;
    word64 rand[3 * 25];

    mlkem_get_noise_x3_eta2_arm(rand, seed, 0);
    mlkem_cbd_eta2(vec1              , (byte*)rand + 0 * 25 * 8);
    mlkem_cbd_eta2(vec1 + 1 * MLKEM_N, (byte*)rand + 1 * 25 * 8);
    mlkem_cbd_eta2(vec1 + 2 * MLKEM_N, (byte*)rand + 2 * 25 * 8);
    mlkem_get_noise_x3_eta2_arm(rand, seed, 3);
    mlkem_cbd_eta2(vec1 + 3 * MLKEM_N, (byte*)rand + 0 * 25 * 8);
    mlkem_cbd_eta2(vec2              , (byte*)rand + 1 * 25 * 8);
    mlkem_cbd_eta2(vec2 + 1 * MLKEM_N, (byte*)rand + 2 * 25 * 8);
    mlkem_get_noise_x3_eta2_arm(rand, seed, 6);
    mlkem_cbd_eta2(vec2 + 2 * MLKEM_N, (byte*)rand + 0 * 25 * 8);
    mlkem_cbd_eta2(vec2 + 3 * MLKEM_N, (byte*)rand + 1 * 25 * 8);
    if (poly != NULL) {
        mlkem_cbd_eta2(poly,               (byte*)rand + 2 * 25 * 8);
    }

    /* rand holds secret noise. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem_poly rand", rand, sizeof(rand));
#endif
    ForceZero(rand, sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rand, sizeof(rand));
#endif
    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif
#endif /* __aarch64__ && WOLFSSL_ARMASM */

#if !defined(MLKEM_ASM_BLOCKSX3) || defined(MLKEM_SMALL_MEM_C_PATHS) || \
    defined(MLKEM_HASH_CB_SWITCH)

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [in]       k     Number of polynomials in vector.
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [in]       eta1  Size of noise/error integers with first vector.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [in]       eta2  Size of noise/error integers with second vector.
 * @param  [out]      poly  Polynomial.
 * @param  [in, out]  seed  Seed to use when calculating random.
 * @return  0 on success.
 */
static int mlkem_get_noise_c(MLKEM_PRF_T* prf, int k, sword16* vec1, int eta1,
    sword16* vec2, int eta2, sword16* poly, byte* seed)
{
    int ret = 0;
    int i;

    /* First noise generation has a seed with 0x00 appended. */
    seed[WC_ML_KEM_SYM_SZ] = 0;
    /* Generate noise as private key. */
    for (i = 0; (ret == 0) && (i < k); i++) {
        /* Generate noise for each dimension of vector. */
        ret = mlkem_get_noise_eta1_c(prf, vec1 + i * MLKEM_N, seed, (byte)eta1);
        /* Increment value of appended byte. */
        seed[WC_ML_KEM_SYM_SZ]++;
    }
    if ((ret == 0) && (vec2 != NULL)) {
        /* Generate noise for error. */
        for (i = 0; (ret == 0) && (i < k); i++) {
            /* Generate noise for each dimension of vector. */
            ret = mlkem_get_noise_eta1_c(prf, vec2 + i * MLKEM_N, seed,
                (byte)eta2);
            /* Increment value of appended byte. */
            seed[WC_ML_KEM_SYM_SZ]++;
        }
    }
    else {
        seed[WC_ML_KEM_SYM_SZ] = WC_OCTET(2 * k);
    }
    if ((ret == 0) && (poly != NULL)) {
        /* Generating random error polynomial. */
        ret = mlkem_get_noise_eta2_c(prf, poly, seed);
    }

    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#endif /* !(__aarch64__ && WOLFSSL_ARMASM) */

#if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [in]       k     Number of polynomials in vector.
 * @param  [out]      vec1  First Vector of polynomials.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [out]      poly  Polynomial.
 * @param  [in, out]  seed  Seed to use when calculating random.
 * @return  0 on success.
 */
int mlkem_get_noise(MLKEM_PRF_T* prf, int k, sword16* vec1, sword16* vec2,
    sword16* poly, byte* seed)
{
    int ret;

#ifdef MLKEM_HASH_CB_SWITCH
    if (!MLKEM_PRF_SW_ONLY(prf)) {
        int eta1 = MLKEM_CBD_ETA2;

    #if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if (k == WC_ML_KEM_512_K)
            eta1 = MLKEM_CBD_ETA3;
    #endif
        return mlkem_get_noise_c(prf, k, vec1, eta1, vec2,
            (poly == NULL) ? eta1 : MLKEM_CBD_ETA2, poly, seed);
    }
#endif
#if defined(MLKEM_ASM_BLOCKSX3) && defined(MLKEM_SMALL_MEM_C_PATHS)
    /* Small-memory key generation and encapsulation (also decapsulation's
     * re-encryption) ask for vec1 alone and make the rest a polynomial at a
     * time. The batched lanes below fill every
     * vector they are given, so a request without vec2 takes the C path. */
    if (vec2 == NULL) {
        return mlkem_get_noise_c(prf, k, vec1,
            (k == WC_ML_KEM_512_K) ? MLKEM_CBD_ETA3 : MLKEM_CBD_ETA2, NULL,
            MLKEM_CBD_ETA2, NULL, seed);
    }
#endif

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
    if (k == WC_ML_KEM_512_K) {
#if defined(MLKEM_ASM_BLOCKSX3)
        /* SHAKE-256 and the CBD sampler are NEON asm in this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_get_noise_k2_arm(vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
#else
    #if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_get_noise_k2_avx512(prf, vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_get_noise_k2_avx2(prf, vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (poly == NULL) {
            ret = mlkem_get_noise_c(prf, k, vec1, MLKEM_CBD_ETA3, vec2,
                MLKEM_CBD_ETA3, NULL, seed);
        }
        else {
            ret = mlkem_get_noise_c(prf, k, vec1, MLKEM_CBD_ETA3, vec2,
                MLKEM_CBD_ETA2, poly, seed);
        }
#endif
    }
    else
#endif
#if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
    if (k == WC_ML_KEM_768_K) {
#if defined(MLKEM_ASM_BLOCKSX3)
        /* SHAKE-256 and the CBD sampler are NEON asm in this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_get_noise_k3_arm(vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
#else
    #if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_get_noise_k3_avx512(vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_get_noise_k3_avx2(vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            ret = mlkem_get_noise_c(prf, k, vec1, MLKEM_CBD_ETA2, vec2,
                MLKEM_CBD_ETA2, poly, seed);
        }
#endif
    }
    else
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
    if (k == WC_ML_KEM_1024_K) {
#if defined(MLKEM_ASM_BLOCKSX3)
        /* SHAKE-256 and the CBD sampler are NEON asm in this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = mlkem_get_noise_k4_arm(vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
#else
    #if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_get_noise_k4_avx512(prf, vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            ret = mlkem_get_noise_k4_avx2(prf, vec1, vec2, poly, seed);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            ret = mlkem_get_noise_c(prf, k, vec1, MLKEM_CBD_ETA2, vec2,
                MLKEM_CBD_ETA2, poly, seed);
        }
#endif
    }
    else
#endif
    {
        ret = BAD_STATE_E;
    }

    (void)prf;

    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY || !WOLFSSL_MLKEM_NO_ENCAPSULATE ||
        * !WOLFSSL_MLKEM_NO_DECAPSULATE */

#if (defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && \
     !defined(WOLFSSL_MLKEM_NO_MAKE_KEY)) || \
    (defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
     (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
      !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)))
/* Get the noise/error by calculating random bytes and sampling to a binomial
 * distribution.
 *
 * @param  [in, out]  prf   Pseudo-random function object.
 * @param  [in]       k     Number of polynomials in vector.
 * @param  [out]      vec2  Second Vector of polynomials.
 * @param  [in, out]  seed  Seed to use when calculating random.
 * @param  [in]       i     Index of vector to generate.
 * @param  [in]       make  Indicates generation is for making a key.
 * @return  0 on success.
 */
static int mlkem_get_noise_i(MLKEM_PRF_T* prf, int k, sword16* vec2,
    byte* seed, int i, int make)
{
    int ret;

    /* Reset the PRF, which generating matrix A leaves mid-squeeze. */
    ret = mlkem_prf_reset(prf);
    if (ret == 0) {
        /* Set index of polynomial of second vector into seed. */
        seed[WC_ML_KEM_SYM_SZ] = WC_OCTET(k + i);
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if ((k == WC_ML_KEM_512_K) && make) {
            ret = mlkem_get_noise_eta1_c(prf, vec2, seed, MLKEM_CBD_ETA3);
        }
        else
#endif
        {
            ret = mlkem_get_noise_eta1_c(prf, vec2, seed, MLKEM_CBD_ETA2);
        }
    }

    (void)make;
    return ret;
}
#endif

/******************************************************************************/

#if !(defined(__aarch64__) && defined(WOLFSSL_ARMASM))
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Compare two byte arrays of equal size.
 *
 * @param [in]  a   First array to compare.
 * @param [in]  b   Second array to compare.
 * @param [in]  sz  Size of arrays in bytes.
 * @return  0 on success.
 * @return  -1 on failure.
 */
static int mlkem_cmp_c(const byte* a, const byte* b, int sz)
{
    int i;
    byte r = 0;

    /* Constant time comparison of the encapsulated message and cipher text. */
    for (i = 0; i < sz; i++) {
        r |= a[i] ^ b[i];
    }
    /* Barriers keep (r != 0) from becoming a branch on ciphertext validity:
     * the input hides r's byte range, the output hides that the bit is 0/1.
     * (0 - x) >> 31 is (x != 0) only for x below 2^31, which r is. */
    return (int)(0U - ctHide32((0U - ctHide32((word32)r)) >> 31));
}
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Compare two byte arrays of equal size.
 *
 * @param [in]  a     First array to compare.
 * @param [in]  b     Second array to compare.
 * @param [in]  sz    Size of arrays in bytes.
 * @param [out] fail  0 when the arrays match, -1 when they differ.
 * @return  0 on success.
 * @return  Error from a refused vector-register save.
 */
int mlkem_cmp(const byte* a, const byte* b, int sz, int* fail)
{
    /* Start at "did not match" so an error return cannot read as a match. */
    *fail = -1;

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    *fail = mlkem_cmp_neon(a, b, sz);
    return 0;
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        *fail = mlkem_cmp_avx512(a, b, sz);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        *fail = mlkem_cmp_avx2(a, b, sz);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        *fail = mlkem_cmp_c(a, b, sz);
    }

    return 0;
#endif
}
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */

/******************************************************************************/

/* The assembly is compiled out under WOLF_CRYPTO_CB_ONLY_MLKEM, but
 * mlkem_to_bytes_c() stays and calls this, so keep the C version there. */
#if (!defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_RISCV_ASM)) || \
    defined(WOLF_CRYPTO_CB_ONLY_MLKEM)

/* Conditional subtraction of q to each coefficient of a polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in, out]  p  Polynomial.
 */
static MLKEM_NOINLINE void mlkem_csubq_c(sword16* p)
{
    unsigned int i;

    for (i = 0; i < MLKEM_N; ++i) {
        sword16 t = (sword16)(p[i] - MLKEM_Q);
        /* When top bit set, -ve number - need to add q back. */
        p[i] = (sword16)(((word16)(-((word16)t >> 15)) & MLKEM_Q) +
            (word16)t);
    }
}

#elif defined(__aarch64__)

/* Conditional subtraction of q to each coefficient of a polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in, out]  p  Polynomial.
 */
#define mlkem_csubq_c   mlkem_csubq_neon

#elif defined(WOLFSSL_RISCV_ASM)

/* Conditional subtraction of q to each coefficient of a polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in, out]  p  Polynomial.
 */
#define mlkem_csubq_c   mlkem_riscv64_csubq

#elif defined(WOLFSSL_ARMASM_THUMB2)

/* Conditional subtraction of q to each coefficient of a polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in, out]  p  Polynomial.
 */
#define mlkem_csubq_c   mlkem_thumb2_csubq

#else

/* Conditional subtraction of q to each coefficient of a polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in, out]  p  Polynomial.
 */
#define mlkem_csubq_c   mlkem_arm32_csubq

#endif

/******************************************************************************/

#if defined(CONV_WITH_DIV) || !defined(WORD64_AVAILABLE)

/* Compress value.
 *
 * Uses div operator that may be slow and not constant-time.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  v  Vector of polynomials.
 * @param  [in]  i  Index of polynomial in vector.
 * @param  [in]  j  Index into polynomial.
 * @param  [in]  k  Offset from indices.
 * @param  [in]  s  Shift amount to apply to value being compressed.
 * @param  [in]  m  Mask to apply get the required number of bits.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_VEC(v, i, j, k, s, m) \
    ((((word32)v[i * MLKEM_N + j + k] << s) + MLKEM_Q_HALF) / MLKEM_Q) & m

/* Compress value to 10 bits.
 *
 * Uses div operator that may be slow and not constant-time.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  v  Vector of polynomials.
 * @param  [in]  i  Index of polynomial in vector.
 * @param  [in]  j  Index into polynomial.
 * @param  [in]  k  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_10(v, i, j, k) \
    TO_COMP_WORD_VEC(v, i, j, k, 10, 0x3ff)

/* Compress value to 11 bits.
 *
 * Uses div operator that may be slow and not constant-time.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  v  Vector of polynomials.
 * @param  [in]  i  Index of polynomial in vector.
 * @param  [in]  j  Index into polynomial.
 * @param  [in]  k  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_11(v, i, j, k) \
    TO_COMP_WORD_VEC(v, i, j, k, 11, 0x7ff)

#else

/* Multiplier that does div q.
 * ((1 << 53) + MLKEM_Q_HALF) / MLKEM_Q
 */
#define MLKEM_V53         0x275f6ed0176UL
/* Multiplier times half of q.
 * MLKEM_V53 * (MLKEM_Q_HALF + 1)
 */
#define MLKEM_V53_HALF    0x10013afb768076UL

/* Multiplier that does div q.
 * ((1 << 54) + MLKEM_Q_HALF) / MLKEM_Q
 */
#define MLKEM_V54         0x4ebedda02ecUL
/* Multiplier times half of q.
 * MLKEM_V54 * (MLKEM_Q_HALF + 1)
 */
#define MLKEM_V54_HALF    0x200275f6ed00ecUL

/* Compress value to 10 bits.
 *
 * Uses mul instead of div.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  v  Vector of polynomials.
 * @param  [in]  i  Index of polynomial in vector.
 * @param  [in]  j  Index into polynomial.
 * @param  [in]  k  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_10(v, i, j, k) \
    (sword16)((((MLKEM_V54 << 10) * (word64)(v)[(i) * MLKEM_N + (j) + (k)]) + \
               MLKEM_V54_HALF) >> 54)

/* Compress value to 11 bits.
 *
 * Uses mul instead of div.
 * Only works for values in range: 0..3228
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  v  Vector of polynomials.
 * @param  [in]  i  Index of polynomial in vector.
 * @param  [in]  j  Index into polynomial.
 * @param  [in]  k  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_11(v, i, j, k) \
    (sword16)((((MLKEM_V53 << 11) * (word64)(v)[(i) * MLKEM_N + (j) + (k)]) + \
               MLKEM_V53_HALF) >> 53)

#endif /* CONV_WITH_DIV */

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512) || \
    defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#if defined(WOLFSSL_ARMASM_THUMB2) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
/* Compress the vector of polynomials into a byte array with 10 bits each.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * Coefficients must be in range 0..2q-1 and are not modified.
 *
 * @param  [out]      r  Array of bytes.
 * @param  [in, out]  v  Vector of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
#define mlkem_vec_compress_10_c     mlkem_thumb2_vec_compress_10
#else
#ifndef MLKEM_PACK_ASM
/* Compress the vector of polynomials into a byte array with 10 bits each.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      r  Array of bytes.
 * @param  [in, out]  v  Vector of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
static void mlkem_vec_compress_10_c(byte* r, sword16* v, unsigned int k)
{
    unsigned int i;
    unsigned int j;
#if defined(WOLFSSL_MLKEM_SMALL) && (defined(WOLFSSL_SMALL_STACK) || \
    defined(WOLFSSL_MLKEM_NO_LARGE_CODE) || defined(BIG_ENDIAN_ORDER) || \
    defined(WOLFSSL_WIDE_BYTE))
    sword16 t[4];
#endif

    for (i = 0; i < k; i++) {
        /* Reduce each coefficient to mod q. */
        mlkem_csubq_c(v + i * MLKEM_N);
        /* All values are now positive. */
    }

    /* Each polynomial. */
    for (i = 0; i < k; i++) {
#if defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_MLKEM_NO_LARGE_CODE) || \
    defined(BIG_ENDIAN_ORDER) || defined(WOLFSSL_WIDE_BYTE)
        /* Each 4 polynomial coefficients. */
        for (j = 0; j < MLKEM_N; j += 4) {
        #ifdef WOLFSSL_MLKEM_SMALL
            unsigned int l;
            /* Compress four polynomial values to 10 bits each. */
            for (l = 0; l < 4; l++) {
                t[l] = TO_COMP_WORD_10(v, i, j, l);
            }

            /* Pack four 10-bit values into byte array. */
            r[ 0] = WC_OCTET( t[0] >> 0);
            r[ 1] = WC_OCTET((t[0] >> 8) | (t[1] << 2));
            r[ 2] = WC_OCTET((t[1] >> 6) | (t[2] << 4));
            r[ 3] = WC_OCTET((t[2] >> 4) | (t[3] << 6));
            r[ 4] = WC_OCTET( t[3] >> 2);
        #else
            /* Compress four polynomial values to 10 bits each. */
            sword16 t0 = TO_COMP_WORD_10(v, i, j, 0);
            sword16 t1 = TO_COMP_WORD_10(v, i, j, 1);
            sword16 t2 = TO_COMP_WORD_10(v, i, j, 2);
            sword16 t3 = TO_COMP_WORD_10(v, i, j, 3);

            /* Pack four 10-bit values into byte array. */
            r[ 0] = WC_OCTET( t0 >> 0);
            r[ 1] = WC_OCTET((t0 >> 8) | (t1 << 2));
            r[ 2] = WC_OCTET((t1 >> 6) | (t2 << 4));
            r[ 3] = WC_OCTET((t2 >> 4) | (t3 << 6));
            r[ 4] = WC_OCTET( t3 >> 2);
        #endif

            /* Move over set bytes. */
            r += 5;
        }
#else
        /* Each 16 polynomial coefficients. */
        for (j = 0; j < MLKEM_N; j += 16) {
            /* Compress four polynomial values to 10 bits each. */
            sword16 t0  = TO_COMP_WORD_10(v, i, j, 0);
            sword16 t1  = TO_COMP_WORD_10(v, i, j, 1);
            sword16 t2  = TO_COMP_WORD_10(v, i, j, 2);
            sword16 t3  = TO_COMP_WORD_10(v, i, j, 3);
            sword16 t4  = TO_COMP_WORD_10(v, i, j, 4);
            sword16 t5  = TO_COMP_WORD_10(v, i, j, 5);
            sword16 t6  = TO_COMP_WORD_10(v, i, j, 6);
            sword16 t7  = TO_COMP_WORD_10(v, i, j, 7);
            sword16 t8  = TO_COMP_WORD_10(v, i, j, 8);
            sword16 t9  = TO_COMP_WORD_10(v, i, j, 9);
            sword16 t10 = TO_COMP_WORD_10(v, i, j, 10);
            sword16 t11 = TO_COMP_WORD_10(v, i, j, 11);
            sword16 t12 = TO_COMP_WORD_10(v, i, j, 12);
            sword16 t13 = TO_COMP_WORD_10(v, i, j, 13);
            sword16 t14 = TO_COMP_WORD_10(v, i, j, 14);
            sword16 t15 = TO_COMP_WORD_10(v, i, j, 15);

            /* Pack sixteen 10-bit values into byte array. */
            writeUnalignedWord32(r +  0,
                 (word32)t0         | ((word32)t1  << 10) |
                ((word32)t2  << 20) | ((word32)t3  << 30));
            writeUnalignedWord32(r +  4,
                ((word32)t3  >>  2) | ((word32)t4  <<  8) |
                ((word32)t5  << 18) | ((word32)t6  << 28));
            writeUnalignedWord32(r +  8,
                ((word32)t6  >>  4) | ((word32)t7  <<  6) |
                ((word32)t8  << 16) | ((word32)t9  << 26));
            writeUnalignedWord32(r + 12,
                ((word32)t9  >>  6) | ((word32)t10 <<  4) |
                ((word32)t11 << 14) | ((word32)t12 << 24));
            writeUnalignedWord32(r + 16,
                ((word32)t12 >>  8) | ((word32)t13 <<  2) |
                ((word32)t14 << 12) | ((word32)t15 << 22));

            /* Move over set bytes. */
            r += 20;
        }
#endif
    }
#if defined(WOLFSSL_MLKEM_SMALL) && (defined(WOLFSSL_SMALL_STACK) || \
    defined(WOLFSSL_MLKEM_NO_LARGE_CODE) || defined(BIG_ENDIAN_ORDER) || \
    defined(WOLFSSL_WIDE_BYTE))
    ForceZero(t, sizeof(t));
#endif
}
#else
#define mlkem_vec_compress_10_c       mlkem_riscv64_vec_compress_10
#endif /* !MLKEM_PACK_ASM */
#endif /* WOLFSSL_ARMASM_THUMB2 && WOLFSSL_ARMASM &&
        * !WOLF_CRYPTO_CB_ONLY_MLKEM */

/* Compress the vector of polynomials into a byte array with 10 bits each.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      r  Array of bytes.
 * @param  [in, out]  v  Vector of polynomials.
 * @param  [in]       k  Number of polynomials in vector.
 */
int mlkem_vec_compress_10(byte* r, sword16* v, unsigned int k)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_10_avx512_vbmi(r, v, (int)k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_10_avx512(r, v, (int)k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_10_avx2(r, v, (int)k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_vec_compress_10_c(r, v, k);
    }
    return 0;
}
#endif

#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#if defined(WOLFSSL_ARMASM_THUMB2) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
/* Compress the vector of polynomials into a byte array with 11 bits each.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * Coefficients must be in range 0..2q-1 and are not modified.
 *
 * @param  [out]      r   Array of bytes.
 * @param  [in, out]  v   Vector of polynomials.
 * @param  [in]       kp  Number of polynomials in vector.
 */
#define mlkem_vec_compress_11_c     mlkem_thumb2_vec_compress_11
#else
#ifndef MLKEM_PACK_ASM
/* Compress the vector of polynomials into a byte array with 11 bits each.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      r   Array of bytes.
 * @param  [in, out]  v   Vector of polynomials.
 * @param  [in]       kp  Number of polynomials in vector.
 */
static void mlkem_vec_compress_11_c(byte* r, sword16* v, unsigned int kp)
{
    unsigned int i;
    unsigned int j;
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int k;
    sword16 t[8];
#endif

    for (i = 0; i < kp; i++) {
        /* Reduce each coefficient to mod q. */
        mlkem_csubq_c(v + i * MLKEM_N);
        /* All values are now positive. */
    }

    /* Each polynomial. */
    for (i = 0; i < kp; i++) {
        /* Each 8 polynomial coefficients. */
        for (j = 0; j < MLKEM_N; j += 8) {
        #ifdef WOLFSSL_MLKEM_SMALL
            /* Compress eight polynomial values to 11 bits each. */
            for (k = 0; k < 8; k++) {
                t[k] = TO_COMP_WORD_11(v, i, j, k);
            }

            /* Pack eight 11-bit values into byte array. */
            r[ 0] = WC_OCTET( t[0] >>  0);
            r[ 1] = WC_OCTET((t[0] >>  8) | (t[1] << 3));
            r[ 2] = WC_OCTET((t[1] >>  5) | (t[2] << 6));
            r[ 3] = WC_OCTET( t[2] >>  2);
            r[ 4] = WC_OCTET((t[2] >> 10) | (t[3] << 1));
            r[ 5] = WC_OCTET((t[3] >>  7) | (t[4] << 4));
            r[ 6] = WC_OCTET((t[4] >>  4) | (t[5] << 7));
            r[ 7] = WC_OCTET( t[5] >>  1);
            r[ 8] = WC_OCTET((t[5] >>  9) | (t[6] << 2));
            r[ 9] = WC_OCTET((t[6] >>  6) | (t[7] << 5));
            r[10] = WC_OCTET( t[7] >>  3);
        #else
            /* Compress eight polynomial values to 11 bits each. */
            sword16 t0 = TO_COMP_WORD_11(v, i, j, 0);
            sword16 t1 = TO_COMP_WORD_11(v, i, j, 1);
            sword16 t2 = TO_COMP_WORD_11(v, i, j, 2);
            sword16 t3 = TO_COMP_WORD_11(v, i, j, 3);
            sword16 t4 = TO_COMP_WORD_11(v, i, j, 4);
            sword16 t5 = TO_COMP_WORD_11(v, i, j, 5);
            sword16 t6 = TO_COMP_WORD_11(v, i, j, 6);
            sword16 t7 = TO_COMP_WORD_11(v, i, j, 7);

            /* Pack eight 11-bit values into byte array. */
            r[ 0] = WC_OCTET( t0 >>  0);
            r[ 1] = WC_OCTET((t0 >>  8) | (t1 << 3));
            r[ 2] = WC_OCTET((t1 >>  5) | (t2 << 6));
            r[ 3] = WC_OCTET( t2 >>  2);
            r[ 4] = WC_OCTET((t2 >> 10) | (t3 << 1));
            r[ 5] = WC_OCTET((t3 >>  7) | (t4 << 4));
            r[ 6] = WC_OCTET((t4 >>  4) | (t5 << 7));
            r[ 7] = WC_OCTET( t5 >>  1);
            r[ 8] = WC_OCTET((t5 >>  9) | (t6 << 2));
            r[ 9] = WC_OCTET((t6 >>  6) | (t7 << 5));
            r[10] = WC_OCTET( t7 >>  3);
        #endif

            /* Move over set bytes. */
            r += 11;
        }
    }
#ifdef WOLFSSL_MLKEM_SMALL
    ForceZero(t, sizeof(t));
#endif
}
#else
#define mlkem_vec_compress_11_c       mlkem_riscv64_vec_compress_11
#endif /* !MLKEM_PACK_ASM */
#endif /* WOLFSSL_ARMASM_THUMB2 && WOLFSSL_ARMASM &&
        * !WOLF_CRYPTO_CB_ONLY_MLKEM */

/* Compress the vector of polynomials into a byte array with 11 bits each.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      r   Array of bytes.
 * @param  [in, out]  v   Vector of polynomials.
 * @param  [in]       kp  Number of polynomials in vector.
 */
int mlkem_vec_compress_11(byte* r, sword16* v, unsigned int kp)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_11_avx512(r, v, (int)kp);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_11_avx2(r, v, (int)kp);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_vec_compress_11_c(r, v, kp);
    }
    return 0;
}
#endif
#endif /* !WOLFSSL_MLKEM_NO_ENCAPSULATE || !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Decompress a 10 bit value.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  v  Vector of polynomials.
 * @param  [in]   i  Index of polynomial in vector.
 * @param  [in]   j  Index into polynomial.
 * @param  [in]   k  Offset from indices.
 * @param  [in]   t  Value to decompress.
 */
#define DECOMP_10(v, i, j, k, t) \
    v[(i) * MLKEM_N + 4 * (j) + (k)] = \
        (sword16)((((word32)((t) & 0x3ff) * MLKEM_Q) + 512) >> 10)

/* Decompress an 11 bit value.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  v  Vector of polynomials.
 * @param  [in]   i  Index of polynomial in vector.
 * @param  [in]   j  Index into polynomial.
 * @param  [in]   k  Offset from indices.
 * @param  [in]   t  Value to decompress.
 */
#define DECOMP_11(v, i, j, k, t) \
    v[(i) * MLKEM_N + 8 * (j) + (k)] = \
        (sword16)((((word32)((t) & 0x7ff) * MLKEM_Q) + 1024) >> 11)

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512) || \
    defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#ifndef MLKEM_PACK_ASM
/* Decompress the byte array of packed 10 bits into vector of polynomials.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  v  Vector of polynomials.
 * @param  [in]   b  Array of bytes.
 * @param  [in]   k  Number of polynomials in vector.
 */
static void mlkem_vec_decompress_10_c(sword16* v, const byte* b, unsigned int k)
{
    unsigned int i;
    unsigned int j;
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int l;
#endif

    /* Each polynomial. */
    for (i = 0; i < k; i++) {
        /* Each 4 polynomial coefficients. */
        for (j = 0; j < MLKEM_N / 4; j++) {
        #ifdef WOLFSSL_MLKEM_SMALL
            word16 t[4];
            /* Extract out 4 values of 10 bits each. */
            t[0] = (word16)((b[0] >> 0) | ((word16)b[ 1] << 8));
            t[1] = (word16)((b[1] >> 2) | ((word16)b[ 2] << 6));
            t[2] = (word16)((b[2] >> 4) | ((word16)b[ 3] << 4));
            t[3] = (word16)((b[3] >> 6) | ((word16)b[ 4] << 2));
            b += 5;

            /* Decompress 4 values. */
            for (l = 0; l < 4; l++) {
                DECOMP_10(v, i, j, l, t[l]);
            }
        #else
            /* Extract out 4 values of 10 bits each. */
            word16 t0 = (word16)((b[0] >> 0) | ((word16)b[ 1] << 8));
            word16 t1 = (word16)((b[1] >> 2) | ((word16)b[ 2] << 6));
            word16 t2 = (word16)((b[2] >> 4) | ((word16)b[ 3] << 4));
            word16 t3 = (word16)((b[3] >> 6) | ((word16)b[ 4] << 2));
            b += 5;

            /* Decompress 4 values. */
            DECOMP_10(v, i, j, 0, t0);
            DECOMP_10(v, i, j, 1, t1);
            DECOMP_10(v, i, j, 2, t2);
            DECOMP_10(v, i, j, 3, t3);
        #endif
        }
    }
}
#else
#define mlkem_vec_decompress_10_c     mlkem_riscv64_vec_decompress_10
#endif /* !MLKEM_PACK_ASM */

/* Decompress the byte array of packed 10 bits into vector of polynomials.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  v  Vector of polynomials.
 * @param  [in]   b  Array of bytes.
 * @param  [in]   k  Number of polynomials in vector.
 */
int mlkem_vec_decompress_10(sword16* v, const byte* b, unsigned int k)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_10_avx512_vbmi(v, b, (int)k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_10_avx512(v, b, (int)k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_10_avx2(v, b, (int)k);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_vec_decompress_10_c(v, b, k);
    }
    return 0;
}
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#ifndef MLKEM_PACK_ASM
/* Decompress the byte array of packed 11 bits into vector of polynomials.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  v       Vector of polynomials.
 * @param  [in]   b       Array of bytes.
 */
static void mlkem_vec_decompress_11_c(sword16* v, const byte* b)
{
    unsigned int i;
    unsigned int j;
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int l;
#endif

    /* Each polynomial. */
    for (i = 0; i < 4; i++) {
        /* Each 8 polynomial coefficients. */
        for (j = 0; j < MLKEM_N / 8; j++) {
        #ifdef WOLFSSL_MLKEM_SMALL
            word16 t[8];
            /* Extract out 8 values of 11 bits each. */
            t[0] = (word16)((b[0] >> 0) | ((word16)b[ 1] << 8));
            t[1] = (word16)((b[1] >> 3) | ((word16)b[ 2] << 5));
            t[2] = (word16)((b[2] >> 6) | ((word16)b[ 3] << 2) |
                   ((word16)b[4] << 10));
            t[3] = (word16)((b[4] >> 1) | ((word16)b[ 5] << 7));
            t[4] = (word16)((b[5] >> 4) | ((word16)b[ 6] << 4));
            t[5] = (word16)((b[6] >> 7) | ((word16)b[ 7] << 1) |
                   ((word16)b[8] <<  9));
            t[6] = (word16)((b[8] >> 2) | ((word16)b[ 9] << 6));
            t[7] = (word16)((b[9] >> 5) | ((word16)b[10] << 3));
            b += 11;

            /* Decompress 8 values. */
            for (l = 0; l < 8; l++) {
                DECOMP_11(v, i, j, l, t[l]);
            }
        #else
            /* Extract out 8 values of 11 bits each. */
            word16 t0 = (word16)((b[0] >> 0) | ((word16)b[ 1] << 8));
            word16 t1 = (word16)((b[1] >> 3) | ((word16)b[ 2] << 5));
            word16 t2 = (word16)((b[2] >> 6) | ((word16)b[ 3] << 2) |
                   ((word16)b[4] << 10));
            word16 t3 = (word16)((b[4] >> 1) | ((word16)b[ 5] << 7));
            word16 t4 = (word16)((b[5] >> 4) | ((word16)b[ 6] << 4));
            word16 t5 = (word16)((b[6] >> 7) | ((word16)b[ 7] << 1) |
                   ((word16)b[8] <<  9));
            word16 t6 = (word16)((b[8] >> 2) | ((word16)b[ 9] << 6));
            word16 t7 = (word16)((b[9] >> 5) | ((word16)b[10] << 3));
            b += 11;

            /* Decompress 8 values. */
            DECOMP_11(v, i, j, 0, t0);
            DECOMP_11(v, i, j, 1, t1);
            DECOMP_11(v, i, j, 2, t2);
            DECOMP_11(v, i, j, 3, t3);
            DECOMP_11(v, i, j, 4, t4);
            DECOMP_11(v, i, j, 5, t5);
            DECOMP_11(v, i, j, 6, t6);
            DECOMP_11(v, i, j, 7, t7);
        #endif
        }
    }
}
#else
#define mlkem_vec_decompress_11_c     mlkem_riscv64_vec_decompress_11
#endif /* !MLKEM_PACK_ASM */

/* Decompress the byte array of packed 11 bits into vector of polynomials.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  v       Vector of polynomials.
 * @param  [in]   b       Array of bytes.
 */
int mlkem_vec_decompress_11(sword16* v, const byte* b)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_11_avx512_vbmi(v, b, 4);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_11_avx512(v, b, 4);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_11_avx2(v, b, 4);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_vec_decompress_11_c(v, b);
    }
    return 0;
}
#endif
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifdef CONV_WITH_DIV

/* Compress value.
 *
 * Uses div operator that may be slow and not constant-time.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  v  Vector of polynomials.
 * @param  [in]  i  Index into polynomial.
 * @param  [in]  j  Offset from indices.
 * @param  [in]  s  Shift amount to apply to value being compressed.
 * @param  [in]  m  Mask to apply to get the required number of bits.
 * @return  Compressed value.
 */
#define TO_COMP_WORD(v, i, j, s, m) \
    ((((word32)v[i + j] << s) + MLKEM_Q_HALF) / MLKEM_Q) & m

/* Compress value to 4 bits.
 *
 * Uses div operator that may be slow and not constant-time.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  p  Polynomial.
 * @param  [in]  i  Index into polynomial.
 * @param  [in]  j  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_4(p, i, j) \
    TO_COMP_WORD(p, i, j, 4, 0xf)

/* Compress value to 5 bits.
 *
 * Uses div operator that may be slow and not constant-time.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  p  Polynomial.
 * @param  [in]  i  Index into polynomial.
 * @param  [in]  j  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_5(p, i, j) \
    TO_COMP_WORD(p, i, j, 5, 0x1f)

#else

/* Multiplier that does div q. */
#define MLKEM_V28         ((word32)(((1UL << 28) + MLKEM_Q_HALF)) / MLKEM_Q)
/* Multiplier times half of q plus one. */
#define MLKEM_V28_HALF    ((word32)(MLKEM_V28 * (MLKEM_Q_HALF + 1)))

/* Multiplier that does div q. */
#define MLKEM_V27         ((word32)(((1UL << 27) + MLKEM_Q_HALF)) / MLKEM_Q)
/* Multiplier times half of q. */
#define MLKEM_V27_HALF    ((word32)(MLKEM_V27 * MLKEM_Q_HALF))

/* Compress value to 4 bits.
 *
 * Uses mul instead of div.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  p  Polynomial.
 * @param  [in]  i  Index into polynomial.
 * @param  [in]  j  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_4(p, i, j) \
    (byte)((((MLKEM_V28 << 4) * (word32)(p)[(i) + (j)]) + MLKEM_V28_HALF) >> 28)

/* Compress value to 5 bits.
 *
 * Uses mul instead of div.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [in]  p  Polynomial.
 * @param  [in]  i  Index into polynomial.
 * @param  [in]  j  Offset from indices.
 * @return  Compressed value.
 */
#define TO_COMP_WORD_5(p, i, j) \
    (byte)((((MLKEM_V27 << 5) * (word32)(p)[(i) + (j)]) + MLKEM_V27_HALF) >> 27)

#endif /* CONV_WITH_DIV */

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512) || \
    defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#ifndef MLKEM_PACK_ASM
/* Compress a polynomial into byte array with coefficients of 4 bits.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      b  Array of bytes.
 * @param  [in, out]  p  Polynomial.
 */
static void mlkem_compress_4_c(byte* b, sword16* p)
{
    unsigned int i;
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int j;
    byte t[8];
#endif

    /* Reduce each coefficient to mod q. */
    mlkem_csubq_c(p);
    /* All values are now positive. */

    /* Each 8 polynomial coefficients. */
    for (i = 0; i < MLKEM_N; i += 8) {
    #ifdef WOLFSSL_MLKEM_SMALL
        /* Compress eight polynomial values to 4 bits each. */
        for (j = 0; j < 8; j++) {
            t[j] = TO_COMP_WORD_4(p, i, j);
        }

        b[0] = WC_OCTET(t[0] | (t[1] << 4));
        b[1] = WC_OCTET(t[2] | (t[3] << 4));
        b[2] = WC_OCTET(t[4] | (t[5] << 4));
        b[3] = WC_OCTET(t[6] | (t[7] << 4));
    #else
        /* Compress eight polynomial values to 4 bits each. */
        byte t0 = TO_COMP_WORD_4(p, i, 0);
        byte t1 = TO_COMP_WORD_4(p, i, 1);
        byte t2 = TO_COMP_WORD_4(p, i, 2);
        byte t3 = TO_COMP_WORD_4(p, i, 3);
        byte t4 = TO_COMP_WORD_4(p, i, 4);
        byte t5 = TO_COMP_WORD_4(p, i, 5);
        byte t6 = TO_COMP_WORD_4(p, i, 6);
        byte t7 = TO_COMP_WORD_4(p, i, 7);

        /* Pack eight 4-bit values into byte array. */
        b[0] = WC_OCTET(t0 | (t1 << 4));
        b[1] = WC_OCTET(t2 | (t3 << 4));
        b[2] = WC_OCTET(t4 | (t5 << 4));
        b[3] = WC_OCTET(t6 | (t7 << 4));
    #endif

        /* Move over set bytes. */
        b += 4;
    }
#ifdef WOLFSSL_MLKEM_SMALL
    ForceZero(t, sizeof(t));
#endif
}
#else
#define mlkem_compress_4_c            mlkem_riscv64_compress_4
#endif /* !MLKEM_PACK_ASM */

/* Compress a polynomial into byte array with coefficients of 4 bits.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      b  Array of bytes.
 * @param  [in, out]  p  Polynomial.
 */
int mlkem_compress_4(byte* b, sword16* p)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_4_avx512_vbmi(b, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_4_avx512(b, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_4_avx2(b, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_compress_4_c(b, p);
    }
    return 0;
}
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#ifndef MLKEM_PACK_ASM
/* Compress a polynomial into byte array with coefficients of 5 bits.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      b  Array of bytes.
 * @param  [in, out]  p  Polynomial.
 */
static void mlkem_compress_5_c(byte* b, sword16* p)
{
    unsigned int i;
#ifdef WOLFSSL_MLKEM_SMALL
    unsigned int j;
    byte t[8];
#endif

    /* Reduce each coefficient to mod q. */
    mlkem_csubq_c(p);
    /* All values are now positive. */

    for (i = 0; i < MLKEM_N; i += 8) {
    #ifdef WOLFSSL_MLKEM_SMALL
        /* Compress eight polynomial values to 5 bits each. */
        for (j = 0; j < 8; j++) {
            t[j] = TO_COMP_WORD_5(p, i, j);
        }

        /* Pack 5 bits into byte array. */
        b[0] = WC_OCTET((t[0] >> 0) | (t[1] << 5));
        b[1] = WC_OCTET((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
        b[2] = WC_OCTET((t[3] >> 1) | (t[4] << 4));
        b[3] = WC_OCTET((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
        b[4] = WC_OCTET((t[6] >> 2) | (t[7] << 3));
    #else
        /* Compress eight polynomial values to 5 bits each. */
        byte t0 = TO_COMP_WORD_5(p, i, 0);
        byte t1 = TO_COMP_WORD_5(p, i, 1);
        byte t2 = TO_COMP_WORD_5(p, i, 2);
        byte t3 = TO_COMP_WORD_5(p, i, 3);
        byte t4 = TO_COMP_WORD_5(p, i, 4);
        byte t5 = TO_COMP_WORD_5(p, i, 5);
        byte t6 = TO_COMP_WORD_5(p, i, 6);
        byte t7 = TO_COMP_WORD_5(p, i, 7);

        /* Pack eight 5-bit values into byte array. */
        b[0] = WC_OCTET((t0 >> 0) | (t1 << 5));
        b[1] = WC_OCTET((t1 >> 3) | (t2 << 2) | (t3 << 7));
        b[2] = WC_OCTET((t3 >> 1) | (t4 << 4));
        b[3] = WC_OCTET((t4 >> 4) | (t5 << 1) | (t6 << 6));
        b[4] = WC_OCTET((t6 >> 2) | (t7 << 3));
    #endif

        /* Move over set bytes. */
        b += 5;
    }
#ifdef WOLFSSL_MLKEM_SMALL
    ForceZero(t, sizeof(t));
#endif
}
#else
#define mlkem_compress_5_c            mlkem_riscv64_compress_5
#endif /* !MLKEM_PACK_ASM */

/* Compress a polynomial into byte array with coefficients of 5 bits.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]      b  Array of bytes.
 * @param  [in, out]  p  Polynomial.
 */
int mlkem_compress_5(byte* b, sword16* p)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_5_avx512_vbmi(b, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_5_avx512(b, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_compress_5_avx2(b, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_compress_5_c(b, p);
    }
    return 0;
}
#endif
#endif /* !WOLFSSL_MLKEM_NO_ENCAPSULATE || !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Decompress a 4 bit value.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  p  Polynomial.
 * @param  [in]   i  Index into polynomial.
 * @param  [in]   j  Offset from indices.
 * @param  [in]   t  Value to decompress.
 */
#define DECOMP_4(p, i, j, t) \
    p[(i) + (j)] = (sword16)(((word16)((t) * MLKEM_Q) + 8) >> 4)

/* Decompress a 5 bit value.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  p  Polynomial.
 * @param  [in]   i  Index into polynomial.
 * @param  [in]   j  Offset from indices.
 * @param  [in]   t  Value to decompress.
 */
#define DECOMP_5(p, i, j, t) \
    p[(i) + (j)] = (sword16)((((word32)((t) & 0x1f) * MLKEM_Q) + 16) >> 5)

#if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512) || \
    defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
#ifndef MLKEM_PACK_ASM
/* Decompress the byte array of packed 4 bits into polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  p       Polynomial.
 * @param  [in]   b       Array of bytes.
 */
static void mlkem_decompress_4_c(sword16* p, const byte* b)
{
    unsigned int i;

    /* 2 coefficients at a time. */
    for (i = 0; i < MLKEM_N; i += 2) {
        /* 2 coefficients decompressed from one byte. */
        DECOMP_4(p, i, 0, b[0] & 0xf);
        DECOMP_4(p, i, 1, b[0] >>  4);
        b += 1;
    }
}
#else
#define mlkem_decompress_4_c          mlkem_riscv64_decompress_4
#endif /* !MLKEM_PACK_ASM */

/* Decompress the byte array of packed 4 bits into polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  p       Polynomial.
 * @param  [in]   b       Array of bytes.
 */
int mlkem_decompress_4(sword16* p, const byte* b)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_4_avx512(p, b);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_4_avx2(p, b);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_decompress_4_c(p, b);
    }
    return 0;
}
#endif
#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
#ifndef MLKEM_PACK_ASM
/* Decompress the byte array of packed 5 bits into polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  p       Polynomial.
 * @param  [in]   b       Array of bytes.
 */
static void mlkem_decompress_5_c(sword16* p, const byte* b)
{
    unsigned int i;

    /* Each 8 polynomial coefficients. */
    for (i = 0; i < MLKEM_N; i += 8) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
        byte t[8];

        /* Extract out 8 values of 5 bits each. */
        t[0] = (b[0] >> 0);
        t[1] = WC_OCTET((b[0] >> 5) | (b[1] << 3));
        t[2] = (b[1] >> 2);
        t[3] = WC_OCTET((b[1] >> 7) | (b[2] << 1));
        t[4] = WC_OCTET((b[2] >> 4) | (b[3] << 4));
        t[5] = (b[3] >> 1);
        t[6] = WC_OCTET((b[3] >> 6) | (b[4] << 2));
        t[7] = (b[4] >> 3);
        b += 5;

        /* Decompress 8 values. */
        for (j = 0; j < 8; j++) {
            DECOMP_5(p, i, j, t[j]);
        }
    #else
        /* Extract out 8 values of 5 bits each. */
        byte t0 = (b[0] >> 0);
        byte t1 = (byte)((b[0] >> 5) | (b[1] << 3));
        byte t2 = (b[1] >> 2);
        byte t3 = (byte)((b[1] >> 7) | (b[2] << 1));
        byte t4 = (byte)((b[2] >> 4) | (b[3] << 4));
        byte t5 = (b[3] >> 1);
        byte t6 = (byte)((b[3] >> 6) | (b[4] << 2));
        byte t7 = (b[4] >> 3);
        b += 5;

        /* Decompress 8 values. */
        DECOMP_5(p, i, 0, t0);
        DECOMP_5(p, i, 1, t1);
        DECOMP_5(p, i, 2, t2);
        DECOMP_5(p, i, 3, t3);
        DECOMP_5(p, i, 4, t4);
        DECOMP_5(p, i, 5, t5);
        DECOMP_5(p, i, 6, t6);
        DECOMP_5(p, i, 7, t7);
    #endif
    }
}
#else
#define mlkem_decompress_5_c          mlkem_riscv64_decompress_5
#endif /* !MLKEM_PACK_ASM */

/* Decompress the byte array of packed 5 bits into polynomial.
 *
 * FIPS 203, Section 4.2.1, Compression and decompression
 *
 * @param  [out]  p       Polynomial.
 * @param  [in]   b       Array of bytes.
 */
int mlkem_decompress_5(sword16* p, const byte* b)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_5_avx512(p, b);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_decompress_5_avx2(p, b);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_decompress_5_c(p, b);
    }
    return 0;
}
#endif
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */

/******************************************************************************/

#if !(defined(__aarch64__) && defined(WOLFSSL_ARMASM))
#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Convert bit from byte to 0 or (MLKEM_Q + 1) / 2.
 *
 * Constant time implementation.
 * XOR in wc_mlkem_opt_blocker() to ensure optimizer doesn't know what will be
 * ANDed with MLKEM_Q_1_HALF and can't optimize to non-constant time code.
 *
 * FIPS 203, Algorithm 6: ByteDecode_d(B)
 *
 * @param  [out]  p    Polynomial to hold converted value.
 * @param  [in]   msg  Message to get bit from byte.
 * @param  [in]   i    Index of byte from message.
 * @param  [in]   j    Index of bit in byte.
 */
#define FROM_MSG_BIT(p, msg, i, j) \
    ((p)[8 * (i) + (j)] = (((sword16)0 - (sword16)(((msg)[i] >> (j)) & 1)) ^ \
                          wc_mlkem_opt_blocker()) & MLKEM_Q_1_HALF)

#ifndef MLKEM_PACK_ASM
/* Convert message to polynomial.
 *
 * FIPS 203, Algorithm 6: ByteDecode_d(B)
 *
 * @param  [out]  p    Polynomial.
 * @param  [in]   msg  Message as a byte array.
 */
static void mlkem_from_msg_c(sword16* p, const byte* msg)
{
    unsigned int i;

    /* For each byte of the message. */
    for (i = 0; i < MLKEM_N / 8; i++) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
        /* For each bit of the message. */
        for (j = 0; j < 8; j++) {
            FROM_MSG_BIT(p, msg, i, j);
        }
    #else
        FROM_MSG_BIT(p, msg, i, 0);
        FROM_MSG_BIT(p, msg, i, 1);
        FROM_MSG_BIT(p, msg, i, 2);
        FROM_MSG_BIT(p, msg, i, 3);
        FROM_MSG_BIT(p, msg, i, 4);
        FROM_MSG_BIT(p, msg, i, 5);
        FROM_MSG_BIT(p, msg, i, 6);
        FROM_MSG_BIT(p, msg, i, 7);
    #endif
    }
}
#else
#define mlkem_from_msg_c              mlkem_riscv64_from_msg
#endif /* !MLKEM_PACK_ASM */

/* Convert message to polynomial.
 *
 * FIPS 203, Algorithm 6: ByteDecode_d(B)
 *
 * @param  [out]  p    Polynomial.
 * @param  [in]   msg  Message as a byte array.
 */
int mlkem_from_msg(sword16* p, const byte* msg)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_from_msg_avx512(p, msg);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mlkem_from_msg_avx2(p, msg);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_from_msg_c(p, msg);
    }
    return 0;
}
#endif

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
#ifdef CONV_WITH_DIV

/* Convert value to bit.
 *
 * Uses div operator that may be slow.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [in, out]  m   Message.
 * @param  [in]       p   Polynomial.
 * @param  [in]       i   Index of byte in message.
 * @param  [in]       j   Index of bit in byte.
 */
#define TO_MSG_BIT(m, p, i, j) \
    m[i] |= (((((sword16)p[8 * i + j] << 1) + MLKEM_Q_HALF) / MLKEM_Q) & 1) << j

#else

/* Multiplier that does div q. */
#define MLKEM_V31       (((1UL << 31) + (MLKEM_Q / 2)) / MLKEM_Q)
/* 2 * multiplier that does div q. Only need bit 32 of result. */
#define MLKEM_V31_2     ((word32)(MLKEM_V31 * 2))
/* Multiplier times half of q. */
#define MLKEM_V31_HALF    ((word32)(MLKEM_V31 * MLKEM_Q_HALF))

/* Convert value to bit.
 *
 * Uses mul instead of div.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [in, out]  m   Message.
 * @param  [in]       p   Polynomial.
 * @param  [in]       i   Index of byte in message.
 * @param  [in]       j   Index of bit in byte.
 */
#define TO_MSG_BIT(m, p, i, j) \
    (m)[i] |= WC_OCTET((((MLKEM_V31_2 * (word16)(p)[8 * (i) + (j)]) + \
                       MLKEM_V31_HALF) >> 31) << (j))

#endif /* CONV_WITH_DIV */

#ifndef MLKEM_PACK_ASM
/* Convert polynomial to message.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [out]      msg  Message as a byte array.
 * @param  [in, out]  p    Polynomial.
 */
static void mlkem_to_msg_c(byte* msg, sword16* p)
{
    unsigned int i;

    /* Reduce each coefficient to mod q. */
    mlkem_csubq_c(p);
    /* All values are now in range. */

    for (i = 0; i < MLKEM_N / 8; i++) {
    #ifdef WOLFSSL_MLKEM_SMALL
        unsigned int j;
        msg[i] = 0;
        for (j = 0; j < 8; j++) {
            TO_MSG_BIT(msg, p, i, j);
        }
    #else
        msg[i] = 0;
        TO_MSG_BIT(msg, p, i, 0);
        TO_MSG_BIT(msg, p, i, 1);
        TO_MSG_BIT(msg, p, i, 2);
        TO_MSG_BIT(msg, p, i, 3);
        TO_MSG_BIT(msg, p, i, 4);
        TO_MSG_BIT(msg, p, i, 5);
        TO_MSG_BIT(msg, p, i, 6);
        TO_MSG_BIT(msg, p, i, 7);
    #endif
    }
}
#else
#define mlkem_to_msg_c                mlkem_riscv64_to_msg
#endif /* !MLKEM_PACK_ASM */

/* Convert polynomial to message.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [out]      msg  Message as a byte array.
 * @param  [in, out]  p    Polynomial.
 */
int mlkem_to_msg(byte* msg, sword16* p)
{
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        /* Convert the polynomial into an array of bytes (message). */
        mlkem_to_msg_avx512(msg, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
     if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        /* Convert the polynomial into an array of bytes (message). */
        mlkem_to_msg_avx2(msg, p);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_to_msg_c(msg, p);
    }
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_DECAPSULATE */
#else
#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
/* Convert message to polynomial.
 *
 * FIPS 203, Algorithm 6: ByteDecode_d(B)
 *
 * @param  [out]  p    Polynomial.
 * @param  [in]   msg  Message as a byte array.
 */
int mlkem_from_msg(sword16* p, const byte* msg)
{
    mlkem_from_msg_neon(p, msg);
    return 0;
}
#endif /* !WOLFSSL_MLKEM_NO_ENCAPSULATE || !WOLFSSL_MLKEM_NO_DECAPSULATE */

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
/* Convert polynomial to message.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [out]      msg  Message as a byte array.
 * @param  [in, out]  p    Polynomial.
 */
int mlkem_to_msg(byte* msg, sword16* p)
{
    mlkem_to_msg_neon(msg, p);
    return 0;
}
#endif /* WOLFSSL_MLKEM_NO_DECAPSULATE */
#endif /* !(__aarch64__ && WOLFSSL_ARMASM) */

/******************************************************************************/

#ifndef MLKEM_PACK_ASM
/* Convert bytes to polynomial.
 *
 * Consecutive 12 bits hold each coefficient of polynomial.
 * Used in decoding private and public keys.
 *
 * FIPS 203, Algorithm 6: ByteDecode_d(B)
 *
 * @param  [out]  p  Vector of polynomials.
 * @param  [in]   b  Array of bytes.
 * @param  [in]   k  Number of polynomials in vector.
 */
static void mlkem_from_bytes_c(sword16* p, const byte* b, int k)
{
    int i;
    int j;

    for (j = 0; j < k; j++) {
        for (i = 0; i < MLKEM_N / 2; i++) {
            p[2 * i + 0] = ((b[3 * i + 0] >> 0) |
                            ((word16)b[3 * i + 1] << 8)) & 0xfff;
            p[2 * i + 1] = ((b[3 * i + 1] >> 4) |
                            ((word16)b[3 * i + 2] << 4)) & 0xfff;
        }
        p += MLKEM_N;
        b += WC_ML_KEM_POLY_SIZE;
    }
}
#else
#define mlkem_from_bytes_c            mlkem_riscv64_from_bytes
#endif /* !MLKEM_PACK_ASM */

/* Convert bytes to polynomial.
 *
 * Consecutive 12 bits hold each coefficient of polynomial.
 * Used in decoding private and public keys.
 *
 * FIPS 203, Algorithm 6: ByteDecode_d(B)
 *
 * @param  [out]  p  Vector of polynomials.
 * @param  [in]   b  Array of bytes.
 * @param  [in]   k  Number of polynomials in vector.
 */
int mlkem_from_bytes(sword16* p, const byte* b, int k)
{
#if defined(USE_INTEL_SPEEDUP) && !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < k; i++) {
            mlkem_from_bytes_avx512_vbmi(p, b);
            p += MLKEM_N;
            b += WC_ML_KEM_POLY_SIZE;
        }

        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < k; i++) {
            mlkem_from_bytes_avx512(p, b);
            p += MLKEM_N;
            b += WC_ML_KEM_POLY_SIZE;
        }

        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < k; i++) {
            mlkem_from_bytes_avx2(p, b);
            p += MLKEM_N;
            b += WC_ML_KEM_POLY_SIZE;
        }

        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_from_bytes_c(p, b, k);
    }
    return 0;
}

#ifndef MLKEM_PACK_ASM
/* Convert polynomial to bytes.
 *
 * Consecutive 12 bits hold each coefficient of polynomial.
 * Used in encoding private and public keys.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [out]      b  Array of bytes.
 * @param  [in, out]  p  Polynomial.
 * @param  [in]       k  Number of polynomials in vector.
 */
static void mlkem_to_bytes_c(byte* b, sword16* p, int k)
{
    int i;
    int j;

    for (j = 0; j < k; j++) {
        /* Reduce each coefficient to mod q. */
        mlkem_csubq_c(p);
        /* All values are now positive. */

        for (i = 0; i < MLKEM_N / 2; i++) {
            word16 t0 = (word16)p[2 * i];
            word16 t1 = (word16)p[2 * i + 1];
            b[3 * i + 0] = WC_OCTET(t0 >> 0);
            b[3 * i + 1] = WC_OCTET((t0 >> 8) | (t1 << 4));
            b[3 * i + 2] = WC_OCTET(t1 >> 4);
        }
        p += MLKEM_N;
        b += WC_ML_KEM_POLY_SIZE;
    }
}
#else
#define mlkem_to_bytes_c              mlkem_riscv64_to_bytes
#endif /* !MLKEM_PACK_ASM */

/* Convert polynomial to bytes.
 *
 * Consecutive 12 bits hold each coefficient of polynomial.
 * Used in encoding private and public keys.
 *
 * FIPS 203, Algorithm 5: ByteEncode_d(F)
 *
 * @param  [out]      b  Array of bytes.
 * @param  [in, out]  p  Polynomial.
 * @param  [in]       k  Number of polynomials in vector.
 */
int mlkem_to_bytes(byte* b, sword16* p, int k)
{
#if defined(USE_INTEL_SPEEDUP) && !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags()) &&
            IS_INTEL_AVX512_VBMI(mlkem_poly_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < k; i++) {
            mlkem_to_bytes_avx512_vbmi(b, p);
            p += MLKEM_N;
            b += WC_ML_KEM_POLY_SIZE;
        }

        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mlkem_poly_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < k; i++) {
            mlkem_to_bytes_avx512(b, p);
            p += MLKEM_N;
            b += WC_ML_KEM_POLY_SIZE;
        }

        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mlkem_poly_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < k; i++) {
            mlkem_to_bytes_avx2(b, p);
            p += MLKEM_N;
            b += WC_ML_KEM_POLY_SIZE;
        }

        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mlkem_to_bytes_c(b, p, k);
    }
    return 0;
}

/**
 * Check the vector coefficients are reduced modulo q.
 *
 * FIPS 203, Sections 7.2 and 7.3: encapsulation and decapsulation keys must
 * decode to coefficients in Z_q; reject any that are not reduced.
 *
 * @param [in] p  Key - vector of polynomials.
 * @param [in] k  Number of polynomials in vector.
 * @return  0 when all values are in range.
 * @return  PUBLIC_KEY_E when at least one value is out of range.
 */
int mlkem_check_reduced(const sword16* p, int k)
{
    int ret = 0;
    int i;

    for (i = 0; i < k * MLKEM_N; i++) {
        if (p[i] >= MLKEM_Q) {
            ret = PUBLIC_KEY_E;
            break;
        }
    }

    return ret;
}

#endif /* WOLFSSL_HAVE_MLKEM */
