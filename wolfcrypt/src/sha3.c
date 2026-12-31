/* sha3.c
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
 * SHA-3 Build Options:
 *
 * Core:
 * WOLFSSL_SHA3:             Enable SHA-3 support                  default: off
 * WOLFSSL_SHA3_SMALL:       Use smaller SHA-3 implementation      default: off
 * WOLFSSL_SHAKE128:         Enable SHAKE128 XOF                   default: off
 * WOLFSSL_SHAKE256:         Enable SHAKE256 XOF                   default: off
 * SHA3_BY_SPEC:             Use specification Keccak-f order      default: off
 * WC_SHA3_NO_ASM:           Disable SHA-3 assembly optimizations  default: off
 * WC_SHA3_NO_IL:            AArch32 without NEON: keep the standard lane
 *                           layout and BlockSha3 rather than the
 *                           bit-interleaved, lazy-rotation Keccak      default: off
 * WC_SHA3_FAULT_HARDEN:     Harden SHA-3 against fault attacks    default: off
 * WC_SHA3_USER_BLOCK:       Name of a user function that replaces the
 *                           Keccak-f[1600] permutation, e.g. to drive a
 *                           hardware core: void f(word64* s). s holds the 25
 *                           lanes as native word64 values (lane i is the
 *                           little-endian load of state bytes 8i..8i+7) and is
 *                           permuted in place by all 24 rounds. Every SHA-3,
 *                           SHAKE, ML-KEM, ML-DSA, SLH-DSA and FrodoKEM
 *                           permutation goes through it; SHA-3 assembly is
 *                           disabled.                             default: off
 * WC_SHA3_SPLIT64:          Run the Keccak permutation on 32-bit halves of each
 *                           64-bit lane so a compiler that lowers 64-bit bitwise
 *                           ops to out-of-line helper calls (e.g. cl2000 on TI
 *                           C28x) emits native 32-bit ops instead.  Auto-enabled
 *                           for little-endian WC_16BIT_CPU; the default
 *                           permutation is otherwise unchanged.    default: off
 *
 * Hardware Acceleration (SHA-3-specific):
 * WC_ASYNC_ENABLE_SHA3:     Enable async SHA-3 operations         default: off
 * WOLFSSL_ARMASM_CRYPTO_SHA3: ARM crypto SHA-3 instructions       default: off
 * STM32_HASH_SHA3:          STM32 hardware SHA-3                  default: off
 * PSOC6_HASH_SHA3:          PSoC6 hardware SHA-3                  default: off
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_SHA3_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifdef WC_SHA3_NO_ASM
    #undef USE_INTEL_SPEEDUP
    #undef WOLFSSL_ARMASM
    #undef WOLFSSL_RISCV_ASM
    #undef WOLFSSL_PPC64_ASM
    #undef WOLFSSL_PPC64_ASM_POWER8
    #undef WOLFSSL_PPC32_ASM
#endif
#ifdef WOLFSSL_X86_BUILD
    #undef USE_INTEL_SPEEDUP
#endif

#if defined(WOLFSSL_PSOC6_CRYPTO)
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>
#endif

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_XILINX_CRYPT) && \
   !defined(WOLFSSL_AFALG_XILINX_SHA3)

#if FIPS_VERSION3_GE(2,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$n")
        #pragma const_seg(".fipsB$n")
    #endif
#endif

#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/hash.h>

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

/* Gates the non-WOLFSSL_SHA3_SMALL software Keccak primitives
 * (hash_keccak_r, BlockSha3, InitSha3, Sha3Update, Sha3Final and the
 * Load64* helpers). Compiled when:
 *  - No HW SHA-3 backend is selected (the original baseline), OR
 *  - STM32 HW SHA-3 is selected and SHAKE is enabled - SHAKE on STM32MP13
 *    runs in software because the HASH peripheral's SHAKE support is
 *    fixed-length and does not match wolfSSL's variable-length / iterative
 *    SqueezeBlocks API. SHA-3 still uses the HASH peripheral.
 *
 * Note: the WOLFSSL_SHA3_SMALL branch earlier in this file defines its
 * own hash_keccak_r and BlockSha3 unconditionally inside its #ifdef
 * block, so this macro only controls the non-SMALL implementation. */
#if (!defined(STM32_HASH_SHA3) && !defined(PSOC6_HASH_SHA3)) || \
    (defined(STM32_HASH_SHA3) && \
     (defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)))
    #define WC_SHA3_SW_KECCAK
#endif

#if FIPS_VERSION3_GE(6,0,0)
    const unsigned int wolfCrypt_FIPS_sha3_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000016 };
    int wolfCrypt_FIPS_SHA3_sanity(void)
    {
        return 0;
    }
#endif


#if defined(USE_INTEL_SPEEDUP) || (defined(__aarch64__) && \
        defined(WOLFSSL_ARMASM))
    #include <wolfssl/wolfcrypt/cpuid.h>

    static cpuid_flags_t cpuid_flags = WC_CPUID_INITIALIZER;

#if defined(USE_INTEL_SPEEDUP) || defined(WOLFSSL_ARMASM_CRYPTO_SHA3)
    static WC_INLINE cpuid_flags_t sha3_cpuid_flags(void)
    {
        if (cpuid_flags == WC_CPUID_INITIALIZER)
            cpuid_get_flags_ex(&cpuid_flags);
        return cpuid_flags;
    }
#endif
#ifdef WC_C_DYNAMIC_FALLBACK
    #define SHA3_BLOCK (sha3->sha3_block)
    #define SHA3_BLOCK_N (sha3->sha3_block_n)
#else
    void (*sha3_block)(word64 *s) = NULL;
    void (*sha3_block_n)(word64 *s, const byte* data, word32 n,
        word64 c) = NULL;
    #define SHA3_BLOCK sha3_block
    #define SHA3_BLOCK_N sha3_block_n
#endif
#endif

#ifdef USE_INTEL_SPEEDUP
    /* Block-function selection when USE_INTEL_SPEEDUP: BMI2, then AVX2, then
     * the C block.  BMI2 is preferred because its block uses general
     * registers only and so needs no vector-register save; AVX2 goes first
     * only when WOLFSSL_SHA3_AVX2 explicitly asks for it.  (Single-stream
     * AVX-512 is vpermt2q-bound and slower than BMI2 everywhere measured, so
     * it is not built - see scripts sha3_avx512.rb.)
     * Overrides: WOLFSSL_SHA3_AVX2 puts AVX2 ahead of BMI2;
     *            WOLFSSL_SHA3_NO_AVX2 never uses AVX2. */
    /* SHA3_USE_AVX2() is defined in sha3.h - shared with ML-DSA, which
     * selects in the same order (mldsa_sha3_block() in wc_mldsa.c). */

    /* True when the selected block function uses vector registers and so
     * needs the caller to save/restore them.  BMI2 and the C block use only
     * general registers. */
#if defined(WOLFSSL_SHA3_NO_AVX2)
    #define SHA3_BLOCK_VREGS(f) 0
#else
    #define SHA3_BLOCK_VREGS(f) ((f) == sha3_block_avx2)
#endif
#endif

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    defined(WOLFSSL_ARMASM_CRYPTO_SHA3)
    /* BlockSha3_crypto is the ARMv8.2 crypto-extension permutation and writes
     * v0-v31, so the caller must hold the vector registers for it. */
    #define SHA3_BLOCK_VREGS(f) ((f) == BlockSha3_crypto)
    #define SHA3_NEEDS_VREG_CLAIM
#endif

/* Whether a refused SAVE_VECTOR_REGISTERS2() may switch this call to the C
 * block.  A certifiable build carries one Keccak permutation, so there it is an
 * error instead; dev and dev-no-post keep the switch (WOLFSSL_FIPS_DEV covers
 * both). */
#if defined(USE_INTEL_SPEEDUP) && defined(WC_C_DYNAMIC_FALLBACK) && \
    !(FIPS_VERSION3_GE(7,0,0) && !defined(WOLFSSL_FIPS_DEV))
    #define SHA3_MAY_SWITCH_TO_C
#endif

#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && !defined(WOLFSSL_ARMASM_SHA3_NO_NEON)
    /* armv8-32-sha3-asm.S has a NEON block (vpush d8-d15) and an integer-only
     * one under WOLFSSL_ARMASM_SHA3_NO_NEON; only NEON needs the save. */
    #define SHA3_BLOCK_VREGS(f) 1
    #define SHA3_NEEDS_VREG_CLAIM
#endif

#ifdef WC_SHA3_USER_BLOCK
#ifndef WC_SHA3_SW_KECCAK
    #error "WC_SHA3_USER_BLOCK requires the software SHA-3 implementation"
#endif

void WC_SHA3_USER_BLOCK(word64* s);

void BlockSha3(word64* s)
{
    WC_SHA3_USER_BLOCK(s);
}
#elif !defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_RISCV_ASM) && \
    !defined(WOLFSSL_PPC64_ASM) && !defined(WOLFSSL_PPC32_ASM)

#ifdef WOLFSSL_SHA3_SMALL
/* Rotate a 64-bit value left.
 *
 * a  Number to rotate left.
 * r  Number od bits to rotate left.
 * returns the rotated number.
 */
#define ROTL64(a, n)    (((a)<<(n))|((a)>>(64-(n))))

/* An array of values to XOR for block operation. */
static const word64 hash_keccak_r[24] =
{
    0x0000000000000001UL, 0x0000000000008082UL,
    0x800000000000808aUL, 0x8000000080008000UL,
    0x000000000000808bUL, 0x0000000080000001UL,
    0x8000000080008081UL, 0x8000000000008009UL,
    0x000000000000008aUL, 0x0000000000000088UL,
    0x0000000080008009UL, 0x000000008000000aUL,
    0x000000008000808bUL, 0x800000000000008bUL,
    0x8000000000008089UL, 0x8000000000008003UL,
    0x8000000000008002UL, 0x8000000000000080UL,
    0x000000000000800aUL, 0x800000008000000aUL,
    0x8000000080008081UL, 0x8000000000008080UL,
    0x0000000080000001UL, 0x8000000080008008UL
};

/* Indices used in swap and rotate operation. */
#define K_I_0   10
#define K_I_1    7
#define K_I_2   11
#define K_I_3   17
#define K_I_4   18
#define K_I_5    3
#define K_I_6    5
#define K_I_7   16
#define K_I_8    8
#define K_I_9   21
#define K_I_10  24
#define K_I_11   4
#define K_I_12  15
#define K_I_13  23
#define K_I_14  19
#define K_I_15  13
#define K_I_16  12
#define K_I_17   2
#define K_I_18  20
#define K_I_19  14
#define K_I_20  22
#define K_I_21   9
#define K_I_22   6
#define K_I_23   1

/* Number of bits to rotate in swap and rotate operation. */
#define K_R_0    1
#define K_R_1    3
#define K_R_2    6
#define K_R_3   10
#define K_R_4   15
#define K_R_5   21
#define K_R_6   28
#define K_R_7   36
#define K_R_8   45
#define K_R_9   55
#define K_R_10   2
#define K_R_11  14
#define K_R_12  27
#define K_R_13  41
#define K_R_14  56
#define K_R_15   8
#define K_R_16  25
#define K_R_17  43
#define K_R_18  62
#define K_R_19  18
#define K_R_20  39
#define K_R_21  61
#define K_R_22  20
#define K_R_23  44

/* Swap and rotate left operation.
 *
 * s   The state.
 * t1  Temporary value.
 * t2  Second temporary value.
 * i   The index of the loop.
 */
#define SWAP_ROTL(s, t1, t2, i)                                         \
do {                                                                    \
    t2 = s[K_I_##i]; s[K_I_##i] = ROTL64(t1, K_R_##i);                  \
}                                                                       \
while (0)

/* Mix the XOR of the column's values into each number by column.
 *
 * s  The state.
 * b  Temporary array of XORed column values.
 * x  The index of the column.
 * t  Temporary variable.
 */
#define COL_MIX(s, b, x, t)                                             \
do {                                                                    \
    for (x = 0; x < 5; x++)                                             \
        b[x] = s[x + 0] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]; \
    for (x = 0; x < 5; x++) {                                           \
        t = b[(x + 4) % 5] ^ ROTL64(b[(x + 1) % 5], 1);                 \
        s[x +  0] ^= t;                                                 \
        s[x +  5] ^= t;                                                 \
        s[x + 10] ^= t;                                                 \
        s[x + 15] ^= t;                                                 \
        s[x + 20] ^= t;                                                 \
    }                                                                   \
}                                                                       \
while (0)

#ifdef SHA3_BY_SPEC
/* Mix the row values.
 * BMI1 has ANDN instruction ((~a) & b) - Haswell and above.
 *
 * s   The state.
 * b   Temporary array of XORed row values.
 * y   The index of the row to work on.
 * x   The index of the column.
 * t0  Temporary variable.
 * t1  Temporary variable.
 */
#define ROW_MIX(s, b, y, x, t0, t1)                                     \
do {                                                                    \
    for (y = 0; y < 5; y++) {                                           \
        for (x = 0; x < 5; x++)                                         \
            b[x] = s[y * 5 + x];                                        \
        for (x = 0; x < 5; x++)                                         \
            s[y * 5 + x] = b[x] ^ (~b[(x + 1) % 5] & b[(x + 2) % 5]);   \
    }                                                                   \
}                                                                       \
while (0)
#else
/* Mix the row values.
 * a ^ (~b & c) == a ^ (c & (b ^ c)) == (a ^ b) ^ (b | c)
 *
 * s   The state.
 * b   Temporary array of XORed row values.
 * y   The index of the row to work on.
 * x   The index of the column.
 * t0  Temporary variable.
 * t1  Temporary variable.
 */
#define ROW_MIX(s, b, y, x, t12, t34)                                   \
do {                                                                    \
    for (y = 0; y < 5; y++) {                                           \
        for (x = 0; x < 5; x++)                                         \
            b[x] = s[y * 5 + x];                                        \
        t12 = (b[1] ^ b[2]); t34 = (b[3] ^ b[4]);                       \
        s[y * 5 + 0] = b[0] ^ (b[2] &  t12);                            \
        s[y * 5 + 1] =  t12 ^ (b[2] | b[3]);                            \
        s[y * 5 + 2] = b[2] ^ (b[4] &  t34);                            \
        s[y * 5 + 3] =  t34 ^ (b[4] | b[0]);                            \
        s[y * 5 + 4] = b[4] ^ (b[1] & (b[0] ^ b[1]));                   \
    }                                                                   \
}                                                                       \
while (0)
#endif /* SHA3_BY_SPEC */

/* The block operation performed on the state.
 *
 * s  The state.
 */
void BlockSha3(word64* s)
{
    byte i, x, y;
    word64 t0, t1;
    word64 b[5];

    for (i = 0; i < 24; i++)
    {
        COL_MIX(s, b, x, t0);

        t0 = s[1];
        SWAP_ROTL(s, t0, t1,  0);
        SWAP_ROTL(s, t1, t0,  1);
        SWAP_ROTL(s, t0, t1,  2);
        SWAP_ROTL(s, t1, t0,  3);
        SWAP_ROTL(s, t0, t1,  4);
        SWAP_ROTL(s, t1, t0,  5);
        SWAP_ROTL(s, t0, t1,  6);
        SWAP_ROTL(s, t1, t0,  7);
        SWAP_ROTL(s, t0, t1,  8);
        SWAP_ROTL(s, t1, t0,  9);
        SWAP_ROTL(s, t0, t1, 10);
        SWAP_ROTL(s, t1, t0, 11);
        SWAP_ROTL(s, t0, t1, 12);
        SWAP_ROTL(s, t1, t0, 13);
        SWAP_ROTL(s, t0, t1, 14);
        SWAP_ROTL(s, t1, t0, 15);
        SWAP_ROTL(s, t0, t1, 16);
        SWAP_ROTL(s, t1, t0, 17);
        SWAP_ROTL(s, t0, t1, 18);
        SWAP_ROTL(s, t1, t0, 19);
        SWAP_ROTL(s, t0, t1, 20);
        SWAP_ROTL(s, t1, t0, 21);
        SWAP_ROTL(s, t0, t1, 22);
        SWAP_ROTL(s, t1, t0, 23);

        ROW_MIX(s, b, y, x, t0, t1);

        s[0] ^= hash_keccak_r[i];
    }
}
#else
/* Rotate a 64-bit value left.
 *
 * a  Number to rotate left.
 * r  Number od bits to rotate left.
 * returns the rotated number.
 */
#define ROTL64(a, n)    (((a)<<(n))|((a)>>(64-(n))))

#ifdef WC_SHA3_SW_KECCAK
/* An array of values to XOR for block operation. */
static const word64 hash_keccak_r[24] =
{
    W64LIT(0x0000000000000001), W64LIT(0x0000000000008082),
    W64LIT(0x800000000000808a), W64LIT(0x8000000080008000),
    W64LIT(0x000000000000808b), W64LIT(0x0000000080000001),
    W64LIT(0x8000000080008081), W64LIT(0x8000000000008009),
    W64LIT(0x000000000000008a), W64LIT(0x0000000000000088),
    W64LIT(0x0000000080008009), W64LIT(0x000000008000000a),
    W64LIT(0x000000008000808b), W64LIT(0x800000000000008b),
    W64LIT(0x8000000000008089), W64LIT(0x8000000000008003),
    W64LIT(0x8000000000008002), W64LIT(0x8000000000000080),
    W64LIT(0x000000000000800a), W64LIT(0x800000008000000a),
    W64LIT(0x8000000080008081), W64LIT(0x8000000000008080),
    W64LIT(0x0000000080000001), W64LIT(0x8000000080008008)
};
#endif

/* Indices used in swap and rotate operation. */
#define KI_0     6
#define KI_1    12
#define KI_2    18
#define KI_3    24
#define KI_4     3
#define KI_5     9
#define KI_6    10
#define KI_7    16
#define KI_8    22
#define KI_9     1
#define KI_10    7
#define KI_11   13
#define KI_12   19
#define KI_13   20
#define KI_14    4
#define KI_15    5
#define KI_16   11
#define KI_17   17
#define KI_18   23
#define KI_19    2
#define KI_20    8
#define KI_21   14
#define KI_22   15
#define KI_23   21

/* Number of bits to rotate in swap and rotate operation. */
#define KR_0    44
#define KR_1    43
#define KR_2    21
#define KR_3    14
#define KR_4    28
#define KR_5    20
#define KR_6     3
#define KR_7    45
#define KR_8    61
#define KR_9     1
#define KR_10    6
#define KR_11   25
#define KR_12    8
#define KR_13   18
#define KR_14   27
#define KR_15   36
#define KR_16   10
#define KR_17   15
#define KR_18   56
#define KR_19   62
#define KR_20   55
#define KR_21   39
#define KR_22   41
#define KR_23    2

/* Mix the XOR of the column's values into each number by column.
 *
 * s  The state.
 * b  Temporary array of XORed column values.
 * x  The index of the column.
 * t  Temporary variable.
 */
#define COL_MIX(s, b, x, t)                                                         \
do {                                                                                \
    (b)[0] = (s)[0] ^ (s)[5] ^ (s)[10] ^ (s)[15] ^ (s)[20];                         \
    (b)[1] = (s)[1] ^ (s)[6] ^ (s)[11] ^ (s)[16] ^ (s)[21];                         \
    (b)[2] = (s)[2] ^ (s)[7] ^ (s)[12] ^ (s)[17] ^ (s)[22];                         \
    (b)[3] = (s)[3] ^ (s)[8] ^ (s)[13] ^ (s)[18] ^ (s)[23];                         \
    (b)[4] = (s)[4] ^ (s)[9] ^ (s)[14] ^ (s)[19] ^ (s)[24];                         \
    (t) = (b)[(0 + 4) % 5] ^ ROTL64((b)[(0 + 1) % 5], 1);                           \
    (s)[ 0] ^= (t); (s)[ 5] ^= (t); (s)[10] ^= (t); (s)[15] ^= (t); (s)[20] ^= (t); \
    (t) = (b)[(1 + 4) % 5] ^ ROTL64((b)[(1 + 1) % 5], 1);                           \
    (s)[ 1] ^= (t); (s)[ 6] ^= (t); (s)[11] ^= (t); (s)[16] ^= (t); (s)[21] ^= (t); \
    (t) = (b)[(2 + 4) % 5] ^ ROTL64((b)[(2 + 1) % 5], 1);                           \
    (s)[ 2] ^= (t); (s)[ 7] ^= (t); (s)[12] ^= (t); (s)[17] ^= (t); (s)[22] ^= (t); \
    (t) = (b)[(3 + 4) % 5] ^ ROTL64((b)[(3 + 1) % 5], 1);                           \
    (s)[ 3] ^= (t); (s)[ 8] ^= (t); (s)[13] ^= (t); (s)[18] ^= (t); (s)[23] ^= (t); \
    (t) = (b)[(4 + 4) % 5] ^ ROTL64((b)[(4 + 1) % 5], 1);                           \
    (s)[ 4] ^= (t); (s)[ 9] ^= (t); (s)[14] ^= (t); (s)[19] ^= (t); (s)[24] ^= (t); \
}                                                                                   \
while (0)

#define S(s1, i) ROTL64((s1)[KI_##i], KR_##i)

#ifdef SHA3_BY_SPEC
/* Mix the row values.
 * BMI1 has ANDN instruction ((~a) & b) - Haswell and above.
 *
 * s2  The new state.
 * s1  The current state.
 * b   Temporary array of XORed row values.
 * t0  Temporary variable. (Unused)
 * t1  Temporary variable. (Unused)
 */
#define ROW_MIX(s2, s1, b, t0, t1)                    \
do {                                                  \
    (b)[0] = (s1)[0];                                 \
    (b)[1] = S((s1), 0);                              \
    (b)[2] = S((s1), 1);                              \
    (b)[3] = S((s1), 2);                              \
    (b)[4] = S((s1), 3);                              \
    (s2)[0] = (b)[0] ^ (~(b)[1] & (b)[2]);            \
    (s2)[1] = (b)[1] ^ (~(b)[2] & (b)[3]);            \
    (s2)[2] = (b)[2] ^ (~(b)[3] & (b)[4]);            \
    (s2)[3] = (b)[3] ^ (~(b)[4] & (b)[0]);            \
    (s2)[4] = (b)[4] ^ (~(b)[0] & (b)[1]);            \
    (b)[0] = S((s1), 4);                              \
    (b)[1] = S((s1), 5);                              \
    (b)[2] = S((s1), 6);                              \
    (b)[3] = S((s1), 7);                              \
    (b)[4] = S((s1), 8);                              \
    (s2)[5] = (b)[0] ^ (~(b)[1] & (b)[2]);            \
    (s2)[6] = (b)[1] ^ (~(b)[2] & (b)[3]);            \
    (s2)[7] = (b)[2] ^ (~(b)[3] & (b)[4]);            \
    (s2)[8] = (b)[3] ^ (~(b)[4] & (b)[0]);            \
    (s2)[9] = (b)[4] ^ (~(b)[0] & (b)[1]);            \
    (b)[0] = S((s1), 9);                              \
    (b)[1] = S((s1), 10);                             \
    (b)[2] = S((s1), 11);                             \
    (b)[3] = S((s1), 12);                             \
    (b)[4] = S((s1), 13);                             \
    (s2)[10] = (b)[0] ^ (~(b)[1] & (b)[2]);           \
    (s2)[11] = (b)[1] ^ (~(b)[2] & (b)[3]);           \
    (s2)[12] = (b)[2] ^ (~(b)[3] & (b)[4]);           \
    (s2)[13] = (b)[3] ^ (~(b)[4] & (b)[0]);           \
    (s2)[14] = (b)[4] ^ (~(b)[0] & (b)[1]);           \
    (b)[0] = S((s1), 14);                             \
    (b)[1] = S((s1), 15);                             \
    (b)[2] = S((s1), 16);                             \
    (b)[3] = S((s1), 17);                             \
    (b)[4] = S((s1), 18);                             \
    (s2)[15] = (b)[0] ^ (~(b)[1] & (b)[2]);           \
    (s2)[16] = (b)[1] ^ (~(b)[2] & (b)[3]);           \
    (s2)[17] = (b)[2] ^ (~(b)[3] & (b)[4]);           \
    (s2)[18] = (b)[3] ^ (~(b)[4] & (b)[0]);           \
    (s2)[19] = (b)[4] ^ (~(b)[0] & (b)[1]);           \
    (b)[0] = S((s1), 19);                             \
    (b)[1] = S((s1), 20);                             \
    (b)[2] = S((s1), 21);                             \
    (b)[3] = S((s1), 22);                             \
    (b)[4] = S((s1), 23);                             \
    (s2)[20] = (b)[0] ^ (~(b)[1] & (b)[2]);           \
    (s2)[21] = (b)[1] ^ (~(b)[2] & (b)[3]);           \
    (s2)[22] = (b)[2] ^ (~(b)[3] & (b)[4]);           \
    (s2)[23] = (b)[3] ^ (~(b)[4] & (b)[0]);           \
    (s2)[24] = (b)[4] ^ (~(b)[0] & (b)[1]);           \
}                                                     \
while (0)
#else
/* Mix the row values.
 * a ^ (~b & c) == a ^ (c & (b ^ c)) == (a ^ b) ^ (b | c)
 *
 * s2  The new state.
 * s1  The current state.
 * b   Temporary array of XORed row values.
 * t12 Temporary variable.
 * t34 Temporary variable.
 */
#define ROW_MIX(s2, s1, b, t12, t34)                      \
do {                                                      \
    (b)[0] = (s1)[0];                                     \
    (b)[1] = S((s1), 0);                                  \
    (b)[2] = S((s1), 1);                                  \
    (b)[3] = S((s1), 2);                                  \
    (b)[4] = S((s1), 3);                                  \
    (t12) = ((b)[1] ^ (b)[2]); (t34) = ((b)[3] ^ (b)[4]); \
    (s2)[0] = (b)[0] ^ ((b)[2] &  (t12));                 \
    (s2)[1] =  (t12) ^ ((b)[2] | (b)[3]);                 \
    (s2)[2] = (b)[2] ^ ((b)[4] &  (t34));                 \
    (s2)[3] =  (t34) ^ ((b)[4] | (b)[0]);                 \
    (s2)[4] = (b)[4] ^ ((b)[1] & ((b)[0] ^ (b)[1]));      \
    (b)[0] = S((s1), 4);                                  \
    (b)[1] = S((s1), 5);                                  \
    (b)[2] = S((s1), 6);                                  \
    (b)[3] = S((s1), 7);                                  \
    (b)[4] = S((s1), 8);                                  \
    (t12) = ((b)[1] ^ (b)[2]); (t34) = ((b)[3] ^ (b)[4]); \
    (s2)[5] = (b)[0] ^ ((b)[2] &  (t12));                 \
    (s2)[6] =  (t12) ^ ((b)[2] | (b)[3]);                 \
    (s2)[7] = (b)[2] ^ ((b)[4] &  (t34));                 \
    (s2)[8] =  (t34) ^ ((b)[4] | (b)[0]);                 \
    (s2)[9] = (b)[4] ^ ((b)[1] & ((b)[0] ^ (b)[1]));      \
    (b)[0] = S((s1), 9);                                  \
    (b)[1] = S((s1), 10);                                 \
    (b)[2] = S((s1), 11);                                 \
    (b)[3] = S((s1), 12);                                 \
    (b)[4] = S((s1), 13);                                 \
    (t12) = ((b)[1] ^ (b)[2]); (t34) = ((b)[3] ^ (b)[4]); \
    (s2)[10] = (b)[0] ^ ((b)[2] &  (t12));                \
    (s2)[11] =  (t12) ^ ((b)[2] | (b)[3]);                \
    (s2)[12] = (b)[2] ^ ((b)[4] &  (t34));                \
    (s2)[13] =  (t34) ^ ((b)[4] | (b)[0]);                \
    (s2)[14] = (b)[4] ^ ((b)[1] & ((b)[0] ^ (b)[1]));     \
    (b)[0] = S((s1), 14);                                 \
    (b)[1] = S((s1), 15);                                 \
    (b)[2] = S((s1), 16);                                 \
    (b)[3] = S((s1), 17);                                 \
    (b)[4] = S((s1), 18);                                 \
    (t12) = ((b)[1] ^ (b)[2]); (t34) = ((b)[3] ^ (b)[4]); \
    (s2)[15] = (b)[0] ^ ((b)[2] &  (t12));                \
    (s2)[16] =  (t12) ^ ((b)[2] | (b)[3]);                \
    (s2)[17] = (b)[2] ^ ((b)[4] &  (t34));                \
    (s2)[18] =  (t34) ^ ((b)[4] | (b)[0]);                \
    (s2)[19] = (b)[4] ^ ((b)[1] & ((b)[0] ^ (b)[1]));     \
    (b)[0] = S((s1), 19);                                 \
    (b)[1] = S((s1), 20);                                 \
    (b)[2] = S((s1), 21);                                 \
    (b)[3] = S((s1), 22);                                 \
    (b)[4] = S((s1), 23);                                 \
    (t12) = ((b)[1] ^ (b)[2]); (t34) = ((b)[3] ^ (b)[4]); \
    (s2)[20] = (b)[0] ^ ((b)[2] &  (t12));                \
    (s2)[21] =  (t12) ^ ((b)[2] | (b)[3]);                \
    (s2)[22] = (b)[2] ^ ((b)[4] &  (t34));                \
    (s2)[23] =  (t34) ^ ((b)[4] | (b)[0]);                \
    (s2)[24] = (b)[4] ^ ((b)[1] & ((b)[0] ^ (b)[1]));     \
}                                                         \
while (0)
#endif /* SHA3_BY_SPEC */

#ifdef WC_SHA3_SW_KECCAK
/* The block operation performed on the state.
 *
 * s  The state.
 */

/* WC_16BIT_CPU (e.g. TI C28x) lowers every 64-bit ^, | and & to an out-of-line
 * runtime-helper call (cl2000: __c28xabi_xorll / _orll / _andll), which
 * dominates the Keccak permutation.  Auto-select a BlockSha3 that runs on
 * 32-bit halves so the compiler emits native 32-bit ops; external state stays
 * word64 s[25].  Auto-enabled only for WOLFSSL_WIDE_BYTE (the hardware-validated
 * targets); other little-endian 16-bit ports keep the long-tested generic
 * permutation but can opt in by defining WC_SHA3_SPLIT64.  Little-endian word
 * layout assumed (lo half first). */
#if !defined(WC_SHA3_SPLIT64) && defined(WOLFSSL_WIDE_BYTE) && \
    !defined(BIG_ENDIAN_ORDER)
    #define WC_SHA3_SPLIT64
#endif

#ifdef WC_SHA3_SPLIT64

/* Rotate the 64-bit value (sl=low, sh=high) left by compile-time constant r in
 * 1..63, r != 32, into (dl, dh).  r is always a Keccak rho offset (never 0 or
 * 32; r==32 would need a plain half-swap), so that case never occurs.  The & 31
 * keeps the shift count in range in the dead (compile-time-eliminated) branch
 * so there is no undefined shift. */
#define WC_SHA3_RL(dl, dh, sl, sh, r)                                        \
    do {                                                                     \
        word32 _l = (sl), _h = (sh);                                         \
        if ((r) < 32) {                                                      \
            (dl) = (word32)((_l << ((r) & 31)) | (_h >> ((32 - (r)) & 31))); \
            (dh) = (word32)((_h << ((r) & 31)) | (_l >> ((32 - (r)) & 31))); \
        }                                                                    \
        else {                                                               \
            (dl) = (word32)((_h << (((r) - 32) & 31)) |                      \
                            (_l >> ((64 - (r)) & 31)));                      \
            (dh) = (word32)((_l << (((r) - 32) & 31)) |                      \
                            (_h >> ((64 - (r)) & 31)));                      \
        }                                                                    \
    } while (0)

/* Chi over the rotated row held in bl[0..4]/bh[0..4], writing five output lanes
 * at (DL,DH)[k..k+4].  a ^ (~b & c) == (a ^ b) ^ (b | c) per half. */
#define WC_SHA3_CHI(DL, DH, k)                                  \
    do {                                                        \
        word32 al = bl[1] ^ bl[2], ah = bh[1] ^ bh[2];          \
        word32 cl = bl[3] ^ bl[4], ch = bh[3] ^ bh[4];          \
        (DL)[(k)+0] = bl[0] ^ (bl[2] &  al);                    \
        (DH)[(k)+0] = bh[0] ^ (bh[2] &  ah);                    \
        (DL)[(k)+1] =  al   ^ (bl[2] | bl[3]);                  \
        (DH)[(k)+1] =  ah   ^ (bh[2] | bh[3]);                  \
        (DL)[(k)+2] = bl[2] ^ (bl[4] &  cl);                    \
        (DH)[(k)+2] = bh[2] ^ (bh[4] &  ch);                    \
        (DL)[(k)+3] =  cl   ^ (bl[4] | bl[0]);                  \
        (DH)[(k)+3] =  ch   ^ (bh[4] | bh[0]);                  \
        (DL)[(k)+4] = bl[4] ^ (bl[1] & (bl[0] ^ bl[1]));        \
        (DH)[(k)+4] = bh[4] ^ (bh[1] & (bh[0] ^ bh[1]));        \
    } while (0)

/* Theta: mix the column parities into split state L (low) / H (high). */
#define WC_SHA3_THETA(L, H)                                                   \
    do {                                                                      \
        int c;                                                                \
        for (c = 0; c < 5; c++) {                                             \
            bl[c] = (L)[c]^(L)[c+5]^(L)[c+10]^(L)[c+15]^(L)[c+20];            \
            bh[c] = (H)[c]^(H)[c+5]^(H)[c+10]^(H)[c+15]^(H)[c+20];            \
        }                                                                     \
        for (c = 0; c < 5; c++) {                                             \
            int d = (c + 1) % 5, e = (c + 4) % 5;                             \
            word32 xl = bl[e] ^ (word32)((bl[d] << 1) | (bh[d] >> 31));       \
            word32 xh = bh[e] ^ (word32)((bh[d] << 1) | (bl[d] >> 31));       \
            (L)[c]   ^= xl; (H)[c]   ^= xh; (L)[c+5]  ^= xl; (H)[c+5]  ^= xh; \
            (L)[c+10]^= xl; (H)[c+10]^= xh; (L)[c+15] ^= xl; (H)[c+15] ^= xh; \
            (L)[c+20]^= xl; (H)[c+20]^= xh;                                   \
        }                                                                     \
    } while (0)

/* Rho + pi + chi: rotate/permute split state SL/SH into DL/DH. */
#define WC_SHA3_ROWMIX(DL, DH, SL, SH)                            \
    do {                                                          \
        bl[0] = (SL)[0]; bh[0] = (SH)[0];                         \
        WC_SHA3_RL(bl[1],bh[1], (SL)[KI_0], (SH)[KI_0],  KR_0);   \
        WC_SHA3_RL(bl[2],bh[2], (SL)[KI_1], (SH)[KI_1],  KR_1);   \
        WC_SHA3_RL(bl[3],bh[3], (SL)[KI_2], (SH)[KI_2],  KR_2);   \
        WC_SHA3_RL(bl[4],bh[4], (SL)[KI_3], (SH)[KI_3],  KR_3);   \
        WC_SHA3_CHI(DL, DH, 0);                                   \
        WC_SHA3_RL(bl[0],bh[0], (SL)[KI_4], (SH)[KI_4],  KR_4);   \
        WC_SHA3_RL(bl[1],bh[1], (SL)[KI_5], (SH)[KI_5],  KR_5);   \
        WC_SHA3_RL(bl[2],bh[2], (SL)[KI_6], (SH)[KI_6],  KR_6);   \
        WC_SHA3_RL(bl[3],bh[3], (SL)[KI_7], (SH)[KI_7],  KR_7);   \
        WC_SHA3_RL(bl[4],bh[4], (SL)[KI_8], (SH)[KI_8],  KR_8);   \
        WC_SHA3_CHI(DL, DH, 5);                                   \
        WC_SHA3_RL(bl[0],bh[0], (SL)[KI_9], (SH)[KI_9],  KR_9);   \
        WC_SHA3_RL(bl[1],bh[1], (SL)[KI_10],(SH)[KI_10], KR_10);  \
        WC_SHA3_RL(bl[2],bh[2], (SL)[KI_11],(SH)[KI_11], KR_11);  \
        WC_SHA3_RL(bl[3],bh[3], (SL)[KI_12],(SH)[KI_12], KR_12);  \
        WC_SHA3_RL(bl[4],bh[4], (SL)[KI_13],(SH)[KI_13], KR_13);  \
        WC_SHA3_CHI(DL, DH, 10);                                  \
        WC_SHA3_RL(bl[0],bh[0], (SL)[KI_14],(SH)[KI_14], KR_14);  \
        WC_SHA3_RL(bl[1],bh[1], (SL)[KI_15],(SH)[KI_15], KR_15);  \
        WC_SHA3_RL(bl[2],bh[2], (SL)[KI_16],(SH)[KI_16], KR_16);  \
        WC_SHA3_RL(bl[3],bh[3], (SL)[KI_17],(SH)[KI_17], KR_17);  \
        WC_SHA3_RL(bl[4],bh[4], (SL)[KI_18],(SH)[KI_18], KR_18);  \
        WC_SHA3_CHI(DL, DH, 15);                                  \
        WC_SHA3_RL(bl[0],bh[0], (SL)[KI_19],(SH)[KI_19], KR_19);  \
        WC_SHA3_RL(bl[1],bh[1], (SL)[KI_20],(SH)[KI_20], KR_20);  \
        WC_SHA3_RL(bl[2],bh[2], (SL)[KI_21],(SH)[KI_21], KR_21);  \
        WC_SHA3_RL(bl[3],bh[3], (SL)[KI_22],(SH)[KI_22], KR_22);  \
        WC_SHA3_RL(bl[4],bh[4], (SL)[KI_23],(SH)[KI_23], KR_23);  \
        WC_SHA3_CHI(DL, DH, 20);                                  \
    } while (0)

void BlockSha3(word64* s)
{
    /* Process the 25 little-endian lanes as 32-bit halves to avoid 64-bit
     * helper calls.  XMEMCPY in/out (aliasing s through word32* is strict-
     * aliasing UB); st[2k] is lane k's low half, st[2k+1] the high half.
     * Round constants are split with shifts for the same reason. */
    word32 st[50];
    word32 sl[25], sh[25], nl[25], nh[25], bl[5], bh[5];
    word32 i, k;
    word64 rc;

    XMEMCPY(st, s, sizeof(st));
    for (k = 0; k < 25; k++) {
        sl[k] = st[2 * k];
        sh[k] = st[2 * k + 1];
    }
    for (i = 0; i < 24; i += 2) {
        WC_SHA3_THETA(sl, sh);
        WC_SHA3_ROWMIX(nl, nh, sl, sh);
        rc = hash_keccak_r[i];
        nl[0] ^= (word32)rc;          nh[0] ^= (word32)(rc >> 32);
        WC_SHA3_THETA(nl, nh);
        WC_SHA3_ROWMIX(sl, sh, nl, nh);
        rc = hash_keccak_r[i + 1];
        sl[0] ^= (word32)rc;          sh[0] ^= (word32)(rc >> 32);
    }
    for (k = 0; k < 25; k++) {
        st[2 * k]     = sl[k];
        st[2 * k + 1] = sh[k];
    }
    XMEMCPY(s, st, sizeof(st));
}

#undef WC_SHA3_RL
#undef WC_SHA3_CHI
#undef WC_SHA3_THETA
#undef WC_SHA3_ROWMIX

#else /* !WC_SHA3_SPLIT64 */

/* WC_BARRIER() is a compiler memory barrier: the compiler must assume that all
 * memory may have changed, so it cannot keep copies of state lanes in registers
 * across it.  With too few registers to hold them, the compiler would otherwise
 * spill copies of the lanes to the stack where they cannot be cleared.  The
 * working data stays in s and n, which the caller owns and clears. */
#if defined(__GNUC__) && !defined(WOLFSSL_NO_ASM)
    /* Same as WC_BARRIER(): a compiler-only fence with no run-time cost. */
    #define SHA3_MEM_BARRIER(p)  WC_BARRIER()
#else
    /* No GNU inline asm here (other compilers, or WOLFSSL_NO_ASM):
     * WC_BARRIER()'s portable fallback is too weak to end lane liveness, so
     * the just-written state goes through WC_BARRIER_DATA()'s out-of-line
     * sink, which also pins its stores. */
    #define SHA3_MEM_BARRIER(p)  WC_BARRIER_DATA(p)
#endif

/* Theta, first half: the column parities. */
#define SHA3_COL_PARITY(s, b)                                       \
do {                                                                \
    (b)[0] = (s)[0] ^ (s)[5] ^ (s)[10] ^ (s)[15] ^ (s)[20];         \
    (b)[1] = (s)[1] ^ (s)[6] ^ (s)[11] ^ (s)[16] ^ (s)[21];         \
    (b)[2] = (s)[2] ^ (s)[7] ^ (s)[12] ^ (s)[17] ^ (s)[22];         \
    (b)[3] = (s)[3] ^ (s)[8] ^ (s)[13] ^ (s)[18] ^ (s)[23];         \
    (b)[4] = (s)[4] ^ (s)[9] ^ (s)[14] ^ (s)[19] ^ (s)[24];         \
} while (0)

/* Theta, second half: XOR each column with its neighbours' parities. */
#define SHA3_COL_APPLY(s, b, t)                                                     \
do {                                                                                \
    (t) = (b)[4] ^ ROTL64((b)[1], 1);                                               \
    (s)[ 0] ^= (t); (s)[ 5] ^= (t); (s)[10] ^= (t); (s)[15] ^= (t); (s)[20] ^= (t); \
    (t) = (b)[0] ^ ROTL64((b)[2], 1);                                               \
    (s)[ 1] ^= (t); (s)[ 6] ^= (t); (s)[11] ^= (t); (s)[16] ^= (t); (s)[21] ^= (t); \
    (t) = (b)[1] ^ ROTL64((b)[3], 1);                                               \
    (s)[ 2] ^= (t); (s)[ 7] ^= (t); (s)[12] ^= (t); (s)[17] ^= (t); (s)[22] ^= (t); \
    (t) = (b)[2] ^ ROTL64((b)[4], 1);                                               \
    (s)[ 3] ^= (t); (s)[ 8] ^= (t); (s)[13] ^= (t); (s)[18] ^= (t); (s)[23] ^= (t); \
    (t) = (b)[3] ^ ROTL64((b)[0], 1);                                               \
    (s)[ 4] ^= (t); (s)[ 9] ^= (t); (s)[14] ^= (t); (s)[19] ^= (t); (s)[24] ^= (t); \
} while (0)

#if WC_SHA3_N_WORDS == 25
/* The block operation performed on the state.
 *
 * Barriers after the column parities and after each half round keep few
 * enough values live that nothing is spilled to the stack.
 *
 * s  The state.
 * n  Temporary state of 25 64-bit words. Holds the state part way through the
 *    rounds. Taken from the wc_Sha3 object when WC_SHA3_HAVE_N.
 */
static void Sha3Block(word64* s, word64* n)
{
    word64 b[5];
    word64 t0;
#ifndef SHA3_BY_SPEC
    word64 t1;
#endif
    word32 i;

    for (i = 0; i < 24; i += 2)
    {
        SHA3_COL_PARITY(s, b);
        SHA3_MEM_BARRIER(s);
        SHA3_COL_APPLY(s, b, t0);
        ROW_MIX(n, s, b, t0, t1);
        n[0] ^= hash_keccak_r[i];
        SHA3_MEM_BARRIER(n);

        SHA3_COL_PARITY(n, b);
        SHA3_MEM_BARRIER(n);
        SHA3_COL_APPLY(n, b, t0);
        ROW_MIX(s, n, b, t0, t1);
        s[0] ^= hash_keccak_r[i+1];
        SHA3_MEM_BARRIER(s);
    }
}
#else
/* Rho, pi, chi and the round constant for one row, with the five rotated lanes
 * in memory b.  The barriers keep only a few values live. */
#define SHA3_ROW(s2, s1, b, o, k0, k1, k2, k3, k4)                     \
do {                                                                   \
    (b)[0] = k0; (b)[1] = k1; (b)[2] = k2; (b)[3] = k3; (b)[4] = k4;   \
    SHA3_MEM_BARRIER(b);                                               \
    (s2)[(o)+0] = (b)[0] ^ (~(b)[1] & (b)[2]);                         \
    (s2)[(o)+1] = (b)[1] ^ (~(b)[2] & (b)[3]);                         \
    (s2)[(o)+2] = (b)[2] ^ (~(b)[3] & (b)[4]);                         \
    (s2)[(o)+3] = (b)[3] ^ (~(b)[4] & (b)[0]);                         \
    (s2)[(o)+4] = (b)[4] ^ (~(b)[0] & (b)[1]);                         \
    SHA3_MEM_BARRIER(s2);                                              \
} while (0)

#define SHA3_ROW_MIX_MEM(s2, s1, b)                                            \
do {                                                                           \
    SHA3_ROW(s2, s1, b,  0, (s1)[0],  S(s1, 0),  S(s1, 1),  S(s1, 2),  S(s1, 3));  \
    SHA3_ROW(s2, s1, b,  5, S(s1, 4),  S(s1, 5),  S(s1, 6),  S(s1, 7),  S(s1, 8));  \
    SHA3_ROW(s2, s1, b, 10, S(s1, 9),  S(s1, 10), S(s1, 11), S(s1, 12), S(s1, 13)); \
    SHA3_ROW(s2, s1, b, 15, S(s1, 14), S(s1, 15), S(s1, 16), S(s1, 17), S(s1, 18)); \
    SHA3_ROW(s2, s1, b, 20, S(s1, 19), S(s1, 20), S(s1, 21), S(s1, 22), S(s1, 23)); \
} while (0)

/* The block operation performed on the state, with all working data in memory
 * provided by the caller.
 *
 * A 64-bit lane takes two registers on a CPU without 64-bit registers, so the
 * column values, rotated lanes and a temporary are kept in w as well to keep
 * the compiler from spilling.  Not inlined, so the compiler does not see that
 * w is part of n, which can lead it to spill.
 *
 * s  The state.
 * n  Temporary state of 25 64-bit words.
 * w  Working data of 6 64-bit words.
 */
static WC_NO_INLINE void Sha3BlockW(word64* s, word64* n, word64* w)
{
    word32 i;

    for (i = 0; i < 24; i += 2)
    {
        SHA3_COL_PARITY(s, w);
        SHA3_MEM_BARRIER(w);
        SHA3_COL_APPLY(s, w, w[5]);
        SHA3_MEM_BARRIER(s);
        SHA3_ROW_MIX_MEM(n, s, w);
        n[0] ^= hash_keccak_r[i];
        SHA3_MEM_BARRIER(n);

        SHA3_COL_PARITY(n, w);
        SHA3_MEM_BARRIER(w);
        SHA3_COL_APPLY(n, w, w[5]);
        SHA3_MEM_BARRIER(n);
        SHA3_ROW_MIX_MEM(s, n, w);
        s[0] ^= hash_keccak_r[i+1];
        SHA3_MEM_BARRIER(s);
    }
}

/* The block operation performed on the state.
 *
 * s  The state.
 * n  Temporary state of WC_SHA3_N_WORDS (31) 64-bit words. The first 25 hold
 *    the state part way through the rounds and the last 6 the working data.
 *    Taken from the wc_Sha3 object when WC_SHA3_HAVE_N.
 */
static void Sha3Block(word64* s, word64* n)
{
    Sha3BlockW(s, n, n + 25);
}
#endif /* WC_SHA3_N_WORDS == 25 */

/* The block operation performed on the state, for callers without a wc_Sha3
 * object. Temporary state is on the stack.
 *
 * s  The state.
 */
void BlockSha3(word64* s)
{
    word64 n[WC_SHA3_N_WORDS];

    Sha3Block(s, n);
    ForceZero(n, sizeof(n));
}
#define SHA3_BLOCK_TAKES_N

#endif /* WC_SHA3_SPLIT64 */
#endif /* WC_SHA3_SW_KECCAK */
#endif /* !WOLFSSL_SHA3_SMALL */
#endif /* !WOLFSSL_ARMASM && !WOLFSSL_RISCV_ASM && !WOLFSSL_PPC64_ASM &&
        * !WOLFSSL_PPC32_ASM */

#if defined(WOLFSSL_PPC64_ASM)
#if defined(WOLFSSL_PPC64_ASM_POWER8)
/* PowerPC64 provides two Keccak-f[1600] implementations: the scalar
 * BlockSha3_base and a POWER8 (PowerISA 2.07) VSX BlockSha3_power8 (which uses
 * vrld/mtvsrd).  Select the POWER8 one at run time when the CPU is POWER8 or
 * later.
 *
 * A run-time flag with direct calls is used rather than a function pointer: an
 * indirect call would require an ELFv1 function descriptor, whereas direct
 * calls work under both the ELFv1 and ELFv2 ABIs. */
#include <wolfssl/wolfcrypt/cpuid.h>

/* -1 = not yet determined, 0 = base, 1 = POWER8 */
static int sha3_use_power8 = -1;

void BlockSha3(word64* s)
{
    if (sha3_use_power8 < 0) {
        word32 f = cpuid_get_flags();
        /* The VSX permutation is only worthwhile where the scalar issue width
         * does not already win.  POWER9 (PowerISA 3.0 but not 3.1) has enough
         * scalar throughput that BlockSha3_base is faster, so use the VSX path
         * only on POWER8 and on POWER10 (3.1) or later. */
        sha3_use_power8 = IS_PPC64_ARCH_2_07(f) &&
            (!IS_PPC64_ARCH_3_00(f) || IS_PPC64_ARCH_3_1(f));
    }

    if (sha3_use_power8)
        BlockSha3_power8(s);
    else
        BlockSha3_base(s);
}
#else
/* Only the scalar implementation is built; call it directly (no run-time
 * dispatch, no function pointer). */
void BlockSha3(word64* s)
{
    BlockSha3_base(s);
}
#endif
#endif
/* Scalar PowerPC32 assembly provides BlockSha3 directly (see
 * wolfcrypt/src/port/ppc32/ppc32-sha3-asm.S), so nothing is needed here. */

/* Block operation on a wc_Sha3 object's state, when not through a function
 * pointer. The object holds the temporary state when WC_SHA3_HAVE_N. */
#ifdef WC_SHA3_HAVE_N
    #if !defined(SHA3_BLOCK_TAKES_N) || defined(SHA3_FUNC_PTR)
        #error "WC_SHA3_HAVE_N in sha3.h does not match the block selection"
    #endif
    #define SHA3_BLOCK_OBJ(obj)     Sha3Block((obj)->s, (obj)->n)
#else
    #define SHA3_BLOCK_OBJ(obj)     BlockSha3((obj)->s)
#endif

#ifdef WC_SHA3_SW_KECCAK
#if defined(BIG_ENDIAN_ORDER) || defined(WOLFSSL_WIDE_BYTE)
/* Mask each cell to an octet: where CHAR_BIT != 8 a cell can hold more than an
 * octet and would bleed into the neighbouring lane bits.  Matches
 * readUnalignedWord32/64() in misc.c.  No-op where a byte is an octet. */
static WC_INLINE word64 Load64Unaligned(const unsigned char *a)
{
    return ((word64)(a[0] & 0xFF) <<  0) |
           ((word64)(a[1] & 0xFF) <<  8) |
           ((word64)(a[2] & 0xFF) << 16) |
           ((word64)(a[3] & 0xFF) << 24) |
           ((word64)(a[4] & 0xFF) << 32) |
           ((word64)(a[5] & 0xFF) << 40) |
           ((word64)(a[6] & 0xFF) << 48) |
           ((word64)(a[7] & 0xFF) << 56);
}

/* Convert the array of bytes, in little-endian order, to a 64-bit integer.
 *
 * a  Array of bytes.
 * returns a 64-bit integer.
 */
static word64 Load64BitLittleEndian(const byte* a)
{
    word64 n = 0;
    int i;

    /* Masked as in Load64Unaligned() above. */
    for (i = 0; i < 8; i++)
        n |= (word64)(a[i] & 0xFF) << (8 * i);

    return n;
}
#elif defined(WC_SHA3_FAULT_HARDEN)
static WC_INLINE word64 Load64Unaligned(const unsigned char *a) {
    return readUnalignedWord64(a);
}

/* Convert the array of bytes, in little-endian order, to a 64-bit integer.
 *
 * a  Array of bytes.
 * returns a 64-bit integer.
 */
static word64 Load64BitLittleEndian(const byte* a)
{
    return Load64Unaligned(a);
}
#endif

/* Reset the sponge state of sha3 for any SHA-3 or SHAKE operation.
 * Returns 0 on success. */

static int InitSha3(wc_Sha3* sha3)
{
    int i;

    for (i = 0; i < 25; i++)
        sha3->s[i] = 0;
    XMEMSET(sha3->t, 0, sizeof(sha3->t));
#ifdef WC_SHA3_HAVE_N
    XMEMSET(sha3->n, 0, sizeof(sha3->n));
#endif
    sha3->i = 0;
#ifdef WOLFSSL_HASH_FLAGS
    sha3->flags = 0;
#endif
#ifdef WC_HASH_CHECK_VARIANT
    sha3->count = 0;
    sha3->absorbed = 0;
    sha3->pad = 0;
#endif
#ifdef WOLF_CRYPTO_CB
    /* Cached hash variant is tied to sponge state; clear it whenever the
     * state is reset so reuse for a different SHA3 variant dispatches
     * correctly through the crypto callback. */
    sha3->hashType = WC_HASH_TYPE_NONE;
#ifdef WOLF_CRYPTO_CB_SHAKE_XOF
    sha3->devStream = 0;
#endif
#endif

#if defined(USE_INTEL_SPEEDUP)
    {
        int cpuid_flags_were_updated = cpuid_get_flags_ex(&cpuid_flags);
#ifdef WC_C_DYNAMIC_FALLBACK
        (void)cpuid_flags_were_updated;
#ifdef SHA3_MAY_SWITCH_TO_C
        /* Same gate as the places that handle a refused save: a certifiable
         * build must not pick a second permutation, so cpuid alone decides. */
        if (! CAN_SAVE_VECTOR_REGISTERS()) {
            SHA3_BLOCK = BlockSha3;
            SHA3_BLOCK_N = NULL;
        }
        else
#endif
#else
        if ((! cpuid_flags_were_updated) && (SHA3_BLOCK != NULL)) {
        }
        else
#endif
#if defined(WOLFSSL_SHA3_AVX2) && !defined(WOLFSSL_SHA3_NO_AVX2)
        /* WOLFSSL_SHA3_AVX2 asks for AVX2 ahead of BMI2. */
        if (SHA3_USE_AVX2(sha3_cpuid_flags())) {
            SHA3_BLOCK = sha3_block_avx2;
            SHA3_BLOCK_N = sha3_block_n_avx2;
        }
        else
#endif
        /* BMI2 before AVX2: sha3_block_bmi2 uses general registers only, so
         * it needs no vector-register save. */
        if (SHA3_USE_BMI2(sha3_cpuid_flags())) {
            SHA3_BLOCK = sha3_block_bmi2;
            SHA3_BLOCK_N = sha3_block_n_bmi2;
        }
#if !defined(WOLFSSL_SHA3_AVX2) && !defined(WOLFSSL_SHA3_NO_AVX2)
        /* AVX2 without BMI2.  Only live in the plain build: the overrides
         * either select AVX2 above or disable it outright. */
        else if (SHA3_USE_AVX2(sha3_cpuid_flags())) {
            SHA3_BLOCK = sha3_block_avx2;
            SHA3_BLOCK_N = sha3_block_n_avx2;
        }
#endif
        else {
            SHA3_BLOCK = BlockSha3;
            SHA3_BLOCK_N = NULL;
        }
    }
#define SHA3_FUNC_PTR
#endif /* USE_INTEL_SPEEDUP */
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int cpuid_flags_were_updated = cpuid_get_flags_ex(&cpuid_flags);
        if ((! cpuid_flags_were_updated) && (SHA3_BLOCK != NULL)) {
        }
        else
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        if (IS_AARCH64_SHA3(sha3_cpuid_flags())) {
            SHA3_BLOCK = BlockSha3_crypto;
            SHA3_BLOCK_N = NULL;
        }
        else
    #endif
        {
            SHA3_BLOCK = BlockSha3_base;
            SHA3_BLOCK_N = NULL;
        }
    }
#define SHA3_FUNC_PTR
#endif

    return 0;
}

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
void BlockSha3(word64* s)
{
    (*SHA3_BLOCK)(s);
}
#endif

/* AArch32 without NEON, ARMv6+: the objects hold the bit-interleaved state of
 * the lazy-rotation Keccak (see WC_SHA3_IL in sha3.h) rather than 25 standard
 * lanes. Only this file touches an object's state on such targets, and lanes
 * are converted only as they are absorbed or squeezed. */
#if defined(WC_SHA3_IL) && !defined(WC_SHA3_FAULT_HARDEN) && \
    !defined(WOLFSSL_WIDE_BYTE) && !defined(SHA3_FUNC_PTR)
#define SHA3_OBJ_IL

/* XOR n standard-layout lanes into the interleaved state. The conversion
 * reads whole words, so unaligned data is copied into the free t buffer
 * first: only called when no partial block is held there.
 *
 * sha3  wc_Sha3 object holding state.
 * in    Lanes to absorb.
 * n     Number of lanes.
 */
static void Sha3IlXorLanes(wc_Sha3* sha3, const byte* in, word32 n)
{
    if ((((wc_ptr_t)in) & 3) != 0) {
        XMEMCPY(sha3->t, in, n * 8);
        in = sha3->t;
    }
    sha3_il_xor_arm32((word32*)sha3->s, (const word32*)in, n);
}

/* Output the first len bytes of the state in the standard layout.
 *
 * sha3  wc_Sha3 object holding state.
 * out   Output buffer.
 * len   Number of bytes: at most a block.
 */
static void Sha3IlOut(wc_Sha3* sha3, byte* out, word32 len)
{
    if (((((wc_ptr_t)out) & 3) == 0) && ((len & 7) == 0)) {
        sha3_il_get_arm32((word32*)out, (const word32*)sha3->s, len / 8);
    }
    else {
        sha3_il_get_arm32((word32*)sha3->t, (const word32*)sha3->s,
            (len + 7) / 8);
        XMEMCPY(out, sha3->t, len);
        ForceZero(sha3->t, (len + 7) & ~(word32)7);
    }
}
#endif

#ifdef WC_HASH_CHECK_VARIANT
/* Keep one block count from Init to Final: FIPS 202 6.1, 6.2 fix the rate.
 * No input once Absorb has padded it: FIPS 202 Algorithm 8. */
static int Sha3CheckState(wc_Sha3* sha3, word32 p)
{
    if (sha3->absorbed || ((sha3->count != 0) && (sha3->count != p))) {
        return BAD_STATE_E;
    }
    sha3->count = p;
    return 0;
}

/* SHA3-256 and SHAKE256 share a rate, so keep one domain too: FIPS 202 6.1,
 * 6.2. */
static int Sha3CheckDomain(wc_Sha3* sha3, byte pad)
{
    if ((sha3->pad != 0) && (sha3->pad != pad)) {
        return BAD_STATE_E;
    }
    sha3->pad = pad;
    return 0;
}

#if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)
/* Squeeze only from input padded by Absorb at the same rate. */
static int Sha3CheckSqueeze(const wc_Sha3* sha3, word32 p)
{
    if (!sha3->absorbed || (sha3->count != p)) {
        return BAD_STATE_E;
    }
    return 0;
}
#endif
#endif

/* Update the SHA-3 hash state with message data.
 *
 * sha3  wc_Sha3 object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * p     Number of 64-bit numbers in a block of data to process.
 * returns 0 on success.
 */
static int Sha3Update(wc_Sha3* sha3, const byte* data, word32 len, word32 p)
{
    word32 i;
    word32 blocks;
    word32 blockSz;
    int ret = 0;
#ifdef WC_SHA3_FAULT_HARDEN
    word32 check = 0;
    word32 total_check = 0;
#endif
#ifdef USE_INTEL_SPEEDUP
#ifdef WC_C_DYNAMIC_FALLBACK
    void (*sha3_block)(word64 *s) = SHA3_BLOCK;
    void (*sha3_block_n)(word64 *s, const byte* data, word32 n,
        word64 c) = SHA3_BLOCK_N;
#endif
#endif /* USE_INTEL_SPEEDUP */

    if ((p < WC_SHA3_512_COUNT) || (p > WC_SHA3_128_COUNT))
        return BAD_STATE_E;
#if WC_MAX_INPUT_SZ < WOLFSSL_MAX_32BIT
    if (len > WC_MAX_INPUT_SZ)
        return BAD_FUNC_ARG;
#endif
#ifdef WC_HASH_CHECK_VARIANT
    ret = Sha3CheckState(sha3, p);
    if (ret != 0)
        return ret;
#endif

    blockSz = p * 8U;

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
    if (SHA3_BLOCK_VREGS(sha3_block)) {
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret != 0) {
#ifdef SHA3_MAY_SWITCH_TO_C
            sha3_block = BlockSha3;
            sha3_block_n = NULL;
            ret = 0;
#else
            return ret;
#endif
        }
    }
#endif

    if (sha3->i > 0) {
        byte *t;
        word32 l;
        if (blockSz < sha3->i) {
            ret = BAD_STATE_E;
            goto out;
        }
        l = (blockSz - sha3->i);
        if (l > len) {
            l = len;
        }

        t = &sha3->t[sha3->i];
        for (i = 0; i < l; i++) {
            t[i] = data[i];
    #ifdef WC_SHA3_FAULT_HARDEN
            check++;
    #endif
        }
    #ifdef WC_SHA3_FAULT_HARDEN
        if (check != l) {
            ret = BAD_COND_E;
            goto out;
        }
        total_check += l;
    #endif
        data += i;
        len -= i;
        sha3->i += i;

        if (sha3->i == blockSz) {
    #ifdef SHA3_OBJ_IL
            Sha3IlXorLanes(sha3, sha3->t, p);
    #elif !defined(BIG_ENDIAN_ORDER) && !defined(WC_SHA3_FAULT_HARDEN) && \
        !defined(WOLFSSL_WIDE_BYTE)
            xorbuf(sha3->s, sha3->t, blockSz);
    #else
            for (i = 0; i < p; i++) {
                sha3->s[i] ^= Load64BitLittleEndian(sha3->t + 8 * i);
            #ifdef WC_SHA3_FAULT_HARDEN
                check++;
            #endif
            }
        #ifdef WC_SHA3_FAULT_HARDEN
            if (check != p + l) {
                ret = BAD_COND_E;
                goto out;
            }
            total_check += p;
        #endif
    #endif
        #ifdef SHA3_FUNC_PTR
            (*sha3_block)(sha3->s);
        #elif defined(SHA3_OBJ_IL)
            sha3_il_block_arm32((word32*)sha3->s);
        #else
            SHA3_BLOCK_OBJ(sha3);
        #endif
            sha3->i = 0;
        }
    }
    blocks = len / blockSz;
    #ifdef SHA3_FUNC_PTR
    if ((sha3_block_n != NULL) && (blocks > 0)) {
        (*sha3_block_n)(sha3->s, data, blocks, blockSz);
        len -= blocks * blockSz;
        data += blocks * blockSz;
        blocks = 0;
    }
    #endif
#ifdef WC_SHA3_FAULT_HARDEN
    total_check += blocks * p;
#endif
    for (; blocks > 0; blocks--) {
#ifdef SHA3_OBJ_IL
        Sha3IlXorLanes(sha3, data, p);
#elif !defined(BIG_ENDIAN_ORDER) && !defined(WC_SHA3_FAULT_HARDEN) && \
    !defined(WOLFSSL_WIDE_BYTE)
        xorbuf(sha3->s, data, blockSz);
#else
        for (i = 0; i < p; i++) {
            sha3->s[i] ^= Load64Unaligned(data + 8 * i);
        #ifdef WC_SHA3_FAULT_HARDEN
            check++;
        #endif
        }
    #ifdef WC_SHA3_FAULT_HARDEN
        if (check != total_check - ((blocks - 1) * p)) {
            ret = BAD_COND_E;
            goto out;
        }
    #endif
#endif
    #ifdef SHA3_FUNC_PTR
        (*sha3_block)(sha3->s);
    #elif defined(SHA3_OBJ_IL)
        sha3_il_block_arm32((word32*)sha3->s);
    #else
        SHA3_BLOCK_OBJ(sha3);
    #endif
        len -= blockSz;
        data += blockSz;
    }
#ifdef WC_SHA3_FAULT_HARDEN
    if (check != total_check) {
        ret = BAD_COND_E;
        goto out;
    }
#endif

out:

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
    if (SHA3_BLOCK_VREGS(sha3_block)) {
        RESTORE_VECTOR_REGISTERS();
    }
#endif

    if (ret == 0) {
        if (len > 0) {
            XMEMCPY(sha3->t, data, len);
        }
        sha3->i += len;
    }

    return ret;
}

/* Calculate the SHA-3 hash based on all the message data seen.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result.
 * p     Number of 64-bit numbers in a block of data to process.
 * len   Number of bytes in output.
 * returns 0 on success.
 */
#ifdef WOLFSSL_WIDE_BYTE
/* Squeeze len output bytes from the Keccak state, extracting each octet from
 * the 64-bit lanes (little-endian within a lane).  Used where a C 'byte' is
 * wider than 8 bits (CHAR_BIT != 8) so the state cannot be copied as an octet
 * stream. */
static void Sha3SqueezeBytes(byte* out, const word64* s, word32 len)
{
    word32 k;
    for (k = 0; k < len; k++) {
        out[k] = (byte)((s[k >> 3] >> (8 * (k & 7))) & 0xFF);
    }
}
#endif

static int Sha3Final(wc_Sha3* sha3, byte padChar, byte* hash, word32 p, word32 l)
{
    word32 rate = p * 8U;
    word32 j;
#if defined(BIG_ENDIAN_ORDER) || defined(WC_SHA3_FAULT_HARDEN) || \
    defined(WOLFSSL_WIDE_BYTE)
    word32 i;
#endif
#ifdef WC_SHA3_FAULT_HARDEN
    word32 check = 0;
#endif
#if defined(WC_C_DYNAMIC_FALLBACK) && defined(USE_INTEL_SPEEDUP)
    void (*sha3_block)(word64 *s) = SHA3_BLOCK;
#endif

    if ((p < WC_SHA3_512_COUNT) || (p > WC_SHA3_128_COUNT))
        return BAD_STATE_E;
    if (sha3->i >= rate)
        return BAD_STATE_E;
#ifdef WC_HASH_CHECK_VARIANT
    if ((Sha3CheckState(sha3, p) != 0) || (Sha3CheckDomain(sha3, padChar) != 0))
        return BAD_STATE_E;
#endif

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
    if (SHA3_BLOCK_VREGS(sha3_block)) {
        int ret = SAVE_VECTOR_REGISTERS2();
        if (ret != 0) {
#ifdef SHA3_MAY_SWITCH_TO_C
            sha3_block = BlockSha3;
#else
            return ret;
#endif
        }
    }
#endif

#ifdef SHA3_OBJ_IL
    /* SHA3-256 emits the FIPS 202 0x06 pad; the non-approved legacy
     * Keccak-256 0x01 pad is excluded from a certifiable build (FIPS 202 6.1). */
#if defined(WOLFSSL_HASH_FLAGS) && !defined(WOLFSSL_NO_KECCAK256)
    if ((p == WC_SHA3_256_COUNT) && (sha3->flags & WC_HASH_SHA3_KECCAK256)) {
        padChar = 0x01;
    }
#endif
    /* The held data and the start of the padding, out to the end of their
     * lane: only those lanes need converting. */
    {
        word32 lanes = sha3->i / 8 + 1;

        sha3->t[sha3->i] = padChar;
        XMEMSET(sha3->t + sha3->i + 1, 0, lanes * 8 - sha3->i - 1);
        Sha3IlXorLanes(sha3, sha3->t, lanes);
        /* The padding's final 1: bit 63 of the block's last lane, an odd
         * bit - the top bit of that lane's odd word. */
        ((word32*)sha3->s)[2 * (p - 1) + 1] ^= (word32)0x80000000;
    }
#elif !defined(BIG_ENDIAN_ORDER) && !defined(WC_SHA3_FAULT_HARDEN) && \
    !defined(WOLFSSL_WIDE_BYTE)
    xorbuf(sha3->s, sha3->t, sha3->i);
    /* SHA3-256 emits the FIPS 202 0x06 pad; the non-approved legacy
     * Keccak-256 0x01 pad is excluded from a certifiable build (FIPS 202 6.1). */
#if defined(WOLFSSL_HASH_FLAGS) && !defined(WOLFSSL_NO_KECCAK256)
    if ((p == WC_SHA3_256_COUNT) && (sha3->flags & WC_HASH_SHA3_KECCAK256)) {
        padChar = 0x01;
    }
#endif
    ((byte*)sha3->s)[sha3->i ] ^= padChar;
    ((byte*)sha3->s)[rate - 1] ^= 0x80;
#else
    sha3->t[rate - 1]  = 0x00;
    /* SHA3-256 emits the FIPS 202 0x06 pad; the non-approved legacy
     * Keccak-256 0x01 pad is excluded from a certifiable build (FIPS 202 6.1). */
#if defined(WOLFSSL_HASH_FLAGS) && !defined(WOLFSSL_NO_KECCAK256)
    if ((p == WC_SHA3_256_COUNT) && (sha3->flags & WC_HASH_SHA3_KECCAK256)) {
        padChar = 0x01;
    }
#endif
    sha3->t[sha3->i ]  = padChar;
    sha3->t[rate - 1] |= 0x80;
    if (rate - 1 > sha3->i + 1) {
        XMEMSET(sha3->t + sha3->i + 1, 0, rate - 1U - (sha3->i + 1U));
    }
    for (i = 0; i < p; i++) {
        sha3->s[i] ^= Load64BitLittleEndian(sha3->t + 8 * i);
    #ifdef WC_SHA3_FAULT_HARDEN
        check++;
    #endif
    }
#ifdef WC_SHA3_FAULT_HARDEN
    if (check != p) {
#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
        if (SHA3_BLOCK_VREGS(sha3_block)) {
            RESTORE_VECTOR_REGISTERS();
        }
#endif
        return BAD_COND_E;
    }
#endif
#endif

    for (j = 0; l - j >= rate; j += rate) {
    #ifdef SHA3_FUNC_PTR
        (*sha3_block)(sha3->s);
    #elif defined(SHA3_OBJ_IL)
        sha3_il_block_arm32((word32*)sha3->s);
    #else
        SHA3_BLOCK_OBJ(sha3);
    #endif
    #if defined(SHA3_OBJ_IL)
        Sha3IlOut(sha3, hash + j, rate);
    #elif defined(BIG_ENDIAN_ORDER)
        ByteReverseWords64((word64*)(hash + j), sha3->s, rate);
    #elif defined(WOLFSSL_WIDE_BYTE)
        Sha3SqueezeBytes(hash + j, sha3->s, rate);
    #else
        XMEMCPY(hash + j, sha3->s, rate);
    #endif
    }
    if (j != l) {
    #ifdef SHA3_FUNC_PTR
        (*sha3_block)(sha3->s);
    #elif defined(SHA3_OBJ_IL)
        sha3_il_block_arm32((word32*)sha3->s);
    #else
        SHA3_BLOCK_OBJ(sha3);
    #endif
    #if defined(SHA3_OBJ_IL)
        Sha3IlOut(sha3, hash + j, l - j);
    #elif defined(BIG_ENDIAN_ORDER)
        ByteReverseWords64(sha3->s, sha3->s, rate);
        XMEMCPY(hash + j, sha3->s, l - j);
    #elif defined(WOLFSSL_WIDE_BYTE)
        Sha3SqueezeBytes(hash + j, sha3->s, l - j);
    #else
        XMEMCPY(hash + j, sha3->s, l - j);
    #endif
    }
#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
    if (SHA3_BLOCK_VREGS(sha3_block)) {
        RESTORE_VECTOR_REGISTERS();
    }
#endif
#ifdef WC_SHA3_HAVE_N
    /* KMAC and cSHAKE finalize here without resetting the state. */
    ForceZero(sha3->n, sizeof(sha3->n));
#endif

    return 0;
}
#endif /* WC_SHA3_SW_KECCAK */
#if defined(STM32_HASH_SHA3)

/* Supports CubeMX HAL or Standard Peripheral Library */

static int wc_InitSha3(wc_Sha3* sha3, void* heap, int devId)
{
    if (sha3 == NULL)
        return BAD_FUNC_ARG;

    (void)devId;
    (void)heap;

    XMEMSET(sha3, 0, sizeof(wc_Sha3));
    wc_Stm32_Hash_Init(&sha3->stmCtx);
    return 0;
}

static int Stm32GetAlgo(word32 p)
{
    switch(p) {
        case WC_SHA3_224_COUNT:
            return HASH_ALGOSELECTION_SHA3_224;
        case WC_SHA3_256_COUNT:
            return HASH_ALGOSELECTION_SHA3_256;
        case WC_SHA3_384_COUNT:
            return HASH_ALGOSELECTION_SHA3_384;
        case WC_SHA3_512_COUNT:
            return HASH_ALGOSELECTION_SHA3_512;
    }
    /* Should never get here */
    return WC_SHA3_224_COUNT;
}

static int wc_Sha3Update(wc_Sha3* sha3, const byte* data, word32 len, word32 p)
{
    int ret = 0;

    if (sha3 == NULL) {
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
        ret = wc_Stm32_Hash_Update(&sha3->stmCtx, Stm32GetAlgo(p), data, len,
            p * 8);
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

static int wc_Sha3Final(wc_Sha3* sha3, byte* hash, word32 p, word32 len)
{
    int ret = 0;

    if (sha3 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        ret = wc_Stm32_Hash_Final(&sha3->stmCtx, Stm32GetAlgo(p), hash, len);
        wolfSSL_CryptHwMutexUnLock();
    }

    (void)wc_InitSha3(sha3, NULL, 0); /* reset state */

    return ret;
}
#elif defined(PSOC6_HASH_SHA3)

static int wc_InitSha3(wc_Sha3* sha3, void* heap, int devId)
{
    int ret;
    if (sha3 == NULL) {
        return BAD_FUNC_ARG;
    }
    (void)devId;
    (void)heap;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize hash state for SHA-3 operation */
        ret = wc_Psoc6_Sha3_Init(sha3);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

static int wc_Sha3Update(wc_Sha3* sha3, const byte* data, word32 len, word32 p)
{
    int ret;

    if (sha3 == NULL || (data == NULL && len > 0)) {
        return BAD_FUNC_ARG;
    }

    if (data == NULL) {
        /* len is 0 here: valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform SHA3 on the input data and update the hash state */
        ret = wc_Psoc6_Sha3_Update(sha3, data, len, p);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

static int wc_Sha3Final(wc_Sha3* sha3, byte* hash, word32 p, word32 len)
{
    int ret;

    if (sha3 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Finalize SHA3 operations and produce digest */
        ret = wc_Psoc6_Sha3_Final(sha3, 0x06, hash, p, len);
        if (ret == 0) {
            /* Initialize hash state for SHA-3 operation */
            ret = wc_Psoc6_Sha3_Init(sha3);
        }
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

#else

/* Initialize the state for a SHA-3 hash operation.
 *
 * sha3   wc_Sha3 object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
static int wc_InitSha3(wc_Sha3* sha3, void* heap, int devId)
{
    int ret = 0;

    if (sha3 == NULL)
        return BAD_FUNC_ARG;

    sha3->heap = heap;
    ret = InitSha3(sha3);
    if (ret != 0)
        return ret;

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA3)
    ret = wolfAsync_DevCtxInit(&sha3->asyncDev,
                        WOLFSSL_ASYNC_MARKER_SHA3, sha3->heap, devId);
#endif
#if defined(WOLF_CRYPTO_CB)
    sha3->devId = devId;
    sha3->devCtx = NULL;
    /* Set to none to determine the hash type later */
    /* in the update/final functions based on the p value */
    sha3->hashType = WC_HASH_TYPE_NONE;
#endif
    (void)devId;

    return ret;
}

#if !(defined(WOLFSSL_NOSHA3_224) && defined(WOLFSSL_NOSHA3_256) && \
      defined(WOLFSSL_NOSHA3_384) && defined(WOLFSSL_NOSHA3_512))
#ifdef WOLF_CRYPTO_CB
/* Hash type of a SHA-3 call, from its block count. */
static int wc_Sha3HashType(word32 p)
{
    switch (p) {
        case WC_SHA3_224_COUNT:
            return WC_HASH_TYPE_SHA3_224;
        case WC_SHA3_256_COUNT:
            return WC_HASH_TYPE_SHA3_256;
        case WC_SHA3_384_COUNT:
            return WC_HASH_TYPE_SHA3_384;
        case WC_SHA3_512_COUNT:
            return WC_HASH_TYPE_SHA3_512;
        default:
            return WC_HASH_TYPE_NONE;
    }
}
#endif

/* Update the SHA-3 hash state with message data.
 *
 * sha3  wc_Sha3 object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * p     Number of 64-bit numbers in a block of data to process.
 * returns 0 on success.
 */
static int wc_Sha3Update(wc_Sha3* sha3, const byte* data, word32 len, word32 p)
{
    int ret;

    if (sha3 == NULL) {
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
    if (sha3->devId != INVALID_DEVID)
    #endif
    {
        int hashType = wc_Sha3HashType(p);

        if (hashType == WC_HASH_TYPE_NONE)
            return BAD_FUNC_ARG;
        /* Derive from the block count every call: a Final the callback
         * handles skips InitSha3, so a cached hashType outlives its op. */
        sha3->hashType = hashType;
        ret = wc_CryptoCb_Sha3Hash(sha3, sha3->hashType, data, len, NULL);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA3)
    if (sha3->asyncDev.marker == WOLFSSL_ASYNC_MARKER_SHA3) {
    #if defined(HAVE_INTEL_QA) && defined(QAT_V2)
        /* QAT only supports SHA3_256 */
        if (p == WC_SHA3_256_COUNT) {
            ret = IntelQaSymSha3(&sha3->asyncDev, NULL, data, len);
            if (ret != WC_NO_ERR_TRACE(NOT_COMPILED_IN))
                return ret;
            /* fall-through when unavailable */
        }
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckDomain(sha3, 0x06) != 0)
        return BAD_STATE_E;
#endif
    ret = Sha3Update(sha3, data, len, p);

    return ret;
}

/* Calculate the SHA-3 hash based on all the message data seen.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result.
 * p     Number of 64-bit numbers in a block of data to process.
 * len   Number of bytes in output.
 * returns 0 on success.
 */
static int wc_Sha3Final(wc_Sha3* sha3, byte* hash, word32 p, word32 len)
{
    int ret;

    if (sha3 == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha3->devId != INVALID_DEVID)
    #endif
    {
        int hashType = wc_Sha3HashType(p);

        if (hashType == WC_HASH_TYPE_NONE)
            return BAD_FUNC_ARG;
        /* Derive from the block count every call: a Final the callback
         * handles skips InitSha3, so a cached hashType outlives its op. */
        sha3->hashType = hashType;
        ret = wc_CryptoCb_Sha3Hash(sha3, sha3->hashType, NULL, 0, hash);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA3)
    if (sha3->asyncDev.marker == WOLFSSL_ASYNC_MARKER_SHA3) {
    #if defined(HAVE_INTEL_QA) && defined(QAT_V2)
        /* QAT only supports SHA3_256 */
        /* QAT SHA-3 only supported on v2 (8970 or later cards) */
        if (len == WC_SHA3_256_DIGEST_SIZE) {
            ret = IntelQaSymSha3(&sha3->asyncDev, hash, NULL, len);
            if (ret != WC_NO_ERR_TRACE(NOT_COMPILED_IN))
                return ret;
            /* fall-through when unavailable */
        }
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

    ret = Sha3Final(sha3, 0x06, hash, p, (word32)len);
    if (ret != 0)
        return ret;

    return InitSha3(sha3);  /* reset state */
}
#endif
#endif

/* Dispose of any dynamically allocated data from the SHA3-384 operation.
 * (Required for async ops.)
 *
 * sha3  wc_Sha3 object holding state.
 * returns 0 on success.
 */
/* Wipe the SSP-bearing state but keep the object usable: SLH-DSA reuses it
 * after Free and the block function pointers live in it under
 * WC_C_DYNAMIC_FALLBACK. */
static void wc_Sha3Wipe(wc_Sha3* sha3)
{
#ifdef PSOC6_HASH_SHA3
    ForceZero(sha3, sizeof(*sha3));
#else
    ForceZero(sha3->s, sizeof(sha3->s));
    ForceZero(sha3->t, sizeof(sha3->t));
#ifdef WC_SHA3_HAVE_N
    ForceZero(sha3->n, sizeof(sha3->n));
#endif
#ifdef STM32_HASH_SHA3
    ForceZero(&sha3->stmCtx, sizeof(sha3->stmCtx));
#endif
    sha3->i = 0;
#ifdef WC_HASH_CHECK_VARIANT
    sha3->count = 0;
    sha3->absorbed = 0;
    sha3->pad = 0;
#endif
#endif
}

/* Not inlined: it is called from many places and is not performance critical,
 * so inlining it and the wipe only increases code size. */
static WC_NO_INLINE void wc_Sha3Free(wc_Sha3* sha3)
{
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    int ret = 0;
#endif

    if (sha3 == NULL)
        return;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha3->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Free(sha3->devId, WC_ALGO_TYPE_HASH,
                         sha3->hashType, 0, (void*)sha3);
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

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA3)
    if (sha3 == NULL)
        return;

    wolfAsync_DevCtxFree(&sha3->asyncDev, WOLFSSL_ASYNC_MARKER_SHA3);
#endif /* WOLFSSL_ASYNC_CRYPT */

#if defined(PSOC6_HASH_SHA3)
    wc_Psoc6_Sha_Free();
#endif

    /* s and t hold absorbed keys and seeds for Ed448, ML-KEM, ML-DSA,
     * SLH-DSA, LMS, XMSS and HMAC-SHA3 (ISO/IEC 19790:2012 7.9.7). */
    wc_Sha3Wipe(sha3);
}

/* Reset a SHA-3/SHAKE context to its freshly initialized state, reusing its
 * existing heap hint and device association.  Like the Final functions,
 * Reset does not destroy sensitive internal state; use the matching Free
 * function for teardown at end of life.
 */
static int wc_Sha3Reset(wc_Sha3* sha3)
{
    if (sha3 == NULL)
        return BAD_FUNC_ARG;

#if !defined(WOLFSSL_HASH_KEEP) && !defined(STM32_HASH_SHA3) && \
    !defined(PSOC6_HASH_SHA3)
#ifdef WOLF_CRYPTO_CB
    /* A device may hang state off devCtx that InitSha3() cannot restart.
     * Free and re-init so the callback gets its teardown and setup. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (sha3->devId != INVALID_DEVID)
    #endif
    {
        void* heap = sha3->heap;
        int devId = sha3->devId;
        wc_Sha3Free(sha3);
        return wc_InitSha3(sha3, heap, devId);
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA3) && \
    defined(HAVE_INTEL_QA) && defined(QAT_V2)
    /* QAT caches updates in asyncDev, which InitSha3() cannot discard. */
    {
        int ret = IntelQaSymHashReset(&sha3->asyncDev);
        if (ret != 0)
            return ret;
    }
#endif
    /* InitSha3() reinitializes the sponge and block-dispatch state in place,
     * touching neither the heap hint nor the device association. */
    return InitSha3(sha3);
#else
    {
#if defined(PSOC6_HASH_SHA3)
        /* The PSOC6 wc_Sha3 carries no heap hint or devId, and its
         * wc_InitSha3() ignores both. */
        void *heap = NULL;
        int devId = INVALID_DEVID;
#else
        void *heap = sha3->heap;
#ifdef WOLF_CRYPTO_CB
        int devId = sha3->devId;
#else
        int devId = INVALID_DEVID;
#endif
#endif /* PSOC6_HASH_SHA3 */
        wc_Sha3Free(sha3);
        return wc_InitSha3(sha3, heap, devId);
    }
#endif /* !ASYNC && !HASH_KEEP && !STM32 && !PSOC6 */
}

/* Copy the state of the SHA3 operation.
 *
 * src  wc_Sha3 object holding state top copy.
 * dst  wc_Sha3 object to copy into.
 * returns 0 on success.
 */
static int wc_Sha3Copy(wc_Sha3* src, wc_Sha3* dst)
{
    int ret = 0;

    if (src == NULL || dst == NULL || src == dst)
        return BAD_FUNC_ARG;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_COPY)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (src->devId != INVALID_DEVID)
    #endif
    {
        /* Cast the source and destination to be void to keep the abstraction */
        ret = wc_CryptoCb_Copy(src->devId, WC_ALGO_TYPE_HASH,
                               src->hashType, (void*)src, (void*)dst);
    #ifdef WOLF_CRYPTO_CB_SHAKE_XOF
        if (ret == 0)
            dst->devStream = src->devStream;
    #endif
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
    ret = 0; /* Reset ret to 0 to avoid returning the callback error code */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_COPY */

    /* Free dst resources before copy to prevent memory leaks (e.g.,
     * hardware contexts). XMEMCPY overwrites dst. */
    wc_Sha3Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha3));

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_SHA3)
    ret = wolfAsync_DevCopy(&src->asyncDev, &dst->asyncDev);
#endif

#if defined(PSOC6_HASH_SHA3)
    /* Re-initialize internal pointers in hash_state that point inside sha_buffers */
    dst->hash_state.hash = (uint8_t*)((cy_stc_crypto_v2_sha3_buffers_t *)&dst->sha_buffers)->hash;
#endif

#ifdef WOLFSSL_HASH_FLAGS
     dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif

    return ret;
}

#if !(defined(WOLFSSL_NOSHA3_224) && defined(WOLFSSL_NOSHA3_256) && \
      defined(WOLFSSL_NOSHA3_384) && defined(WOLFSSL_NOSHA3_512))
/* Write the len-byte SHA-3 hash, block count p, of the data so far to hash;
 * more data may follow. Returns 0 on success. */
static int wc_Sha3GetHash(wc_Sha3* sha3, byte* hash, word32 p, word32 len)
{
    int ret;
    WC_DECLARE_VAR(tmpSha3, wc_Sha3, 1, sha3 ? sha3->heap : NULL);

    if (sha3 == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    WC_ALLOC_VAR_EX(tmpSha3, wc_Sha3, 1, sha3->heap, DYNAMIC_TYPE_TMP_BUFFER,
                    return MEMORY_E);

    XMEMSET(tmpSha3, 0, sizeof(*tmpSha3));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_Sha3GetHash tmpSha3", tmpSha3, sizeof(*tmpSha3));
#endif
    ret = wc_Sha3Copy(sha3, tmpSha3);
    if (ret == 0) {
        ret = wc_Sha3Final(tmpSha3, hash, p, len);
    }

    ForceZero(tmpSha3, sizeof(*tmpSha3));
#if defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_SMALL_STACK)
    wc_MemZero_Check(tmpSha3, sizeof(*tmpSha3));
#endif

    WC_FREE_VAR_EX(tmpSha3, sha3->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif

#ifndef WOLFSSL_NOSHA3_224
/* Initialize the state for a SHA3-224 hash operation.
 *
 * sha3   wc_Sha3 object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
int wc_InitSha3_224(wc_Sha3* sha3, void* heap, int devId)
{
    return wc_InitSha3(sha3, heap, devId);
}

/* Update the SHA3-224 hash state with message data.
 *
 * sha3  wc_Sha3 object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * returns 0 on success.
 */
int wc_Sha3_224_Update(wc_Sha3* sha3, const byte* data, word32 len)
{
    return wc_Sha3Update(sha3, data, len, WC_SHA3_224_COUNT);
}

/* Calculate the SHA3-224 hash based on all the message data seen.
 * The state is initialized ready for a new message to hash.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 28 bytes.
 * returns 0 on success.
 */
int wc_Sha3_224_Final(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3Final(sha3, hash, WC_SHA3_224_COUNT, WC_SHA3_224_DIGEST_SIZE);
}

/* Dispose of any dynamically allocated data from the SHA3-224 operation.
 * (Required for async ops.)
 *
 * sha3  wc_Sha3 object holding state.
 * returns 0 on success.
 */
void wc_Sha3_224_Free(wc_Sha3* sha3)
{
    wc_Sha3Free(sha3);
}

int wc_Sha3_224_Reset(wc_Sha3* sha3) {
    return wc_Sha3Reset(sha3);
}

/* Calculate the SHA3-224 hash based on all the message data so far.
 * More message data can be added, after this operation, using the current
 * state.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 28 bytes.
 * returns 0 on success.
 */
int wc_Sha3_224_GetHash(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3GetHash(sha3, hash, WC_SHA3_224_COUNT, WC_SHA3_224_DIGEST_SIZE);
}

/* Copy the state of the SHA3-224 operation.
 *
 * src  wc_Sha3 object holding state top copy.
 * dst  wc_Sha3 object to copy into.
 * returns 0 on success.
 */
int wc_Sha3_224_Copy(wc_Sha3* src, wc_Sha3* dst)
{
    return wc_Sha3Copy(src, dst);
}
#endif

#ifndef WOLFSSL_NOSHA3_256
/* Initialize the state for a SHA3-256 hash operation.
 *
 * sha3   wc_Sha3 object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
int wc_InitSha3_256(wc_Sha3* sha3, void* heap, int devId)
{
    return wc_InitSha3(sha3, heap, devId);
}

/* Update the SHA3-256 hash state with message data.
 *
 * sha3  wc_Sha3 object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * returns 0 on success.
 */
int wc_Sha3_256_Update(wc_Sha3* sha3, const byte* data, word32 len)
{
    return wc_Sha3Update(sha3, data, len, WC_SHA3_256_COUNT);
}

/* Calculate the SHA3-256 hash based on all the message data seen.
 * The state is initialized ready for a new message to hash.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 32 bytes.
 * returns 0 on success.
 */
int wc_Sha3_256_Final(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3Final(sha3, hash, WC_SHA3_256_COUNT, WC_SHA3_256_DIGEST_SIZE);
}

/* Dispose of any dynamically allocated data from the SHA3-256 operation.
 * (Required for async ops.)
 *
 * sha3  wc_Sha3 object holding state.
 * returns 0 on success.
 */
void wc_Sha3_256_Free(wc_Sha3* sha3)
{
    wc_Sha3Free(sha3);
}

int wc_Sha3_256_Reset(wc_Sha3* sha3) {
    return wc_Sha3Reset(sha3);
}

/* Calculate the SHA3-256 hash based on all the message data so far.
 * More message data can be added, after this operation, using the current
 * state.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 32 bytes.
 * returns 0 on success.
 */
int wc_Sha3_256_GetHash(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3GetHash(sha3, hash, WC_SHA3_256_COUNT, WC_SHA3_256_DIGEST_SIZE);
}

/* Copy the state of the SHA3-256 operation.
 *
 * src  wc_Sha3 object holding state top copy.
 * dst  wc_Sha3 object to copy into.
 * returns 0 on success.
 */
int wc_Sha3_256_Copy(wc_Sha3* src, wc_Sha3* dst)
{
    return wc_Sha3Copy(src, dst);
}
#endif

#ifndef WOLFSSL_NOSHA3_384
/* Initialize the state for a SHA3-384 hash operation.
 *
 * sha3   wc_Sha3 object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
int wc_InitSha3_384(wc_Sha3* sha3, void* heap, int devId)
{
    return wc_InitSha3(sha3, heap, devId);
}

/* Update the SHA3-384 hash state with message data.
 *
 * sha3  wc_Sha3 object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * returns 0 on success.
 */
int wc_Sha3_384_Update(wc_Sha3* sha3, const byte* data, word32 len)
{
    return wc_Sha3Update(sha3, data, len, WC_SHA3_384_COUNT);
}

/* Calculate the SHA3-384 hash based on all the message data seen.
 * The state is initialized ready for a new message to hash.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 48 bytes.
 * returns 0 on success.
 */
int wc_Sha3_384_Final(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3Final(sha3, hash, WC_SHA3_384_COUNT, WC_SHA3_384_DIGEST_SIZE);
}

/* Dispose of any dynamically allocated data from the SHA3-384 operation.
 * (Required for async ops.)
 *
 * sha3  wc_Sha3 object holding state.
 * returns 0 on success.
 */
void wc_Sha3_384_Free(wc_Sha3* sha3)
{
    wc_Sha3Free(sha3);
}

int wc_Sha3_384_Reset(wc_Sha3* sha3) {
    return wc_Sha3Reset(sha3);
}

/* Calculate the SHA3-384 hash based on all the message data so far.
 * More message data can be added, after this operation, using the current
 * state.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 48 bytes.
 * returns 0 on success.
 */
int wc_Sha3_384_GetHash(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3GetHash(sha3, hash, WC_SHA3_384_COUNT, WC_SHA3_384_DIGEST_SIZE);
}

/* Copy the state of the SHA3-384 operation.
 *
 * src  wc_Sha3 object holding state top copy.
 * dst  wc_Sha3 object to copy into.
 * returns 0 on success.
 */
int wc_Sha3_384_Copy(wc_Sha3* src, wc_Sha3* dst)
{
    return wc_Sha3Copy(src, dst);
}
#endif

#ifndef WOLFSSL_NOSHA3_512
/* Initialize the state for a SHA3-512 hash operation.
 *
 * sha3   wc_Sha3 object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
int wc_InitSha3_512(wc_Sha3* sha3, void* heap, int devId)
{
    return wc_InitSha3(sha3, heap, devId);
}

/* Update the SHA3-512 hash state with message data.
 *
 * sha3  wc_Sha3 object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * returns 0 on success.
 */
int wc_Sha3_512_Update(wc_Sha3* sha3, const byte* data, word32 len)
{
    return wc_Sha3Update(sha3, data, len, WC_SHA3_512_COUNT);
}

/* Calculate the SHA3-512 hash based on all the message data seen.
 * The state is initialized ready for a new message to hash.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 64 bytes.
 * returns 0 on success.
 */
int wc_Sha3_512_Final(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3Final(sha3, hash, WC_SHA3_512_COUNT, WC_SHA3_512_DIGEST_SIZE);
}

/* Dispose of any dynamically allocated data from the SHA3-512 operation.
 * (Required for async ops.)
 *
 * sha3  wc_Sha3 object holding state.
 * returns 0 on success.
 */
void wc_Sha3_512_Free(wc_Sha3* sha3)
{
    wc_Sha3Free(sha3);
}

int wc_Sha3_512_Reset(wc_Sha3* sha3) {
    return wc_Sha3Reset(sha3);
}

/* Calculate the SHA3-512 hash based on all the message data so far.
 * More message data can be added, after this operation, using the current
 * state.
 *
 * sha3  wc_Sha3 object holding state.
 * hash  Buffer to hold the hash result. Must be at least 64 bytes.
 * returns 0 on success.
 */
int wc_Sha3_512_GetHash(wc_Sha3* sha3, byte* hash)
{
    return wc_Sha3GetHash(sha3, hash, WC_SHA3_512_COUNT, WC_SHA3_512_DIGEST_SIZE);
}

/* Copy the state of the SHA3-512 operation.
 *
 * src  wc_Sha3 object holding state top copy.
 * dst  wc_Sha3 object to copy into.
 * returns 0 on success.
 */
int wc_Sha3_512_Copy(wc_Sha3* src, wc_Sha3* dst)
{
    return wc_Sha3Copy(src, dst);
}
#endif

#ifdef WOLFSSL_HASH_FLAGS
int wc_Sha3_SetFlags(wc_Sha3* sha3, word32 flags)
{
#ifdef WOLFSSL_NO_KECCAK256
    /* Keccak-256 is a different hash from SHA3-256, so refuse the request
     * instead of accepting it and hashing with the other one (FIPS 202 6.1).
     * Checked first, so the answer does not depend on having a context. */
    if ((flags & WC_HASH_SHA3_KECCAK256) != 0) {
        return FIPS_NOT_ALLOWED_E;
    }
#endif
    if (sha3) {
        sha3->flags = flags;
    }
    return 0;
}
int wc_Sha3_GetFlags(wc_Sha3* sha3, word32* flags)
{
    if (sha3 && flags) {
        *flags = sha3->flags;
    }
    return 0;
}
#endif

#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3) && \
    (defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256))
#ifndef WOLF_CRYPTO_CB_SHAKE_XOF
#define Sha3ShakeCb     wc_CryptoCb_Shake
#else
/* devStream: who has the SHAKE stream, and a dispatch in progress. */
#define SHAKE_STREAM_DEV    0x01
#define SHAKE_STREAM_SW     0x02
#define SHAKE_STREAM_BUSY   0x04

/* Dispatch a SHAKE operation to the device. A stream belongs to whichever of
 * the device and software took its first operation: neither has the state to
 * continue the other's, so a later decline from the device is an error and a
 * stream software started is not offered to the device again. */
static int Sha3ShakeCb(wc_Shake* shake, int type, const byte* in, word32 inSz,
    byte* out, word32 outSz, int shakeOp)
{
    int ret;
    int final = (out != NULL) && (shakeOp != WC_SHAKE_OP_SQUEEZE);
    int change = (inSz > 0) || (shakeOp != WC_SHAKE_OP_NONE);

    if ((shake->devStream & SHAKE_STREAM_BUSY) != 0) {
        /* The callback is running the software code on this object. */
        return wc_CryptoCb_Shake(shake, type, in, inSz, out, outSz, shakeOp);
    }
    if ((shake->devStream & SHAKE_STREAM_SW) != 0) {
        /* Cleared by the software final's reset, not before it has run. */
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    shake->devStream |= SHAKE_STREAM_BUSY;
    ret = wc_CryptoCb_Shake(shake, type, in, inSz, out, outSz, shakeOp);
    shake->devStream &= (byte)~SHAKE_STREAM_BUSY;

    if (ret == 0) {
        if (final)
            shake->devStream = 0;
        else if (change)
            shake->devStream = SHAKE_STREAM_DEV;
    }
    else if (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        if ((shake->devStream & SHAKE_STREAM_DEV) != 0)
            ret = BAD_STATE_E;
        else if (change && !final)
            shake->devStream = SHAKE_STREAM_SW;
    }

    return ret;
}

/* Squeeze blocks of rate bytes from the device, in parts when the byte count
 * does not fit in outSz. */
static int Sha3ShakeCbSqueeze(wc_Shake* shake, int type, byte* out,
    word32 blockCnt, word32 rate)
{
    int ret;
    word32 cnt;

    do {
        cnt = min(blockCnt, WOLFSSL_MAX_32BIT / rate);
        ret = Sha3ShakeCb(shake, type, NULL, 0, out, cnt * rate,
            WC_SHAKE_OP_SQUEEZE);
        if ((ret == 0) && (cnt > 0)) {
            out += cnt * rate;
            blockCnt -= cnt;
        }
    } while ((ret == 0) && (blockCnt > 0));

    return ret;
}

/* Have the device discard its stream and restart the software state in place.
 * Returns CRYPTOCB_UNAVAILABLE when the software reset is still to be done. */
static int Sha3ShakeCbReset(wc_Shake* shake, int type)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Shake(shake, type, NULL, 0, NULL, 0,
            WC_SHAKE_OP_RESET);
    #if !defined(WOLFSSL_HASH_KEEP) && !defined(STM32_HASH_SHA3)
        if (ret == 0) {
            ret = InitSha3(shake);
            if (ret == 0)
                shake->hashType = type;
        }
    #else
        /* The software reset also frees what these builds hold. */
        if (ret == 0)
            ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    #endif
    }

    return ret;
}
#endif /* WOLF_CRYPTO_CB_SHAKE_XOF */
#endif

#ifdef WOLFSSL_SHAKE128
/* Initialize the state for a Shake128 hash operation.
 *
 * shake  wc_Shake object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
int wc_InitShake128(wc_Shake* shake, void* heap, int devId)
{
    int ret = wc_InitSha3(shake, heap, devId);
/* The PSoC6 wc_Sha3 variant has no hashType member */
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
    /* SHAKE never hits the SHA3 auto-detect, so set the type here for the
     * Copy/Free callback dispatch. */
    if (ret == 0)
        shake->hashType = WC_HASH_TYPE_SHAKE128;
#endif
    return ret;
}

#if defined(PSOC6_HASH_SHA3)

int wc_Shake128_Update(wc_Shake* shake, const byte* data, word32 len)
{
    int ret;
    if (shake == NULL || (data == NULL && len > 0)) {
         return BAD_FUNC_ARG;
    }

    if (data == NULL) {
        /* len is 0 here: valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform SHA3 on the input data and update the hash state */
        ret = wc_Psoc6_Sha3_Update(shake, data, len, WC_SHA3_128_COUNT);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Shake128_Final(wc_Shake* shake, byte* hash, word32 hashLen)
{
    int ret;

    if (shake == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Finalize SHA3 operations and produce digest */
        ret = wc_Psoc6_Sha3_Final(shake, 0x1f, hash, WC_SHA3_128_COUNT, hashLen);
        if (ret == 0) {
            /* Initialize hash state for SHA-3 operation */
            ret = wc_Psoc6_Sha3_Init(shake);
        }
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;

}

int wc_Shake128_Absorb(wc_Shake* shake, const byte* data, word32 len)
{
    int ret;

    if ((shake == NULL) || (data == NULL && len != 0)) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform SHA3 on the input data and update the hash state */
        ret = wc_Psoc6_Sha3_Update(shake, data, len, WC_SHA3_128_COUNT);
        if (ret == 0) {
            /* Finalize SHA3 operations and produce digest */
            ret = wc_Psoc6_Sha3_Final(shake, 0x1f, NULL, WC_SHA3_128_COUNT, 0);
        }
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}


int wc_Shake128_SqueezeBlocks(wc_Shake* shake, byte* out, word32 blockCnt)
{
    int ret;
    if ((shake == NULL) || (out == NULL && blockCnt != 0)) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Squeeze output blocks from current hash state */
        ret = wc_Psoc6_Shake_SqueezeBlocks(shake, out, blockCnt);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}
#else
/* Update the SHAKE128 hash state with message data.
 *
 * shake  wc_Shake object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * returns 0 on success.
 */
int wc_Shake128_Update(wc_Shake* shake, const byte* data, word32 len)
{
    if (shake == NULL) {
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
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        int ret = Sha3ShakeCb(shake, WC_HASH_TYPE_SHAKE128, data, len,
            NULL, 0, WC_SHAKE_OP_NONE);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckDomain(shake, 0x1f) != 0)
        return BAD_STATE_E;
#endif
    return Sha3Update(shake, data, len, WC_SHA3_128_COUNT);
}

/* Calculate the SHAKE128 hash based on all the message data seen.
 * The state is initialized ready for a new message to hash.
 *
 * shake  wc_Shake object holding state.
 * hash  Buffer to hold the hash result. Must be at least hashLen bytes.
 * hashLen Size of hash in bytes.
 * returns 0 on success.
 */
int wc_Shake128_Final(wc_Shake* shake, byte* hash, word32 hashLen)
{
    int ret;

    if (shake == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        ret = Sha3ShakeCb(shake, WC_HASH_TYPE_SHAKE128, NULL, 0, hash,
            hashLen, WC_SHAKE_OP_NONE);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

    ret = Sha3Final(shake, 0x1f, hash, WC_SHA3_128_COUNT, hashLen);
    if (ret != 0)
        return ret;

    ret = InitSha3(shake);  /* reset state */
#ifdef WOLF_CRYPTO_CB
    /* Restore the type cleared by the reset for Copy/Free dispatch. */
    if (ret == 0)
        shake->hashType = WC_HASH_TYPE_SHAKE128;
#endif
    return ret;
}

/* Absorb the data for squeezing.
 *
 * Update and final with data but no output and no reset
 *
 * shake  wc_Shake object holding state.
 * data  Data to absorb.
 * len  Length of d to absorb in bytes.
 * returns 0 on success.
 */
int wc_Shake128_Absorb(wc_Shake* shake, const byte* data, word32 len)
{
    int ret;

    if ((shake == NULL) || (data == NULL && len != 0)) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SHAKE_XOF)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        int cbRet = Sha3ShakeCb(shake, WC_HASH_TYPE_SHAKE128,
            data, len, NULL, 0, WC_SHAKE_OP_ABSORB);
        if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return cbRet;
        /* fall-through when unavailable */
    }
#endif

#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckDomain(shake, 0x1f) != 0)
        return BAD_STATE_E;
#endif
    ret = Sha3Update(shake, data, len, WC_SHA3_128_COUNT);
    if (ret == 0) {
        byte hash[1];
        ret = Sha3Final(shake, 0x1f, hash, WC_SHA3_128_COUNT, 0);
    }
    /* A refused call leaves buffered input in place. */
    if (ret == 0) {
    #ifdef WC_HASH_CHECK_VARIANT
        shake->absorbed = 1;
    #endif
        /* No partial data. */
        shake->i = 0;
    }

    return ret;
}

#ifdef WC_C_DYNAMIC_FALLBACK
    #undef SHA3_BLOCK
    #undef SHA3_BLOCK_N
    #define SHA3_BLOCK (shake->sha3_block)
    #define SHA3_BLOCK_N (shake->sha3_block_n)
#endif

/* Squeeze the state to produce pseudo-random output.
 *
 * shake  wc_Shake object holding state.
 * out  Output buffer.
 * blockCnt  Number of blocks to write.
 * returns 0 on success.
 */
int wc_Shake128_SqueezeBlocks(wc_Shake* shake, byte* out, word32 blockCnt)
{
#if defined(WC_C_DYNAMIC_FALLBACK) && defined(USE_INTEL_SPEEDUP)
    void (*sha3_block)(word64 *s);
#endif

    if ((shake == NULL) || (out == NULL && blockCnt != 0)) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SHAKE_XOF)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        int cbRet = Sha3ShakeCbSqueeze(shake, WC_HASH_TYPE_SHAKE128, out,
            blockCnt, WC_SHA3_128_COUNT * 8U);
        if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return cbRet;
        /* fall-through when unavailable */
    }
#endif
#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckSqueeze(shake, WC_SHA3_128_COUNT) != 0) {
        return BAD_STATE_E;
    }
#endif

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
#if defined(USE_INTEL_SPEEDUP) && defined(WC_C_DYNAMIC_FALLBACK)
    sha3_block = SHA3_BLOCK;
#endif

    if (SHA3_BLOCK_VREGS(sha3_block)) {
        int ret = SAVE_VECTOR_REGISTERS2();
        if (ret != 0) {
#ifdef SHA3_MAY_SWITCH_TO_C
            sha3_block = BlockSha3;
#else
            return ret;
#endif
        }
    }
#endif

    for (; (blockCnt > 0); blockCnt--) {
    #ifdef SHA3_FUNC_PTR
        (*sha3_block)(shake->s);
    #elif defined(SHA3_OBJ_IL)
        sha3_il_block_arm32((word32*)shake->s);
    #else
        SHA3_BLOCK_OBJ(shake);
    #endif
    #if defined(SHA3_OBJ_IL)
        Sha3IlOut(shake, out, WC_SHA3_128_COUNT * 8);
    #elif defined(BIG_ENDIAN_ORDER)
        ByteReverseWords64((word64*)out, shake->s, WC_SHA3_128_COUNT * 8);
    #elif defined(WOLFSSL_WIDE_BYTE)
        Sha3SqueezeBytes(out, shake->s, WC_SHA3_128_COUNT * 8);
    #else
        XMEMCPY(out, shake->s, WC_SHA3_128_COUNT * 8);
    #endif
        out += WC_SHA3_128_COUNT * 8;
    }

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
    if (SHA3_BLOCK_VREGS(sha3_block))
        RESTORE_VECTOR_REGISTERS();
#endif

    return 0;
}
#endif


/* Dispose of any dynamically allocated data from the SHAKE128 operation.
 * (Required for async ops.)
 *
 * shake  wc_Shake object holding state.
 * returns 0 on success.
 */
void wc_Shake128_Free(wc_Shake* shake)
{
    wc_Sha3Free(shake);
}

int wc_Shake128_Reset(wc_Shake* shake) {
    int ret;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SHAKE_XOF) && \
    !defined(PSOC6_HASH_SHA3)
    if (shake != NULL) {
        ret = Sha3ShakeCbReset(shake, WC_HASH_TYPE_SHAKE128);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
    }
#endif
    ret = wc_Sha3Reset(shake);
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
    /* SHAKE never hits the SHA3 auto-detect, so restore the type here for
     * the Copy/Free callback dispatch. */
    if (ret == 0)
        shake->hashType = WC_HASH_TYPE_SHAKE128;
#endif
    return ret;
}

/* Copy the SHAKE128 state in src to dst. Returns 0 on success. */
int wc_Shake128_Copy(wc_Shake* src, wc_Shake* dst)
{
    return wc_Sha3Copy(src, dst);
}
#endif

#ifdef WOLFSSL_SHAKE256
/* Initialize the state for a Shake256 hash operation.
 *
 * shake  wc_Shake object holding state.
 * heap   Heap reference for dynamic memory allocation. (Used in async ops.)
 * devId  Device identifier for asynchronous operation.
 * returns 0 on success.
 */
int wc_InitShake256(wc_Shake* shake, void* heap, int devId)
{
    int ret = wc_InitSha3(shake, heap, devId);
/* The PSoC6 wc_Sha3 variant has no hashType member */
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
    /* SHAKE never hits the SHA3 auto-detect, so set the type here for the
     * Copy/Free callback dispatch. */
    if (ret == 0)
        shake->hashType = WC_HASH_TYPE_SHAKE256;
#endif
    return ret;
}


#ifdef PSOC6_HASH_SHA3

int wc_Shake256_Update(wc_Shake* shake, const byte* data, word32 len)
{
    int ret;
    if (shake == NULL || (data == NULL && len > 0)) {
         return BAD_FUNC_ARG;
    }

    if (data == NULL) {
        /* len is 0 here: valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform SHA3 on the input data and update the hash state */
        ret = wc_Psoc6_Sha3_Update(shake, data, len, WC_SHA3_256_COUNT);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Shake256_Final(wc_Shake* shake, byte* hash, word32 hashLen)
{
    int ret;
    if (shake == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Finalize SHA3 operations and produce digest */
        ret = wc_Psoc6_Sha3_Final(shake, 0x1f, hash, WC_SHA3_256_COUNT, hashLen);
        if (ret == 0) {
            /* Initialize hash state for SHA-3 operation */
            ret = wc_Psoc6_Sha3_Init(shake);
        }
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Shake256_Absorb(wc_Shake* shake, const byte* data, word32 len)
{
    int ret;

    if ((shake == NULL) || (data == NULL && len != 0)) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform SHA3 on the input data and update the hash state */
        ret = wc_Psoc6_Sha3_Update(shake, data, len, WC_SHA3_256_COUNT);
        if (ret == 0) {
            /* Finalize SHA3 operations and produce digest */
            ret = wc_Psoc6_Sha3_Final(shake, 0x1f, NULL, WC_SHA3_256_COUNT, 0);
        }
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Shake256_SqueezeBlocks(wc_Shake* shake, byte* out, word32 blockCnt)
{
    int ret;
    if ((shake == NULL) || (out == NULL && blockCnt != 0)) {
        return BAD_FUNC_ARG;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Squeeze output blocks from current hash state */
        ret = wc_Psoc6_Shake_SqueezeBlocks(shake, out, blockCnt);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

#else
/* Update the SHAKE256 hash state with message data.
 *
 * shake  wc_Shake object holding state.
 * data  Message data to be hashed.
 * len   Length of the message data.
 * returns 0 on success.
 */
int wc_Shake256_Update(wc_Shake* shake, const byte* data, word32 len)
{
    if (shake == NULL) {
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
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        int ret = Sha3ShakeCb(shake, WC_HASH_TYPE_SHAKE256, data, len,
            NULL, 0, WC_SHAKE_OP_NONE);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckDomain(shake, 0x1f) != 0)
        return BAD_STATE_E;
#endif
    return Sha3Update(shake, data, len, WC_SHA3_256_COUNT);
}

/* Calculate the SHAKE256 hash based on all the message data seen.
 * The state is initialized ready for a new message to hash.
 *
 * shake  wc_Shake object holding state.
 * hash  Buffer to hold the hash result. Must be at least hashLen bytes.
 * hashLen Size of hash in bytes.
 * returns 0 on success.
 */
int wc_Shake256_Final(wc_Shake* shake, byte* hash, word32 hashLen)
{
    int ret;

    if (shake == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        ret = Sha3ShakeCb(shake, WC_HASH_TYPE_SHAKE256, NULL, 0, hash,
            hashLen, WC_SHAKE_OP_NONE);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

    ret = Sha3Final(shake, 0x1f, hash, WC_SHA3_256_COUNT, hashLen);
    if (ret != 0)
        return ret;

    ret = InitSha3(shake);  /* reset state */
#ifdef WOLF_CRYPTO_CB
    /* Restore the type cleared by the reset for Copy/Free dispatch. */
    if (ret == 0)
        shake->hashType = WC_HASH_TYPE_SHAKE256;
#endif
    return ret;
}

/* Absorb the data for squeezing.
 *
 * Update and final with data but no output and no reset
 *
 * shake  wc_Shake object holding state.
 * data  Data to absorb.
 * len  Length of d to absorb in bytes.
 * returns 0 on success.
 */
int wc_Shake256_Absorb(wc_Shake* shake, const byte* data, word32 len)
{
    int ret;

    if ((shake == NULL) || (data == NULL && len != 0)) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SHAKE_XOF)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        int cbRet = Sha3ShakeCb(shake, WC_HASH_TYPE_SHAKE256,
            data, len, NULL, 0, WC_SHAKE_OP_ABSORB);
        if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return cbRet;
        /* fall-through when unavailable */
    }
#endif

#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckDomain(shake, 0x1f) != 0)
        return BAD_STATE_E;
#endif
    ret = Sha3Update(shake, data, len, WC_SHA3_256_COUNT);
    if (ret == 0) {
        byte hash[1];
        ret = Sha3Final(shake, 0x1f, hash, WC_SHA3_256_COUNT, 0);
    }
    /* A refused call leaves buffered input in place. */
    if (ret == 0) {
    #ifdef WC_HASH_CHECK_VARIANT
        shake->absorbed = 1;
    #endif
        /* No partial data. */
        shake->i = 0;
    }

    return ret;
}

/* Squeeze the state to produce pseudo-random output.
 *
 * shake  wc_Shake object holding state.
 * out  Output buffer.
 * blockCnt  Number of blocks to write.
 * returns 0 on success.
 */
int wc_Shake256_SqueezeBlocks(wc_Shake* shake, byte* out, word32 blockCnt)
{
#if defined(WC_C_DYNAMIC_FALLBACK) && defined(USE_INTEL_SPEEDUP)
    void (*sha3_block)(word64 *s);
#endif

    if ((shake == NULL) || (out == NULL && blockCnt != 0)) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SHAKE_XOF)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        int cbRet = Sha3ShakeCbSqueeze(shake, WC_HASH_TYPE_SHAKE256, out,
            blockCnt, WC_SHA3_256_COUNT * 8U);
        if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return cbRet;
        /* fall-through when unavailable */
    }
#endif
#ifdef WC_HASH_CHECK_VARIANT
    if (Sha3CheckSqueeze(shake, WC_SHA3_256_COUNT) != 0) {
        return BAD_STATE_E;
    }
#endif

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
#if defined(USE_INTEL_SPEEDUP) && defined(WC_C_DYNAMIC_FALLBACK)
    sha3_block = SHA3_BLOCK;
#endif

    if (SHA3_BLOCK_VREGS(sha3_block)) {
        int ret = SAVE_VECTOR_REGISTERS2();
        if (ret != 0) {
#ifdef SHA3_MAY_SWITCH_TO_C
            sha3_block = BlockSha3;
#else
            return ret;
#endif
        }
    }
#endif

    for (; (blockCnt > 0); blockCnt--) {
    #ifdef SHA3_FUNC_PTR
        (*sha3_block)(shake->s);
    #elif defined(SHA3_OBJ_IL)
        sha3_il_block_arm32((word32*)shake->s);
    #else
        SHA3_BLOCK_OBJ(shake);
    #endif
    #if defined(SHA3_OBJ_IL)
        Sha3IlOut(shake, out, WC_SHA3_256_COUNT * 8);
    #elif defined(BIG_ENDIAN_ORDER)
        ByteReverseWords64((word64*)out, shake->s, WC_SHA3_256_COUNT * 8);
    #elif defined(WOLFSSL_WIDE_BYTE)
        Sha3SqueezeBytes(out, shake->s, WC_SHA3_256_COUNT * 8);
    #else
        XMEMCPY(out, shake->s, WC_SHA3_256_COUNT * 8);
    #endif
        out += WC_SHA3_256_COUNT * 8;
    }

#if defined(USE_INTEL_SPEEDUP) || defined(SHA3_NEEDS_VREG_CLAIM)
    if (SHA3_BLOCK_VREGS(sha3_block))
        RESTORE_VECTOR_REGISTERS();
#endif

    return 0;
}
#endif

/* Dispose of any dynamically allocated data from the SHAKE256 operation.
 * (Required for async ops.)
 *
 * shake  wc_Shake object holding state.
 * returns 0 on success.
 */
void wc_Shake256_Free(wc_Shake* shake)
{
    wc_Sha3Free(shake);
}

int wc_Shake256_Reset(wc_Shake* shake) {
    int ret;

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SHAKE_XOF) && \
    !defined(PSOC6_HASH_SHA3)
    if (shake != NULL) {
        ret = Sha3ShakeCbReset(shake, WC_HASH_TYPE_SHAKE256);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
    }
#endif
    ret = wc_Sha3Reset(shake);
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
    /* SHAKE never hits the SHA3 auto-detect, so restore the type here for
     * the Copy/Free callback dispatch. */
    if (ret == 0)
        shake->hashType = WC_HASH_TYPE_SHAKE256;
#endif
    return ret;
}

/* Copy the SHAKE256 state in src to dst. Returns 0 on success. */
int wc_Shake256_Copy(wc_Shake* src, wc_Shake* dst)
{
    return wc_Sha3Copy(src, dst);
}
#endif

#if (defined(WOLFSSL_KMAC) || defined(WOLFSSL_CSHAKE)) && \
    defined(WC_SHA3_SW_KECCAK)

#if FIPS_VERSION3_GE(7,0,0) && \
    !defined(WOLFSSL_FIPS_DEV) && !defined(WOLFSSL_FIPS_READY)
    /* KMAC and cSHAKE (SP 800-185) have no CAST and no service-layer gate, so
     * they are not approved services and stay out of the validated module.
     * The dev and ready prep builds still exercise them. */
    #error "KMAC/cSHAKE (SP 800-185) are not part of the FIPS module boundary"
#endif

/* cSHAKE and KMAC - NIST SP 800-185.
 *
 * cSHAKE is a customizable SHAKE; KMAC is cSHAKE keyed with the function name
 * "KMAC". Both feed length-prefixed strings into the SHAKE (KECCAK) sponge and
 * (when customized) finalize with the cSHAKE domain-separation pad byte 0x04
 * rather than SHAKE's 0x1f. The heavy lifting - absorbing message bytes and
 * squeezing output - reuses the software Sha3Update()/Sha3Final() helpers
 * above. The KMAC-specific code is compiled only when WOLFSSL_KMAC is set;
 * cSHAKE is also available on its own via WOLFSSL_CSHAKE. */

/* left_encode(value) per NIST SP 800-185, section 2.3.1.
 *
 * A length byte giving the number of value bytes, followed by that many bytes
 * of the value in big-endian (most significant first) order.
 *
 * @param [out] out    Buffer to write encoding to. Must hold at least 9 bytes.
 * @param [in]  value  Value to encode. 0 encodes as the bytes 0x01 0x00.
 *
 * @return  Number of bytes written to out - between 2 and 9.
 */
static word32 KmacLeftEncode(byte* out, word64 value)
{
    word32 n = 1;
    word64 v = value;

    /* Build up the number of significant bytes (min 1) by halving: test the
     * top 32 bits, then each smaller half, shifting away counted bytes. */
    if ((v >> 32) != 0) { n += 4; v >>= 32; }
    if ((v >> 16) != 0) { n += 2; v >>= 16; }
    if ((v >>  8) != 0) { n += 1;           }

    /* Length byte then the n value bytes big-endian.  Enter the switch at
     * case n and fall through, storing least-significant byte first into
     * out[n]..out[1]. */
    out[0] = (byte)n;
    switch (n) {
        case 8: out[8] = (byte)value; value >>= 8; FALL_THROUGH;
        case 7: out[7] = (byte)value; value >>= 8; FALL_THROUGH;
        case 6: out[6] = (byte)value; value >>= 8; FALL_THROUGH;
        case 5: out[5] = (byte)value; value >>= 8; FALL_THROUGH;
        case 4: out[4] = (byte)value; value >>= 8; FALL_THROUGH;
        case 3: out[3] = (byte)value; value >>= 8; FALL_THROUGH;
        case 2: out[2] = (byte)value; value >>= 8; FALL_THROUGH;
        default: out[1] = (byte)value;
    }

    return n + 1;
}

#ifdef WOLFSSL_KMAC
/* right_encode(value) per NIST SP 800-185, section 2.3.1. Only used by KMAC
 * (cSHAKE does not bind an output length).
 *
 * The value in big-endian (most significant first) order, followed by a length
 * byte giving the number of value bytes.
 *
 * @param [out] out    Buffer to write encoding to. Must hold at least 9 bytes.
 * @param [in]  value  Value to encode. 0 encodes as the bytes 0x00 0x01.
 *
 * @return  Number of bytes written to out - between 2 and 9.
 */
static word32 KmacRightEncode(byte* out, word64 value)
{
    word32 n = 1;
    word64 v = value;

    /* Build up the number of significant bytes (min 1) by halving: test the
     * top 32 bits, then each smaller half, shifting away counted bytes. */
    if ((v >> 32) != 0) { n += 4; v >>= 32; }
    if ((v >> 16) != 0) { n += 2; v >>= 16; }
    if ((v >>  8) != 0) { n += 1;           }

    /* The n value bytes big-endian then the length byte.  Enter the switch at
     * case n and fall through, storing least-significant byte first into
     * out[n-1]..out[0]. */
    switch (n) {
        case 8: out[7] = (byte)value; value >>= 8; FALL_THROUGH;
        case 7: out[6] = (byte)value; value >>= 8; FALL_THROUGH;
        case 6: out[5] = (byte)value; value >>= 8; FALL_THROUGH;
        case 5: out[4] = (byte)value; value >>= 8; FALL_THROUGH;
        case 4: out[3] = (byte)value; value >>= 8; FALL_THROUGH;
        case 3: out[2] = (byte)value; value >>= 8; FALL_THROUGH;
        case 2: out[1] = (byte)value; value >>= 8; FALL_THROUGH;
        default: out[0] = (byte)value;
    }
    out[n] = (byte)n;

    return n + 1;
}
#endif /* WOLFSSL_KMAC */

/* Zero-pad the current bytepad() block, per NIST SP 800-185, section 2.3.3.
 *
 * Fills the tail of the current block with zeros so the number of bytes fed
 * into the bytepad() block becomes a multiple of the KECCAK rate, then flushes
 * the completed block.  The block offset is the sponge's own shake->i.
 *
 * @param [in,out] shake  SHAKE (KECCAK) object holding the sponge state.
 * @param [in]     count  KECCAK 64-bit words per block - rate / 8.
 * @param [in]     rate   KECCAK rate in bytes - the block size.
 *
 * @return  0 on success.
 * @return  Negative error code from the sponge update on failure.
 */
static int CshakeBytePad(wc_Sha3* shake, word32 count, word32 rate)
{
    int    ret = 0;
    word32 pad = (rate - shake->i) % rate;

    if (pad > 0) {
        /* Zero the rest of the block in place and flush it - a zero-length
         * update with i == rate triggers the XOR-in and permutation. */
        XMEMSET(shake->t + shake->i, 0, pad);
        shake->i = rate;
        ret = Sha3Update(shake, shake->t, 0, count);
    }
    return ret;
}

/* Absorb the leading customization block shared by cSHAKE and KMAC:
 *   bytepad(encode_string(name) || encode_string(custom), rate)
 * (NIST SP 800-185, sections 3.2 and 3.3).
 *
 * Only ever called right after Init, so the sponge is fresh (shake->i is 0
 * and shake->t is all zero). When the whole bytepad content fits in one block
 * (the common case) it is copied straight into the block buffer and flushed
 * once; otherwise the parts that may cross a block boundary go through
 * Sha3Update.
 *
 * @param [in,out] shake      SHAKE (KECCAK) object holding the sponge state.
 * @param [in]     count      KECCAK 64-bit words per block - rate / 8.
 * @param [in]     name       Function-name string, NULL when nameLen is 0.
 * @param [in]     nameLen    Length of name in bytes.
 * @param [in]     custom     Customization string, NULL when customLen is 0.
 * @param [in]     customLen  Length of custom in bytes.
 *
 * @return  0 on success.
 * @return  Negative error code from the sponge update on failure.
 */
static int CshakeAbsorbBlock(wc_Sha3* shake, word32 count, const byte* name,
    word32 nameLen, const byte* custom, word32 customLen)
{
    word32 rate = count * 8U;
    byte   enc[9];
    word32 e;
    word32 h;
    word32 avail;
    int    ret = 0;

    /* left_encode(rate) || left_encode(nameLen * 8) straight into the block
     * buffer - fits at the start of a fresh block. */
    h  = KmacLeftEncode(shake->t, (word64)rate);
    h += KmacLeftEncode(shake->t + h, (word64)nameLen * 8);
    e  = KmacLeftEncode(enc, (word64)customLen * 8);
    avail = rate - h;

    /* Common case: the whole bytepad content fits in this one block, so copy
     * name || left_encode(customLen*8) || custom straight in and let the pad
     * flush it - no per-piece Sha3Update.  Conditions are ordered to avoid
     * word32 overflow when name/custom are large. */
    if ((nameLen < avail) && (e < avail - nameLen) &&
            (customLen < avail - nameLen - e)) {
        if (nameLen > 0) {
            XMEMCPY(shake->t + h, name, nameLen);
            h += nameLen;
        }
        XMEMCPY(shake->t + h, enc, e);
        h += e;
        if (customLen > 0) {
            XMEMCPY(shake->t + h, custom, customLen);
            h += customLen;
        }
        shake->i = h;
    }
    else {
        /* name and/or custom cross a block boundary - absorb them. */
        shake->i = h;
        if (nameLen > 0) {
            ret = Sha3Update(shake, name, nameLen, count);
        }
        if (ret == 0) {
            ret = Sha3Update(shake, enc, e, count);
        }
        if ((ret == 0) && (customLen > 0)) {
            ret = Sha3Update(shake, custom, customLen, count);
        }
    }

    /* bytepad zero-fill - shake->i already tracks the block offset. */
    if (ret == 0) {
        ret = CshakeBytePad(shake, count, rate);
    }
    return ret;
}

#ifdef WOLFSSL_KMAC
/* Initialize a KMAC operation for the given KECCAK block count.
 *
 * count is WC_SHA3_128_COUNT for KMAC128 or WC_SHA3_256_COUNT for KMAC256.
 * Absorbs the two leading cSHAKE/KMAC bytepad blocks, leaving the sponge ready
 * for message data (NIST SP 800-185, sections 3.2 and 4.3):
 *   bytepad(encode_string("KMAC") || encode_string(custom), rate)
 *   bytepad(encode_string(key), rate)
 *
 * @param [out] kmac       KMAC object to initialize.
 * @param [in]  count      KECCAK 64-bit words per block - rate / 8.
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of custom in bytes.
 * @param [in]  heap       Dynamic memory hint.
 * @param [in]  devId      Device identifier.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a NULL pointer has a non-zero length.
 * @return  Negative error code from the sponge update on failure.
 */
static int KmacInit(wc_Kmac* kmac, word32 count, const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, void* heap, int devId)
{
    /* The KMAC function name string "KMAC". */
    static const byte kmacName[4] = { 0x4b, 0x4d, 0x41, 0x43 };
    word32 rate;
    int    ret;

    if ((kmac == NULL) || ((key == NULL) && (keyLen != 0)) ||
            ((custom == NULL) && (customLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
#ifdef HAVE_FIPS
    else if (keyLen < KMAC_FIPS_MIN_KEY) {
        ret = KMAC_MIN_KEYLEN_E;
    }
#endif
    else {
        kmac->count = count;
        rate = count * 8U;
        ret = wc_InitSha3(&kmac->shake, heap, devId);

        /* bytepad(encode_string("KMAC") || encode_string(custom), rate) */
        if (ret == 0) {
            ret = CshakeAbsorbBlock(&kmac->shake, count, kmacName,
                (word32)sizeof(kmacName), custom, customLen);
        }

        /* bytepad(encode_string(key), rate).  The block above flushed, so the
         * sponge is at a block boundary (shake->i == 0) - write the length
         * encodings straight into the block buffer, as in CshakeAbsorbBlock. */
        if (ret == 0) {
            word32 h;

            h  = KmacLeftEncode(kmac->shake.t, (word64)rate);
            h += KmacLeftEncode(kmac->shake.t + h, (word64)keyLen * 8);
            kmac->shake.i = h;

            if (keyLen > 0) {
                /* Copy a key that fits into the block straight in and flush
                 * once; a longer key crosses a boundary so is absorbed. */
                if (keyLen < rate - h) {
                    XMEMCPY(kmac->shake.t + h, key, keyLen);
                    kmac->shake.i += keyLen;
                }
                else {
                    ret = Sha3Update(&kmac->shake, key, keyLen, count);
                }
            }
            if (ret == 0) {
                ret = CshakeBytePad(&kmac->shake, count, rate);
            }
            /* The block buffer staged the key and the block operation's
             * temporary state holds data derived from it (ISO/IEC 19790
             * 7.9.7). */
            ForceZero(kmac->shake.t, sizeof(kmac->shake.t));
        #ifdef WC_SHA3_HAVE_N
            ForceZero(kmac->shake.n, sizeof(kmac->shake.n));
        #endif
        }
    }

    return ret;
}

/* Absorb message data into a KMAC operation.
 *
 * @param [in,out] kmac   KMAC object holding the sponge state.
 * @param [in]     in     Message bytes, or NULL when inLen is 0.
 * @param [in]     inLen  Length of in in bytes.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG on a NULL message with a non-zero length.
 * @return  Negative error code from the sponge update on failure.
 */
static int KmacUpdate(wc_Kmac* kmac, const byte* in, word32 inLen)
{
    int ret;

    if ((kmac == NULL) || ((in == NULL) && (inLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = Sha3Update(&kmac->shake, in, inLen, kmac->count);
    }
    return ret;
}

/* Finalize a KMAC operation, producing outLen bytes of output.
 *
 * For fixed-length KMAC (xof == 0) the requested length is encoded into the
 * message (right_encode(outLen * 8)) before the cSHAKE pad, so changing outLen
 * changes the whole result - as required by SP 800-185. For the XOF variant
 * (xof != 0) right_encode(0) is used and any number of output bytes may be
 * produced without changing the leading bytes.
 *
 * @param [in,out] kmac    KMAC object holding the sponge state.
 * @param [out]    out     Buffer to hold output.
 * @param [in]     outLen  Number of output bytes to produce.
 * @param [in]     xof     Non-zero to finalize as an XOF - encode length 0.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when kmac or out is NULL.
 * @return  Negative error code from the sponge on failure.
 */
static int KmacFinal(wc_Kmac* kmac, byte* out, word32 outLen, int xof)
{
    word32 rate;
    int    ret = 0;

    if ((kmac == NULL) || (out == NULL)) {
        ret = BAD_FUNC_ARG;
    }
#ifdef HAVE_FIPS
    else if ((xof == 0) && (outLen < KMAC_FIPS_MIN_OUTPUT)) {
        ret = BAD_LENGTH_E;
    }
#endif
    else if ((kmac->count < WC_SHA3_512_COUNT) ||
             (kmac->count > WC_SHA3_128_COUNT) ||
             (kmac->shake.i >= kmac->count * 8U)) {
        ret = BAD_STATE_E;
    }
    else {
        /* right_encode(outLen * 8), or right_encode(0) for the XOF. */
        word64 v = xof ? (word64)0 : (word64)outLen * 8;
        rate = kmac->count * 8U;

        /* The encoding is at most 9 bytes; when that many fit in the current
         * block, write it straight into the block buffer, otherwise use a
         * temporary and Sha3Update (which handles crossing the boundary). */
        if (kmac->shake.i + 9 < rate) {
            word32 l = KmacRightEncode(kmac->shake.t + kmac->shake.i, v);
            kmac->shake.i += l;
        }
        else {
            byte   enc[9];
            word32 encLen = KmacRightEncode(enc, v);
            ret = Sha3Update(&kmac->shake, enc, encLen, kmac->count);
        }
        if (ret == 0) {
            /* cSHAKE domain separation pad (0x04), then squeeze outLen. */
            ret = Sha3Final(&kmac->shake, 0x04, out, kmac->count, outLen);
        }
    }
    return ret;
}

/* Copy the state of a KMAC operation so it can be finalized more than once
 * (for example over a common prefix).
 *
 * dst must be an initialized wc_Kmac: the copy releases any resources it
 * already holds before overwriting it (as with wc_Sha3Copy/wc_Shake_Copy).
 *
 * @param [in]  src  KMAC object to copy from.
 * @param [out] dst  Initialized KMAC object to copy into.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when src or dst is NULL.
 * @return  Negative error code from the sponge copy on failure.
 */
static int KmacCopy(wc_Kmac* src, wc_Kmac* dst)
{
    int ret;

    if ((src == NULL) || (dst == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = wc_Sha3Copy(&src->shake, &dst->shake);
        if (ret == 0) {
            dst->count = src->count;
        }
    }
    return ret;
}
#endif /* WOLFSSL_KMAC */

#if defined(WOLFSSL_CSHAKE128) || defined(WOLFSSL_CSHAKE256)
/* Initialize a cSHAKE operation for the given KECCAK block count.
 *
 * count is WC_SHA3_128_COUNT for cSHAKE128 or WC_SHA3_256_COUNT for cSHAKE256.
 * When both the function-name and customization strings are empty, cSHAKE is
 * defined to reduce to plain SHAKE (NIST SP 800-185, section 3.3), so no
 * customization block is absorbed and the SHAKE pad (0x1f) is used.
 *
 * @param [out] cshake     cSHAKE object to initialize.
 * @param [in]  count      KECCAK 64-bit words per block - rate / 8.
 * @param [in]  name       Function-name string, or NULL when nameLen is 0.
 * @param [in]  nameLen    Length of name in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of custom in bytes.
 * @param [in]  heap       Dynamic memory hint.
 * @param [in]  devId      Device identifier.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a NULL pointer has a non-zero length.
 * @return  Negative error code from the sponge update on failure.
 */
static int CshakeInit(wc_Cshake* cshake, word32 count, const byte* name,
    word32 nameLen, const byte* custom, word32 customLen, void* heap, int devId)
{
    int ret;

    if ((cshake == NULL) || ((name == NULL) && (nameLen != 0)) ||
            ((custom == NULL) && (customLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    else {
        cshake->count = count;
        ret = wc_InitSha3(&cshake->shake, heap, devId);
        if (ret == 0) {
            if ((nameLen == 0) && (customLen == 0)) {
                /* No customization: cSHAKE reduces to SHAKE. */
                cshake->pad = 0x1f;
            }
            else {
                cshake->pad = 0x04;
                ret = CshakeAbsorbBlock(&cshake->shake, count, name, nameLen,
                    custom, customLen);
            }
        }
    }
    return ret;
}

/* Absorb message data into a cSHAKE operation.
 *
 * @param [in,out] cshake  cSHAKE object holding the sponge state.
 * @param [in]     in      Message bytes, or NULL when inLen is 0.
 * @param [in]     inLen   Length of in in bytes.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG on a NULL message with a non-zero length.
 * @return  Negative error code from the sponge update on failure.
 */
static int CshakeUpdate(wc_Cshake* cshake, const byte* in, word32 inLen)
{
    int ret;

    if ((cshake == NULL) || ((in == NULL) && (inLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = Sha3Update(&cshake->shake, in, inLen, cshake->count);
    }
    return ret;
}

/* Finalize a cSHAKE operation, squeezing outLen bytes. cSHAKE is an XOF, so
 * the output length is not bound into the result and a longer squeeze extends
 * a shorter one.
 *
 * @param [in,out] cshake  cSHAKE object holding the sponge state.
 * @param [out]    out     Buffer to hold output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when cshake or out is NULL.
 * @return  Negative error code from the sponge on failure.
 */
static int CshakeFinal(wc_Cshake* cshake, byte* out, word32 outLen)
{
    int ret;

    if ((cshake == NULL) || (out == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = Sha3Final(&cshake->shake, cshake->pad, out, cshake->count,
            outLen);
    }
    return ret;
}

/* Copy the state of a cSHAKE operation so it can be finalized more than once
 * (for example over a common message prefix).
 *
 * dst must be an initialized wc_Cshake: the copy releases any resources it
 * already holds before overwriting it (as with wc_Sha3Copy/wc_Shake_Copy).
 *
 * @param [in]  src  cSHAKE object to copy from.
 * @param [out] dst  Initialized cSHAKE object to copy into.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when src or dst is NULL.
 * @return  Negative error code from the sponge copy on failure.
 */
static int CshakeCopy(wc_Cshake* src, wc_Cshake* dst)
{
    int ret;

    if ((src == NULL) || (dst == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = wc_Sha3Copy(&src->shake, &dst->shake);
        if (ret == 0) {
            dst->count = src->count;
            dst->pad   = src->pad;
        }
    }
    return ret;
}
#endif /* WOLFSSL_CSHAKE128 || WOLFSSL_CSHAKE256 */

#ifdef WOLFSSL_KMAC128
/* Initialize a KMAC128 operation with a key and optional customization string.
 *
 * @param [out] kmac       wc_Kmac object to initialize.
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of the key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  heap       Dynamic memory hint.
 * @param [in]  devId      Device identifier.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a required pointer is NULL.
 */
int wc_InitKmac128(wc_Kmac* kmac, const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, void* heap, int devId)
{
    return KmacInit(kmac, WC_SHA3_128_COUNT, key, keyLen, custom, customLen,
        heap, devId);
}

/* Absorb message data into a KMAC128 operation.
 *
 * @param [in,out] kmac   wc_Kmac object holding state.
 * @param [in]     in     Message bytes, or NULL when inLen is 0.
 * @param [in]     inLen  Length of in in bytes.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG on a NULL message with a non-zero length.
 */
int wc_Kmac128_Update(wc_Kmac* kmac, const byte* in, word32 inLen)
{
    return KmacUpdate(kmac, in, inLen);
}

/* Finalize a KMAC128 operation, writing outLen bytes to out.
 *
 * The output length is bound into the result (NIST SP 800-185 KMAC).
 *
 * @param [in,out] kmac    wc_Kmac object holding state.
 * @param [out]    out     Buffer to hold the output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 */
int wc_Kmac128_Final(wc_Kmac* kmac, byte* out, word32 outLen)
{
    return KmacFinal(kmac, out, outLen, 0);
}

/* Finalize a KMAC128 operation as an XOF - KMACXOF128.
 *
 * The output length is not bound into the result, so any amount of output may
 * be requested.
 *
 * @param [in,out] kmac    wc_Kmac object holding state.
 * @param [out]    out     Buffer to hold the output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 */
int wc_Kmac128_FinalXof(wc_Kmac* kmac, byte* out, word32 outLen)
{
    return KmacFinal(kmac, out, outLen, 1);
}

/* Copy the state of a KMAC128 operation, allowing it to be finalized more
 * than once (for example over a common message prefix).
 *
 * @param [in]  src  wc_Kmac object to copy from.
 * @param [out] dst  wc_Kmac object to copy into.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when src or dst is NULL.
 */
int wc_Kmac128_Copy(wc_Kmac* src, wc_Kmac* dst)
{
    return KmacCopy(src, dst);
}

/* Dispose of any dynamically allocated data from a KMAC128 operation.
 *
 * The sponge state is key-derived, so it is zeroized on free, as with the
 * other keyed MACs, HMAC and CMAC.
 *
 * @param [in,out] kmac  wc_Kmac object to free. May be NULL.
 */
void wc_Kmac128_Free(wc_Kmac* kmac)
{
    if (kmac != NULL) {
        wc_Sha3Free(&kmac->shake);
        ForceZero(kmac, sizeof(*kmac));
    }
}

/* One-shot KMAC128 over a single message.
 *
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of the key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  in         Message bytes, or NULL when inLen is 0.
 * @param [in]  inLen      Length of the message in bytes.
 * @param [out] out        Buffer to hold the output.
 * @param [in]  outLen     Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  Negative error code on failure.
 */
int wc_Kmac128Hash(const byte* key, word32 keyLen, const byte* custom,
    word32 customLen, const byte* in, word32 inLen, byte* out, word32 outLen)
{
    int ret = 0;
    /* Heap-allocate the state on small-stack builds (it is ~400 bytes). */
    WC_DECLARE_VAR(kmac, wc_Kmac, 1, NULL);

    WC_ALLOC_VAR_EX(kmac, wc_Kmac, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_InitKmac128(kmac, key, keyLen, custom, customLen, NULL,
            INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_Kmac128_Update(kmac, in, inLen);
    }
    if (ret == 0) {
        ret = wc_Kmac128_Final(kmac, out, outLen);
    }
    /* wc_Kmac128_Free tolerates a NULL pointer (allocation failure). */
    wc_Kmac128_Free(kmac);
    WC_FREE_VAR_EX(kmac, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

/* One-shot KMACXOF128 over a single message.
 *
 * As wc_Kmac128Hash(), but the output length is not bound into the result
 * (KMACXOF128), so any amount of output may be requested.
 *
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of the key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  in         Message bytes, or NULL when inLen is 0.
 * @param [in]  inLen      Length of the message in bytes.
 * @param [out] out        Buffer to hold the output.
 * @param [in]  outLen     Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  Negative error code on failure.
 */
int wc_Kmac128HashXof(const byte* key, word32 keyLen, const byte* custom,
    word32 customLen, const byte* in, word32 inLen, byte* out, word32 outLen)
{
    int ret = 0;
    /* Heap-allocate the state on small-stack builds (it is ~400 bytes). */
    WC_DECLARE_VAR(kmac, wc_Kmac, 1, NULL);

    WC_ALLOC_VAR_EX(kmac, wc_Kmac, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_InitKmac128(kmac, key, keyLen, custom, customLen, NULL,
            INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_Kmac128_Update(kmac, in, inLen);
    }
    if (ret == 0) {
        ret = wc_Kmac128_FinalXof(kmac, out, outLen);
    }
    /* wc_Kmac128_Free tolerates a NULL pointer (allocation failure). */
    wc_Kmac128_Free(kmac);
    WC_FREE_VAR_EX(kmac, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif /* WOLFSSL_KMAC128 */

#ifdef WOLFSSL_KMAC256
/* Initialize a KMAC256 operation with a key and optional customization string.
 *
 * @param [out] kmac       wc_Kmac object to initialize.
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of the key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  heap       Dynamic memory hint.
 * @param [in]  devId      Device identifier.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a required pointer is NULL.
 */
int wc_InitKmac256(wc_Kmac* kmac, const byte* key, word32 keyLen,
    const byte* custom, word32 customLen, void* heap, int devId)
{
    return KmacInit(kmac, WC_SHA3_256_COUNT, key, keyLen, custom, customLen,
        heap, devId);
}

/* Absorb message data into a KMAC256 operation.
 *
 * @param [in,out] kmac   wc_Kmac object holding state.
 * @param [in]     in     Message bytes, or NULL when inLen is 0.
 * @param [in]     inLen  Length of in in bytes.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG on a NULL message with a non-zero length.
 */
int wc_Kmac256_Update(wc_Kmac* kmac, const byte* in, word32 inLen)
{
    return KmacUpdate(kmac, in, inLen);
}

/* Finalize a KMAC256 operation, writing outLen bytes to out.
 *
 * The output length is bound into the result (NIST SP 800-185 KMAC).
 *
 * @param [in,out] kmac    wc_Kmac object holding state.
 * @param [out]    out     Buffer to hold the output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 */
int wc_Kmac256_Final(wc_Kmac* kmac, byte* out, word32 outLen)
{
    return KmacFinal(kmac, out, outLen, 0);
}

/* Finalize a KMAC256 operation as an XOF - KMACXOF256.
 *
 * The output length is not bound into the result, so any amount of output may
 * be requested.
 *
 * @param [in,out] kmac    wc_Kmac object holding state.
 * @param [out]    out     Buffer to hold the output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 */
int wc_Kmac256_FinalXof(wc_Kmac* kmac, byte* out, word32 outLen)
{
    return KmacFinal(kmac, out, outLen, 1);
}

/* Copy the state of a KMAC256 operation, allowing it to be finalized more
 * than once (for example over a common message prefix).
 *
 * @param [in]  src  wc_Kmac object to copy from.
 * @param [out] dst  wc_Kmac object to copy into.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when src or dst is NULL.
 */
int wc_Kmac256_Copy(wc_Kmac* src, wc_Kmac* dst)
{
    return KmacCopy(src, dst);
}

/* Dispose of any dynamically allocated data from a KMAC256 operation.
 *
 * The sponge state is key-derived, so it is zeroized on free, as with the
 * other keyed MACs, HMAC and CMAC.
 *
 * @param [in,out] kmac  wc_Kmac object to free. May be NULL.
 */
void wc_Kmac256_Free(wc_Kmac* kmac)
{
    if (kmac != NULL) {
        wc_Sha3Free(&kmac->shake);
        ForceZero(kmac, sizeof(*kmac));
    }
}

/* One-shot KMAC256 over a single message.
 *
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of the key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  in         Message bytes, or NULL when inLen is 0.
 * @param [in]  inLen      Length of the message in bytes.
 * @param [out] out        Buffer to hold the output.
 * @param [in]  outLen     Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  Negative error code on failure.
 */
int wc_Kmac256Hash(const byte* key, word32 keyLen, const byte* custom,
    word32 customLen, const byte* in, word32 inLen, byte* out, word32 outLen)
{
    int ret = 0;
    /* Heap-allocate the state on small-stack builds (it is ~400 bytes). */
    WC_DECLARE_VAR(kmac, wc_Kmac, 1, NULL);

    WC_ALLOC_VAR_EX(kmac, wc_Kmac, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_InitKmac256(kmac, key, keyLen, custom, customLen, NULL,
            INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_Kmac256_Update(kmac, in, inLen);
    }
    if (ret == 0) {
        ret = wc_Kmac256_Final(kmac, out, outLen);
    }
    /* wc_Kmac256_Free tolerates a NULL pointer (allocation failure). */
    wc_Kmac256_Free(kmac);
    WC_FREE_VAR_EX(kmac, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

/* One-shot KMACXOF256 over a single message.
 *
 * As wc_Kmac256Hash(), but the output length is not bound into the result
 * (KMACXOF256), so any amount of output may be requested.
 *
 * @param [in]  key        Key bytes.
 * @param [in]  keyLen     Length of the key in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  in         Message bytes, or NULL when inLen is 0.
 * @param [in]  inLen      Length of the message in bytes.
 * @param [out] out        Buffer to hold the output.
 * @param [in]  outLen     Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  Negative error code on failure.
 */
int wc_Kmac256HashXof(const byte* key, word32 keyLen, const byte* custom,
    word32 customLen, const byte* in, word32 inLen, byte* out, word32 outLen)
{
    int ret = 0;
    /* Heap-allocate the state on small-stack builds (it is ~400 bytes). */
    WC_DECLARE_VAR(kmac, wc_Kmac, 1, NULL);

    WC_ALLOC_VAR_EX(kmac, wc_Kmac, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_InitKmac256(kmac, key, keyLen, custom, customLen, NULL,
            INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_Kmac256_Update(kmac, in, inLen);
    }
    if (ret == 0) {
        ret = wc_Kmac256_FinalXof(kmac, out, outLen);
    }
    /* wc_Kmac256_Free tolerates a NULL pointer (allocation failure). */
    wc_Kmac256_Free(kmac);
    WC_FREE_VAR_EX(kmac, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif /* WOLFSSL_KMAC256 */

#ifdef WOLFSSL_CSHAKE128
/* Initialize a cSHAKE128 operation with a function-name and customization
 * string (NIST SP 800-185). Enabled together with KMAC (WOLFSSL_KMAC).
 *
 * @param [out] cshake     wc_Cshake object to initialize.
 * @param [in]  name       Function-name string, or NULL when nameLen is 0.
 *                         Reserved for NIST-defined functions; use an empty
 *                         string for application customization via custom.
 * @param [in]  nameLen    Length of name in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  heap       Dynamic memory hint.
 * @param [in]  devId      Device identifier.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a required pointer is NULL.
 */
int wc_InitCshake128(wc_Cshake* cshake, const byte* name, word32 nameLen,
    const byte* custom, word32 customLen, void* heap, int devId)
{
    return CshakeInit(cshake, WC_SHA3_128_COUNT, name, nameLen, custom,
        customLen, heap, devId);
}

/* Absorb message data into a cSHAKE128 operation.
 *
 * @param [in,out] cshake  wc_Cshake object holding state.
 * @param [in]     in      Message bytes, or NULL when inLen is 0.
 * @param [in]     inLen   Length of in in bytes.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG on a NULL message with a non-zero length.
 */
int wc_Cshake128_Update(wc_Cshake* cshake, const byte* in, word32 inLen)
{
    return CshakeUpdate(cshake, in, inLen);
}

/* Finalize a cSHAKE128 operation, writing outLen bytes to out.
 *
 * @param [in,out] cshake  wc_Cshake object holding state.
 * @param [out]    out     Buffer to hold the output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 */
int wc_Cshake128_Final(wc_Cshake* cshake, byte* out, word32 outLen)
{
    return CshakeFinal(cshake, out, outLen);
}

/* Copy the state of a cSHAKE128 operation, allowing it to be finalized more
 * than once (for example over a common message prefix). dst must already be
 * an initialized wc_Cshake.
 *
 * @param [in]  src  wc_Cshake object to copy from.
 * @param [out] dst  wc_Cshake object to copy into.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when src or dst is NULL.
 */
int wc_Cshake128_Copy(wc_Cshake* src, wc_Cshake* dst)
{
    return CshakeCopy(src, dst);
}

/* Dispose of any dynamically allocated data from a cSHAKE128 operation.
 *
 * @param [in,out] cshake  wc_Cshake object to free. May be NULL.
 */
void wc_Cshake128_Free(wc_Cshake* cshake)
{
    if (cshake != NULL) {
        wc_Sha3Free(&cshake->shake);
    }
}

/* One-shot cSHAKE128 over a single message.
 *
 * @param [in]  name       Function-name string, or NULL when nameLen is 0.
 * @param [in]  nameLen    Length of name in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  in         Message bytes, or NULL when inLen is 0.
 * @param [in]  inLen      Length of the message in bytes.
 * @param [out] out        Buffer to hold the output.
 * @param [in]  outLen     Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  Negative error code on failure.
 */
int wc_Cshake128(const byte* name, word32 nameLen, const byte* custom,
    word32 customLen, const byte* in, word32 inLen, byte* out, word32 outLen)
{
    int ret = 0;
    /* Heap-allocate the state on small-stack builds (it is ~400 bytes). */
    WC_DECLARE_VAR(cshake, wc_Cshake, 1, NULL);

    WC_ALLOC_VAR_EX(cshake, wc_Cshake, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_InitCshake128(cshake, name, nameLen, custom, customLen, NULL,
            INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_Cshake128_Update(cshake, in, inLen);
    }
    if (ret == 0) {
        ret = wc_Cshake128_Final(cshake, out, outLen);
    }
    /* wc_Cshake128_Free tolerates a NULL pointer (allocation failure). */
    wc_Cshake128_Free(cshake);
    WC_FREE_VAR_EX(cshake, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif /* WOLFSSL_CSHAKE128 */

#ifdef WOLFSSL_CSHAKE256
/* Initialize a cSHAKE256 operation with a function-name and customization
 * string. See wc_InitCshake128() for parameter details.
 *
 * @param [out] cshake     wc_Cshake object to initialize.
 * @param [in]  name       Function-name string, or NULL when nameLen is 0.
 * @param [in]  nameLen    Length of name in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  heap       Dynamic memory hint.
 * @param [in]  devId      Device identifier.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a required pointer is NULL.
 */
int wc_InitCshake256(wc_Cshake* cshake, const byte* name, word32 nameLen,
    const byte* custom, word32 customLen, void* heap, int devId)
{
    return CshakeInit(cshake, WC_SHA3_256_COUNT, name, nameLen, custom,
        customLen, heap, devId);
}

/* Absorb message data into a cSHAKE256 operation.
 *
 * @param [in,out] cshake  wc_Cshake object holding state.
 * @param [in]     in      Message bytes, or NULL when inLen is 0.
 * @param [in]     inLen   Length of in in bytes.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG on a NULL message with a non-zero length.
 */
int wc_Cshake256_Update(wc_Cshake* cshake, const byte* in, word32 inLen)
{
    return CshakeUpdate(cshake, in, inLen);
}

/* Finalize a cSHAKE256 operation, writing outLen bytes to out.
 *
 * @param [in,out] cshake  wc_Cshake object holding state.
 * @param [out]    out     Buffer to hold the output.
 * @param [in]     outLen  Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 */
int wc_Cshake256_Final(wc_Cshake* cshake, byte* out, word32 outLen)
{
    return CshakeFinal(cshake, out, outLen);
}

/* Copy the state of a cSHAKE256 operation, allowing it to be finalized more
 * than once (for example over a common message prefix). dst must already be
 * an initialized wc_Cshake.
 *
 * @param [in]  src  wc_Cshake object to copy from.
 * @param [out] dst  wc_Cshake object to copy into.
 *
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when src or dst is NULL.
 */
int wc_Cshake256_Copy(wc_Cshake* src, wc_Cshake* dst)
{
    return CshakeCopy(src, dst);
}

/* Dispose of any dynamically allocated data from a cSHAKE256 operation.
 *
 * @param [in,out] cshake  wc_Cshake object to free. May be NULL.
 */
void wc_Cshake256_Free(wc_Cshake* cshake)
{
    if (cshake != NULL) {
        wc_Sha3Free(&cshake->shake);
    }
}

/* One-shot cSHAKE256 over a single message. See wc_Cshake128() for details.
 *
 * @param [in]  name       Function-name string, or NULL when nameLen is 0.
 * @param [in]  nameLen    Length of name in bytes.
 * @param [in]  custom     Customization string, or NULL when customLen is 0.
 * @param [in]  customLen  Length of the customization string in bytes.
 * @param [in]  in         Message bytes, or NULL when inLen is 0.
 * @param [in]  inLen      Length of the message in bytes.
 * @param [out] out        Buffer to hold the output.
 * @param [in]  outLen     Number of output bytes to produce.
 *
 * @return  0 on success.
 * @return  Negative error code on failure.
 */
int wc_Cshake256(const byte* name, word32 nameLen, const byte* custom,
    word32 customLen, const byte* in, word32 inLen, byte* out, word32 outLen)
{
    int ret = 0;
    /* Heap-allocate the state on small-stack builds (it is ~400 bytes). */
    WC_DECLARE_VAR(cshake, wc_Cshake, 1, NULL);

    WC_ALLOC_VAR_EX(cshake, wc_Cshake, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_InitCshake256(cshake, name, nameLen, custom, customLen, NULL,
            INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_Cshake256_Update(cshake, in, inLen);
    }
    if (ret == 0) {
        ret = wc_Cshake256_Final(cshake, out, outLen);
    }
    /* wc_Cshake256_Free tolerates a NULL pointer (allocation failure). */
    wc_Cshake256_Free(cshake);
    WC_FREE_VAR_EX(cshake, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif /* WOLFSSL_CSHAKE256 */

#endif /* (WOLFSSL_KMAC || WOLFSSL_CSHAKE) && WC_SHA3_SW_KECCAK */

#endif /* WOLFSSL_SHA3 */
