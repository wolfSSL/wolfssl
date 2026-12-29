/* test_mldsa_vector_whitebox.c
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

/* Test the C dispatch and allocation guards on workers without AVX-512.
 * Only this driver replaces the vector leaves. The regular API and white-box
 * runs continue to select the real backends supported by the host. */
#ifndef WOLFSSL_SMALL_STACK
    #define WOLFSSL_SMALL_STACK
#endif
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include "mcdc_fault_alloc.h"
#include <stdio.h>

#if defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512_VBMI) && \
    !defined(WC_SHA3_NO_ASM) && !defined(MCDC_FA_UNAVAILABLE) && \
    defined(SAVE_VECTOR_REGISTERS2_DOES_NOTHING) && \
    !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
    !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM) && \
    !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) && !defined(WOLFSSL_NO_ML_DSA_44) && \
    !defined(WOLFSSL_NO_ML_DSA_65) && !defined(MLDSA_SHAKE_CB_SWITCH)

static int saveResult;
static int encoded;
static int blocks;

#undef SAVE_VECTOR_REGISTERS2
#define SAVE_VECTOR_REGISTERS2() saveResult
/* Only zero coefficients are encoded in this test. */
#define wc_mldsa_encode_w1_88_avx512_vbmi(w, out) do { \
    XMEMSET((out), 0, MLDSA_Q_HI_88_ENC_BITS * MLDSA_N / 8); \
    encoded++; \
} while (0)

/* The y generator prepares eight lanes even when zero outputs are requested.
 * Count its block calls without running assembly. No output is decoded. */
#define sha3_256_blocksx8_seed_64_avx512(s, seed) \
    do { (void)(s); (void)(seed); blocks++; } while (0)
#define sha3_blocksx8_avx512(s) do { (void)(s); blocks++; } while (0)
#define wc_mldsa_redistribute_17_rand_x8_avx512(s, r, len) \
    do { (void)(s); (void)(r); (void)(len); } while (0)
#include <wolfcrypt/src/wc_mldsa.c>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "ML-DSA vector check failed at %d: %s\n", __LINE__, #expr); \
    return 1; \
} } while (0)

static int check_allocations(void)
{
    byte seed[64] = {0};
    sword32 out[MLDSA_N] = {0};
    int fail;

    /* With zero dimensions the matrix and secret loops do no vector work.
     * Fail only one allocation at a time, leaving the other pointer valid. */
    for (fail = 0; fail <= 2; fail++) {
        int want = fail == 0 ? 0 : MEMORY_E;
        mcdc_fa_arm_only(fail);
        CHECK(wc_mldsa_gen_matrix_avx512(out, seed, 0, 4, NULL) == want);
        mcdc_fa_arm_only(fail);
        CHECK(wc_mldsa_gen_s_avx512(out, 0, out, 0, MLDSA_ETA_2, seed,
                                    NULL) == want);
        blocks = 0;
        mcdc_fa_arm_only(fail);
        CHECK(wc_mldsa_gen_y_avx512(out, seed, 0, MLDSA_GAMMA1_BITS_17,
                                    0, NULL) == want);
        mcdc_fa_disarm();
        CHECK(blocks == (fail == 0 ? MLDSA_MAX_V_BLOCKS : 0));
    }
    return 0;
}

static int check_dispatch(void)
{
    const cpuid_flags_t wide = CPUID_AVX512 | CPUID_AVX512_BW;
    sword32 s[PARAMS_ML_DSA_65_K * MLDSA_N] = {0};
    const sword32 w1[PARAMS_ML_DSA_65_K * MLDSA_N] = {0};
    byte buf[MLDSA_Q_HI_88_ENC_BITS * MLDSA_N / 8];
    int valid;
    int i;

    /* The VBMI encoder consumes the polynomial. Without VBMI the paired
     * encoder must request the registers first. Refuse before any SIMD. */
    cpuid_flags = wide | CPUID_AVX512_VBMI;
    CHECK(mldsa_vec_encode_w1(w1, 1, MLDSA_Q_LOW_88, buf) == 0);
    CHECK(encoded == 1);
    cpuid_flags = wide;
    saveResult = WC_NO_ERR_TRACE(WC_HW_E);
    CHECK(mldsa_vec_encode_w1(w1, 1, MLDSA_Q_LOW_88, buf) == saveResult);
    CHECK(encoded == 1);
    /* A worker with AVX-512F alone must skip the paired encoder. */
    cpuid_flags = CPUID_AVX512;
    CHECK(mldsa_vec_encode_w1(w1, 1, MLDSA_Q_LOW_88, buf) == 0);
    cpuid_flags = 0;
    CHECK(mldsa_vec_encode_w1(w1, 1, MLDSA_Q_LOW_88, buf) == 0);

    /* Each hint dispatcher gets a scalar success and a refused save. */
    for (i = 0; i < 2; i++) {
        cpuid_flags = i ? wide : 0;
        saveResult = i ? WC_NO_ERR_TRACE(WC_HW_E) : 0;
        CHECK(mldsa_make_hint(s, w1, PARAMS_ML_DSA_44_K, MLDSA_Q_LOW_88,
                             PARAMS_ML_DSA_44_OMEGA, buf, &valid) == saveResult);
        CHECK(valid == !i);
        CHECK(mldsa_make_hint(s, w1, PARAMS_ML_DSA_65_K, MLDSA_Q_LOW_32,
                             PARAMS_ML_DSA_65_OMEGA, buf, &valid) == saveResult);
        CHECK(valid == !i);
    }

    /* Too many hints is a normal rejection with a successful return. */
    cpuid_flags = 0;
    saveResult = 0;
    for (i = 0; i <= PARAMS_ML_DSA_44_OMEGA; i++)
        s[i] = MLDSA_Q_LOW_32 + 1;
    CHECK(mldsa_make_hint(s, w1, PARAMS_ML_DSA_44_K, MLDSA_Q_LOW_88,
                          PARAMS_ML_DSA_44_OMEGA, buf, &valid) == 0);
    CHECK(valid == 0);
    CHECK(mldsa_make_hint(s, w1, PARAMS_ML_DSA_65_K, MLDSA_Q_LOW_32,
                          PARAMS_ML_DSA_65_OMEGA, buf, &valid) == 0);
    CHECK(valid == 0);
    return 0;
}

int main(void)
{
    int ret;
    mcdc_fa_install();
    ret = check_allocations();
    mcdc_fa_restore();
    if (ret == 0)
        ret = check_dispatch();
    return ret;
}
#else
int main(void)
{
    fprintf(stderr, "ML-DSA vector white-box requires the mldsa_avx2 build\n");
    return 1;
}
#endif
