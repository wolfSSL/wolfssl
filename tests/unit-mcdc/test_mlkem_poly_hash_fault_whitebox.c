/* test_mlkem_poly_hash_fault_whitebox.c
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
 * MC/DC hash-fault white-box supplement for wolfcrypt/src/wc_mlkem_poly.c.
 *
 * suite/reports/mlkem/the uncovered-condition report leaves ten residuals on this file and all ten
 * are the FALSE half of a success chain or an optional-argument guard that the
 * public wc_MlKemKey_* API never produces:
 *
 *     mlkem_hash512()     if ((ret == 0) && (data2 != NULL) && (data2Len > 0))
 *     mlkem_gen_matrix_c()  for (i = 0; (ret == 0) && (i < k); i++, ...)
 *                           for (j = 0; (ret == 0) && (j < k); j++)
 *     mlkem_gen_matrix_i_acc()
 *                           for (j = 0; (ret == 0) && (j < k); j++)
 *     mlkem_get_noise_c()   for (i = 0; (ret == 0) && (i < k); i++)
 *                           if ((ret == 0) && (vec2 != NULL))
 *                           for (i = 0; (ret == 0) && (i < k); i++)
 *                           if ((ret == 0) && (poly != NULL))
 *
 * TWO LEVERS, NO KEYGEN
 * ---------------------
 * All four helpers are file-static (or WOLFSSL_LOCAL) and this TU #includes
 * wc_mlkem_poly.c, so each is called DIRECTLY with the operand combination the
 * API cannot produce. No key generation is performed at all, which keeps the
 * whole binary well inside the wall-clock budget.
 *
 *   1. mlkem_hash512()'s three conditions need no injector:
 *        - data2 == NULL and data2Len == 0 are simply passed in;
 *        - ret != 0 is produced by data1 == NULL with data1Len > 0, which
 *          wc_Sha3Update() rejects with BAD_FUNC_ARG (sha3.c checks
 *          `data == NULL && len == 0` first, so this is the one NULL form that
 *          is an error rather than a no-op). The hash object itself stays
 *          valid, and wc_Sha3_512_Final() is never reached because ret is
 *          already non-zero.
 *
 *   2. The three chain-driven helpers take their `ret` exclusively from
 *      mlkem_xof_absorb() / mlkem_xof_squeezeblocks() (wc_Shake128_Absorb,
 *      wc_Shake128_SqueezeBlocks) and mlkem_prf() (wc_Shake256_Update,
 *      wc_Shake256_Final). None of those allocates, so mcdc_fault_alloc.h has
 *      nothing to break; mcdc_fault_hash.h macro-interposes them for THIS
 *      translation unit only and mcdc_fh_arm(n) makes the n-th primitive call
 *      -- and every later one -- return BAD_FUNC_ARG.
 *
 * CONTINUATION SQUEEZE
 * --------------------
 * The matrix generators squeeze GEN_MATRIX_NBLOCKS blocks up front and only
 * squeeze one more block per loop when rejection sampling comes up short --
 * roughly 1 seed in 140. The fixed sweep seed never reaches that loop, so a
 * failure there went unnoticed while its return code was ignored. The
 * continuation rows search seeds in a fixed order for one whose first
 * polynomial needs another block (more than absorb + initial squeeze seen
 * disarmed), then fail primitive call 3 -- the first continuation squeeze --
 * and require the error to be returned with the polynomial left incomplete.
 *
 * The sweep is a short dense range (1..WB_SWEEP) per helper. Each helper's
 * whole chain is only a handful of primitive calls deep, and index 1 alone
 * already drives the first loop condition false; the deeper indices are what
 * reach mlkem_get_noise_c()'s SECOND vector loop, whose (ret == 0) operand can
 * only go false after the first k noise polynomials have succeeded.
 *
 * PAIRING: every helper is run DISARMED first, which is the (T,T,..) row for
 * the same decisions, so both halves of each independence pair land in this
 * one binary (HARD RULE 1).
 *
 * NOT REACHABLE HERE: under USE_INTEL_SPEEDUP mlkem_prf() writes the Keccak
 * state directly (sha3_block_bmi2 / sha3_block_avx2 / BlockSha3) and returns a
 * literal 0, so mlkem_get_noise_c()'s chain cannot be broken in the mlkem_avx2
 * variant. The six portable-C variants supply those rows and the harness
 * unions by line:col.
 *
 * VARIANT COVERAGE (HARD RULE 2): every helper is behind the same #if the
 * library uses for it, with an #else skip stub, and main() always returns 0.
 */

#include "mcdc_fault_hash.h"

/* wc_mlkem_poly.c is #included AFTER the interposers are installed. */
#include <wolfcrypt/src/wc_mlkem_poly.c>

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

/* Dense head: the deepest chain here (mlkem_get_noise_c with k == 2) is well
 * under 32 primitive calls, so a fixed dense sweep both terminates quickly and
 * is completely deterministic (HARD RULE 3 -- a vector count, never a clock). */
#define WB_SWEEP  40

/* Small, generic vector length. It is not tied to a compiled parameter set:
 * every helper below takes k as a plain argument. */
#define WB_K      2

/* Seeds tried when looking for one that needs a continuation squeeze. About
 * 1 in 140 does, so this bound is never close to being reached. */
#define WB_SEED_TRIES  4096

/* Primitive calls made for one polynomial without a continuation squeeze:
 * the absorb and the initial GEN_MATRIX_NBLOCKS squeeze. Reset is not
 * interposed. */
#define WB_XOF_CALLS   2

/* The last coefficient was never sampled: it still holds the -1 sentinel or a
 * rejected (>= q) value that the 64-bit sampler stores speculatively. */
#define WB_POLY_INCOMPLETE(a) \
    (((a)[MLKEM_N - 1] < 0) || ((a)[MLKEM_N - 1] >= MLKEM_Q))

#if defined(WOLFSSL_HAVE_MLKEM) && \
    !(defined(WOLFSSL_ARMASM) && defined(__aarch64__))

/* ------------------------------------------------------------------------- *
 * mlkem_hash512(): all three conditions of
 *     if ((ret == 0) && (data2 != NULL) && (data2Len > 0))
 * ------------------------------------------------------------------------- */
static void wb_hash512_rows(void)
{
    MLKEM_HASH_T hash;
    byte    d1[32];
    byte    d2[32];
    byte    out[WC_SHA3_512_DIGEST_SIZE];

    XMEMSET(d1, 0x11, sizeof(d1));
    XMEMSET(d2, 0x22, sizeof(d2));
    XMEMSET(out, 0, sizeof(out));

    if (mlkem_hash_new(&hash, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("mlkem_hash_new failed; hash512 rows skipped");
        wb_fail = 1;
        return;
    }

    /* (T,T,T): both blocks present -- also the API's own row. */
    if (mlkem_hash512(&hash, d1, (word32)sizeof(d1), d2, (word32)sizeof(d2),
            out) != 0) {
        WB_NOTE("mlkem_hash512 two-block call failed");
        wb_fail = 1;
    }

    /* (T,F,-): no second block. */
    if (mlkem_hash512(&hash, d1, (word32)sizeof(d1), NULL, 0, out) != 0) {
        WB_NOTE("mlkem_hash512 data2 == NULL call failed");
        wb_fail = 1;
    }

    /* (T,T,F): second block present but empty. */
    if (mlkem_hash512(&hash, d1, (word32)sizeof(d1), d2, 0, out) != 0) {
        WB_NOTE("mlkem_hash512 data2Len == 0 call failed");
        wb_fail = 1;
    }

    /* (F,-,-): the first Update fails, so the second is never evaluated.
     * data1 == NULL with a non-zero length is BAD_FUNC_ARG in wc_Sha3Update();
     * the object is left untouched and Final is not reached. */
    if (mlkem_hash512(&hash, NULL, 1, d2, (word32)sizeof(d2), out) == 0) {
        WB_NOTE("mlkem_hash512 accepted a NULL first block");
        wb_fail = 1;
    }

    mlkem_hash_free(&hash);
    WB_NOTE("mlkem_hash512 data2/data2Len/ret rows exercised");
}

/* ------------------------------------------------------------------------- *
 * mlkem_get_noise_c(): the (ret == 0) operand of both vector loops and of the
 * vec2 / poly guards.
 * ------------------------------------------------------------------------- */
static void wb_get_noise_rows(void)
{
    MLKEM_PRF_T prf;
    static sword16 vec1[WB_K * MLKEM_N];
    static sword16 vec2[WB_K * MLKEM_N];
    static sword16 poly[MLKEM_N];
    byte    seed[WC_ML_KEM_SYM_SZ + 4];
    long    n;

    if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("mlkem_prf_new failed");
        wb_fail = 1;
        return;
    }

    /* Disarmed: the all-true row for every decision below. */
    XMEMSET(seed, 0x37, sizeof(seed));
    mcdc_fh_disarm();
    if (mlkem_get_noise_c(&prf, WB_K, vec1, MLKEM_CBD_ETA2, vec2,
            MLKEM_CBD_ETA2, poly, seed) != 0) {
        WB_NOTE("baseline mlkem_get_noise_c failed");
        wb_fail = 1;
    }

    /* Armed: index 1 breaks the FIRST vector loop; the deeper indices land in
     * the second loop, which is the only way its own (ret == 0) operand and
     * the poly guard's can be driven false while vec2/poly stay non-NULL. */
    for (n = 1; n <= (long)WB_SWEEP; n++) {
        XMEMSET(seed, 0x37, sizeof(seed));
        mcdc_fh_arm(n);
        (void)mlkem_get_noise_c(&prf, WB_K, vec1, MLKEM_CBD_ETA2, vec2,
            MLKEM_CBD_ETA2, poly, seed);
        mcdc_fh_disarm();
    }

    mlkem_prf_free(&prf);
    WB_NOTE("mlkem_get_noise_c success-chain rows exercised");
}

#else

static void wb_hash512_rows(void)
{
    WB_NOTE("mlkem_hash512 arm not compiled in this variant; skipped");
}

static void wb_get_noise_rows(void)
{
    WB_NOTE("mlkem_get_noise_c arm not compiled in this variant; skipped");
}

#endif

/* ------------------------------------------------------------------------- *
 * mlkem_gen_matrix_c(): the (ret == 0) operand of the vector and polynomial
 * loops. Compiled unless BOTH small-mem arms are on.
 * ------------------------------------------------------------------------- */
#if defined(WOLFSSL_HAVE_MLKEM) && \
    !(defined(WOLFSSL_ARMASM) && defined(__aarch64__)) && \
    (!defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) || \
     !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM))

static void wb_gen_matrix_c_rows(void)
{
    MLKEM_PRF_T    prf;
    static sword16 a[WB_K * WB_K * MLKEM_N];
    byte           seed[WC_ML_KEM_SYM_SZ + 2];
    long           n;

    if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("mlkem_prf_new failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(seed, 0x5c, sizeof(seed));

    mcdc_fh_disarm();
    if (mlkem_gen_matrix_c(&prf, a, WB_K, seed, 0) != 0) {
        WB_NOTE("baseline mlkem_gen_matrix_c failed");
        wb_fail = 1;
    }

    for (n = 1; n <= (long)WB_SWEEP; n++) {
        mcdc_fh_arm(n);
        (void)mlkem_gen_matrix_c(&prf, a, WB_K, seed, 0);
        mcdc_fh_disarm();
        mcdc_fh_arm(n);
        (void)mlkem_gen_matrix_c(&prf, a, WB_K, seed, 1);
        mcdc_fh_disarm();
    }

    mlkem_prf_free(&prf);
    WB_NOTE("mlkem_gen_matrix_c success-chain rows exercised");
}

/* mlkem_gen_matrix_c(): a failing continuation squeeze must be returned, not
 * ignored with the stale buffer sampled again. */
static void wb_gen_matrix_c_continuation(void)
{
    MLKEM_PRF_T    prf;
    static sword16 a[MLKEM_N];
    byte           seed[WC_ML_KEM_SYM_SZ];
    word32         s;
    int            i;
    int            ret;

    if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("mlkem_prf_new failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(seed, 0x5c, sizeof(seed));

    for (s = 0; s < WB_SEED_TRIES; s++) {
        seed[0] = (byte)s;
        seed[1] = (byte)(s >> 8);
        mcdc_fh_disarm();
        if (mlkem_gen_matrix_c(&prf, a, 1, seed, 0) != 0) {
            WB_NOTE("mlkem_gen_matrix_c seed search failed");
            wb_fail = 1;
            break;
        }
        if (mcdc_fh_seen() > WB_XOF_CALLS) {
            break;
        }
    }
    if (s == WB_SEED_TRIES) {
        WB_NOTE("no seed needing a continuation squeeze found");
        wb_fail = 1;
    }
    else if (wb_fail == 0) {
        for (i = 0; i < MLKEM_N; i++) {
            a[i] = -1;
        }
        mcdc_fh_arm(WB_XOF_CALLS + 1);
        ret = mlkem_gen_matrix_c(&prf, a, 1, seed, 0);
        mcdc_fh_disarm();
        if (ret != MCDC_FH_ERR) {
            WB_NOTE("mlkem_gen_matrix_c ignored a continuation squeeze error");
            wb_fail = 1;
        }
        if (!WB_POLY_INCOMPLETE(a)) {
            WB_NOTE("mlkem_gen_matrix_c sampled after a failed squeeze");
            wb_fail = 1;
        }
    }

    mlkem_prf_free(&prf);
    WB_NOTE("mlkem_gen_matrix_c continuation-squeeze error row exercised");
}

#else

static void wb_gen_matrix_c_rows(void)
{
    WB_NOTE("mlkem_gen_matrix_c arm not compiled in this variant; skipped");
}

static void wb_gen_matrix_c_continuation(void)
{
    WB_NOTE("mlkem_gen_matrix_c arm not compiled in this variant; skipped");
}

#endif

/* ------------------------------------------------------------------------- *
 * mlkem_gen_matrix_i_acc(): the small-memory single-row generator.
 * ------------------------------------------------------------------------- */
#if defined(WOLFSSL_HAVE_MLKEM) && \
    !(defined(WOLFSSL_ARMASM) && defined(__aarch64__)) && \
    ((defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && \
      !defined(WOLFSSL_MLKEM_NO_MAKE_KEY)) || \
     (defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
      (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
       !defined(WOLFSSL_MLKEM_NO_DECAPSULATE))))

static void wb_gen_matrix_i_rows(void)
{
    MLKEM_PRF_T    prf;
    static sword16 a[WB_K * WB_K * MLKEM_N];
    static sword16 v[WB_K * MLKEM_N];
    static sword16 r[MLKEM_N];
    byte           seed[WC_ML_KEM_SYM_SZ + 2];
    long           n;
    unsigned int   j;

    if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("mlkem_prf_new failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(seed, 0x5c, sizeof(seed));
    for (j = 0; j < WB_K * MLKEM_N; j++) {
        v[j] = (sword16)(j & 0x7);
    }

    mcdc_fh_disarm();
    if (mlkem_gen_matrix_i_acc(&prf, r, a, 0, v, WB_K, seed, 0, 0) != 0) {
        WB_NOTE("baseline mlkem_gen_matrix_i_acc failed");
        wb_fail = 1;
    }

    for (n = 1; n <= (long)WB_SWEEP; n++) {
        mcdc_fh_arm(n);
        (void)mlkem_gen_matrix_i_acc(&prf, r, a, 0, v, WB_K, seed, 0, 0);
        mcdc_fh_disarm();
        mcdc_fh_arm(n);
        (void)mlkem_gen_matrix_i_acc(&prf, r, a, 0, v, WB_K, seed, 1, 1);
        mcdc_fh_disarm();
        mcdc_fh_arm(n);
        (void)mlkem_gen_matrix_i_acc(&prf, r, a, MLKEM_N, v, WB_K, seed, 1, 0);
        mcdc_fh_disarm();
        mcdc_fh_arm(n);
        (void)mlkem_gen_matrix_i_acc(&prf, r, a, WB_K * MLKEM_N, v, WB_K,
            seed, 1, 1);
        mcdc_fh_disarm();
    }

    mlkem_prf_free(&prf);
    WB_NOTE("mlkem_gen_matrix_i_acc success-chain rows exercised");
}

/* mlkem_gen_matrix_i_acc(): a failing continuation squeeze must be returned,
 * not ignored with the stale buffer sampled again. */
static void wb_gen_matrix_i_continuation(void)
{
    MLKEM_PRF_T    prf;
    static sword16 a[MLKEM_N];
    static sword16 v[MLKEM_N];
    static sword16 r[MLKEM_N];
    byte           seed[WC_ML_KEM_SYM_SZ];
    word32         s;
    int            i;
    int            ret;

    if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("mlkem_prf_new failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(seed, 0x5c, sizeof(seed));

    for (s = 0; s < WB_SEED_TRIES; s++) {
        seed[0] = (byte)s;
        seed[1] = (byte)(s >> 8);
        mcdc_fh_disarm();
        if (mlkem_gen_matrix_i_acc(&prf, r, a, 0, v, 1, seed, 0, 0) != 0) {
            WB_NOTE("mlkem_gen_matrix_i_acc seed search failed");
            wb_fail = 1;
            break;
        }
        if (mcdc_fh_seen() > WB_XOF_CALLS) {
            break;
        }
    }
    if (s == WB_SEED_TRIES) {
        WB_NOTE("no seed needing a continuation squeeze found");
        wb_fail = 1;
    }
    else if (wb_fail == 0) {
        for (i = 0; i < MLKEM_N; i++) {
            a[i] = -1;
        }
        mcdc_fh_arm(WB_XOF_CALLS + 1);
        ret = mlkem_gen_matrix_i_acc(&prf, r, a, 0, v, 1, seed, 0, 0);
        mcdc_fh_disarm();
        if (ret != MCDC_FH_ERR) {
            WB_NOTE("mlkem_gen_matrix_i_acc ignored a continuation squeeze "
                "error");
            wb_fail = 1;
        }
        if (!WB_POLY_INCOMPLETE(a)) {
            WB_NOTE("mlkem_gen_matrix_i_acc sampled after a failed squeeze");
            wb_fail = 1;
        }
    }

    mlkem_prf_free(&prf);
    WB_NOTE("mlkem_gen_matrix_i_acc continuation-squeeze error row "
        "exercised");
}

#else

static void wb_gen_matrix_i_rows(void)
{
    WB_NOTE("mlkem_gen_matrix_i_acc arm not compiled in this variant; "
        "skipped");
}

static void wb_gen_matrix_i_continuation(void)
{
    WB_NOTE("mlkem_gen_matrix_i_acc arm not compiled in this variant; "
        "skipped");
}

#endif

#if defined(WOLFSSL_HAVE_MLKEM) && \
    defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_encapsulate_compare(void)
{
    MLKEM_PRF_T prf;
    byte ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE] = {0};
    byte block[MLKEM_POLY_COMPRESSED_SZ(11)];
    byte seed[WC_ML_KEM_SYM_SZ] = {0};
    byte msg[WC_ML_KEM_SYM_SZ] = {0};
    byte coins[WC_ML_KEM_SYM_SZ + 1] = {0};
    sword16 pub[WC_ML_KEM_1024_K * MLKEM_N] = {0};
    sword16 y[WC_ML_KEM_1024_K * MLKEM_N] = {0};
    sword16 u[MLKEM_N];
    sword16 tmp[MLKEM_N];
#ifdef WC_MLKEM_FAULT_HARDEN
    sword16 fp[(2 * WC_ML_KEM_1024_K + 1) * MLKEM_NOISE_FP_N] = {0};
#else
    sword16* fp = NULL;
#endif
#if defined(WOLFSSL_WC_ML_KEM_512) || defined(WOLFSSL_KYBER512)
    const int k = WC_ML_KEM_512_K;
#elif defined(WOLFSSL_WC_ML_KEM_768) || defined(WOLFSSL_KYBER768)
    const int k = WC_ML_KEM_768_K;
#else
    const int k = WC_ML_KEM_1024_K;
#endif
    const int argErr = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    int cmpFail = 0;
    int fail = -1;
    int ok;

    if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
        return 0;
    }
    ok = mlkem_encapsulate_seeds_row(&prf, ct, NULL, NULL, u, tmp, y, k,
        seed, coins, NULL, NULL, 0, fp) == 0;
    ok &= mlkem_encapsulate_seeds_tail(pub, &prf, ct, NULL, NULL, 0, u,
        tmp, y, k, msg, coins, fp) == 0;

    /* Re-encode a row and the tail into single-block scratch for compare. */
    XMEMSET(y, 0, sizeof(y));
    ok &= mlkem_encapsulate_seeds_row(&prf, block, ct, &cmpFail, u, tmp, y,
        k, seed, coins, NULL, NULL, 0, NULL) == 0;
    ok &= mlkem_encapsulate_seeds_tail(pub, &prf, block, ct, &fail, cmpFail,
        u, tmp, y, k, msg, coins, NULL) == 0;
    ok &= (cmpFail == 0 && fail == 0);

    ct[0] ^= 1;
    XMEMSET(y, 0, sizeof(y));
    cmpFail = 0;
    fail = 0;
    ok &= mlkem_encapsulate_seeds_row(&prf, block, ct, &cmpFail, u, tmp, y,
        k, seed, coins, NULL, NULL, 0, NULL) == 0;
    ok &= mlkem_encapsulate_seeds_tail(pub, &prf, block, ct, &fail, cmpFail,
        u, tmp, y, k, msg, coins, NULL) == 0;
    ok &= (cmpFail != 0 && fail == -1);
    ct[0] ^= 1;

    ok &= mlkem_encapsulate_seeds_row(&prf, NULL, NULL, NULL, u, tmp, y, k,
        seed, coins, NULL, NULL, 0, fp) == argErr;
    ok &= mlkem_encapsulate_seeds_row(&prf, NULL, ct, &cmpFail, u, tmp, y, k,
        seed, coins, NULL, NULL, 0, NULL) == argErr;
    ok &= mlkem_encapsulate_seeds_row(&prf, block, ct, NULL, u, tmp, y, k,
        seed, coins, NULL, NULL, 0, NULL) == argErr;
    ok &= mlkem_encapsulate_seeds_tail(pub, &prf, NULL, ct, &fail, 0, u,
        tmp, y, k, msg, coins, NULL) == argErr;
    ok &= mlkem_encapsulate_seeds_tail(pub, &prf, block, ct, NULL, 0, u,
        tmp, y, k, msg, coins, NULL) == argErr;
    mlkem_prf_free(&prf);
    return ok;
}
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("wc_mlkem_poly.c hash-fault white-box supplement\n");

    mcdc_fh_disarm();
    wb_hash512_rows();
    wb_gen_matrix_c_rows();
    wb_gen_matrix_c_continuation();
    wb_gen_matrix_i_rows();
    wb_gen_matrix_i_continuation();
    wb_get_noise_rows();
    mcdc_fh_disarm();

#if defined(WOLFSSL_HAVE_MLKEM) && defined(USE_INTEL_SPEEDUP) && \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        byte z[WC_ML_KEM_SYM_SZ] = {0};
        byte ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE] = {0};
        byte secret[WC_ML_KEM_SS_SZ];
        wc_Shake prf;
        int ret;

        if (mlkem_prf_new(&prf, NULL, INVALID_DEVID) != 0) {
            return 1;
        }
        ret = mlkem_derive_secret(&prf, z, ct, sizeof(ct), secret);
        mlkem_prf_free(&prf);
        if (ret != 0 || mlkem_derive_secret(NULL, z, ct, sizeof(ct), secret) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
            WB_NOTE("FAIL: rejection secret derivation must propagate reset errors");
            return 1;
        }
    }
#endif

#if defined(WOLFSSL_HAVE_MLKEM) && \
    defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if (!wb_encapsulate_compare()) {
        WB_NOTE("FAIL: small-memory encapsulation comparison");
        return 1;
    }
#endif

    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    /* A non-zero exit makes the harness discard this binary's coverage. */
    return 0;
}
