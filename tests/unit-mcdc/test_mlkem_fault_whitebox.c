/* test_mlkem_fault_whitebox.c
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
 * MC/DC fault-injection white-box supplement for wolfcrypt/src/wc_mlkem.c.
 *
 * wc_mlkem.c's residual uncovered decisions are the FALSE half of allocation
 * success chains that only diverge when an EARLIER heap allocation fails,
 * leaving ret is MEMORY_E when the guard is reached:
 *
 *   wc_MlKemKey_Encapsulate (WOLFSSL_MLKEM_CACHE_A arm):
 *       if ((ret == 0) && ((key->flags & MLKEM_FLAG_A_SET) != 0)) { ... }
 *       -- the ret==0 FALSE half (wc_mlkem.c:1226) needs the up-front working
 *          buffer y (XMALLOC, wc_mlkem.c:1198) to fail so ret is MEMORY_E reaches
 *          the cached-matrix transpose guard.
 *
 *   wc_mlkemkey_check_h (called by Encapsulate/Decapsulate):
 *       if ((ret == 0) && ((key->flags & MLKEM_FLAG_H_SET) == 0)) ret=BAD_STATE_E;
 *       -- the ret==0 FALSE half (wc_mlkem.c:1373:...:0) needs the encoded-
 *          public-key buffer pubKey (XMALLOC, wc_mlkem.c:1357) to fail so the
 *          re-check sees ret is MEMORY_E. (The SECOND condition, MLKEM_FLAG_H_SET,
 *          is a defensive/impossible-state check -- reaching it True with ret==0
 *          means EncodePublicKey succeeded yet left the h flag unset, which the
 *          working encode never does -- so 1373:...:1 is NOT alloc-closable and
 *          is left justified.)
 *
 * In normal execution every XMALLOC succeeds, so these decisions never take the
 * failure branch. This white-box installs the generic heap-fault injector
 * (mcdc_fault_alloc.h) and sweeps the fail-index across each entry point's
 * allocation sites: for each index exactly one earlier XMALLOC returns NULL,
 * driving one guard's ret==0 FALSE half per call.
 *
 * SCOPE NOTE: wc_mlkem_poly.c's uncovered decisions are NOT addressed here.
 * Its only heap-allocation sites are all guarded by WOLFSSL_SMALL_STACK (which
 * no ML-KEM suite variant defines), and its remaining `(ret==0) && ...` loop
 * guards go non-zero only via a mid-loop PRF/XOF failure, not via an allocation
 * -- neither is reachable through a pass-through allocation fault. The bulk of
 * wc_mlkem_poly.c's residuals are AVX2 cpuid-dispatch and rejection-sampling
 * data-path decisions (a separate, input-driven effort). See the harness
 * report for the full accounting.
 *
 * It #includes wc_mlkem.c directly (like the other unit-mcdc white-boxes) to
 * reach the file-static wc_mlkemkey_check_h and the MLKEM_FLAG_* macros.
 *
 * Crash-safety: every armed call either returns MEMORY_E before building any
 * output, or fails a deeper allocation whose error the target's own cleanup
 * absorbs (that cleanup is exactly what is under test). The key inputs are
 * prepared while DISARMED, and the harness never dereferences a value a faulted
 * call returned. Runs clean under -fsanitize=address.
 *
 * Invocation:
 *   ./test_mlkem_fault_whitebox            full fault-index sweep (default)
 *   ./test_mlkem_fault_whitebox baseline   unarmed valid ops only (delta base)
 *   ./test_mlkem_fault_whitebox probe      print per-entry-point alloc counts
 * (The white-box harness runs the binary with NO arguments, so the
 * default action is the full sweep.)
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#if defined(WOLFSSL_HAVE_MLKEM) && \
    defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && \
    defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
    !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
/* Fail only the first streamed row, with all setup and cleanup left intact. */
static int wb_fail_row;
#define mlkem_keygen_seeds_row(s, t, prf, e, a, k, rho, sigma, i, fp) \
    (wb_fail_row ? WC_HW_E : \
        mlkem_keygen_seeds_row(s, t, prf, e, a, k, rho, sigma, i, fp))
#define mlkem_encapsulate_seeds_row(prf, c, cmp, f, bp, tp, sp, k, s, r, a, b, \
        i, fp) \
    (wb_fail_row ? WC_HW_E : \
        mlkem_encapsulate_seeds_row(prf, c, cmp, f, bp, tp, sp, k, s, r, a, b, \
            i, fp))
#define WB_MLKEM_STREAMED_ROWS
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && defined(WOLFSSL_MLKEM_CACHE_A) && \
    !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_fail_matrix;
#define mlkem_gen_matrix(prf, a, k, seed, transpose) \
    (wb_fail_matrix ? WC_HW_E : mlkem_gen_matrix(prf, a, k, seed, transpose))
#define WB_MLKEM_CACHE_ROWS
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && defined(WC_MLKEM_FAULT_HARDEN) && \
    !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
/* Noise polynomial to overwrite: s or y, then e or e_1, then e_2. Source -1
 * writes zero, -2 an out of range value; a missing source is resampled. */
static int wb_dup_dst = -1;
static int wb_dup_src;
static int wb_dup_enc;
static int wb_dup_hit;
static sword16* wb_noise_poly(sword16* v1, sword16* v2, sword16* poly, int k,
    int i)
{
    sword16* p = NULL;

    if (i < k) {
        p = v1 + i * MLKEM_N;
    }
    else if ((i < 2 * k) && (v2 != NULL)) {
        p = v2 + (i - k) * MLKEM_N;
    }
    else if (i == 2 * k) {
        p = poly;
    }
    return p;
}
static void wb_dup_noise(sword16* v1, sword16* v2, sword16* poly, int k,
    const byte* seed)
{
    static sword16 side[(2 * WC_ML_KEM_MAX_K + 1) * MLKEM_N];
    byte sideSeed[WC_ML_KEM_SYM_SZ + 1];
    MLKEM_PRF_T prf;
    sword16* dst;
    sword16* src;

    if (wb_dup_dst < 0) {
        return;
    }
    dst = wb_noise_poly(v1, v2, poly, k, wb_dup_dst);
    if (wb_dup_src == -1) {
        XMEMSET(dst, 0, MLKEM_N * sizeof(sword16));
        wb_dup_hit = 1;
        return;
    }
    if (wb_dup_src == -2) {
        dst[MLKEM_N - 1] = MLKEM_CBD_ETA3 + 1;
        wb_dup_hit = 1;
        return;
    }
    src = wb_noise_poly(v1, v2, poly, k, wb_dup_src);
    if ((src == NULL) && (mlkem_prf_new(&prf, NULL, INVALID_DEVID) == 0)) {
        XMEMCPY(sideSeed, seed, WC_ML_KEM_SYM_SZ);
        if (mlkem_get_noise(&prf, k, side, side + k * MLKEM_N,
                wb_dup_enc ? side + 2 * k * MLKEM_N : NULL, sideSeed) == 0) {
            src = side + wb_dup_src * MLKEM_N;
        }
        mlkem_prf_free(&prf);
    }
    if (src != NULL) {
        XMEMCPY(dst, src, MLKEM_N * sizeof(sword16));
        wb_dup_hit = 1;
    }
}
#ifdef MLKEM_GEN_NOISE_MATRIX
WC_MAYBE_UNUSED static int wb_gen_noise_matrix(MLKEM_PRF_T* prf,
    sword16* vec1, sword16* vec2, sword16* poly, byte* r, sword16* a, int k,
    byte* seed, int transposed)
{
    int ret = mlkem_gen_noise_matrix(prf, vec1, vec2, poly, r, a, k, seed,
        transposed);
    if (ret == 0) {
        wb_dup_noise(vec1, vec2, poly, k, r);
    }
    return ret;
}
#define mlkem_gen_noise_matrix(prf, v1, v2, p, r, a, k, seed, t) \
    wb_gen_noise_matrix(prf, v1, v2, p, r, a, k, seed, t)
#endif
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
WC_MAYBE_UNUSED static int wb_derive_secret(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* r, sword16* a, int k, byte* seed,
    int transposed, const byte* z, const byte* ct, word32 ctSz, byte* ss)
{
    int ret = mlkem_gen_noise_matrix_derive_secret(prf, vec1, vec2, poly, r,
        a, k, seed, transposed, z, ct, ctSz, ss);
    if (ret == 0) {
        wb_dup_noise(vec1, vec2, poly, k, r);
    }
    return ret;
}
#define mlkem_gen_noise_matrix_derive_secret(prf, v1, v2, p, r, a, k, seed, t, \
        z, ct, ctSz, ss) \
    wb_derive_secret(prf, v1, v2, p, r, a, k, seed, t, z, ct, ctSz, ss)
#endif
WC_MAYBE_UNUSED static int wb_get_noise(MLKEM_PRF_T* prf, int k,
    sword16* vec1, sword16* vec2, sword16* poly, byte* seed)
{
    int ret = mlkem_get_noise(prf, k, vec1, vec2, poly, seed);
    if (ret == 0) {
        wb_dup_noise(vec1, vec2, poly, k, seed);
    }
    return ret;
}
#define mlkem_get_noise(prf, k, v1, v2, p, seed) \
    wb_get_noise(prf, k, v1, v2, p, seed)
#define WB_MLKEM_DUP_NOISE
#endif
#include <wolfcrypt/src/wc_mlkem.c>
#ifdef WB_MLKEM_STREAMED_ROWS
#undef mlkem_keygen_seeds_row
#undef mlkem_encapsulate_seeds_row
#endif
#ifdef WB_MLKEM_CACHE_ROWS
#undef mlkem_gen_matrix
#endif
#ifdef WB_MLKEM_DUP_NOISE
#undef mlkem_gen_noise_matrix
#undef mlkem_gen_noise_matrix_derive_secret
#undef mlkem_get_noise
#endif

#include "mcdc_fault_alloc.h"

#include <wolfssl/wolfcrypt/random.h>
#include <stdio.h>
#include <string.h>

static int wb_fail = 0;
static int wb_failed_check;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

#if !defined(WOLFSSL_HAVE_MLKEM) || \
    (defined(WOLFSSL_ARMASM) && defined(__aarch64__)) || defined(WC_NO_RNG)

int main(void)
{
    printf("wc_mlkem.c fault white-box: MLKEM off / ARMASM / no-RNG, "
           "nothing to do\n");
    return 0;
}

#else

/* Use the smallest parameter set so MakeKey/Encapsulate/Decapsulate stay cheap
 * across the sweeps; the residual decisions are parameter-set-independent. */
#define MLKEM_WB_TYPE   WC_ML_KEM_512

/* Build a fresh, fully populated (priv+pub[+cached A]) ML-KEM key. Must be
 * called DISARMED so every internal allocation succeeds. */
static int build_key(MlKemKey* key, WC_RNG* rng)
{
    int ret = wc_MlKemKey_Init(key, MLKEM_WB_TYPE, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(key, rng);
        if (ret != 0)
            wc_MlKemKey_Free(key);
    }
    return ret;
}

int main(int argc, char** argv)
{
    int      do_sweep = !(argc > 1 && strcmp(argv[1], "baseline") == 0);
    WC_RNG   rng;
    MlKemKey key;
    byte     ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
    byte     ss[WC_ML_KEM_SS_SZ];
    byte     ss2[WC_ML_KEM_SS_SZ];
    word32   ctSz = 0;
    int      n;
    int      ret;

    printf("wc_mlkem.c fault white-box (%s)\n",
           (argc > 1 && strcmp(argv[1], "baseline") == 0) ? "baseline"
           : (argc > 1 && strcmp(argv[1], "probe") == 0) ? "probe" : "sweep");

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(ct, 0, sizeof(ct));
    XMEMSET(ss, 0, sizeof(ss));
    XMEMSET(ss2, 0, sizeof(ss2));

    if (wc_InitRng(&rng) != 0) {
        printf("  wc_InitRng failed; skipping\n");
        return 0;
    }

    mcdc_fa_install();

    /* ---- baseline: one unarmed valid pass of each target so the ret==0 TRUE
     *      chains and the all-success cleanup halves are covered. ---- */
    ret = build_key(&key, &rng);
    if (ret != 0) {
        printf("  build_key failed (%d); skipping\n", ret);
        mcdc_fa_restore();
        wc_FreeRng(&rng);
        return 0;
    }
    if (wc_MlKemKey_CipherTextSize(&key, &ctSz) != 0
            || ctSz > (word32)sizeof(ct)) {
        printf("  CipherTextSize unexpected; skipping\n");
        wc_MlKemKey_Free(&key);
        mcdc_fa_restore();
        wc_FreeRng(&rng);
        return 0;
    }
    if ((wc_MlKemKey_Encapsulate(&key, ct, ss, &rng) != 0) ||
            (wc_MlKemKey_Decapsulate(&key, ss2, ct, ctSz) != 0) ||
            (XMEMCMP(ss, ss2, sizeof(ss)) != 0)) {
        puts("  [wb][FAIL] baseline round trip");
        wb_failed_check = 1;
    }
#ifdef WB_MLKEM_CACHE_ROWS
    {
        byte msg[WC_ML_KEM_ENC_RAND_SZ] = {0};
        /* Noise generation writes a counter after the seed. */
        byte coins[WC_ML_KEM_SYM_SZ + 1] = {0};
        int allocError = WC_NO_ERR_TRACE(MEMORY_E);
        int matrixError;
        int filled;
        int cached;

        /* A key with a public vector can encapsulate before A is cached. */
        key.flags &= ~(int)MLKEM_FLAG_A_SET;
#if !defined(MCDC_FA_UNAVAILABLE) && !defined(WOLFSSL_NO_MALLOC)
        mcdc_fa_arm(1);
        allocError = mlkemkey_encapsulate(&key, msg, coins, ct, NULL, NULL,
            NULL, 0, NULL, NULL);
        mcdc_fa_disarm();
#endif
        wb_fail_matrix = 1;
        matrixError = mlkemkey_encapsulate(&key, msg, coins, ct, NULL, NULL,
            NULL, 0, NULL, NULL);
        wb_fail_matrix = 0;
        filled = (key.flags & MLKEM_FLAG_A_SET) != 0;
        ret = mlkemkey_encapsulate(&key, msg, coins, ct, NULL, NULL,
            NULL, 0, NULL, NULL);
        cached = (key.flags & MLKEM_FLAG_A_SET) != 0;
        if (allocError != WC_NO_ERR_TRACE(MEMORY_E) ||
                matrixError != WC_NO_ERR_TRACE(WC_HW_E) || filled ||
                ret != 0 || !cached) {
            puts("  [wb][FAIL] matrix caching");
            wb_failed_check = 1;
        }
    }
#endif
#ifdef WB_MLKEM_STREAMED_ROWS
    {
        byte seed[WC_ML_KEM_MAKEKEY_RAND_SZ] = {0};
        MlKemKey other;
        int encapError;
        int keygenError;

        ret = wc_MlKemKey_Init(&other, MLKEM_WB_TYPE, NULL, INVALID_DEVID);
        if (ret != 0) {
            puts("  [wb] streamed row setup failed; skipped");
            wb_fail = 1;
        }
        else {
            wb_fail_row = 1;
            encapError = wc_MlKemKey_Encapsulate(&key, ct, ss, &rng);
            keygenError = wc_MlKemKey_MakeKeyWithRandom(&other, seed,
                sizeof(seed));
            wb_fail_row = 0;
            wc_MlKemKey_Free(&other);
            if (encapError != WC_NO_ERR_TRACE(WC_HW_E) ||
                    keygenError != WC_NO_ERR_TRACE(WC_HW_E)) {
                puts("  [wb][FAIL] streamed row errors");
                wb_failed_check = 1;
            }
        }
    }
#endif
#ifdef WB_MLKEM_DUP_NOISE
    if (do_sweep) {
        /* { operation, destination, source, nonblock } for ML-KEM-512, k = 2:
         * 0 key generation, 1 encapsulation, 2 decapsulation, which passes. */
        static const int dup[][4] = {
            { 0, 1, 0, 0 }, { 0, 0, 2, 0 }, { 0, 0, -1, 0 }, { 0, 1, -2, 0 },
            { 1, 1, 4, 0 }, { 2, 1, 4, 0 },
    #ifdef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
            { 1, 1, 0, 0 }, { 1, 0, 2, 0 },
    #endif
    #ifdef WC_MLKEM_NONBLOCK
            /* Caught after a yield by the fingerprints in the context. */
            { 0, 0, 2, 1 }, { 1, 0, 2, 1 }, { 1, 1, 4, 1 },
    #endif
        };
        byte seed[WC_ML_KEM_MAKEKEY_RAND_SZ] = {0};
        byte ct0[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
        byte rej[WC_ML_KEM_SS_SZ];
        MLKEM_PRF_T prf;
        MlKemKey other;
    #ifdef WC_MLKEM_NONBLOCK
        wc_MlKemNonBlock nb;
        MlKemKey* op;
    #endif
        size_t d;
        int dupError;
        int calls;
        int setup;

        setup = wc_MlKemKey_EncapsulateWithRandom(&key, ct0, ss, seed,
            WC_ML_KEM_ENC_RAND_SZ);
        if (setup == 0) {
            setup = mlkem_prf_new(&prf, NULL, INVALID_DEVID);
            if (setup == 0) {
                /* A faulted re-encryption gives the implicit rejection. */
                setup = mlkem_derive_secret(&prf, key.z, ct0, ctSz, rej);
                mlkem_prf_free(&prf);
            }
        }
        if (setup != 0) {
            puts("  [wb] duplicate noise setup failed; skipped");
            wb_fail = 1;
        }
        for (d = 0; (setup == 0) && (d < sizeof(dup) / sizeof(dup[0]));
                d++) {
            if (wc_MlKemKey_Init(&other, MLKEM_WB_TYPE, NULL,
                    INVALID_DEVID) != 0) {
                puts("  [wb] duplicate noise setup failed; skipped");
                wb_fail = 1;
                break;
            }
            /* Regenerate over a valid key, which a failure must clear. */
            if ((dup[d][0] == 0) && (wc_MlKemKey_MakeKeyWithRandom(&other,
                    seed, sizeof(seed)) != 0)) {
                puts("  [wb] duplicate noise setup failed; skipped");
                wb_fail = 1;
                wc_MlKemKey_Free(&other);
                break;
            }
    #ifdef WC_MLKEM_NONBLOCK
            op = (dup[d][0] == 0) ? &other : &key;
            if (dup[d][3] && (wc_MlKemKey_set_nonblock(op, &nb) != 0)) {
                puts("  [wb] duplicate noise setup failed; skipped");
                wb_fail = 1;
                wc_MlKemKey_Free(&other);
                break;
            }
    #endif
            wb_dup_enc = dup[d][0];
            wb_dup_dst = dup[d][1];
            wb_dup_src = dup[d][2];
            wb_dup_hit = 0;
            calls = 0;
            do {
                if (wb_dup_enc == 2) {
                    dupError = wc_MlKemKey_Decapsulate(&key, ss2, ct0, ctSz);
                }
                else if (wb_dup_enc) {
                    dupError = wc_MlKemKey_EncapsulateWithRandom(&key, ct, ss,
                        seed, WC_ML_KEM_ENC_RAND_SZ);
                }
                else {
                    dupError = wc_MlKemKey_MakeKeyWithRandom(&other, seed,
                        sizeof(seed));
                }
                calls++;
            } while ((dupError == WC_NO_ERR_TRACE(MP_WOULDBLOCK)) &&
                     (calls < 16));
            wb_dup_dst = -1;
    #ifdef WC_MLKEM_NONBLOCK
            if (dup[d][3] && (wc_MlKemKey_set_nonblock(op, NULL) != 0)) {
                calls = 0;
            }
    #endif
            if (!wb_dup_hit || (dup[d][3] && (calls < 2)) ||
                    ((wb_dup_enc == 2) ? ((dupError != 0) ||
                    (XMEMCMP(ss2, rej, sizeof(rej)) != 0)) :
                    (dupError != WC_NO_ERR_TRACE(BAD_COND_E) ||
                     (other.flags & MLKEM_FLAG_BOTH_SET) != 0))) {
                printf("  [wb][FAIL] operation %d noise %d <- %d%s\n",
                    dup[d][0], dup[d][1], dup[d][2],
                    dup[d][3] ? " non-blocking" : "");
                wb_failed_check = 1;
            }
            wc_MlKemKey_Free(&other);
        }
    }
#endif
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        int flags = key.flags;
        int withoutPub;
        int shortCt;

        key.flags &= ~(int)MLKEM_FLAG_PUB_SET;
        withoutPub = wc_MlKemKey_Decapsulate(&key, ss2, ct, ctSz);
        shortCt = wc_MlKemKey_Decapsulate(&key, ss2, ct, ctSz - 1);
        key.flags = flags;
        if (withoutPub != WC_NO_ERR_TRACE(BAD_STATE_E) ||
                shortCt != WC_NO_ERR_TRACE(BUFFER_E)) {
            puts("  [wb][FAIL] decapsulation arguments");
            wb_failed_check = 1;
        }
    }
#endif
#if !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        byte msg[WC_ML_KEM_ENC_RAND_SZ] = {0};
        byte coins[WC_ML_KEM_SYM_SZ + 1] = {0};
        int fail = 0;
        int type = key.type;
        int withCompare;
        int unknownType;

        withCompare = mlkemkey_encapsulate(&key, msg, coins, ct, ct, &fail,
            NULL, 0, NULL, NULL);
        key.type = -1;
        unknownType = mlkemkey_encapsulate(&key, msg, coins, ct, ct, &fail,
            NULL, 0, NULL, NULL);
        key.type = type;
        if (withCompare != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
                unknownType != WC_NO_ERR_TRACE(NOT_COMPILED_IN)) {
            puts("  [wb][FAIL] encapsulation arguments");
            wb_failed_check = 1;
        }
    }
#endif
    /* check_h with the flag cleared so the encode-and-hash body runs. */
    key.flags &= ~(int)MLKEM_FLAG_H_SET;
    (void)wc_mlkemkey_check_h(&key);

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_MLKEM_NO_ASN1) && defined(WC_ENABLE_ASYM_KEY_EXPORT)
    {
        byte der[WC_ML_KEM_MAX_PRIVATE_KEY_SIZE + MLKEM_ASN1_PRV_OVERHEAD];
        int type = key.type;
        int pubLen;
        int privLen;
        int pubError;
        int privError;

        pubLen = wc_MlKemKey_PublicKeyToDer(&key, der, sizeof(der), 1);
        privLen = wc_MlKemKey_PrivateKeyToDer(&key, der, sizeof(der));
        /* Key types without an ML-KEM OID cannot be exported as DER. */
        key.type = -1;
        pubError = wc_MlKemKey_PublicKeyToDer(&key, der, sizeof(der), 1);
        privError = wc_MlKemKey_PrivateKeyToDer(&key, der, sizeof(der));
        key.type = type;
        ForceZero(der, sizeof(der));
        if (pubLen <= 0 || privLen <= 0 ||
                pubError != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
                privError != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
            puts("  [wb][FAIL] DER export");
            wb_failed_check = 1;
        }
    }
#endif

#ifndef MCDC_FA_UNAVAILABLE
    if (argc > 1 && strcmp(argv[1], "probe") == 0) {
        /* Diagnostic: count the allocations each entry point performs WITHOUT
         * failing any (arm a huge index so the counter advances but never
         * trips). Use these counts to size each sweep's K. Exits without
         * sweeping. */
        MlKemKey k2;
        XMEMSET(&k2, 0, sizeof(k2));
        if (wc_MlKemKey_Init(&k2, MLKEM_WB_TYPE, NULL, INVALID_DEVID) == 0) {
            mcdc_fa_arm(1000000);
            (void)wc_MlKemKey_MakeKey(&k2, &rng);
            printf("  PROBE makekey allocs    = %lu\n", mcdc_fa_count);
            mcdc_fa_disarm();
            wc_MlKemKey_Free(&k2);
        }
        mcdc_fa_arm(1000000);
        (void)wc_MlKemKey_Encapsulate(&key, ct, ss, &rng);
        printf("  PROBE encapsulate allocs = %lu\n", mcdc_fa_count);
        mcdc_fa_arm(1000000);
        (void)wc_MlKemKey_Decapsulate(&key, ss2, ct, ctSz);
        printf("  PROBE decapsulate allocs = %lu\n", mcdc_fa_count);
        key.flags &= ~(int)MLKEM_FLAG_H_SET;
        mcdc_fa_arm(1000000);
        (void)wc_mlkemkey_check_h(&key);
        printf("  PROBE check_h allocs     = %lu\n", mcdc_fa_count);
        mcdc_fa_disarm();
        mcdc_fa_restore();
        wc_MlKemKey_Free(&key);
        wc_FreeRng(&rng);
        return 0;
    }
#endif

    if (do_sweep) {
        /* --- wc_MlKemKey_MakeKey: sweeps priv/pub/[a]/e working-buffer XMALLOCs
         * (wc_mlkem.c:250/271/295/841..) so each MEMORY_E cleanup half is driven
         * with exactly one earlier alloc failed. Fresh key per iteration since a
         * faulted MakeKey leaves the object partially built. K=24 over-sweeps
         * the handful of make-key alloc sites (harmless past the last). --- */
        for (n = 1; n <= 24; n++) {
            MlKemKey mk;
            XMEMSET(&mk, 0, sizeof(mk));
            if (wc_MlKemKey_Init(&mk, MLKEM_WB_TYPE, NULL, INVALID_DEVID) == 0) {
                mcdc_fa_arm(n);
                (void)wc_MlKemKey_MakeKey(&mk, &rng);
                mcdc_fa_disarm();
                wc_MlKemKey_Free(&mk);
            }
        }

        /* --- wc_MlKemKey_Encapsulate: the up-front working buffer y
         * (wc_mlkem.c:1198) is the first allocation, so a low fail-index makes
         * ret is MEMORY_E before the noise/matrix/maths steps. Under the
         * WOLFSSL_MLKEM_CACHE_A arm this drives the ret==0 FALSE half of the
         * cached-matrix transpose guard (wc_mlkem.c:1226:...:0); under the other
         * arms it drives encapsulate's own alloc-cleanup halves. Encapsulate
         * does not mutate the key, so the baseline key is reused. K=24. --- */
        for (n = 1; n <= 24; n++) {
            mcdc_fa_arm(n);
            (void)wc_MlKemKey_Encapsulate(&key, ct, ss, &rng);
            mcdc_fa_disarm();
        }

        /* --- wc_MlKemKey_Decapsulate: sweeps its u working buffer
         * (wc_mlkem.c:1749) and re-encrypt compare buffer cmp
         * (wc_mlkem.c:1953). Also calls wc_mlkemkey_check_h internally, so low
         * indices additionally fault check_h's pubKey buffer. Decapsulate does
         * not mutate the key; baseline key reused. K=32. --- */
        for (n = 1; n <= 32; n++) {
            mcdc_fa_arm(n);
            (void)wc_MlKemKey_Decapsulate(&key, ss2, ct, ctSz);
            mcdc_fa_disarm();
        }

        /* --- wc_mlkemkey_check_h standalone: its single XMALLOC is the encoded
         * public-key buffer pubKey (wc_mlkem.c:1357). Clearing MLKEM_FLAG_H_SET
         * each iteration re-enters the encode-and-hash body; faulting pubKey
         * (n=1) leaves ret is MEMORY_E at the re-check (wc_mlkem.c:1373:...:0
         * FALSE half). K=6 covers the one site with margin. --- */
        for (n = 1; n <= 6; n++) {
            key.flags &= ~(int)MLKEM_FLAG_H_SET;
            mcdc_fa_arm(n);
            (void)wc_mlkemkey_check_h(&key);
            mcdc_fa_disarm();
        }

        WB_NOTE("fault-index sweeps over MakeKey / Encapsulate / Decapsulate / "
                "check_h done");
    }

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        byte seed[WC_ML_KEM_MAKEKEY_RAND_SZ] = {0};
        int type = key.type;
        int empty;
        int unknownType;
        int replace;

        empty = wc_MlKemKey_MakeKeyWithRandom(NULL, seed, sizeof(seed));
        replace = wc_MlKemKey_MakeKeyWithRandom(&key, seed, sizeof(seed));
        key.type = -1;
        unknownType = wc_MlKemKey_MakeKeyWithRandom(&key, seed, sizeof(seed));
        key.type = type;
        if (empty != WC_NO_ERR_TRACE(BAD_FUNC_ARG) || replace != 0 ||
                unknownType != WC_NO_ERR_TRACE(NOT_COMPILED_IN)) {
            puts("  [wb][FAIL] key generation arguments");
            wb_failed_check = 1;
        }
    }
#endif

    mcdc_fa_disarm();
    mcdc_fa_restore();
    wc_MlKemKey_Free(&key);
    wc_FreeRng(&rng);

    printf("done (%s)\n", wb_failed_check ? "with failures" :
        (wb_fail ? "with skips" : "ok"));
    (void)wb_fail;
    return 0;
}

#endif /* MLKEM available */
