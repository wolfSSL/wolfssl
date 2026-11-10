/* test_random_ctr_fault_whitebox.c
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

/* White-box allocation-failure sweep of the AES CTR_DRBG (WOLFSSL_DRBG_CTR)
 * in wolfcrypt/src/random.c.
 *
 * Every heap allocation behind a CTR_DRBG WC_RNG and its known-answer test
 * succeeds in a normal run, so no other test reaches their failure arms:
 *
 *   _InitRng()                  the DRBG_CTR state, the health-test scratch
 *                               state (WOLFSSL_SMALL_STACK_CACHE), the next
 *                               seed buffer and the seed (WOLFSSL_SMALL_STACK)
 *   Ctr_DRBG_HealthTestLocal()  the KAT state (no WOLFSSL_SMALL_STACK_CACHE;
 *                               heap under WOLFSSL_SMALL_STACK, GCM_TABLE or
 *                               WC_AES_BITSLICED)
 *   wc_RNG_HealthTest_CTR_ex()  the KAT state (as above)
 *
 * mcdc_fault_alloc.h fails the n-th and every later allocation.  Each sweep
 * first counts the allocations an unarmed call makes, then fails each one in
 * turn, so every allocation site on the path has its failure arm run.  For
 * each failed call it checks:
 *   - the call reports the failure (a nonzero return), and for the WC_RNG
 *     leaves no state pointer behind for wc_FreeRng() to free;
 *   - nothing is leaked and nothing freed twice, by a live-allocation count
 *     kept by the allocator below, across the call and a wc_FreeRng() after
 *     it (which must be safe on a WC_RNG whose initialization failed);
 * and that the unarmed call succeeds and gives the right answer.
 *
 * Which sites exist depends on the build, so a build with none (no malloc, or
 * static memory) reports a skip, as does HAVE_INTEL_RDRAND, whose WC_RNG
 * bypasses the DRBG and allocates nothing.  The smoke workflow builds this with
 * WOLFSSL_SMALL_STACK and with WOLFSSL_SMALL_STACK_CACHE, which between them
 * compile every site above.  Without WOLFSSL_DRBG_CTR there is nothing to test
 * and it exits 0, so the --enable-all smoke run lists it as passing.
 *
 * It then calls the CTR_DRBG's static helpers directly with the arguments
 * their checks reject, which no caller passes, each beside an accepted twin
 * differing in that one argument: Ctr_DRBG_df(), Ctr_DRBG_Seed(),
 * Ctr_DRBG_Generate(), Ctr_DRBG_Keystream() and Ctr_DRBG_Reset().
 *
 * Unlike the MC/DC supplements, a failed check here is a real defect: it is
 * reported as "done (with failures)", which run-whitebox-smoke.sh counts as a
 * failure, while the exit status stays 0 as the MC/DC harness requires.
 */

#include <wolfcrypt/src/random.c>

#include "mcdc_fault_alloc.h"

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)
#define WB_FAIL(msg, n)                                                  \
    do {                                                                 \
        printf("  [wb] FAIL at allocation %d: %s\n", (n), (msg));        \
        wb_fail = 1;                                                     \
    } while (0)

#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST) && \
    !defined(WC_NO_RNG) && !defined(HAVE_INTEL_RDRAND) && \
    !defined(MCDC_FA_UNAVAILABLE)

/* Allocations made and not yet freed.  Negative means a double free. */
static long wb_live = 0;

static void* wb_malloc(size_t size)
{
    void* p = mcdc_fa_malloc(size);
    if (p != NULL)
        wb_live++;
    return p;
}

static void wb_free(void* ptr)
{
    if (ptr != NULL)
        wb_live--;
    mcdc_fa_free(ptr);
}

static void* wb_realloc(void* ptr, size_t size)
{
    void* p = mcdc_fa_realloc(ptr, size);
    if ((p != NULL) && (ptr == NULL))
        wb_live++;
    return p;
}

/* Arm with a bound no sweep reaches, so the injector counts allocations
 * without failing any. */
#define WB_COUNT_ONLY 0x7fffffff
/* More allocations than this on one path means the count is wrong. */
#define WB_MAX_ALLOCS 64

/* Whether the CTR_DRBG pointers of a WC_RNG are all clear. */
static int wb_rng_clear(const WC_RNG* rng)
{
#if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
    if (rng->drbgctr != NULL)
        return 0;
#endif
#ifdef WOLFSSL_SMALL_STACK_CACHE
    if (rng->drbgctr_scratch != NULL)
        return 0;
#endif
    (void)rng;
    return 1;
}

/* _InitRng() for a CTR_DRBG WC_RNG, with each of its allocations failed. */
static void wb_init_rng_sweep(void)
{
    WC_RNG rng;
    byte out[32];
    long base;
    int total;
    int n;
    int ret;

    /* Count the allocations an unarmed init makes. */
    base = wb_live;
    XMEMSET(&rng, 0, sizeof(rng));
    mcdc_fa_arm(WB_COUNT_ONLY);
    ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                         WC_RNG_INIT_FLAG_DRBG_CTR);
    total = (int)mcdc_fa_count;
    mcdc_fa_disarm();
    if (ret != 0) {
        WB_FAIL("unarmed CTR_DRBG init failed", 0);
        return;
    }
    if (rng.drbgType != WC_DRBG_CTR)
        WB_FAIL("init did not select the CTR_DRBG", 0);
    if (wc_RNG_GenerateBlock(&rng, out, (word32)sizeof(out)) != 0)
        WB_FAIL("generate after the unarmed init failed", 0);
    (void)wc_FreeRng(&rng);
    if (wb_live != base)
        WB_FAIL("unarmed init and free leaked or double freed", 0);
    printf("  [wb] CTR_DRBG init: %d allocations\n", total);
    if (total == 0) {
#if !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY)
        /* _InitRng() always allocates the CTR_DRBG state here, so no count
         * means the counting harness is broken, not that there is nothing
         * to test. */
        WB_FAIL("CTR_DRBG init counted no allocations", 0);
#else
        WB_NOTE("CTR_DRBG init allocates nothing in this build; skipped");
#endif
        return;
    }
    if (total > WB_MAX_ALLOCS) {
        WB_FAIL("implausible allocation count", total);
        return;
    }

    for (n = 1; n <= total; n++) {
        base = wb_live;
        XMEMSET(&rng, 0, sizeof(rng));
        mcdc_fa_arm(n);
        ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                             WC_RNG_INIT_FLAG_DRBG_CTR);
        mcdc_fa_disarm();
        if (ret == 0) {
            /* A failed allocation the init does without: still usable, and
             * still freed in full. */
            if (wc_RNG_GenerateBlock(&rng, out, (word32)sizeof(out)) != 0)
                WB_FAIL("init succeeded but generate failed", n);
        }
        else {
            if (wb_live != base)
                WB_FAIL("failed init leaked or double freed", n);
            if (!wb_rng_clear(&rng))
                WB_FAIL("failed init left a CTR_DRBG pointer set", n);
        }
        (void)wc_FreeRng(&rng);
        if (wb_live != base)
            WB_FAIL("wc_FreeRng after the init leaked or double freed", n);
    }
    printf("  [wb] CTR_DRBG init: failed each of %d allocations\n", total);
}

/* wc_RNG_HealthTest_CTR_ex(), with each of its allocations failed. */
static void wb_health_test_ctr_sweep(void)
{
    byte out[RNG_HEALTH_TEST_CHECK_SIZE_CTR];
    long base;
    int total;
    int n;
    int ret;

    base = wb_live;
    mcdc_fa_arm(WB_COUNT_ONLY);
    ret = wc_RNG_HealthTest_CTR_ex(WC_DRBG_CTR_KEY_SZ, 0,
            ctr_nonceB_data, (word32)sizeof(ctr_nonceB_data), NULL, 0,
            ctr_entropyB_data, (word32)sizeof(ctr_entropyB_data),
            NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
            out, (word32)sizeof(out), NULL, INVALID_DEVID);
    total = (int)mcdc_fa_count;
    mcdc_fa_disarm();
    if (ret != 0) {
        WB_FAIL("unarmed CTR_DRBG KAT failed", 0);
        return;
    }
    if (XMEMCMP(out, ctr_outputB_data, sizeof(out)) != 0)
        WB_FAIL("unarmed CTR_DRBG KAT gave the wrong answer", 0);
    if (wb_live != base)
        WB_FAIL("unarmed CTR_DRBG KAT leaked or double freed", 0);
    printf("  [wb] CTR_DRBG KAT: %d allocations\n", total);
    if (total == 0) {
        WB_NOTE("CTR_DRBG KAT allocates nothing in this build; skipped");
        return;
    }
    if (total > WB_MAX_ALLOCS) {
        WB_FAIL("implausible allocation count", total);
        return;
    }

    for (n = 1; n <= total; n++) {
        base = wb_live;
        mcdc_fa_arm(n);
        ret = wc_RNG_HealthTest_CTR_ex(WC_DRBG_CTR_KEY_SZ, 0,
                ctr_nonceB_data, (word32)sizeof(ctr_nonceB_data), NULL, 0,
                ctr_entropyB_data, (word32)sizeof(ctr_entropyB_data),
                NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                out, (word32)sizeof(out), NULL, INVALID_DEVID);
        mcdc_fa_disarm();
        if (ret == 0)
            WB_FAIL("KAT succeeded with an allocation failed", n);
        if (wb_live != base)
            WB_FAIL("failed KAT leaked or double freed", n);
    }
    printf("  [wb] CTR_DRBG KAT: failed each of %d allocations\n", total);
}

static void wb_ctr_drbg_alloc_sweeps(void)
{
    mcdc_fa_install();
    if (wolfSSL_SetAllocators(wb_malloc, wb_free, wb_realloc) != 0) {
#ifndef WOLFSSL_STATIC_MEMORY
        /* Nothing would be faulted: a pass here would test nothing. */
        WB_FAIL("cannot install the counting allocator", 0);
#else
        WB_NOTE("cannot install the counting allocator; skipped");
#endif
        mcdc_fa_restore();
        return;
    }
    wb_init_rng_sweep();
    wb_health_test_ctr_sweep();
    mcdc_fa_restore();
}

#else

static void wb_ctr_drbg_alloc_sweeps(void)
{
    WB_NOTE("WOLFSSL_DRBG_CTR off, HAVE_INTEL_RDRAND on, or no allocator "
            "to fault in this build; skipped");
}

#endif

#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_NO_MALLOC)

/* Check one result of a helper called directly.
 *
 * @param [in] got   Value the helper returned.
 * @param [in] want  Value it should have returned.
 * @param [in] msg   What the call was, for the report.
 */
#define WB_EXPECT_RET(got, want, msg)                                    \
    do {                                                                 \
        if ((got) != (want)) {                                           \
            printf("  [wb] FAIL: %s: %d, not %d\n", (msg), (int)(got),  \
                (int)(want));                                            \
            wb_fail = 1;                                                 \
        }                                                                \
    } while (0)

/* Ctr_DRBG_df() with each input given, missing, or NULL with a length.
 *
 * Each input in turn is NULL with a length (rejected), present, and NULL
 * with no length (both accepted), with the other two NULL and empty.
 *
 * @param [in] drbg  Set-up CTR_DRBG state whose cipher context the df uses.
 */
static void wb_ctr_drbg_df_inputs(DRBG_CTR_internal* drbg)
{
    byte in[WC_DRBG_CTR_BLOCK_SZ];
    byte out[WC_DRBG_CTR_MAX_SEED_LEN];
    word32 seedLen = drbg->keySz + WC_DRBG_CTR_BLOCK_SZ;
    int ret;

    XMEMSET(in, 0x5a, sizeof(in));
    /* The output length: none, more than seedlen, not whole blocks. */
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, 0, in, 1, NULL, 0, NULL, 0);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "df with no output");
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen + WC_DRBG_CTR_BLOCK_SZ,
        in, 1, NULL, 0, NULL, 0);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "df longer than seedlen");
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, WC_DRBG_CTR_BLOCK_SZ - 1,
        in, 1, NULL, 0, NULL, 0);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "df of part of a block");

    /* The first input. */
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, NULL, 1, NULL, 0,
        NULL, 0);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "df of a NULL first input");
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, in, 1, NULL, 0,
        NULL, 0);
    WB_EXPECT_RET(ret, 0, "df of a first input");
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, NULL, 0, NULL, 0,
        NULL, 0);
    WB_EXPECT_RET(ret, 0, "df of no input");
    /* The second input. */
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, NULL, 0, NULL, 1,
        NULL, 0);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "df of a NULL second input");
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, NULL, 0, in, 1,
        NULL, 0);
    WB_EXPECT_RET(ret, 0, "df of a second input");
    /* The third input. */
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, NULL, 0, NULL, 0,
        NULL, 1);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "df of a NULL third input");
    ret = Ctr_DRBG_df(drbg, &drbg->aes, out, seedLen, NULL, 0, NULL, 0,
        in, 1);
    WB_EXPECT_RET(ret, 0, "df of a third input");
}

/* Argument checks of the CTR_DRBG's static helpers.
 *
 * Every caller passes arguments these checks accept, so only a direct call
 * reaches the arms that reject them: Ctr_DRBG_df(), Ctr_DRBG_Seed(),
 * Ctr_DRBG_Generate(), Ctr_DRBG_Reset() and Ctr_DRBG_Keystream().  Each
 * rejected call has an accepted twin differing in the one argument.
 */
static void wb_ctr_drbg_arg_checks(void)
{
    DRBG_CTR_internal* drbg;
    wc_drbg_reseed_ctr_t reseedCtr = 0;
    byte in[WC_DRBG_CTR_BLOCK_SZ];
    byte out[WC_DRBG_CTR_BLOCK_SZ];
    byte V[WC_DRBG_CTR_BLOCK_SZ];
    word32 keySz = WC_DRBG_CTR_KEY_SZ;
    int ret;

    XMEMSET(in, 0x5a, sizeof(in));
    XMEMSET(V, 0, sizeof(V));
    (void)V;
    drbg = CTR_DRBG_STATE_ALLOC(NULL, DYNAMIC_TYPE_RNG);
    if (drbg == NULL) {
        WB_FAIL("cannot allocate a CTR_DRBG state", 0);
        return;
    }
    /* Set up, not seeded: the cipher context is ready. */
    ret = Ctr_DRBG_Instantiate(drbg, keySz, &reseedCtr, NULL, 0, NULL, 0,
        NULL, 0, NULL, INVALID_DEVID);
    WB_EXPECT_RET(ret, 0, "set up a CTR_DRBG state");
    if (ret != 0) {
        CTR_DRBG_STATE_FREE(drbg, NULL, DYNAMIC_TYPE_RNG);
        return;
    }

    wb_ctr_drbg_df_inputs(drbg);

    /* Seed: no state, no reseed counter. */
    ret = Ctr_DRBG_Seed(NULL, &reseedCtr, 1, in, sizeof(in), NULL, 0,
        NULL, 0);
    WB_EXPECT_RET(ret, DRBG_FAILURE, "seed of no state");
    ret = Ctr_DRBG_Seed(drbg, NULL, 1, in, sizeof(in), NULL, 0, NULL, 0);
    WB_EXPECT_RET(ret, DRBG_FAILURE, "seed with no reseed counter");
    ret = Ctr_DRBG_Seed(drbg, &reseedCtr, 1, in, sizeof(in), NULL, 0,
        NULL, 0);
    WB_EXPECT_RET(ret, DRBG_SUCCESS, "seed");

    /* Generate: no state, no reseed counter, NULL output with a length. */
    ret = Ctr_DRBG_Generate(NULL, &reseedCtr, out, sizeof(out), NULL, 0);
    WB_EXPECT_RET(ret, DRBG_FAILURE, "generate from no state");
    ret = Ctr_DRBG_Generate(drbg, NULL, out, sizeof(out), NULL, 0);
    WB_EXPECT_RET(ret, DRBG_FAILURE, "generate with no reseed counter");
    ret = Ctr_DRBG_Generate(drbg, &reseedCtr, NULL, sizeof(out), NULL, 0);
    WB_EXPECT_RET(ret, DRBG_FAILURE, "generate to NULL with a length");
    ret = Ctr_DRBG_Generate(drbg, &reseedCtr, out, sizeof(out), NULL, 0);
    WB_EXPECT_RET(ret, DRBG_SUCCESS, "generate");
    ret = Ctr_DRBG_Generate(drbg, &reseedCtr, NULL, 0, in, sizeof(in));
    WB_EXPECT_RET(ret, DRBG_SUCCESS, "stir");

#ifdef WOLFSSL_AES_COUNTER
    /* Keystream: the counter cannot be set on no cipher context. */
    ret = Ctr_DRBG_Keystream(NULL, V, out, in, sizeof(out));
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "keystream with no cipher context");
#endif

    /* Reset: no state, a key size that is not AES's; then a good one. */
    ret = Ctr_DRBG_Reset(NULL, keySz);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "reset of no state");
    ret = Ctr_DRBG_Reset(drbg, keySz + 1);
    WB_EXPECT_RET(ret, BAD_FUNC_ARG, "reset to a bad key size");
    ret = Ctr_DRBG_Reset(drbg, keySz);
    WB_EXPECT_RET(ret, 0, "reset");

    ret = Ctr_DRBG_Uninstantiate(drbg);
    WB_EXPECT_RET(ret, DRBG_SUCCESS, "uninstantiate");
    CTR_DRBG_STATE_FREE(drbg, NULL, DYNAMIC_TYPE_RNG);
    printf("  [wb] CTR_DRBG helper argument checks run\n");
}

#else

/* No CTR_DRBG helpers in this build: nothing to check. */
static void wb_ctr_drbg_arg_checks(void)
{
    WB_NOTE("WOLFSSL_DRBG_CTR off or no heap for a state in this build; "
            "argument checks skipped");
}

#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("random.c CTR_DRBG allocation-failure white-box\n");
    wb_ctr_drbg_alloc_sweeps();
    wb_ctr_drbg_arg_checks();
    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    /* A failure is reported in the text above; the exit status stays 0, as
     * the MC/DC harness discards a variant whose white-box exits nonzero. */
    return 0;
}
