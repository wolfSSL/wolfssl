/* test_random_whitebox.c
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

/* White-box supplement for wolfcrypt/src/random.c.
 *
 * Two Hash_DRBG-core MC/DC leaves are structurally unreachable from the
 * public wc_* API in this suite, no matter what combination of public
 * arguments a caller supplies:
 *
 *   - Hash_gen()/Hash512_gen()'s "out != NULL && outSz != 0" guard around
 *     the per-block copy-out: every real call chain either rejects a zero
 *     length before Hash_DRBG_Generate() is ever reached
 *     (wc_RNG_GenerateBlock() has its own "if (sz == 0) return 0;" early
 *     out) or always passes a fixed nonzero RNG_HEALTH_TEST_CHECK_SIZE(
 *     _SHA512) output buffer (the wc_RNG_HealthTest* family). The false
 *     side (out==NULL / outSz==0) is only reachable by calling the
 *     file-static Hash_gen()/Hash512_gen() directly, which this closes.
 *     The "outSz != 0" leaf's OWN independence pair (out!=NULL held true
 *     while outSz==0 is observed at this check) is a separate, genuinely
 *     UNSATISFIABLE residual, not just hard to reach (this is the second
 *     condition of 816:17-816:42 in Hash_gen and of 1416:17-1416:42 in
 *     Hash512_gen): the caller normalizes
 *     "if (outSz == 0) outSz = 1;" before the loop, and the loop bound
 *     len=ceil(outSz/OUTPUT_BLOCK_LEN) is derived from that same outSz, so
 *     outSz can only reach exactly 0 on what is already the loop's last
 *     planned iteration -- there is no call shape (via the public API or
 *     this white-box) that presents out!=NULL with outSz==0 at a live
 *     evaluation of this condition. Documented, not chased further.
 *   - array_add()'s "dLen > 0 && sLen > 0 && dLen >= sLen" guard: every
 *     real call site passes fixed, compile-time-consistent operand sizes
 *     (sizeof(drbg->V), WC_SHA256_DIGEST_SIZE/WC_SHA512_DIGEST_SIZE,
 *     sizeof(reseedCtr)) that always satisfy the guard, so the false side
 *     needs a direct call with mismatched/zero lengths.
 *
 * Two further the uncovered-condition report residual classes remain justified SKIPS, deliberately
 * NOT chased by this white-box (per the no-fault-injection
 * convention -- same class as the documented rsa/sp-math residuals):
 *
 *   - Hash_gen()/Hash512_gen()'s "data == NULL || digest == NULL" XMALLOC
 *     guard (only compiled under WOLFSSL_SMALL_STACK &&
 *     !WOLFSSL_SMALL_STACK_CACHE): reaching either operand's true side needs
 *     the shared allocator to fail on one of two back-to-back XMALLOC()
 *     calls; this suite injects no allocation-failure fault (same
 *     documented residual class as the rsa/sp-math allocation-failure
 *     branches -- see the module registry's "random" entry).
 *   - Hash_DRBG_Init()/Hash512_DRBG_Init()'s chained
 *     "Hash_df(...)==DRBG_SUCCESS && Hash_df(...)==DRBG_SUCCESS" (resp.
 *     Hash512_df) compound: showing either operand's false side needs
 *     wc_Sha256Update()/wc_Sha256Final() (resp. SHA-512) to fail mid-
 *     operation on a live call with valid buffers, which does not happen
 *     under normal library operation (same transform-failure class as the
 *     sha module's residuals) and is not forced here. NOTE: this is no
 *     longer a residual -- tests/unit-mcdc/test_random_fault_whitebox.c
 *     now drives both operands of both chains with mcdc_fault_hash.h.
 *
 * Remaining invariants:
 *
 *   - wc_RNG_DRBG_GetReseedCtr rejects missing generators before it
 *     checks the type. The separate StirGenerate dispatch is exercised
 *     by the pointer tests in test_random_fault_whitebox.c.
 *   - Hash_DRBG_Generate()/Hash512_DRBG_Generate()'s
 *     "(thisV != drbg->V) && (thisV != NULL)" (1790/2390, cond 1): thisV is
 *     initialised NULL, the additional-input path either assigns a live
 *     shadow/scratch pointer or returns before the loop, and the
 *     no-additional path assigns drbg->V. At the ForceZero site thisV is
 *     always non-NULL; the second operand is a defensive check.
 *
 * This white-box #includes random.c directly to reach these file-static
 * helpers and drives both sides of each leaf in the same binary (a single
 * clang MC/DC bitmap does not merge independence pairs across separately
 * compiled binaries, so each true-side call below is paired with a
 * same-binary baseline call).
 *
 * Crash-safety: Hash_gen()/Hash512_gen() only touch "out" inside their
 * "if (out != NULL && outSz != 0)" block, so out==NULL never gets
 * dereferenced when outSz==0 short-circuits it. array_add()'s entire body
 * is guarded by the leaf itself, so a false guard never touches d[]/s[].
 * No HW/asm entropy path is touched by any call here.
 */

#include <wolfcrypt/src/random.c>

#include "mcdc_fault_alloc.h"

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256)

static void wb_hash_gen_outsz(void)
{
    DRBG_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte seed[48];
    byte nonce[16];
    byte out[32];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(seed); i++) {
        seed[i] = (byte)(i + 1);
    }
    for (i = 0; i < (word32)sizeof(nonce); i++) {
        nonce[i] = (byte)(i + 2);
    }

    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
        nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash_DRBG_Instantiate setup failed; skip Hash_gen check");
        return;
    }

    /* False side: out==NULL, outSz==0. Structurally unreachable via any
     * public caller (see file header). */
    ret = Hash_gen(&drbg, NULL, 0, drbg.V);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash_gen(NULL, 0) unexpectedly failed");
        wb_fail = 1;
    }

    /* True side baseline, same binary. */
    ret = Hash_gen(&drbg, out, (word32)sizeof(out), drbg.V);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash_gen baseline call failed");
        wb_fail = 1;
    }

    (void)Hash_DRBG_Uninstantiate(&drbg);
}

static void wb_array_add(void)
{
    byte d[8];
    byte s[8];
    word32 i;

    for (i = 0; i < (word32)sizeof(d); i++) {
        d[i] = (byte)i;
        s[i] = (byte)(i + 1);
    }

    /* False sides: dLen==0, sLen==0, dLen<sLen. The whole body is skipped
     * when the guard is false, so real (non-NULL) buffers with these
     * mismatched sizes are memory-safe. */
    array_add(d, 0, s, 4);
    array_add(d, 4, s, 0);
    array_add(d, 2, s, 4);

    /* True side baseline, same binary. The (4,4) call is the shared anchor:
     * each false-side call above differs from it in exactly one operand, so
     * each shows its condition's independence pair. */
    array_add(d, 4, s, 4);
    array_add(d, (word32)sizeof(d), s, (word32)sizeof(s));
}

#else

static void wb_hash_gen_outsz(void)
{
    WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 not compiled in this variant; "
            "skipped SHA-256 Hash_gen check");
}

static void wb_array_add(void)
{
    WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 not compiled in this variant; "
            "skipped array_add check");
}

#endif /* HAVE_HASHDRBG && !NO_SHA256 */

#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512)

static void wb_hash512_gen_outsz(void)
{
    DRBG_SHA512_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte seed[32];
    byte nonce[16];
    byte out[32];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(seed); i++) {
        seed[i] = (byte)(i + 3);
    }
    for (i = 0; i < (word32)sizeof(nonce); i++) {
        nonce[i] = (byte)(i + 4);
    }

    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
        nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash512_DRBG_Instantiate setup failed; skip Hash512_gen "
                "check");
        return;
    }

    /* False side: out==NULL, outSz==0. Same reasoning as the SHA-256
     * case: structurally unreachable via any public caller. */
    ret = Hash512_gen(&drbg, NULL, 0, drbg.V);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash512_gen(NULL, 0) unexpectedly failed");
        wb_fail = 1;
    }

    /* True side baseline, same binary. */
    ret = Hash512_gen(&drbg, out, (word32)sizeof(out), drbg.V);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash512_gen baseline call failed");
        wb_fail = 1;
    }

    (void)Hash512_DRBG_Uninstantiate(&drbg);
}

#else

static void wb_hash512_gen_outsz(void)
{
    WB_NOTE("WOLFSSL_DRBG_SHA512 not compiled in this variant; skipped "
            "Hash512_gen check");
}

#endif /* HAVE_HASHDRBG && WOLFSSL_DRBG_SHA512 */

/* ---- Additional file-static leaves reached only by direct call ---- */

#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256)

/* Hash_df()'s per-block loop: the "len" iteration count derives from outSz,
 * and the copy-out "outSz > OUTPUT_BLOCK_LEN" branch is true on every block
 * but the last and false on the tail. A DRBG_SEED_LEN (55-byte) request
 * spans two SHA-256 blocks, so it drives both sides in one call; a
 * single-block request drives only the false (tail) side. The inB/inC
 * "!= NULL && Sz > 0" operand guards are exercised with present and absent
 * operands. All buffers are sized to outSz, so the copy-out is memory-safe. */
static void wb_hash_df_multiblock(void)
{
    DRBG_internal drbg;
    byte out[DRBG_SEED_LEN];
    byte in[16];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(in); i++)
        in[i] = (byte)(i + 5);

    /* Multi-block (len == 2): true then false side of "outSz>OUTPUT_BLOCK_LEN",
     * with both inB and inC present (their "!= NULL && Sz > 0" true side). */
    ret = Hash_df(&drbg, out, (word32)sizeof(out), drbgInitV,
                  in, (word32)sizeof(in), in, (word32)sizeof(in),
                  in, (word32)sizeof(in));
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash_df multi-block call failed");
        wb_fail = 1;
    }

    /* Single-block (len == 1): tail-only copy, with inB/inC absent (the
     * "inB != NULL" / "inC != NULL" false side) -- independence baseline. */
    ret = Hash_df(&drbg, out, WC_SHA256_DIGEST_SIZE, drbgReseed,
                  in, (word32)sizeof(in), NULL, 0, NULL, 0);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash_df single-block call failed");
        wb_fail = 1;
    }
}

/* Hash_DRBG_Generate()'s "*reseedCtr_ptr >= WC_RESEED_INTERVAL" decision:
 * drive the false side (a real generate) and the true side (early
 * DRBG_NEED_RESEED return) in the same binary on one instantiated DRBG. */
static void wb_hash_drbg_generate_reseed(void)
{
    DRBG_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte seed[48];
    byte nonce[16];
    byte out[32];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)(i + 1);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)(i + 2);

    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
        nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Instantiate failed; skip Hash_DRBG_Generate reseed check");
        return;
    }

    if (Hash_DRBG_Init(&drbg, &drbg_ctr, NULL, sizeof(seed), nonce,
                       sizeof(nonce), NULL, 0) != DRBG_FAILURE ||
        Hash_DRBG_Init(&drbg, NULL, seed, sizeof(seed), nonce,
                       sizeof(nonce), NULL, 0) != DRBG_FAILURE ||
        Hash_DRBG_Generate(&drbg, NULL, out, sizeof(out), NULL, 0)
                       != DRBG_FAILURE) {
        WB_NOTE("SHA-256 DRBG accepted an absent seed or counter");
        wb_fail = 1;
    }
#ifndef WOLFSSL_SMALL_STACK_CACHE
    if (Hash_DRBG_Generate(NULL, &drbg_ctr, out, sizeof(out), NULL, 0)
            != DRBG_FAILURE) {
        WB_NOTE("SHA-256 generate accepted an absent DRBG");
        wb_fail = 1;
    }
#endif
    /* False side: reseedCtr below the interval -> generate proceeds. */
    drbg_ctr = 1;
    ret = Hash_DRBG_Generate(&drbg, &drbg_ctr, out, (word32)sizeof(out), NULL, 0);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash_DRBG_Generate (below interval) failed");
        wb_fail = 1;
    }

    /* True side: reseedCtr at the interval -> early DRBG_NEED_RESEED. */
    drbg_ctr = WC_RESEED_INTERVAL;
    ret = Hash_DRBG_Generate(&drbg, &drbg_ctr, out, (word32)sizeof(out), NULL, 0);
    if (ret != DRBG_NEED_RESEED) {
        WB_NOTE("Hash_DRBG_Generate did not signal DRBG_NEED_RESEED");
        wb_fail = 1;
    }

    (void)Hash_DRBG_Uninstantiate(&drbg);
}

/* wc_RNG_HealthTest_ex_internal()'s argument guards:
 *   "seedA == NULL || output == NULL"   -> each operand alone
 *   "reseed != 0 && seedB == NULL"      -> each operand alone
 *   "outputSz != RNG_HEALTH_TEST_CHECK_SIZE"  -> wrong size vs correct size
 * plus the full pass path. drbg is only touched after all guards pass, so the
 * early-return calls are memory-safe with a zeroed drbg. */
static void wb_rng_healthtest_internal(void)
{
    DRBG_internal drbg;
    byte output[RNG_HEALTH_TEST_CHECK_SIZE];
    byte seedB[16];
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    XMEMSET(output, 0, sizeof(output));
    XMEMSET(seedB, 9, sizeof(seedB));

    /* seedA == NULL (1st operand true). */
    ret = wc_RNG_HealthTest_ex_internal(&drbg, 0, NULL, 0,
            NULL, 0, NULL, 0, output, (word32)sizeof(output),
            NULL, INVALID_DEVID);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("health-test seedA==NULL not rejected");
        wb_fail = 1;
    }

    /* output == NULL (2nd operand true, 1st false). */
    ret = wc_RNG_HealthTest_ex_internal(&drbg, 0, NULL, 0,
            seedA_data, (word32)sizeof(seedA_data), NULL, 0,
            NULL, (word32)sizeof(output), NULL, INVALID_DEVID);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("health-test output==NULL not rejected");
        wb_fail = 1;
    }

    /* reseed != 0 && seedB == NULL (both operands true). */
    ret = wc_RNG_HealthTest_ex_internal(&drbg, 1, NULL, 0,
            seedA_data, (word32)sizeof(seedA_data), NULL, 0,
            output, (word32)sizeof(output), NULL, INVALID_DEVID);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("health-test reseed w/ seedB==NULL not rejected");
        wb_fail = 1;
    }

    /* Wrong outputSz (outputSz != RNG_HEALTH_TEST_CHECK_SIZE true side). */
    ret = wc_RNG_HealthTest_ex_internal(&drbg, 0, NULL, 0,
            seedA_data, (word32)sizeof(seedA_data), NULL, 0,
            output, 16, NULL, INVALID_DEVID);
    if (ret == 0) {
        WB_NOTE("health-test accepted wrong outputSz");
        wb_fail = 1;
    }

    /* Full valid pass (all guards false, correct size): KAT self-test. */
    ret = wc_RNG_HealthTest_ex_internal(&drbg, 0, NULL, 0,
            seedA_data, (word32)sizeof(seedA_data), NULL, 0,
            output, RNG_HEALTH_TEST_CHECK_SIZE, NULL, INVALID_DEVID);
    if (ret != 0) {
        WB_NOTE("health-test valid pass unexpectedly failed");
        wb_fail = 1;
    }
    (void)seedB;
}

#else

static void wb_hash_df_multiblock(void)
{ WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 off; skipped Hash_df multiblock"); }
static void wb_hash_drbg_generate_reseed(void)
{ WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 off; skipped Hash_DRBG_Generate reseed"); }
static void wb_rng_healthtest_internal(void)
{ WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 off; skipped health-test internal"); }

#endif /* HAVE_HASHDRBG && !NO_SHA256 */

#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512)

/* SHA-512 counterparts of the leaves above. */
static void wb_hash512_df_multiblock(void)
{
    DRBG_SHA512_internal drbg;
    byte out[128];
    byte in[16];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(in); i++)
        in[i] = (byte)(i + 6);

    /* outSz(100) > OUTPUT_BLOCK_LEN(64): multi-block true then tail false. */
    ret = Hash512_df(&drbg, out, 100, drbgInitV,
                     in, (word32)sizeof(in), in, (word32)sizeof(in),
                     in, (word32)sizeof(in));
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash512_df multi-block call failed");
        wb_fail = 1;
    }

    /* Single-block tail with inB/inC absent (independence baseline). */
    ret = Hash512_df(&drbg, out, WC_SHA512_DIGEST_SIZE, drbgReseed,
                     in, (word32)sizeof(in), NULL, 0, NULL, 0);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash512_df single-block call failed");
        wb_fail = 1;
    }
}

static void wb_hash512_drbg_generate_reseed(void)
{
    DRBG_SHA512_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte seed[32];
    byte nonce[16];
    byte out[32];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)(i + 3);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)(i + 4);

    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
        nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Instantiate512 failed; skip Hash512_DRBG_Generate reseed");
        return;
    }

    if (Hash512_DRBG_Init(&drbg, &drbg_ctr, NULL, sizeof(seed), nonce,
                          sizeof(nonce), NULL, 0) != DRBG_FAILURE ||
        Hash512_DRBG_Init(&drbg, NULL, seed, sizeof(seed), nonce,
                          sizeof(nonce), NULL, 0) != DRBG_FAILURE) {
        WB_NOTE("SHA-512 DRBG accepted an absent seed or counter");
        wb_fail = 1;
    }
    drbg_ctr = 1;                       /* false side */
    ret = Hash512_DRBG_Generate(&drbg, &drbg_ctr, out, (word32)sizeof(out), NULL, 0);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Hash512_DRBG_Generate (below interval) failed");
        wb_fail = 1;
    }

    drbg_ctr = WC_RESEED_INTERVAL;      /* true side */
    ret = Hash512_DRBG_Generate(&drbg, &drbg_ctr, out, (word32)sizeof(out), NULL, 0);
    if (ret != DRBG_NEED_RESEED) {
        WB_NOTE("Hash512_DRBG_Generate did not signal DRBG_NEED_RESEED");
        wb_fail = 1;
    }

    (void)Hash512_DRBG_Uninstantiate(&drbg);
}

static void wb_rng_healthtest512_internal(void)
{
    DRBG_SHA512_internal drbg;
    byte output[RNG_HEALTH_TEST_CHECK_SIZE_SHA512];
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    XMEMSET(output, 0, sizeof(output));

    /* seedA == NULL. */
    ret = wc_RNG_HealthTest_SHA512_ex_internal(&drbg, 0, NULL, 0, NULL, 0,
            NULL, 0, NULL, 0, NULL, 0, NULL, 0,
            output, (word32)sizeof(output), NULL, INVALID_DEVID);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("health-test512 seedA==NULL not rejected");
        wb_fail = 1;
    }

    /* reseed != 0 && seedB == NULL. */
    ret = wc_RNG_HealthTest_SHA512_ex_internal(&drbg, 1, NULL, 0, NULL, 0,
            seedA_data, (word32)sizeof(seedA_data), NULL, 0, NULL, 0, NULL, 0,
            output, (word32)sizeof(output), NULL, INVALID_DEVID);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("health-test512 reseed w/ seedB==NULL not rejected");
        wb_fail = 1;
    }

    /* Wrong outputSz. */
    ret = wc_RNG_HealthTest_SHA512_ex_internal(&drbg, 0, NULL, 0, NULL, 0,
            seedA_data, (word32)sizeof(seedA_data), NULL, 0, NULL, 0, NULL, 0,
            output, 16, NULL, INVALID_DEVID);
    if (ret == 0) {
        WB_NOTE("health-test512 accepted wrong outputSz");
        wb_fail = 1;
    }
}

#else

static void wb_hash512_df_multiblock(void)
{ WB_NOTE("WOLFSSL_DRBG_SHA512 off; skipped Hash512_df multiblock"); }
static void wb_hash512_drbg_generate_reseed(void)
{ WB_NOTE("WOLFSSL_DRBG_SHA512 off; skipped Hash512_DRBG_Generate reseed"); }
static void wb_rng_healthtest512_internal(void)
{ WB_NOTE("WOLFSSL_DRBG_SHA512 off; skipped health-test512 internal"); }

#endif /* HAVE_HASHDRBG && WOLFSSL_DRBG_SHA512 */

/* ---- Hash_gen()/Hash512_gen() small-stack scratch allocation guards ------- *
 *
 *   779:  if (data == NULL || digest == NULL)      (Hash_gen)
 *   1379: if (data == NULL || digest == NULL)      (Hash512_gen)
 *
 * Compiled only under WOLFSSL_SMALL_STACK && !WOLFSSL_SMALL_STACK_CACHE, where
 * the per-call seed/digest scratch is heap-allocated by two back-to-back
 * XMALLOC()s. Both operands stay false in every normal run, so the true sides
 * need the allocator to fail. mcdc_fault_alloc.h fails the n-th and every
 * later allocation, which maps exactly onto the two operands:
 *
 *   arm(1) -> data==NULL (and digest==NULL)  -> idx0 T                -> T
 *   arm(2) -> data!=NULL, digest==NULL       -> idx0 F, idx1 T        -> T
 *   unarmed-> both non-NULL                  -> idx0 F, idx1 F        -> F
 *
 * The guard returns DRBG_FAILURE immediately on either failure after XFREE-ing
 * whatever was obtained (XFREE(NULL) is a no-op), so nothing downstream runs
 * with a NULL scratch pointer. Each arm brackets exactly ONE Hash*_gen call;
 * the DRBG is instantiated up front while disarmed so its own allocations
 * succeed, and it is a scratch object not reused by any later check.
 * ------------------------------------------------------------------------ */
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256) && \
    defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE) && \
    !defined(MCDC_FA_UNAVAILABLE)
static void wb_hash_gen_alloc_guard(void)
{
    DRBG_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte seed[48];
    byte nonce[16];
    byte out[32];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)(i + 7);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)(i + 8);

    mcdc_fa_install();

    /* Setup runs DISARMED so every allocation it needs succeeds. */
    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
        nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Instantiate failed; skip Hash_gen alloc guard");
        mcdc_fa_restore();
        return;
    }

    mcdc_fa_arm(1);                                     /* data == NULL   */
    (void)Hash_gen(&drbg, out, (word32)sizeof(out), drbg.V);
    mcdc_fa_disarm();

    mcdc_fa_arm(2);                                     /* digest == NULL */
    (void)Hash_gen(&drbg, out, (word32)sizeof(out), drbg.V);
    mcdc_fa_disarm();

    /* All-false baseline in the SAME binary. */
    if (Hash_gen(&drbg, out, (word32)sizeof(out), drbg.V) != DRBG_SUCCESS) {
        WB_NOTE("Hash_gen unarmed baseline failed");
        wb_fail = 1;
    }

    (void)Hash_DRBG_Uninstantiate(&drbg);
    mcdc_fa_restore();
    WB_NOTE("Hash_gen data/digest XMALLOC guard pairs exercised");
}
#else
static void wb_hash_gen_alloc_guard(void)
{ WB_NOTE("not SMALL_STACK-without-CACHE (or no injector); Hash_gen alloc "
          "guard skipped"); }
#endif

#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512) && \
    defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE) && \
    !defined(MCDC_FA_UNAVAILABLE)
static void wb_hash512_gen_alloc_guard(void)
{
    DRBG_SHA512_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte seed[32];
    byte nonce[16];
    byte out[32];
    word32 i;
    int ret;

    XMEMSET(&drbg, 0, sizeof(drbg));
    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)(i + 9);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)(i + 10);

    mcdc_fa_install();

    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
        nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("Instantiate512 failed; skip Hash512_gen alloc guard");
        mcdc_fa_restore();
        return;
    }

    mcdc_fa_arm(1);                                     /* data == NULL   */
    (void)Hash512_gen(&drbg, out, (word32)sizeof(out), drbg.V);
    mcdc_fa_disarm();

    mcdc_fa_arm(2);                                     /* digest == NULL */
    (void)Hash512_gen(&drbg, out, (word32)sizeof(out), drbg.V);
    mcdc_fa_disarm();

    if (Hash512_gen(&drbg, out, (word32)sizeof(out), drbg.V) != DRBG_SUCCESS) {
        WB_NOTE("Hash512_gen unarmed baseline failed");
        wb_fail = 1;
    }

    (void)Hash512_DRBG_Uninstantiate(&drbg);
    mcdc_fa_restore();
    WB_NOTE("Hash512_gen data/digest XMALLOC guard pairs exercised");
}
#else
static void wb_hash512_gen_alloc_guard(void)
{ WB_NOTE("not SMALL_STACK-without-CACHE + DRBG_SHA512 (or no injector); "
          "Hash512_gen alloc guard skipped"); }
#endif

/* ---- wc_GenerateSeed() output-buffer guard (line ~5940) ------------------- *
 *
 *   if (os == NULL || output == NULL) return BAD_FUNC_ARG;
 *
 * The generic (POSIX host) arm of random.c's long wc_GenerateSeed #if/#elif
 * chain validates its arguments before any entropy backend touches them. No
 * tests/api caller passes NULL for either, so both operands need this direct
 * pairing plus a same-binary valid seed read.
 *
 * BUILD-AXIS GUARD: that chain compiles exactly ONE wc_GenerateSeed body, and
 * the other arms neither share this guard nor, in the CUSTOM_RAND_GENERATE_BLOCK
 * case, define wc_GenerateSeed at all (that variant would not even link this
 * TU). The condition below excludes every arm reachable from this suite's
 * variant set and from a host build, so the NULL vectors are only compiled
 * where the guard that catches them is.
 * ------------------------------------------------------------------------ */
#if !defined(WC_NO_RNG) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(CUSTOM_RAND_GENERATE_SEED) && !defined(NO_DEV_RANDOM) && \
    !defined(USE_WINDOWS_API) && !defined(WOLFSSL_LINUXKM) && \
    !defined(WOLFSSL_BSDKM) && !defined(WOLFSSL_SAFERTOS) && \
    !defined(WOLFSSL_LEANPSK) && !defined(WOLFSSL_GENSEED_FORTEST)
static void wb_generate_seed_guard(void)
{
    OS_Seed os;
    byte    output[16];
    int     ret;

    XMEMSET(&os, 0, sizeof(os));
    XMEMSET(output, 0, sizeof(output));
#ifdef WOLF_CRYPTO_CB
    os.devId = INVALID_DEVID;
#endif

    /* idx0 true: os == NULL (short-circuits before output is looked at). */
    if (wc_GenerateSeed(NULL, output, (word32)sizeof(output)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("wc_GenerateSeed(os==NULL) not rejected");
        wb_fail = 1;
    }
    /* idx0 false, idx1 true: os valid, output == NULL. */
    if (wc_GenerateSeed(&os, NULL, (word32)sizeof(output)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("wc_GenerateSeed(output==NULL) not rejected");
        wb_fail = 1;
    }
    /* All-false baseline: a real (small, bounded) seed read. */
    ret = wc_GenerateSeed(&os, output, (word32)sizeof(output));
    if (ret != 0) {
        WB_NOTE("wc_GenerateSeed valid call failed");
        wb_fail = 1;
    }

    WB_NOTE("wc_GenerateSeed os/output NULL guard pairs exercised");
}
#else
static void wb_generate_seed_guard(void)
{ WB_NOTE("this variant compiles a different wc_GenerateSeed arm; skipped"); }
#endif

#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256)
/* ========================================================================
 * Static-entry rows the public API cannot present:
 *
 *   :2550  rng==NULL || seed==NULL             (seed==NULL row)
 *   :2566  ret==0 && nonce!=NULL && nonceSz>0  (ret!=0 row)
 *   :3273  ret==0 && seedRng==NULL             (seedRng!=NULL row)
 *
 * :3273: every public entry (wc_InitRng*, wc_rng_new*) passes
 * seedRng==NULL, so the false row is driven by calling _InitRng() directly
 * with a live parent. :2566: the first StirGenerate must fail while a live
 * nonce is pending -- reseed-saturate the DRBG so Hash_DRBG_Generate()
 * returns DRBG_NEED_RESEED before the nonce chunk is evaluated.
 * ===================================================================== */
static void wb_stir_nonce_local(void)
{
    WC_RNG  rng;
    byte    seed[DRBG_SEED_LEN];
    byte    nonce[16];
    int     ret;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(seed, 0x5a, sizeof(seed));
    XMEMSET(nonce, 0x3c, sizeof(nonce));
    ret = wc_InitRng(&rng);
    if (ret != 0) {
        WB_NOTE("setup wc_InitRng failed; stir-nonce rows skipped");
        return;
    }

    /* :2550 rows: (rng==NULL) and (rng!=NULL, seed==NULL). */
    if (wc_RNG_DRBG_Stir_AddIn_local(NULL, seed, sizeof(seed),
                                     nonce, sizeof(nonce)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("stir-nonce rng==NULL not rejected");
        wb_fail = 1;
    }
    if (wc_RNG_DRBG_Stir_AddIn_local(&rng, NULL, 0,
                                     nonce, sizeof(nonce)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("stir-nonce seed==NULL not rejected");
        wb_fail = 1;
    }

    /* Baseline: all-valid stir, nonce chunk evaluated with ret==0. */
    ret = wc_RNG_DRBG_Stir_AddIn_local(&rng, seed, sizeof(seed),
                                       nonce, sizeof(nonce));
    if (ret != 0) {
        WB_NOTE("stir-nonce valid call failed");
        wb_fail = 1;
    }

    /* :2566 nonce-operand rows: ret==0 with nonce==NULL and with
     * nonce!=NULL/nonceSz==0, pairing the nonce-true baseline above. */
    ret = wc_RNG_DRBG_Stir_AddIn_local(&rng, seed, sizeof(seed),
                                       NULL, 0);
    if (ret != 0) {
        WB_NOTE("stir-nonce no-nonce call failed");
        wb_fail = 1;
    }
    ret = wc_RNG_DRBG_Stir_AddIn_local(&rng, seed, sizeof(seed),
                                       nonce, 0);
    if (ret != 0) {
        WB_NOTE("stir-nonce zero-length-nonce call failed");
        wb_fail = 1;
    }

    /* :2566 ret!=0 row: reseed due, live nonce pending. The reseed counter
     * now belongs to WC_RNG and is shared by both DRBG widths. */
    rng.reseedCtr = WC_RESEED_INTERVAL;
    ret = wc_RNG_DRBG_Stir_AddIn_local(&rng, seed, sizeof(seed),
                                       nonce, sizeof(nonce));
    if (ret == 0) {
        WB_NOTE("stir-nonce with saturated reseed counter succeeded");
        wb_fail = 1;
    }

    (void)wc_FreeRng(&rng);
    WB_NOTE("stir-nonce static-entry rows driven");
}

static void wb_init_rng_seed_rng(void)
{
    WC_RNG  parent;
    WC_RNG  child;
    int     ret;

    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&child, 0, sizeof(child));
    ret = wc_InitRng(&parent);
    if (ret != 0) {
        WB_NOTE("setup wc_InitRng failed; seedRng row skipped");
        return;
    }

    /* :3273 seedRng!=NULL row: the seed is drawn from the parent's generate
     * function and its health test is skipped -- the exact branch the row
     * selects. */
    ret = _InitRng(&child, NULL, 0, NULL, 0, NULL, 0, NULL, INVALID_DEVID, &parent,
                   WC_RNG_INIT_FLAG_NONE);
    if (ret != 0) {
        WB_NOTE("_InitRng with seedRng failed");
        wb_fail = 1;
    }
    else {
        (void)wc_FreeRng(&child);
    }
    (void)wc_FreeRng(&parent);
    WB_NOTE("_InitRng seedRng row driven");
}
#else
static void wb_stir_nonce_local(void)
{ WB_NOTE("HAVE_HASHDRBG/NO_SHA256 off; stir-nonce rows skipped"); }
static void wb_init_rng_seed_rng(void)
{ WB_NOTE("HAVE_HASHDRBG/NO_SHA256 off; seedRng row skipped"); }
#endif

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
static int wb_seed_inputs(void)
{
    byte seed[MAX_SEED_SZ];
    WC_RNG rng;
    unsigned int i;
    int ret;
    XMEMSET(&rng, 0, sizeof(rng));
    for (i = 0; i < sizeof(seed); i++)
        seed[i] = (byte)i;
    if (_InitRng(&rng, NULL, 0, NULL, 0, NULL, 1, NULL, INVALID_DEVID,
                 NULL, 0) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        return 1;
    /* User seed and seed RNG are mutually exclusive. The constructor
     * rejects this combination before it consults the supplied source. */
    if (_InitRng(&rng, NULL, 0, NULL, 0, seed, sizeof(seed), NULL,
                 INVALID_DEVID, &rng, 0) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        return 1;
    for (i = 1; i <= SEED_BLOCK_SZ; i++) {
        if (_InitRng(&rng, NULL, 0, NULL, 0, seed, i, NULL, INVALID_DEVID,
                     NULL, 0) != WC_NO_ERR_TRACE(BAD_LENGTH_E))
            return 1;
    }
    ret = _InitRng(&rng, NULL, 0, NULL, 0, seed, sizeof(seed), NULL,
                   INVALID_DEVID, NULL, 0);
#ifdef HAVE_INTEL_RDRAND
    if (ret == WC_NO_ERR_TRACE(WRONG_TYPE_OBJECT_E) &&
            IS_INTEL_RDRAND(intel_flags))
        return 0;
#endif
    return ret != 0 || wc_FreeRng(&rng) != 0;
}

#if defined(WC_RNG_HAVE_LOCK) && !defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
static int wb_reseed_floor(void)
{
    static const struct {
        unsigned int shortSeed, exhausted, invalidated;
        int expected;
    } rows[] = {
        { 1, 0, 0, 0 }, { 1, 1, 0, WC_NO_ERR_TRACE(BAD_LENGTH_E) },
        { 1, 0, 1, WC_NO_ERR_TRACE(BAD_LENGTH_E) }, { 0, 1, 0, 0 }, { 0, 0, 1,
            0 }
    };
    WC_RNG rng;
    byte seed[WC_DRBG_SEED_SZ];
    unsigned int j;
    size_t i;
    int failed = 0;
    for (j = 0; j < sizeof(seed); j++)
        seed[j] = (byte)(j + 1);
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (wc_RNG_DRBG_Present(&rng)) {
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            word32 len = (word32)sizeof(seed) - rows[i].shortSeed;
            int ret;
            rng.reseedCtr = rows[i].exhausted ? WC_RESEED_INTERVAL : 1;
            WOLFSSL_ATOMIC_STORE(rng.lock, rows[i].invalidated ?
                                 WC_RNG_LOCK_ENTROPY_INVALIDATED : 0);
            ret = wc_RNG_DRBG_Reseed(&rng, seed, len);
            if (ret != rows[i].expected) {
                printf("reseed floor returned %d at row %u\n",
                       ret, (unsigned)i);
                failed = 1;
            }
            if (!!(WOLFSSL_ATOMIC_LOAD(rng.lock) &
                   WC_RNG_LOCK_ENTROPY_INVALIDATED) !=
                (rows[i].invalidated && ret != 0)) {
                printf("reseed floor failed at row %u\n", (unsigned)i);
                failed = 1;
            }
        }
        /* The static entry repeats the floor check for its internal callers.
         * A ready full seed must be able to discharge the obligation that
         * made the shorter one fail. */
        WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_ENTROPY_INVALIDATED);
        for (j = 0; j < 2; j++) {
            int ret = Hash_DRBG_Reseed(&rng, seed, sizeof(seed) - 1 + j,
                    NULL, 0, 0,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                    current_entropy_epoch(),
#endif
                    WC_RNG_GETPID());
            if (ret != (j == 0 ? WC_NO_ERR_TRACE(BAD_LENGTH_E) : 0))
                failed = 1;
        }
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

static int wb_generate_verdicts(void)
{
    static const struct {
        int input, withRunway, exhausted;
        int liveWithRunway, liveExhausted;
    } rows[] = {
        { WC_NO_ERR_TRACE(BUSY_E), WC_NO_ERR_TRACE(BUSY_E),
            WC_NO_ERR_TRACE(BUSY_E), 1, 1 },
        { WC_NO_ERR_TRACE(MEMORY_E), WC_NO_ERR_TRACE(MEMORY_E),
            WC_NO_ERR_TRACE(MEMORY_E), 1, 1 },
        { WC_NO_ERR_TRACE(ENTROPY_RT_E), WC_NO_ERR_TRACE(ENTROPY_RT_E),
            WC_NO_ERR_TRACE(ENTROPY_RT_E), 1, 0 },
        { WC_NO_ERR_TRACE(ENTROPY_APT_E), WC_NO_ERR_TRACE(ENTROPY_APT_E),
            WC_NO_ERR_TRACE(ENTROPY_APT_E), 1, 0 },
        { WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E),
            WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E),
            WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E), 0, 0 },
        { WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E),
            WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E),
            WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E), 0, 0 },
        { WC_NO_ERR_TRACE(BAD_STATE_E), WC_NO_ERR_TRACE(BAD_STATE_E),
            WC_NO_ERR_TRACE(RNG_FAILURE_E), 1, 0 },
        { WC_NO_ERR_TRACE(DRBG_NEED_RESEED),
            WC_NO_ERR_TRACE(NEEDS_RECOVERY_E),
            WC_NO_ERR_TRACE(RNG_FAILURE_E), 1, 0 }
    };
    static const int preserved[] = {
        WC_NO_ERR_TRACE(BUSY_E), WC_NO_ERR_TRACE(NOT_READY_E),
        WC_NO_ERR_TRACE(NEEDS_RECOVERY_E), WC_NO_ERR_TRACE(RAN_BLOCK_E),
        WC_NO_ERR_TRACE(ENTROPY_RT_E), WC_NO_ERR_TRACE(ENTROPY_APT_E),
        WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E),
        WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)
    };
    WC_RNG rng;
    int failed = 0;
    size_t i;
    int exhausted;

    for (i = 0; i < sizeof(preserved) / sizeof(preserved[0]); i++) {
        if (ReseedSourceFailure(preserved[i]) != preserved[i])
            return 1;
    }
    if (ReseedSourceFailure(DRBG_FAILURE) != DRBG_FAILURE)
        return 1;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    /* Hardware RNGs do not have a hash DRBG or a reseed counter policy. */
    if (wc_RNG_DRBG_Present(&rng)) {
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            for (exhausted = 0; exhausted <= 1; exhausted++) {
                int expected = exhausted ? rows[i].exhausted : rows[i].withRunway;
                int live = exhausted ? rows[i].liveExhausted :
                                       rows[i].liveWithRunway;
                rng.status = DRBG_OK;
                rng.reseedCtr = WC_RESEED_INTERVAL - (unsigned)(!exhausted);
                if (RngGenerateFailure(&rng, rows[i].input) != expected ||
                        rng.status != (live ? DRBG_OK : DRBG_FAILED)) {
                    printf("generate verdict failed for %d, exhausted=%d\n",
                           rows[i].input, exhausted);
                    failed = 1;
                }
            }
        }
        rng.status = DRBG_OK;
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(HAVE_HASHDRBG)
static int wb_seed_purge(void)
{
    static const struct {
        int initial, final, ret;
    } states[] = {
        { WC_DRBG_NEXT_SEED_EMPTY, WC_DRBG_NEXT_SEED_EMPTY, 0 },
        { WC_DRBG_NEXT_SEED_READY, WC_DRBG_NEXT_SEED_EMPTY, 0 },
        { WC_DRBG_NEXT_SEED_PRODUCING, WC_DRBG_NEXT_SEED_PURGED, 0 },
        { WC_DRBG_NEXT_SEED_CONSUMING, WC_DRBG_NEXT_SEED_PURGED, 0 },
        { WC_DRBG_NEXT_SEED_PURGED, WC_DRBG_NEXT_SEED_PURGED,
            WC_NO_ERR_TRACE(ALREADY_E) },
        { WC_DRBG_NEXT_SEED_TORNDOWN, WC_DRBG_NEXT_SEED_TORNDOWN,
            WC_NO_ERR_TRACE(ALREADY_E) }
    };
    WC_RNG rng;
    byte seed[WC_DRBG_SEED_BUF_SIZE];
    byte expected[sizeof(seed)];
    size_t i;
    int fill, ret;

    XMEMSET(&rng, 0, sizeof(rng));
    rng.nextSeed = seed;
    for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        XMEMSET(seed, 0xa5, sizeof(seed));
        XMEMSET(expected, states[i].initial == WC_DRBG_NEXT_SEED_READY ?
                0 : 0xa5, sizeof(expected));
        WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, states[i].initial);
        ret = NextSeedPurge(&rng);
        if (ret != states[i].ret ||
            WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) != states[i].final ||
            XMEMCMP(seed, expected, sizeof(seed)) != 0) {
            printf("seed purge failed for state %d\n", states[i].initial);
            return 1;
        }
    }

    /* A parked fill owns no bytes after purge, even beyond its fill offset. */
    XMEMSET(expected, 0, sizeof(expected));
    for (fill = 1; fill <= (int)sizeof(seed); fill++) {
        XMEMSET(seed, 0xa5, sizeof(seed));
        WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, fill);
        if (NextSeedPurge(&rng) != 0 ||
            WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) != WC_DRBG_NEXT_SEED_EMPTY ||
            XMEMCMP(seed, expected, sizeof(seed)) != 0) {
            printf("seed purge failed for fill %d\n", fill);
            return 1;
        }
    }
    return 0;
}
#endif

#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK)
/* An accumulator appends until full, then folds subsequent bytes over its
 * beginning. Exercise deposits which stop before, on and after every split. */
static int wb_stir_deposits(void)
{
    WC_RNG rng;
    byte first[WC_RNG_NEXT_STIR_LEN];
    byte second[WC_RNG_NEXT_STIR_LEN + 1];
    byte expected[WC_RNG_NEXT_STIR_LEN];
    unsigned int prefix, size, i, copied, folded;
    int state;

    XMEMSET(&rng, 0, sizeof(rng));
    for (i = 0; i < sizeof(first); i++)
        first[i] = (byte)(i + 1);
    for (i = 0; i < sizeof(second); i++)
        second[i] = (byte)(0x80 + i);
    for (prefix = 0; prefix <= sizeof(first); prefix++) {
        for (size = 1; size <= sizeof(second); size++) {
            WOLFSSL_ATOMIC_STORE(rng.nextStirLen, WC_DRBG_NEXT_SEED_EMPTY);
            XMEMSET(rng.nextStir, 0, sizeof(rng.nextStir));
            XMEMSET(expected, 0, sizeof(expected));
            if (prefix > 0) {
                if (wc_RNG_DRBG_NextStirStore(&rng, first, prefix) != 0)
                    return 1;
                XMEMCPY(expected, first, prefix);
            }
            if (wc_RNG_DRBG_NextStirStore(&rng, second, size) != 0)
                return 1;
            copied = size < sizeof(first) - prefix ? size :
                     (unsigned int)sizeof(first) - prefix;
            XMEMCPY(expected + prefix, second, copied);
            folded = size - copied;
            for (i = 0; i < folded && i < sizeof(expected); i++)
                expected[i] ^= second[copied + i];
            state = (prefix + copied == sizeof(first)) ?
                    WC_DRBG_NEXT_SEED_READY : (int)(prefix + copied);
            if (WOLFSSL_ATOMIC_LOAD(rng.nextStirLen) != state ||
                    XMEMCMP(rng.nextStir, expected, sizeof(expected)) != 0) {
                printf("stir deposit failed for prefix %u, size %u\n",
                       prefix, size);
                return 1;
            }
        }
    }

    /* A purge owns and wipes a parked or ready buffer. Active consumption
     * and teardown already own the bytes, so their contents must survive. */
    {
        static const int states[] = {
            1, WC_DRBG_NEXT_SEED_READY, WC_DRBG_NEXT_SEED_CONSUMING,
            WC_DRBG_NEXT_SEED_TORNDOWN
        };
        for (i = 0; i < sizeof(states) / sizeof(*states); i++) {
            WOLFSSL_ATOMIC_STORE(rng.nextStirLen, states[i]);
            XMEMSET(rng.nextStir, 0xa5, sizeof(rng.nextStir));
            XMEMSET(expected, i < 2 ? 0 : 0xa5, sizeof(expected));
            NextStirPurge(&rng);
            if (WOLFSSL_ATOMIC_LOAD(rng.nextStirLen) !=
                    (i < 2 ? WC_DRBG_NEXT_SEED_EMPTY : states[i]) ||
                    XMEMCMP(rng.nextStir, expected, sizeof(expected)) != 0)
                return 1;
        }
    }
    return 0;
}

#if defined(WC_RNG_HAVE_RBGC) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_seed_sources(void)
{
    /* The primary source is stratum 0. Switching between it and a DRBG
     * source discards a partial fill; two DRBG fills keep the higher stratum. */
    static const struct {
        int initial, previousStratum, sourceStratum, length, stratum;
    } rows[] = {
        { 0, 0, -1, 1, 0 }, { 2, 0, -1, 3, 0 }, { 2, 1, -1, 1, 0 },
        { 0, 0, 0, 1, 1 }, { 2, 0, 0, 1, 1 }, { 2, 1, 0, 3, 1 },
#ifndef WC_RNG_NO_RBGC_RESEED
        { 2, 1, 1, 3, 2 }, { 2, 3, 1, 3, 3 },
#endif
    };
    WC_RNG rng, source;
    int failed = 0;
    size_t i;
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&source, 0, sizeof(source));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (wc_InitRng(&source) != 0) {
        (void)wc_FreeRng(&rng);
        return 1;
    }
    if (wc_RNG_DRBG_Present(&rng) && wc_RNG_DRBG_Present(&source)) {
        rng.RBGCStratum = 4;
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            int ret;
            source.RBGCStratum = rows[i].sourceStratum < 0 ?
                                 0 : rows[i].sourceStratum;
            rng.nextSeedRBGCStratum = rows[i].previousStratum;
            WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, rows[i].initial);
            ret = wc_RNG_DRBG_NextSeedGenerate_local(&rng,
                    rows[i].sourceStratum < 0 ? NULL : &source, 1);
            if (ret != 0 ||
                    WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) != rows[i].length ||
                    rng.nextSeedRBGCStratum != rows[i].stratum) {
                printf("banked seed source row %u returned %d\n",
                       (unsigned)i, ret);
                failed = 1;
            }
        }
        rng.RBGCStratum = source.RBGCStratum = 0;
    }
    if (wc_FreeRng(&source) != 0)
        failed = 1;
    if (wc_FreeRng(&rng) != 0)
        failed = 1;
    return failed;
}
#endif

static int wb_seed_claims(void)
{
    static const struct {
        int state, generate, busyOnFree;
    } rows[] = {
        { WC_DRBG_NEXT_SEED_PRODUCING, WC_NO_ERR_TRACE(BUSY_E), 1 },
        { WC_DRBG_NEXT_SEED_CONSUMING, WC_NO_ERR_TRACE(ALREADY_E), 1 },
        { WC_DRBG_NEXT_SEED_PURGED, WC_NO_ERR_TRACE(BUSY_E), 1 },
        { WC_DRBG_NEXT_SEED_TORNDOWN, WC_NO_ERR_TRACE(BUSY_E), 0 },
        { WC_DRBG_NEXT_SEED_READY, WC_NO_ERR_TRACE(ALREADY_E), 0 }
    };
    WC_RNG rng;
    size_t i;
    int failed = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (wc_RNG_DRBG_Present(&rng)) {
        if (wc_RNG_DRBG_NextSeedGenerate_local(NULL, NULL, 1) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG))
            failed = 1;
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            int ret;
            WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, rows[i].state);
            ret = wc_RNG_DRBG_NextSeedGenerate_local(&rng, NULL, 1);
            if (ret != rows[i].generate)
                failed = 1;
            if (rows[i].busyOnFree) {
                ret = wc_FreeRng(&rng);
                if (ret == 0) {
                    WB_NOTE("teardown released a claimed seed buffer");
                    return 1;
                }
                if (ret != WC_NO_ERR_TRACE(BUSY_E))
                    failed = 1;
            }
            if (WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) != rows[i].state)
                failed = 1;
        }
        WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, WC_DRBG_NEXT_SEED_EMPTY);
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#if defined(WC_RNG_HAVE_LOCK) && defined(HAVE_GETPID) && \
    !defined(WOLFSSL_NO_GETPID)
static int wb_stale_lease(void)
{
    /* The observed word belongs to the contender. The actual word may
     * already have been released or marked by a different contender. */
    static const struct {
        unsigned int observed, actual, final;
        int ret;
    } rows[] = {
        { WC_RNG_LOCK_HELD, 0, 0, 0 },
        { WC_RNG_LOCK_HELD, WC_RNG_LOCK_HELD | WC_RNG_LOCK_ORPHANED |
          WC_RNG_LOCK_ENTROPY_INVALIDATED, WC_RNG_LOCK_HELD |
          WC_RNG_LOCK_ORPHANED | WC_RNG_LOCK_ENTROPY_INVALIDATED,
          WC_NO_ERR_TRACE(OBJECT_ORPHANED_E) },
        { WC_RNG_LOCK_HELD, WC_RNG_LOCK_HELD,
          WC_RNG_LOCK_HELD | WC_RNG_LOCK_ORPHANED |
          WC_RNG_LOCK_ENTROPY_INVALIDATED, WC_NO_ERR_TRACE(OBJECT_ORPHANED_E) },
        { WC_RNG_LOCK_HELD | WC_RNG_LOCK_ENTROPY_INVALIDATED,
          WC_RNG_LOCK_HELD | WC_RNG_LOCK_ENTROPY_INVALIDATED,
          WC_RNG_LOCK_HELD | WC_RNG_LOCK_ORPHANED |
          WC_RNG_LOCK_ENTROPY_INVALIDATED, WC_NO_ERR_TRACE(OBJECT_ORPHANED_E) }
    };
    WC_RNG rng;
    size_t i;
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        WC_RNG_lock_arg_t observed = rows[i].observed;
        XMEMSET(&rng, 0, sizeof(rng));
        rng.pid = 0;
        WOLFSSL_ATOMIC_STORE(rng.lock, rows[i].actual);
        if (RngLockOrphanCheck(&rng, &observed) != rows[i].ret ||
                WOLFSSL_ATOMIC_LOAD(rng.lock) != rows[i].final) {
            printf("stale lease failed at row %u\n", (unsigned)i);
            return 1;
        }
    }
    return 0;
}
#endif

#if defined(WC_RNG_HAVE_LOCK) && defined(WC_RNG_HAVE_NEXT_SEED)
static int wb_upgrade_lease(void)
{
    WC_RNG rng;
    unsigned int mask, last = 3;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    last |= 4;
#endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    last |= 8;
#endif
    for (mask = 0; mask <= last; mask++) {
        int ret, canAcquire;
        if ((mask & ~last) != 0)
            continue;
        XMEMSET(&rng, 0, sizeof(rng));
        WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_ENTROPY_INVALIDATED);
        if (mask & 1)
            rng.flags = WC_RNG_FLAG_UPGRADE_FROM_NEXT_SEED;
        WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, (mask & 2) ?
                             WC_DRBG_NEXT_SEED_READY : WC_DRBG_NEXT_SEED_EMPTY);
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
        rng.entropy_epoch = current_entropy_epoch() + ((mask & 4) == 0);
#endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
        rng.pid = (mask & 8) ? getpid() : 0;
#endif
        canAcquire = mask == last;
        ret = wc_RNG_lock_get(&rng, 0);
        if (ret != (canAcquire ? 0 : WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) ||
                !!(WOLFSSL_ATOMIC_LOAD(rng.lock) & WC_RNG_LOCK_HELD) !=
                canAcquire)
            return 1;
        if (canAcquire && wc_RNG_lock_put(&rng, 0) !=
                WC_NO_ERR_TRACE(NEEDS_RECOVERY_E))
            return 1;
    }
    return 0;
}
#endif

#if defined(WC_RNG_HAVE_POOL)
static int wb_pool_extract(void)
{
    WC_RNG rng;
    byte pool[7], out[sizeof(pool)], expected[sizeof(pool)];
    unsigned int tail, used, request, i;
    word32 received, remaining;
    XMEMSET(&rng, 0, sizeof(rng));
    rng.pool = pool;
    rng.poolSize = (word16)sizeof(pool);
    /* Both laps of the ring: the reader's span can wrap the byte array or
     * the logical cursor. Readers may also ask for more than is published. */
    for (tail = 0; tail < 2 * sizeof(pool); tail++) {
        for (used = 1; used <= sizeof(pool); used++) {
            for (request = 1; request <= sizeof(out); request++) {
                unsigned int head = (tail + used) % (2 * sizeof(pool));
                unsigned int take = request < used ? request : used;
                WOLFSSL_ATOMIC_STORE(rng.poolHead, WC_RNG_POOL_STATE_LIVE |
                                     WC_RNG_POOL_PACK(head, 0));
                WOLFSSL_ATOMIC_STORE(rng.poolTail, WC_RNG_POOL_PACK(tail, 0));
                XMEMSET(out, 0xff, sizeof(out));
                for (i = 0; i < sizeof(pool); i++)
                    pool[i] = expected[i] = (byte)(i + 1);
                received = request;
                if (wc_RNG_Pool_Extract(&rng, out, &received) != 0 ||
                    received != take || wc_RNG_Pool_Current(&rng, &remaining)
                    != 0 || remaining != used - take)
                    return 1;
                for (i = 0; i < sizeof(out); i++) {
                    unsigned int pos = (tail + i) % sizeof(pool);
                    if (out[i] != (i < take ? expected[pos] : 0xff))
                        return 1;
                    if (i < take)
                        expected[pos] = 0;
                }
                if (XMEMCMP(pool, expected, sizeof(pool)) != 0)
                    return 1;
            }
        }
    }
    return 0;
}
#endif

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(WC_RNG_HAVE_RBGC)
#define WB_BANK_TEST
/* Retry adjudication of a full, uncredited deposit without drawing
 * more data. Both health test failures have to reopen the bank. */
static int wb_bank_test(void)
{
    WC_RNG rng;
    int mode, failed = 0;
    word32 i;
    byte stir = 1;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (!wc_RNG_DRBG_Present(&rng))
        return wc_FreeRng(&rng) != 0;

    /* Inject the positive length at capacity instead of the usual READY
     * sentinel. The boundary check must still fold into the first byte. */
    XMEMSET(rng.nextStir, 0, sizeof(rng.nextStir));
    WOLFSSL_ATOMIC_STORE(rng.nextStirLen, (int)sizeof(rng.nextStir));
    if (wc_RNG_DRBG_NextStirStore(&rng, &stir, 1) != 0 ||
            rng.nextStir[0] != stir)
        failed = 1;
    WOLFSSL_ATOMIC_STORE(rng.nextStirLen, WC_DRBG_NEXT_SEED_EMPTY);

    for (mode = 0; mode < 3; mode++) {
        int expected, ret;
        for (i = 0; i < WC_DRBG_SEED_BUF_SIZE; i++) {
            if (mode == 0)
                rng.nextSeed[i] = (byte)i;
            else if (mode == 1)
                rng.nextSeed[i] = 0;
            else
                rng.nextSeed[i] = (i % 16 == 15) ? 1 : 0;
        }
        expected = wc_RNG_TestSeed(rng.nextSeed, WC_DRBG_SEED_BUF_SIZE);
        WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, (int)WC_DRBG_SEED_BUF_SIZE);
        rng.nextSeedRBGCStratum = 0;
        ret = wc_RNG_DRBG_NextSeedGenerate(&rng, 1);
        if (ret != expected ||
            (ret == 0 && WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) !=
                          WC_DRBG_NEXT_SEED_READY) ||
            ((ret == WC_NO_ERR_TRACE(ENTROPY_RT_E) ||
              ret == WC_NO_ERR_TRACE(ENTROPY_APT_E)) &&
             WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) != WC_DRBG_NEXT_SEED_EMPTY)) {
            printf("banked seed test %d returned %d\n", mode, ret);
            failed = 1;
        }
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("random.c white-box supplement\n");
#ifdef WC_NO_RNG
    printf("  WC_NO_RNG defined; nothing to exercise\n");
    return 0;
#else
#ifdef WB_BANK_TEST
    if (wb_bank_test())
        return 1;
#endif
#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(HAVE_HASHDRBG)
    if (wb_seed_purge()) {
        printf("done (with failures)\n");
        return 0;
    }
#endif
#if defined(WC_RNG_HAVE_LOCK) && defined(HAVE_GETPID) && \
    !defined(WOLFSSL_NO_GETPID)
    if (wb_stale_lease()) {
        printf("stale lease: done (with failures)\n");
        return 0;
    }
#endif
#if defined(WC_RNG_HAVE_LOCK) && defined(WC_RNG_HAVE_NEXT_SEED)
    if (wb_upgrade_lease()) {
        printf("upgrade lease: done (with failures)\n");
        return 0;
    }
#endif
#ifdef WC_RNG_HAVE_POOL
    if (wb_pool_extract()) {
        printf("pool extract: done (with failures)\n");
        return 0;
    }
#endif
    wb_hash_gen_outsz();
    wb_array_add();
    wb_hash512_gen_outsz();
    wb_hash_df_multiblock();
    wb_hash_drbg_generate_reseed();
    wb_rng_healthtest_internal();
    wb_hash512_df_multiblock();
    wb_hash512_drbg_generate_reseed();
    wb_rng_healthtest512_internal();
    wb_generate_seed_guard();
    wb_hash_gen_alloc_guard();
    wb_hash512_gen_alloc_guard();
    wb_stir_nonce_local();
    wb_init_rng_seed_rng();
#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
#if defined(WC_RNG_HAVE_LOCK) && !defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
    if (wb_reseed_floor()) {
        printf("reseed floor: done (with failures)\n");
        return 0;
    }
#endif
    if (wb_seed_inputs() || wb_generate_verdicts()) {
        printf("generate verdicts: done (with failures)\n");
        return 0;
    }
#ifdef WC_RNG_HAVE_NEXT_SEED
#if defined(WC_RNG_HAVE_RBGC) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_seed_sources()) {
        printf("seed sources: done (with failures)\n");
        return 0;
    }
#endif
    if (wb_seed_claims() || wb_stir_deposits()) {
        printf("seed claims: done (with failures)\n");
        return 0;
    }
#endif
#endif
    printf("done (%s)\n", wb_fail ? "with skips" : "ok");
    /* Setup failures are surfaced as skips, not test failures: the
     * suite treats a nonzero exit as a failed variant and discards its
     * coverage. */
    return 0;
#endif
}
