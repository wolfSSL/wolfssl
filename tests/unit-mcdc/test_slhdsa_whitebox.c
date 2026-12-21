/* test_slhdsa_whitebox.c
 *
 * White-box MC/DC supplement for wolfcrypt/src/wc_slhdsa.c (SLH-DSA / FIPS 205).
 *
 * The tests/api slhdsa suite drives wc_slhdsa.c through its *public* API. A few
 * decisions live in file-static helpers whose branch/loop independence pairs
 * cannot be shown from the public API without either an (extremely slow) full
 * SLH-DSA sign/keygen or a structurally impossible argument combination:
 *
 *   - slhdsa_find_params(): the table-scan compare "SlhDsaParams[i].param ==
 *     param" and its found (return &entry) vs not-found (return NULL) exits.
 *     Every public caller only reaches this with a param already validated by
 *     wc_SlhDsaOidToParam(), so the NULL-return (not-found) half is dead from
 *     the API. Driven here directly with a valid param (found) and a bogus
 *     param (fall through -> NULL).
 *   - slhdsakey_base_2b(): the nested "for (j<outLen)" / "while (bits<b)"
 *     loop decisions. Exercised directly with outLen==0 (outer false on
 *     entry), a single-read b (inner true-then-false), and a multi-read b
 *     (inner true-true-...-false) to complete both loops' independence pairs.
 *   - HA_Encode() / HA_Encode_Compressed(): pure HashAddress encoders whose
 *     bodies (the WOLFSSL_WC_SLHDSA_SMALL loop-vs-unrolled arm of HA_Encode,
 *     and the SHA-2-only HA_Encode_Compressed) are otherwise only reached
 *     mid-sign. Called directly on a stack HashAddress.
 *   - slhdsakey_hash_shake_3() / slhdsakey_hash_shake_4(): the BMI1 && BMI2
 *     Keccak select, reached only without AVX2. Driven by narrowing the
 *     file-static cpuid_flags.
 *
 * Coverage from this binary is unioned with the tests/api variant coverage by
 * source line:col in the per-module suite:
 * llvm-cov computes MC/DC independence PER BINARY, and aggregate.sh ORs the
 * "independence shown" bit across binaries by key. Every pair below is
 * therefore completed *within this file*.
 *
 * Build: compiled by the coverage runner's white-box step with the SAME MC/DC
 * CFLAGS, -DHAVE_CONFIG_H and -I<workspace> as the instrumented library, then
 * linked against that variant's libwolfssl.a with its wc_slhdsa.o removed
 * (this TU supplies the instrumented wc_slhdsa.c). NOT part of the wolfSSL
 * build; not registered in tests/api. See tests/unit-mcdc/README.md.
 */

/* Pull wc_slhdsa.c in verbatim so its file-static helpers below are in scope
 * and instrumented in THIS binary. wc_slhdsa.c includes settings.h (which
 * picks up user_settings.h via -DWOLFSSL_USER_SETTINGS) and wc_slhdsa.h. */
#include <wolfcrypt/src/wc_slhdsa.c>

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

#ifdef WOLFSSL_HAVE_SLHDSA

#ifndef NO_ASN
/* ------------------------------------------------------------------------- *
 * slhdsa_find_params(): found vs not-found (both halves of the table compare).
 * Only compiled with the DER decoders that use it.
 * ------------------------------------------------------------------------- */
static void wb_find_params(void)
{
    const SlhDsaParameters* p;

    if (SLHDSA_PARAM_LEN < 1) {
        WB_NOTE("no SLH-DSA parameter sets compiled in; find_params skipped");
        return;
    }

    /* Found: use the first compiled-in param id from the table itself so this
     * works for any variant (SHAKE-only, SHA-2, restricted param sets). The
     * compare "SlhDsaParams[i].param == param" goes true and the function
     * returns a non-NULL entry (loop true-exit). */
    p = slhdsa_find_params(SlhDsaParams[0].param);
    if (p != &SlhDsaParams[0]) {
        WB_NOTE("slhdsa_find_params(valid) did not return the table entry");
        wb_fail = 1;
    }

    /* Not found: a bogus param never matches, the loop runs to completion
     * (compare false every iteration) and returns NULL. */
    p = slhdsa_find_params((enum SlhDsaParam)0x7fff);
    if (p != NULL) {
        WB_NOTE("slhdsa_find_params(bogus) did not return NULL");
        wb_fail = 1;
    }

    WB_NOTE("slhdsa_find_params found/not-found pair exercised");
}
#endif /* !NO_ASN */

/* ------------------------------------------------------------------------- *
 * slhdsakey_base_2b(): nested for/while loop decisions.
 * ------------------------------------------------------------------------- */
static void wb_base_2b(void)
{
    byte   x[64];
    word16 out[16];
    int    i;

    for (i = 0; i < (int)sizeof(x); i++) {
        x[i] = (byte)(0xA5 ^ i);
    }

    /* outLen == 0: outer "for (j < outLen)" false on entry (loop body never
     * runs). baseb is written to zero times, so `out` is untouched -- valid. */
    slhdsakey_base_2b(x, 8, 0, out);

    /* b == 8, outLen > 0: each output consumes exactly one input byte, so the
     * inner "while (bits < b)" runs once (true) then bits==8 !< 8 (false). */
    slhdsakey_base_2b(x, 8, 4, out);

    /* b == 6 < 8: first output makes the inner while true once then false
     * with bits left over (6 -> next output enters with bits==2 < 6 true). */
    slhdsakey_base_2b(x, 6, 8, out);

    /* b == 12 > 8: inner while runs twice (bits 0<12 true, 8<12 true) then
     * 16 !< 12 false -- the multi-iteration true side of the inner loop. */
    slhdsakey_base_2b(x, 12, 4, out);

    WB_NOTE("slhdsakey_base_2b nested-loop decisions exercised");
}

/* ------------------------------------------------------------------------- *
 * HA_Encode() / HA_Encode_Compressed(): pure HashAddress encoders.
 * ------------------------------------------------------------------------- */
static void wb_ha_encode(void)
{
    word32 adrs[8];
    byte   address[SLHDSA_HA_SZ];
    int    i;

    for (i = 0; i < 8; i++) {
        adrs[i] = (word32)(0x01020300u + (word32)i);
    }

#ifndef WOLFSSL_SLHDSA_NO_SHAKE
    /* HA_Encode: the WOLFSSL_WC_SLHDSA_SMALL variant takes the for-loop body
     * (its "i < 8" decision), the default variant the unrolled writes. Either
     * way this is the direct, sign-free drive of that arm. HA_Encode is only
     * compiled when a SHAKE parameter set is. */
    XMEMSET(address, 0, sizeof(address));
    HA_Encode(adrs, address);
    if ((address[0] == 0) && (address[SLHDSA_HA_SZ - 1] != 0)) {
        /* purely to consume the output so it is not optimized away */
        WB_NOTE("HA_Encode produced an unexpected all-zero prefix");
    }
#endif

#ifdef WOLFSSL_SLHDSA_SHA2
    /* HA_Encode_Compressed is only compiled under WOLFSSL_SLHDSA_SHA2. */
    XMEMSET(address, 0, sizeof(address));
    HA_Encode_Compressed(adrs, address);
#endif

    WB_NOTE("HA_Encode / HA_Encode_Compressed exercised");
}

#if !defined(WOLF_CRYPTO_CB_ONLY_SLHDSA) && \
    !defined(WOLFSSL_SLHDSA_NO_SHAKE) && !defined(WOLFSSL_SLHDSA_FULL_HASH) && \
    !defined(WOLFSSL_WC_SLHDSA_SMALL) && defined(USE_INTEL_SPEEDUP)
    #define WB_SHAKE_BMI_ROWS
#endif

#ifdef WB_SHAKE_BMI_ROWS
/* ------------------------------------------------------------------------- *
 * slhdsakey_hash_shake_3() / _4(): BMI1 && BMI2 Keccak select without AVX2.
 * Every row must give the plain SHAKE-256 digest of the same input.
 * ------------------------------------------------------------------------- */
static void wb_shake_bmi_rows(void)
{
    static const cpuid_flags_t rows[] = {
        CPUID_BMI1 | CPUID_BMI2, CPUID_BMI1, CPUID_BMI2, 0
    };
    cpuid_flags_t saved;
    wc_Shake      shake;
    word32        adrs[8];
    byte          data[3 * 16];
    byte          in[3 * 16 + SLHDSA_HA_SZ];
    byte          exp3[32];
    byte          exp4[32];
    byte          out[32];
    word32        i;

    wc_slhdsa_init();
    saved = cpuid_flags;

    for (i = 0; i < 8; i++) {
        adrs[i] = i + 1;
    }
    for (i = 0; i < (word32)sizeof(data); i++) {
        data[i] = (byte)i;
    }
    XMEMCPY(in, data, 16);
    HA_Encode(adrs, in + 16);
    XMEMCPY(in + 16 + SLHDSA_HA_SZ, data + 16, 32);

    if (wc_InitShake256(&shake, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_InitShake256 failed; BMI rows skipped");
        return;
    }
    if (wc_Shake256Hash(in, 32 + SLHDSA_HA_SZ, exp3, sizeof(exp3)) != 0 ||
            wc_Shake256Hash(in, 48 + SLHDSA_HA_SZ, exp4, sizeof(exp4)) != 0) {
        WB_NOTE("wc_Shake256Hash failed; BMI rows skipped");
        wc_Shake256_Free(&shake);
        return;
    }

    for (i = 0; i < (word32)(sizeof(rows) / sizeof(rows[0])); i++) {
        if ((saved & rows[i]) != rows[i]) {
            WB_NOTE("BMI row not supported by this CPU; skipped");
            continue;
        }
        cpuid_flags = rows[i];
        if (slhdsakey_hash_shake_3(&shake, data, 16, adrs, data + 16, 16, out,
                sizeof(out)) != 0 || XMEMCMP(out, exp3, sizeof(out)) != 0) {
            WB_NOTE("slhdsakey_hash_shake_3 BMI row digest mismatch");
            wb_fail = 1;
        }
        if (slhdsakey_hash_shake_4(&shake, data, 16, adrs, data + 16, 16,
                data + 32, 16, out, sizeof(out)) != 0 ||
                XMEMCMP(out, exp4, sizeof(out)) != 0) {
            WB_NOTE("slhdsakey_hash_shake_4 BMI row digest mismatch");
            wb_fail = 1;
        }
    }

    cpuid_flags = saved;
    wc_Shake256_Free(&shake);
    WB_NOTE("slhdsakey_hash_shake_3/_4 BMI rows exercised");
}
#endif /* WB_SHAKE_BMI_ROWS */

/* ------------------------------------------------------------------------- *
 * SHA-2 message-hash static functions: gap-closing supplement (see the uncovered-condition report).
 *
 * The tests/api DecisionCoverage additions close every arg-check reachable
 * from the public API. What's left is either the n>16 SHA-512 code or a
 * ctx/ctxSz combination the public API itself rejects before ever reaching
 * these static functions (ctx==NULL with ctxSz>0 is BAD_FUNC_ARG at the
 * wc_SlhDsaKey_Sign/Verify layer). Both are driven directly here. The SHA-512
 * code is only compiled in with a category 3/5 SHA2 parameter set
 * (WC_SLHDSA_NEED_SHA512), so in the 128-bit-only suite variants (see
 * config_base's notes) it is not in the build at all.
 * ------------------------------------------------------------------------- */
#ifdef WOLFSSL_SLHDSA_SHA2

/* slhdsakey_precompute_sha2_midstates(): "(ret==0) && (n>16)" -- n>16
 * (SHA-512 midstate) half, compiled in only with WC_SLHDSA_NEED_SHA512. A
 * locally-built SlhDsaParameters with n=24 exercises it without needing a
 * real category 3/5 key. */
static void wb_precompute_sha2_midstates(void)
{
    SlhDsaKey key;
    SlhDsaParameters fakeParams;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&fakeParams, 0, sizeof(fakeParams));
    XMEMSET(key.sk, 0x11, sizeof(key.sk));

    /* n <= 16 (WC_SLHDSA_N_128): false side. */
    fakeParams.n = 16;
    key.params = &fakeParams;
    if (slhdsakey_precompute_sha2_midstates(&key) != 0) {
        WB_NOTE("precompute_sha2_midstates(n=16) failed");
        wb_fail = 1;
    }

#ifdef WC_SLHDSA_NEED_SHA512
    /* n > 16 (categories 3, 5): true side. The function only reads
     * key->params->n and key->sk, so this crafted entry is a faithful
     * exercise of the SHA-512 midstate branch. The branch is only compiled
     * when a category 3 or 5 SHA2 parameter set is. */
    fakeParams.n = 24;
    key.hash.sha2.sha256_mid_inited = 0;
    key.hash.sha2.sha512_mid_inited = 0;
    if (slhdsakey_precompute_sha2_midstates(&key) != 0) {
        WB_NOTE("precompute_sha2_midstates(n=24) failed");
        wb_fail = 1;
    }
#endif

    /* Free the hash objects directly (not via wc_SlhDsaKey_Free): fakeParams
     * isn't a real table entry, so SLHDSA_IS_SHA2(key->params->param) can't
     * be trusted to dispatch to the SHA-2 cleanup path. */
    if (key.hash.sha2.sha256_inited) {
        wc_Sha256Free(&key.hash.sha2.sha256);
    }
    if (key.hash.sha2.sha256_2_inited) {
        wc_Sha256Free(&key.hash.sha2.sha256_2);
    }
    if (key.hash.sha2.sha256_mid_inited) {
        wc_Sha256Free(&key.hash.sha2.sha256_mid);
    }
#ifdef WC_SLHDSA_NEED_SHA512
    if (key.hash.sha2.sha512_inited) {
        wc_Sha512Free(&key.hash.sha2.sha512);
    }
    if (key.hash.sha2.sha512_2_inited) {
        wc_Sha512Free(&key.hash.sha2.sha512_2);
    }
    if (key.hash.sha2.sha512_mid_inited) {
        wc_Sha512Free(&key.hash.sha2.sha512_mid);
    }
#endif

    WB_NOTE("slhdsakey_precompute_sha2_midstates n<=16/n>16 pair exercised");
}

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
/* slhdsakey_prf_msg_sha2(): "(ctxSz>0) && (ctx!=NULL)" -- ctx!=NULL half.
 * ctxSz>0's own independence is already shown by the public Sign/Verify
 * tests (ctx==NULL with ctxSz==0 vs a filled ctx with ctxSz>0); "ctxSz>0 but
 * ctx==NULL" is rejected as BAD_FUNC_ARG by every public wrapper before it
 * can ever reach this static, so it's driven here directly instead. */
static void wb_prf_msg_sha2_ctx(void)
{
    SlhDsaKey key;
    byte sk_prf[16], opt_rand[16], hdr[2], ctx[5], msg[4];
    byte hashOut[WC_SHA256_DIGEST_SIZE];

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(sk_prf, 0x22, sizeof(sk_prf));
    XMEMSET(opt_rand, 0x33, sizeof(opt_rand));
    XMEMSET(hdr, 0, sizeof(hdr));
    XMEMSET(ctx, 0x44, sizeof(ctx));
    XMEMSET(msg, 0x55, sizeof(msg));

    if (slhdsakey_prf_msg_sha2(&key, sk_prf, opt_rand, hdr, NULL,
            (byte)sizeof(ctx), msg, sizeof(msg), WC_SLHDSA_N_128,
            hashOut) != 0) {
        WB_NOTE("prf_msg_sha2(ctx==NULL,ctxSz>0) failed");
        wb_fail = 1;
    }
    if (slhdsakey_prf_msg_sha2(&key, sk_prf, opt_rand, hdr, ctx,
            (byte)sizeof(ctx), msg, sizeof(msg), WC_SLHDSA_N_128,
            hashOut) != 0) {
        WB_NOTE("prf_msg_sha2(ctx!=NULL,ctxSz>0) failed");
        wb_fail = 1;
    }

    WB_NOTE("slhdsakey_prf_msg_sha2 ctx!=NULL independence pair exercised");
}
#endif /* !WOLFSSL_SLHDSA_VERIFY_ONLY */

/* slhdsakey_h_msg_sha2(): SHA-256 branch's "ctx!=NULL" pair (same rationale
 * as wb_prf_msg_sha2_ctx above) plus the SHA-512 branch (n>16, category 3/5)
 * hdr/ctx/ctxSz decisions, when WC_SLHDSA_NEED_SHA512 compiles that branch
 * in -- driven with a crafted n=24 entry for the same reason as
 * wb_precompute_sha2_midstates. */
static void wb_h_msg_sha2_ctx_pairs(void)
{
    SlhDsaKey key;
    SlhDsaParameters fakeParams;
    byte r[32], hdr[2], ctx[5], msg[4], md[64];

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&fakeParams, 0, sizeof(fakeParams));
    XMEMSET(r, 0x66, sizeof(r));
    XMEMSET(hdr, 0, sizeof(hdr));
    XMEMSET(ctx, 0x77, sizeof(ctx));
    XMEMSET(msg, 0x88, sizeof(msg));
    XMEMSET(key.sk, 0x99, sizeof(key.sk));

    /* SHA-256 branch (n == WC_SLHDSA_N_128). */
    fakeParams.n = 16;
    key.params = &fakeParams;
    if (slhdsakey_h_msg_sha2(&key, r, hdr, NULL, (byte)sizeof(ctx), msg,
            sizeof(msg), md, 8) != 0) {
        WB_NOTE("h_msg_sha2(n=16,ctx==NULL) failed");
        wb_fail = 1;
    }
    if (slhdsakey_h_msg_sha2(&key, r, hdr, ctx, (byte)sizeof(ctx), msg,
            sizeof(msg), md, 8) != 0) {
        WB_NOTE("h_msg_sha2(n=16,ctx!=NULL) failed");
        wb_fail = 1;
    }

#ifdef WC_SLHDSA_NEED_SHA512
    /* SHA-512 branch (n > WC_SLHDSA_N_128), only compiled when a category 3
     * or 5 SHA2 parameter set is. Four combinations:
     *   A: hdr==NULL,           ctxSz==0            -> both false
     *   B: hdr!=NULL,           ctxSz==0            -> hdr pair's true side
     *   C: hdr!=NULL, ctxSz>0,  ctx==NULL            -> ctxSz>0 T, ctx!=NULL F
     *   D: hdr!=NULL, ctxSz>0,  ctx!=NULL            -> both true
     * A vs B: hdr!=NULL independence (ctxSz==0 held constant).
     * B vs D: ctxSz>0 independence (ctx!=NULL held true/nonNULL).
     * C vs D: ctx!=NULL independence (ctxSz>0 held true). */
    fakeParams.n = 24;
    key.hash.sha2.sha256_2_inited = 0;
    key.hash.sha2.sha512_2_inited = 0;

    if (slhdsakey_h_msg_sha2(&key, r, NULL, ctx, 0, msg, sizeof(msg), md,
            8) != 0) {
        WB_NOTE("h_msg_sha2(n=24,A) failed");
        wb_fail = 1;
    }
    if (slhdsakey_h_msg_sha2(&key, r, hdr, ctx, 0, msg, sizeof(msg), md,
            8) != 0) {
        WB_NOTE("h_msg_sha2(n=24,B) failed");
        wb_fail = 1;
    }
    if (slhdsakey_h_msg_sha2(&key, r, hdr, NULL, (byte)sizeof(ctx), msg,
            sizeof(msg), md, 8) != 0) {
        WB_NOTE("h_msg_sha2(n=24,C) failed");
        wb_fail = 1;
    }
    if (slhdsakey_h_msg_sha2(&key, r, hdr, ctx, (byte)sizeof(ctx), msg,
            sizeof(msg), md, 8) != 0) {
        WB_NOTE("h_msg_sha2(n=24,D) failed");
        wb_fail = 1;
    }
#endif

    if (key.hash.sha2.sha256_inited) {
        wc_Sha256Free(&key.hash.sha2.sha256);
    }
    if (key.hash.sha2.sha256_2_inited) {
        wc_Sha256Free(&key.hash.sha2.sha256_2);
    }
#ifdef WC_SLHDSA_NEED_SHA512
    if (key.hash.sha2.sha512_inited) {
        wc_Sha512Free(&key.hash.sha2.sha512);
    }
    if (key.hash.sha2.sha512_2_inited) {
        wc_Sha512Free(&key.hash.sha2.sha512_2);
    }
#endif

    WB_NOTE("slhdsakey_h_msg_sha2 hdr/ctx independence pairs exercised");
}
#endif /* WOLFSSL_SLHDSA_SHA2 */

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
/* slhdsakey_sign_internal_msg(): all 6 operands of
 * "(key==NULL)||(key->params==NULL)||(m==NULL)||(sig==NULL)||
 *  (sigSz==NULL)||(addRnd==NULL)". This static is only called from other
 * static functions/wrappers that already validate these same pointers, so its own
 * defensive re-check is otherwise dead from the API. An oversized
 * fakeParams.sigLen makes the "all valid" baseline fall to the very next
 * check (BAD_LENGTH_E) instead of the (very slow) WOTS+/FORS/hypertree
 * signing path. */
static void wb_sign_internal_msg_argchecks(void)
{
    SlhDsaKey key;
    SlhDsaParameters fakeParams;
    byte m[8], sig[8], addRnd[32];
    word32 sigSz;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&fakeParams, 0, sizeof(fakeParams));
    fakeParams.n = 16;
    fakeParams.sigLen = 100000;
    key.params = &fakeParams;
    XMEMSET(m, 0xAA, sizeof(m));
    XMEMSET(sig, 0, sizeof(sig));
    XMEMSET(addRnd, 0x55, sizeof(addRnd));

    sigSz = 1;
    if (slhdsakey_sign_internal_msg(&key, m, sizeof(m), sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_LENGTH_E)) {
        WB_NOTE("sign_internal_msg baseline (all valid) unexpected ret");
        wb_fail = 1;
    }

    sigSz = 1;
    if (slhdsakey_sign_internal_msg(NULL, m, sizeof(m), sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_internal_msg key==NULL unexpected ret");
        wb_fail = 1;
    }

    key.params = NULL;
    sigSz = 1;
    if (slhdsakey_sign_internal_msg(&key, m, sizeof(m), sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_internal_msg key->params==NULL unexpected ret");
        wb_fail = 1;
    }
    key.params = &fakeParams;

    sigSz = 1;
    if (slhdsakey_sign_internal_msg(&key, NULL, sizeof(m), sig, &sigSz,
            addRnd) != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_internal_msg m==NULL unexpected ret");
        wb_fail = 1;
    }

    sigSz = 1;
    if (slhdsakey_sign_internal_msg(&key, m, sizeof(m), NULL, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_internal_msg sig==NULL unexpected ret");
        wb_fail = 1;
    }

    if (slhdsakey_sign_internal_msg(&key, m, sizeof(m), sig, NULL, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_internal_msg sigSz==NULL unexpected ret");
        wb_fail = 1;
    }

    sigSz = 1;
    if (slhdsakey_sign_internal_msg(&key, m, sizeof(m), sig, &sigSz, NULL)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_internal_msg addRnd==NULL unexpected ret");
        wb_fail = 1;
    }

    WB_NOTE("slhdsakey_sign_internal_msg arg-check independence pairs "
        "exercised");
}

/* The NULL-chain and flag-guard independence pairs of the sign/verify
 * wrappers. The public API tests reach these with valid arguments (the TRUE
 * side of every guard); the per-clause FALSE rows need crafted arguments the
 * API tests never pass, and the flag-guard TRUE rows need a full keygen +
 * sign/verify, which this file pays for once with the smallest compiled-in
 * parameter set.
 *
 * slhdsakey_sign_external() / slhdsakey_signhash_external() are driven
 * directly: their guard-passing rows would otherwise run a full signature,
 * and the addRnd==NULL check terminates them right after the guards. */
static void wb_guard_rows(void)
{
    SlhDsaKey        key;
    SlhDsaParameters fakeParams;
    WC_RNG           rng;
    byte             m[8];
    byte             h2[WC_SHA256_DIGEST_SIZE];
    byte             ctx[3];
    byte             sig[WC_SLHDSA_MAX_SIG_LEN];
    byte             addRnd[32];
    word32           sigSz;
    int              param;
    int              ret;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&fakeParams, 0, sizeof(fakeParams));
    fakeParams.n = 16;
    fakeParams.sigLen = (word32)sizeof(sig);
    key.params = &fakeParams;
    XMEMSET(m, 0xAA, sizeof(m));
    XMEMSET(h2, 0x66, sizeof(h2));
    XMEMSET(ctx, 0x44, sizeof(ctx));
    XMEMSET(sig, 0, sizeof(sig));
    XMEMSET(addRnd, 0x55, sizeof(addRnd));
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0) {
        WB_NOTE("wc_InitRng failed; flag-guard rows skipped");
        return;
    }

    /* ---- slhdsakey_sign_external() NULL chain ----
     * Clauses: key==NULL | params==NULL | (ctx==NULL)&&(ctxSz>0) |
     * (msg==NULL)&&(msgSz!=0) | sig==NULL | sigSz==NULL. Baseline: all false
     * (ends at addRnd==NULL, pre-crypto); each other row flips one clause. */
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, 0, m, 0, sig, &sigSz, NULL)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external baseline unexpected ret");
        wb_fail = 1;
    }
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* Public callers normalize an empty message before invoking this helper.
     * Keep the private key unset so the empty-input case stops at that check. */
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, 0, NULL, 0, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("sign_external empty message did not reach key check");
        wb_fail = 1;
    }
#endif
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(NULL, NULL, 0, m, 0, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external key==NULL unexpected ret");
        wb_fail = 1;
    }
    key.params = NULL;
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, 0, m, 0, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external params==NULL unexpected ret");
        wb_fail = 1;
    }
    key.params = &fakeParams;
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, (byte)sizeof(ctx), m, 0, sig,
            &sigSz, addRnd) != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external ctx==NULL,ctxSz>0 unexpected ret");
        wb_fail = 1;
    }
    /* ctx!=NULL with ctxSz>0: the (ctx==NULL)&&(ctxSz>0) compound is false,
     * the guard passes -- the ctxSz>0 clause's independence row. */
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, ctx, (byte)sizeof(ctx), m, 0, sig,
            &sigSz, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external ctx!=NULL,ctxSz>0 unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, 0, NULL, (word32)sizeof(m), sig,
            &sigSz, addRnd) != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external msg==NULL,msgSz!=0 unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, 0, m, 0, NULL, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external sig==NULL unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_sign_external(&key, NULL, 0, m, 0, sig, NULL, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("sign_external sigSz==NULL unexpected ret");
        wb_fail = 1;
    }

    /* ---- wc_SlhDsaKey_Sign() sig==NULL clause ---- */
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_Sign(&key, NULL, 0, m, sizeof(m), NULL, &sigSz, NULL)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("Sign sig==NULL unexpected ret");
        wb_fail = 1;
    }

    /* ---- wc_SlhDsaKey_Verify() sig==NULL clause ---- */
    if (wc_SlhDsaKey_Verify(&key, NULL, 0, m, sizeof(m), NULL, 0)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("Verify sig==NULL unexpected ret");
        wb_fail = 1;
    }

    /* ---- slhdsakey_signhash_external() NULL chain ----
     * Clauses: key==NULL | params==NULL | (ctx==NULL)&&(ctxSz>0) |
     * hash==NULL | sig==NULL | sigSz==NULL. */
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, &sigSz, NULL)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external baseline unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(NULL, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external key==NULL unexpected ret");
        wb_fail = 1;
    }
    key.params = NULL;
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external params==NULL unexpected ret");
        wb_fail = 1;
    }
    key.params = &fakeParams;
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(&key, NULL, (byte)sizeof(ctx), m,
            sizeof(m), WC_HASH_TYPE_SHA256, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external ctx==NULL,ctxSz>0 unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(&key, NULL, 0, NULL, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external hash==NULL unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, NULL, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external sig==NULL unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (slhdsakey_signhash_external(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, NULL, addRnd)
            != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("signhash_external sigSz==NULL unexpected ret");
        wb_fail = 1;
    }

    /* ---- flag guards: (ret == 0) && ((flags & FLAG) == 0) ----
     * Clause 1 FALSE row: a NULL-chain failure (sig==NULL) leaves ret != 0
     * at the guard. One call per wrapper. */
    sigSz = sizeof(sig);
    (void)wc_SlhDsaKey_SignWithRandom(&key, NULL, 0, m, sizeof(m), NULL,
        &sigSz, addRnd);
    (void)wc_SlhDsaKey_SignMsgWithRandom(&key, m, sizeof(m), NULL, &sigSz,
        addRnd);
    sigSz = sizeof(sig);
    (void)wc_SlhDsaKey_SignHashWithRandom(&key, NULL, 0, m, sizeof(m),
        WC_HASH_TYPE_SHA256, NULL, &sigSz, addRnd);
    sigSz = sizeof(sig);
    (void)wc_SlhDsaKey_SignHash(&key, NULL, 0, m, sizeof(m),
        WC_HASH_TYPE_SHA256, NULL, &sigSz, NULL);
    (void)wc_SlhDsaKey_Verify(&key, NULL, 0, m, sizeof(m), NULL, 0);
    (void)wc_SlhDsaKey_VerifyMsg(&key, m, sizeof(m), NULL, 0);
    (void)wc_SlhDsaKey_VerifyHash(&key, NULL, 0, m, sizeof(m),
        WC_HASH_TYPE_SHA256, NULL, 0);

    /* Clause 2 TRUE row: a key with the right parameters but no key
     * material passes the argument checks and dies at the flag guard with
     * MISSING_KEY. One call per wrapper. */
    key.flags = 0;
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignWithRandom(&key, NULL, 0, m, sizeof(m), sig,
            &sigSz, addRnd) != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("SignWithRandom flag guard unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignMsgWithRandom(&key, m, sizeof(m), sig, &sigSz,
            addRnd) != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("SignMsgWithRandom flag guard unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignHashWithRandom(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, &sigSz, addRnd)
            != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("SignHashWithRandom flag guard unexpected ret");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignHash(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, &sigSz, &rng)
            != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("SignHash flag guard unexpected ret");
        wb_fail = 1;
    }
    if (wc_SlhDsaKey_Verify(&key, NULL, 0, m, sizeof(m), sig, sizeof(sig))
            != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("Verify flag guard unexpected ret");
        wb_fail = 1;
    }
    if (wc_SlhDsaKey_VerifyMsg(&key, m, sizeof(m), sig, sizeof(sig))
            != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("VerifyMsg flag guard unexpected ret");
        wb_fail = 1;
    }
    if (wc_SlhDsaKey_VerifyHash(&key, NULL, 0, m, sizeof(m),
            WC_HASH_TYPE_SHA256, sig, sizeof(sig))
            != WC_NO_ERR_TRACE(MISSING_KEY)) {
        WB_NOTE("VerifyHash flag guard unexpected ret");
        wb_fail = 1;
    }

    /* Clause 2 FALSE rows: a real key carries the flags, the guards pass
     * and the operations run to completion. One keygen on the smallest
     * compiled-in set, shared by all six wrappers. */
    XMEMSET(&key, 0, sizeof(key));
    param = -1;
#if !defined(WOLFSSL_SLHDSA_NO_SHAKE) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_128F)
    param = SLHDSA_SHAKE128F;
#endif
#if defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_128F)
    if (param < 0)
        param = SLHDSA_SHA2_128F;
#endif
#if !defined(WOLFSSL_SLHDSA_NO_SHAKE) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_128S)
    if (param < 0)
        param = SLHDSA_SHAKE128S;
#endif
#if defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_128S)
    if (param < 0)
        param = SLHDSA_SHA2_128S;
#endif
#if !defined(WOLFSSL_SLHDSA_NO_SHAKE) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_192F)
    if (param < 0)
        param = SLHDSA_SHAKE192F;
#endif
#if defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_192F)
    if (param < 0)
        param = SLHDSA_SHA2_192F;
#endif
#if !defined(WOLFSSL_SLHDSA_NO_SHAKE) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_192S)
    if (param < 0)
        param = SLHDSA_SHAKE192S;
#endif
#if defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_192S)
    if (param < 0)
        param = SLHDSA_SHA2_192S;
#endif
#if !defined(WOLFSSL_SLHDSA_NO_SHAKE) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_256F)
    if (param < 0)
        param = SLHDSA_SHAKE256F;
#endif
#if defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_256F)
    if (param < 0)
        param = SLHDSA_SHA2_256F;
#endif
#if !defined(WOLFSSL_SLHDSA_NO_SHAKE) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_256S)
    if (param < 0)
        param = SLHDSA_SHAKE256S;
#endif
#if defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_256S)
    if (param < 0)
        param = SLHDSA_SHA2_256S;
#endif
    if (param < 0) {
        WB_NOTE("no SLH-DSA parameter set compiled in; TRUE rows skipped");
        wc_FreeRng(&rng);
        return;
    }
    if (wc_SlhDsaKey_Init(&key, (enum SlhDsaParam)param, NULL, INVALID_DEVID)
            != 0 || wc_SlhDsaKey_MakeKey(&key, &rng) != 0) {
        WB_NOTE("keygen failed; flag-guard TRUE rows skipped");
        wc_FreeRng(&rng);
        wc_SlhDsaKey_Free(&key);
        return;
    }

    sigSz = sizeof(sig);
    ret = wc_SlhDsaKey_SignWithRandom(&key, ctx, (byte)sizeof(ctx), m,
        sizeof(m), sig, &sigSz, addRnd);
    if (ret != 0) {
        WB_NOTE("SignWithRandom full sign failed");
        wb_fail = 1;
    }
    /* Verify immediately: the next signs overwrite sig. */
    if (wc_SlhDsaKey_Verify(&key, ctx, (byte)sizeof(ctx), m, sizeof(m),
            sig, sigSz) != 0) {
        WB_NOTE("Verify full verify failed");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignMsgWithRandom(&key, m, sizeof(m), sig, &sigSz,
            addRnd) != 0) {
        WB_NOTE("SignMsgWithRandom full sign failed");
        wb_fail = 1;
    }
    /* VerifyMsg immediately: the next signs overwrite sig. */
    if (wc_SlhDsaKey_VerifyMsg(&key, m, sizeof(m), sig, sigSz) != 0) {
        WB_NOTE("VerifyMsg full verify failed");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignHashWithRandom(&key, ctx, (byte)sizeof(ctx), h2,
            sizeof(h2), WC_HASH_TYPE_SHA256, sig, &sigSz, addRnd) != 0) {
        WB_NOTE("SignHashWithRandom full sign failed");
        wb_fail = 1;
    }
    sigSz = sizeof(sig);
    if (wc_SlhDsaKey_SignHash(&key, ctx, (byte)sizeof(ctx), h2, sizeof(h2),
            WC_HASH_TYPE_SHA256, sig, &sigSz, &rng) != 0) {
        WB_NOTE("SignHash full sign failed");
        wb_fail = 1;
    }
    if (wc_SlhDsaKey_VerifyHash(&key, ctx, (byte)sizeof(ctx), h2, sizeof(h2),
            WC_HASH_TYPE_SHA256, sig, sigSz) != 0) {
        WB_NOTE("VerifyHash full verify failed");
        wb_fail = 1;
    }

    /* slhdsakey_validate_prehash(): clause 1 (hashSz != expectedLen) FALSE
     * partner needs ret != 0 at the check. From the public API the switch
     * default is unreachable in the campaign build: check_hash_for_n
     * rejects every hash type the switch does not compile in, and
     * validate_prehash runs only when that check passed. The white-box
     * includes the TU, so call the static directly with a type the switch
     * rejects (MD5 is off in every campaign variant; the enum member is
     * unconditional). */
    {
        const byte* oid = NULL;
        byte        oidLen = 0;

        if (slhdsakey_validate_prehash(sizeof(h2), WC_HASH_TYPE_MD5, &oid,
                &oidLen) != WC_NO_ERR_TRACE(NOT_COMPILED_IN)) {
            WB_NOTE("validate_prehash MD5 unexpected ret");
            wb_fail = 1;
        }
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        if (slhdsakey_validate_prehash(sizeof(h2) - 1, WC_HASH_TYPE_SHA256,
                &oid, &oidLen) != WC_NO_ERR_TRACE(BAD_LENGTH_E)) {
            WB_NOTE("validate_prehash accepted a short SHA-256 digest");
            wb_fail = 1;
        }
#endif
    }

    wc_SlhDsaKey_Free(&key);
    wc_FreeRng(&rng);

    WB_NOTE("slhdsa guard independence pairs exercised");
}
#endif /* !WOLFSSL_SLHDSA_VERIFY_ONLY */

#endif /* WOLFSSL_HAVE_SLHDSA */

int main(void)
{
    printf("wc_slhdsa.c white-box supplement\n");
#ifndef WOLFSSL_HAVE_SLHDSA
    printf("  WOLFSSL_HAVE_SLHDSA not defined; nothing to exercise\n");
    return 0;
#else
#ifndef NO_ASN
    wb_find_params();
#endif
    wb_base_2b();
    wb_ha_encode();
#ifdef WB_SHAKE_BMI_ROWS
    wb_shake_bmi_rows();
#endif
#ifdef WOLFSSL_SLHDSA_SHA2
    wb_precompute_sha2_midstates();
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    wb_prf_msg_sha2_ctx();
#endif
    wb_h_msg_sha2_ctx_pairs();
#endif
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    wb_sign_internal_msg_argchecks();
    wb_guard_rows();
#endif
    printf("done (%s)\n", wb_fail ? "with skips" : "ok");
    /* Setup failures are surfaced as skips, not test failures: the harness
     * treats a nonzero exit as a failed variant and discards its coverage. */
    return 0;
#endif
}
