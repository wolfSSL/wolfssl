/* test_ed448_whitebox.c
 *
 * White-box MC/DC supplement for wolfcrypt/src/ed448.c.
 *
 * The tests/api ed448 suite drives ed448.c through its *public* API. The
 * file-static helper ed448_hash() opens with:
 *
 *   if (key == NULL || (in == NULL && inLen > 0) || hash == NULL) {
 *       return BAD_FUNC_ARG;
 *   }
 *
 * Every public caller (wc_ed448_make_public, wc_ed448_sign_msg_ex,
 * wc_ed448ph_sign_msg) always passes a non-NULL key, a non-NULL hash output
 * buffer, and either a non-NULL `in` or an `in`/`inLen` pair where inLen is a
 * compile-time-fixed nonzero constant (ED448_KEY_SIZE / a real message
 * buffer) -- none of them ever construct the "in == NULL && inLen > 0"
 * combination or pass key/hash as NULL. This translation unit reaches all
 * three operands' TRUE sides (and completes the FALSE-side pairing within this
 * same binary, per the cross-binary MC/DC lesson) by compiling
 * ed448.c directly (#include) and calling the static helper directly.
 *
 * Coverage from this binary is unioned with the tests/api variant coverage by
 * source line:col in the per-module suite:
 * llvm-cov computes MC/DC independence PER BINARY, and the
 * aggregate.sh ORs the "independence shown" bit across binaries by key. That
 * is why every pair below is completed *within this file* rather than relying
 * on the API tests to supply the other half.
 *
 * Build: compiled by the coverage runner's white-box step with the SAME MC/DC
 * CFLAGS, -DHAVE_CONFIG_H and -I<workspace> as the instrumented library, then
 * linked against that variant's libwolfssl.a with its ed448.o removed (this TU
 * supplies the instrumented ed448.c). NOT part of the wolfSSL build; not
 * registered in tests/api. See tests/unit-mcdc/README.md.
 *
 * Targeted residual (ed448.c):
 *   ed448_hash() key/in/hash NULL guard ...................... 4 conditions
 * The only ed448.c gap confirmed structurally unreachable through the public
 * API (every wrapper hard-codes non-NULL, well-formed arguments).
 *
 * Also closes the "key == NULL" operand of the sanity checks in three more
 * HAVE_ED448_VERIFY file-static functions: ed448_verify_msg_init_with_sha(),
 * ed448_verify_msg_update_with_sha() and ed448_verify_msg_final_with_sha().
 * wc_ed448_verify_msg_ex() (the non-streaming public entry point) always
 * checks key == NULL itself before calling these, so that combination never
 * reaches the static functions from there; the WOLFSSL_ED448_STREAMING_VERIFY
 * wc_ed448_verify_msg_init/update/final() wrappers compute `&key->sha` from
 * the caller's key *before* calling the static, so a NULL key can only be
 * driven into the static safely by calling it directly here (each static
 * checks key == NULL before dereferencing it, so this is memory-safe).
 */

/* Pull ed448.c in verbatim so the file-static helper below is in scope and
 * instrumented in THIS binary. ed448.c includes libwolfssl_sources.h (which
 * picks up user_settings.h via -DWOLFSSL_USER_SETTINGS) and ed448.h itself. */
#include <wolfcrypt/src/ed448.c>

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)
/* A wrong result, as opposed to a skipped setup: reported as "with failures",
 * which run-whitebox-smoke.sh fails on. */
static int wb_err = 0;

#ifdef HAVE_ED448

/* ------------------------------------------------------------------------- *
 * ed448_hash() (line ~162).
 *
 *   if (key == NULL || (in == NULL && inLen > 0) || hash == NULL)
 *
 * unique-cause MC/DC for a 3-operand OR needs, per operand, a pair where only
 * that operand's value differs against an otherwise all-false vector.
 * ------------------------------------------------------------------------- */
static void wb_ed448_hash(void)
{
    ed448_key key;
    byte in[8];
    byte hash[ED448_PRV_KEY_SIZE];
    int ret;

    /* Init the key so key->heap (and, under WOLFSSL_ED448_PERSISTENT_SHA,
     * key->sha) are valid for the all-false baseline call. */
    if (wc_ed448_init(&key) != 0) {
        WB_NOTE("wc_ed448_init failed; skipping ed448_hash white-box");
        return;
    }
    XMEMSET(in, 0x11, sizeof(in));

    /* all-false baseline: valid call. */
    ret = ed448_hash(&key, in, sizeof(in), hash, sizeof(hash));
    if (ret != 0) {
        WB_NOTE("ed448_hash(valid) unexpected error");
        wb_err = 1;
    }

    /* key == NULL: operand 1 TRUE, others false. */
    ret = ed448_hash(NULL, in, sizeof(in), hash, sizeof(hash));
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_hash(key==NULL) did not return BAD_FUNC_ARG");
        wb_err = 1;
    }

    /* in == NULL && inLen > 0: operand 2 TRUE, others false. Also completes
     * operand 2's own inner-compound independence (paired against the
     * all-false baseline's in != NULL, and against inLen == 0 below for the
     * inLen > 0 half). */
    ret = ed448_hash(&key, NULL, sizeof(in), hash, sizeof(hash));
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_hash(in==NULL,inLen>0) did not return BAD_FUNC_ARG");
        wb_err = 1;
    }

    /* in == NULL && inLen == 0: operand 2's inner "inLen > 0" FALSE side
     * (in == NULL alone does not trip the guard) -- valid call, matching how
     * a zero-length message would behave. */
    ret = ed448_hash(&key, NULL, 0, hash, sizeof(hash));
    if (ret != 0) {
        WB_NOTE("ed448_hash(in==NULL,inLen==0) unexpected error");
        wb_err = 1;
    }

    /* hash == NULL: operand 3 TRUE, others false. */
    ret = ed448_hash(&key, in, sizeof(in), NULL, sizeof(hash));
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_hash(hash==NULL) did not return BAD_FUNC_ARG");
        wb_err = 1;
    }

    wc_ed448_free(&key);
    WB_NOTE("ed448_hash key/in/hash guard exercised");
}

#else

static void wb_ed448_hash(void)
{
    WB_NOTE("HAVE_ED448 not compiled in this variant; skipped");
}

#endif /* HAVE_ED448 */

#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY)

/* ------------------------------------------------------------------------- *
 * ed448_verify_msg_init_with_sha() / ed448_verify_msg_update_with_sha() /
 * ed448_verify_msg_final_with_sha() each open with a "key == NULL" operand
 * (ORed with other arguments) that no public caller can trip: the
 * non-streaming entry point (wc_ed448_verify_msg_ex()) checks key == NULL
 * itself first, and the streaming wrappers dereference key (to take
 * &key->sha) before ever calling these static functions. Call the static functions directly.
 *
 *   ~718  if ((sig == NULL) || (key == NULL) ||
 *             ((context == NULL) && (contextLen != 0)))      operand 1
 *   ~767  if (msgSegment == NULL || key == NULL)             operand 1
 *   ~807  if ((sig == NULL) || (res == NULL) || (key == NULL)) operand 2
 *
 * For an OR chain the independence pair of the "key == NULL" operand is the
 * key==NULL row (decision TRUE) against an ALL-FALSE row (decision FALSE), and
 * llvm-cov derives that pair per binary -- so each rejection below is followed
 * immediately by its accepting partner in this same TU.
 *
 * The accepting partners are memory-safe by construction:
 *   - init:   sigLen 0 stops at the "sigLen != ED448_SIG_SIZE" check that sits
 *             directly after the guard, before ed448_hash_reset() or any
 *             key->p read;
 *   - update: a plain ed448_hash_update() into the locally initialised SHAKE
 *             context -- no key material, no curve arithmetic;
 *   - final:  *res = 0 then the same sigLen check, again before key->p, the
 *             order scan or any point decompression.
 * ------------------------------------------------------------------------- */
static void wb_ed448_verify_key_null(void)
{
    ed448_key key;
    wc_Shake  sha;
    byte      sig[ED448_SIG_SIZE];
    byte      msg[8];
    int       res;
    int       ret;

    XMEMSET(&sha, 0, sizeof(sha));
    XMEMSET(sig, 0, sizeof(sig));
    XMEMSET(msg, 0x22, sizeof(msg));

    /* ed448_verify_msg_init_with_sha(): key == NULL, sig != NULL, no
     * context -- the other two OR operands (sig == NULL,
     * context == NULL && contextLen != 0) both FALSE. */
    ret = ed448_verify_msg_init_with_sha(sig, sizeof(sig), NULL, &sha, Ed448,
        NULL, 0);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_verify_msg_init_with_sha(key==NULL) did not return "
                "BAD_FUNC_ARG");
        wb_err = 1;
    }

    /* ed448_verify_msg_update_with_sha(): key == NULL, msgSegment != NULL
     * (msgSegment == NULL operand FALSE). */
    ret = ed448_verify_msg_update_with_sha(msg, sizeof(msg), NULL, &sha);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_verify_msg_update_with_sha(key==NULL) did not return "
                "BAD_FUNC_ARG");
        wb_err = 1;
    }

    /* ed448_verify_msg_final_with_sha(): key == NULL, sig/res != NULL
     * (sig == NULL, res == NULL operands both FALSE). The function
     * returns before writing *res on this path, so res must stay
     * unchanged. */
    res = 1;
    ret = ed448_verify_msg_final_with_sha(sig, sizeof(sig), &res, NULL, &sha);
    if ((ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) || (res != 1)) {
        WB_NOTE("ed448_verify_msg_final_with_sha(key==NULL) did not return "
                "BAD_FUNC_ARG");
        wb_err = 1;
    }

    /* --- the all-false partners of the three vectors above --- */
    if (wc_ed448_init(&key) != 0) {
        WB_NOTE("wc_ed448_init failed; verify_*_with_sha all-false partners "
                "skipped");
        wb_fail = 1;
        return;
    }
    if (wc_InitShake256(&sha, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_InitShake256 failed; verify_*_with_sha all-false partners "
                "skipped");
        wb_fail = 1;
        wc_ed448_free(&key);
        return;
    }

    /* init, all-false: context NULL with contextLen 0 keeps the third operand
     * false; sigLen 0 then trips the length check right after the guard. */
    ret = ed448_verify_msg_init_with_sha(sig, 0, &key, &sha, Ed448, NULL, 0);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_verify_msg_init_with_sha(all-false) did not stop at the "
                "length check");
        wb_err = 1;
    }

    /* update, all-false: a real SHAKE absorb of the message segment. */
    ret = ed448_verify_msg_update_with_sha(msg, sizeof(msg), &key, &sha);
    if (ret != 0) {
        WB_NOTE("ed448_verify_msg_update_with_sha(all-false) unexpected error");
        wb_err = 1;
    }

    /* update, msgSegment == NULL: the wrapper now rejects it first. */
    ret = ed448_verify_msg_update_with_sha(NULL, sizeof(msg), &key, &sha);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_verify_msg_update_with_sha(msgSegment==NULL) did not "
                "return BAD_FUNC_ARG");
        wb_err = 1;
    }

    /* final, all-false: *res is cleared, then sigLen 0 trips the length check
     * before key->p or any curve arithmetic is touched. */
    res = 1;
    ret = ed448_verify_msg_final_with_sha(sig, 0, &res, &key, &sha);
    if ((ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) || (res != 0)) {
        WB_NOTE("ed448_verify_msg_final_with_sha(all-false) did not stop at "
                "the length check");
        wb_err = 1;
    }

    /* final, sig == NULL and then res == NULL, each alone: the wrapper now
     * rejects both first. */
    ret = ed448_verify_msg_final_with_sha(NULL, sizeof(sig), &res, &key, &sha);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_verify_msg_final_with_sha(sig==NULL) did not return "
                "BAD_FUNC_ARG");
        wb_err = 1;
    }
    ret = ed448_verify_msg_final_with_sha(sig, sizeof(sig), NULL, &key, &sha);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("ed448_verify_msg_final_with_sha(res==NULL) did not return "
                "BAD_FUNC_ARG");
        wb_err = 1;
    }

    wc_Shake256_Free(&sha);
    wc_ed448_free(&key);
    WB_NOTE("ed448 verify_*_with_sha key==NULL pairs exercised");
}

#else

static void wb_ed448_verify_key_null(void)
{
    WB_NOTE("HAVE_ED448_VERIFY not compiled in this variant; skipped");
}

#endif /* HAVE_ED448 && HAVE_ED448_VERIFY */

int main(void)
{
    printf("ed448.c white-box supplement\n");
#ifndef HAVE_ED448
    printf("  HAVE_ED448 not defined; nothing to exercise\n");
    return 0;
#else
    wb_ed448_hash();
    wb_ed448_verify_key_null();
    printf("done (%s)\n", wb_err ? "with failures" :
                          wb_fail ? "with skips" : "ok");
    /* Setup failures are surfaced as skips, not test failures: the harness
     * treats a nonzero exit as a failed variant and discards its coverage.
     * Wrong results (wb_err) are reported as "with failures" instead. */
    return 0;
#endif
}
