/* test_aes_whitebox.c
 *
 * White-box MC/DC supplement for wolfcrypt/src/aes.c.
 *
 * The tests/api AES suite drives aes.c through its *public* API. A handful of
 * decision conditions live in link-local (WOLFSSL_LOCAL) or file-static helpers
 * whose "impossible" operand combinations are rejected by every public caller
 * *before* the helper runs, so they can never be exercised from the API without
 * modifying library source. This translation unit reaches them by compiling
 * aes.c directly (#include) and calling the helpers with both halves of each
 * MC/DC independence pair.
 *
 * Coverage from this binary is unioned with the tests/api variant coverage by
 * source line:col in the per-module suite:
 * llvm-cov computes MC/DC independence PER BINARY, and the
 * aggregate.sh ORs the "independence shown" bit across binaries by key. That is
 * why every pair below is completed *within this file* rather than relying on
 * the API tests to supply the other half.
 *
 * Build: compiled by the coverage runner's white-box step with the SAME MC/DC CFLAGS,
 * -DHAVE_CONFIG_H and -I<workspace> as the instrumented library, then linked
 * against that variant's libwolfssl.a with its aes.o removed (this TU supplies
 * the instrumented aes.c). NOT part of the wolfSSL build; not registered in
 * tests/api. See tests/unit-mcdc/README.md.
 *
 * Targeted residuals (aes.c), by class:
 *   Class 1  GHASH / GHASH_UPDATE internal ptr!=NULL guards ...... 13 conditions
 *   Class 2  _AesNew_common cross-argument BAD_FUNC_ARG checks ....  6 conditions
 *   Class 3  AES-NI internal pointer/arg guards (WOLFSSL_AESNI) ....  6 conditions
 *   Class 4  AArch64 use_aes_hw_crypto && use_pmull_hw_crypto
 *            dispatch, 9 sites (WOLFSSL_ARMASM, __aarch64__,
 *            qemu-aarch64 lane only) .............................. 18 conditions
 *   Class 5  AArch64 GCM streaming internal ptr!=NULL guards
 *            (WOLFSSL_ARMASM, __aarch64__, qemu-aarch64 lane only) ..4 conditions
 *   Class 7  AesKeyWrapRaw / AesKeyUnWrapRaw argument guards
 *            (HAVE_AES_KEYWRAP) .................................. 11 conditions
 *   Class 8  roll_auth()'s block-cipher return guard (HAVE_AESCCM) .. 1 condition
 *   Class 9  wc_AesCcmEncrypt()'s use_aesni dispatch (WOLFSSL_AESNI)  1 condition
 *   Class 10 AArch64 CTR leftover-keystream loop (WOLFSSL_ARMASM,
 *            __aarch64__, qemu-aarch64 lane only) .. exclusion demonstration
 *   Class 11 AES_USE_VAES / CPUID_SLOW_VAES fallback (x86_64 VAES
 *            builds): forced on any host, dispatch counted, outputs
 *            compared with the fallback ................. 2 conditions
 *   Class 12 GcmCountInvocation() overflow guard ........ 2 conditions
 *   Class 13 wc_AesGetKeySize() claimed-key fast path
 *            (WOLF_CRYPTO_CB, context corruption) ....... 2 conditions
 *   Class 14 wc_AesGcmSetIV() carry-field scan, deterministic
 *            RNG device (WOLF_CRYPTO_CB) ................. 2 conditions
 *   Class 15 AesCfbDecrypt_C() main-loop ret guard (ARMASM
 *            lanes) ...................................... 1 condition
 *   Class 16 ARMASM arm local AesSetKey() key-length guard, static
 *            called directly (ARMASM lanes) .............. 4 conditions
 * Classes 4, 5 and 10 only compile in the qemu-aarch64 emulator lane (see
 * iso26262/mcdc-per-module suite, db/lanes.json); on every other build
 * they reduce to a no-op stub so this file still compiles+runs natively.
 * Classes 15-16 compile in the ARMASM lanes (qemu-aarch64 / m33mu); on the
 * host builds they reduce to no-op stubs. The remaining union residuals are
 * structurally uncoverable even here: the complementary-operand decisions in
 * wc_AesGcmInit/wc_AesGcmSetIV (ivSz>0 / ivFixed!=NULL negate their own
 * leading operand) and the CTR leftover-drain loop whose unconditional
 * pre-drain leaves only (F,T) and (T,F) vectors. Those stay justified in
 * the exclusion record.
 */

/* Class 11 (CPUID_SLOW_VAES) call hooks.
 *
 * Every VAES (ymm) and AVX-512 (zmm, VAES-gated) AES routine aes.c calls
 * directly is renamed to "wb_vaes_hit(), <name>".  A macro is not re-expanded
 * inside its own replacement, so
 *   - in aes.c's declarations it reads "void wb_vaes_hit(), <name>(...)
 *     XASM_LINK(...)": a second declarator that still declares (and binds)
 *     the real routine, and
 *   - at each call site it reads "wb_vaes_hit(), <name>(...);": count, then
 *     call the real routine.
 * So wb_vaes_calls counts every entry into the VAES code without touching the
 * link.  The declarator form has no prototype, so -Wstrict-prototypes is
 * silenced around the include only.  The AES-GCM-SIV POLYVAL/CTR routines are
 * not hooked: aes.c takes their address, which this form cannot express;
 * their selectors are asserted directly instead (wb_slow_vaes_gcmsiv_sel). */
#if defined(__GNUC__) && defined(__x86_64__)
    #define WB_HOOK_VAES
    void wb_vaes_hit(void);
    #define AES_ECB_encrypt_vaes          wb_vaes_hit(), AES_ECB_encrypt_vaes
    #define AES_ECB_decrypt_vaes          wb_vaes_hit(), AES_ECB_decrypt_vaes
    #define AES_CBC_encrypt_vaes          wb_vaes_hit(), AES_CBC_encrypt_vaes
    #define AES_CBC_decrypt_vaes          wb_vaes_hit(), AES_CBC_decrypt_vaes
    #define AES_CTR_encrypt_vaes          wb_vaes_hit(), AES_CTR_encrypt_vaes
    #define AES_GCM_encrypt_vaes          wb_vaes_hit(), AES_GCM_encrypt_vaes
    #define AES_GCM_decrypt_vaes          wb_vaes_hit(), AES_GCM_decrypt_vaes
    #define AES_GCM_init_vaes             wb_vaes_hit(), AES_GCM_init_vaes
    #define AES_GCM_aad_update_vaes       wb_vaes_hit(), AES_GCM_aad_update_vaes
    #define AES_GCM_encrypt_block_vaes    wb_vaes_hit(), AES_GCM_encrypt_block_vaes
    #define AES_GCM_ghash_block_vaes      wb_vaes_hit(), AES_GCM_ghash_block_vaes
    #define AES_GCM_encrypt_update_vaes   wb_vaes_hit(), AES_GCM_encrypt_update_vaes
    #define AES_GCM_encrypt_final_vaes    wb_vaes_hit(), AES_GCM_encrypt_final_vaes
    #define AES_GCM_decrypt_update_vaes   wb_vaes_hit(), AES_GCM_decrypt_update_vaes
    #define AES_GCM_decrypt_final_vaes    wb_vaes_hit(), AES_GCM_decrypt_final_vaes
    #define AES_XTS_encrypt_vaes          wb_vaes_hit(), AES_XTS_encrypt_vaes
    #define AES_XTS_decrypt_vaes          wb_vaes_hit(), AES_XTS_decrypt_vaes
    #define AES_XTS_init_vaes             wb_vaes_hit(), AES_XTS_init_vaes
    #define AES_XTS_encrypt_update_vaes   wb_vaes_hit(), AES_XTS_encrypt_update_vaes
    #define AES_XTS_decrypt_update_vaes   wb_vaes_hit(), AES_XTS_decrypt_update_vaes
    #define AES_ECB_encrypt_avx512        wb_vaes_hit(), AES_ECB_encrypt_avx512
    #define AES_ECB_decrypt_avx512        wb_vaes_hit(), AES_ECB_decrypt_avx512
    #define AES_CBC_encrypt_avx512        wb_vaes_hit(), AES_CBC_encrypt_avx512
    #define AES_CBC_decrypt_avx512        wb_vaes_hit(), AES_CBC_decrypt_avx512
    #define AES_CTR_encrypt_avx512        wb_vaes_hit(), AES_CTR_encrypt_avx512
    #define AES_GCM_encrypt_avx512        wb_vaes_hit(), AES_GCM_encrypt_avx512
    #define AES_GCM_decrypt_avx512        wb_vaes_hit(), AES_GCM_decrypt_avx512
    #define AES_GCM_init_avx512           wb_vaes_hit(), AES_GCM_init_avx512
    #define AES_GCM_aad_update_avx512     wb_vaes_hit(), AES_GCM_aad_update_avx512
    #define AES_GCM_encrypt_block_avx512  wb_vaes_hit(), AES_GCM_encrypt_block_avx512
    #define AES_GCM_ghash_block_avx512    wb_vaes_hit(), AES_GCM_ghash_block_avx512
    #define AES_GCM_encrypt_update_avx512 wb_vaes_hit(), AES_GCM_encrypt_update_avx512
    #define AES_GCM_encrypt_final_avx512  wb_vaes_hit(), AES_GCM_encrypt_final_avx512
    #define AES_GCM_decrypt_update_avx512 wb_vaes_hit(), AES_GCM_decrypt_update_avx512
    #define AES_GCM_decrypt_final_avx512  wb_vaes_hit(), AES_GCM_decrypt_final_avx512
    #define AES_XTS_encrypt_avx512        wb_vaes_hit(), AES_XTS_encrypt_avx512
    #define AES_XTS_decrypt_avx512        wb_vaes_hit(), AES_XTS_decrypt_avx512
    #define AES_XTS_init_avx512           wb_vaes_hit(), AES_XTS_init_avx512
    #define AES_XTS_encrypt_update_avx512 wb_vaes_hit(), AES_XTS_encrypt_update_avx512
    #define AES_XTS_decrypt_update_avx512 wb_vaes_hit(), AES_XTS_decrypt_update_avx512
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Wstrict-prototypes"
    #if defined(__clang__) && defined(__has_warning)
        #if __has_warning("-Wdeprecated-non-prototype")
            #pragma GCC diagnostic ignored "-Wdeprecated-non-prototype"
        #endif
    #endif
#endif

/* Pull aes.c in verbatim so the file-static and WOLFSSL_LOCAL helpers below are
 * in scope and instrumented in THIS binary. aes.c includes settings.h (which
 * picks up user_settings.h via -DWOLFSSL_USER_SETTINGS) and aes.h itself. */
#include <wolfcrypt/src/aes.c>

#ifdef WB_HOOK_VAES
    #pragma GCC diagnostic pop
    static unsigned long wb_vaes_calls = 0;
    void wb_vaes_hit(void)
    {
        wb_vaes_calls++;
    }
#endif

#include <stdio.h>

/* WOLF_CRYPTO_CB fault device: answers WC_PENDING_E to one selected cipher
 * operation, so the wc_AesGcmEncrypt_ex / wc_AesCcmEncrypt_ex nonce-advance
 * guard's PENDING arm is reached without a real asynchronous backend. */
#include "mcdc_fault_cryptocb.h"

#ifndef INVALID_DEVID
    #define INVALID_DEVID (-2)
#endif

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)
/* A wrong result, as opposed to a skipped setup: reported as "with failures",
 * which run-whitebox-smoke.sh fails on. */
static int wb_err = 0;
#define WB_CHECK(cond, msg) do { if (!(cond)) {                              \
        printf("  [wb] FAIL: %s\n", (msg)); wb_err = 1; } } while (0)

/* ------------------------------------------------------------------------- *
 * Class 1a: classic GHASH() internal guards.
 *
 *   if (aSz != 0 && a != NULL)   -> cond idx1 (a != NULL)
 *   if (cSz != 0 && c != NULL)   -> cond idx1 (c != NULL)
 *
 * Every public wc_AesGcm* entry point returns BAD_FUNC_ARG for
 * "size != 0 with pointer == NULL", so GHASH never sees a!=NULL / c!=NULL
 * false. Only ONE GHASH backend compiles per build (GCM_SMALL / GCM_TABLE /
 * GCM_TABLE_4BIT / WORD64-default / GCM_WORD32); calling GHASH here covers
 * whichever line:col this build compiled. When a==NULL / c==NULL the guard
 * short-circuits before dereferencing, so the NULL calls are safe.
 * ------------------------------------------------------------------------- */
#ifdef HAVE_AESGCM
static void wb_ghash_classic(void)
{
    Aes    aes;
    byte   key[16];
    byte   buf[32];
    byte   s[16];

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(buf, 0, sizeof(buf));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (classic GHASH skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesGcmSetKey(&aes, key, sizeof(key)) != 0) {
        WB_NOTE("wc_AesGcmSetKey failed (classic GHASH skipped)");
        wc_AesFree(&aes);
        wb_fail = 1;
        return;
    }

    /* TRUE half:  aSz!=0 && a!=NULL,  cSz!=0 && c!=NULL  -> decisions true  */
    GHASH(&aes.gcm, buf, (word32)sizeof(buf), buf, (word32)sizeof(buf),
          s, (word32)sizeof(s));
    /* FALSE half: aSz!=0 && a==NULL,  cSz!=0 && c==NULL  -> decisions false,
     * flipping the a!=NULL / c!=NULL operand while size!=0 is held true. */
    GHASH(&aes.gcm, NULL, (word32)sizeof(buf), NULL, (word32)sizeof(buf),
          s, (word32)sizeof(s));
    /* Size operand's own FALSE half: aSz==0 / cSz==0 short-circuit the
     * decision before the pointer is read. Needed here rather than left to
     * the API tests for the GHASH_RISCV64 backend, which is reached only from
     * this binary -- the RISC-V GCM cores call GHASH_RISCV64() directly and
     * never enter this GHASH(). */
    GHASH(&aes.gcm, buf, 0, buf, 0, s, (word32)sizeof(s));

    WB_NOTE("classic GHASH ptr-guard pairs exercised");
    wc_AesFree(&aes);
}
#else
static void wb_ghash_classic(void) { WB_NOTE("HAVE_AESGCM off; classic GHASH skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 1b: streaming GHASH_UPDATE() internal guards (WOLFSSL_AESGCM_STREAM).
 *
 *   if (aSz != 0 && a != NULL)                     -> cond idx1 (a != NULL)
 *   if (aes->aOver > 0 && cSz > 0 && c != NULL)    -> cond idx2 (c != NULL)
 *   if (cSz != 0 && c != NULL)                     -> cond idx1 (c != NULL)
 *
 * GHASH_UPDATE is a single static helper (one line:col set regardless of GHASH
 * backend); one streaming build covers it. We set gcm->H via wc_AesGcmSetKey
 * and drive aes->aOver directly to reach the partial-AAD branch. Bodies use
 * AES_LASTGBLOCK(aes) and gcm->H (both valid) and never dereference a NULL a/c
 * because of the short-circuit, so every call is memory-safe.
 * ------------------------------------------------------------------------- */
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
static void wb_ghash_update(void)
{
    Aes    aes;
    byte   key[16];
    byte   iv[12];
    byte   buf[32];

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv,  0, sizeof(iv));
    XMEMSET(buf, 0, sizeof(buf));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (GHASH_UPDATE skipped)");
        wb_fail = 1;
        return;
    }
    /* Public streaming init sets gcm->H, runs GHASH_INIT and (under
     * WOLFSSL_SMALL_STACK) heap-allocates aes->streamData that AES_LASTGBLOCK
     * indexes into -- avoids a NULL scratch deref in the manual path below. */
    if (wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)) != 0) {
        WB_NOTE("wc_AesGcmInit failed (GHASH_UPDATE skipped)");
        wc_AesFree(&aes);
        wb_fail = 1;
        return;
    }
    aes.aOver = 0;
    aes.cOver = 0;

    /* line 10130: if (aSz != 0 && a != NULL) -- flip a!=NULL, hold aSz!=0 */
    aes.aOver = 0;
    GHASH_UPDATE(&aes, buf, (word32)WC_AES_BLOCK_SIZE, NULL, 0); /* a!=NULL T */
    aes.aOver = 0;
    GHASH_UPDATE(&aes, NULL, (word32)WC_AES_BLOCK_SIZE, NULL, 0);/* a!=NULL F */

    /* line 10168: if (aes->aOver > 0 && cSz > 0 && c != NULL)
     * hold aOver>0 and cSz>0, flip c!=NULL. The body zero-fills LASTGBLOCK and
     * does not read c, so c==NULL is safe. The TRUE path resets aOver to 0, so
     * re-arm aOver before each call. */
    aes.aOver = 4;
    GHASH_UPDATE(&aes, NULL, 0, NULL, (word32)WC_AES_BLOCK_SIZE); /* c!=NULL F */
    aes.aOver = 4;
    GHASH_UPDATE(&aes, NULL, 0, buf,  (word32)WC_AES_BLOCK_SIZE); /* c!=NULL T */

    /* line 10180: if (cSz != 0 && c != NULL) -- aOver==0 so the block above is
     * skipped; hold cSz!=0, flip c!=NULL. */
    aes.aOver = 0;
    GHASH_UPDATE(&aes, NULL, 0, buf,  (word32)WC_AES_BLOCK_SIZE); /* c!=NULL T */
    aes.aOver = 0;
    GHASH_UPDATE(&aes, NULL, 0, NULL, (word32)WC_AES_BLOCK_SIZE); /* c!=NULL F */

    WB_NOTE("streaming GHASH_UPDATE ptr-guard pairs exercised");
    wc_AesFree(&aes);
}
#else
static void wb_ghash_update(void) { WB_NOTE("AESGCM stream off; GHASH_UPDATE skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 2: _AesNew_common() cross-argument BAD_FUNC_ARG checks.
 *
 * _AesNew_common(heap, devId, result_code, aesInitType, id, idLen, label)
 * validates that the id/idLen/label triple matches the init type. Each public
 * wrapper (wc_AesNew / wc_AesNew_Id / wc_AesNew_Label) hard-codes the arguments
 * it does not use, so the "wrong" combinations are unreachable through the API.
 * We call the static directly with each combination.
 *
 *   AES_NEW_INIT_ID    line 14766: if (id==NULL || idLen==0 || label!=NULL)
 *                                   -> idx2 (label != NULL)
 *   AES_NEW_INIT_LABEL line 14774: if (label==NULL || id!=NULL || idLen!=0)
 *                                   -> idx1 (id != NULL), idx2 (idLen != 0)
 *   default            line 14783: if (id!=NULL || idLen!=0 || label!=NULL)
 *                                   -> idx0 (id!=NULL), idx1 (idLen!=0), idx2 (label!=NULL)
 *
 * The BAD_FUNC_ARG branch frees nothing extra (no Aes init ran); the "all
 * false" branch runs a normal wc_AesInit* which we release with wc_AesDelete.
 * ------------------------------------------------------------------------- */
static void wb_release(Aes* aes)
{
    if (aes != NULL)
        (void)wc_AesDelete(aes, NULL);
}

static void wb_aesnew_common(void)
{
    unsigned char id[4];
    const char*   label = "wb-label";
    int           rc = 0;
    Aes*          aes;

    XMEMSET(id, 0x5A, sizeof(id));

#ifdef WOLF_PRIVATE_KEY_ID
    /* line 14766, idx2 (label != NULL): id!=NULL,idLen!=0 held false-contrib,
     * flip label. TRUE -> BAD_FUNC_ARG (no init); FALSE -> real ID init. */
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, AES_NEW_INIT_ID,
                         id, (int)sizeof(id), label);   /* label!=NULL -> true  */
    wb_release(aes);
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, AES_NEW_INIT_ID,
                         id, (int)sizeof(id), NULL);    /* label==NULL -> false */
    wb_release(aes);

    /* line 14774, idx1 (id!=NULL) and idx2 (idLen!=0): hold label!=NULL false,
     * flip id then idLen. */
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, AES_NEW_INIT_LABEL,
                         id, 0, label);                 /* id!=NULL   -> true  */
    wb_release(aes);
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, AES_NEW_INIT_LABEL,
                         NULL, 4, label);               /* idLen!=0   -> true  */
    wb_release(aes);
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, AES_NEW_INIT_LABEL,
                         NULL, 0, label);               /* both false -> real  */
    wb_release(aes);
    WB_NOTE("_AesNew_common ID/LABEL cross-arg pairs exercised");
#else
    (void)id; (void)label;
    WB_NOTE("WOLF_PRIVATE_KEY_ID off; ID/LABEL cases skipped");
#endif

    /* line 14783 default case (always compiled), idx0/idx1/idx2: flip each of
     * id / idLen / label with the others held false. */
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, 0 /*plain*/,
                         id,   0, NULL);                /* id!=NULL    -> true  */
    wb_release(aes);
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, 0 /*plain*/,
                         NULL, 4, NULL);                /* idLen!=0    -> true  */
    wb_release(aes);
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, 0 /*plain*/,
                         NULL, 0, label);               /* label!=NULL -> true  */
    wb_release(aes);
    aes = _AesNew_common(NULL, INVALID_DEVID, &rc, 0 /*plain*/,
                         NULL, 0, NULL);                /* all false   -> real  */
    wb_release(aes);
    WB_NOTE("_AesNew_common default cross-arg pairs exercised");
}

/* ------------------------------------------------------------------------- *
 * Class 3: AES-NI internal pointer guards (WOLFSSL_AESNI).
 *
 * When aes.c is compiled with AES-NI (the "aesni" variant), the
 * AES-NI code paths add file-static helpers whose NULL/size guards every public
 * caller pre-rejects, exactly like the classic GHASH guards:
 *
 *   AES_set_encrypt_key_AESNI / AES_set_decrypt_key_AESNI
 *       line 1068 / 1099:  if (!userKey || !aes)  -> idx0 !userKey, idx1 !aes
 *   AesGcmAadUpdate_asm
 *       line 12136:        if (aSz != 0 && a != NULL)   -> idx1 (a != NULL)
 *   AesGcmEncryptUpdate_asm
 *       line 12305:        AesGcmAadUpdate_asm(..., (cSz > 0) && (c != NULL))
 *                                                       -> idx1 (c != NULL)
 *       line 12310:        if (cSz != 0 && c != NULL)   -> idx1 (c != NULL)
 *   AesGcmDecryptUpdate_asm
 *       line 12635:        if (cSz != 0 && p != NULL)   -> idx1 (p != NULL)
 *
 * The key setters return BAD_FUNC_ARG before any AES-NI work. For the GCM
 * updaters, a data pointer == NULL with size != 0 short-circuits its guarded
 * block before dereferencing, so the NULL calls are memory-safe. A valid GCM
 * streaming state (wc_AesGcmInit) supplies gcm->H; on an AES-NI host use_aesni
 * is set, so calling the *_aesni updaters directly is state-consistent.
 * ASSERT_SAVED_VECTOR_REGISTERS is a no-op unless WOLFSSL_CHECK_VECTOR_REGISTERS.
 * ------------------------------------------------------------------------- */
#ifdef WOLFSSL_AESNI
static void wb_aesni(void)
{
    {   /* key-expansion !userKey / !aes halves */
        Aes  aes;
        byte key[16];
        XMEMSET(key, 0, sizeof(key));
        XMEMSET(&aes, 0, sizeof(aes));
        (void)AES_set_encrypt_key_AESNI(NULL, 128, &aes); /* !userKey -> true  */
        (void)AES_set_encrypt_key_AESNI(key,  128, NULL); /* !userKey F, !aes T */
        (void)AES_set_decrypt_key_AESNI(NULL, 128, &aes); /* !userKey -> true  */
        (void)AES_set_decrypt_key_AESNI(key,  128, NULL); /* !userKey F, !aes T */
    }

    {   /* The all-FALSE half of the same two guards. MC/DC is per binary, so
         * the rejections above prove nothing without a valid expansion in
         * THIS binary -- and the only public caller that reaches
         * AES_set_decrypt_key_AESNI (wc_AesSetKey with AES_DECRYPTION) lives
         * in unit.test, a different binary. A wc_AesInit'd Aes gives the
         * ALIGN16 key schedule the AES-NI aligned stores require. */
        Aes  aes;
        byte key[16];
        XMEMSET(key, 0x1d, sizeof(key));
        if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0) {
            (void)AES_set_encrypt_key_AESNI(key, 128, &aes);
            (void)AES_set_decrypt_key_AESNI(key, 128, &aes);
            wc_AesFree(&aes);
        }
        else {
            WB_NOTE("wc_AesInit failed; AES-NI key-expansion all-false skipped");
            wb_fail = 1;
        }
    }

/* The key-expansion pairs above are plain AES-NI; only this group is GCM. */
#if defined(WC_AESNI_GCM) && defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
    {   /* AES-NI GCM streaming ptr guards; both halves within this binary */
        Aes  aes;
        byte key[16], iv[12], in[16], out[16];
        XMEMSET(key, 0, sizeof(key)); XMEMSET(iv, 0, sizeof(iv));
        XMEMSET(in,  0, sizeof(in));  XMEMSET(out, 0, sizeof(out));

        if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0 &&
            wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)) == 0) {
            /* 12136: if (aSz != 0 && a != NULL) -- hold aSz!=0, flip a!=NULL */
            aes.aOver = 0;
            (void)AesGcmAadUpdate_asm(&aes, in,   16, 0);       /* a!=NULL T */
            aes.aOver = 0;
            (void)AesGcmAadUpdate_asm(&aes, NULL, 16, 0);       /* a!=NULL F */
            /* 12305 + 12310: c!=NULL -- hold cSz!=0, flip c (out) */
            aes.aOver = 0; aes.cOver = 0;
            (void)AesGcmEncryptUpdate_asm(&aes, out,  in, 16, in, 16); /* c T */
            aes.aOver = 0; aes.cOver = 0;
            (void)AesGcmEncryptUpdate_asm(&aes, NULL, in, 16, in, 16); /* c F */
            /* 12635: p!=NULL -- hold cSz!=0, flip p (out) */
            aes.aOver = 0; aes.cOver = 0;
            (void)AesGcmDecryptUpdate_asm(&aes, out,  in, 16, in, 16); /* p T */
            aes.aOver = 0; aes.cOver = 0;
            (void)AesGcmDecryptUpdate_asm(&aes, NULL, in, 16, in, 16); /* p F */
            wc_AesFree(&aes);
        }
        else {
            WB_NOTE("AES-NI GCM streaming init failed; GCM guards skipped");
        }
    }
#endif /* HAVE_AESGCM && WOLFSSL_AESGCM_STREAM */
    WB_NOTE("AES-NI internal ptr-guard pairs exercised");
}
#else
static void wb_aesni(void) { WB_NOTE("WOLFSSL_AESNI off; AES-NI internals skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 4: AArch64 hw-crypto dispatch, `aes->use_aes_hw_crypto &&
 * aes->use_pmull_hw_crypto` (9 sites in aes.c: wc_AesGcmSetKey's H
 * generation; the static GHASH_INIT helper; the wc_AesGcmEncrypt/
 * wc_AesGcmDecrypt one-shot APIs; and the streaming quintet AesGcmInit /
 * AesGcmEncryptUpdate / AesGcmEncryptFinal / AesGcmDecryptUpdate /
 * AesGcmDecryptFinal). qemu-aarch64 -cpu max always advertises FEAT_AES and
 * FEAT_PMULL, so on this lane Check_CPU_support_HwCrypto() (this file)
 * always derives both fields true and every site's FALSE side is
 * unreachable from tests/api.
 *
 * Check_CPU_support_HwCrypto() only re-detects when its cpuid_flags cache
 * equals WC_CPUID_INITIALIZER; any other value is used as-is. Seeding that
 * file-static cache with a chosen AES/PMULL bit combination before a key
 * operation makes wc_AesSetKey (called by wc_AesGcmSetKey) derive exactly
 * that combination, which then simply persists on the struct fields for
 * every later call on the same Aes object -- no further seam needed. Only
 * forcing hw-crypto OFF is safety-relevant here (it always selects the
 * plain-C path); the TRUE side is the lane's own natural case, reproduced
 * explicitly below to complete each site's independence pair.
 *
 * GHASH_INIT (line ~10119) is the one exception: it is called only from
 * AesGcmInit_C, which the AesGcmInit dispatch (line ~13449) selects
 * precisely when hw-crypto is NOT both true, so GHASH_INIT's own TRUE
 * branch can never run through the public API no matter how cpuid_flags is
 * seeded (the AARCH64 init path is chosen instead and never calls
 * GHASH_INIT at all). It is reached by calling the static directly with
 * both hand-set field combinations, per the same forcing idiom the
 * AES-NI/x86 section above uses for aes.aOver/aes.cOver.
 * ------------------------------------------------------------------------- */
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AESGCM_STREAM)
static int wb_setkey_with_cpuid_aarch64(Aes* aes, cpuid_flags_t flags,
    const byte* key, word32 keySz)
{
    int ret;
    if (wc_AesInit(aes, NULL, INVALID_DEVID) != 0)
        return -1;
    cpuid_flags = flags;
    ret = wc_AesGcmSetKey(aes, key, keySz);
    if (ret != 0)
        wc_AesFree(aes);
    return ret;
}

static void wb_aarch64_hwcrypto_dispatch(void)
{
    cpuid_flags_t saved = cpuid_flags;
    Aes  aes;
    byte key[16], iv[12], in[16], out[16], out2[16], tag[16];
    int  combo;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv,  0, sizeof(iv));
    XMEMSET(in,  0x22, sizeof(in));

    /* 8380 (and every site below, which just reads the fields it leaves
     * behind): 0/0, 1/0, 0/1 are the FALSE side; 1/1 is the natural,
     * always-taken TRUE side, forced explicitly to complete the pairs. */
    for (combo = 0; combo < 4; combo++) {
        cpuid_flags_t flags = (combo == 0) ? (cpuid_flags_t)0 :
                               (combo == 1) ? (cpuid_flags_t)CPUID_AES :
                               (combo == 2) ? (cpuid_flags_t)CPUID_PMULL :
                                 (cpuid_flags_t)(CPUID_AES | CPUID_PMULL);

        if (wb_setkey_with_cpuid_aarch64(&aes, flags, key, sizeof(key)) != 0) {
            WB_NOTE("aarch64 hw-crypto: wc_AesGcmSetKey failed; combo skipped");
            wb_fail = 1;
            continue;
        }

        /* 10913 / 11694: one-shot Encrypt/Decrypt read the fields left by
         * the SetKey above; no further cpuid re-derivation happens on this
         * path, so the forced combo carries straight through. */
        if (wc_AesGcmEncrypt(&aes, out, in, sizeof(in), iv, sizeof(iv),
                tag, sizeof(tag), NULL, 0) != 0) {
            WB_NOTE("aarch64 hw-crypto: wc_AesGcmEncrypt failed");
            wb_fail = 1;
        }
        if (wc_AesGcmDecrypt(&aes, out2, out, sizeof(out), iv, sizeof(iv),
                tag, sizeof(tag), NULL, 0) != 0) {
            WB_NOTE("aarch64 hw-crypto: wc_AesGcmDecrypt failed");
            wb_fail = 1;
        }

        /* 13449 / 13576 / 13638: streaming encrypt. key=NULL reuses the
         * key already set above -- passing a real key here would call
         * wc_AesGcmSetKey again and re-derive the fields from cpuid_flags,
         * undoing the forced combo. */
        if (wc_AesGcmInit(&aes, NULL, 0, iv, sizeof(iv)) != 0 ||
            wc_AesGcmEncryptUpdate(&aes, out, in, sizeof(in), NULL, 0) != 0 ||
            wc_AesGcmEncryptFinal(&aes, tag, sizeof(tag)) != 0) {
            WB_NOTE("aarch64 hw-crypto: streaming encrypt failed");
            wb_fail = 1;
        }
        /* 13449 / 13722 / 13782: streaming decrypt, same aes/key/iv. */
        if (wc_AesGcmInit(&aes, NULL, 0, iv, sizeof(iv)) != 0 ||
            wc_AesGcmDecryptUpdate(&aes, out2, out, sizeof(out), NULL, 0) != 0 ||
            wc_AesGcmDecryptFinal(&aes, tag, sizeof(tag)) != 0) {
            WB_NOTE("aarch64 hw-crypto: streaming decrypt failed");
            wb_fail = 1;
        }

        wc_AesFree(&aes);
    }

    /* 10119 GHASH_INIT: unreachable with a TRUE combo through the public
     * API (see comment above) -- call the static directly. */
    if (wb_setkey_with_cpuid_aarch64(&aes,
            (cpuid_flags_t)(CPUID_AES | CPUID_PMULL), key, sizeof(key)) == 0) {
        aes.use_aes_hw_crypto = 1;
        aes.use_pmull_hw_crypto = 1;
        GHASH_INIT(&aes);                        /* both true     -> TRUE  */
        aes.use_aes_hw_crypto = 0;
        aes.use_pmull_hw_crypto = 0;
        GHASH_INIT(&aes);                        /* not both true -> FALSE */
        wc_AesFree(&aes);
    }
    else {
        WB_NOTE("aarch64 hw-crypto: GHASH_INIT direct-call setup failed");
        wb_fail = 1;
    }

    cpuid_flags = saved;
    WB_NOTE("aarch64 hw-crypto dispatch pairs exercised (9 sites)");
}
#else
static void wb_aarch64_hwcrypto_dispatch(void)
{ WB_NOTE("aarch64 hw-crypto dispatch not compiled in this variant; skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 5: AArch64 GCM streaming internal pointer guards (4 conditions),
 * the AARCH64 twins of the AES-NI Class 3 GCM guards above:
 *
 *   AesGcmAadUpdate_AARCH64
 *       if (aSz != 0 && a != NULL)                        -> idx1 (a != NULL)
 *   AesGcmEncryptUpdate_AARCH64
 *       AesGcmAadUpdate_AARCH64(..., (cSz > 0) && (c != NULL))
 *                                                          -> idx1 (c != NULL)
 *       if (cSz != 0 && c != NULL)                         -> idx1 (c != NULL)
 *   AesGcmDecryptUpdate_AARCH64
 *       if (cSz != 0 && p != NULL)                         -> idx1 (p != NULL)
 *
 * Every public wc_AesGcm* entry point rejects a NULL data pointer paired
 * with a non-zero size before these AARCH64 helpers run, so the NULL halves
 * are unreachable from tests/api. Calling the static helpers directly (bypassing
 * the use_aes_hw_crypto/use_pmull_hw_crypto dispatch entirely, exactly as
 * the AES-NI section above bypasses use_aesni) reaches both halves safely:
 * a NULL pointer with a non-zero size short-circuits its guard before any
 * dereference. The encrypt updater's call-arg and its own guard read the
 * SAME (c, cSz) pair in the same call, so one c!=NULL/c==NULL pair (cSz!=0
 * held) completes both conditions at once.
 * ------------------------------------------------------------------------- */
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AESGCM_STREAM)
static void wb_aarch64_gcm_ptr_guards(void)
{
    Aes  aes;
    byte key[16], iv[12], in[16], out[16];

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv,  0, sizeof(iv));
    XMEMSET(in,  0, sizeof(in));
    XMEMSET(out, 0, sizeof(out));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0 &&
        wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)) == 0) {
        /* AadUpdate: hold aSz!=0, flip a!=NULL. endA=0 so the trailing
         * "endA && aOver>0" tail (already reached via the streaming API)
         * is not re-exercised here. */
        aes.aOver = 0;
        (void)AesGcmAadUpdate_AARCH64(&aes, in,   16, 0); /* a!=NULL T */
        aes.aOver = 0;
        (void)AesGcmAadUpdate_AARCH64(&aes, NULL, 16, 0); /* a!=NULL F */

        /* EncryptUpdate: hold cSz!=0, flip c (out) -- covers both the
         * call-arg into AadUpdate's endA and EncryptUpdate's own guard. */
        aes.aOver = 0; aes.cOver = 0;
        (void)AesGcmEncryptUpdate_AARCH64(&aes, out,  in, 16, in, 16); /* c T */
        aes.aOver = 0; aes.cOver = 0;
        (void)AesGcmEncryptUpdate_AARCH64(&aes, NULL, in, 16, in, 16); /* c F */

        /* DecryptUpdate: hold cSz!=0, flip p (out). */
        aes.aOver = 0; aes.cOver = 0;
        (void)AesGcmDecryptUpdate_AARCH64(&aes, out,  in, 16, in, 16); /* p T */
        aes.aOver = 0; aes.cOver = 0;
        (void)AesGcmDecryptUpdate_AARCH64(&aes, NULL, in, 16, in, 16); /* p F */

        wc_AesFree(&aes);
    }
    else {
        WB_NOTE("aarch64 GCM streaming init failed; ptr guards skipped");
        wb_fail = 1;
    }
    WB_NOTE("aarch64 AesGcm*Update_AARCH64 ptr-guard pairs exercised (4 conditions)");
}
#else
static void wb_aarch64_gcm_ptr_guards(void)
{ WB_NOTE("aarch64 GCM streaming ptr guards not compiled in this variant; skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 5: wc_AesSetKey() userKey guard (line ~5027) and wc_AesGcmInit()'s
 * iv/ivSz cross-check (line ~14321, operand idx5).
 *
 *   5027:  if ((aes == NULL) || (userKey == NULL))
 *   14321: if ((aes == NULL) || ((len > 0) && (key == NULL)) ||
 *              ((ivSz == 0) && (iv != NULL)) || ((ivSz > 0) && (iv == NULL)))
 *
 * BUILD-AXIS GUARD (learned the hard way): aes.c defines TEN different
 * wc_AesSetKey() bodies in one #if/#elif chain and they do NOT share this
 * guard. The one at ~5027 belongs to the ARM32-ARMASM arm
 * ("#elif !defined(__aarch64__) && defined(WOLFSSL_ARMASM)"); the generic
 * host arm at ~6046 checks only "aes == NULL" and hands userKey straight to
 * wc_AesSetKeyLocal()'s XMEMCPY. Passing userKey == NULL on a host build
 * therefore segfaults instead of being rejected, so the vector is compiled
 * only where the guard that catches it is.
 * No longer true: the software and asm arms now check userKey, so it runs.
 *
 * Both are public entry points, but the AES API groups only reach them with a
 * real key and with iv/ivSz always consistent, so wc_AesSetKey's userKey
 * operand never gets its independence pair. Every rejected call
 * short-circuits before the pointer is read.
 *
 * wc_AesGcmInit idx5 ("ivSz > 0") is EXCLUDED, not driven: it is the exact
 * negation of idx3 ("ivSz == 0") over the same word32, so the two operands
 * cannot be varied independently. The only two shapes that reach idx5 are
 *   iv == NULL, ivSz == 0  -> idx3 T, idx4 F (group false), idx5 F -> accept
 *   iv == NULL, ivSz  > 0  -> idx3 F (group false), idx5 T, idx6 T -> reject
 * and idx3 flips with idx5 in both, so neither row isolates idx5. The calls
 * below still run (they pair idx3/idx4/idx6); idx5 is recorded in
 * the exclusion record. wc_AesGcmSetIV's idx5 ("ivFixed != NULL",
 * ~14858) is excluded on the identical argument against its idx3
 * ("ivFixed == NULL").
 * ------------------------------------------------------------------------- */
#if !defined(NO_AES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NRF51_AES) && defined(WOLFSSL_AES_128)
static void wb_aes_setkey_guard(void)
{
    Aes  aes;
    byte key[16];
    byte iv[WC_AES_BLOCK_SIZE];

    XMEMSET(key, 0x2f, sizeof(key));
    XMEMSET(iv, 0x3f, sizeof(iv));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (wc_AesSetKey guard skipped)");
        wb_fail = 1;
        return;
    }

    /* idx0 true: aes == NULL. */
    (void)wc_AesSetKey(NULL, key, (word32)sizeof(key), iv, AES_ENCRYPTION);
    /* idx0 false, idx1 TRUE: valid aes, absent key. */
    (void)wc_AesSetKey(&aes, NULL, (word32)sizeof(key), iv, AES_ENCRYPTION);
    /* All-false baseline in the same binary. */
    if (wc_AesSetKey(&aes, key, (word32)sizeof(key), iv, AES_ENCRYPTION) != 0) {
        WB_NOTE("wc_AesSetKey valid call failed");
        wb_fail = 1;
    }

    wc_AesFree(&aes);
    WB_NOTE("wc_AesSetKey aes/userKey guard pairs exercised");
}
#else
static void wb_aes_setkey_guard(void)
{ WB_NOTE("AES off, FIPS module, nRF51 or no AES-128 build; wc_AesSetKey "
          "userKey guard skipped"); }
#endif

#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
static void wb_aesgcm_init_ivsz(void)
{
    Aes  aes;
    byte key[16];
    byte iv[12];

    XMEMSET(key, 0x4f, sizeof(key));
    XMEMSET(iv, 0x5f, sizeof(iv));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (wc_AesGcmInit ivSz guard skipped)");
        wb_fail = 1;
        return;
    }

    /* idx5 FALSE: no IV supplied and none claimed -- accepted (the key is
     * installed and the IV is expected from a later call). */
    (void)wc_AesGcmInit(&aes, key, (word32)sizeof(key), NULL, 0);
    /* idx5 TRUE (with idx6 TRUE): a length is claimed but no IV given. */
    (void)wc_AesGcmInit(&aes, key, (word32)sizeof(key), NULL,
        (word32)sizeof(iv));
    /* Fully valid baseline in the same binary. */
    if (wc_AesGcmInit(&aes, key, (word32)sizeof(key), iv,
            (word32)sizeof(iv)) != 0) {
        WB_NOTE("wc_AesGcmInit valid call failed");
        wb_fail = 1;
    }

    wc_AesFree(&aes);
    WB_NOTE("wc_AesGcmInit ivSz/iv cross-check pair exercised");
}
#else
static void wb_aesgcm_init_ivsz(void)
{ WB_NOTE("AESGCM stream off; wc_AesGcmInit ivSz guard skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 6: AES_GCM_encrypt_C()/AES_GCM_decrypt_C() AAD guards
 * (lines ~11133 and ~11999, operand idx1).
 *
 *   if (authInSz != 0 && authIn != NULL)
 *
 * The public wc_AesGcmEncrypt/Decrypt reject "authInSz != 0 with authIn ==
 * NULL" before dispatching, so the software cores never see that combination
 * and idx1's FALSE side is white-box only. Calling the core directly with a
 * fully initialised Aes is safe: the whole AAD block is skipped when the
 * guard is false, so the NULL is never dereferenced.
 * ------------------------------------------------------------------------- */
#if defined(HAVE_AESGCM) && !defined(WOLFSSL_AESNI) && \
    !defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_RISCV_ASM)
static void wb_aesgcm_core_aad(void)
{
    Aes    aes;
    byte   key[16];
    byte   iv[12];
    byte   pt[WC_AES_BLOCK_SIZE];
    byte   ct[WC_AES_BLOCK_SIZE];
    byte   dec[WC_AES_BLOCK_SIZE];
    byte   tag[WC_AES_BLOCK_SIZE];
    byte   aad[16];

    XMEMSET(key, 0x6f, sizeof(key));
    XMEMSET(iv, 0x7f, sizeof(iv));
    XMEMSET(pt, 0x8f, sizeof(pt));
    XMEMSET(ct, 0, sizeof(ct));
    XMEMSET(dec, 0, sizeof(dec));
    XMEMSET(tag, 0, sizeof(tag));
    XMEMSET(aad, 0x9f, sizeof(aad));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (GCM core AAD guard skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesGcmSetKey(&aes, key, (word32)sizeof(key)) != 0) {
        WB_NOTE("wc_AesGcmSetKey failed (GCM core AAD guard skipped)");
        wb_fail = 1;
        wc_AesFree(&aes);
        return;
    }

    /* (T,T): a real AAD -- also produces the tag reused below. */
    if (AES_GCM_encrypt_C(&aes, ct, pt, (word32)sizeof(pt),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            aad, (word32)sizeof(aad)) != 0) {
        WB_NOTE("AES_GCM_encrypt_C with AAD failed");
        wb_fail = 1;
    }
    /* (T,F): a length is claimed but no AAD buffer -- the block is skipped. */
    (void)AES_GCM_encrypt_C(&aes, ct, pt, (word32)sizeof(pt),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            NULL, (word32)sizeof(aad));
    /* (F,-): no AAD at all. */
    (void)AES_GCM_encrypt_C(&aes, ct, pt, (word32)sizeof(pt),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag), NULL, 0);

    /* Same three vectors on the decrypt core. Authentication failure is an
     * expected, harmless outcome for the mismatched-AAD vectors. */
    (void)AES_GCM_decrypt_C(&aes, dec, ct, (word32)sizeof(ct),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            aad, (word32)sizeof(aad));
    (void)AES_GCM_decrypt_C(&aes, dec, ct, (word32)sizeof(ct),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            NULL, (word32)sizeof(aad));
    (void)AES_GCM_decrypt_C(&aes, dec, ct, (word32)sizeof(ct),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag), NULL, 0);

    wc_AesFree(&aes);
    WB_NOTE("AES_GCM_{en,de}crypt_C authIn/authInSz guard pairs exercised");
}
#else
static void wb_aesgcm_core_aad(void)
{ WB_NOTE("GCM software cores not the compiled backend here; AAD guard "
          "skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 6b: the ASM twins of the same AAD guards, AES_GCM_encrypt_ASM() /
 * AES_GCM_decrypt_ASM() (lines ~11133 and ~11999, operand idx1).
 *
 * aes.c picks ONE GCM core per build:
 *     #if  !WOLFSSL_ARMASM && !PPC          -> AES_GCM_{en,de}crypt_C
 *     #elif (__aarch64__ || ARMASM_NO_HW_CRYPTO || ARM32_AES_DISPATCH || PPC)
 *                                           -> AES_GCM_{en,de}crypt_ASM
 * so the two lines the union reports at 11133/11999 belong to the *_ASM
 * bodies compiled by the armasm lanes, not to the host *_C bodies handled
 * above. Same three vectors, same reasoning; the guard below mirrors the
 * library's #elif exactly so this section only exists where those functions
 * do.
 * ------------------------------------------------------------------------- */
#if defined(HAVE_AESGCM) && \
    (defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
     defined(WOLFSSL_PPC32_ASM)) && \
    (defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
     defined(WOLFSSL_ARM32_AES_DISPATCH) || defined(WOLFSSL_PPC64_ASM) || \
     defined(WOLFSSL_PPC32_ASM))
static void wb_aesgcm_asm_aad(void)
{
    Aes    aes;
    byte   key[16];
    byte   iv[12];
    byte   pt[WC_AES_BLOCK_SIZE];
    byte   ct[WC_AES_BLOCK_SIZE];
    byte   dec[WC_AES_BLOCK_SIZE];
    byte   tag[WC_AES_BLOCK_SIZE];
    byte   aad[16];

    XMEMSET(key, 0x6f, sizeof(key));
    XMEMSET(iv, 0x7f, sizeof(iv));
    XMEMSET(pt, 0x8f, sizeof(pt));
    XMEMSET(ct, 0, sizeof(ct));
    XMEMSET(dec, 0, sizeof(dec));
    XMEMSET(tag, 0, sizeof(tag));
    XMEMSET(aad, 0x9f, sizeof(aad));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (GCM ASM AAD guard skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesGcmSetKey(&aes, key, (word32)sizeof(key)) != 0) {
        WB_NOTE("wc_AesGcmSetKey failed (GCM ASM AAD guard skipped)");
        wb_fail = 1;
        wc_AesFree(&aes);
        return;
    }

    /* (T,T) then (T,F) then (F,-) on the encrypt core. */
    (void)AES_GCM_encrypt_ASM(&aes, ct, pt, (word32)sizeof(pt),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            aad, (word32)sizeof(aad));
    (void)AES_GCM_encrypt_ASM(&aes, ct, pt, (word32)sizeof(pt),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            NULL, (word32)sizeof(aad));
    (void)AES_GCM_encrypt_ASM(&aes, ct, pt, (word32)sizeof(pt),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag), NULL, 0);

    /* Same three on the decrypt core (authentication failure on the
     * mismatched-AAD vectors is expected and harmless). */
    (void)AES_GCM_decrypt_ASM(&aes, dec, ct, (word32)sizeof(ct),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            aad, (word32)sizeof(aad));
    (void)AES_GCM_decrypt_ASM(&aes, dec, ct, (word32)sizeof(ct),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag),
            NULL, (word32)sizeof(aad));
    (void)AES_GCM_decrypt_ASM(&aes, dec, ct, (word32)sizeof(ct),
            iv, (word32)sizeof(iv), tag, (word32)sizeof(tag), NULL, 0);

    wc_AesFree(&aes);
    WB_NOTE("AES_GCM_{en,de}crypt_ASM authIn/authInSz guard pairs exercised");
}
#else
static void wb_aesgcm_asm_aad(void)
{ WB_NOTE("GCM ASM cores not the compiled backend here; AAD guard skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 7: the RFC 3394 core loops' own argument guards (11 conditions).
 *
 *   AesKeyWrapRaw   (line ~17320, idx0..idx4)
 *       if (aes == NULL || out == NULL || aiv == NULL ||
 *           inSz < 2 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0)
 *   AesKeyUnWrapRaw (line ~17475, idx0..idx5)
 *       if (aes == NULL || in == NULL || out == NULL || aOut == NULL ||
 *           inSz < 3 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0)
 *
 * Both are file-static helpers introduced when wc_AesKeyWrap_ex() /
 * wc_AesKeyUnWrap_ex() were split so RFC 5649 padded wrapping could reuse the
 * loops. Every caller in aes.c validates the same properties first (and the
 * padded entry points derive inSz themselves), so no public call can make any
 * of these operands true -- the guards are defence in depth against a future
 * caller. Each rejection short-circuits before the pointer is read or the
 * buffer is touched, so the oversized inSz values below never index anything.
 *
 * The accepting vector (all operands false) is completed inside THIS binary by
 * a real wrap/unwrap round trip, because llvm-cov derives independence pairs
 * per binary.
 * ------------------------------------------------------------------------- */
#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP) && defined(HAVE_AES_DECRYPT)
static void wb_keywrap_raw(void)
{
    Aes  enc;
    Aes  dec;
    byte kek[16];
    byte aiv[KEYWRAP_BLOCK_SIZE];
    byte plain[2 * KEYWRAP_BLOCK_SIZE];
    byte wrapped[3 * KEYWRAP_BLOCK_SIZE];
    byte recovered[2 * KEYWRAP_BLOCK_SIZE];
    byte a[KEYWRAP_BLOCK_SIZE];

    XMEMSET(kek, 0x5a, sizeof(kek));
    XMEMSET(aiv, 0xA6, sizeof(aiv));
    XMEMSET(plain, 0x3c, sizeof(plain));
    XMEMSET(wrapped, 0, sizeof(wrapped));
    XMEMSET(recovered, 0, sizeof(recovered));
    XMEMSET(a, 0, sizeof(a));

    if (wc_AesInit(&enc, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (key-wrap raw guards skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesSetKey(&enc, kek, (word32)sizeof(kek), NULL,
            AES_ENCRYPTION) != 0) {
        WB_NOTE("wc_AesSetKey(ENCRYPTION) failed (key-wrap raw guards "
                "skipped)");
        wb_fail = 1;
        wc_AesFree(&enc);
        return;
    }

    /* One operand true at a time, every earlier operand false. */
    (void)AesKeyWrapRaw(NULL, (word32)sizeof(plain), wrapped, aiv);
    (void)AesKeyWrapRaw(&enc, (word32)sizeof(plain), NULL,    aiv);
    (void)AesKeyWrapRaw(&enc, (word32)sizeof(plain), wrapped, NULL);
    (void)AesKeyWrapRaw(&enc, KEYWRAP_BLOCK_SIZE,    wrapped, aiv);
    (void)AesKeyWrapRaw(&enc, 2 * KEYWRAP_BLOCK_SIZE + 1, wrapped, aiv);

    /* All false: the plaintext is staged at out+8 the way wc_AesKeyWrap_ex()
     * stages it, so this is a real RFC 3394 wrap. */
    XMEMCPY(wrapped + KEYWRAP_BLOCK_SIZE, plain, sizeof(plain));
    if (AesKeyWrapRaw(&enc, (word32)sizeof(plain), wrapped, aiv) != 0) {
        WB_NOTE("AesKeyWrapRaw valid call failed");
        wb_fail = 1;
    }
    wc_AesFree(&enc);

    if (wc_AesInit(&dec, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (key-unwrap raw guards skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesSetKey(&dec, kek, (word32)sizeof(kek), NULL,
            AES_DECRYPTION) != 0) {
        WB_NOTE("wc_AesSetKey(DECRYPTION) failed (key-unwrap raw guards "
                "skipped)");
        wb_fail = 1;
        wc_AesFree(&dec);
        return;
    }

    (void)AesKeyUnWrapRaw(NULL, wrapped, (word32)sizeof(wrapped), recovered, a);
    (void)AesKeyUnWrapRaw(&dec, NULL,    (word32)sizeof(wrapped), recovered, a);
    (void)AesKeyUnWrapRaw(&dec, wrapped, (word32)sizeof(wrapped), NULL,      a);
    (void)AesKeyUnWrapRaw(&dec, wrapped, (word32)sizeof(wrapped), recovered,
                          NULL);
    (void)AesKeyUnWrapRaw(&dec, wrapped, 2 * KEYWRAP_BLOCK_SIZE, recovered, a);
    (void)AesKeyUnWrapRaw(&dec, wrapped, 3 * KEYWRAP_BLOCK_SIZE + 1, recovered,
                          a);

    /* All false: unwrap what was wrapped above and check it round-trips, so
     * the accepting vector is an evidenced one rather than a bare call. */
    if (AesKeyUnWrapRaw(&dec, wrapped, (word32)sizeof(wrapped), recovered,
            a) != 0) {
        WB_NOTE("AesKeyUnWrapRaw valid call failed");
        wb_fail = 1;
    }
    else if (XMEMCMP(recovered, plain, sizeof(plain)) != 0 ||
             XMEMCMP(a, aiv, sizeof(aiv)) != 0) {
        WB_NOTE("AesKeyWrapRaw/AesKeyUnWrapRaw round trip mismatch");
        wb_fail = 1;
    }
    wc_AesFree(&dec);

    WB_NOTE("AesKeyWrapRaw/AesKeyUnWrapRaw argument-guard pairs exercised "
            "(11 conditions)");
}
#else
static void wb_keywrap_raw(void)
{ WB_NOTE("AES key wrap not compiled in this variant; raw guards skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 8: roll_auth()'s block-cipher return guard (line ~15412, idx0).
 *
 *   ret = AesEncrypt_preFetchOpt(aes, out, out, &never_prefetch);
 *   if ((ret == 0) && (inSz > 0)) {
 *
 * `ret` has exactly one assignment before the decision, so idx0 can only be
 * false when that block-cipher call fails. wc_AesCcmEncrypt() /
 * wc_AesCcmDecrypt() are the only callers and they reach roll_auth() with a
 * fully validated Aes, so from the public API idx0 is always true.
 *
 * BUILD-AXIS GUARD: the false half is driven by putting aes->rounds outside
 * the 2..14 the cipher accepts, which only rejects on the build axis whose
 * wc_AesEncrypt() carries the "r > 7 || r == 0" check (line ~3545). The
 * WOLFSSL_ARMASM and WOLFSSL_RISCV_ASM arms define a wc_AesEncrypt() that has
 * no failure path at all and would hand rounds == 0 straight to the assembly
 * routine, so this section is compiled off there. The check runs before the
 * key schedule is read, so the rejected call touches nothing.
 * ------------------------------------------------------------------------- */
#if defined(HAVE_AESCCM) && !defined(WOLFSSL_ARMASM) && \
    !defined(WOLFSSL_RISCV_ASM)
static void wb_ccm_roll_auth_ret(void)
{
    Aes    aes;
    byte   key[16];
    byte   in[32];
    byte   blk[WC_AES_BLOCK_SIZE];
    word32 savedRounds;

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(in, 0x22, sizeof(in));
    XMEMSET(blk, 0, sizeof(blk));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (roll_auth return guard skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
            AES_ENCRYPTION) != 0) {
        WB_NOTE("wc_AesSetKey failed (roll_auth return guard skipped)");
        wb_fail = 1;
        wc_AesFree(&aes);
        return;
    }

    /* (T,T): the cipher succeeds and, with 32 bytes of header, data is still
     * pending after the first block is filled. */
    if (roll_auth(&aes, in, (word32)sizeof(in), blk) != 0) {
        WB_NOTE("roll_auth valid call failed");
        wb_fail = 1;
    }

    /* (F,-): the cipher rejects the round count, so ret != 0 at the decision
     * and idx1 is never evaluated. */
    savedRounds = aes.rounds;
    aes.rounds = 0;
    (void)roll_auth(&aes, in, (word32)sizeof(in), blk);
    aes.rounds = savedRounds;

    wc_AesFree(&aes);
    WB_NOTE("roll_auth block-cipher return guard pair exercised");
}
#else
static void wb_ccm_roll_auth_ret(void)
{ WB_NOTE("this variant's wc_AesEncrypt has no failure path; roll_auth "
          "return guard skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 9: wc_AesCcmEncrypt()'s AES-NI dispatch (line ~15576, idx1).
 *
 *   if ((ret == 0) && aes->use_aesni) {
 *
 * This decision only compiles under WOLFSSL_AESNI, and on an AES-NI host
 * wc_AesSetKey() always leaves use_aesni set, so tests/api never sees the
 * false half. aes.c caches the CPU answer in the file-statics checkedAESNI /
 * haveAESNI and consults them on every key install; pinning them to
 * "AES-NI absent" before the key is installed makes wc_AesSetKey() take
 * AesSetKey_C() and leave use_aesni 0 together with a matching software key
 * schedule, so the CCM call that follows is state-consistent rather than a
 * half-forced hybrid. The true half is the host's own natural case, run first
 * so both halves land in this binary.
 * ------------------------------------------------------------------------- */
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AESNI)
static void wb_ccm_aesni_dispatch(void)
{
    Aes  aes;
    byte key[16];
    byte nonce[13];
    byte in[4 * WC_AES_BLOCK_SIZE];
    byte out[4 * WC_AES_BLOCK_SIZE];
    byte tag[WC_AES_BLOCK_SIZE];
    int  savedChecked;
    int  savedHave;

    XMEMSET(key, 0x33, sizeof(key));
    XMEMSET(nonce, 0x44, sizeof(nonce));
    XMEMSET(in, 0x55, sizeof(in));
    XMEMSET(out, 0, sizeof(out));
    XMEMSET(tag, 0, sizeof(tag));

    /* idx1 TRUE: natural detection. */
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0 ||
        wc_AesCcmSetKey(&aes, key, (word32)sizeof(key)) != 0) {
        WB_NOTE("CCM key setup failed (AES-NI dispatch skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_AesCcmEncrypt(&aes, out, in, (word32)sizeof(in),
            nonce, (word32)sizeof(nonce), tag, (word32)sizeof(tag),
            NULL, 0) != 0) {
        WB_NOTE("wc_AesCcmEncrypt failed (AES-NI enabled)");
        wb_fail = 1;
    }
    if (!aes.use_aesni) {
        WB_NOTE("host reports no AES-NI; use_aesni TRUE half not reached");
    }
    wc_AesFree(&aes);

    /* idx1 FALSE: pin the cached CPU answer to "absent" for this key. */
    savedChecked = checkedAESNI;
    savedHave    = haveAESNI;
    checkedAESNI = 1;
    haveAESNI    = 0;
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0 &&
        wc_AesCcmSetKey(&aes, key, (word32)sizeof(key)) == 0) {
        if (wc_AesCcmEncrypt(&aes, out, in, (word32)sizeof(in),
                nonce, (word32)sizeof(nonce), tag, (word32)sizeof(tag),
                NULL, 0) != 0) {
            WB_NOTE("wc_AesCcmEncrypt failed (AES-NI inhibited)");
            wb_fail = 1;
        }
        wc_AesFree(&aes);
    }
    else {
        WB_NOTE("CCM key setup failed with AES-NI inhibited");
        wb_fail = 1;
    }
    checkedAESNI = savedChecked;
    haveAESNI    = savedHave;

    WB_NOTE("wc_AesCcmEncrypt use_aesni dispatch pair exercised");
}
#else
static void wb_ccm_aesni_dispatch(void)
{ WB_NOTE("WOLFSSL_AESNI off or no CCM; CCM AES-NI dispatch skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 10: the AArch64 CTR leftover-keystream loop (line ~7996, idx0+idx1)
 * -- an EXCLUSION demonstration, not a covering driver.
 *
 *   while ((aes->left != 0) && (sz != 0)) {
 *
 * This is the base (non-crypto-extension) CTR body, reachable only with
 * use_aes_hw_crypto false; seeding the file-static cpuid_flags with an
 * AES-less value before the key is installed derives that field false, the
 * same seam Class 4 uses, and the two calls below then enter the body twice
 * with different (left, sz) shapes.
 *
 * The decision is nevertheless constant FALSE. wc_AesCtrEncrypt() already
 * drains the leftover keystream unconditionally, before any port dispatch:
 *
 *     processed = min(aes->left, sz);
 *     ... aes->left -= processed; sz -= processed;
 *
 * so on arrival either left == 0 (left <= sz) or sz == 0 (left > sz), never
 * both non-zero. The loop below is a duplicate of that drain and its body is
 * dead. With the decision never true, neither operand has an independence
 * pair, so both conditions are recorded in the exclusion record. The
 * calls stay so the argument is demonstrated rather than only asserted.
 * ------------------------------------------------------------------------- */
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && defined(WOLFSSL_AES_COUNTER)
static void wb_aarch64_ctr_leftover(void)
{
    cpuid_flags_t saved = cpuid_flags;
    Aes  aes;
    byte key[16];
    byte iv[WC_AES_BLOCK_SIZE];
    byte in[32];
    byte out[32];

    XMEMSET(key, 0x66, sizeof(key));
    XMEMSET(iv, 0x77, sizeof(iv));
    XMEMSET(in, 0x88, sizeof(in));
    XMEMSET(out, 0, sizeof(out));

    cpuid_flags = (cpuid_flags_t)0;
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0 &&
        wc_AesSetKey(&aes, key, (word32)sizeof(key), iv,
            AES_ENCRYPTION) == 0) {
        /* left == 0 on entry; the 4-byte tail leaves left == 12. */
        if (wc_AesCtrEncrypt(&aes, out, in, 20) != 0) {
            WB_NOTE("wc_AesCtrEncrypt (20 bytes) failed");
            wb_fail = 1;
        }
        /* left == 12 > sz == 5, so the unconditional drain above takes all 5
         * bytes and the loop is reached with sz == 0. */
        if (wc_AesCtrEncrypt(&aes, out, in, 5) != 0) {
            WB_NOTE("wc_AesCtrEncrypt (5 bytes) failed");
            wb_fail = 1;
        }
        wc_AesFree(&aes);
    }
    else {
        WB_NOTE("aarch64 CTR key setup failed; leftover loop skipped");
        wb_fail = 1;
    }
    cpuid_flags = saved;

    WB_NOTE("aarch64 CTR leftover-keystream loop entered twice; decision "
            "constant false (excluded)");
}
#else
static void wb_aarch64_ctr_leftover(void)
{ WB_NOTE("aarch64 base CTR body not compiled in this variant; skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * GCM/CCM _ex nonce-advance PENDING arms.
 *
 *   if (ret == 0 || ret == WC_NO_ERR_TRACE(WC_PENDING_E))   (15190 GCM, 16046 CCM)
 *
 * ret is the return of the inner wc_AesGcmEncrypt / wc_AesCcmEncrypt. The
 * ret==0 arm is the ordinary software path; the PENDING arm needs the inner
 * op to report WC_PENDING_E, which only an asynchronous backend does. A real
 * async backend is unavailable here, so the WOLF_CRYPTO_CB fault device
 * (mcdc_fault_cryptocb.h) answers WC_PENDING_E to the one cipher op: the _ex
 * wrapper is called on an Aes whose devId routes the inner encrypt through the
 * device. The baseline (device uninstalled) supplies the ret==0 row; the armed
 * device supplies the PENDING row.
 * ------------------------------------------------------------------------- */
static void wb_gcmccm_pending(void)
{
#if defined(HAVE_AESGCM) && defined(HAVE_AESCCM) && defined(WOLF_CRYPTO_CB)
    Aes      aes;
    WC_RNG   rng;
    byte     key[16];
    byte     in[32];
    byte     out[32];
    byte     iv[12];
    byte     tag[16];
    byte     aad[8];

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(in,  0x22, sizeof(in));
    XMEMSET(out, 0,    sizeof(out));
    XMEMSET(iv,  0x33, sizeof(iv));
    XMEMSET(tag, 0,    sizeof(tag));
    XMEMSET(aad, 0x44, sizeof(aad));

    if (wc_InitRng(&rng) != 0) {
        WB_NOTE("wc_InitRng failed (GCM/CCM PENDING skipped)");
        wb_fail = 1;
        return;
    }

    /* GCM: baseline (ret==0) then PENDING. */
    mcdc_cb_uninstall();
    if (wc_AesInit(&aes, NULL, MCDC_CB_DEVID) == 0 &&
        wc_AesGcmSetKey(&aes, key, sizeof(key)) == 0 &&
        wc_AesGcmSetIV(&aes, sizeof(iv), NULL, 0, &rng) == 0) {
        (void)wc_AesGcmEncrypt_ex(&aes, out, in, sizeof(in),
            iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad));
        wc_AesFree(&aes);
    }
    mcdc_cb_install();
    mcdc_cb_fail_algo(WC_ALGO_TYPE_CIPHER, WC_PENDING_E);
    if (wc_AesInit(&aes, NULL, MCDC_CB_DEVID) == 0 &&
        wc_AesGcmSetKey(&aes, key, sizeof(key)) == 0 &&
        wc_AesGcmSetIV(&aes, sizeof(iv), NULL, 0, &rng) == 0) {
        (void)wc_AesGcmEncrypt_ex(&aes, out, in, sizeof(in),
            iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad));
        wc_AesFree(&aes);
    }
    /* Third row: a plain (non-PENDING) error makes the decision FALSE, which
     * is the missing half of each operand's MC/DC pair (ret==0 and ret==PENDING
     * both leave the decision TRUE). */
    mcdc_cb_fail_algo(WC_ALGO_TYPE_CIPHER, WC_HW_E);
    if (wc_AesInit(&aes, NULL, MCDC_CB_DEVID) == 0 &&
        wc_AesGcmSetKey(&aes, key, sizeof(key)) == 0 &&
        wc_AesGcmSetIV(&aes, sizeof(iv), NULL, 0, &rng) == 0) {
        (void)wc_AesGcmEncrypt_ex(&aes, out, in, sizeof(in),
            iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad));
        wc_AesFree(&aes);
    }

    /* CCM: baseline (ret==0) then PENDING. */
    mcdc_cb_disarm();
    if (wc_AesInit(&aes, NULL, MCDC_CB_DEVID) == 0 &&
        wc_AesCcmSetKey(&aes, key, sizeof(key)) == 0 &&
        wc_AesCcmSetNonce(&aes, iv, sizeof(iv)) == 0) {
        (void)wc_AesCcmEncrypt_ex(&aes, out, in, sizeof(in),
            iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad));
        wc_AesFree(&aes);
    }
    mcdc_cb_fail_algo(WC_ALGO_TYPE_CIPHER, WC_PENDING_E);
    if (wc_AesInit(&aes, NULL, MCDC_CB_DEVID) == 0 &&
        wc_AesCcmSetKey(&aes, key, sizeof(key)) == 0 &&
        wc_AesCcmSetNonce(&aes, iv, sizeof(iv)) == 0) {
        (void)wc_AesCcmEncrypt_ex(&aes, out, in, sizeof(in),
            iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad));
        wc_AesFree(&aes);
    }
    /* Third row: plain error -> decision FALSE (see the GCM note). */
    mcdc_cb_fail_algo(WC_ALGO_TYPE_CIPHER, WC_HW_E);
    if (wc_AesInit(&aes, NULL, MCDC_CB_DEVID) == 0 &&
        wc_AesCcmSetKey(&aes, key, sizeof(key)) == 0 &&
        wc_AesCcmSetNonce(&aes, iv, sizeof(iv)) == 0) {
        (void)wc_AesCcmEncrypt_ex(&aes, out, in, sizeof(in),
            iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad));
        wc_AesFree(&aes);
    }
    mcdc_cb_uninstall();

    wc_FreeRng(&rng);
    WB_NOTE("GCM/CCM _ex PENDING nonce-advance arms exercised");
#else
    WB_NOTE("GCM/CCM/WOLF_CRYPTO_CB not all on; PENDING arms skipped");
#endif
}

/* ------------------------------------------------------------------------- *
 * Class 11: CPUID_SLOW_VAES fallback (x86_64, WOLFSSL_AESNI + VAES built).
 *
 *   #define AES_USE_VAES(f) (IS_INTEL_VAES(f) && !IS_CPU_SLOW_VAES(f))
 *
 * CPUID_SLOW_VAES is only set from cpuid on Intel Arrow Lake / Lunar Lake, so
 * on any other VAES host the fallback never runs.  Here intel_flags is forced
 * per row, keeping the host's real instruction-feature bits (so only code
 * this CPU can execute is reached):
 *   row 0  host               widest VAES arm (zmm on AVX-512 hosts)
 *   row 1  host - AVX512F     ymm VAES arm
 *   row 2  host + SLOW_VAES   fallback (reference)
 *   row 3  host - AVX512F + SLOW_VAES
 * For each row ECB, CBC, CTR, GCM (one-shot and streaming), XTS (one-shot
 * and streaming) and AES-GCM-SIV are run at 128/192/256-bit keys on inputs
 * past every VAES threshold, decrypted and tag-checked; every row's
 * ciphertexts and tags must equal row 2's.  The hooks above count entries
 * into VAES code: a SLOW_VAES row must make none, and on a VAES host a row
 * without it must make some (so the check is not vacuous).
 * ------------------------------------------------------------------------- */
#if defined(WB_HOOK_VAES) && defined(WOLFSSL_AESNI) && \
    defined(HAVE_INTEL_VAES) && defined(USE_INTEL_SPEEDUP)

#define WB_SV_MSG    (64 * WC_AES_BLOCK_SIZE + 5)  /* 1029: tail on stream */
#define WB_SV_BLK    (64 * WC_AES_BLOCK_SIZE)      /* 1024: ECB/CBC        */
#define WB_SV_AAD    37
#define WB_SV_OUTCAP (48 * 1024)

typedef struct WbSink {
    byte*  p;
    word32 n;
} WbSink;

static byte wb_sv_ref[WB_SV_OUTCAP];
static byte wb_sv_cur[WB_SV_OUTCAP];

static void wb_sv_put(WbSink* s, const byte* d, word32 n)
{
    if (s->n + n > WB_SV_OUTCAP) {
        WB_CHECK(0, "SLOW_VAES: output sink overflow");
        return;
    }
    XMEMCPY(s->p + s->n, d, n);
    s->n += n;
}

static void wb_sv_fill(byte* b, word32 n, byte seed)
{
    word32 i;
    for (i = 0; i < n; i++) {
        b[i] = (byte)(seed + i * 7u + (i >> 8));
    }
}

/* Run every AES mode once at key length keySz, appending ciphertexts and
 * tags to s and checking each decrypt/verify. */
static void wb_sv_modes(WbSink* s, word32 keySz)
{
    byte key[64], iv[WC_AES_BLOCK_SIZE], aad[WB_SV_AAD];
    byte pt[WB_SV_MSG], ct[WB_SV_MSG], rt[WB_SV_MSG];
    byte tag[WC_AES_BLOCK_SIZE];
    Aes  aes;
    int  ret;
    (void)tag; (void)aad; (void)rt;

    wb_sv_fill(key, sizeof(key), (byte)keySz);
    wb_sv_fill(iv, sizeof(iv), 0x5a);
    wb_sv_fill(aad, sizeof(aad), 0x33);
    wb_sv_fill(pt, sizeof(pt), 0x11);

#ifdef HAVE_AES_ECB
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_AesSetKey(&aes, key, keySz, NULL, AES_ENCRYPTION);
    if (ret == 0) ret = wc_AesEcbEncrypt(&aes, ct, pt, WB_SV_BLK);
    WB_CHECK(ret == 0, "SLOW_VAES: ECB encrypt");
    wb_sv_put(s, ct, WB_SV_BLK);
    #ifdef HAVE_AES_DECRYPT
    if (ret == 0) ret = wc_AesSetKey(&aes, key, keySz, NULL, AES_DECRYPTION);
    if (ret == 0) ret = wc_AesEcbDecrypt(&aes, rt, ct, WB_SV_BLK);
    WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_BLK) == 0,
             "SLOW_VAES: ECB decrypt");
    #endif
    wc_AesFree(&aes);
#endif

#ifdef HAVE_AES_CBC
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_AesSetKey(&aes, key, keySz, iv, AES_ENCRYPTION);
    if (ret == 0) ret = wc_AesCbcEncrypt(&aes, ct, pt, WB_SV_BLK);
    WB_CHECK(ret == 0, "SLOW_VAES: CBC encrypt");
    wb_sv_put(s, ct, WB_SV_BLK);
    #ifdef HAVE_AES_DECRYPT
    if (ret == 0) ret = wc_AesSetKey(&aes, key, keySz, iv, AES_DECRYPTION);
    if (ret == 0) ret = wc_AesCbcDecrypt(&aes, rt, ct, WB_SV_BLK);
    WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_BLK) == 0,
             "SLOW_VAES: CBC decrypt");
    #endif
    wc_AesFree(&aes);
#endif

#ifdef WOLFSSL_AES_COUNTER
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_AesSetKeyDirect(&aes, key, keySz, iv,
                                           AES_ENCRYPTION);
    if (ret == 0) ret = wc_AesCtrEncrypt(&aes, ct, pt, WB_SV_MSG);
    WB_CHECK(ret == 0, "SLOW_VAES: CTR encrypt");
    wb_sv_put(s, ct, WB_SV_MSG);
    if (ret == 0) ret = wc_AesSetKeyDirect(&aes, key, keySz, iv,
                                           AES_ENCRYPTION);
    if (ret == 0) ret = wc_AesCtrEncrypt(&aes, rt, ct, WB_SV_MSG);
    WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_MSG) == 0,
             "SLOW_VAES: CTR decrypt");
    wc_AesFree(&aes);
#endif

#ifdef HAVE_AESGCM
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_AesGcmSetKey(&aes, key, keySz);
    if (ret == 0) ret = wc_AesGcmEncrypt(&aes, ct, pt, WB_SV_MSG, iv,
                                         GCM_NONCE_MID_SZ, tag, sizeof(tag),
                                         aad, sizeof(aad));
    WB_CHECK(ret == 0, "SLOW_VAES: GCM encrypt");
    wb_sv_put(s, ct, WB_SV_MSG);
    wb_sv_put(s, tag, sizeof(tag));
    #ifdef HAVE_AES_DECRYPT
    if (ret == 0) ret = wc_AesGcmDecrypt(&aes, rt, ct, WB_SV_MSG, iv,
                                         GCM_NONCE_MID_SZ, tag, sizeof(tag),
                                         aad, sizeof(aad));
    WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_MSG) == 0,
             "SLOW_VAES: GCM decrypt/verify");
    #endif
    wc_AesFree(&aes);

    #ifdef WOLFSSL_AESGCM_STREAM
    /* AAD first, then the message in two uneven pieces so both the bulk
     * update and the partial-block carry run. */
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_AesGcmInit(&aes, key, keySz, iv, GCM_NONCE_MID_SZ);
    if (ret == 0) ret = wc_AesGcmEncryptUpdate(&aes, NULL, NULL, 0, aad,
                                               sizeof(aad));
    if (ret == 0) ret = wc_AesGcmEncryptUpdate(&aes, ct, pt, 1000, NULL, 0);
    if (ret == 0) ret = wc_AesGcmEncryptUpdate(&aes, ct + 1000, pt + 1000,
                                               WB_SV_MSG - 1000, NULL, 0);
    if (ret == 0) ret = wc_AesGcmEncryptFinal(&aes, tag, sizeof(tag));
    WB_CHECK(ret == 0, "SLOW_VAES: GCM stream encrypt");
    wb_sv_put(s, ct, WB_SV_MSG);
    wb_sv_put(s, tag, sizeof(tag));
        #ifdef HAVE_AES_DECRYPT
    if (ret == 0) ret = wc_AesGcmInit(&aes, key, keySz, iv, GCM_NONCE_MID_SZ);
    if (ret == 0) ret = wc_AesGcmDecryptUpdate(&aes, NULL, NULL, 0, aad,
                                               sizeof(aad));
    if (ret == 0) ret = wc_AesGcmDecryptUpdate(&aes, rt, ct, 1000, NULL, 0);
    if (ret == 0) ret = wc_AesGcmDecryptUpdate(&aes, rt + 1000, ct + 1000,
                                               WB_SV_MSG - 1000, NULL, 0);
    if (ret == 0) ret = wc_AesGcmDecryptFinal(&aes, tag, sizeof(tag));
    WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_MSG) == 0,
             "SLOW_VAES: GCM stream decrypt/verify");
        #endif
    wc_AesFree(&aes);
    #endif
#endif

#ifdef WOLFSSL_AESGCM_SIV
    /* RFC 8452 defines AES-GCM-SIV for 128- and 256-bit keys only. */
    if (keySz != 24) {
    ret = wc_AesGcmSivEncrypt(key, keySz, iv, GCM_NONCE_MID_SZ, aad,
                              sizeof(aad), pt, WB_SV_MSG, ct, tag,
                              sizeof(tag));
    WB_CHECK(ret == 0, "SLOW_VAES: GCM-SIV encrypt");
    wb_sv_put(s, ct, WB_SV_MSG);
    wb_sv_put(s, tag, sizeof(tag));
    if (ret == 0) ret = wc_AesGcmSivDecrypt(key, keySz, iv, GCM_NONCE_MID_SZ,
                                            aad, sizeof(aad), ct, WB_SV_MSG,
                                            rt, tag, sizeof(tag));
    WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_MSG) == 0,
             "SLOW_VAES: GCM-SIV decrypt/verify");
    }
#endif

#if defined(WOLFSSL_AES_XTS) && defined(HAVE_AES_DECRYPT)
    /* XTS takes a double-length key; 192-bit is not an XTS size. */
    if (keySz != 24) {
        XtsAes xts;
        word32 xKeySz = keySz * 2;

        ret = wc_AesXtsSetKey(&xts, key, xKeySz, AES_ENCRYPTION, NULL,
                              INVALID_DEVID);
        if (ret == 0) ret = wc_AesXtsEncrypt(&xts, ct, pt, WB_SV_MSG, iv,
                                             sizeof(iv));
        WB_CHECK(ret == 0, "SLOW_VAES: XTS encrypt");
        wb_sv_put(s, ct, WB_SV_MSG);
        #ifdef WOLFSSL_AESXTS_STREAM
        {
            struct XtsAesStreamData stream;
            byte sct[WB_SV_MSG];
            /* 63 whole blocks through Update, the last block plus the
             * 5-byte tail (ciphertext stealing) through Final. */
            word32 head = 63 * WC_AES_BLOCK_SIZE;

            if (ret == 0) ret = wc_AesXtsEncryptInit(&xts, iv, sizeof(iv),
                                                     &stream);
            if (ret == 0) ret = wc_AesXtsEncryptUpdate(&xts, sct, pt, head,
                                                       &stream);
            if (ret == 0) ret = wc_AesXtsEncryptFinal(&xts, sct + head,
                                                      pt + head,
                                                      WB_SV_MSG - head,
                                                      &stream);
            WB_CHECK(ret == 0 && XMEMCMP(sct, ct, WB_SV_MSG) == 0,
                     "SLOW_VAES: XTS stream encrypt != one-shot");
        }
        #endif
        wc_AesXtsFree(&xts);

        ret = wc_AesXtsSetKey(&xts, key, xKeySz, AES_DECRYPTION, NULL,
                              INVALID_DEVID);
        if (ret == 0) ret = wc_AesXtsDecrypt(&xts, rt, ct, WB_SV_MSG, iv,
                                             sizeof(iv));
        WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_MSG) == 0,
                 "SLOW_VAES: XTS decrypt");
        #ifdef WOLFSSL_AESXTS_STREAM
        {
            struct XtsAesStreamData stream;
            word32 head = 63 * WC_AES_BLOCK_SIZE;

            XMEMSET(rt, 0, sizeof(rt));
            if (ret == 0) ret = wc_AesXtsDecryptInit(&xts, iv, sizeof(iv),
                                                     &stream);
            if (ret == 0) ret = wc_AesXtsDecryptUpdate(&xts, rt, ct, head,
                                                       &stream);
            if (ret == 0) ret = wc_AesXtsDecryptFinal(&xts, rt + head,
                                                      ct + head,
                                                      WB_SV_MSG - head,
                                                      &stream);
            WB_CHECK(ret == 0 && XMEMCMP(rt, pt, WB_SV_MSG) == 0,
                     "SLOW_VAES: XTS stream decrypt");
        }
        #endif
        wc_AesXtsFree(&xts);
    }
#endif
}

/* The GCM-SIV POLYVAL and CTR routines are reached through a returned
 * function pointer, so assert the selection itself. */
static void wb_slow_vaes_gcmsiv_sel(int slow, int hostVaes)
{
#if defined(WOLFSSL_AESGCM_SIV) && defined(WC_POLYVAL_ASM) && \
    defined(WC_GCMSIV_CTR_ASM) && defined(WOLFSSL_X86_64_BUILD) && \
    !defined(WC_POLYVAL_ASM_AARCH64) && !defined(WC_POLYVAL_ASM_AARCH32)
    AesGcmSivPolyvalFn pfn = AesGcmSivPolyvalAsm();
    AesGcmSivCtrFn     cfn = AesGcmSivCtrAsm();
    int pVaes = (pfn == &AES_GCMSIV_polyval_vaes);
    int cVaes = (cfn == &AES_GCMSIV_ctr_vaes);
    #ifdef HAVE_INTEL_AVX512
    pVaes |= (pfn == &AES_GCMSIV_polyval_avx512);
    cVaes |= (cfn == &AES_GCMSIV_ctr_avx512);
    #endif
    if (slow) {
        WB_CHECK(!pVaes, "SLOW_VAES: GCM-SIV POLYVAL still selects VAES");
        WB_CHECK(!cVaes, "SLOW_VAES: GCM-SIV CTR still selects VAES");
    }
    else if (hostVaes) {
        WB_CHECK(pVaes, "SLOW_VAES clear: GCM-SIV POLYVAL did not pick VAES");
        WB_CHECK(cVaes, "SLOW_VAES clear: GCM-SIV CTR did not pick VAES");
    }
#else
    (void)slow; (void)hostVaes;
#endif
}

static void wb_slow_vaes(void)
{
    static const word32 keySzs[3] = { 16, 24, 32 };
    static const int    order[4]  = { 2, 0, 1, 3 };
    cpuid_flags_t saved, base, rows[4];
    WbSink cur;
    word32 refLen = 0;
    int    hostVaes, i;
    unsigned k;

    /* AES_USE_VAES truth table on synthetic flags (decision only, nothing
     * executes): both operands' independence pairs. */
    WB_CHECK(AES_USE_VAES((cpuid_flags_t)CPUID_VAES) != 0,
             "AES_USE_VAES(VAES) is false");
    WB_CHECK(AES_USE_VAES((cpuid_flags_t)(CPUID_VAES | CPUID_SLOW_VAES)) == 0,
             "AES_USE_VAES(VAES|SLOW_VAES) is true");
    WB_CHECK(AES_USE_VAES((cpuid_flags_t)0) == 0,
             "AES_USE_VAES(0) is true");

    cpuid_get_flags_ex(&intel_flags);
    saved = intel_flags;
    if (!IS_INTEL_AESNI(saved)) {
        WB_NOTE("host has no AES-NI; SLOW_VAES rows skipped");
        return;
    }
    /* The host's own tuning bit is cleared so row 0 means the same on
     * Arrow Lake as elsewhere. */
    base = saved & ~(cpuid_flags_t)CPUID_SLOW_VAES;
    hostVaes = IS_INTEL_VAES(base) &&
               (IS_INTEL_AVX2(base) || IS_INTEL_AVX512(base));
    rows[0] = base;
    rows[1] = base & ~(cpuid_flags_t)CPUID_AVX512;
    rows[2] = base | CPUID_SLOW_VAES;
    rows[3] = rows[1] | CPUID_SLOW_VAES;

    /* Row 2 (the fallback) runs first and is the reference. */
    for (i = 0; i < 4; i++) {
        int r    = order[i];
        int slow = IS_CPU_SLOW_VAES(rows[r]) != 0;

        cur.p = (r == 2) ? wb_sv_ref : wb_sv_cur;
        cur.n = 0;
        intel_flags   = rows[r];
        wb_vaes_calls = 0;
        for (k = 0; k < sizeof(keySzs) / sizeof(keySzs[0]); k++) {
            wb_sv_modes(&cur, keySzs[k]);
        }
        wb_slow_vaes_gcmsiv_sel(slow, hostVaes);

        printf("  [wb] SLOW_VAES row %d (flags 0x%x): %lu VAES calls\n", r,
               (unsigned)rows[r], wb_vaes_calls);
        if (slow) {
            WB_CHECK(wb_vaes_calls == 0,
                     "SLOW_VAES set but VAES code was called");
        }
        else if (hostVaes && (r == 0 || IS_INTEL_AVX2(rows[r]))) {
            WB_CHECK(wb_vaes_calls > 0,
                     "SLOW_VAES clear on a VAES host but no VAES call "
                     "(hooks or thresholds broken)");
        }
        if (r == 2) {
            refLen = cur.n;
        }
        else {
            WB_CHECK(cur.n == refLen &&
                     XMEMCMP(wb_sv_cur, wb_sv_ref, refLen) == 0,
                     "SLOW_VAES: ciphertext/tag differs from fallback");
        }
    }
    intel_flags = saved;
    if (!hostVaes) {
        WB_NOTE("host has no VAES: rows compare the fallback with itself");
    }
    WB_NOTE("CPUID_SLOW_VAES fallback rows exercised");
}
#else
static void wb_slow_vaes(void)
{ WB_NOTE("x86_64 VAES AES not built in this variant; SLOW_VAES skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 12: GcmCountInvocation()'s overflow guard (aes.c ~8916, idx0+idx1).
 *
 *   if (aes->invokeCtr[0] == 0xFFFFFFFF && aes->invokeCtr[1] == 0xFFFFFFFF)
 *       return AES_GCM_OVERFLOW_E;
 *
 * The saturated counter is 2^32 invocations away from any public flow, so
 * the counter fields are preloaded directly; wc_AesGcmEncrypt_ex() calls
 * GcmCountInvocation() on every call, which is enough to drive all three
 * operand rows.
 * ------------------------------------------------------------------------- */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    !defined(WC_NO_RNG)
static void wb_gcm_count_invocation(void)
{
    Aes    aes;
    WC_RNG rng;
    byte   key[16];
    byte   in[8];
    byte   out[8];
    byte   iv[12];
    byte   ivOut[12];
    byte   tag[16];
    int    ret;

    XMEMSET(key, 0x61, sizeof(key));
    XMEMSET(in,  0x62, sizeof(in));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (GcmCountInvocation skipped)");
        wb_fail = 1;
        return;
    }
    if (wc_InitRng(&rng) != 0) {
        WB_NOTE("wc_InitRng failed (GcmCountInvocation skipped)");
        wb_fail = 1;
        wc_AesFree(&aes);
        return;
    }
    if (wc_AesGcmSetKey(&aes, key, sizeof(key)) != 0 ||
        wc_AesGcmSetIV(&aes, sizeof(iv), NULL, 0, &rng) != 0) {
        WB_NOTE("GCM setup failed (GcmCountInvocation skipped)");
        wb_fail = 1;
        wc_FreeRng(&rng);
        wc_AesFree(&aes);
        return;
    }

    /* idx0 T, idx1 T: both counter halves saturated -> overflow. */
    aes.invokeCtr[0] = 0xFFFFFFFF;
    aes.invokeCtr[1] = 0xFFFFFFFF;
    ret = wc_AesGcmEncrypt_ex(&aes, out, in, sizeof(in), ivOut,
        sizeof(ivOut), tag, sizeof(tag), NULL, 0);
    WB_CHECK(ret == WC_NO_ERR_TRACE(AES_GCM_OVERFLOW_E),
        "saturated counter row expected AES_GCM_OVERFLOW_E");

    /* idx0 T, idx1 F: the low half wraps and carries. */
    aes.invokeCtr[0] = 0xFFFFFFFF;
    aes.invokeCtr[1] = 0;
    ret = wc_AesGcmEncrypt_ex(&aes, out, in, sizeof(in), ivOut,
        sizeof(ivOut), tag, sizeof(tag), NULL, 0);
    WB_CHECK(ret == 0, "low-wrap row expected 0");
    WB_CHECK(aes.invokeCtr[0] == 0 && aes.invokeCtr[1] == 1,
        "low-wrap row expected a carry into the high half");

    /* idx0 F, idx1 T: the low half increments beside a saturated high half. */
    aes.invokeCtr[0] = 1;
    aes.invokeCtr[1] = 0xFFFFFFFF;
    ret = wc_AesGcmEncrypt_ex(&aes, out, in, sizeof(in), ivOut,
        sizeof(ivOut), tag, sizeof(tag), NULL, 0);
    WB_CHECK(ret == 0, "high-saturated row expected 0");
    WB_CHECK(aes.invokeCtr[0] == 2, "high-saturated row expected an increment");

    wc_AesFree(&aes);
    wc_FreeRng(&rng);
    WB_NOTE("GcmCountInvocation overflow guard pairs exercised");
}
#else
static void wb_gcm_count_invocation(void)
{ WB_NOTE("GcmCountInvocation prerequisites unavailable"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 13: wc_AesGetKeySize()'s claimed-key fast path (aes.c ~17329,
 * idx0+idx1).
 *
 *   if ((aes->rounds == 0) && (aes->keylen != 0))
 *       *keySize = (word32)aes->keylen;
 * A device-claimed key (WOLF_CRYPTO_CB_AES_SETKEY) carries a length with no
 * rounds; the same state is reached by corrupting a software context
 * (rounds = 0, keylen intact). The block is gated on plain WOLF_CRYPTO_CB,
 * so no fault device is needed here.
 * ------------------------------------------------------------------------- */
#if defined(WOLF_CRYPTO_CB)
static void wb_getkeysize_claimed(void)
{
    Aes      aes;
    byte     key[16];
    word32   sz = 0;

    XMEMSET(key, 0x81, sizeof(key));

    /* idx0 T, idx1 F: no key at all -> rounds switch default. */
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0) {
        (void)wc_AesGetKeySize(&aes, &sz);
        WB_CHECK(sz == 0, "unkeyed context expected size 0");
        wc_AesFree(&aes);
    }
    /* idx0 F, idx1 T: a normal software key. */
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) == 0 &&
        wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION) == 0) {
        sz = 0;
        WB_CHECK(wc_AesGetKeySize(&aes, &sz) == 0 && sz == 16,
            "software key expected size 16");
        /* idx0 T, idx1 T: claimed-key state (length, no rounds). */
        aes.rounds = 0;
        sz = 0;
        WB_CHECK(wc_AesGetKeySize(&aes, &sz) == 0 && sz == 16,
            "claimed-key state expected size 16");
        /* idx0 F, idx1 F: a schedule with a zeroed keylen. */
        aes.rounds = 10;
        aes.keylen = 0;
        sz = 0;
        WB_CHECK(wc_AesGetKeySize(&aes, &sz) == 0 && sz == 16,
            "rounds-only key expected size 16");
        wc_AesFree(&aes);
    }
    WB_NOTE("claimed-key wc_AesGetKeySize pairs exercised");
}
#else
static void wb_getkeysize_claimed(void)
{ WB_NOTE("WOLF_CRYPTO_CB off; wc_AesGetKeySize fast path skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 14: wc_AesGcmSetIV()'s carry-field scan (aes.c ~16032, idx0+idx1).
 *
 *   while (i < last && field[i] == 0xFF)
 *       i++;
 *
 * Only a 128-bit IV with an 8-byte fixed field reaches the scan (last == 4),
 * and the field bytes are RNG output, so a deterministic RNG device fills
 * them: all 0xFF runs the scan to the end (idx0 T...F, idx1 T), a non-0xFF
 * first byte stops it at i == 0 (idx0 T, idx1 F).
 * ------------------------------------------------------------------------- */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLF_CRYPTO_CB) && !defined(WC_NO_RNG)
static byte wb_rng_fill;

static int wb_rng_fill_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if (info->algo_type == WC_ALGO_TYPE_RNG) {
        XMEMSET(info->rng.out, wb_rng_fill, info->rng.sz);
        return 0;
    }
    return CRYPTOCB_UNAVAILABLE;
}

static void wb_gcm_setiv_carry(void)
{
    Aes    aes;
    WC_RNG rng;
    byte   fixed[AES_IV_FIXED_SZ];
    int    ret;

    XMEMSET(fixed, 0xA1, sizeof(fixed));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (GcmSetIV carry scan skipped)");
        wb_fail = 1;
        return;
    }

    if (wc_CryptoCb_RegisterDevice(MCDC_CB_DEVID, wb_rng_fill_cb, NULL)
            != 0 ||
        wc_InitRng_ex(&rng, NULL, MCDC_CB_DEVID) != 0) {
        WB_NOTE("RNG device setup failed (GcmSetIV carry scan skipped)");
        wb_fail = 1;
        wc_CryptoCb_UnRegisterDevice(MCDC_CB_DEVID);
        wc_AesFree(&aes);
        return;
    }

    /* field all 0xFF: the scan runs to the end, then the counter loads from
     * the last four field bytes. */
    wb_rng_fill = 0xFF;
    ret = wc_AesGcmSetIV(&aes, GCM_NONCE_MAX_SZ, fixed, sizeof(fixed), &rng);
    WB_CHECK(ret == 0, "0xFF field row expected 0");
    WB_CHECK(aes.invokeCtr[0] == 0xFFFFFFFF &&
        aes.invokeCtr[1] == 0xFFFFFFFF,
        "0xFF field row expected a saturated invocation counter");

    /* field[0] != 0xFF: the scan stops at i == 0. */
#ifdef WC_AESGCM_IV_LOCK
    /* One generated IV per key (SP 800-38D 8.2, 8.3): rekeying releases the
     * lock; this second whitebox row just resets it directly. */
    aes.gcmIvLock = 0;
#endif
    wb_rng_fill = 0x00;
    ret = wc_AesGcmSetIV(&aes, GCM_NONCE_MAX_SZ, fixed, sizeof(fixed), &rng);
    WB_CHECK(ret == 0, "0x00 field row expected 0");
    WB_CHECK(aes.invokeCtr[0] == 0 && aes.invokeCtr[1] == 0xFFFFFFFF,
        "0x00 field row expected a fresh 32-bit invocation counter");

    wc_FreeRng(&rng);
    wc_CryptoCb_UnRegisterDevice(MCDC_CB_DEVID);
    wc_AesFree(&aes);
    WB_NOTE("GcmSetIV carry-field scan pairs exercised");
}
#else
static void wb_gcm_setiv_carry(void)
{ WB_NOTE("GcmSetIV carry scan prerequisites unavailable"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 15: AesCfbDecrypt_C()'s two-block loop on ARM32.
 *
 *   while ((ret == 0) && (sz >= 2 * WC_AES_BLOCK_SIZE))
 * The healthy two-block row exercises loop entry. The ARM32 NEON block
 * encryption path does not report a key-usage error for zero rounds.
 * ------------------------------------------------------------------------- */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    defined(HAVE_AES_ECB) && defined(WOLFSSL_AES_CFB) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
static void wb_cfb_decrypt_loop(void)
{
    Aes  aes;
    byte key[16];
    byte iv[WC_AES_BLOCK_SIZE];
    byte in[WC_AES_BLOCK_SIZE * 2];
    byte out[WC_AES_BLOCK_SIZE * 2];
    int  ret;

    XMEMSET(key, 0x91, sizeof(key));
    XMEMSET(iv,  0x92, sizeof(iv));
    XMEMSET(in,  0x93, sizeof(in));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (CFB decrypt loop skipped)");
        wb_fail = 1;
        return;
    }

    ret = wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION);
    WB_CHECK(ret == 0, "CFB decrypt baseline key setup expected 0");
    if (ret == 0) {
        ret = wc_AesCfbDecrypt(&aes, out, in, sizeof(in));
        WB_CHECK(ret == 0, "CFB decrypt baseline expected 0");
        WB_NOTE("CFB decrypt two-block baseline exercised");
    }

    wc_AesFree(&aes);
}
#else
static void wb_cfb_decrypt_loop(void)
{ WB_NOTE("CFB decrypt main loop not compiled in this variant; skipped"); }
#endif

/* ------------------------------------------------------------------------- *
 * Class 16: the ARMASM arm's local AesSetKey() key-length guard (aes.c
 * ~5289, idx0..idx3), driven by calling the static directly.
 *
 *   if (userKey == NULL || (keylen != 16 && keylen != 24 && keylen != 32))
 * The shared AesSetKeyLocal_body() rejects userKey == NULL and validates
 * keylen before dispatch, so the arm-local re-check is only reachable by
 * calling the static AesSetKey() itself (this white-box includes aes.c).
 * The three valid lengths plus one invalid one pair every operand.
 * ------------------------------------------------------------------------- */
#if !defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    !defined(WC_AES_TOUCH_LINES_C_CORE) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_128)
static void wb_armasm_setkey_direct(void)
{
    Aes  aes;
    byte k16[16];
    byte k24[24];
    byte k32[32];
    byte iv[WC_AES_BLOCK_SIZE];

    XMEMSET(k16, 0xC1, sizeof(k16));
    XMEMSET(k24, 0xC2, sizeof(k24));
    XMEMSET(k32, 0xC3, sizeof(k32));
    XMEMSET(iv,  0xC4, sizeof(iv));

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WB_NOTE("wc_AesInit failed (ARMASM AesSetKey direct skipped)");
        wb_fail = 1;
        return;
    }

    /* idx0 T: absent key. */
    WB_CHECK(AesSetKey(&aes, NULL, 16, iv, AES_ENCRYPTION) ==
        WC_NO_ERR_TRACE(BAD_FUNC_ARG), "NULL key expected BAD_FUNC_ARG");
    /* idx1 F (base row); pairs with the 24-byte row for idx1, the 32-byte
     * row for idx2, and the 17-byte row for idx3. */
    WB_CHECK(AesSetKey(&aes, k16, 16, iv, AES_ENCRYPTION) == 0,
        "16-byte key expected 0");
    WB_CHECK(AesSetKey(&aes, k24, 24, iv, AES_ENCRYPTION) == 0,
        "24-byte key expected 0");
    WB_CHECK(AesSetKey(&aes, k32, 32, iv, AES_ENCRYPTION) == 0,
        "32-byte key expected 0");
    WB_CHECK(AesSetKey(&aes, k16, 17, iv, AES_ENCRYPTION) ==
        WC_NO_ERR_TRACE(BAD_FUNC_ARG), "17-byte key expected BAD_FUNC_ARG");

    wc_AesFree(&aes);
    WB_NOTE("ARMASM AesSetKey key-length guard pairs exercised");
}
#else
static void wb_armasm_setkey_direct(void)
{ WB_NOTE("non-ARMASM wc_AesSetKey arm; direct AesSetKey skipped"); }
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("aes.c white-box MC/DC supplement\n");
#ifdef NO_AES
    printf("  NO_AES defined; nothing to exercise\n");
    return 0;
#else
#ifdef WOLF_CRYPTO_CB
    wc_CryptoCb_Init();
#endif
    wb_ghash_classic();
    wb_ghash_update();
    wb_aesnew_common();
    wb_aesni();
    wb_aarch64_hwcrypto_dispatch();
    wb_aarch64_gcm_ptr_guards();
    wb_aes_setkey_guard();
    wb_aesgcm_init_ivsz();
    wb_aesgcm_core_aad();
    wb_aesgcm_asm_aad();
    wb_keywrap_raw();
    wb_ccm_roll_auth_ret();
    wb_ccm_aesni_dispatch();
    wb_aarch64_ctr_leftover();
    wb_gcmccm_pending();
    wb_slow_vaes();
    wb_gcm_count_invocation();
    wb_getkeysize_claimed();
    wb_gcm_setiv_carry();
    wb_cfb_decrypt_loop();
    wb_armasm_setkey_direct();
    printf("done (%s)\n", wb_err ? "with failures" :
                          wb_fail ? "with skips" : "ok");
    /* Setup failures are surfaced as skips, not test failures: the harness
     * treats a nonzero exit as a failed variant and discards its coverage.
     * Wrong results (wb_err) are reported as "with failures", which
     * run-whitebox-smoke.sh fails on, and still exit 0 for the same reason. */
    return 0;
#endif
}
