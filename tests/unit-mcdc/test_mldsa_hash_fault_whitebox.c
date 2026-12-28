/* test_mldsa_hash_fault_whitebox.c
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
 * MC/DC hash-fault white-box supplement for wolfcrypt/src/wc_mldsa.c.
 *
 * test_mldsa_fault_whitebox.c already faults the ALLOCATOR. That lever stops
 * at the outer `if (ret == 0)` that follows wc_mldsa.c's single bulk working
 * buffer: an allocation failure returns MEMORY_E before any of the sampling /
 * expand / sign / verify loops is entered, so the FALSE half of their
 * `(ret == 0)` operands stays undriven. Those loops take `ret` from one place
 * only -- SHAKE:
 *
 *     mldsa_shake256()    wc_Shake256_Update / _Final
 *     mldsa_squeeze256()  wc_Shake256_Absorb / _SqueezeBlocks
 *     mldsa_sample_in_ball()  wc_Shake256_SqueezeBlocks, per exhausted block
 *
 * mcdc_fault_hash.h macro-interposes those for THIS translation unit only and
 * mcdc_fh_arm(n) makes the n-th call -- and every later one -- return
 * BAD_FUNC_ARG. Sweeping n across sign / verify / keygen / MakePublicKey
 * therefore drives
 *
 *     for (r = 0; (ret == 0) && (r < l); r++)              expand-mask
 *     for (i = N - tau; (ret == 0) && (i < N); i++)        sample-in-ball
 *     while ((ret == 0) && (j > i))                        sample-in-ball
 *     for (; (ret == 0) && valid && (r < params->k); r++)  small-mem sign
 *     if ((ret == 0) && valid)                             small-mem sign
 *     for (r = 0; (ret == 0) && (r < params->k); r++)      small-mem verify
 *     for (s = 0; (ret == 0) && (s < params->l); s++)      small-mem verify
 *     if ((ret == 0) && (ConstantCompare(...) != 0))       check-pub-tr
 *
 * false, against the ordinary (T,T) rows the same binary produces disarmed.
 *
 * A NOTE ON PAIRING (HARD RULE 1): for `(ret == 0) && X` an armed row alone is
 * not a pair when X is false in the ordinary row -- both vectors then have the
 * same FALSE outcome. Every site above is a loop header or is followed by work
 * that runs in the ordinary case, so the disarmed run supplies a genuine (T,T).
 * Where that is NOT true the operand is a documented residual instead; see the
 * list at the bottom of this comment. check-pub-tr needs a third vector: its
 * ordinary row has a matching tr (X false), so the MakePublicKey sweep also
 * runs one disarmed mismatch to supply (T,T).
 *
 * ARGUMENT ROWS (no injector needed)
 * ----------------------------------
 *   - `if ((ret == 0) && (!key->prvKeySet))`: needs a key that has parameters
 *     and a PUBLIC key but no private key. Every API test signs with a full
 *     key, so only the FALSE side is ever produced.
 *   - `if ((ret == 0) && (id != NULL) && (len != 0))` in wc_MlDsaKey_InitId:
 *     needs the id == NULL / len == 0 call, which no test makes because the
 *     entry point exists to attach an id.
 *   - `if ((ret == 0) && ((int)hashLen != wc_HashGetDigestSize(hashAlg)))` in
 *     the static mldsa_verify_ctx_hash(): the FALSE side of the first operand
 *     needs key == NULL, which the public wrapper rejects before calling. The
 *     static helper is in scope here and is called directly.
 *
 * Additional configurations and test doubles:
 *   - `for (; (ret == 0) && valid && (r < params->k); r++)` and
 *     `if ((ret == 0) && valid)`: `valid` is assigned 1 unconditionally and is
 *     only ever assigned 0 inside `#ifdef WOLFSSL_MLDSA_SIGN_CHECK_Y`,
 *     `#ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0` and `#ifdef WC_MLDSA_FAULT_HARDEN`.
 *     Use the small-memory build with WOLFSSL_MLDSA_SIGN_CHECK_W0 to
 *     exercise both values during the ordinary sign sweep.
 *   - `if ((oid != NULL) && (*oidLen <= MLDSA_HASH_OID_LEN - 2))` and
 *     `if ((oid != NULL) && (*oidLen <= MLDSA_HASH_OID_LEN))`: *oidLen comes
 *     from the hash-OID table the same branch selected, whose entries are all
 *     at most MLDSA_HASH_OID_LEN - 2 bytes long, so the bound holds for every
 *     value the first operand admits. The hash OID fixture supplies a
 *     longer entry to check the destination size guard.
 *
 * VARIANT COVERAGE (HARD RULE 2): every row is behind the feature guard of the
 * entry point it drives. A failed assertion invalidates the run.
 * Determinism (HARD RULE 3): fixed seeds, fixed message, and a sweep bounded by
 * a vector COUNT -- there is no wall clock anywhere in this file.
 */

#include "mcdc_fault_hash.h"

/* SIMD signing hashes directly in vector registers. Exercise its interrupt
 * return paths in the same sweep as the portable SHAKE calls. */
#if defined(USE_INTEL_SPEEDUP) && defined(SAVE_VECTOR_REGISTERS2_DOES_NOTHING)
    #undef SAVE_VECTOR_REGISTERS2
    #define SAVE_VECTOR_REGISTERS2() (mcdc_fh_hit() ? MCDC_FH_ERR : 0)
#endif

#if defined(WOLFSSL_HAVE_MLDSA) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
#include <wolfssl/wolfcrypt/wc_mldsa.h>

#ifndef WOLFSSL_MLDSA_NO_ASN1
#include <wolfssl/wolfcrypt/asn.h>
#if !defined(NO_SHA256) && (!defined(WOLFSSL_MLDSA_NO_SIGN) || \
    !defined(WOLFSSL_MLDSA_NO_VERIFY))
#define WB_MLDSA_OID
static int wb_long_oid;
static const byte* wb_hash_oid(word32 id, word32 type, word32* sz)
{
    static const byte extra[] = {
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x01
    };
    if (wb_long_oid && type == oidHashType) {
        wb_long_oid = 0;
        *sz = sizeof(extra);
        return extra;
    }
    return OidFromId(id, type, sz);
}
#define OidFromId wb_hash_oid
#endif

#if !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
#define WB_MLDSA_KEY_PARTS
/* Return a view of the exported components, independently omitting either
 * one. The real ASN.1 decoder rejects empty private keys before this point. */
static int wb_key_parts = -1;
static int wb_assign_key(const byte* in, word32* idx, word32 len,
    const byte** seed, word32* seedSz, const byte** priv, word32* privSz,
    const byte** pub, word32* pubSz, int* type)
{
    if (wb_key_parts >= 0 && len == WC_MLDSA_44_PRV_KEY_SIZE) {
        *type = ML_DSA_44k;
        *priv = in;
        *privSz = (wb_key_parts & 1) ? WC_MLDSA_44_KEY_SIZE : 0;
        *pub = (wb_key_parts & 2) ? in + WC_MLDSA_44_KEY_SIZE : NULL;
        *pubSz = (wb_key_parts & 2) ? WC_MLDSA_44_PUB_KEY_SIZE : 0;
        *idx = len;
        wb_key_parts = -1;
        return 0;
    }
    return DecodeAsymKey_Assign(in, idx, len, seed, seedSz, priv, privSz,
                                pub, pubSz, type);
}
#define DecodeAsymKey_Assign wb_assign_key
#endif
#endif /* !WOLFSSL_MLDSA_NO_ASN1 */

#if defined(WOLFSSL_SHAKE256) && !defined(USE_INTEL_SPEEDUP) && \
    !defined(WOLFSSL_ARMASM) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA) && \
    !defined(WOLFSSL_NO_ML_DSA_44) && \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY))
#define WB_MLDSA_REFILL
/* An exhausted block followed by a device read error. The fixture calls
 * the helper directly and never uses the result to sign or verify. */
static int wb_refill;
static int wb_read_block(wc_Shake* shake, byte* out, word32 blocks)
{
    if (wb_refill == 3 && blocks == 2) {
        /* No values accepted in either initial block. */
        XMEMSET(out, 0xff, blocks * WC_SHA3_256_COUNT * 8);
        wb_refill = 2;
        return 0;
    }
    if (wb_refill == 1 && blocks == 1) {
        XMEMSET(out, 0xff, WC_SHA3_256_COUNT * 8);
        wb_refill = 2;
        return 0;
    }
    if (wb_refill == 2) {
        wb_refill = 0;
        return WC_HW_E;
    }
    return wc_Shake256_SqueezeBlocks(shake, out, blocks);
}
#undef wc_Shake256_SqueezeBlocks
#define wc_Shake256_SqueezeBlocks wb_read_block
#endif
#endif

/* wc_mldsa.c is #included AFTER the interposers are installed. */
#include <wolfcrypt/src/wc_mldsa.c>

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

#if !defined(WOLFSSL_HAVE_MLDSA)

int main(void)
{
    printf("wc_mldsa.c hash-fault white-box: MLDSA off, nothing to do\n");
    return 0;
}

#else

/* ML-DSA-44: smallest parameter set, so keygen/sign stay cheap under coverage
 * instrumentation. */
#define WB_LEVEL WC_ML_DSA_44

/* Sweep shape. The residual loops all sit in the sign/verify sampling core,
 * which is thousands of SHAKE calls deep, so a dense head plus a bounded
 * number of strided points is what reaches them without an unbounded run.
 * Every bound here is a VECTOR COUNT; nothing in this file reads a clock. */
#define WB_DENSE          64
#define WB_POINTS_SIGN    64
#define WB_POINTS_VERIFY  64
#define WB_POINTS_KEYGEN  32
#define WB_POINTS_MAKEPUB 32

static byte s_keySeed[MLDSA_SEED_SZ];
static byte s_sigSeed[MLDSA_RND_SZ];
static byte s_msg[32];
static byte s_sig[8192];

static long wb_next(long n, long k, long budget)
{
    long stride;

    if (n < (long)WB_DENSE)
        return n + 1;
    stride = k / budget;
    if (stride < 1)
        stride = 1;
    return n + stride;
}

static int wb_build_key(wc_MlDsaKey* key)
{
    int ret = wc_MlDsaKey_Init(key, NULL, INVALID_DEVID);

    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(key, WB_LEVEL);
    }
#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
    if (ret == 0) {
        ret = wc_MlDsaKey_MakeKeyFromSeed(key, s_keySeed);
    }
#else
    ret = NOT_COMPILED_IN;
#endif
    return ret;
}

#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_MLDSA_NO_SIGN)

static int wb_all_bytes(const byte* b, word32 len, byte v)
{
    word32 i;

    for (i = 0; i < len; i++) {
        if (b[i] != v) {
            return 0;
        }
    }
    return 1;
}

static void wb_sweep_sign(wc_MlDsaKey* key)
{
    word32 sigLen = (word32)sizeof(s_sig);
    long   k, n, points = 0, scrubbed = 0, partial = 0;
    byte   s2[sizeof(s_sig)];
    word32 l2;
    int    ret;

    mcdc_fh_disarm();
    if (wc_MlDsaKey_SignCtxWithSeed(key, NULL, 0, s_sig, &sigLen, s_msg,
            (word32)sizeof(s_msg), s_sigSeed) != 0) {
        WB_NOTE("baseline sign failed; sign sweep skipped");
        wb_fail = 1;
        return;
    }
    k = mcdc_fh_seen();
    printf("  [wb] sign K=%ld\n", k);

    /* A buffer that is too small is rejected before anything is written. */
    XMEMSET(s2, 0xa5, sizeof(s2));
    l2 = sigLen - 1;
    ret = wc_MlDsaKey_SignCtxWithSeed(key, NULL, 0, s2, &l2, s_msg,
        (word32)sizeof(s_msg), s_sigSeed);
    if ((ret != WC_NO_ERR_TRACE(BUFFER_E)) || !wb_all_bytes(s2, sigLen, 0xa5)) {
        WB_NOTE("short signature buffer not rejected untouched");
        wb_fail = 1;
    }

    for (n = 1; n <= k; n = wb_next(n, k, WB_POINTS_SIGN)) {
        l2 = (word32)sizeof(s2);
        XMEMSET(s2, 0xa5, sizeof(s2));
        mcdc_fh_arm(n);
        ret = wc_MlDsaKey_SignCtxWithSeed(key, NULL, 0, s2, &l2, s_msg,
            (word32)sizeof(s_msg), s_sigSeed);
        mcdc_fh_disarm();
        /* A failed signature leaves the buffer untouched or all zero. */
        if (ret != 0) {
            if (wb_all_bytes(s2, sigLen, 0)) {
                scrubbed++;
            }
            else if (!wb_all_bytes(s2, sigLen, 0xa5)) {
                partial++;
            }
        }
        points++;
    }
    printf("  [wb] sign sweep: %ld points, %ld scrubbed\n", points, scrubbed);
    if (partial != 0) {
        WB_NOTE("failed sign left part of a signature behind");
        wb_fail = 1;
    }
    if (scrubbed == 0) {
        WB_NOTE("no failure reached the signature scrub");
        wb_fail = 1;
    }
}

#else

static void wb_sweep_sign(wc_MlDsaKey* key)
{
    (void)key;
    WB_NOTE("signing not compiled in this variant; sign sweep skipped");
}

#endif

#ifndef WOLFSSL_MLDSA_NO_VERIFY

static void wb_sweep_verify(wc_MlDsaKey* key, word32 sigLen)
{
    long k, n, points = 0;
    int  res = 0;
    int  ret;

    if (sigLen == 0) {
        return;
    }

    mcdc_fh_disarm();
    (void)wc_MlDsaKey_VerifyCtx(key, s_sig, sigLen, NULL, 0, s_msg,
        (word32)sizeof(s_msg), &res);
    k = mcdc_fh_seen();
    printf("  [wb] verify K=%ld\n", k);

    for (n = 1; n <= k; n = wb_next(n, k, WB_POINTS_VERIFY)) {
        /* A sentinel: an error must come back with res cleared to 0. */
        res = 1;
        mcdc_fh_arm(n);
        ret = wc_MlDsaKey_VerifyCtx(key, s_sig, sigLen, NULL, 0, s_msg,
            (word32)sizeof(s_msg), &res);
        mcdc_fh_disarm();
        if ((ret != 0) && (res != 0)) {
            printf("  [wb] verify n=%ld: ret=%d with res=%d\n", n, ret, res);
            wb_fail = 1;
        }
        points++;
    }
    printf("  [wb] verify sweep: %ld points\n", points);
}

#else

static void wb_sweep_verify(wc_MlDsaKey* key, word32 sigLen)
{
    (void)key; (void)sigLen;
    WB_NOTE("verify not compiled in this variant; verify sweep skipped");
}

#endif

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY

static void wb_sweep_makekey(void)
{
    long k, n, points = 0;

    mcdc_fh_disarm();
    {
        wc_MlDsaKey key;
        XMEMSET(&key, 0, sizeof(key));
        if (wb_build_key(&key) != 0) {
            wc_MlDsaKey_Free(&key);
            WB_NOTE("baseline keygen failed; keygen sweep skipped");
            return;
        }
        k = mcdc_fh_seen();
        wc_MlDsaKey_Free(&key);
    }
    printf("  [wb] keygen K=%ld\n", k);

    for (n = 1; n <= k; n = wb_next(n, k, WB_POINTS_KEYGEN)) {
        wc_MlDsaKey key;
        XMEMSET(&key, 0, sizeof(key));
        if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) == 0 &&
                wc_MlDsaKey_SetParams(&key, WB_LEVEL) == 0) {
            mcdc_fh_arm(n);
            (void)wc_MlDsaKey_MakeKeyFromSeed(&key, s_keySeed);
            mcdc_fh_disarm();
            points++;
        }
        wc_MlDsaKey_Free(&key);
    }
    printf("  [wb] keygen sweep: %ld points\n", points);
}

#else

static void wb_sweep_makekey(void)
{
    WB_NOTE("keygen not compiled in this variant; keygen sweep skipped");
}

#endif

#if defined(WC_MLDSA_HAVE_MAKE_PUBLIC_KEY) && defined(WC_MLDSA_HAVE_NATIVE)

/* Set up a private-only key, optionally over an earlier public key. */
static int wb_makepub_key(wc_MlDsaKey* key, const byte* priv, word32 privSz,
    const byte* pub, word32 pubSz)
{
    int ret;

    XMEMSET(key, 0, sizeof(*key));
    ret = wc_MlDsaKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(key, WB_LEVEL);
    }
    if ((ret == 0) && (pub != NULL)) {
        ret = wc_MlDsaKey_ImportPubRaw(key, pub, pubSz);
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_ImportPrivRaw(key, priv, privSz);
    }
    return ret;
}

/* Sweep MakePublicKey on the derive path and on the already-set path. */
static void wb_sweep_makepub(void)
{
    static byte priv[WC_MLDSA_87_PRV_KEY_SIZE];
    static byte pub[WC_MLDSA_87_PUB_KEY_SIZE];
    word32 privSz = (word32)sizeof(priv);
    word32 pubSz = (word32)sizeof(pub);
    wc_MlDsaKey key;
    long k, n, points = 0;
    int pass;
    int ret;

    mcdc_fh_disarm();
    XMEMSET(&key, 0, sizeof(key));
    if ((wb_build_key(&key) != 0) ||
            (wc_MlDsaKey_ExportPrivRaw(&key, priv, &privSz) != 0) ||
            (wc_MlDsaKey_ExportPubRaw(&key, pub, &pubSz) != 0)) {
        wc_MlDsaKey_Free(&key);
        WB_NOTE("baseline key unavailable; MakePublicKey sweep skipped");
        return;
    }
    wc_MlDsaKey_Free(&key);

    /* tr mismatch, disarmed: the (T,T) row of check-pub-tr. */
    pub[pubSz - 1] ^= 0x01;
    if (wb_makepub_key(&key, priv, privSz, pub, pubSz) != 0) {
        WB_NOTE("FAIL: MakePublicKey key setup failed");
        wb_fail = 1;
    }
    else if (wc_MlDsaKey_MakePublicKey(&key) !=
            WC_NO_ERR_TRACE(PUBLIC_KEY_E)) {
        WB_NOTE("FAIL: mismatched public key not rejected");
        wb_fail = 1;
    }
    wc_MlDsaKey_Free(&key);
    pub[pubSz - 1] ^= 0x01;

    /* A private key with an inconsistent t0 or tr cannot yield a public key. */
    for (pass = 0; pass < 2; pass++) {
        word32 index = pass == 0 ? privSz - 1 : MLDSA_PUB_SEED_SZ + MLDSA_K_SZ;

        priv[index] ^= 1;
        ret = wb_makepub_key(&key, priv, privSz, NULL, 0);
        if (ret != 0 || wc_MlDsaKey_MakePublicKey(&key) !=
                WC_NO_ERR_TRACE(PUBLIC_KEY_E) || key.pubKeySet) {
            WB_NOTE("inconsistent private key during public key derivation");
            wb_fail = 1;
        }
        wc_MlDsaKey_Free(&key);
        priv[index] ^= 1;
    }

    /* Pass 0 derives the public key; pass 1 checks an already-set one. */
    for (pass = 0; pass < 2; pass++) {
        const byte* setPub = (pass == 0) ? NULL : pub;

        /* Count only MakePublicKey's calls, not the imports'. */
        ret = wb_makepub_key(&key, priv, privSz, setPub, pubSz);
        if (ret != 0) {
            wc_MlDsaKey_Free(&key);
            WB_NOTE("FAIL: MakePublicKey key setup failed");
            wb_fail = 1;
            return;
        }
        mcdc_fh_disarm();
        ret = wc_MlDsaKey_MakePublicKey(&key);
        if (ret != 0) {
            wc_MlDsaKey_Free(&key);
            WB_NOTE("FAIL: baseline MakePublicKey failed");
            wb_fail = 1;
            return;
        }
        k = mcdc_fh_seen();
        wc_MlDsaKey_Free(&key);
        printf("  [wb] makepub pass %d K=%ld\n", pass, k);

        for (n = 1; n <= k; n = wb_next(n, k, WB_POINTS_MAKEPUB)) {
            if (wb_makepub_key(&key, priv, privSz, setPub, pubSz) == 0) {
                mcdc_fh_arm(n);
                if (wc_MlDsaKey_MakePublicKey(&key) == 0) {
                    WB_NOTE("FAIL: MakePublicKey ignored a SHAKE failure");
                    wb_fail = 1;
                }
                mcdc_fh_disarm();
                points++;
            }
            wc_MlDsaKey_Free(&key);
        }
    }
    printf("  [wb] makepub sweep: %ld points\n", points);
}

#else

static void wb_sweep_makepub(void)
{
    WB_NOTE("MakePublicKey not compiled in this variant; sweep skipped");
}

#endif

/* ------------------------------------------------------------------------- *
 * Argument rows.
 * ------------------------------------------------------------------------- */

/* `if ((ret == 0) && (!key->prvKeySet))`: a key with parameters and a public
 * key but no private key. Only the entry point's own validation runs, so
 * nothing downstream ever sees the half-populated key. */
#if !defined(WOLFSSL_MLDSA_NO_SIGN) && defined(WOLFSSL_MLDSA_PUBLIC_KEY)
static void wb_sign_no_private(void)
{
    wc_MlDsaKey key;
    byte   sig[64];
    byte   hash[32];
    word32 sigLen = (word32)sizeof(sig);

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(hash, 0x5b, sizeof(hash));

    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) {
        return;
    }
    if (wc_MlDsaKey_SetParams(&key, WB_LEVEL) == 0) {
        /* prvKeySet is left 0 by Init/SetParams. */
        if (wc_MlDsaKey_SignCtxHashWithSeed(&key, NULL, 0, sig, &sigLen, hash,
                (word32)sizeof(hash), (int)WC_HASH_TYPE_SHA256,
                s_sigSeed) == 0) {
            WB_NOTE("SignCtxHashWithSeed accepted a key with no private key");
            wb_fail = 1;
        }
    }
    wc_MlDsaKey_Free(&key);

    /* The partner row: the SAME entry point on a key that DOES have a private
     * key, so the operand is false with the decision reaching its other
     * outcome. Nothing else in the harness calls the seeded pre-hash signer,
     * so without this the operand above has no vector to pair against. */
#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
    XMEMSET(&key, 0, sizeof(key));
    if (wb_build_key(&key) == 0) {
        byte   sig2[8192];
        word32 sig2Len = (word32)sizeof(sig2);

        if (wc_MlDsaKey_SignCtxHashWithSeed(&key, NULL, 0, sig2, &sig2Len,
                hash, (word32)sizeof(hash), (int)WC_HASH_TYPE_SHA256,
                s_sigSeed) != 0) {
            WB_NOTE("seeded pre-hash sign failed on a full key");
        }
    }
    wc_MlDsaKey_Free(&key);
#endif

    WB_NOTE("sign-without-private-key rows exercised");
}
#else
static void wb_sign_no_private(void)
{
    WB_NOTE("pre-hash signing not compiled in this variant; row skipped");
}
#endif

/* `if ((ret == 0) && (id != NULL) && (len != 0))` in wc_MlDsaKey_InitId. */
#ifdef WOLF_PRIVATE_KEY_ID
static void wb_init_id_rows(void)
{
    wc_MlDsaKey key;
    byte        id[4];

    XMEMSET(id, 0x21, sizeof(id));

    /* (T,T,T) -- also the ordinary caller's row. */
    XMEMSET(&key, 0, sizeof(key));
    (void)wc_MlDsaKey_InitId(&key, id, (int)sizeof(id), NULL, INVALID_DEVID);
    wc_MlDsaKey_Free(&key);

    /* (T,F,-): no id supplied. */
    XMEMSET(&key, 0, sizeof(key));
    (void)wc_MlDsaKey_InitId(&key, NULL, 0, NULL, INVALID_DEVID);
    wc_MlDsaKey_Free(&key);

    /* (T,T,F): id supplied but an empty one. */
    XMEMSET(&key, 0, sizeof(key));
    (void)wc_MlDsaKey_InitId(&key, id, 0, NULL, INVALID_DEVID);
    wc_MlDsaKey_Free(&key);

    WB_NOTE("InitId id/len argument rows exercised");
}
#else
static void wb_init_id_rows(void)
{
    WB_NOTE("WOLF_PRIVATE_KEY_ID not set; InitId rows skipped");
}
#endif

/* mldsa_verify_ctx_hash()'s `if ((ret == 0) && (hashLen != digestSize))`: the
 * first operand's FALSE side needs mldsa_verify_key_check() to fail. A
 * private-only key reaches it from the public API (PUBLIC_KEY_E); the NULL
 * key row here, which every public wrapper rejects first, covers it without
 * building a key. The helper is file-static, so it is called directly. Both
 * arguments after the key are only read once ret is still 0, so the NULL key
 * short-circuits before any dereference. */
#ifndef WOLFSSL_MLDSA_NO_VERIFY
static void wb_verify_ctx_hash_null(void)
{
    byte hash[32];
    byte sig[64];
    int  res = 0;

    XMEMSET(hash, 0x33, sizeof(hash));
    XMEMSET(sig, 0x44, sizeof(sig));

    if (mldsa_verify_ctx_hash(NULL, NULL, 0, (int)WC_HASH_TYPE_SHA256, hash,
            (word32)sizeof(hash), sig, (word32)sizeof(sig), &res) == 0) {
        WB_NOTE("mldsa_verify_ctx_hash accepted a NULL key");
        wb_fail = 1;
    }

    /* The partner row: a real key with a hash length that does NOT match the
     * algorithm's digest size, so the decision is TRUE. A row that is FALSE in
     * both vectors proves nothing about the first operand. */
#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
    {
        wc_MlDsaKey key;

        XMEMSET(&key, 0, sizeof(key));
        if (wb_build_key(&key) == 0) {
            res = 0;
            if (mldsa_verify_ctx_hash(&key, NULL, 0, (int)WC_HASH_TYPE_SHA256,
                    hash, (word32)sizeof(hash) - 1, sig, (word32)sizeof(sig),
                    &res) == 0) {
                WB_NOTE("mldsa_verify_ctx_hash accepted a short digest");
                wb_fail = 1;
            }
        }
        wc_MlDsaKey_Free(&key);
    }
#endif

    WB_NOTE("mldsa_verify_ctx_hash key/hashLen rows exercised");
}
#else
static void wb_verify_ctx_hash_null(void)
{
    WB_NOTE("verify not compiled in this variant; NULL-key row skipped");
}
#endif

/* ------------------------------------------------------------------------- *
 * Crafted DER rows.
 *
 * Three decode operands need a (privKeyLen, pubKeyLen) combination that no
 * encoder in the tree emits and no valid key produces:
 *
 *     else if (pubKeyLen != 0 && privKeyLen != 0)   -- cond 1 false
 *     else if (pubKeyLen == 0 && privKeyLen != 0)   -- cond 0 and cond 1 false
 *
 * Both are reached from wc_MlDsaKey_PrivateKeyDecode() after
 * DecodeAsymKey_Assign() has filled the two lengths, so the vectors are
 * "private key present but empty" (with and without an accompanying public
 * key): structurally valid OneAsymmetricKey encodings with an empty privateKey
 * OCTET STRING.
 *
 * The decoder rejects these two inputs. The separate key-parts fixture
 * supplies the corresponding decoded views directly to exercise the
 * importer's own checks.
 *
 * The AlgorithmIdentifier carries id-ml-dsa-44 (2.16.840.1.101.3.4.3.17)
 * spelled out locally: wc_mldsa.c's own ml_dsa_oid_44[] table is compiled only
 * in the WOLFSSL_MLDSA_NO_ASN1 build, so referencing it would not compile in
 * the variants these rows target.
 * ------------------------------------------------------------------------- */

/* id-ml-dsa-44, the OID content octets only (no tag, no length). */
#define WB_OID44_LEN 9
static const byte wb_oid44[WB_OID44_LEN] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11
};
#if !defined(WOLFSSL_MLDSA_NO_ASN1) && !defined(WOLFSSL_NO_ML_DSA_44)

/* SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING {} [, [1] BIT STRING] }
 * Every length here is short-form: the whole buffer is under 128 bytes. */
static word32 wb_build_empty_priv(byte* out, word32 outSz, int withPub)
{
    byte   body[64];
    word32 n = 0;
    word32 i;

    body[n++] = 0x02; body[n++] = 0x01; body[n++] = 0x00;   /* version 0 */
    body[n++] = 0x30;
    body[n++] = (byte)(2 + WB_OID44_LEN);
    body[n++] = 0x06;
    body[n++] = (byte)WB_OID44_LEN;
    for (i = 0; i < (word32)WB_OID44_LEN; i++) {
        body[n++] = wb_oid44[i];
    }
    body[n++] = 0x04; body[n++] = 0x00;                     /* privateKey {} */
    if (withPub) {
        /* [1] IMPLICIT { BIT STRING 00 aa bb cc } -- length only; the bytes
         * are never imported because privKeyLen == 0 short-circuits both
         * import branches. */
        body[n++] = 0xA1; body[n++] = 0x06;
        body[n++] = 0x03; body[n++] = 0x04;
        body[n++] = 0x00;
        body[n++] = 0xAA; body[n++] = 0xBB; body[n++] = 0xCC;
    }

    if ((word32)(n + 2) > outSz) {
        return 0;
    }
    out[0] = 0x30;
    out[1] = (byte)n;
    XMEMCPY(out + 2, body, n);
    return n + 2;
}

static void wb_priv_decode_len_rows(void)
{
    byte   der[80];
    word32 len;
    word32 idx;

    /* pubKeyLen == 0, privKeyLen == 0. */
    len = wb_build_empty_priv(der, (word32)sizeof(der), 0);
    if (len != 0) {
        wc_MlDsaKey k;
        XMEMSET(&k, 0, sizeof(k));
        if (wc_MlDsaKey_Init(&k, NULL, INVALID_DEVID) == 0) {
            idx = 0;
            if (wc_MlDsaKey_PrivateKeyDecode(&k, der, len, &idx) == 0) {
                WB_NOTE("PrivateKeyDecode accepted an empty private key");
                wb_fail = 1;
            }
        }
        wc_MlDsaKey_Free(&k);
    }

    /* pubKeyLen != 0, privKeyLen == 0. */
    len = wb_build_empty_priv(der, (word32)sizeof(der), 1);
    if (len != 0) {
        wc_MlDsaKey k;
        XMEMSET(&k, 0, sizeof(k));
        if (wc_MlDsaKey_Init(&k, NULL, INVALID_DEVID) == 0) {
            idx = 0;
            if (wc_MlDsaKey_PrivateKeyDecode(&k, der, len, &idx) == 0) {
                WB_NOTE("PrivateKeyDecode accepted a public-key-only body");
                wb_fail = 1;
            }
        }
        wc_MlDsaKey_Free(&k);
    }

    WB_NOTE("private-key decode length-combination rows exercised");
}

#else

static void wb_priv_decode_len_rows(void)
{
    WB_NOTE("ASN.1 private-key decode not built here; rows skipped");
}

#endif

/* ------------------------------------------------------------------------- *
 * wc_MlDsaKey_PublicKeyDecode()'s hand-rolled parser (WOLFSSL_MLDSA_NO_ASN1
 * builds only) ends with
 *
 *     ret = mldsa_get_der_length(input, &idx, &length, outerEnd);
 *     if ((ret == 0) && (length == 0)) { ... }
 *
 * The first operand's FALSE side needs that length parse to fail AFTER the
 * 0x03 tag check has passed, which only a BIT STRING whose long-form length
 * octets run past the outer SEQUENCE produces. `03 82` as the final two bytes
 * is exactly that: the tag is right, and the two promised length octets are
 * outside outerEnd. The buffer stops there, so nothing is ever read past it.
 * ------------------------------------------------------------------------- */
#if defined(WOLFSSL_MLDSA_NO_ASN1) && !defined(WOLFSSL_NO_ML_DSA_44)

static word32 wb_build_pub_hdr(byte* out, word32 outSz, const byte* tail,
    word32 tailLen)
{
    byte   body[48];
    word32 n = 0;
    word32 i;

    body[n++] = 0x30;
    body[n++] = (byte)(2 + WB_OID44_LEN);
    body[n++] = 0x06;
    body[n++] = (byte)WB_OID44_LEN;
    for (i = 0; i < (word32)WB_OID44_LEN; i++) {
        body[n++] = wb_oid44[i];
    }
    for (i = 0; i < tailLen; i++) {
        body[n++] = tail[i];
    }

    if ((word32)(n + 2) > outSz) {
        return 0;
    }
    out[0] = 0x30;
    out[1] = (byte)n;
    XMEMCPY(out + 2, body, n);
    return n + 2;
}

static void wb_pub_decode_length_rows(void)
{
    static const byte badLen[]  = { 0x03, 0x82 };  /* length octets past end */
    static const byte zeroLen[] = { 0x03, 0x00 };  /* empty BIT STRING       */
    byte   der[64];
    word32 len;
    word32 idx;
    unsigned r;

    for (r = 0; r < 2; r++) {
        wc_MlDsaKey k;

        len = (r == 0)
            ? wb_build_pub_hdr(der, (word32)sizeof(der), badLen,
                  (word32)sizeof(badLen))
            : wb_build_pub_hdr(der, (word32)sizeof(der), zeroLen,
                  (word32)sizeof(zeroLen));
        if (len == 0) {
            continue;
        }
        XMEMSET(&k, 0, sizeof(k));
        if (wc_MlDsaKey_Init(&k, NULL, INVALID_DEVID) == 0) {
            idx = 0;
            if (wc_MlDsaKey_PublicKeyDecode(&k, der, len, &idx) == 0) {
                WB_NOTE("PublicKeyDecode accepted a malformed BIT STRING");
                wb_fail = 1;
            }
        }
        wc_MlDsaKey_Free(&k);
    }

    WB_NOTE("public-key decode BIT STRING length rows exercised");
}

#else

static void wb_pub_decode_length_rows(void)
{
    WB_NOTE("hand-rolled public-key parser not built here; rows skipped");
}

#endif

#ifdef WB_MLDSA_KEY_PARTS
static void wb_test_key_parts(wc_MlDsaKey* key)
{
    byte raw[WC_MLDSA_44_PRV_KEY_SIZE];
    word32 privSz = WC_MLDSA_44_KEY_SIZE;
    word32 pubSz = WC_MLDSA_44_PUB_KEY_SIZE;
    int parts;

    if (wc_MlDsaKey_ExportPrivRaw(key, raw, &privSz) != 0 ||
            privSz != WC_MLDSA_44_KEY_SIZE ||
            wc_MlDsaKey_ExportPubRaw(key, raw + privSz, &pubSz) != 0 ||
            pubSz != WC_MLDSA_44_PUB_KEY_SIZE) {
        wb_fail = 1;
        ForceZero(raw, sizeof(raw));
        return;
    }
    for (parts = 0; parts < 4; parts++) {
        wc_MlDsaKey imported;
        word32 idx = 0;
        int ret;

        if (wc_MlDsaKey_Init(&imported, NULL, INVALID_DEVID) != 0) {
            wb_fail = 1;
            break;
        }
        wb_key_parts = parts;
        ret = wc_MlDsaKey_PrivateKeyDecode(&imported, raw, sizeof(raw), &idx);
        if (wb_key_parts != -1 || idx != sizeof(raw) ||
                ret != ((parts & 1) ? 0 : WC_NO_ERR_TRACE(ASN_PARSE_E))) {
            printf("  [wb] ML-DSA component set %d returned %d\n", parts, ret);
            wb_fail = 1;
        }
        wb_key_parts = -1;
        wc_MlDsaKey_Free(&imported);
    }
    ForceZero(raw, sizeof(raw));
}
#endif

static void wb_helper_errors(void)
{
#ifdef WB_MLDSA_OID
    {
        byte oid[MLDSA_HASH_OID_LEN] = {0};
        word32 len = 0;

        if (mldsa_get_hash_oid(WC_HASH_TYPE_SHA256, oid, &len) != 0 ||
                len != sizeof(oid))
            wb_fail = 1;
        wb_long_oid = 1;
        if (mldsa_get_hash_oid(WC_HASH_TYPE_SHA256, oid, &len) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG) || wb_long_oid != 0)
            wb_fail = 1;
        wb_long_oid = 0;
    }
#endif
#ifdef WB_MLDSA_REFILL
    {
        wc_Shake shake;
        sword32 c[MLDSA_N];
        byte block[MLDSA_GEN_C_BLOCK_BYTES];
        int ret;

        if (wc_InitShake256(&shake, NULL, INVALID_DEVID) != 0) {
            wb_fail = 1;
            return;
        }
        ret = mldsa_sample_in_ball_api(WB_LEVEL, &shake, s_keySeed,
            sizeof(s_keySeed), PARAMS_ML_DSA_44_TAU, c, block);
        if (ret != 0)
            wb_fail = 1;
        wb_refill = 1;
        ret = mldsa_sample_in_ball_api(WB_LEVEL, &shake, s_keySeed,
            sizeof(s_keySeed), PARAMS_ML_DSA_44_TAU, c, block);
        if (ret != WC_NO_ERR_TRACE(WC_HW_E) || wb_refill != 0)
            wb_fail = 1;
        wb_refill = 0;
#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_MLDSA_SMALL) && \
    defined(WC_MLDSA_HAVE_NATIVE)
        {
            byte seed[MLDSA_GEN_S_SEED_SZ];
            XMEMSET(seed, 0, sizeof(seed));
            ret = mldsa_rej_bound_poly(&shake, seed, c, MLDSA_ETA_2);
            if (ret != 0)
                wb_fail = 1;

            /* A refill failure must propagate after two exhausted blocks. */
            wb_refill = 3;
            ret = mldsa_rej_bound_poly(&shake, seed, c, MLDSA_ETA_2);
            if (ret != WC_NO_ERR_TRACE(WC_HW_E) || wb_refill != 0)
                wb_fail = 1;
            wb_refill = 0;
        }
#endif
        wc_Shake256_Free(&shake);
    }
#endif
}

#if defined(WOLFSSL_MLDSA_CHECK_KEY) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
/* A mismatch must not mask an earlier provider error. The mismatched
 * public seed stops CheckKey before the final tr hash. Its last provider
 * call on a SIMD build is then the register save for vector normalization. */
static void wb_check_provider_error(wc_MlDsaKey* key)
{
    int ret;

    mcdc_fh_disarm();
    if (wc_MlDsaKey_CheckKey(key) != 0) {
        WB_NOTE("CheckKey rejected the test key");
        wb_fail = 1;
        return;
    }
    key->p[0] ^= 1;
    mcdc_fh_disarm();
    ret = wc_MlDsaKey_CheckKey(key);
    if (ret != WC_NO_ERR_TRACE(PUBLIC_KEY_E)) {
        WB_NOTE("CheckKey missed a public seed mismatch");
        wb_fail = 1;
    }
#if defined(USE_INTEL_SPEEDUP) && defined(SAVE_VECTOR_REGISTERS2_DOES_NOTHING)
    else if (IS_INTEL_AVX2(mldsa_cpuid_flags()) && mcdc_fh_seen() > 0) {
        mcdc_fh_arm(mcdc_fh_seen());
        ret = wc_MlDsaKey_CheckKey(key);
        if (ret != WC_NO_ERR_TRACE(MCDC_FH_ERR)) {
            WB_NOTE("CheckKey lost the vector save error");
            wb_fail = 1;
        }
    }
#endif
    mcdc_fh_disarm();
    key->p[0] ^= 1;
    if (wc_MlDsaKey_CheckKey(key) != 0) {
        WB_NOTE("CheckKey failed after restoring the test key");
        wb_fail = 1;
    }
}
#endif

int main(void)
{
    wc_MlDsaKey key;
    word32      sigLen = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("wc_mldsa.c hash-fault white-box supplement\n");

    XMEMSET(s_keySeed, 0xA5, sizeof(s_keySeed));
    XMEMSET(s_sigSeed, 0x5A, sizeof(s_sigSeed));
    XMEMSET(s_msg, 0x42, sizeof(s_msg));
    XMEMSET(s_sig, 0, sizeof(s_sig));
    XMEMSET(&key, 0, sizeof(key));

    mcdc_fh_disarm();
    wb_helper_errors();
    if (wb_build_key(&key) != 0) {
        WB_NOTE("key setup unavailable in this variant; sweeps skipped");
    }
    else {
#if !defined(WOLFSSL_MLDSA_NO_SIGN)
        sigLen = (word32)sizeof(s_sig);
        if (wc_MlDsaKey_SignCtxWithSeed(&key, NULL, 0, s_sig, &sigLen, s_msg,
                (word32)sizeof(s_msg), s_sigSeed) != 0) {
            sigLen = 0;
        }
#endif
#ifdef WB_MLDSA_KEY_PARTS
        wb_test_key_parts(&key);
#endif
#if defined(WOLFSSL_MLDSA_CHECK_KEY) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
        wb_check_provider_error(&key);
#endif
        wb_sweep_sign(&key);
        wb_sweep_verify(&key, sigLen);
    }
    wc_MlDsaKey_Free(&key);

    wb_sweep_makekey();
    wb_sweep_makepub();
    wb_sign_no_private();
    wb_init_id_rows();
    wb_verify_ctx_hash_null();
    wb_priv_decode_len_rows();
    wb_pub_decode_length_rows();

    mcdc_fh_disarm();
    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    return wb_fail;
}

#endif /* WOLFSSL_HAVE_MLDSA */
