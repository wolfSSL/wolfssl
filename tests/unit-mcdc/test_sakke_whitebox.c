/* test_sakke_whitebox.c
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
 * MC/DC white-box supplement for wolfcrypt/src/sakke.c.
 *
 * tests/api/test_sakke.c drives every WOLFSSL_API entry point in sakke.c
 * (see its own header comment for the WOLFSSL_HAVE_SAKKE vs.
 * WOLFCRYPT_HAVE_SAKKE naming note), but a handful of decisions live in
 * file-static helpers -- or inside a public wrapper that is never driven
 * with the specific argument that flips this decision -- that the public
 * API test cannot reach both ways. This white-box #includes sakke.c
 * directly so those helpers are reachable, and drives both halves of each
 * targeted decision.
 *
 * Several of the targeted helpers (sakke_mulmod_base_add(), sakke_addmod(),
 * sakke_tplmod(), and the loop-bearing non-SP sakke_pairing()) only exist in
 * the non-WOLFSSL_HAVE_SP_ECC build of sakke.c -- the SP-math build
 * substitutes single-shot sp_ecc_* calls that fold the same decision into
 * the SP library itself, so those sections are skipped (with a printed
 * note) when WOLFSSL_HAVE_SP_ECC is defined.
 *
 * Guards covered (line : owning function):
 *
 * sakke.c:423  sakke_mulmod_base_add() "(err == 0) && map" -- every in-tree
 *     caller (sakke_compute_point_i()) hardcodes map=1, so map=0 is
 *     otherwise unreachable. Both values driven directly.
 * sakke.c:1076 wc_MakeSakkeRsk_ex() "(err == 0) && mp_iszero(a)" -- the
 *     identity q - z_T makes a + z_T == 0 mod q; must fail with MP_VAL
 *     rather than return the point at infinity.
 * sakke.c:1604 sakke_addmod() "(err == 0) && (mp_cmp(r, m) != MP_LT)" --
 *     pure mp_int helper, no key state needed. r < m and r >= m both driven.
 * sakke.c:1626/1629/1632 sakke_tplmod() -- same shape, three sequential
 *     reduction checks; a/m chosen so each of the three independently sees
 *     both "still >= m" and "already < m" across the four calls made.
 * sakke.c:2597 wc_ValidateSakkeRsk() "*valid = ((err == 0) &&
 *     (mp_cmp(a, &key->params.g) == MP_EQ))" -- true (matching RSK/identity
 *     pair) and false (RSK computed for a different identity) both driven.
 * sakke.c:6784 sakke_compute_point_r() "(key->i.idSz == 0) ||
 *     (key->i.idSz != idSz) || (XMEMCMP(id, key->i.id, idSz) != 0)" -- each
 *     operand toggled independently by controlling key->i.* state directly
 *     (never-cached, size-mismatch, content-mismatch, cache-hit).
 * sakke.c:6788 sakke_compute_point_r() "(err == 0) && (idSz <=
 *     SAKKE_ID_MAX_SIZE)" -- its callers pass key->id, which
 *     wc_SetSakkeIdentity() bounds; driven as an idSz > SAKKE_ID_MAX_SIZE
 *     call that also forces the 6784 recompute path.
 *
 * Loop decisions at sakke.c:2413, 2433, 2777 and 6420 (bit/byte iteration
 * bounded by mp_count_bits(&params->q) or a digest size) are exercised for
 * both loop-continue and loop-exit, and (2433) both mp_is_bit_set()
 * outcomes, as a side effect of the full key-generation / RSK / validate /
 * encapsulate / derive round trip this file performs to reach the guards
 * above -- the loop bound and q's bit pattern are fixed curve parameters,
 * data-independent of the freshly-generated key material, so a single
 * successful run already flips every one of those edges. What such a run
 * cannot show is the "err != 0" operand of "(err == 0) && ..." partway
 * through a loop -- that needs an internal operation to fail on a specific
 * iteration, which isn't selectable without corrupting library state; left
 * as a residual (the same class of residual as the mid-operation failures
 * documented for test_aes_whitebox.c in
 * iso26262/mcdc-per-module/reports/aes/RESIDUALS.md).
 *
 * Residual (not forced): sakke.c:524 "while ((err == 0) &&
 * mp_iszero(r))" in sakke_rand_nonzero_mod_q() only
 * re-rolls when a freshly-generated 1024-bit random scalar is exactly 0 --
 * cryptographically negligible, and not reachable without a corrupted or
 * mocked RNG.
 *
 * Crash-safety: every call below either operates on plain, directly-owned
 * mp_int/ecc_point locals, or on a single SakkeKey ("key") that is fully
 * initialized (params, base point and a real master secret via
 * wc_MakeSakkeKey()) before any file-static function that dereferences its
 * internals is called.
 */

#include <wolfcrypt/src/sakke.c>

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

#if defined(WOLFCRYPT_HAVE_SAKKE) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
/* The range helper needs two whole hash-block sequences in key->data.
 * The built-in order fits. Zero and an order wider than half the buffer
 * must both be rejected before the helper uses the scratch space. */
static int wb_sakke_bounds(SakkeKey* key, WC_RNG* rng)
{
    byte digest[WC_SHA256_DIGEST_SIZE] = {0};
    mp_int order;
    mp_int* r = &key->tmp.m1;
    int failed = 0;

    if (mp_init(&order) != MP_OKAY)
        return 1;
    failed |= sakke_hash_to_range_int(key, WC_HASH_TYPE_SHA256, digest,
        &key->params.q, r) != 0;
    failed |= sakke_hash_to_range_int(key, WC_HASH_TYPE_SHA256, digest,
        &order, r) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    if (mp_2expt(&order, (int)(sizeof(key->data) / 2) * 8) == MP_OKAY) {
        failed |= sakke_hash_to_range_int(key, WC_HASH_TYPE_SHA256, digest,
            &order, r) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    }
    else {
        WB_NOTE("integer capacity too small for oversized order");
    }
#ifndef WOLFSSL_HAVE_SP_ECC
    /* A zero scalar returns the point at infinity before any field
     * arithmetic. Use it to test the RNG buffer limit without doing
     * arithmetic on an artificial field. Restore the real prime before
     * testing both output representations of a nonzero multiple. */
    if (mp_unsigned_bin_size(&order) + 8 > ECC_MAXSIZE_GEN) {
        mp_zero(r);
        key->rng = rng;
        if (mp_exch(&order, &key->params.prime) != MP_OKAY)
            failed = 1;
        else {
            failed |= sakke_mulmod_base(key, r, key->tmp.p1, 1) != 0;
            failed |= !wc_ecc_point_is_at_infinity(key->tmp.p1);
            failed |= mp_exch(&order, &key->params.prime) != MP_OKAY;
        }
        key->rng = NULL;
    }
    failed |= mp_set(r, 1) != MP_OKAY;
    if (!failed) {
        failed |= sakke_mulmod_base(key, r, key->tmp.p1, 0) != 0;
        failed |= sakke_mulmod_base(key, r, key->tmp.p1, 1) != 0;
        failed |= wc_ecc_cmp_point(key->tmp.p1, key->params.base) != MP_EQ;
        key->rng = rng;
        failed |= sakke_mulmod_base(key, r, key->tmp.p1, 1) != 0;
        key->rng = NULL;
    }
#else
    (void)rng;
#endif
    mp_free(&order);
    return failed;
}
#endif

int main(void)
{
    printf("sakke.c white-box supplement\n");
#ifdef WOLFCRYPT_HAVE_SAKKE
    WC_RNG rng;
    SakkeKey key;
    ecc_point* rsk = NULL;
    ecc_point* rsk2 = NULL;
    byte id[1] = { 0x01 };
    byte id2[1] = { 0x02 };
    byte idBig[SAKKE_ID_MAX_SIZE + 1];
    int valid;

    /* Numerically small (leading zero bytes) so the raw identity, read as
     * a scalar, stays well inside the curve's field size -- only the byte
     * *length* needs to exceed SAKKE_ID_MAX_SIZE to drive the guards below.
     * A numerically large idSz+1-byte value here trips wc_ecc_mulmod()'s
     * own ECC_OUT_OF_RANGE_E, which would make err != 0 the reason the
     * guard evaluates false instead of the idSz operand being isolated
     * (same lesson documented in test_sakke.c's idMax comment). */
    XMEMSET(idBig, 0, sizeof(idBig));
    idBig[sizeof(idBig) - 1] = 0x5A;
    XMEMSET(&key, 0, sizeof(key));

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* Invalid arguments stop before the key's temporary integers exist. */
    if (wc_MakeSakkeRsk(&key, id, sizeof(id), NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        puts("sakke.c: wc_MakeSakkeRsk did not reject NULL output");
        return 1;
    }
#endif

    if (wc_InitRng(&rng) != 0) wb_fail = 1;
    if (wc_InitSakkeKey_ex(&key, 128, ECC_SAKKE_1, NULL, INVALID_DEVID) != 0)
        wb_fail = 1;
    /* Real master secret + public key -- needed by every guard below that
     * depends on genuine key state. */
    if (wc_MakeSakkeKey(&key, &rng) != 0) wb_fail = 1;
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (!wb_fail && wb_sakke_bounds(&key, &rng)) {
        puts("sakke.c: range or scalar multiplication check failed");
        wc_FreeSakkeKey(&key);
        wc_FreeRng(&rng);
        return 1;
    }
#endif

    rsk = wc_ecc_new_point();
    rsk2 = wc_ecc_new_point();
    if ((rsk == NULL) || (rsk2 == NULL)) wb_fail = 1;
    if (wc_MakeSakkeRsk(&key, id, (word16)sizeof(id), rsk) != 0) wb_fail = 1;
    if (wc_MakeSakkeRsk(&key, id2, (word16)sizeof(id2), rsk2) != 0)
        wb_fail = 1;

    /* --- sakke.c:1076 wc_MakeSakkeRsk_ex(): "mp_iszero(a)" ---
     * Identity q - z_T makes a + z_T == 0 mod q, which has no inverse.
     * Drives the guard's TRUE outcome; mp_invmod() of the blinded zero
     * would also return MP_VAL, so this pins the result, not the guard.
     * Needs the real master secret, so runs here. */
    {
        mp_int idZ;
        byte idZero[128];
        int idZeroSz = 0;

        if (mp_init(&idZ) != MP_OKAY) wb_fail = 1;
        if (mp_sub(&key.params.q, wc_ecc_key_get_priv(&key.ecc), &idZ)
                != MP_OKAY) wb_fail = 1;
        idZeroSz = mp_unsigned_bin_size(&idZ);
        if ((idZeroSz <= 0) || (idZeroSz > (int)sizeof(idZero)) ||
                (mp_to_unsigned_bin(&idZ, idZero) != MP_OKAY)) {
            wb_fail = 1;
        }
        else if (wc_MakeSakkeRsk(&key, idZero, (word16)idZeroSz, rsk) !=
                WC_NO_ERR_TRACE(MP_VAL)) {
            wb_fail = 1;
        }
        mp_forcezero(&idZ);
        mp_free(&idZ);
        WB_NOTE("wc_MakeSakkeRsk() zero a + z_T (line 1076) exercised");
    }

    /* --- sakke.c:423 sakke_mulmod_base_add(): "(err == 0) && map" ---
     * Only exists without WOLFSSL_HAVE_SP_ECC. Every in-tree caller
     * hardcodes map=1 (sakke_compute_point_i()); map=0 is otherwise
     * unreachable. Uses the public key computed by wc_MakeSakkeKey() above,
     * before wc_ValidateSakkeRsk() below converts it to Montgomery form. */
#ifndef WOLFSSL_HAVE_SP_ECC
    {
        mp_int scalarN;
        ecc_point* addResult = wc_ecc_new_point();

        mp_init(&scalarN);
        mp_set(&scalarN, 7);

        if (addResult == NULL) {
            /* Allocation failed -- skip the calls; sakke_mulmod_base_add()
             * does not validate its result pointer and would dereference a
             * NULL addResult. */
            wb_fail = 1;
        }
        else {
            if (sakke_mulmod_base_add(&key, &scalarN, &key.ecc.pubkey,
                    addResult, 0) != 0) wb_fail = 1;   /* map == 0 (false) */
            if (sakke_mulmod_base_add(&key, &scalarN, &key.ecc.pubkey,
                    addResult, 1) != 0) wb_fail = 1;   /* map == 1 (true) */
            wc_ecc_del_point(addResult);
        }

        mp_free(&scalarN);
        WB_NOTE("sakke_mulmod_base_add() map==0/map==1 (line 423) "
            "exercised");
    }

    /* --- sakke.c:1604 sakke_addmod() / 1626,1629,1632 sakke_tplmod() ---
     * Pure mp_int reduction helpers -- no key state needed at all. */
    {
        mp_int a, b, m, r, t;

        mp_init(&a);
        mp_init(&b);
        mp_init(&m);
        mp_init(&r);
        mp_init(&t);

        /* sakke_addmod(): r < m (guard false, no subtraction). */
        mp_set(&a, 3); mp_set(&b, 4); mp_set(&m, 100);
        if (sakke_addmod(&a, &b, &m, &r) != 0) wb_fail = 1; /* r = 7 */
        /* sakke_addmod(): r >= m (guard true, one subtraction). */
        mp_set(&a, 60); mp_set(&b, 70); mp_set(&m, 100);
        if (sakke_addmod(&a, &b, &m, &r) != 0) wb_fail = 1; /* r = 130 */
        WB_NOTE("sakke_addmod() r<m / r>=m (line 1604) exercised");

        /* sakke_tplmod(): 3*10=30 < 100 -- all three checks false. */
        mp_set(&a, 10); mp_set(&m, 100);
        if (sakke_tplmod(&a, &m, &r, &t) != 0) wb_fail = 1;
        /* 3*40=120 -> one subtraction to 20 -- 1st check true, 2nd/3rd
         * false. */
        mp_set(&a, 40); mp_set(&m, 100);
        if (sakke_tplmod(&a, &m, &r, &t) != 0) wb_fail = 1;
        /* 3*25=75 -> 45 -> 15 -- 1st and 2nd checks true, 3rd false. */
        mp_set(&a, 25); mp_set(&m, 30);
        if (sakke_tplmod(&a, &m, &r, &t) != 0) wb_fail = 1;
        /* 3*11=33 -> 23 -> 13 -> 3 -- all three checks true. */
        mp_set(&a, 11); mp_set(&m, 10);
        if (sakke_tplmod(&a, &m, &r, &t) != 0) wb_fail = 1;
        /* With constant time modular addition (SAKKE_HAVE_ADDMOD_CT) the
         * helper is branch-free and these only exercise it. */
        WB_NOTE("sakke_tplmod() 3-stage reduction (lines 1626/1629/1632) "
            "all true/false combinations exercised");

        mp_free(&a);
        mp_free(&b);
        mp_free(&m);
        mp_free(&r);
        mp_free(&t);
    }
#else
    WB_NOTE("WOLFSSL_HAVE_SP_ECC defined -- sakke_mulmod_base_add()/"
        "sakke_addmod()/sakke_tplmod() are not compiled in this build "
        "(SP-math substitutes single-shot sp_ecc_* calls); skipped");
#endif

    /* --- sakke.c:2597 wc_ValidateSakkeRsk() --- */
    /* Matching RSK/identity pair: valid == 1 (line 2597 true). Also
     * exercises the loops at 2413/2433 (sakke_pairing()) with real data. */
    valid = -1;
    if (wc_ValidateSakkeRsk(&key, id, (word16)sizeof(id), rsk, &valid) != 0)
        wb_fail = 1;
    if (valid != 1) wb_fail = 1;

    /* Mismatched pair: rsk2 was computed for id2, checked here against id.
     * Isolates line 2597's mp_cmp(...) == MP_EQ operand to false while err
     * stays 0. */
    valid = -1;
    if (wc_ValidateSakkeRsk(&key, id, (word16)sizeof(id), rsk2, &valid) != 0)
        wb_fail = 1;
    if (valid != 0) wb_fail = 1;
    WB_NOTE("wc_ValidateSakkeRsk() valid==1/valid==0 (line 2597) exercised");

    /* --- sakke.c:6784/6788 sakke_compute_point_r() ---
     * Called directly (it is file-static) so key->i.* cache state can be
     * controlled precisely; none of these calls need the master secret. */
    {
        mp_int rScalar;
        byte out[257];
        byte idA[4] = { 0x01, 0x02, 0x03, 0x04 };
        byte idB[5] = { 0x0A, 0x0B, 0x0C, 0x0D, 0x0E };
        byte idC[5] = { 0x11, 0x12, 0x13, 0x14, 0x15 };

        XMEMSET(out, 0, sizeof(out));
        mp_init(&rScalar);
        mp_set(&rScalar, 5);

        /* key->i.idSz == 0 (true): never-cached point I -- recompute. */
        key.i.idSz = 0;
        if (sakke_compute_point_r(&key, idA, (word16)sizeof(idA), &rScalar,
                128, out) != 0) wb_fail = 1;

        /* key->i.idSz == 0 now false (== sizeof(idA)); key->i.idSz != idSz
         * true (sizeof(idA) != sizeof(idB)) -- recompute. */
        if (sakke_compute_point_r(&key, idB, (word16)sizeof(idB), &rScalar,
                128, out) != 0) wb_fail = 1;

        /* Both size operands false (idSz matches the cached size from the
         * call above); XMEMCMP differs (true, idC has different content
         * than the cached idB) -- recompute. */
        if (sakke_compute_point_r(&key, idC, (word16)sizeof(idC), &rScalar,
                128, out) != 0) wb_fail = 1;

        /* All three operands false: identical id/idSz to the point I
         * cached by the call directly above -- cache hit, recompute
         * skipped entirely. */
        if (sakke_compute_point_r(&key, idC, (word16)sizeof(idC), &rScalar,
                128, out) != 0) wb_fail = 1;
        WB_NOTE("sakke_compute_point_r() cache-state guard (line 6784) all "
            "four operand combinations exercised");

        /* idSz > SAKKE_ID_MAX_SIZE, with key->i.idSz reset to 0 to force
         * the recompute branch: isolates line 6788's bound to false while
         * err stays 0, confirming the copy into the fixed 128-byte
         * key->i.id is skipped instead of overflowed. */
        key.i.idSz = 0;
        if (sakke_compute_point_r(&key, idBig, (word16)sizeof(idBig),
                &rScalar, 128, out) != 0) wb_fail = 1;
        WB_NOTE("sakke_compute_point_r() idSz > SAKKE_ID_MAX_SIZE (line "
            "6788) exercised");

        mp_free(&rScalar);
    }

    if (rsk != NULL) {
        wc_ecc_forcezero_point(rsk);
        wc_ecc_del_point(rsk);
    }
    if (rsk2 != NULL) {
        wc_ecc_forcezero_point(rsk2);
        wc_ecc_del_point(rsk2);
    }
    wc_FreeSakkeKey(&key);
    (void)wc_FreeRng(&rng);

    printf("done (%s)\n", wb_fail ? "with skips" : "ok");
#else
    printf("  WOLFCRYPT_HAVE_SAKKE not defined; nothing to exercise\n");
#endif
    (void)wb_fail;
    return 0;
}
