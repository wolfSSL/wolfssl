/* test_ecjpake_fault_whitebox.c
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

/* MC/DC white-box for wolfcrypt/src/ecjpake.c: runs an exchange failing
 * allocations and each mp_* call on its own, plus point sums at infinity and
 * zero secrets, keys and proof hash. See README.md. */

#include "mcdc_fault_mp.h"

static int wb_mod_zero = 0;

/* mp_mod() that returns a zero result once when wb_mod_zero is set. */
MCDC_FM_MAYBE_UNUSED static int wb_mod(const mp_int* a, const mp_int* m,
    mp_int* r)
{
    int err = mp_mod(a, m, r);
    if ((err == MP_OKAY) && wb_mod_zero) {
        wb_mod_zero = 0;
        mp_zero(r);
    }
    return err;
}
#undef  mp_mod
#define mp_mod(a, b, c)     wb_mod((a), (b), (c))

/* Calls mcdc_fault_mp.h does not wrap. */
#ifndef USE_INTEGER_HEAP_MATH
MCDC_FM_MAYBE_UNUSED static int wb_mont_mul_ct(mp_int* a, mp_int* b, mp_int* m,
    mp_digit mp, mp_int* r)
{
    return mcdc_fm_hit() ? MCDC_FM_ERR : mp_mont_mul_ct(a, b, m, mp, r);
}
#undef  mp_mont_mul_ct
#define mp_mont_mul_ct(a, b, m, mp, r)  wb_mont_mul_ct((a), (b), (m), (mp), (r))
#endif

MCDC_FM_MAYBE_UNUSED static int wb_addmod_ct(mp_int* a, mp_int* b, mp_int* m,
    mp_int* r)
{
    return mcdc_fm_hit() ? MCDC_FM_ERR : mp_addmod_ct(a, b, m, r);
}
#undef  mp_addmod_ct
#define mp_addmod_ct(a, b, m, r)  wb_addmod_ct((a), (b), (m), (r))

MCDC_FM_MAYBE_UNUSED static int wb_submod_ct(mp_int* a, mp_int* b, mp_int* m,
    mp_int* r)
{
    return mcdc_fm_hit() ? MCDC_FM_ERR : mp_submod_ct(a, b, m, r);
}
#undef  mp_submod_ct
#define mp_submod_ct(a, b, m, r)  wb_submod_ct((a), (b), (m), (r))

MCDC_FM_MAYBE_UNUSED static int wb_sqrmod(mp_int* a, mp_int* m, mp_int* r)
{
    return mcdc_fm_hit() ? MCDC_FM_ERR : mp_sqrmod(a, m, r);
}
#undef  mp_sqrmod
#define mp_sqrmod(a, m, r)  wb_sqrmod((a), (m), (r))

MCDC_FM_MAYBE_UNUSED static int wb_set_bit(mp_int* a, int i)
{
    return mcdc_fm_hit() ? MCDC_FM_ERR : mp_set_bit(a, i);
}
#undef  mp_set_bit
#define mp_set_bit(a, i)  wb_set_bit((a), (i))

MCDC_FM_MAYBE_UNUSED static int wb_to_unsigned_bin_len_ct(mp_int* a, byte* b,
    int c)
{
    return mcdc_fm_hit() ? MCDC_FM_ERR : mp_to_unsigned_bin_len_ct(a, b, c);
}
#undef  mp_to_unsigned_bin_len_ct
#define mp_to_unsigned_bin_len_ct(a, b, c) \
    wb_to_unsigned_bin_len_ct((a), (b), (c))

#include <wolfcrypt/src/ecjpake.c>

#include "mcdc_fault_alloc.h"

#include <stdio.h>

#if !defined(WOLFCRYPT_HAVE_ECJPAKE) || defined(MCDC_FA_UNAVAILABLE)

int main(void)
{
    printf("ecjpake.c fault white-box: skipped in this configuration\n");
    return 0;
}

#else

#define WB_MAX_SWEEP    100000
#define WB_ALLOC_STEP   32

enum {
    WB_INIT,
    WB_SET_KEYS,
    WB_WRITE1,
    WB_READ1,
    WB_WRITE2,
    WB_READ2,
    WB_DERIVE
};

static const char* const wb_name[] = {
    "Init", "SetRound1Keys", "WriteRound1", "ReadRound1", "WriteRound2",
    "ReadRound2", "DeriveSecret"
};

static const byte wb_pw[] = "a password longer than one chunk of 31 octets";
static const byte wb_x1[] = { 0x05 };
static const byte wb_x2[] = { 0x07 };
static const byte wb_zero[] = { 0x00 };

static int     wb_fail = 0;
static WC_RNG  wb_rng;
static byte    wb_msg[WC_ECJPAKE_ROUND1_SZ];
static word32  wb_msgSz;

static void wb_check(const char* what, int ok)
{
    if (!ok) {
        printf("  [wb] FAIL: %s\n", what);
        wb_fail = 1;
    }
}

static int wb_call(int op, EcJpake* jp, int role, byte* secret)
{
    word32 sz = WC_ECJPAKE_SECRET_SZ;

    switch (op) {
        case WB_INIT:
            return wc_EcJpakeInit(jp, role, ECC_SECP256R1, wb_pw,
                                  sizeof(wb_pw), NULL, INVALID_DEVID);
        case WB_SET_KEYS:
            return wc_EcJpakeSetRound1Keys(jp, &wb_rng, wb_x1, sizeof(wb_x1),
                                           wb_x2, sizeof(wb_x2));
        case WB_WRITE1:
            wb_msgSz = sizeof(wb_msg);
            return wc_EcJpakeWriteRound1(jp, &wb_rng, wb_msg, &wb_msgSz);
        case WB_READ1:
            return wc_EcJpakeReadRound1(jp, wb_msg, wb_msgSz);
        case WB_WRITE2:
            wb_msgSz = sizeof(wb_msg);
            return wc_EcJpakeWriteRound2(jp, &wb_rng, wb_msg, &wb_msgSz);
        case WB_READ2:
            return wc_EcJpakeReadRound2(jp, wb_msg, wb_msgSz);
        default:
            return wc_EcJpakeDeriveSecret(jp, &wb_rng, secret, &sz);
    }
}

/* Fails allocations, at widening steps past WB_ALLOC_STEP, then each mp_* call
 * on its own. The last, unfaulted, call leaves its result in place. */
static void wb_sweep(int op, EcJpake* jp, int role, byte* secret)
{
    int  ret = 0;
    int  n;
    int  hit = 1;
    int  allocs = 0;

    for (n = 1; hit && (n < WB_MAX_SWEEP); n += 1 + n / WB_ALLOC_STEP) {
        mcdc_fa_arm(n);
        ret = wb_call(op, jp, role, secret);
        hit = (mcdc_fa_count >= (unsigned long)n);
        mcdc_fa_disarm();
        if (hit) {
            allocs++;
            wb_check(wb_name[op], ret != 0);
        }
    }
    wb_check(wb_name[op], ret == 0);

    if (op == WB_INIT) {
        wc_EcJpakeFree(jp);
    }
    jp->flags &= (op == WB_SET_KEYS || op == WB_WRITE1) ? ~ECJPAKE_FLAG_KEYS :
                 (op == WB_READ1) ? ~ECJPAKE_FLAG_ROUND1_READ :
                 (op == WB_READ2) ? ~ECJPAKE_FLAG_ROUND2_READ : ~0;

    hit = 1;
    for (n = 1; hit && (n < WB_MAX_SWEEP); n++) {
        mcdc_fm_arm_only(n);
        ret = wb_call(op, jp, role, secret);
        hit = (mcdc_fm_seen() >= n);
        mcdc_fm_disarm();
        if (hit) {
            wb_check(wb_name[op], ret != 0);
        }
    }
    wb_check(wb_name[op], ret == 0);
    printf("  [wb] %s: %d allocations, %d mp calls failed\n", wb_name[op],
           allocs, n - 2);
}

static void wb_exchange(void)
{
    EcJpake cli;
    EcJpake srv;
    byte    cliSecret[WC_ECJPAKE_SECRET_SZ];
    byte    srvSecret[WC_ECJPAKE_SECRET_SZ];

    XMEMSET(&cli, 0, sizeof(cli));
    XMEMSET(&srv, 0, sizeof(srv));
    XMEMSET(cliSecret, 0, sizeof(cliSecret));
    XMEMSET(srvSecret, 1, sizeof(srvSecret));

    wb_check("zero secret", wc_EcJpakeInit(&cli, WC_ECJPAKE_CLIENT,
             ECC_SECP256R1, wb_zero, sizeof(wb_zero), NULL, INVALID_DEVID) ==
             WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    wb_sweep(WB_INIT, &cli, WC_ECJPAKE_CLIENT, NULL);
    wb_sweep(WB_INIT, &srv, WC_ECJPAKE_SERVER, NULL);

    wb_check("zero key", wc_EcJpakeSetRound1Keys(&cli, &wb_rng, wb_zero,
             sizeof(wb_zero), wb_x2, sizeof(wb_x2)) ==
             WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    wb_sweep(WB_SET_KEYS, &cli, WC_ECJPAKE_CLIENT, NULL);
    cli.flags = 0;
    wb_sweep(WB_WRITE1, &cli, WC_ECJPAKE_CLIENT, NULL);

    wb_mod_zero = 1;
    wb_check("zero proof hash", wb_call(WB_READ1, &srv, WC_ECJPAKE_SERVER,
             NULL) == WC_NO_ERR_TRACE(SIG_VERIFY_E));
    wb_mod_zero = 0;
    wb_sweep(WB_READ1, &srv, WC_ECJPAKE_SERVER, NULL);

    wb_sweep(WB_WRITE1, &srv, WC_ECJPAKE_SERVER, NULL);
    wb_sweep(WB_READ1, &cli, WC_ECJPAKE_CLIENT, NULL);
    wb_sweep(WB_WRITE2, &srv, WC_ECJPAKE_SERVER, NULL);
    wb_sweep(WB_READ2, &cli, WC_ECJPAKE_CLIENT, NULL);
    wb_sweep(WB_WRITE2, &cli, WC_ECJPAKE_CLIENT, NULL);
    wb_sweep(WB_READ2, &srv, WC_ECJPAKE_SERVER, NULL);
    wb_sweep(WB_DERIVE, &cli, WC_ECJPAKE_CLIENT, cliSecret);
    wb_sweep(WB_DERIVE, &srv, WC_ECJPAKE_SERVER, srvSecret);
    wb_check("secrets match", XMEMCMP(cliSecret, srvSecret,
             sizeof(cliSecret)) == 0);

    wc_EcJpakeFree(&cli);
    wc_EcJpakeFree(&srv);
}

static void wb_add(void)
{
    EcJpake    jp;
    ecc_point* A;
    ecc_point* R;

    if (wc_EcJpakeInit(&jp, WC_ECJPAKE_CLIENT, ECC_SECP256R1, wb_pw,
                       sizeof(wb_pw), NULL, INVALID_DEVID) != 0) {
        wb_check("point sum setup", 0);
        return;
    }
    A = wc_ecc_new_point();
    R = wc_ecc_new_point();
    if ((A == NULL) || (R == NULL) || (wc_ecc_copy_point(jp.G, A) != 0) ||
            (mp_sub(&jp.prime, A->y, A->y) != MP_OKAY)) {
        wb_check("point sum setup", 0);
    }
    else {
        mcdc_fa_arm(1);
        wb_check("first point allocation", ecjpake_add(&jp, jp.G, jp.G, R) ==
                 WC_NO_ERR_TRACE(MEMORY_E));
        mcdc_fa_arm(2);
        wb_check("second point allocation", ecjpake_add(&jp, jp.G, jp.G, R) ==
                 WC_NO_ERR_TRACE(MEMORY_E));
        mcdc_fa_disarm();
        wb_check("G + G", ecjpake_add(&jp, jp.G, jp.G, R) == 0);
        wb_check("G - G", ecjpake_add(&jp, jp.G, A, R) ==
                 WC_NO_ERR_TRACE(ECC_INF_E));
        mp_zero(A->x);
        mp_zero(A->y);
        wb_check("O + O", ecjpake_add(&jp, A, A, R) ==
                 WC_NO_ERR_TRACE(ECC_INF_E));
    }
    wc_ecc_del_point(R);
    wc_ecc_del_point(A);
    wc_EcJpakeFree(&jp);
}

int main(void)
{
    if ((wolfCrypt_Init() != 0) || (wc_InitRng(&wb_rng) != 0)) {
        printf("ecjpake.c fault white-box: setup failed, skipped\n");
        return 0;
    }
    mcdc_fa_install();

    wb_exchange();
    wb_add();

    mcdc_fa_restore();
    wc_FreeRng(&wb_rng);
    wolfCrypt_Cleanup();
    printf("ecjpake.c fault white-box: done%s\n",
           wb_fail ? " with failures" : "");
    return 0;
}

#endif
