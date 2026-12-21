/* test_sp_crafted_common.h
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
 * Crafted-input driver shared by the three SP host-backend white-boxes
 * (sp_x86_64.c / sp_c64.c / sp_c32.c).
 *
 * WHY A SHARED HEADER
 * -------------------
 * The three backends are three implementations of ONE API: every public
 * entry point in them has the same name and the same signature
 * (sp_ecc_mulmod_256, sp_ecc_check_key_384, sp_DhExp_2048, ...). Only the
 * internal digit-level helpers differ (sp_256_iszero_4 vs _5 vs _9), and
 * nothing here touches those. So one body, included after the .c under
 * test, drives all three.
 *
 * WHAT IT ADDS OVER THE EXISTING DRIVERS
 * --------------------------------------
 * The existing white-boxes drive the backends through the public wc_*
 * API plus a few direct calls. That leaves whole functions never entered
 * and, inside the ones that are entered, leaves the guards that sit
 * BEHIND a successful earlier step unreached. Concretely:
 *
 * 1. Entry points nothing in the wc_* API reaches on this configuration:
 *    sp_ecc_mulmod_<n>, sp_ecc_mulmod_base_<n>, sp_ecc_mulmod_base_add_<n>
 *    and sp_ecc_uncompress_<n>. Each carries a cpuid dispatch (on the asm
 *    backend) that cannot be measured at all until the function runs.
 *
 * 2. sp_ecc_check_key_<n> past its argument checks. The earlier drivers
 *    only ever handed it deliberately invalid coordinates -- (0,0), an
 *    oversized ordinate, the field modulus -- every one of which fails
 *    before "Check point is on curve". Everything after that point (the
 *    order-multiply dispatch, the "result is infinity" test and the
 *    "private key matches public point" test) therefore never ran. A REAL
 *    (pub, priv) pair reaches all of it; a real pub with a WRONG priv
 *    gives the mismatch test its other side.
 *
 * 3. sp_ecc_verify_<n> on a signature that does NOT verify. Every earlier
 *    verify succeeded, so `*res` was always 1 and the "reload r, add the
 *    order and compare again" recovery block was dead. Two failing
 *    verifies are used, chosen so the recovery block's second operand
 *    goes both ways: r == 1 makes r + order fit under the prime (compare
 *    < 0, block entered), while a full-width r from a real signature
 *    overflows the addition (carry != 0, compare left at 0, block
 *    skipped).
 *
 * 4. sp_ecc_verify_<n> where the verification point is the point at
 *    infinity. u1 = e/s and u2 = r/s, so an all-zero hash forces u1 == 0
 *    ([0]G == infinity, p1->z == 0) and r == 0 forces u2 == 0
 *    (p2->z == 0). Both are ordinary numbers to pass in, and both are
 *    the only way those two `sp_<n>_iszero_<n>(p?->z)` guards go true.
 *
 * 5. sp_ecc_sign_<n> with a caller-supplied k. The `km == NULL ||
 *    mp_iszero(km)` guard is short-circuited by every wc_* caller, which
 *    always passes NULL; passing a zero k and then a non-zero k gives the
 *    second operand both of its vectors.
 *
 * 6. sp_ModExp_<n> / sp_DhExp_<n> / sp_RsaPublic_<n> / sp_RsaPrivate_<n>
 *    argument-range checks, and the two data-dependent shapes inside
 *    sp_DhExp_<n>: the `base == 2 && top word of modulus is all ones`
 *    fast path (driven with base 3, and with a modulus whose top word has
 *    a bit cleared), and the leading-zero trim loop over the output
 *    (driven with base 0, whose exponentiation result is zero, so the
 *    loop runs the full width instead of stopping at the first byte).
 *
 * Nothing here is a known-answer test: correctness of the arithmetic is
 * the job of the ordinary wolfCrypt suite. Return values are discarded --
 * several calls are EXPECTED to fail, that is the point -- and the bar
 * every call has to clear is only "completes without crashing".
 *
 * The including TU must have already included the wolfCrypt .c under test
 * (so the file-static curve constants are visible) and ecc.h/dh.h/rsa.h.
 *
 * ADDED IN STEP 6
 * ---------------
 *  7. sp_ecc_check_key_<n> "quick check the lengs": an operand one bit wider
 *     than the field, passed as pY and then as privm, gives that chain's
 *     second, third and fourth operands their true side with the operands
 *     before them false. (0, 0) gives the point-at-infinity test the only
 *     vector that makes BOTH of its operands true -- the earlier drivers
 *     zeroed one ordinate at a time, which leaves the outcome false either
 *     way. An allocation sweep hugs a check_key with a real private key so
 *     that the MEMORY_E side of "Check result is public key" is in the SAME
 *     binary as the wrong-private-key mismatch vector; llvm-cov derives
 *     independence pairs per binary.
 *  8. sp_ecc_sign_<n> with a zero private scalar and an all-zero hash.
 *     s = (e + r*d)/k mod order, so e == 0 and d == 0 make s == 0 on EVERY
 *     attempt: the "Check that signature is usable" test gets its false
 *     side and, because no attempt succeeds, the retry loop runs all
 *     SP_ECC_MAX_SIG_GEN times and leaves `i > 0` false. r is non-zero and
 *     the iteration count is fixed, so nothing here depends on the RNG.
 *  9. sp_ecc_verify_<n> with s == the curve order, which hands
 *     sp_<n>_mod_inv_<w> a == m: u and v start equal, the first outer pass
 *     takes u -= v to zero, num_bits(0) is 0 and the halving do-while
 *     leaves on its `ut > 0` operand -- that operand's only vector.
 *     SKIPPED for P-256 on sp_x86_64.c, see WB_SPC_MODINV_AM_256 below.
 * 10. sp_ecc_verify_<n> with pZ == 0: the public point is then the Jacobian
 *     point at infinity and every step of the ladder keeps z == 0, so
 *     `(err == MP_OKAY) && sp_<n>_iszero_<w>(p2->z)` gets its second
 *     operand's true side; an allocation sweep over the same entry point
 *     supplies the first operand's false side in the same binary.
 * 11. sp_DhExp_<n> over a modulus whose top word is all ones (the shape
 *     every RFC 7919 FFDHE prime has) with base 2: the all-true vector of
 *     the base-2 fast-path test, and with it the only entry into
 *     sp_<n>_mod_exp_2_<w>() and the cpuid dispatch inside it. Only FFDHE
 *     2048 is a named group in this configuration, so 3072 was never
 *     reached. A 256-bit exponent (instead of 64-bit) additionally leaves
 *     words in hand when the windowed loop's bit counter runs out, which is
 *     the only vector of that loop's `i >= 0` operand.
 *
 * Coverage limits on the normal call paths and direct helper tests
 * -----------------------------------------------------------------
 *  A. `for (j=0; j<N && x<BITS; j++)` in sp_<n>_ecc_mulmod_stripe_<w>.
 *     Both bounds are compile-time arithmetic on the comb geometry, not
 *     data. In the FIRST window loop x starts at the stride and advances by
 *     stride+1, so it passes the field bit count on the pass BEFORE j
 *     reaches N: the loop always exits on the x operand and `j < N` is
 *     never false. In the per-bit loop i runs strictly below the stride, so
 *     x = i + (N-1)*stride stays under the field bit count for every i the
 *     loop is entered with: it always exits on `j < N` and the x operand is
 *     never false.
 *  B. `for (i=0; i<N && j>=0; i++)` in sp_<n>_to_bin_<w>. j's trajectory is
 *     data-independent (it depends only on i, the running bit offset s and
 *     the digit width) and the digit array's total bit width never exceeds
 *     the byte buffer's, so j is still non-negative at every loop test and
 *     the loop always exits on `i < N`. Simulated over every compiled
 *     width: the loop ends with i == N and j == 0 in all of them.
 *  C. `(err == MP_OKAY) && (!sp_<n>_iszero_<w>(s))` on sp_x86_64.c. That
 *     backend's sp_<n>_div_<w>() uses fixed stack arrays -- no
 *     SP_ALLOC_VAR, no XMALLOC -- and ends in `return MP_OKAY;`
 *     unconditionally, so sp_<n>_calc_s_<w>() cannot fail and err is
 *     provably MP_OKAY here. The C backends' divider DOES allocate and
 *     there the same operand is covered.
 *  D. The normal verification caller marks points with Z == 0 as
 *     infinity before addition. The direct add_points fixture below also
 *     tests the unmarked forms at that internal boundary.
 *  E. A zero scalar normally yields an infinity flag with nonzero Z on
 *     the stripe path. The point-copy mock supplies the alternative
 *     representation to test the caller's normalization and error checks.
 *  F. `(err == MP_OKAY) && ((sp_<n>_iszero_<w>(p->x) == 0) || ...)` in
 *     sp_ecc_check_key_<n>. Reached only after the point was accepted as
 *     on-curve and [order]P computed with map = 1. P-256, P-384 and P-521
 *     have cofactor 1 and prime group order n, so every point on the curve
 *     has order n and [n]P is the point at infinity, which maps to
 *     x == 0, y == 0. The decision is never true, so neither the iszero
 *     operands nor the leading err operand has an independence pair.
 *  G. `while (vt > 0 && (v[0] & 1) == 0);` in sp_<n>_mod_inv_<w>. The loop
 *     is entered right after v = v - u with u < v and both odd, so v is
 *     even and non-zero and num_bits(v) >= 2; each pass shifts v right once
 *     and decrements vt, which is exactly num_bits of the current v and
 *     stays >= 1 until v is odd and the loop leaves on its second operand.
 */

#ifndef TEST_SP_CRAFTED_COMMON_H
#define TEST_SP_CRAFTED_COMMON_H

#include "mcdc_fault_alloc.h"

#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/dh.h>
#include <wolfssl/wolfcrypt/random.h>

#include <stdio.h>

/* sp_<n>_mod_inv_<w>() is handed a == m by a verify whose s is the curve
 * order. The C implementations (sp_c32.c, sp_c64.c, and the 384/521
 * routines in sp_x86_64.c) subtract u -= v to zero, take num_bits(0) == 0
 * and leave the "shift while even" do-while on its FIRST operand, which is
 * the only vector that operand has.
 *
 * sp_256_mod_inv_4() in sp_x86_64.c is hand-written assembly instead, and
 * on the same input its L_256_mod_inv_4_usubv_even_start loop shifts a
 * register quadruple that is identically zero and re-tests bit 0, so it
 * cannot terminate -- while appending a byte per iteration to a fixed
 * 0x208-byte stack buffer. It is not MC/DC-instrumented (it is assembly),
 * so there is nothing to gain by driving it.
 *
 * EVERY assembly backend has this shape, not just x86-64: the ARM lanes
 * (sp_arm64.c, sp_arm32.c, sp_armthumb.c, sp_cortexm.c) hand-write the
 * P-256 modular inverse for the same reason and the same defect is already
 * recorded for sp_arm64.c. The guard therefore lists all of them -- a
 * backend that reaches the `1` arm must have a C sp_256_mod_inv_<w>(). Do
 * NOT narrow this back to x86-64: the a == m vector does not return. */
#if defined(WOLFSSL_SP_X86_64_ASM) || defined(WOLFSSL_SP_ARM64_ASM) || \
    defined(WOLFSSL_SP_ARM32_ASM) || defined(WOLFSSL_SP_ARM_THUMB_ASM) || \
    defined(WOLFSSL_SP_ARM_CORTEX_M_ASM)
    #define WB_SPC_MODINV_AM_256   0
#else
    #define WB_SPC_MODINV_AM_256   1
#endif
#define WB_SPC_MODINV_AM_384       1
#define WB_SPC_MODINV_AM_521       1

#define WB_SPC_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

/* Fixed message digest. Its value is irrelevant; only its width matters. */
static const byte wb_spc_digest[32] = {
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f
};
/* An all-zero digest makes u1 = e/s == 0 in the verify point calculation,
 * i.e. [0]G, the point at infinity. */
static const byte wb_spc_zdigest[32] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* ======================================================================= *
 * ECC: one driver per compiled-in curve, generated from the curve size.
 * ======================================================================= */
#if defined(WOLFSSL_HAVE_SP_ECC) && defined(HAVE_ECC)

#if defined(HAVE_ECC_CHECK_KEY) || !defined(NO_ECC_CHECK_PUBKEY_ORDER)
    #define WB_SPC_HAVE_CHECK_KEY
#endif

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_spc_failed;
#define WB_SPC_FAILED wb_spc_failed
#endif

#ifdef WB_SP_POINT_COPY
/* Exercise the fallback for an unmarked zero-Z result directly. Supplying
 * infinity as the first operand passes the second through to add_points.
 * Only (0,0,0) takes the doubling branch. Either nonzero coordinate must
 * select the sentinel with X zero and Z equal to Montgomery one. */
#define WB_SPC_POINT_CASES(BITS, N)                                          \
    do {                                                                     \
        sp_point_##BITS a, b;                                                \
        sp_digit tmp[12 * (N)];                                              \
        int row;                                                             \
        for (row = 0; row < 3; row++) {                                      \
            XMEMSET(&a, 0, sizeof(a));                                       \
            XMEMSET(&b, 0, sizeof(b));                                       \
            a.infinity = 1;                                                  \
            b.x[0] = (sp_digit)(row == 1);                                   \
            b.y[0] = (sp_digit)(row == 2);                                   \
            (void)sp_##BITS##_add_points_##N(&a, &b, tmp);                   \
            if (!sp_##BITS##_iszero_##N(a.x) ||                              \
                (row == 0 ? !sp_##BITS##_iszero_##N(a.z) :                   \
                 sp_##BITS##_cmp_##N(a.z, p##BITS##_norm_mod) != 0)) {       \
                WB_SPC_NOTE("FAIL: P-" #BITS " zero-Z addition");            \
                wb_spc_failed = 1;                                           \
            }                                                                \
        }                                                                    \
        for (row = 0; row < 3; row++) {                                      \
            sp_digit s[2 * (N)] = { 1 };                                     \
            sp_digit u1[2 * (N)] = { 0 };                                    \
            sp_digit u2[2 * (N)] = { 1 };                                    \
            int ret;                                                         \
            XMEMSET(&a, 0, sizeof(a));                                       \
            ret = sp_##BITS##_ecc_mulmod_base_##N(&b, u2, 1, 0, NULL);       \
            if (ret != MP_OKAY) {                                            \
                WB_SPC_NOTE("FAIL: P-" #BITS " base point setup");           \
                wb_spc_failed = 1;                                           \
                break;                                                       \
            }                                                                \
            u1[0] = (sp_digit)(row == 0);                                    \
            if (row == 1) {                                                  \
                wb_point_out = &a;                                           \
                wb_point_size = sizeof(a);                                   \
            }                                                                \
            if (row == 2)                                                    \
                mcdc_fa_arm_only(1);                                         \
            ret = sp_##BITS##_calc_vfy_point_##N(&a, &b, s, u1, u2, tmp,     \
                NULL);                                                       \
            mcdc_fa_disarm();                                                \
            if (row == 2 && ret == WC_NO_ERR_TRACE(MEMORY_E))                \
                continue;                                                    \
            if (ret != MP_OKAY || wb_point_out != NULL ||                    \
                (row == 1 && (a.infinity ||                                  \
                 sp_##BITS##_cmp_##N(a.x, b.x) != 0 ||                       \
                 sp_##BITS##_cmp_##N(a.y, b.y) != 0 ||                       \
                 sp_##BITS##_cmp_##N(a.z, b.z) != 0))) {                     \
                WB_SPC_NOTE("FAIL: P-" #BITS " verification point");         \
                wb_spc_failed = 1;                                           \
            }                                                                \
            wb_point_out = NULL;                                             \
        }                                                                    \
    } while (0)

#define WB_SPC_POINTS(BITS, N) WB_SPC_POINT_CASES(BITS, N)
static void wb_spc_point_cases(void)
{
#if defined(WOLFSSL_SP_X86_64_ASM) || defined(WOLFSSL_SP_ARM64_ASM)
    #define WB_SPC_N256 4
    #define WB_SPC_N384 6
    #define WB_SPC_N521 9
#elif defined(WOLFSSL_SP_ARM32_ASM) || defined(WOLFSSL_SP_ARM_THUMB_ASM) || \
      defined(WOLFSSL_SP_ARM_CORTEX_M_ASM)
    #define WB_SPC_N256 8
    #define WB_SPC_N384 12
    #define WB_SPC_N521 17
#elif SP_WORD_SIZE == 32
    #define WB_SPC_N256 9
    #define WB_SPC_N384 15
    #define WB_SPC_N521 21
#else
    #define WB_SPC_N256 5
    #define WB_SPC_N384 7
    #define WB_SPC_N521 9
#endif
#ifndef WOLFSSL_SP_NO_256
    WB_SPC_POINTS(256, WB_SPC_N256);
#endif
#ifdef WOLFSSL_SP_384
    WB_SPC_POINTS(384, WB_SPC_N384);
#endif
#ifdef WOLFSSL_SP_521
    WB_SPC_POINTS(521, WB_SPC_N521);
#endif
}
#endif

#if (defined(WOLFSSL_SP_X86_64_ASM) || !defined(WOLFSSL_SP_ASM)) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)

static void wb_spc_check_point_range(int bits, const ecc_point* g,
    const mp_int* prime, mp_int* other,
    int (*is_point)(const mp_int*, const mp_int*))
{
    int xRet;
    int yRet;
    const int rangeErr = WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E);

    /* Raw import screens out wide ordinates before this SP entry point. */
    if (mp_2expt(other, bits) != MP_OKAY || mp_count_bits(prime) != bits) {
        printf("  [wb][FAIL] P-%d point range test setup\n", bits);
        wb_spc_failed = 1;
        return;
    }

    xRet = is_point(other, g->y);
    yRet = is_point(g->x, other);
    if (xRet != rangeErr || yRet != rangeErr) {
        printf("  [wb][FAIL] P-%d wide point range (X: %d, Y: %d)\n",
            bits, xRet, yRet);
        wb_spc_failed = 1;
    }

    xRet = is_point(prime, g->y);
    yRet = is_point(g->x, prime);
    if (xRet != rangeErr || yRet != rangeErr) {
        printf("  [wb][FAIL] P-%d field prime range (X: %d, Y: %d)\n",
            bits, xRet, yRet);
        wb_spc_failed = 1;
    }

#ifdef WOLFSSL_SP_INT_NEGATIVE
    if (mp_set(other, 1) != MP_OKAY) {
        printf("  [wb][FAIL] P-%d signed point range test setup\n", bits);
        wb_spc_failed = 1;
        return;
    }
    mp_setneg(other);
    xRet = is_point(other, g->y);
    yRet = is_point(g->x, other);
    if (xRet != rangeErr || yRet != rangeErr) {
        printf("  [wb][FAIL] P-%d signed point range (X: %d, Y: %d)\n",
            bits, xRet, yRet);
        wb_spc_failed = 1;
    }
#endif
}

#define WB_SPC_POINT_RANGE(BITS) \
    wb_spc_check_point_range(BITS, &key.pubkey, &modv, &bigv, \
        sp_ecc_is_point_##BITS);
#else
#define WB_SPC_POINT_RANGE(BITS)
#endif

#define WB_SPC_DEFINE_CURVE(BITS, SZ, CURVE_ID, AMOK)                       \
static void wb_spc_ecc_##BITS(void)                                         \
{                                                                           \
    ecc_key     key;                                                        \
    WC_RNG      rng;                                                        \
    ecc_point*  rp = NULL;                                                  \
    mp_int      k;                                                          \
    mp_int      one;                                                        \
    mp_int      zero;                                                       \
    mp_int      modv;                                                       \
    mp_int      rmv;                                                        \
    mp_int      smv;                                                        \
    mp_int      kmv;                                                        \
    mp_int      yv;                                                         \
    mp_int      bigv;                                                       \
    mp_int      ordv;                                                       \
    mp_int      pxv;                                                        \
    mp_int      pyv;                                                        \
    byte        bigbuf[80]; /* SZ + 1 <= 67 (P-521) */                      \
    int         res = 0;                                                    \
    int         inMont;                                                     \
    int         map;                                                        \
    int         okKey = 0;                                                  \
    int         fa;                                                         \
                                                                            \
    XMEMSET(&key, 0, sizeof(key));                                          \
    XMEMSET(&rng, 0, sizeof(rng));                                          \
                                                                            \
    if (wc_InitRng(&rng) != 0) {                                            \
        WB_SPC_NOTE("wc_InitRng failed (crafted " #BITS ")");               \
        return;                                                             \
    }                                                                       \
    if (wc_ecc_init(&key) != 0) {                                           \
        WB_SPC_NOTE("wc_ecc_init failed (crafted " #BITS ")");              \
        wc_FreeRng(&rng);                                                   \
        return;                                                             \
    }                                                                       \
    if (mp_init_multi(&k, &one, &zero, &modv, &rmv, &smv) != MP_OKAY) {     \
        WB_SPC_NOTE("mp_init_multi failed (crafted " #BITS ")");            \
        wc_ecc_free(&key);                                                  \
        wc_FreeRng(&rng);                                                   \
        return;                                                             \
    }                                                                       \
    if (mp_init_multi(&kmv, &yv, &bigv, &ordv, &pxv, &pyv) != MP_OKAY) {    \
        WB_SPC_NOTE("mp_init_multi failed (crafted " #BITS ")");            \
        mp_clear(&k); mp_clear(&one); mp_clear(&zero);                      \
        mp_clear(&modv); mp_clear(&rmv); mp_clear(&smv);                    \
        wc_ecc_free(&key);                                                  \
        wc_FreeRng(&rng);                                                   \
        return;                                                             \
    }                                                                       \
                                                                            \
    (void)mp_set(&k, 5);                                                    \
    (void)mp_set(&one, 1);                                                  \
    mp_zero(&zero);                                                         \
    (void)sp_##BITS##_to_mp(p##BITS##_mod, &modv);                          \
                                                                            \
    if (wc_ecc_make_key_ex(&rng, SZ, &key, CURVE_ID) == 0) {                \
        okKey = 1;                                                          \
    }                                                                       \
    else {                                                                  \
        WB_SPC_NOTE("wc_ecc_make_key_ex failed (crafted " #BITS ")");       \
    }                                                                       \
                                                                            \
    rp = wc_ecc_new_point();                                                \
    if (okKey && (rp != NULL)) {                                            \
        /* Entry points the wc_* API never takes on this configuration. */  \
        (void)sp_ecc_mulmod_##BITS(&k, &key.pubkey, rp, 1, NULL);           \
        (void)sp_ecc_mulmod_##BITS(&k, &key.pubkey, rp, 0, NULL);           \
        (void)sp_ecc_mulmod_base_##BITS(&k, rp, 1, NULL);                   \
        (void)sp_ecc_mulmod_base_##BITS(&k, rp, 0, NULL);                   \
        for (inMont = 0; inMont <= 1; inMont++) {                           \
            for (map = 0; map <= 1; map++) {                                \
                (void)sp_ecc_mulmod_base_add_##BITS(&k, &key.pubkey,        \
                    inMont, rp, map, NULL);                                 \
                (void)sp_ecc_mulmod_add_##BITS(&k, &key.pubkey,             \
                    &key.pubkey, inMont, rp, map, NULL);                    \
            }                                                               \
        }                                                                   \
    }                                                                       \
    if (rp != NULL) {                                                       \
        wc_ecc_del_point(rp);                                               \
    }                                                                       \
                                                                            \
    if (okKey) {                                                            \
        /* A real point, so the on-curve test passes and everything         \
         * behind it runs for the first time. */                            \
        (void)sp_ecc_is_point_##BITS(key.pubkey.x, key.pubkey.y);           \
        WB_SPC_POINT_RANGE(BITS)                                           \
    }                                                                       \
                                                                            \
    WB_SPC_CHECK_KEY_BODY(BITS)                                             \
    WB_SPC_UNCOMPRESS_BODY(BITS)                                            \
    WB_SPC_SIGNVERIFY_BODY(BITS)                                            \
    WB_SPC_EDGE_CHECK_KEY(BITS, SZ)                                         \
    WB_SPC_EDGE_SIGNVERIFY(BITS, AMOK)                                      \
                                                                            \
    (void)fa;                                                               \
    mp_clear(&pyv);                                                         \
    mp_clear(&pxv);                                                         \
    mp_clear(&ordv);                                                        \
    mp_clear(&bigv);                                                        \
    mp_clear(&yv);                                                          \
    mp_clear(&kmv);                                                         \
    mp_clear(&smv);                                                         \
    mp_clear(&rmv);                                                         \
    mp_clear(&modv);                                                        \
    mp_clear(&zero);                                                        \
    mp_clear(&one);                                                         \
    mp_clear(&k);                                                           \
    wc_ecc_free(&key);                                                      \
    wc_FreeRng(&rng);                                                       \
    WB_SPC_NOTE("crafted SP entry points exercised (P-" #BITS ")");         \
}

#ifdef WB_SPC_HAVE_CHECK_KEY
/* x == 0 with a non-zero y gives the point-at-infinity test its second
 * operand's false side; the real (pub, priv) pair walks the whole
 * function; the real pub with k == 5 as the "private key" makes the
 * final "private key matches public point" comparison go true. */
#define WB_SPC_CHECK_KEY_BODY(BITS)                                         \
    if (okKey) {                                                            \
        (void)sp_ecc_check_key_##BITS(key.pubkey.x, key.pubkey.y,           \
            ecc_get_k(&key), NULL);                                         \
        (void)sp_ecc_check_key_##BITS(key.pubkey.x, key.pubkey.y,           \
            NULL, NULL);                                                    \
        (void)sp_ecc_check_key_##BITS(key.pubkey.x, key.pubkey.y,           \
            &k, NULL);                                                      \
        (void)sp_ecc_check_key_##BITS(&zero, key.pubkey.y, NULL, NULL);     \
        (void)sp_ecc_check_key_##BITS(key.pubkey.x, &zero, NULL, NULL);     \
        (void)sp_ecc_check_key_##BITS(key.pubkey.x, &modv, NULL, NULL);     \
        (void)sp_ecc_check_key_##BITS(&modv, key.pubkey.y, NULL, NULL);     \
        /* (order - d) * G is the negation of the public point: same x,    \
         * different y. That is the only way the final comparison's        \
         * second operand goes true with its first one false. kmv is       \
         * scratch here; the sign/verify body below resets it. */          \
        if ((sp_##BITS##_to_mp(p##BITS##_order, &kmv) == MP_OKAY) &&       \
                (mp_sub(&kmv, ecc_get_k(&key), &yv) == MP_OKAY)) {         \
            (void)sp_ecc_check_key_##BITS(key.pubkey.x, key.pubkey.y,      \
                &yv, NULL);                                                \
        }                                                                  \
    }
/* The three operands of the "quick check the lengs" chain that the drivers
 * above leave without a pair, plus the point-at-infinity test's all-true
 * vector, plus the allocation-failure side of the private-key comparison.
 *
 * - 2^BITS is one bit wider than the field, so it drives the pY operand
 *   true with the pX operand false, and (as privm) drives BOTH the
 *   `privm != NULL` operand and the `mp_count_bits(privm) > BITS` operand
 *   true with the two coordinate operands false. Passing a real private
 *   key gives the width operand its false side with `privm != NULL` still
 *   true, which is what the fourth operand's pair needs.
 * - (0, 0) is the only vector that makes both operands of the
 *   "Check point at infinitiy" test true; the drivers above only ever
 *   zeroed one ordinate at a time, which leaves that test's outcome false
 *   either way.
 * - "Check result is public key" is a three-operand chain whose leading
 *   `err == MP_OKAY` only moves when an SP temporary allocation fails, and
 *   llvm-cov derives independence pairs per BINARY -- so the mismatch
 *   vector (a wrong private scalar, above) and the MEMORY_E vector have to
 *   be in the same one. The sweep is therefore here rather than in the
 *   fault white-box. It is a no-op unless the variant sets
 *   WOLFSSL_SP_SMALL_STACK (SP_ALLOC_VAR is WC_DO_NOTHING otherwise). */
#define WB_SPC_EDGE_CHECK_KEY(BITS, SZ)                                     \
    if (okKey) {                                                            \
        XMEMSET(bigbuf, 0xFF, (size_t)((SZ) + 1));                          \
        if (mp_read_unsigned_bin(&bigv, bigbuf, (word32)((SZ) + 1))         \
                == MP_OKAY) {                                               \
            (void)sp_ecc_check_key_##BITS(key.pubkey.x, &bigv, NULL, NULL); \
            (void)sp_ecc_check_key_##BITS(key.pubkey.x, key.pubkey.y,       \
                &bigv, NULL);                                               \
        }                                                                   \
        (void)sp_ecc_check_key_##BITS(&zero, &zero, NULL, NULL);            \
        for (fa = 1; fa <= 4; fa++) {                                       \
            mcdc_fa_arm(fa);                                                \
            (void)sp_ecc_check_key_##BITS(key.pubkey.x, key.pubkey.y,       \
                ecc_get_k(&key), NULL);                                     \
            mcdc_fa_disarm();                                               \
        }                                                                   \
    }
#else
#define WB_SPC_CHECK_KEY_BODY(BITS)     /* not compiled in this config */
#define WB_SPC_EDGE_CHECK_KEY(BITS, SZ) /* not compiled in this config */
#endif

#ifdef HAVE_COMP_KEY
#define WB_SPC_UNCOMPRESS_BODY(BITS)                                        \
    if (okKey) {                                                            \
        (void)sp_ecc_uncompress_##BITS(key.pubkey.x, 0, &yv);               \
        (void)sp_ecc_uncompress_##BITS(key.pubkey.x, 1, &yv);               \
    }
#else
#define WB_SPC_UNCOMPRESS_BODY(BITS) /* needs HAVE_COMP_KEY */
#endif

#if defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY)
#define WB_SPC_SIGNVERIFY_BODY(BITS)                                        \
    if (okKey) {                                                            \
        /* km supplied and zero, then km supplied and non-zero: the only    \
         * two vectors of the `km == NULL || mp_iszero(km)` second          \
         * operand, which every wc_* caller short-circuits with NULL. */    \
        mp_zero(&kmv);                                                      \
        (void)sp_ecc_sign_##BITS(wb_spc_digest, 32, &rng,                   \
            ecc_get_k(&key), &rmv, &smv, &kmv, NULL);                       \
        (void)mp_set(&kmv, 7);                                              \
        (void)sp_ecc_sign_##BITS(wb_spc_digest, 32, &rng,                   \
            ecc_get_k(&key), &rmv, &smv, &kmv, NULL);                       \
                                                                            \
        if (sp_ecc_sign_##BITS(wb_spc_digest, 32, &rng, ecc_get_k(&key),    \
                &rmv, &smv, NULL, NULL) == 0) {                             \
            /* Valid. */                                                    \
            (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, key.pubkey.x,     \
                key.pubkey.y, &one, &rmv, &smv, &res, NULL);                \
            /* Invalid, full-width r: r + order overflows, so the           \
             * recovery block's compare is left alone and skips it. */      \
            (void)sp_ecc_verify_##BITS(wb_spc_zdigest, 32, key.pubkey.x,    \
                key.pubkey.y, &one, &rmv, &smv, &res, NULL);                \
            /* Invalid, r == 1: r + order stays under the prime, so the     \
             * recovery block runs. */                                      \
            (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, key.pubkey.x,     \
                key.pubkey.y, &one, &one, &smv, &res, NULL);                \
            /* r == 0 => u2 == 0 => [0]Q is the point at infinity. */       \
            (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, key.pubkey.x,     \
                key.pubkey.y, &one, &zero, &smv, &res, NULL);               \
            /* e == 0 => u1 == 0 => [0]G is the point at infinity. */       \
            (void)sp_ecc_verify_##BITS(wb_spc_zdigest, 32, key.pubkey.x,    \
                key.pubkey.y, &one, &one, &smv, &res, NULL);                \
        }                                                                   \
    }
/* Three degenerate-operand vectors nothing else in the harness produces.
 *
 * 1. sign with a zero private scalar and an all-zero hash. s is
 *    (e + r*d) / k mod order, so e == 0 and d == 0 make s == 0 on EVERY
 *    attempt: `(err == MP_OKAY) && (!sp_<n>_iszero_<n>(s))` gets its
 *    second operand's false side, and because the attempt never succeeds
 *    the retry loop runs all SP_ECC_MAX_SIG_GEN times and leaves its
 *    `i > 0` operand false. r is non-zero and the loop count is fixed, so
 *    the number of iterations does not depend on the RNG.
 *
 * 2. verify with s == the curve order. sp_<n>_mod_inv_<w>() is then called
 *    with a == m: u and v start equal, the first outer iteration takes
 *    u -= v to zero, num_bits(0) is 0 and the do-while that follows leaves
 *    its `ut > 0` operand false. Skipped where AMOK is 0 (see the
 *    WB_SPC_MODINV_AM_* note at the top of this file).
 *
 * 3. verify with pZ == 0. The public point is then the Jacobian point at
 *    infinity, and every step of the ladder keeps z == 0, so
 *    `(err == MP_OKAY) && sp_<n>_iszero_<n>(p2->z)` gets its second
 *    operand's true side. (1, 1, 0) additionally satisfies y^2 == x^3 --
 *    the canonical infinity representative, a relation the doubling and
 *    addition formulas preserve -- so the final point addition lands on
 *    x == 0 && y == 0; (1, 2, 0) does not, and lands on the other side of
 *    that test. */
#define WB_SPC_EDGE_SIGNVERIFY(BITS, AMOK)                                  \
    if (okKey) {                                                            \
        mp_zero(&zero);                                                     \
        (void)sp_ecc_sign_##BITS(wb_spc_zdigest, 32, &rng, &zero, &rmv,     \
            &smv, NULL, NULL);                                              \
        if ((AMOK) &&                                                       \
                (sp_##BITS##_to_mp(p##BITS##_order, &ordv) == MP_OKAY)) {   \
            (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, key.pubkey.x,     \
                key.pubkey.y, &one, &one, &ordv, &res, NULL);               \
        }                                                                   \
        (void)mp_set(&pxv, 1);                                              \
        (void)mp_set(&pyv, 1);                                              \
        (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, &pxv, &pyv, &zero,    \
            &one, &one, &res, NULL);                                        \
        (void)mp_set(&pyv, 2);                                              \
        (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, &pxv, &pyv, &zero,    \
            &one, &one, &res, NULL);                                        \
        /* The leading `err == MP_OKAY` of the two infinity tests inside    \
         * sp_<n>_calc_vfy_point_<w>() only moves when one of that          \
         * function's own allocations fails, and the pair has to be in the  \
         * same binary as the true vector just above. No-op unless the      \
         * variant sets WOLFSSL_SP_SMALL_STACK. */                          \
        for (fa = 1; fa <= 8; fa++) {                                       \
            mcdc_fa_arm(fa);                                                \
            (void)sp_ecc_verify_##BITS(wb_spc_digest, 32, key.pubkey.x,     \
                key.pubkey.y, &one, &one, &one, &res, NULL);                \
            mcdc_fa_disarm();                                               \
        }                                                                   \
    }
#else
#define WB_SPC_SIGNVERIFY_BODY(BITS)       /* needs HAVE_ECC_SIGN/VERIFY */
#define WB_SPC_EDGE_SIGNVERIFY(BITS, AMOK) /* needs HAVE_ECC_SIGN/VERIFY */
#endif

#ifndef WOLFSSL_SP_NO_256
WB_SPC_DEFINE_CURVE(256, 32, ECC_SECP256R1, WB_SPC_MODINV_AM_256)
#endif
#ifdef WOLFSSL_SP_384
WB_SPC_DEFINE_CURVE(384, 48, ECC_SECP384R1, WB_SPC_MODINV_AM_384)
#endif
#ifdef WOLFSSL_SP_521
WB_SPC_DEFINE_CURVE(521, 66, ECC_SECP521R1, WB_SPC_MODINV_AM_521)
#endif

static void wb_spc_ecc_all(void)
{
#ifndef WOLFSSL_SP_NO_256
    wb_spc_ecc_256();
#endif
#ifdef WOLFSSL_SP_384
    wb_spc_ecc_384();
#endif
#ifdef WOLFSSL_SP_521
    wb_spc_ecc_521();
#endif
}

#else /* !(WOLFSSL_HAVE_SP_ECC && HAVE_ECC) */
static void wb_spc_ecc_all(void)
{
    WB_SPC_NOTE("SP ECC not compiled; crafted ECC skipped");
}
#endif

#ifndef WB_SPC_FAILED
#define WB_SPC_FAILED 0
#endif

/* ======================================================================= *
 * RSA / DH / ModExp: argument-range guards and the two data-dependent
 * shapes inside sp_DhExp_<n>.
 * ======================================================================= */

/* Scratch big enough for a 4096-bit modulus. */
#define WB_SPC_MAXBYTES 512

/* Build an odd number of exactly `bits` bits whose TOP word is not all
 * ones (bit `bits-2` cleared), so the sp_DhExp fast-path test
 * `m[top] == (sp_digit)-1` goes false while the bit-count check still
 * passes. */
static int wb_spc_make_modulus(mp_int* m, int bits)
{
    byte buf[WB_SPC_MAXBYTES];
    int  bytes = bits / 8;
    int  i;

    if ((bytes <= 0) || (bytes > (int)sizeof(buf))) {
        return -1;
    }
    for (i = 0; i < bytes; i++) {
        buf[i] = 0xFF;
    }
    buf[0] = 0xBF;            /* top bit set (keeps the bit count), next
                               * bit cleared (top word is not all ones) */
    buf[bytes - 1] = 0xFD;    /* odd */
    return mp_read_unsigned_bin(m, buf, (word32)bytes);
}

/* The same width but with the top word left all ones, which is the shape
 * every RFC 7919 FFDHE prime has and the last operand of the base-2
 * fast-path test in sp_DhExp_<n>. 2^bits - 3: odd, exactly `bits` bits,
 * and its top word (64-bit, 57-bit or 29-bit digits alike) is all ones. */
static int wb_spc_make_ffdhe_modulus(mp_int* m, int bits)
{
    byte buf[WB_SPC_MAXBYTES];
    int  bytes = bits / 8;
    int  i;

    if ((bytes <= 0) || (bytes > (int)sizeof(buf))) {
        return -1;
    }
    for (i = 0; i < bytes; i++) {
        buf[i] = 0xFF;
    }
    buf[bytes - 1] = 0xFD;    /* odd */
    return mp_read_unsigned_bin(m, buf, (word32)bytes);
}

#if defined(WOLFSSL_HAVE_SP_DH) && !defined(NO_DH)
/* sp_DhExp_<n> over a modulus built by wb_spc_make_modulus(): right bit
 * width, odd, but its top word is NOT all ones. Base 2 then drives the
 * fast-path test's last operand false, base 3 drives its middle operand
 * false, and base 0 makes the exponentiation result zero so the output's
 * leading-zero trim loop runs the full width instead of stopping at the
 * first byte. The all-operands-true vector of that test comes from the
 * ordinary named-FFDHE key agreement the drivers already run. */
#define WB_SPC_DHEXP(BITS)                                                 \
do {                                                                       \
    mp_int b2;                                                             \
    mp_int b3;                                                             \
    mp_int b0;                                                             \
    mp_int mv;                                                             \
    mp_int fv;                                                             \
    byte   out[WB_SPC_MAXBYTES];                                           \
    byte   ex[8];                                                          \
    byte   exl[32];                                                        \
    word32 outLen;                                                         \
                                                                           \
    XMEMSET(ex, 0, sizeof(ex));                                            \
    ex[sizeof(ex) - 1] = 0x0b;                                             \
    XMEMSET(exl, 0xA5, sizeof(exl));                                       \
    if (mp_init_multi(&b2, &b3, &b0, &mv, &fv, NULL) == MP_OKAY) {         \
        (void)mp_set(&b2, 2);                                              \
        (void)mp_set(&b3, 3);                                              \
        mp_zero(&b0);                                                      \
        if (wb_spc_make_modulus(&mv, (BITS)) == MP_OKAY) {                 \
            outLen = (word32)((BITS) / 8);                                 \
            (void)sp_DhExp_##BITS(&b2, ex, (word32)sizeof(ex), &mv,        \
                out, &outLen);                                             \
            outLen = (word32)((BITS) / 8);                                 \
            (void)sp_DhExp_##BITS(&b3, ex, (word32)sizeof(ex), &mv,        \
                out, &outLen);                                             \
            outLen = (word32)((BITS) / 8);                                 \
            (void)sp_DhExp_##BITS(&b0, ex, (word32)sizeof(ex), &mv,        \
                out, &outLen);                                             \
            /* A 256-bit exponent instead of a 64-bit one: the windowed    \
             * loop in sp_<n>_mod_exp_<w>() then still has words left      \
             * when the bit counter runs out, which is the only vector     \
             * of its `i >= 0` operand. With a 64-bit exponent the index   \
             * is already -1 before the loop starts. */                    \
            outLen = (word32)((BITS) / 8);                                 \
            (void)sp_DhExp_##BITS(&b3, exl, (word32)sizeof(exl), &mv,      \
                out, &outLen);                                             \
        }                                                                  \
        /* Base 2 over an all-ones-top-word modulus: the all-true vector   \
         * of the `base == 2 && top word is all ones` fast-path test, and  \
         * with it the only entry into sp_<n>_mod_exp_2_<w>() and the      \
         * cpuid dispatch inside it. The named FFDHE groups the other      \
         * drivers use only cover 2048 in this configuration. */           \
        if (wb_spc_make_ffdhe_modulus(&fv, (BITS)) == MP_OKAY) {           \
            outLen = (word32)((BITS) / 8);                                 \
            (void)sp_DhExp_##BITS(&b2, exl, (word32)sizeof(exl), &fv,      \
                out, &outLen);                                             \
        }                                                                  \
        mp_clear(&fv);                                                     \
        mp_clear(&mv);                                                     \
        mp_clear(&b0);                                                     \
        mp_clear(&b3);                                                     \
        mp_clear(&b2);                                                     \
    }                                                                      \
} while (0)
#endif /* WOLFSSL_HAVE_SP_DH && !NO_DH */

/* sp_ModExp_<n>: an odd modulus of exactly the right width is all its
 * argument checks want, and reaching past them is what puts its cpuid
 * dispatch on the measured path. */
#define WB_SPC_MODEXP(BITS)                                                \
do {                                                                       \
    mp_int b;                                                              \
    mp_int e;                                                              \
    mp_int m;                                                              \
    mp_int r;                                                              \
                                                                           \
    byte   elong[32];                                                      \
                                                                           \
    XMEMSET(elong, 0xA5, sizeof(elong));                                   \
    if (mp_init_multi(&b, &e, &m, &r, NULL, NULL) == MP_OKAY) {            \
        (void)mp_set(&b, 3);                                               \
        (void)mp_set(&e, 65537);                                           \
        if (wb_spc_make_modulus(&m, (BITS)) == MP_OKAY) {                  \
            (void)sp_ModExp_##BITS(&b, &e, &m, &r);                        \
            /* 65537 is 17 bits, so the windowed loop's word index is      \
             * already spent before the first test. A 256-bit exponent     \
             * leaves words in hand when the bit counter reaches zero,     \
             * which is that operand's other vector. */                    \
            if (mp_read_unsigned_bin(&e, elong, (word32)sizeof(elong))     \
                    == MP_OKAY) {                                          \
                (void)sp_ModExp_##BITS(&b, &e, &m, &r);                    \
            }                                                              \
        }                                                                  \
        mp_clear(&r);                                                      \
        mp_clear(&m);                                                      \
        mp_clear(&e);                                                      \
        mp_clear(&b);                                                      \
    }                                                                      \
} while (0)

#if defined(WOLFSSL_HAVE_SP_RSA) && !defined(NO_RSA)
/* sp_RsaPublic_<n> / sp_RsaPrivate_<n> argument-range guards. Each call
 * makes exactly one operand of the range chain true, with the earlier
 * ones false, which is what the chain's MC/DC pairs need. The output
 * buffer is deliberately large enough that the `*outLen` guard ahead of
 * the chain does not fire and hide it. */
#define WB_SPC_RSA_ARGS(BITS, WIDTH)                                       \
do {                                                                       \
    mp_int bigE;                                                           \
    mp_int smallE;                                                         \
    mp_int badM;                                                           \
    byte   in[8];                                                          \
    byte   ebuf[16];                                                       \
    byte   out[WB_SPC_MAXBYTES];                                           \
    word32 outLen;                                                         \
                                                                           \
    XMEMSET(in, 0x11, sizeof(in));                                         \
    XMEMSET(ebuf, 0xAA, sizeof(ebuf));                                     \
    if (mp_init_multi(&bigE, &smallE, &badM, NULL, NULL, NULL)             \
            == MP_OKAY) {                                                  \
        /* 128 bits, so the exponent-width operand goes true. */           \
        if (mp_read_unsigned_bin(&bigE, ebuf, (word32)sizeof(ebuf))        \
                == MP_OKAY) {                                              \
            outLen = (word32)(WIDTH);                                      \
            (void)sp_RsaPublic_##BITS(in, (word32)sizeof(in), &bigE,       \
                &bigE, out, &outLen);                                      \
        }                                                                  \
        (void)mp_set(&smallE, 65537);                                      \
        (void)mp_set(&badM, 3);                                            \
        /* inLen past the modulus width: middle operand true. */           \
        outLen = (word32)(WIDTH);                                          \
        (void)sp_RsaPublic_##BITS(in, (word32)(WIDTH) + 1, &smallE,        \
            &badM, out, &outLen);                                          \
        /* Everything in range but the modulus the wrong width. */         \
        outLen = (word32)(WIDTH);                                          \
        (void)sp_RsaPublic_##BITS(in, (word32)sizeof(in), &smallE,         \
            &badM, out, &outLen);                                          \
                                                                           \
        outLen = (word32)(WIDTH);                                          \
        (void)sp_RsaPrivate_##BITS(in, (word32)(WIDTH) + 1, &smallE,       \
            &smallE, &smallE, &smallE, &smallE, &smallE, &badM, out,       \
            &outLen);                                                      \
        outLen = (word32)(WIDTH);                                          \
        (void)sp_RsaPrivate_##BITS(in, (word32)sizeof(in), &smallE,        \
            &smallE, &smallE, &smallE, &smallE, &smallE, &badM, out,       \
            &outLen);                                                      \
                                                                           \
        mp_clear(&badM);                                                   \
        mp_clear(&smallE);                                                 \
        mp_clear(&bigE);                                                   \
    }                                                                      \
} while (0)
#endif /* WOLFSSL_HAVE_SP_RSA && !NO_RSA */

static void wb_spc_bigint_all(void)
{
#if defined(WOLFSSL_HAVE_SP_DH) && !defined(NO_DH)
    #ifndef WOLFSSL_SP_NO_2048
    WB_SPC_DHEXP(2048);
    #endif
    #ifndef WOLFSSL_SP_NO_3072
    WB_SPC_DHEXP(3072);
    #endif
    #ifdef WOLFSSL_SP_4096
    WB_SPC_DHEXP(4096);
    #endif
#endif

#if defined(WOLFSSL_HAVE_SP_DH) || \
    (defined(WOLFSSL_HAVE_SP_RSA) && !defined(WOLFSSL_RSA_PUBLIC_ONLY))
    #ifndef WOLFSSL_SP_NO_2048
    WB_SPC_MODEXP(1024);
    WB_SPC_MODEXP(2048);
    #endif
    #ifndef WOLFSSL_SP_NO_3072
    WB_SPC_MODEXP(1536);
    WB_SPC_MODEXP(3072);
    #endif
    #ifdef WOLFSSL_SP_4096
    WB_SPC_MODEXP(4096);
    #endif
#endif

#if defined(WOLFSSL_HAVE_SP_RSA) && !defined(NO_RSA)
    #ifndef WOLFSSL_SP_NO_2048
    WB_SPC_RSA_ARGS(2048, 256);
    #endif
    #ifndef WOLFSSL_SP_NO_3072
    WB_SPC_RSA_ARGS(3072, 384);
    #endif
    #ifdef WOLFSSL_SP_4096
    WB_SPC_RSA_ARGS(4096, 512);
    #endif
#endif
    WB_SPC_NOTE("crafted ModExp/DhExp/RSA argument guards exercised");
}

static void wb_spc_all(void)
{
    /* Referenced unconditionally: which of these the preprocessor leaves
     * with a live use depends on the variant, and an unused static is a
     * warning this suite's builds treat as noise to be avoided. */
    (void)wb_spc_digest;
    (void)wb_spc_zdigest;
    (void)wb_spc_make_modulus;
    (void)wb_spc_make_ffdhe_modulus;

    /* The check_key allocation sweep below needs the injector in place.
     * Idempotent: the x86-64 driver installs it before its first pass. */
    mcdc_fa_install();
#ifdef WB_SP_POINT_COPY
    /* The x86 driver also replays the suite with every vector save
     * refused. The fixtures below need successful point arithmetic. */
#ifdef WOLFSSL_SP_X86_64_ASM
    if (!wb_intr_ret)
        wb_spc_point_cases();
#else
    wb_spc_point_cases();
#endif
#endif
    wb_spc_ecc_all();
    mcdc_fa_disarm();
    wb_spc_bigint_all();
}

#endif /* TEST_SP_CRAFTED_COMMON_H */
