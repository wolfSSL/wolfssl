/* test_wolfmath.h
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

#ifndef WOLFCRYPT_TEST_WOLFMATH_H
#define WOLFCRYPT_TEST_WOLFMATH_H

#include <tests/api/api_decl.h>

int test_mp_get_digit_count(void);
int test_mp_get_digit(void);
int test_mp_get_rand_digit(void);
int test_mp_cond_copy(void);
int test_mp_cond_swap_ct_sign(void);
int test_mp_exptmod_wipe(void);
int test_mp_div_mul_wipe(void);
int test_mp_addsubmod_ct_heap(void);
int test_mp_rand(void);
int test_mp_exptmod_even_2k(void);
int test_mp_clear_zeroize(void);
int test_mp_grow_zeroize(void);
int test_mp_exptmod_fp_size_boundary(void);
int test_wc_export_int(void);
int test_mp_invmod_large_odd_modulus(void);
int test_wc_SpIntSizeDecisionCoverage(void);
int test_wc_SpIntShiftDecisionCoverage(void);
int test_wc_SpIntDigitArithDecisionCoverage(void);
int test_wc_SpIntArithDecisionCoverage(void);
int test_wc_SpIntConvDecisionCoverage(void);
int test_wc_SpIntExptGcdDecisionCoverage(void);
int test_mp_exptmod_neg_base(void);
int test_mp_lshd_zero(void);
int test_mp_div_3_zero(void);
int test_mp_zero_result_low_digit(void);
int test_mp_div_neg_zero_sign(void);
int test_mp_exptmod_ex_stale_digits(void);
int test_mp_exptmod_ex_fixed_len(void);
int test_mp_exptmod_nct_even_wide_base(void);
int test_mp_exptmod_nct_zeroize(void);
int test_mp_montgomery_reduce_ct(void);

#define TEST_WOLFMATH_DECLS                             \
    TEST_DECL_GROUP("wolfmath", test_mp_get_digit_count),  \
    TEST_DECL_GROUP("wolfmath", test_mp_get_digit),        \
    TEST_DECL_GROUP("wolfmath", test_mp_get_rand_digit),   \
    TEST_DECL_GROUP("wolfmath", test_mp_cond_copy),     \
    TEST_DECL_GROUP("wolfmath", test_mp_cond_swap_ct_sign), \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_wipe),  \
    TEST_DECL_GROUP("wolfmath", test_mp_div_mul_wipe),  \
    TEST_DECL_GROUP("wolfmath", test_mp_addsubmod_ct_heap), \
    TEST_DECL_GROUP("wolfmath", test_mp_rand),          \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_even_2k), \
    TEST_DECL_GROUP("wolfmath", test_mp_clear_zeroize), \
    TEST_DECL_GROUP("wolfmath", test_mp_grow_zeroize),  \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_fp_size_boundary), \
    TEST_DECL_GROUP("wolfmath", test_wc_export_int),    \
    TEST_DECL_GROUP("wolfmath", test_mp_invmod_large_odd_modulus),       \
    TEST_DECL_GROUP("wolfmath", test_wc_SpIntSizeDecisionCoverage),      \
    TEST_DECL_GROUP("wolfmath", test_wc_SpIntShiftDecisionCoverage),     \
    TEST_DECL_GROUP("wolfmath", test_wc_SpIntDigitArithDecisionCoverage),\
    TEST_DECL_GROUP("wolfmath", test_wc_SpIntArithDecisionCoverage),     \
    TEST_DECL_GROUP("wolfmath", test_wc_SpIntConvDecisionCoverage),      \
    TEST_DECL_GROUP("wolfmath", test_wc_SpIntExptGcdDecisionCoverage),  \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_neg_base), \
    TEST_DECL_GROUP("wolfmath", test_mp_lshd_zero), \
    TEST_DECL_GROUP("wolfmath", test_mp_div_3_zero), \
    TEST_DECL_GROUP("wolfmath", test_mp_zero_result_low_digit), \
    TEST_DECL_GROUP("wolfmath", test_mp_div_neg_zero_sign), \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_ex_stale_digits), \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_ex_fixed_len), \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_nct_even_wide_base), \
    TEST_DECL_GROUP("wolfmath", test_mp_exptmod_nct_zeroize), \
    TEST_DECL_GROUP("wolfmath", test_mp_montgomery_reduce_ct)

#endif /* WOLFCRYPT_TEST_WOLFMATH_H */
