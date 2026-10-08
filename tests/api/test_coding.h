/* test_coding.h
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

#ifndef WOLFCRYPT_TEST_CODING_H
#define WOLFCRYPT_TEST_CODING_H

#include <tests/api/api_decl.h>

int test_wc_Base64_DecodeDecisionCoverage(void);
int test_wc_Base64_DecodeWhitespaceCoverage(void);
int test_wc_Base64_DecodeGroupCut(void);
int test_wc_Base64_EncodeDecisionCoverage(void);
int test_wc_Base64_EncodeKnownAnswer(void);
int test_wc_Base16DecisionCoverage(void);
int test_wc_Utf8_DecodeChar(void);

#define TEST_CODING_DECLS                                                    \
    TEST_DECL_GROUP("coding", test_wc_Base64_DecodeDecisionCoverage),        \
    TEST_DECL_GROUP("coding", test_wc_Base64_DecodeWhitespaceCoverage),      \
    TEST_DECL_GROUP("coding", test_wc_Base64_DecodeGroupCut),               \
    TEST_DECL_GROUP("coding", test_wc_Base64_EncodeDecisionCoverage),        \
    TEST_DECL_GROUP("coding", test_wc_Base64_EncodeKnownAnswer),             \
    TEST_DECL_GROUP("coding", test_wc_Base16DecisionCoverage),               \
    TEST_DECL_GROUP("coding", test_wc_Utf8_DecodeChar)

#endif /* WOLFCRYPT_TEST_CODING_H */
