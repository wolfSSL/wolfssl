/* test_signature.h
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

#ifndef WOLFCRYPT_TEST_SIGNATURE_H
#define WOLFCRYPT_TEST_SIGNATURE_H

#include <tests/api/api_decl.h>

int test_wc_SignatureGetSize_ecc(void);
int test_wc_SignatureGetSize_rsa(void);
int test_wc_falcon_sign_verify(void);
int test_wc_SignatureDecisionCoverage(void);
int test_wc_SignatureFeatureCoverage(void);
int test_wc_SignatureHashStrength(void);
int test_wc_SignatureRsaNonBlock(void);
int test_wc_SignatureEccNonBlock(void);
int test_wc_SignatureGenerateHash_selfCheckWipe(void);

#define TEST_SIGNATURE_DECLS                                       \
    TEST_DECL_GROUP("signature", test_wc_SignatureGetSize_ecc),    \
    TEST_DECL_GROUP("signature", test_wc_SignatureGetSize_rsa),    \
    TEST_DECL_GROUP("signature", test_wc_falcon_sign_verify),      \
    TEST_DECL_GROUP("signature", test_wc_SignatureDecisionCoverage), \
    TEST_DECL_GROUP("signature", test_wc_SignatureFeatureCoverage), \
    TEST_DECL_GROUP("signature", test_wc_SignatureHashStrength), \
    TEST_DECL_GROUP("signature", test_wc_SignatureRsaNonBlock), \
    TEST_DECL_GROUP("signature", test_wc_SignatureEccNonBlock), \
    TEST_DECL_GROUP("signature", test_wc_SignatureGenerateHash_selfCheckWipe)

#endif /* WOLFCRYPT_TEST_SIGNATURE_H */
