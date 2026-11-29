/* test_mtc.h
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

#ifndef WOLFCRYPT_TEST_MTC_H
#define WOLFCRYPT_TEST_MTC_H

#include <tests/api/api_decl.h>

int test_wc_MtcSubtreeValidity(void);
int test_wc_MtcFindSubtrees(void);
int test_wc_MtcAccumulatedVectors(void);
int test_wc_MtcLargeInclusionProofs(void);
int test_wc_MtcTrustAnchorIds(void);
int test_wc_MtcCosignedSubtree(void);
int test_wc_MtcDecodeProof(void);
int test_wc_MtcCa_Config(void);
int test_wc_MtcCaIdFromCert(void);
int test_wc_MtcCa_VerifyCert(void);
int test_wolfSSL_CertManagerMtc(void);
int test_wolfSSL_CertManagerMtc_akid(void);
int test_wolfSSL_CertManagerMtc_dupCaId(void);
int test_wc_CheckCertSignature_mtc(void);
int test_wolfSSL_Mtc_certCache(void);
int test_wolfSSL_Mtc_tls13(void);

#define TEST_MTC_DECLS                                              \
    TEST_DECL_GROUP("mtc", test_wc_MtcSubtreeValidity),             \
    TEST_DECL_GROUP("mtc", test_wc_MtcFindSubtrees),                \
    TEST_DECL_GROUP("mtc", test_wc_MtcAccumulatedVectors),          \
    TEST_DECL_GROUP("mtc", test_wc_MtcLargeInclusionProofs),        \
    TEST_DECL_GROUP("mtc", test_wc_MtcTrustAnchorIds),              \
    TEST_DECL_GROUP("mtc", test_wc_MtcCosignedSubtree),             \
    TEST_DECL_GROUP("mtc", test_wc_MtcDecodeProof),                 \
    TEST_DECL_GROUP("mtc", test_wc_MtcCa_Config),                   \
    TEST_DECL_GROUP("mtc", test_wc_MtcCaIdFromCert),                \
    TEST_DECL_GROUP("mtc", test_wc_MtcCa_VerifyCert),               \
    TEST_DECL_GROUP("mtc", test_wolfSSL_CertManagerMtc),            \
    TEST_DECL_GROUP("mtc", test_wolfSSL_CertManagerMtc_akid),       \
    TEST_DECL_GROUP("mtc", test_wolfSSL_CertManagerMtc_dupCaId),    \
    TEST_DECL_GROUP("mtc", test_wc_CheckCertSignature_mtc),         \
    TEST_DECL_GROUP("mtc", test_wolfSSL_Mtc_certCache),             \
    TEST_DECL_GROUP("mtc", test_wolfSSL_Mtc_tls13)

#endif /* WOLFCRYPT_TEST_MTC_H */
