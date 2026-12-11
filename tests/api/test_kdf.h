/* test_kdf.h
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

#ifndef WOLFCRYPT_TEST_KDF_H
#define WOLFCRYPT_TEST_KDF_H

#include <tests/api/api_decl.h>

int test_wc_KdfDecisionCoverage(void);
int test_wc_KdfFeatureCoverage(void);
int test_wc_SshKdfReuse(void);
int test_wc_SshKdfStringK(void);
int test_wc_SshKdfMpintK(void);
int test_wc_Tls13_HybridSharedSecret(void);
int test_wc_CryptoCbDispatchDecisionCoverage(void);

#define TEST_KDF_DECLS                                       \
    TEST_DECL_GROUP("kdf", test_wc_KdfDecisionCoverage),      \
    TEST_DECL_GROUP("kdf", test_wc_KdfFeatureCoverage),     \
    TEST_DECL_GROUP("kdf", test_wc_SshKdfReuse), \
    TEST_DECL_GROUP("kdf", test_wc_SshKdfStringK), \
    TEST_DECL_GROUP("kdf", test_wc_SshKdfMpintK), \
    TEST_DECL_GROUP("kdf", test_wc_Tls13_HybridSharedSecret), \
    TEST_DECL_GROUP("kdf", test_wc_CryptoCbDispatchDecisionCoverage)

#endif /* WOLFCRYPT_TEST_KDF_H */
