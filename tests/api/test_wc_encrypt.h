/* test_wc_encrypt.h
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

#ifndef WOLFCRYPT_TEST_WC_ENCRYPT_H
#define WOLFCRYPT_TEST_WC_ENCRYPT_H

#include <tests/api/api_decl.h>

int test_wc_Des3_CbcEncryptDecryptWithKey(void);
int test_wc_Des_CbcEncryptDecryptWithKey(void);
int test_wc_AesCbcEncryptDecryptWithKey(void);
int test_wc_BufferKeyEncryptDecryptDecisionCoverage(void);
int test_wc_BufferKeyEncryptDecryptUnknownCipher(void);
int test_wc_BufferKeyEncryptDecryptNoPwdBased(void);
int test_wc_DecryptPKCS8Key_Pbes2Prf(void);
int test_wc_EncryptPKCS8Key_ex_Prf(void);

#define TEST_WC_ENCRYPT_DECLS                                                   \
    TEST_DECL_GROUP("wc_encrypt", test_wc_Des3_CbcEncryptDecryptWithKey),       \
    TEST_DECL_GROUP("wc_encrypt", test_wc_Des_CbcEncryptDecryptWithKey),        \
    TEST_DECL_GROUP("wc_encrypt", test_wc_AesCbcEncryptDecryptWithKey),         \
    TEST_DECL_GROUP("wc_encrypt",                                               \
        test_wc_BufferKeyEncryptDecryptDecisionCoverage),                       \
    TEST_DECL_GROUP("wc_encrypt",                                               \
        test_wc_BufferKeyEncryptDecryptUnknownCipher),                          \
    TEST_DECL_GROUP("wc_encrypt",                                               \
        test_wc_BufferKeyEncryptDecryptNoPwdBased),                             \
    TEST_DECL_GROUP("wc_encrypt", test_wc_DecryptPKCS8Key_Pbes2Prf),            \
    TEST_DECL_GROUP("wc_encrypt", test_wc_EncryptPKCS8Key_ex_Prf)

#endif /* WOLFCRYPT_TEST_WC_ENCRYPT_H */
