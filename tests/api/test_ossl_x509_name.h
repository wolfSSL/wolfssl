/* test_ossl_x509_name.h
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

#ifndef WOLFCRYPT_TEST_OSSL_X509_NAME_H
#define WOLFCRYPT_TEST_OSSL_X509_NAME_H

#include <tests/api/api_decl.h>

int test_wolfSSL_X509_NAME_get_entry(void);
int test_wolfSSL_X509_NAME(void);
int test_wolfSSL_X509_NAME_hash(void);
int test_wolfSSL_X509_NAME_print_ex(void);
int test_wolfSSL_X509_NAME_ENTRY(void);
int test_wolfSSL_X509_NAME_ENTRY_get_object(void);
int test_wolfSSL_X509_NAME_ENTRY_shared_object(void);
int test_wolfSSL_X509_NAME_oneline_escape(void);
int test_wolfSSL_X509_NAME_oneline_embedded_nul(void);
int test_wolfSSL_X509_NAME_printable_attrs(void);
int test_i2d_X509_NAME_oom(void);
int test_wolfSSL_X509_NAME_title_description(void);
int test_wolfSSL_X509_NAME_bit_string(void);
int test_wolfSSL_X509_NAME_unknown_attr(void);
int test_wolfSSL_X509_NAME_attr_encoding(void);
int test_wolfSSL_X509_NAME_unknown_attr_oom(void);
int test_wolfSSL_X509_NAME_unknown_attr_limits(void);
int test_wolfSSL_X509_NAME_unknown_attr_issuer(void);
int test_wolfSSL_X509_NAME_unknown_attr_cert(void);

#define TEST_OSSL_X509_NAME_DECLS                                              \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_get_entry),       \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME),                 \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_hash),            \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_print_ex),        \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_ENTRY),           \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_ENTRY_get_object),                              \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_ENTRY_shared_object),                           \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_oneline_escape),  \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_oneline_embedded_nul),                          \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_printable_attrs), \
    TEST_DECL_GROUP("ossl_x509_name", test_i2d_X509_NAME_oom),                 \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_title_description),                             \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_bit_string),      \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_unknown_attr),    \
    TEST_DECL_GROUP("ossl_x509_name", test_wolfSSL_X509_NAME_attr_encoding),   \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_unknown_attr_oom),                              \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_unknown_attr_limits),                           \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_unknown_attr_issuer),                           \
    TEST_DECL_GROUP("ossl_x509_name",                                          \
        test_wolfSSL_X509_NAME_unknown_attr_cert)

#endif /* WOLFCRYPT_TEST_OSSL_X509_NAME_H */
