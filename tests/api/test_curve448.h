/* test_curve448.h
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

#ifndef WOLFCRYPT_TEST_CURVE448_H
#define WOLFCRYPT_TEST_CURVE448_H

#include <tests/api/api_decl.h>

int test_wc_curve448_make_key(void);
int test_wc_curve448_shared_secret_ex(void);
int test_wc_curve448_shared_secret_zero_check(void);
int test_wc_curve448_shared_secret_noncanonical_kat(void);
int test_wc_curve448_shared_secret_limb_carry(void);
int test_wc_curve448_export_public_ex(void);
int test_wc_curve448_export_private_raw_ex(void);
int test_wc_curve448_export_key_raw(void);
int test_wc_curve448_import_private_raw_ex(void);
int test_wc_curve448_import_private(void);
int test_wc_curve448_init(void);
int test_wc_curve448_size(void);
int test_wc_Curve448PrivateKeyToDer(void);
int test_wc_Curve448PrivateKeyToDer_oneasymkey_version(void);
int test_wc_Curve448KeyDecode_rfc8410(void);
int test_wc_curve448_make_pub_argchecks(void);
int test_wc_curve448_check_public_le(void);
int test_wc_curve448_check_public_be(void);
int test_wc_curve448_shared_secret_keyset_checks(void);
int test_wc_curve448_import_public_ex_argchecks(void);
int test_wc_curve448_export_import_endian(void);
int test_wc_curve448_make_pub_generic(void);
int test_wc_curve448_cryptocb(void);

#define TEST_CURVE448_DECLS                                                 \
    TEST_DECL_GROUP("curve448", test_wc_curve448_make_key),                 \
    TEST_DECL_GROUP("curve448", test_wc_curve448_shared_secret_ex),         \
    TEST_DECL_GROUP("curve448", test_wc_curve448_shared_secret_zero_check), \
    TEST_DECL_GROUP("curve448", test_wc_curve448_shared_secret_noncanonical_kat), \
    TEST_DECL_GROUP("curve448", test_wc_curve448_shared_secret_limb_carry), \
    TEST_DECL_GROUP("curve448", test_wc_curve448_export_public_ex),         \
    TEST_DECL_GROUP("curve448", test_wc_curve448_export_private_raw_ex),    \
    TEST_DECL_GROUP("curve448", test_wc_curve448_export_key_raw),           \
    TEST_DECL_GROUP("curve448", test_wc_curve448_import_private_raw_ex),    \
    TEST_DECL_GROUP("curve448", test_wc_curve448_import_private),           \
    TEST_DECL_GROUP("curve448", test_wc_curve448_init),                     \
    TEST_DECL_GROUP("curve448", test_wc_curve448_size),                     \
    TEST_DECL_GROUP("curve448", test_wc_Curve448PrivateKeyToDer),           \
    TEST_DECL_GROUP("curve448", test_wc_Curve448PrivateKeyToDer_oneasymkey_version), \
    TEST_DECL_GROUP("curve448", test_wc_Curve448KeyDecode_rfc8410),         \
    TEST_DECL_GROUP("curve448", test_wc_curve448_make_pub_argchecks),       \
    TEST_DECL_GROUP("curve448", test_wc_curve448_check_public_le),          \
    TEST_DECL_GROUP("curve448", test_wc_curve448_check_public_be),          \
    TEST_DECL_GROUP("curve448", test_wc_curve448_shared_secret_keyset_checks), \
    TEST_DECL_GROUP("curve448", test_wc_curve448_import_public_ex_argchecks), \
    TEST_DECL_GROUP("curve448", test_wc_curve448_export_import_endian),     \
    TEST_DECL_GROUP("curve448", test_wc_curve448_make_pub_generic),         \
    TEST_DECL_GROUP("curve448", test_wc_curve448_cryptocb)

#endif /* WOLFCRYPT_TEST_CURVE448_H */
