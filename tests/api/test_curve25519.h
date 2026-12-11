/* test_curve25519.h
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

#ifndef WOLFCRYPT_TEST_CURVE25519_H
#define WOLFCRYPT_TEST_CURVE25519_H

#include <tests/api/api_decl.h>

int test_wc_curve25519_init(void);
int test_wc_curve25519_new_static_heap(void);
int test_wc_curve25519_size(void);
int test_wc_curve25519_export_key_raw(void);
int test_wc_curve25519_export_key_raw_ex(void);
int test_wc_curve25519_make_key(void);
int test_wc_curve25519_shared_secret_ex(void);
int test_wc_curve25519_shared_secret_zero_check(void);
int test_wc_curve25519_shared_secret_ex_kat(void);
int test_wc_curve25519_shared_secret_noncanonical_kat(void);
int test_wc_curve25519_make_pub(void);
int test_wc_curve25519_make_pub_generic(void);
int test_wc_curve25519_export_public_ex(void);
int test_wc_curve25519_export_private_raw_ex(void);
int test_wc_curve25519_import_private_raw_ex(void);
int test_wc_curve25519_import_private(void);
int test_wc_curve25519_priv_clamp_check(void);
int test_wc_Curve25519KeyToDer_oneasymkey_version(void);
int test_wc_Curve25519KeyDecode_rfc8410(void);
int test_wc_curve25519_make_priv_argchecks(void);
int test_wc_curve25519_import_public_ex_argchecks(void);
int test_wc_curve25519_check_public_le(void);
int test_wc_curve25519_check_public_be(void);
int test_wc_curve25519_generic_argchecks(void);
int test_wc_curve25519_set_rng_argcheck(void);
int test_wc_curve25519_nonblock(void);
int test_wc_curve25519_cryptocb(void);

#define TEST_CURVE25519_DECLS                                                  \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_init),                    \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_new_static_heap),         \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_size),                    \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_export_key_raw),          \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_export_key_raw_ex),       \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_make_key),                \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_shared_secret_ex),        \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_shared_secret_zero_check),\
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_shared_secret_ex_kat),    \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_shared_secret_noncanonical_kat), \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_make_pub),                \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_make_pub_generic),        \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_export_public_ex),        \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_export_private_raw_ex),   \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_import_private_raw_ex),   \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_import_private),          \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_priv_clamp_check),        \
    TEST_DECL_GROUP("curve25519", test_wc_Curve25519KeyToDer_oneasymkey_version), \
    TEST_DECL_GROUP("curve25519", test_wc_Curve25519KeyDecode_rfc8410),        \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_make_priv_argchecks),     \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_import_public_ex_argchecks), \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_check_public_le),        \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_check_public_be),        \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_generic_argchecks),      \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_set_rng_argcheck),       \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_nonblock),               \
    TEST_DECL_GROUP("curve25519", test_wc_curve25519_cryptocb)

#endif /* WOLFCRYPT_TEST_CURVE25519_H */
