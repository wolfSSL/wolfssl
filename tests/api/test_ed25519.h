/* test_ed25519.h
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

#ifndef WOLFCRYPT_TEST_ED25519_H
#define WOLFCRYPT_TEST_ED25519_H

#include <tests/api/api_decl.h>

int test_wc_ed25519_make_key(void);
int test_wc_ed25519_cracen_heap(void);
int test_wc_ed25519_init(void);
int test_wc_ed25519_init_id(void);
int test_wc_ed25519_sign_msg(void);
int test_wc_ed25519_sign_msg_pubonly_fails(void);
int test_wc_ed25519_import_public(void);
int test_wc_ed25519_import_uncompressed(void);
int test_wc_ed25519_import_private_key(void);
int test_wc_ed25519_export(void);
int test_wc_ed25519_size(void);
int test_wc_ed25519_exportKey(void);
int test_wc_Ed25519PublicKeyToDer(void);
int test_wc_Ed25519KeyToDer(void);
int test_wc_Ed25519PrivateKeyToDer(void);
int test_wc_Ed25519KeyToDer_oneasymkey_version(void);
int test_wc_Ed25519PrivateKeyDecode_ex(void);
int test_wc_ed25519_reject_small_order_keys(void);
int test_wc_ed25519_sign_verify_ctx_ph(void);
int test_wc_ed25519_verify_streaming(void);
int test_wc_ed25519_check_key_edgecases(void);
int test_wc_ed25519_import_variants(void);
int test_wc_ed25519_make_public_argchecks(void);
int test_wc_ed25519_make_public_dev_key(void);
int test_wc_ed25519_make_key_id_dev(void);
int test_wc_ed25519_separate_import_roundtrip(void);

#define TEST_ED25519_DECLS                                          \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_make_key),           \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_cracen_heap),        \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_init),               \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_init_id),            \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_sign_msg),           \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_sign_msg_pubonly_fails), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_import_public),      \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_import_uncompressed), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_import_private_key), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_export),             \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_size),               \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_exportKey),          \
    TEST_DECL_GROUP("ed25519", test_wc_Ed25519PublicKeyToDer),      \
    TEST_DECL_GROUP("ed25519", test_wc_Ed25519KeyToDer),            \
    TEST_DECL_GROUP("ed25519", test_wc_Ed25519PrivateKeyToDer),     \
    TEST_DECL_GROUP("ed25519", test_wc_Ed25519KeyToDer_oneasymkey_version), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_reject_small_order_keys), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_sign_verify_ctx_ph),  \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_verify_streaming),   \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_check_key_edgecases), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_import_variants),     \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_make_public_argchecks), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_make_public_dev_key), \
    TEST_DECL_GROUP("ed25519", test_wc_Ed25519PrivateKeyDecode_ex),  \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_make_key_id_dev), \
    TEST_DECL_GROUP("ed25519", test_wc_ed25519_separate_import_roundtrip)

#endif /* WOLFCRYPT_TEST_ED25519_H */
