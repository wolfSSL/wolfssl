/* test_hqc.h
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

#ifndef WOLFCRYPT_TEST_HQC_H
#define WOLFCRYPT_TEST_HQC_H

#include <tests/api/api_decl.h>

int test_wc_hqc_sizes(void);
int test_wc_hqc_bad_args(void);
int test_wc_hqc_roundtrip(void);
int test_wc_hqc_encode_decode(void);
int test_wc_hqc_decap_implicit_reject(void);
int test_wc_hqc_bad_public_key(void);
int test_wc_hqc_new_delete(void);
int test_wc_hqc_not_initialized(void);

#define TEST_HQC_DECLS                                                      \
    TEST_DECL_GROUP("hqc", test_wc_hqc_sizes),                              \
    TEST_DECL_GROUP("hqc", test_wc_hqc_bad_args),                           \
    TEST_DECL_GROUP("hqc", test_wc_hqc_roundtrip),                          \
    TEST_DECL_GROUP("hqc", test_wc_hqc_encode_decode),                      \
    TEST_DECL_GROUP("hqc", test_wc_hqc_decap_implicit_reject),              \
    TEST_DECL_GROUP("hqc", test_wc_hqc_bad_public_key),                     \
    TEST_DECL_GROUP("hqc", test_wc_hqc_new_delete),                         \
    TEST_DECL_GROUP("hqc", test_wc_hqc_not_initialized)

#endif /* WOLFCRYPT_TEST_HQC_H */
