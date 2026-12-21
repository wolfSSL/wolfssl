/* test_sniffer.h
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

#ifndef WOLFCRYPT_TEST_SNIFFER_H
#define WOLFCRYPT_TEST_SNIFFER_H

#include <tests/api/api_decl.h>

int test_sniffer_server_hello_direction(void);
int test_sniffer_fragment_direction(void);
int test_sniffer_app_data_not_decrypted(void);
int test_sniffer_hello_retry_after_keys(void);
int test_sniffer_server_hello_after_finished(void);
int test_sniffer_cbc_record_length(void);

#define TEST_SNIFFER_DECLS                                                  \
    TEST_DECL_GROUP("sniffer", test_sniffer_server_hello_direction),        \
    TEST_DECL_GROUP("sniffer", test_sniffer_fragment_direction),            \
    TEST_DECL_GROUP("sniffer", test_sniffer_app_data_not_decrypted),        \
    TEST_DECL_GROUP("sniffer", test_sniffer_hello_retry_after_keys),        \
    TEST_DECL_GROUP("sniffer", test_sniffer_server_hello_after_finished),   \
    TEST_DECL_GROUP("sniffer", test_sniffer_cbc_record_length)

#endif /* WOLFCRYPT_TEST_SNIFFER_H */
