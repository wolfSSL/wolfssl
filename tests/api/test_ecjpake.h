/* test_ecjpake.h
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

#ifndef WOLFCRYPT_TEST_ECJPAKE_H
#define WOLFCRYPT_TEST_ECJPAKE_H

#include <tests/api/api_decl.h>

int test_wc_EcJpake_LongSecret(void);
int test_wc_EcJpake_SetRound1Keys(void);
int test_wc_EcJpake_BadArgs(void);
int test_wolfSSL_ecjpake_client_hello(void);
int test_wolfSSL_ecjpake_bad_round1(void);
int test_wolfSSL_ecjpake_server_hello(void);
int test_wolfSSL_ecjpake_server_hello_bad(void);
int test_wolfSSL_ecjpake_handshake(void);
int test_wolfSSL_ecjpake_wrong_password(void);
int test_wolfSSL_ecjpake_bad_round2(void);
int test_wolfSSL_ecjpake_lost_message(void);
int test_wolfSSL_ecjpake_verify_peer(void);
int test_wolfSSL_ecjpake_no_resumption(void);
int test_wolfSSL_ecjpake_negotiation(void);
int test_wolfSSL_ecjpake_parse(void);
int test_wolfSSL_ecjpake_reuse(void);
int test_wolfSSL_ecjpake_password(void);
int test_wolfSSL_ecjpake_msg_order(void);
int test_wolfSSL_ecjpake_no_creds(void);
int test_wolfSSL_ecjpake_tls(void);
int test_wolfSSL_ecjpake_password_oom(void);
int test_wolfSSL_ecjpake_set_password_oom(void);
int test_wolfSSL_ecjpake_want_write(void);
int test_wolfSSL_ecjpake_renegotiate(void);
int test_wolfSSL_ecjpake_ocsp_stapling(void);
int test_wolfSSL_ecjpake_version(void);

#define TEST_ECJPAKE_DECLS                                       \
    TEST_DECL_GROUP("ecjpake", test_wc_EcJpake_LongSecret),      \
    TEST_DECL_GROUP("ecjpake", test_wc_EcJpake_SetRound1Keys),   \
    TEST_DECL_GROUP("ecjpake", test_wc_EcJpake_BadArgs),         \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_client_hello), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_bad_round1), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_server_hello), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_server_hello_bad), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_handshake), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_wrong_password), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_bad_round2), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_lost_message), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_verify_peer), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_no_resumption), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_negotiation), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_parse),      \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_reuse),      \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_password),   \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_msg_order), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_no_creds), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_tls), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_password_oom), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_set_password_oom), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_want_write), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_renegotiate), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_ocsp_stapling), \
    TEST_DECL_GROUP("ecjpake", test_wolfSSL_ecjpake_version)

#endif /* WOLFCRYPT_TEST_ECJPAKE_H */
