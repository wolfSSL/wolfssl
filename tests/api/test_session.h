/* test_session.h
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

#ifndef WOLFCRYPT_TEST_SESSION_H
#define WOLFCRYPT_TEST_SESSION_H

#include <tests/api/api_decl.h>

int test_wolfSSL_CTX_add_session(void);
int test_session_decision_coverage(void);
int test_wolfSSL_SESSION_dup_ex_data_no_owner(void);
int test_wolfSSL_SESSION_dup_ex_data_cleanup(void);
int test_wolfSSL_SESSION_set_ex_data_with_cleanup(void);
int test_wolfSSL_session_cache_ex_data_release(void);
int test_wolfSSL_CTX_add_session_ext_tls13(void);
int test_wolfSSL_CTX_add_session_ext_dtls13(void);
int test_wolfSSL_CTX_add_session_ext_tls12(void);
int test_wolfSSL_CTX_add_session_ext_dtls12(void);
int test_wolfSSL_CTX_add_session_ext_tls11(void);
int test_wolfSSL_CTX_add_session_ext_dtls1(void);
int test_wolfSSL_CTX_sess_get_cb_default_copy(void);
int test_wolfSSL_SESSION(void);
int test_wolfSSL_SESSION_expire_downgrade(void);
int test_wolfSSL_CTX_sess_set_remove_cb(void);
int test_wolfSSL_session_cache_restore_fail(void);
int test_wolfSSL_ticket_keys(void);
int test_wolfSSL_ticket_keys_threaded(void);
int test_wolfSSL_ticket_enc_cb_threaded(void);
int test_wolfSSL_ticket_enc_cb_keygen_threaded(void);
int test_wolfSSL_SESSION_get_ex_new_index(void);
int test_wolfSSL_SESSION_dup_peer_fail(void);
int test_wolfSSL_GetSessionAtIndex(void);
int test_wolfSSL_session_cache_short_ticket_reuse(void);
int test_wolfSSL_session_cache_stale_id(void);
int test_wolfSSL_session_cache_ref_reset(void);
int test_wolfSSL_client_cache_id_prefix(void);
int test_wolfSSL_client_cache_id_overwrite(void);
int test_wolfSSL_client_cache_set1_id(void);
int test_wolfSSL_session_cache_restore(void);
int test_wolfSSL_session_cache_client_geometry(void);
int test_HashObject(void);
int test_wolfSSL_session_cache_row(void);
int test_wolfSSL_get_session_default_ref(void);
int test_wolfSSL_SetServerID_resume(void);
int test_wolfSSL_client_cache_is_setup(void);
int test_wolfSSL_client_cache_max_early_data(void);

#define TEST_SESSION_DECLS                                                     \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session),                  \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session_ext_tls13),        \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session_ext_dtls13),       \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session_ext_tls12),        \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session_ext_dtls12),       \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session_ext_tls11),        \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_add_session_ext_dtls1),        \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_sess_get_cb_default_copy),     \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION),                          \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION_expire_downgrade),         \
    TEST_DECL_GROUP("session", test_wolfSSL_CTX_sess_set_remove_cb),           \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_restore_fail),       \
    TEST_DECL_GROUP("session", test_wolfSSL_ticket_keys),                      \
    TEST_DECL_GROUP("session", test_wolfSSL_ticket_keys_threaded),             \
    TEST_DECL_GROUP("session", test_wolfSSL_ticket_enc_cb_threaded),           \
    TEST_DECL_GROUP("session", test_wolfSSL_ticket_enc_cb_keygen_threaded),    \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION_get_ex_new_index),         \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION_dup_peer_fail),            \
    TEST_DECL_GROUP("session", test_wolfSSL_GetSessionAtIndex),                \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_short_ticket_reuse), \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_stale_id),           \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_ref_reset),          \
    TEST_DECL_GROUP("session", test_wolfSSL_client_cache_id_prefix),           \
    TEST_DECL_GROUP("session", test_wolfSSL_client_cache_id_overwrite),        \
    TEST_DECL_GROUP("session", test_wolfSSL_client_cache_set1_id),             \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_restore),            \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_client_geometry),    \
    TEST_DECL_GROUP("session", test_HashObject),                               \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_row),                \
    TEST_DECL_GROUP("session", test_wolfSSL_get_session_default_ref),          \
    TEST_DECL_GROUP("session", test_wolfSSL_SetServerID_resume),               \
    TEST_DECL_GROUP("session", test_wolfSSL_client_cache_is_setup),            \
    TEST_DECL_GROUP("session", test_wolfSSL_client_cache_max_early_data),      \
    TEST_DECL_GROUP("session", test_session_decision_coverage),                \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION_dup_ex_data_no_owner),     \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION_dup_ex_data_cleanup),     \
    TEST_DECL_GROUP("session", test_wolfSSL_SESSION_set_ex_data_with_cleanup), \
    TEST_DECL_GROUP("session", test_wolfSSL_session_cache_ex_data_release)

#endif /* WOLFCRYPT_TEST_SESSION_H */
