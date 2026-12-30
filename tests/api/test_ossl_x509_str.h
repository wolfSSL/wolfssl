/* test_ossl_x509_str.h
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

#ifndef WOLFCRYPT_TEST_OSSL_X509_STR_H
#define WOLFCRYPT_TEST_OSSL_X509_STR_H

#include <tests/api/api_decl.h>

int test_wolfSSL_X509_STORE_CTX_set_time(void);
int test_wolfSSL_X509_STORE_check_time(void);
int test_wolfSSL_X509_verify_cert_crl_date_override(void);
int test_wolfSSL_X509_verify_cert_crl_date_callback(void);
int test_wolfSSL_X509_STORE_CTX_get0_store(void);
int test_wolfSSL_X509_STORE_CTX_get_ex_new_index(void);
int test_wolfSSL_X509_STORE_CTX_get0_untrusted(void);
int test_wolfSSL_X509_STORE_CTX_get0_untrusted_handshake(void);
int test_wolfSSL_peer_cert_unknown_ext_cb(void);
int test_wolfSSL_X509_STORE_CTX(void);
int test_wolfSSL_X509_STORE_CTX_ex(void);
int test_wolfSSL_X509_verify_cert_pathlen(void);
int test_wolfSSL_X509_verify_cert_pathlen_ok(void);
int test_wolfSSL_X509_verify_cert_pathlen_override(void);
int test_wolfSSL_X509_verify_cert_pathlen_override_ctx_cb(void);
int test_wolfSSL_X509_verify_cert_pathlen_anchor(void);
int test_wolfSSL_X509_STORE_CTX_verify_cb(void);
int test_wolfSSL_X509_STORE_CTX_verify_cb_check_id(void);
int test_X509_verify_cert_untrusted_inter(void);
int test_wolfSSL_X509_VERIFY_PARAM_set_depth(void);
int test_X509_verify_cert_no_der(void);
int test_X509_verify_cert_crl_time(void);
int test_X509_verify_cert_crl_loaded(void);
int test_X509_verify_cert_crl_cm_anchor(void);
int test_X509_verify_cert_internal_err(void);
int test_X509_verify_cert_ca_no_keycertsign(void);
int test_X509_verify_cert_selfsigned_anchor_no_keycertsign(void);
int test_X509_verify_cert_stale_temp_ca(void);
int test_X509_verify_cert_chains(void);
int test_X509_verify_cert_oom(void);
int test_X509_verify_cert_oom_ecc_key(void);
int test_X509_STORE_add_cert_oom(void);
int test_X509_check_issued_akid(void);
int test_X509_verify_cert_oom_akid(void);
int test_X509_verify_cert_tls_cached_ca(void);
int test_X509_STORE_add_cert_expired(void);
int test_X509_STORE_untrusted(void);
int test_X509_STORE_InvalidCa(void);
int test_X509_STORE_InvalidCa_CtxCallback(void);
int test_X509_STORE_InvalidCa_NoCallback(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_cleanup(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_replaces_store(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_self_sig(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_handshake(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_policy_error(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_revoked(void);
int test_wolfSSL_X509_STORE_CTX_trusted_stack_reinit(void);
int test_wolfSSL_X509_STORE_CTX_get_issuer(void);
int test_wolfSSL_X509_STORE_set_flags(void);
int test_wolfSSL_X509_STORE(void);
int test_wolfSSL_X509_STORE_load_locations(void);
int test_X509_STORE_get0_objects(void);
int test_X509_STORE_get0_objects_borrowed_crl(void);
int test_X509_OBJECT_retrieve_by_subject_crl(void);
int test_wolfSSL_X509_STORE_get1_certs(void);
int test_wolfSSL_X509_STORE_CTX_get_by_subject(void);
int test_wolfSSL_X509_STORE_set_get_crl(void);
int test_wolfSSL_X509_STORE_get_crl_ancestor(void);
int test_wolfSSL_X509_STORE_CTX_set0_crls(void);
int test_wolfSSL_X509_STORE_add_crl_oom(void);
int test_wolfSSL_X509_STORE_CTX_set0_crls_handshake(void);
int test_wolfSSL_CTX_set_cert_verify_callback_fingerprint(void);
int test_wolfSSL_CTX_set_cert_verify_callback_result(void);
int test_wolfSSL_CTX_set_cert_verify_callback_host(void);
int test_wolfSSL_CTX_set_cert_verify_callback_no_peer_cert(void);
int test_wolfSSL_verify_cb_trust_anchor(void);
int test_wolfSSL_X509_verify_cert_cb_calls(void);
int test_wolfSSL_X509_STORE_CTX_set_current_cert(void);
int test_wolfSSL_X509_STORE_CTX_set_current_cert_handshake(void);
int test_wolfSSL_X509_STORE_CTX_set_current_cert_cbs(void);
int test_wolfSSL_X509_CA_num(void);
int test_X509_STORE_No_SSL_CTX(void);
int test_wolfSSL_CTX_set_cert_store(void);
int test_wolfSSL_sys_ca_x509_held_intermediate(void);
int test_wolfSSL_sys_ca_x509_held_intermediate_oom(void);
int test_wolfSSL_X509_verify_cert_RsaPssKeyParams(void);
int test_X509_STORE_load_locations_oom(void);

#define TEST_OSSL_X509_STORE_DECLS                                             \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_CTX_set_time),  \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_check_time),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                            test_wolfSSL_X509_verify_cert_crl_date_override),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                            test_wolfSSL_X509_verify_cert_crl_date_callback),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                      test_wolfSSL_X509_STORE_CTX_get0_store), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                              test_wolfSSL_X509_STORE_CTX_get_ex_new_index),   \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                 test_wolfSSL_X509_STORE_CTX_get0_untrusted),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                       test_wolfSSL_X509_STORE_CTX_get0_untrusted_handshake),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                       test_wolfSSL_peer_cert_unknown_ext_cb), \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_CTX),           \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_CTX_ex),        \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                    test_wolfSSL_X509_verify_cert_pathlen),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                    test_wolfSSL_X509_verify_cert_pathlen_ok), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                              test_wolfSSL_X509_verify_cert_pathlen_override), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                       test_wolfSSL_X509_verify_cert_pathlen_override_ctx_cb), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                test_wolfSSL_X509_verify_cert_pathlen_anchor), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                   test_wolfSSL_X509_STORE_CTX_verify_cb),     \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                           test_wolfSSL_X509_STORE_CTX_verify_cb_check_id),    \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_untrusted_inter), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                    test_wolfSSL_X509_VERIFY_PARAM_set_depth), \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_no_der),          \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_crl_time),        \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_crl_loaded),      \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_crl_cm_anchor),   \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_internal_err),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                  test_X509_verify_cert_ca_no_keycertsign),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_X509_verify_cert_selfsigned_anchor_no_keycertsign),   \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_stale_temp_ca),   \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_chains),          \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_oom),             \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_oom_ecc_key),     \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_add_cert_oom),          \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_check_issued_akid),           \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_oom_akid),        \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_verify_cert_tls_cached_ca),   \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_add_cert_expired),      \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_untrusted),             \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_InvalidCa),             \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_InvalidCa_CtxCallback), \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_InvalidCa_NoCallback),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                           test_wolfSSL_X509_STORE_CTX_trusted_stack_cleanup), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_STORE_CTX_trusted_stack_replaces_store), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                         test_wolfSSL_X509_STORE_CTX_trusted_stack_self_sig), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                         test_wolfSSL_X509_STORE_CTX_trusted_stack_handshake), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                      test_wolfSSL_X509_STORE_CTX_trusted_stack_policy_error), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                           test_wolfSSL_X509_STORE_CTX_trusted_stack_revoked), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                            test_wolfSSL_X509_STORE_CTX_trusted_stack_reinit), \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                      test_wolfSSL_X509_STORE_CTX_get_issuer), \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_set_flags),     \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE),               \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                      test_wolfSSL_X509_STORE_load_locations), \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_get0_objects),          \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
        test_X509_STORE_get0_objects_borrowed_crl),                            \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
        test_X509_OBJECT_retrieve_by_subject_crl),                             \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_get1_certs),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                  test_wolfSSL_X509_STORE_CTX_get_by_subject), \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_STORE_set_get_crl),   \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_STORE_get_crl_ancestor),                 \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                      test_wolfSSL_X509_STORE_CTX_set0_crls),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                                      test_wolfSSL_X509_STORE_add_crl_oom),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                            test_wolfSSL_X509_STORE_CTX_set0_crls_handshake),  \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_CTX_set_cert_verify_callback_fingerprint),    \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_CTX_set_cert_verify_callback_result),         \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_CTX_set_cert_verify_callback_host),           \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_CTX_set_cert_verify_callback_no_peer_cert),   \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_verify_cb_trust_anchor),                      \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_verify_cert_cb_calls),                   \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_STORE_CTX_set_current_cert),             \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_STORE_CTX_set_current_cert_handshake),   \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_STORE_CTX_set_current_cert_cbs),         \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_X509_CA_num),              \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_No_SSL_CTX),             \
    TEST_DECL_GROUP("ossl_x509_store", test_wolfSSL_CTX_set_cert_store),       \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_sys_ca_x509_held_intermediate),               \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_sys_ca_x509_held_intermediate_oom),           \
    TEST_DECL_GROUP("ossl_x509_store",                                         \
                    test_wolfSSL_X509_verify_cert_RsaPssKeyParams),            \
    TEST_DECL_GROUP("ossl_x509_store", test_X509_STORE_load_locations_oom)

#endif /* WOLFCRYPT_TEST_OSSL_X509_STR_H */
