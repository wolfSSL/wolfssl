/* test_ssl_cert.h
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

#ifndef TESTS_API_SSL_CERT_H
#define TESTS_API_SSL_CERT_H

int test_intermediate_ca_cache_reuse(void);
int test_wolfSSL_cert_api_arg_guards(void);
int test_ssl_cert_decision_coverage(void);
int test_wolfSSL_CTX_use_PrivateKey_Id_after_key(void);
int test_wolfSSL_crl_ocsp_api_arg_guards(void);
int test_wolfSSL_ocsp_stapling_accessors(void);
int test_wolfSSL_crl_io_mock(void);
int test_wolfSSL_x509_accessor_guards(void);
int test_wolfSSL_dtls_api_on_dtls_object(void);
int test_wolfSSL_load_pathological_files(void);
int test_wolfSSL_load_from_fifo(void);
int test_wolfSSL_dtls_api_more_guards(void);
int test_wolfSSL_alloc_failure_sweep(void);
int test_wolfSSL_handshake_alloc_failure_sweep(void);

int test_wolfSSL_certificate_buffer_options(void);
int test_wolfSSL_certificate_chain_buffer_reload(void);
int test_wolfSSL_load_device_credentials(void);
int test_wolfSSL_get_verify_mode(void);
int test_wolfSSL_CTX_get_verify_mode(void);
int test_wolfSSL_get_verify_callback(void);
int test_wolfSSL_CTX_verifyDepth_ServerClient_1(void);
int test_wolfSSL_CTX_verifyDepth_ServerClient_2(void);
int test_wolfSSL_CTX_verifyDepth_ServerClient_3(void);
int test_wolfSSL_verifyDepth_SSL_ServerClient(void);
int test_wolfSSL_verifyDepth_SSL_callback(void);
int test_wolfSSL_CTX_get_extra_chain_certs(void);
int test_wolfSSL_get_peer_chain(void);
int test_wolfSSL_alt_chain_same_dn_root(void);
int test_wolfSSL_alt_chain_bad_sig(void);
int test_wolfSSL_alt_chain_unknown_key_root(void);
int test_wolfSSL_alt_chain_unknown_key_int(void);
int test_wolfSSL_X509_STORE_no_key_issuer(void);
int test_wolfSSL_get_chain_X509(void);
int test_wolfSSL_get_chain_cert_pem(void);
int test_wolfSSL_cmp_peer_cert_to_file(void);
int test_wolfSSL_peer_cert_copy_oom(void);
int test_wolfSSL_get_peer_certificate_ref(void);
int test_wolfSSL_peer_cert_on_demand(void);
int test_wolfSSL_peer_cert_kept_decode_err(void);
int test_wolfSSL_CTX_set0_chain_bad_cert(void);
int test_wolfSSL_CTX_set_client_cert_cb(void);
int test_wolfSSL_CTX_set_cert_cb(void);
int test_wolfSSL_cert_setup_cb_ret(void);
int test_wolfSSL_get_peer_cert_chain(void);
int test_wolfSSL_get_peer_cert_chain_server(void);
int test_wolfSSL_set_peer_cert_chain(void);
int test_wolfSSL_get0_verified_chain(void);
int test_wolfSSL_get0_verified_chain_path(void);
int test_wolfSSL_CA_list_add(void);
int test_wolfSSL_CA_list_get(void);
int test_wolfSSL_load_client_CA_file(void);
int test_wolfSSL_CA_names_sent(void);
int test_wolfSSL_X509_NAME_dup_encoding(void);
int test_wolfSSL_mutual_auth(void);
int test_wolfSSL_post_handshake_auth(void);
int test_wolfSSL_verify_cert_store(void);
int test_wolfSSL_CTX_set_cert_store_keeps_revocation(void);
int test_wolfSSL_CTX_set_cert_store_shared_keeps_policy(void);
int test_wolfSSL_CTX_set_cert_store_server_no_staple(void);
int test_wolfSSL_CTX_set_cert_store_revocation_fail(void);
int test_wolfSSL_CTX_set_cert_store_own_revocation(void);
int test_wolfSSL_verify_cert_store_follows_ctx(void);
int test_wolfSSL_CTX_cert_store_manager_link(void);
int test_wolfSSL_cert_cb_ctx(void);
int test_wolfSSL_get_certificate_api(void);
int test_wolfSSL_cert_unload(void);
int test_wolfSSL_verify_mode_options(void);
int test_wolfSSL_verify_client_once_ignored(void);
int test_wolfSSL_verify_mode_ctx_inherit(void);
int test_wolfSSL_verify_none_accepts_untrusted(void);
int test_wolfSSL_verify_fail_except_psk(void);
int test_wolfSSL_verify_no_client_cert(void);
int test_wolfSSL_verify_none_server_no_request(void);
int test_wolfSSL_verify_tls13_failnocert_only(void);
int test_wolfSSL_verify_empty_server_cert(void);
int test_wolfSSL_verify_post_handshake_defers(void);
int test_wolfSSL_chain_ca_ext_key_usage(void);
int test_wolfSSL_leaf_ext_key_usage_verify_result(void);
int test_wolfSSL_alt_chain_forged_ca(void);
int test_wolfSSL_small_cert_verify_sig_error(void);
int test_wolfSSL_small_cert_verify_side_signer(void);
int test_wolfSSL_session_chain_oversized_cert(void);
int test_wolfSSL_session_ticket_oversized_peer_cert(void);
int test_wolfSSL_session_chain_tls13_pha(void);
int test_wolfSSL_session_chain_resume_declined(void);
int test_wolfSSL_clear_peer_cert_key(void);
int test_wolfSSL_SESSION_get0_peer_full_chain(void);

#define TEST_SSL_CERT_DECLS                                                    \
        TEST_DECL_GROUP("ssl_cert", test_intermediate_ca_cache_reuse),        \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_certificate_buffer_options), \
        TEST_DECL_GROUP("ssl_cert",                                          \
            test_wolfSSL_certificate_chain_buffer_reload),                    \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_load_device_credentials),   \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_verify_mode),             \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CTX_get_verify_mode),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_verify_callback),         \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_verifyDepth_ServerClient_1),                      \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_verifyDepth_ServerClient_2),                      \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_verifyDepth_ServerClient_3),                      \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verifyDepth_SSL_ServerClient),                        \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verifyDepth_SSL_callback),                            \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CTX_get_extra_chain_certs),   \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_peer_chain),              \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_alt_chain_same_dn_root),      \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_alt_chain_bad_sig),           \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_alt_chain_unknown_key_root),  \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_alt_chain_unknown_key_int),   \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_X509_STORE_no_key_issuer),    \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_chain_X509),              \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_chain_cert_pem),          \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_cmp_peer_cert_to_file),       \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_peer_cert_copy_oom),          \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_peer_certificate_ref),    \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_peer_cert_on_demand),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_peer_cert_kept_decode_err),   \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CTX_set0_chain_bad_cert),     \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CTX_set_client_cert_cb),      \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CTX_set_cert_cb),             \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_cert_setup_cb_ret),           \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_peer_cert_chain),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_peer_cert_chain_server),  \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_set_peer_cert_chain),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get0_verified_chain),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get0_verified_chain_path),    \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CA_list_add),                 \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CA_list_get),                 \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_load_client_CA_file),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_CA_names_sent),               \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_X509_NAME_dup_encoding),      \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_mutual_auth),                 \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_post_handshake_auth),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_verify_cert_store),           \
    TEST_DECL_GROUP("ssl_cert",                                                \
            test_wolfSSL_CTX_set_cert_store_keeps_revocation),                 \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_set_cert_store_shared_keeps_policy),              \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_set_cert_store_server_no_staple),                 \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_set_cert_store_revocation_fail),                  \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_set_cert_store_own_revocation),                   \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_cert_store_follows_ctx),                       \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_cert_store_manager_link),                         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_cert_cb_ctx),                 \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_get_certificate_api),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_cert_unload),                 \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_verify_mode_options),         \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_client_once_ignored),                          \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_verify_mode_ctx_inherit),     \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_none_accepts_untrusted),                       \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_verify_fail_except_psk), \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_verify_no_client_cert), \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_none_server_no_request),                   \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_tls13_failnocert_only),                     \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_empty_server_cert),                         \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_verify_post_handshake_defers),                        \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_chain_ca_ext_key_usage),      \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_leaf_ext_key_usage_verify_result),                    \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_alt_chain_forged_ca),         \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_small_cert_verify_sig_error),                         \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_small_cert_verify_side_signer),                       \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_session_chain_oversized_cert),                        \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_session_ticket_oversized_peer_cert),                  \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_session_chain_tls13_pha),     \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_session_chain_resume_declined),                       \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_clear_peer_cert_key),         \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_SESSION_get0_peer_full_chain),                        \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_cert_api_arg_guards),         \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_crl_ocsp_api_arg_guards),     \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_ocsp_stapling_accessors),     \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_crl_io_mock),                 \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_x509_accessor_guards),        \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_dtls_api_on_dtls_object),     \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_load_pathological_files),     \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_load_from_fifo),              \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_dtls_api_more_guards),              \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_alloc_failure_sweep), \
        TEST_DECL_GROUP("ssl_cert", test_wolfSSL_handshake_alloc_failure_sweep), \
        TEST_DECL_GROUP("ssl_cert", test_ssl_cert_decision_coverage),          \
        TEST_DECL_GROUP("ssl_cert",                                            \
            test_wolfSSL_CTX_use_PrivateKey_Id_after_key)

#endif /* TESTS_API_SSL_CERT_H */
