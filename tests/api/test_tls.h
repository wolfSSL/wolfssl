/* test_tls.h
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

#ifndef TESTS_API_TEST_TLS_H
#define TESTS_API_TEST_TLS_H

int test_utils_memio_move_message(void);
int test_tls12_retry_after_failed_send(void);
int test_tls12_unexpected_ccs(void);
int test_tls12_early_server_ccs(void);
int test_tls12_hello_verify_request_out_of_order(void);
int test_tls12_early_hello_request(void);
int test_tls13_unexpected_ccs(void);
int test_tls13_plaintext_record_version_ignored(void);
int test_tls_record_version_still_checked(void);
int test_tls_old_hello_cert_cb(void);
int test_tls_export_keying_material_large(void);
int test_tls_strict_extensions(void);
int test_tls_set_mode_partial_write(void);
int test_tls_cipher_list_exclusions(void);
int test_tls_client_version_major(void);
int test_tls_record_overflow_alert(void);
int test_tls_peer_name_mismatch_verify_cb(void);
int test_tls_peer_name_mismatch_verify_result(void);
int test_tls_check_domain_name_single_label(void);
int test_tls_set1_host_wildcard_flags(void);
int test_tls_get_peer_tmp_key(void);
int test_tls_get_negotiated_group(void);
int test_tls_alert_info_cb(void);
int test_tls_shutdown_in_init(void);
int test_tls_read_transport_errors(void);
int test_tls_unknown_record_type_alert(void);
int test_tls12_curve_intersection(void);
int test_tls12_dhe_rsa_pss_sigalg(void);
int test_tls12_dhe_renegotiate_larger_prime(void);
int test_tls12_dhe_reuse_prime_check(void);
int test_tls12_ske_sig_param_binding(void);
int test_tls12_bad_cv_sig_content(void);
int test_tls12_zero_length_peer_cert(void);
int test_tls12_malformed_peer_cert_alert(void);
int test_tls13_curve_intersection(void);
int test_tls_certreq_order(void);
int test_tls12_certreq_odd_sigalgs(void);
int test_tls12_short_sigalgs_ext(void);
int test_tls12_bad_cv_sig_alg(void);
int test_tls12_no_null_compression(void);
int test_tls12_ec_point_formats_no_uncompressed(void);
int test_tls12_ec_point_formats_no_uncompressed_non_ecc(void);
int test_tls_fallback_scsv(void);
int test_dhe_psk_max_premaster(void);
int test_dtls_fallback_scsv(void);
int test_dtls_fallback_scsv_no_downgrade(void);
int test_tls_fallback_scsv_no_downgrade(void);
int test_tls_fallback_scsv_no_downgrade_runtime_max(void);
int test_tls_max_proto_fixed(void);
int test_tls_no_acceptable_version_alert(void);
int test_tls_lesser_version_alerts(void);
int test_tls_version_mask_alert_record(void);
int test_tls_version_error_alert_mapping(void);
int test_tls12_etm_failed_resumption(void);
int test_tls12_resume_ticket_wrong_suite(void);
int test_tls12_clear_resets_options(void);
int test_tls_clear_resets_psk_flags(void);
int test_tls12_server_cert_no_cert_suite(void);
int test_tls12_client_flight_state(void);
int test_tls12_clear_keeps_borrowed_session(void);
int test_tls13_psk_clear_restores_verify_peer(void);
int test_tls12_ticket_declined_no_id_resumption(void);
int test_tls12_resume_ticket_mutual_auth(void);
int test_tls13_resume_psk_post_handshake_auth(void);
int test_tls13_resume_psk_client_auth(void);
int test_tls13_resume_ticket_fail_except_psk(void);
int test_tls13_resume_ticket_fail_except_psk_post_handshake(void);
int test_tls13_resume_psk_ticket_fail_except_psk_post_handshake(void);
int test_tls13_resume_psk_ticket_fail_except_psk_ok(void);
int test_tls13_resume_psk_client_auth_ok(void);
int test_tls12_ext_cache_client_auth_resume(void);
int test_tls12_resume_ticket_client_auth(void);
int test_tls12_resume_ticket_post_handshake_auth(void);
int test_tls12_client_auth_flags_enforced(void);
int test_tls12_resume_ticket_fail_except_psk(void);
int test_tls1x_empty_cert_reject_point(void);
int test_tls13_pha_unsolicited_blank_cert(void);
int test_tls13_unsolicited_cert_not_recorded(void);
int test_tls12_resume_ticket_client_auth_ok(void);
int test_tls12_reuse_clears_use_ticket(void);
int test_tls_clear_resets_state(void);
int test_tls_clear_keeps_fixed_version(void);
int test_tls12_scr_fresh_state(void);
int test_tls13_clear_full_handshake_session(void);
int test_tls12_clear_keeps_resumable_session(void);
int test_tls13_clear_external_psk_session(void);
int test_tls12_clear_pending_key(void);
int test_tls_clear_resets_per_connection_state(void);
int test_tls_alert_version_not_kept(void);
int test_tls12_ticket_resumed_reset(void);
int test_tls12_resume_version_mismatch(void);
int test_tls12_suite_version_mismatch(void);
int test_tls12_peer_cert_curve_not_advertised(void);
int test_tls12_ske_curve_not_advertised(void);
int test_tls_client_version_bad_major(void);
int test_tls12_hello_suite_list_honoured(void);
int test_tls_resume_hello_suites_match_version(void);
int test_tls12_hello_sigalgs_present(void);
int test_tls_hello_no_sigalgs_below_tls12(void);
int test_tls12_server_resume_same_version(void);
int test_tls_server_no_resume_across_versions(void);
int test_tls12_split_handshake_body(void);
int test_tls12_split_handshake_header(void);
int test_tls12_psk_handshake(void);
int test_ssl3_psk_client_key_exchange(void);
int test_ssl3_server_suite_version(void);
int test_ssl3_no_certificate_alert(void);
int test_ssl3_session_resumption(void);
int test_tls13_client_resumes_tls12_session(void);
int test_tls_verify_callback_soft_fail(void);
int test_tls_handshake_done_callback(void);
int test_tls13_hs_done_post_handshake_auth(void);
int test_tls12_cert_cb_deferred_implicit(void);
int test_tls12_client_cert_cb_deferred(void);
int test_tls_plaintext_record_length_bound(void);
int test_tls_record_between_handshake_fragments(void);
int test_tls_alert_flood_bounds(void);
int test_tls_set_max_proto_version_family(void);
int test_tls13_cert_cb_deferral_retry(void);
int test_tls13_cert_cb_deferral_refused(void);
int test_tls13_split_handshake_header(void);
int test_tls_strict_extensions_unsolicited(void);
int test_tls_set_clear_mode(void);
int test_tls13_downgrade_cert_cb_deferred(void);
int test_tls12_cert_cb_ready(void);
int test_tls12_cert_cb_want_x509_lookup(void);
int test_tls12_cert_cb_deferred_handshake(void);
int test_tls_version_negotiation_still_works(void);
int test_tls_client_hello_record_version(void);
int test_tls12_resume_ticket_decline_fallback(void);
int test_tls12_resume_suite_not_offered(void);
int test_tls_session_fixed_version(void);
int test_tls12_resume_ticket_declined(void);
int test_tls12_resume_suite_after_clear_options(void);
int test_tls12_ticket_dropped_on_bad_finished(void);
int test_tls12_ticket_cached_after_finished(void);
int test_tls12_empty_ticket_keeps_cached(void);
int test_tls12_session_cache_shared_row(void);
int test_tls12_server_hello_tls13_suite(void);
int test_tls12_client_hello_no_tls13_suites(void);
int test_tls_set_session_min_downgrade(void);
int test_tls12_session_id_resumption_sni_mismatch(void);
int test_tls12_session_id_sni_mismatch_peer_cert(void);
int test_tls12_declined_ticket_auth_not_reminted(void);
int test_tls13_session_resumption_sni_mismatch(void);
int test_tls_cb_ctx_cert_load(void);
int test_tls_ssl_ctx_certs_check(void);
int test_tls_ssl_keeps_ctx_certs(void);
int test_tls13_resumption_with_alpn(void);
int test_tls12_session_id_resumption_alpn_mismatch(void);
int test_tls12_old_hello_resumption_binding(void);
int test_tls13_session_resumption_alpn_mismatch(void);
int test_tls_set_curves_list_ecc_fallback(void);
int test_tls12_corrupted_finished(void);
int test_tls12_peerauth_failsafe(void);
int test_tls12_ecdhe_ecdsa_rsa_client_cert(void);
int test_tls12_ecdhe_rsa_ecdsa_client_cert(void);
int test_tls12_ed25519_dev_private_key(void);
int test_tls12_ed448_dev_private_key(void);
int test_wolfSSL_alert_type_string(void);
int test_wolfSSL_alert_desc_string(void);
int test_tls12_chain_verify_cb(void);
int test_tls12_chain_verify_cb_server(void);
int test_tls13_chain_verify_cb_defer(void);
int test_tls13_chain_verify_cb_server(void);
int test_tls13_chain_verify_cb_reject(void);
int test_tls13_chain_verify_cb_success_rejects(void);
int test_tls12_chain_verify_cb_bad_der(void);
int test_tls12_chain_verify_cb_bad_chain(void);
int test_tls13_chain_verify_cb_postauth(void);
int test_chain_verify_cb_min_key(void);
int test_chain_verify_cb_dtls(void);
int test_chain_verify_cb_stapling(void);
int test_record_size_matches_build_message(void);
int test_internal_SetSSL_CTX_DecisionCoverage(void);
int test_internal_CheckVersion_DecisionCoverage(void);
int test_internal_BuildMessage_DecisionCoverage(void);
int test_record_size_preserves_build_msg_state(void);
int test_record_size_cache_invalidated_on_renegotiation(void);
int test_wolfSSL_get_shared_ciphers(void);
int test_tls12_aesgcm_record_nonce_unique(void);
int test_tls_param_flags_crl_check(void);
int test_tls_hmac_inner_cid_decision_coverage(void);
int test_tls_unset_fd_no_stdin_io(void);
int test_tls_async_read_pending_write(void);
int test_tls_async_write_pending_read(void);
int test_tls_drain_before_close_no_wait(void);

#define TEST_TLS_DECLS                                                         \
        TEST_DECL_GROUP("tls", test_utils_memio_move_message),                 \
        TEST_DECL_GROUP("tls", test_tls12_retry_after_failed_send),            \
        TEST_DECL_GROUP("tls", test_tls12_unexpected_ccs),                     \
        TEST_DECL_GROUP("tls", test_tls12_early_server_ccs),                   \
        TEST_DECL_GROUP("tls", test_tls12_hello_verify_request_out_of_order),  \
        TEST_DECL_GROUP("tls", test_tls12_early_hello_request),                \
        TEST_DECL_GROUP("tls", test_tls13_unexpected_ccs),                     \
        TEST_DECL_GROUP("tls", test_tls13_plaintext_record_version_ignored),   \
        TEST_DECL_GROUP("tls", test_tls_record_version_still_checked),         \
        TEST_DECL_GROUP("tls", test_tls_old_hello_cert_cb),                 \
        TEST_DECL_GROUP("tls", test_tls_export_keying_material_large),      \
        TEST_DECL_GROUP("tls", test_tls_strict_extensions),                 \
        TEST_DECL_GROUP("tls", test_tls_set_mode_partial_write),            \
        TEST_DECL_GROUP("tls", test_tls_cipher_list_exclusions),            \
        TEST_DECL_GROUP("tls", test_tls_client_version_major),              \
        TEST_DECL_GROUP("tls", test_tls_record_overflow_alert),                \
        TEST_DECL_GROUP("tls", test_tls_peer_name_mismatch_verify_cb),         \
        TEST_DECL_GROUP("tls", test_tls_peer_name_mismatch_verify_result),     \
        TEST_DECL_GROUP("tls", test_tls_check_domain_name_single_label),       \
        TEST_DECL_GROUP("tls", test_tls_set1_host_wildcard_flags),             \
        TEST_DECL_GROUP("tls", test_tls_get_peer_tmp_key),                     \
        TEST_DECL_GROUP("tls", test_tls_get_negotiated_group),                 \
        TEST_DECL_GROUP("tls", test_tls_alert_info_cb),                        \
        TEST_DECL_GROUP("tls", test_tls_read_transport_errors),               \
        TEST_DECL_GROUP("tls", test_tls_shutdown_in_init),                     \
        TEST_DECL_GROUP("tls", test_tls_unknown_record_type_alert),            \
        TEST_DECL_GROUP("tls", test_tls12_curve_intersection),                 \
        TEST_DECL_GROUP("tls", test_tls12_dhe_rsa_pss_sigalg),                 \
        TEST_DECL_GROUP("tls", test_tls12_dhe_renegotiate_larger_prime),       \
        TEST_DECL_GROUP("tls", test_tls12_dhe_reuse_prime_check),              \
        TEST_DECL_GROUP("tls", test_tls12_ske_sig_param_binding),              \
        TEST_DECL_GROUP("tls", test_tls12_bad_cv_sig_content),                 \
        TEST_DECL_GROUP("tls", test_tls12_zero_length_peer_cert),              \
        TEST_DECL_GROUP("tls", test_tls12_malformed_peer_cert_alert),          \
        TEST_DECL_GROUP("tls", test_tls13_curve_intersection),                 \
        TEST_DECL_GROUP("tls", test_tls_certreq_order),                        \
        TEST_DECL_GROUP("tls", test_tls12_certreq_odd_sigalgs),                \
        TEST_DECL_GROUP("tls", test_tls12_short_sigalgs_ext),                  \
        TEST_DECL_GROUP("tls", test_tls12_bad_cv_sig_alg),                     \
        TEST_DECL_GROUP("tls", test_tls12_no_null_compression),                \
        TEST_DECL_GROUP("tls", test_tls12_ec_point_formats_no_uncompressed),   \
        TEST_DECL_GROUP("tls",                                                 \
            test_tls12_ec_point_formats_no_uncompressed_non_ecc),             \
        TEST_DECL_GROUP("tls", test_tls_fallback_scsv),                        \
        TEST_DECL_GROUP("tls", test_dtls_fallback_scsv),                       \
        TEST_DECL_GROUP("tls", test_dtls_fallback_scsv_no_downgrade),          \
        TEST_DECL_GROUP("tls", test_tls_fallback_scsv_no_downgrade),           \
        TEST_DECL_GROUP("tls", test_tls_fallback_scsv_no_downgrade_runtime_max),\
        TEST_DECL_GROUP("tls", test_tls_max_proto_fixed),                      \
        TEST_DECL_GROUP("tls", test_tls_no_acceptable_version_alert),          \
        TEST_DECL_GROUP("tls", test_tls_lesser_version_alerts),                \
        TEST_DECL_GROUP("tls", test_tls_version_mask_alert_record),            \
        TEST_DECL_GROUP("tls", test_tls_version_error_alert_mapping),          \
        TEST_DECL_GROUP("tls", test_tls12_etm_failed_resumption),              \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_wrong_suite),          \
        TEST_DECL_GROUP("tls", test_tls12_clear_resets_options),               \
        TEST_DECL_GROUP("tls", test_tls_clear_resets_psk_flags),               \
        TEST_DECL_GROUP("tls", test_tls12_server_cert_no_cert_suite),          \
        TEST_DECL_GROUP("tls", test_tls12_client_flight_state),                \
        TEST_DECL_GROUP("tls", test_tls12_clear_keeps_borrowed_session),       \
        TEST_DECL_GROUP("tls", test_tls13_psk_clear_restores_verify_peer),     \
        TEST_DECL_GROUP("tls", test_tls12_ticket_declined_no_id_resumption),   \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_mutual_auth),          \
        TEST_DECL_GROUP("tls", test_tls13_resume_psk_post_handshake_auth),     \
        TEST_DECL_GROUP("tls", test_tls13_resume_psk_client_auth),             \
        TEST_DECL_GROUP("tls", test_tls13_resume_ticket_fail_except_psk),      \
        TEST_DECL_GROUP("tls",                                                \
            test_tls13_resume_ticket_fail_except_psk_post_handshake),          \
        TEST_DECL_GROUP("tls",                                                \
            test_tls13_resume_psk_ticket_fail_except_psk_post_handshake),      \
        TEST_DECL_GROUP("tls",                                                \
            test_tls13_resume_psk_ticket_fail_except_psk_ok),                  \
        TEST_DECL_GROUP("tls", test_tls13_resume_psk_client_auth_ok),          \
        TEST_DECL_GROUP("tls", test_tls12_ext_cache_client_auth_resume),       \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_client_auth),          \
        TEST_DECL_GROUP("tls",                                                \
            test_tls12_resume_ticket_post_handshake_auth),                     \
        TEST_DECL_GROUP("tls", test_tls12_client_auth_flags_enforced),        \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_fail_except_psk),    \
        TEST_DECL_GROUP("tls", test_tls1x_empty_cert_reject_point),          \
        TEST_DECL_GROUP("tls", test_tls13_pha_unsolicited_blank_cert),       \
        TEST_DECL_GROUP("tls", test_tls13_unsolicited_cert_not_recorded),    \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_client_auth_ok),       \
        TEST_DECL_GROUP("tls", test_tls12_reuse_clears_use_ticket),            \
        TEST_DECL_GROUP("tls", test_tls_clear_resets_state),                   \
        TEST_DECL_GROUP("tls", test_tls_clear_keeps_fixed_version),          \
        TEST_DECL_GROUP("tls", test_tls12_scr_fresh_state),                    \
        TEST_DECL_GROUP("tls", test_tls13_clear_full_handshake_session),       \
        TEST_DECL_GROUP("tls", test_tls12_clear_keeps_resumable_session),      \
        TEST_DECL_GROUP("tls", test_tls13_clear_external_psk_session),         \
        TEST_DECL_GROUP("tls", test_tls12_clear_pending_key),                  \
        TEST_DECL_GROUP("tls", test_tls_clear_resets_per_connection_state),    \
        TEST_DECL_GROUP("tls", test_tls_alert_version_not_kept),              \
        TEST_DECL_GROUP("tls", test_tls12_ticket_resumed_reset),              \
        TEST_DECL_GROUP("tls", test_tls12_resume_version_mismatch),            \
        TEST_DECL_GROUP("tls", test_tls12_suite_version_mismatch),             \
        TEST_DECL_GROUP("tls", test_tls12_peer_cert_curve_not_advertised), \
        TEST_DECL_GROUP("tls", test_tls12_ske_curve_not_advertised),           \
        TEST_DECL_GROUP("tls", test_tls_client_version_bad_major),             \
        TEST_DECL_GROUP("tls", test_tls12_hello_suite_list_honoured),         \
        TEST_DECL_GROUP("tls",                                                 \
            test_tls_resume_hello_suites_match_version),                       \
        TEST_DECL_GROUP("tls", test_tls12_hello_sigalgs_present),             \
        TEST_DECL_GROUP("tls", test_tls_hello_no_sigalgs_below_tls12),        \
        TEST_DECL_GROUP("tls", test_tls12_server_resume_same_version),        \
        TEST_DECL_GROUP("tls",                                                 \
            test_tls_server_no_resume_across_versions),                        \
        TEST_DECL_GROUP("tls", test_tls12_split_handshake_body),              \
        TEST_DECL_GROUP("tls", test_tls12_split_handshake_header),            \
        TEST_DECL_GROUP("tls", test_tls12_psk_handshake),                     \
        TEST_DECL_GROUP("tls", test_ssl3_psk_client_key_exchange),            \
        TEST_DECL_GROUP("tls", test_ssl3_server_suite_version),                \
        TEST_DECL_GROUP("tls", test_ssl3_no_certificate_alert),              \
        TEST_DECL_GROUP("tls", test_ssl3_session_resumption),                \
        TEST_DECL_GROUP("tls", test_tls13_client_resumes_tls12_session),     \
        TEST_DECL_GROUP("tls", test_tls_verify_callback_soft_fail),          \
        TEST_DECL_GROUP("tls", test_tls_handshake_done_callback),             \
    TEST_DECL_GROUP("tls", test_tls13_hs_done_post_handshake_auth),           \
        TEST_DECL_GROUP("tls", test_tls12_cert_cb_deferred_implicit),        \
        TEST_DECL_GROUP("tls", test_tls12_client_cert_cb_deferred),          \
        TEST_DECL_GROUP("tls", test_tls_plaintext_record_length_bound), \
        TEST_DECL_GROUP("tls", test_tls_record_between_handshake_fragments), \
        TEST_DECL_GROUP("tls", test_tls_alert_flood_bounds),          \
        TEST_DECL_GROUP("tls", test_tls_set_max_proto_version_family), \
        TEST_DECL_GROUP("tls", test_tls13_cert_cb_deferral_retry),            \
        TEST_DECL_GROUP("tls", test_tls13_cert_cb_deferral_refused),          \
        TEST_DECL_GROUP("tls", test_tls13_split_handshake_header),          \
        TEST_DECL_GROUP("tls", test_tls_strict_extensions_unsolicited), \
        TEST_DECL_GROUP("tls", test_tls_set_clear_mode),          \
        TEST_DECL_GROUP("tls", test_tls13_downgrade_cert_cb_deferred), \
        TEST_DECL_GROUP("tls", test_tls12_cert_cb_ready),                     \
        TEST_DECL_GROUP("tls", test_tls12_cert_cb_want_x509_lookup),          \
        TEST_DECL_GROUP("tls",                                                 \
            test_tls12_cert_cb_deferred_handshake),                            \
        TEST_DECL_GROUP("tls",                                                 \
            test_tls_version_negotiation_still_works),                         \
        TEST_DECL_GROUP("tls",                                                 \
            test_tls_client_hello_record_version),                             \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_decline_fallback),     \
        TEST_DECL_GROUP("tls", test_tls12_resume_suite_not_offered),           \
        TEST_DECL_GROUP("tls", test_tls_session_fixed_version),                \
        TEST_DECL_GROUP("tls", test_tls12_resume_ticket_declined),             \
        TEST_DECL_GROUP("tls", test_tls12_resume_suite_after_clear_options),   \
        TEST_DECL_GROUP("tls", test_tls12_ticket_dropped_on_bad_finished),     \
        TEST_DECL_GROUP("tls", test_tls12_ticket_cached_after_finished),       \
        TEST_DECL_GROUP("tls", test_tls12_empty_ticket_keeps_cached),          \
        TEST_DECL_GROUP("tls", test_tls12_session_cache_shared_row),           \
        TEST_DECL_GROUP("tls", test_tls12_server_hello_tls13_suite),           \
        TEST_DECL_GROUP("tls", test_tls12_client_hello_no_tls13_suites),       \
        TEST_DECL_GROUP("tls", test_tls_set_session_min_downgrade),            \
        TEST_DECL_GROUP("tls", test_tls12_session_id_resumption_sni_mismatch), \
        TEST_DECL_GROUP("tls", test_tls12_session_id_sni_mismatch_peer_cert),  \
        TEST_DECL_GROUP("tls", test_tls12_declined_ticket_auth_not_reminted),  \
        TEST_DECL_GROUP("tls", test_tls13_session_resumption_sni_mismatch),    \
        TEST_DECL_GROUP("tls", test_tls_cb_ctx_cert_load),                     \
        TEST_DECL_GROUP("tls", test_tls_ssl_ctx_certs_check),                  \
        TEST_DECL_GROUP("tls", test_tls_ssl_keeps_ctx_certs),                  \
        TEST_DECL_GROUP("tls", test_tls13_resumption_with_alpn),              \
        TEST_DECL_GROUP("tls", test_tls12_session_id_resumption_alpn_mismatch),\
        TEST_DECL_GROUP("tls", test_tls12_old_hello_resumption_binding),       \
        TEST_DECL_GROUP("tls", test_tls13_session_resumption_alpn_mismatch),   \
        TEST_DECL_GROUP("tls", test_tls_set_curves_list_ecc_fallback),         \
        TEST_DECL_GROUP("tls", test_tls12_corrupted_finished),                 \
        TEST_DECL_GROUP("tls", test_tls12_peerauth_failsafe),                  \
        TEST_DECL_GROUP("tls", test_tls12_ecdhe_ecdsa_rsa_client_cert),        \
        TEST_DECL_GROUP("tls", test_tls12_ecdhe_rsa_ecdsa_client_cert),        \
        TEST_DECL_GROUP("tls", test_tls12_ed25519_dev_private_key),            \
        TEST_DECL_GROUP("tls", test_tls12_ed448_dev_private_key),              \
        TEST_DECL_GROUP("tls", test_wolfSSL_alert_type_string),                \
        TEST_DECL_GROUP("tls", test_wolfSSL_alert_desc_string),                \
        TEST_DECL_GROUP("tls", test_record_size_matches_build_message),        \
        TEST_DECL_GROUP("tls",                                                 \
            test_record_size_preserves_build_msg_state),                       \
        TEST_DECL_GROUP("tls",                                                 \
            test_record_size_cache_invalidated_on_renegotiation),              \
        TEST_DECL_GROUP("tls", test_wolfSSL_get_shared_ciphers),               \
        TEST_DECL_GROUP("tls", test_tls12_aesgcm_record_nonce_unique),         \
        TEST_DECL_GROUP("tls", test_tls_param_flags_crl_check),                \
        TEST_DECL_GROUP("tls", test_dhe_psk_max_premaster),                    \
        TEST_DECL_GROUP("tls", test_tls12_chain_verify_cb),                    \
        TEST_DECL_GROUP("tls", test_tls12_chain_verify_cb_server),             \
        TEST_DECL_GROUP("tls", test_tls13_chain_verify_cb_defer),              \
        TEST_DECL_GROUP("tls", test_tls13_chain_verify_cb_server),             \
        TEST_DECL_GROUP("tls", test_tls13_chain_verify_cb_reject),             \
        TEST_DECL_GROUP("tls", test_tls13_chain_verify_cb_success_rejects),    \
        TEST_DECL_GROUP("tls", test_tls12_chain_verify_cb_bad_der),            \
        TEST_DECL_GROUP("tls", test_tls12_chain_verify_cb_bad_chain),          \
        TEST_DECL_GROUP("tls", test_tls13_chain_verify_cb_postauth),           \
        TEST_DECL_GROUP("tls", test_chain_verify_cb_min_key),                  \
        TEST_DECL_GROUP("tls", test_chain_verify_cb_dtls),                     \
        TEST_DECL_GROUP("tls", test_chain_verify_cb_stapling),                 \
        TEST_DECL_GROUP("tls", test_internal_SetSSL_CTX_DecisionCoverage),     \
        TEST_DECL_GROUP("tls", test_internal_CheckVersion_DecisionCoverage), \
        TEST_DECL_GROUP("tls", test_internal_BuildMessage_DecisionCoverage), \
        TEST_DECL_GROUP("tls", test_tls_hmac_inner_cid_decision_coverage),     \
        TEST_DECL_GROUP("tls", test_tls_unset_fd_no_stdin_io),                 \
        TEST_DECL_GROUP("tls", test_tls_async_read_pending_write),             \
        TEST_DECL_GROUP("tls", test_tls_async_write_pending_read),             \
        TEST_DECL_GROUP("tls", test_tls_drain_before_close_no_wait)

#endif /* TESTS_API_TEST_TLS_H */
