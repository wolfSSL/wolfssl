/* test_tls13.h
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

#ifndef WOLFCRYPT_TEST_TLS13_H
#define WOLFCRYPT_TEST_TLS13_H

#include <tests/api/api_decl.h>

int test_tls13_apis(void);
int test_tls13_version_range(void);
int test_tls13_early_data_version_mask(void);
int test_dtls13_early_data_version_mask(void);
int test_tls13_record_callback_dispatch(void);
int test_tls13_cipher_suites(void);
int test_tls13_cipher_list_no_tls13_ctx(void);
int test_tls13_bad_psk_binder(void);
int test_tls13_rpk_handshake(void);
int test_tls13_rpk_handshake_no_negotiation(void);
int test_tls13_rpk_unnegotiated_not_overridable(void);
int test_tls13_pha(void);
int test_tls13_ctx_dh_rotation(void);
int test_tls13_accept_state_dh_copy(void);
int test_tls13_pha_resumption(void);
int test_tls13_pha_after_early_data(void);
int test_tls13_pha_resumption_bare_finished(void);
int test_tls13_pha_resumption_blank_cert(void);
int test_tls13_psk_cert_request_in_handshake(void);
int test_tls13_cert_with_extern_psk_not_offered(void);
int test_tls13_pha_resumption_second_round(void);
int test_tls13_rpk_untrusted(void);
int test_tls13_rpk_trust(void);
int test_tls13_rpk_unoffered_cert_type(void);
int test_tls13_rpk_multiple_certs(void);
int test_tls13_pq_groups(void);
int test_tls13_multi_pqc_key_share(void);
int test_tls13_mlkem1024x448_group(void);
int test_tls13_mlkem_bad_key_share(void);
int test_tls13_mlkem_kem_failure(void);
int test_tls13_early_data(void);
int test_tls13_early_data_group_write_retry(void);
int test_tls13_same_ch(void);
int test_tls13_hrr_different_cs(void);
int test_tls13_ch2_different_cs(void);
int test_tls13_hrr_server_suite(void);
int test_tls13_sg_missing(void);
int test_tls13_ks_missing(void);
int test_tls13_duplicate_extension(void);
int test_tls13_duplicate_ech_extension(void);
int test_tls13_ech_hrr_coalesced_server_hello(void);
int test_tls13_ech_fragmented_server_hello(void);
int test_tls13_ech_second_client_hello(void);
int test_tls13_quic_hrr_transport_params(void);
int test_tls13_quic_early_data_secrets(void);
int test_tls13_hrr_reject_early_data(void);
int test_tls13_ech_hrr_tls11_server_hello(void);
int test_key_share_mismatch(void);
int test_key_share_mismatch_psk_dhe(void);
int test_tls13_middlebox_compat_empty_session_id(void);
int test_tls13_middlebox_compat_session_id(void);
int test_tls13_middlebox_compat_session_id_echo(void);
int test_tls13_expired_session_id(void);
int test_tls13_expired_tls12_session_id(void);
int test_tls13_clear_expired_session_id(void);
int test_tls13_middlebox_compat_server_ccs(void);
int test_tls13_repeated_ccs(void);
int test_tls13_middlebox_compat_server_reuse(void);
int test_tls13_middlebox_compat_hrr_ccs(void);
int test_tls13_hrr_ch2_record_version(void);
int test_tls13_middlebox_compat_server_ccs_retry(void);
int test_tls13_middlebox_compat_hrr_ccs_retry(void);
int test_tls13_middlebox_compat_client_ccs_retry(void);
int test_tls13_middlebox_compat_client_ccs_retry_early_data(void);
int test_tls13_early_data_write_retry(void);
int test_tls13_plaintext_alert(void);
int test_tls13_warning_alert_is_fatal(void);
int test_tls13_unknown_ext_rejected(void);
int test_tls13_hrr_recognized_ext_downgrade(void);
int test_tls13_cert_req_sigalgs(void);
int test_tls13_sha1_cert_chain(void);
int test_tls13_sha1_unknown_key_root(void);
int test_tls13_derive_keys_no_key(void);
int test_tls13_resumption_psk_long_nonce(void);
int test_tls13_pqc_hybrid_truncated_keyshare(void);
int test_tls13_pqc_hybrid_malformed_ecdh(void);
int test_tls13_empty_record_limit(void);
int test_tls13_send_cover_traffic(void);
int test_tls13_send_cover_traffic_refused(void);
int test_tls13_send_cover_traffic_keeps_error(void);
int test_tls13_send_cover_traffic_mfl(void);
int test_tls13_send_cover_traffic_send_cap(void);
int test_tls13_send_cover_traffic_write_dup(void);
int test_tls13_send_cover_traffic_null_cipher(void);
int test_tls13_send_cover_traffic_empty_limit(void);
int test_tls13_send_cover_traffic_write_dup_errors(void);
int test_tls13_send_cover_traffic_write_resume(void);
int test_tls13_send_cover_traffic_write_shutdown(void);
int test_tls13_send_cover_traffic_rekey(void);
int test_tls13_send_cover_traffic_deferred_key_update(void);
int test_tls13_send_cover_traffic_pha(void);
int test_tls13_send_cover_traffic_pha_async(void);
int test_tls13_send_cover_traffic_aead_async(void);
int test_tls13_send_cover_traffic_after_transport_close(void);
int test_tls13_short_session_ticket(void);
int test_tls13_zero_length_session_ticket(void);
int test_tls13_new_session_ticket_max_lifetime(void);
int test_tls13_new_session_ticket_zero_lifetime(void);
int test_tls13_fragmented_session_ticket(void);
int test_tls13_early_data_0rtt_replay(void);
int test_tls13_0rtt_default_off(void);
int test_tls13_0rtt_stateless_replay(void);
int test_tls13_remove_session_return(void);
int test_tls13_0rtt_ext_cache_eviction(void);
int test_tls13_0rtt_ext_cache_replay(void);
int test_tls13_0rtt_remove_cb_replay(void);
int test_tls13_0rtt_ticket_ex_data_owner(void);
int test_tls13_0rtt_ticket_ex_data_overlap(void);
int test_tls13_early_data_bad_record_mac(void);
int test_tls13_0rtt_fresh_start(void);
int test_tls13_0rtt_fresh_start_check_args(void);
int test_tls13_corrupted_finished(void);
int test_tls13_certificate_verify_bad_sigalgo(void);
int test_tls13_peerauth_failsafe(void);
int test_tls13_hrr_bad_cookie(void);
int test_tls13_ctx_cookie_secret(void);
int test_tls13_hrr_cookie_handshake(void);
int test_tls13_hrr_cookie_only_handshake(void);
int test_tls13_client_cookie_echo(void);
int test_tls13_client_cookie_too_big(void);
int test_tls13_server_cookie_parse(void);
int test_tls13_zero_inner_content_type(void);
int test_tls13_post_handshake_auth_no_ext(void);
int test_tls13_post_handshake_auth_late_allow(void);
int test_tls13_pha_want_write(void);
int test_tls13_pha_group_messages(void);
int test_tls13_downgrade_sentinel(void);
int test_tls13_downgrade_sentinel_resumption(void);
int test_tls13_serverhello_legacy_version(void);
int test_tls13_serverhello_bad_cipher_suites(void);
int test_tls13_psk_no_cert_bad_binder(void);
int test_tls13_psk_age_no_identity_oracle(void);
int test_tls13_cert_with_extern_psk_apis(void);
int test_tls13_cert_with_extern_psk_handshake(void);
int test_tls13_cert_with_extern_psk_client_requires_cert(void);
int test_tls13_cert_with_extern_psk_requires_key_share(void);
int test_tls13_cert_with_extern_psk_rejects_resumption(void);
int test_tls13_cert_with_extern_psk_sh_missing_key_share(void);
int test_tls13_cert_with_extern_psk_sh_confirms_resumption(void);
int test_tls13_fail_if_no_psk_api(void);
int test_tls13_fail_if_no_psk_handshake(void);
int test_tls13_fail_if_no_psk_rejects_no_psk(void);
int test_tls13_fail_if_no_psk_client_no_psk_configured(void);
int test_tls13_fail_if_no_psk_client_rejects(void);
int test_tls13_fail_if_no_psk_requires_dhe(void);
int test_tls13_fail_if_no_psk_client_requires_dhe(void);
int test_tls13_fail_if_no_psk_resumption_exempt_from_dhe(void);
int test_tls13_fail_if_no_psk_server_rejects_offered_psk(void);
int test_tls13_fail_if_no_psk_no_cert_server(void);
int test_tls13_fail_if_no_psk_dtls13_handshake(void);
int test_tls13_fail_if_no_psk_dtls13_rejects_no_psk(void);
int test_tls13_ticket_peer_cert_reverify(void);
int test_tls13_ticket_peer_cert_resume(void);
int test_tls13_ticket_enc_too_long(void);
int test_tls13_ticket_set_alloc_fail(void);
int test_tls13_legacy_session_id_peer_chain(void);
int test_tls13_clear_preserves_psk_dhe(void);
int test_tls13_cipher_fuzz_aes128_gcm_sha256(void);
int test_tls13_cipher_fuzz_aes256_gcm_sha384(void);
int test_tls13_cipher_fuzz_chacha20_poly1305_sha256(void);
int test_tls13_cipher_fuzz_aes128_ccm_sha256(void);
int test_tls13_cipher_fuzz_aes128_ccm_8_sha256(void);
int test_tls13_AEAD_limit_macros(void);
int test_tls13_AEAD_limit_KU_aes128_gcm_sha256(void);
int test_tls13_AEAD_limit_KU_aes256_gcm_sha384(void);
int test_tls13_AEAD_limit_KU_aes128_ccm_sha256(void);
int test_tls13_AEAD_limit_KU_aes128_ccm_8_sha256(void);
int test_tls13_seq_wrap_KU_chacha20_poly1305_sha256(void);
int test_tls13_seq_wrap_KU_aes128_gcm_sha256(void);
int test_tls13_seq_wrap_KU_sha256_sha256(void);
int test_tls13_seq_wrap_hard_stop(void);
int test_tls13_KeyUpdate_sender_limit(void);
int test_tls13_KeyUpdate_limit_ignores_update_requested(void);
int test_tls13_KeyUpdate_blocked_write(void);
int test_tls13_KeyUpdate_deferred_want_write(void);
int test_tls13_KeyUpdate_deferred_want_write_resume(void);
int test_tls13_early_data_group_want_write(void);
int test_tls13_KeyUpdate_limit_writedup(void);
int test_tls13_extension_trailing_data_alert(void);
int test_tls13_early_data_AEAD_limit(void);
int test_tls13_early_data_AEAD_limit_partial(void);
int test_tls13_early_data_AEAD_limit_exact(void);
int test_tls13_user_canceled_fatal_level(void);
int test_tls13_user_canceled_encrypted(void);
int test_tls12_fatal_alert_closes_and_evicts(void);
int test_tls13_no_app_data_after_fatal_alert(void);
int test_tls13_warning_error_alert_is_fatal(void);
int test_tls13_cert_failure_sets_fatal_alert(void);
int test_tls13_write_after_transport_close(void);
int test_tls13_no_write_after_close_notify(void);
int test_tls13_shutdown_after_refused_write(void);
int test_tls13_no_handshake_after_user_canceled(void);
int test_tls13_no_key_update_after_close_notify(void);
int test_tls13_no_key_update_response_after_close_notify(void);
int test_tls13_no_pha_response_after_close_notify(void);
int test_tls13_write_dup_no_response_after_close_notify(void);
int test_tls13_write_dup_send_session_ticket(void);
int test_tls12_no_renegotiation_after_close_notify(void);
int test_tls13_refused_write_after_peek(void);
int test_tls_sni_callback_alerts(void);
int test_tls13_pqc_hybrid_async_server(void);
int test_tls13_pqc_hybrid_async_server_hrr(void);
int test_tls13_pq_nonblock_async(void);
int test_tls13_mlkem_encap_server(void);
int test_tls13_nonblock_workspace_wiped(void);
int test_tls13_pha_status_request(void);
int test_tls13_x25519_keyshare_masks_reserved_bit(void);
int test_tls13_is_init_finished_want_write(void);
int test_tls13_cryptocb_async(void);
int test_tls13_async_record_size(void);
int test_tls13_ed25519_dev_private_key(void);
int test_tls13_ed448_dev_private_key(void);
int test_tls13_ticket_psk_modes(void);
int test_tls13_psk_mode_mismatch_falls_back(void);
int test_tls13_ticket_psk_modes_uses_policy(void);
int test_tls13_ecdsa_scheme_curve_binding(void);
int test_tls13_mldsa_scheme_level_binding(void);
int test_tls13_falcon_scheme_level_binding(void);
int test_tls13_mldsa_sigalgs_compiled_levels(void);
int test_tls13_pq_sigalgs_not_offered_in_tls12(void);
int test_tls13_mldsa_tls12_client_cert_rejected(void);
int test_tls13_certificate_chain_fragment_retry(void);
int test_tls13_new_session_ticket_max_fragment(void);
int test_tls13_cert_chain_max_fragment(void);
int test_tls13_psk_cb_no_cipher_name(void);
int test_tls13_mldsa_peer_min_key_size(void);
int test_tls13_falcon_peer_min_key_size(void);
int test_tls13_mldsa_peer_verify_pending(void);
int test_tls13_key_share_pend(void);
int test_tls13_ffdhe_keygen_pend(void);
int test_tls13_send_session_ticket_psk_modes(void);
int test_tls13_new_session_ticket_ext_framing(void);
int test_tls13_new_session_ticket_keeps_ems(void);
int test_tls13_ticket_nonce_per_connection(void);
int test_tls13_ticket_nonce_server_reuse(void);
int test_tls13_stateful_ticket_cache_mode(void);
int test_tls13_ignore_legacy_record_version(void);
int test_tls13_hs_secret_zeroized_psk_ke(void);
int test_tls13_hs_secret_zeroized_sha384(void);
int test_tls13_early_secret_zeroized(void);
int test_tls13_psk_key_zeroized(void);
int test_tls13_export_server_ticket_after_import(void);
int test_tls13_export_client_ticket_after_import(void);
int test_tls13_record_size_limit_export(void);
int test_tls12_record_size_limit_export_v6(void);
int test_tls13_record_size_limit_export_v7(void);
int test_tls13_export_server_key_update(void);
int test_tls13_export_client_key_update(void);
int test_tls13_export_keeps_fatal_alert(void);
int test_tls13_export_keeps_transport_close(void);
int test_tls12_export_v6_closed_refuses_write(void);
int test_tls13_chain_verify_cb_rpk(void);
int test_tls13_cks_hrr_reparse(void);
int test_tls13_cks_alt_key_reuse(void);
int test_tls13_cks_alt_key_ctx_check(void);
int test_tls13_cks_unsolicited(void);
int test_tls13_cks_native_fallback(void);
int test_tls13_cks_clear_restores_list(void);
int test_tls13_cks_server_no_peer_cks(void);
int test_tls13_cks_ctx_switch(void);
int test_tls13_cks_client_auth_alt(void);
int test_tls13_cks_sni_switch(void);
int test_tls13_cks_chain_too_long(void);
int test_tls13_update_keys_want_write(void);
int test_tls13_AEAD_limit_KeyUpdate_want_write(void);
int test_tls13_exporter_suite_decision_coverage(void);
int test_tls13_sigalgs_cert_offered(void);
int test_tls13_sigalgs_cert_pha(void);
int test_tls12_sct_clear_keeps_own_list(void);
int test_tls13_sct_sni_ctx_switch(void);
int test_tls13_sct_set_in_sni_cb(void);
int test_tls13_sct_setter_validation(void);
int test_tls13_sct_response_framing(void);
int test_tls13_sct_unsolicited_at_server(void);
int test_tls13_sct_clear_releases_peer_list(void);
int test_tls13_sct_oversize_list(void);
int test_tls13_sct_in_cert_request(void);
int test_tls12_signed_cert_timestamp(void);
int test_tls13_sct_certificate_msg(void);
int test_tls13_sct_cert_chain(void);
int test_tls13_sct_client_cert(void);
int test_dtls12_sct_mtu(void);
int test_tls12_sct_psk(void);
int test_tls13_new_ext_placement(void);
int test_tls13_sct_sni_ctx_switch_request(void);
int test_tls13_sct_pha_request_reset(void);
int test_tls13_sct_with_ocsp_staple(void);
int test_tls13_sct_set_fail_keeps_list(void);
int test_tls12_sct_ext_placement(void);
int test_tls13_record_size_limit_ctx(void);
int test_tls13_record_size_limit_early_data(void);
int test_tls13_record_size_limit_early_data_rejected(void);
int test_tls13_record_size_limit_early_data_hs(void);
int test_tls12_record_size_limit_overflow(void);
int test_tls12_record_size_limit_plaintext(void);
int test_tls13_cert_req_ctx_record_size_limit(void);
int test_tls13_record_size_limit_overflow(void);
int test_tls13_record_size_limit_overflow_handshake(void);
int test_tls13_record_size_limit_both_exts(void);
int test_tls13_record_size_limit_vs_mfl(void);
int test_tls13_record_size_limit_fragment(void);
int test_tls13_record_size_limit_nst_pha(void);
int test_tls13_max_fragment_hs_msg(void);
int test_tls13_record_size_limit_hrr_order(void);
int test_tls13_record_size_limit(void);

#define TEST_TLS13_DECLS                                        \
    TEST_DECL_GROUP("tls13", test_tls13_apis),                  \
    TEST_DECL_GROUP("tls13", test_tls13_version_range),         \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_version_mask), \
    TEST_DECL_GROUP("tls13", test_dtls13_early_data_version_mask), \
    TEST_DECL_GROUP("tls13", test_tls13_record_callback_dispatch), \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_suites),         \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_list_no_tls13_ctx), \
    TEST_DECL_GROUP("tls13", test_tls13_bad_psk_binder),        \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_handshake),         \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_handshake_no_negotiation), \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_unnegotiated_not_overridable), \
    TEST_DECL_GROUP("tls13", test_tls13_pha),                   \
    TEST_DECL_GROUP("tls13", test_tls13_ctx_dh_rotation),       \
    TEST_DECL_GROUP("tls13", test_tls13_accept_state_dh_copy),  \
    TEST_DECL_GROUP("tls13", test_tls13_pha_resumption),        \
    TEST_DECL_GROUP("tls13", test_tls13_pha_after_early_data),  \
    TEST_DECL_GROUP("tls13", test_tls13_pha_resumption_bare_finished), \
    TEST_DECL_GROUP("tls13", test_tls13_pha_resumption_blank_cert), \
    TEST_DECL_GROUP("tls13", test_tls13_psk_cert_request_in_handshake), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_not_offered), \
    TEST_DECL_GROUP("tls13", test_tls13_pha_resumption_second_round), \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_untrusted),         \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_trust),             \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_unoffered_cert_type), \
    TEST_DECL_GROUP("tls13", test_tls13_rpk_multiple_certs), \
    TEST_DECL_GROUP("tls13", test_tls13_pq_groups),             \
    TEST_DECL_GROUP("tls13", test_tls13_multi_pqc_key_share),   \
    TEST_DECL_GROUP("tls13", test_tls13_mlkem1024x448_group),   \
    TEST_DECL_GROUP("tls13", test_tls13_mlkem_bad_key_share),   \
    TEST_DECL_GROUP("tls13", test_tls13_mlkem_kem_failure),     \
    TEST_DECL_GROUP("tls13", test_tls13_early_data),            \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_group_write_retry), \
    TEST_DECL_GROUP("tls13", test_tls13_same_ch),               \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_different_cs),      \
    TEST_DECL_GROUP("tls13", test_tls13_ch2_different_cs),      \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_server_suite),       \
    TEST_DECL_GROUP("tls13", test_tls13_sg_missing),            \
    TEST_DECL_GROUP("tls13", test_tls13_ks_missing),            \
    TEST_DECL_GROUP("tls13", test_tls13_duplicate_extension),   \
    TEST_DECL_GROUP("tls13", test_tls13_duplicate_ech_extension), \
    TEST_DECL_GROUP("tls13", test_tls13_ech_hrr_coalesced_server_hello), \
    TEST_DECL_GROUP("tls13", test_tls13_ech_fragmented_server_hello), \
    TEST_DECL_GROUP("tls13", test_tls13_ech_second_client_hello), \
    TEST_DECL_GROUP("tls13", test_tls13_quic_hrr_transport_params), \
    TEST_DECL_GROUP("tls13", test_tls13_quic_early_data_secrets), \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_reject_early_data), \
    TEST_DECL_GROUP("tls13", test_tls13_ech_hrr_tls11_server_hello), \
    TEST_DECL_GROUP("tls13", test_key_share_mismatch),          \
    TEST_DECL_GROUP("tls13", test_key_share_mismatch_psk_dhe),  \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_empty_session_id), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_session_id), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_session_id_echo), \
    TEST_DECL_GROUP("tls13", test_tls13_expired_session_id), \
    TEST_DECL_GROUP("tls13", test_tls13_expired_tls12_session_id), \
    TEST_DECL_GROUP("tls13", test_tls13_clear_expired_session_id), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_server_ccs), \
    TEST_DECL_GROUP("tls13", test_tls13_repeated_ccs), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_server_reuse), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_hrr_ccs), \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_ch2_record_version), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_server_ccs_retry), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_hrr_ccs_retry), \
    TEST_DECL_GROUP("tls13", test_tls13_middlebox_compat_client_ccs_retry), \
    TEST_DECL_GROUP("tls13",                                    \
        test_tls13_middlebox_compat_client_ccs_retry_early_data), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_write_retry), \
    TEST_DECL_GROUP("tls13", test_tls13_plaintext_alert),       \
    TEST_DECL_GROUP("tls13", test_tls13_warning_alert_is_fatal), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_req_sigalgs),       \
    TEST_DECL_GROUP("tls13", test_tls13_sha1_cert_chain),        \
    TEST_DECL_GROUP("tls13", test_tls13_sha1_unknown_key_root),  \
    TEST_DECL_GROUP("tls13", test_tls13_derive_keys_no_key),    \
    TEST_DECL_GROUP("tls13", test_tls13_resumption_psk_long_nonce), \
    TEST_DECL_GROUP("tls13", test_tls13_pqc_hybrid_truncated_keyshare), \
    TEST_DECL_GROUP("tls13", test_tls13_pqc_hybrid_malformed_ecdh), \
    TEST_DECL_GROUP("tls13", test_tls13_empty_record_limit),    \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic),    \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_refused), \
    TEST_DECL_GROUP("tls13",                                            \
        test_tls13_send_cover_traffic_keeps_error),                     \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_mfl), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_send_cap), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_write_dup), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_null_cipher), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_empty_limit), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_write_dup_errors), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_write_resume), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_write_shutdown), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_rekey), \
    TEST_DECL_GROUP("tls13",                                            \
        test_tls13_send_cover_traffic_deferred_key_update),             \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_pha), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_pha_async), \
    TEST_DECL_GROUP("tls13", test_tls13_send_cover_traffic_aead_async), \
    TEST_DECL_GROUP("tls13",                                            \
        test_tls13_send_cover_traffic_after_transport_close),           \
    TEST_DECL_GROUP("tls13", test_tls13_short_session_ticket),  \
    TEST_DECL_GROUP("tls13", test_tls13_zero_length_session_ticket),  \
    TEST_DECL_GROUP("tls13", test_tls13_new_session_ticket_max_lifetime), \
    TEST_DECL_GROUP("tls13", test_tls13_new_session_ticket_zero_lifetime), \
    TEST_DECL_GROUP("tls13", test_tls13_fragmented_session_ticket), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_0rtt_replay), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_default_off),      \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_stateless_replay), \
    TEST_DECL_GROUP("tls13", test_tls13_remove_session_return), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_ext_cache_eviction), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_ext_cache_replay), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_remove_cb_replay), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_ticket_ex_data_owner), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_ticket_ex_data_overlap), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_bad_record_mac), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_fresh_start), \
    TEST_DECL_GROUP("tls13", test_tls13_0rtt_fresh_start_check_args), \
    TEST_DECL_GROUP("tls13", test_tls13_unknown_ext_rejected),  \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_recognized_ext_downgrade), \
    TEST_DECL_GROUP("tls13", test_tls13_corrupted_finished),     \
    TEST_DECL_GROUP("tls13", test_tls13_certificate_verify_bad_sigalgo), \
    TEST_DECL_GROUP("tls13", test_tls13_peerauth_failsafe),    \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_bad_cookie), \
    TEST_DECL_GROUP("tls13", test_tls13_ctx_cookie_secret), \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_cookie_handshake), \
    TEST_DECL_GROUP("tls13", test_tls13_hrr_cookie_only_handshake), \
    TEST_DECL_GROUP("tls13", test_tls13_client_cookie_echo), \
    TEST_DECL_GROUP("tls13", test_tls13_client_cookie_too_big), \
    TEST_DECL_GROUP("tls13", test_tls13_server_cookie_parse), \
    TEST_DECL_GROUP("tls13", test_tls13_zero_inner_content_type), \
    TEST_DECL_GROUP("tls13", test_tls13_post_handshake_auth_no_ext), \
    TEST_DECL_GROUP("tls13", test_tls13_post_handshake_auth_late_allow), \
    TEST_DECL_GROUP("tls13", test_tls13_pha_want_write), \
    TEST_DECL_GROUP("tls13", test_tls13_pha_group_messages), \
    TEST_DECL_GROUP("tls13", test_tls13_downgrade_sentinel), \
    TEST_DECL_GROUP("tls13", test_tls13_downgrade_sentinel_resumption), \
    TEST_DECL_GROUP("tls13", test_tls13_serverhello_legacy_version), \
    TEST_DECL_GROUP("tls13", test_tls13_serverhello_bad_cipher_suites), \
    TEST_DECL_GROUP("tls13", test_tls13_psk_no_cert_bad_binder), \
    TEST_DECL_GROUP("tls13", test_tls13_psk_age_no_identity_oracle), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_apis), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_handshake), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_client_requires_cert), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_requires_key_share), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_rejects_resumption), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_sh_missing_key_share), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_with_extern_psk_sh_confirms_resumption), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_api), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_handshake), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_rejects_no_psk), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_client_no_psk_configured), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_client_rejects), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_requires_dhe), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_client_requires_dhe), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_resumption_exempt_from_dhe), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_server_rejects_offered_psk), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_no_cert_server), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_dtls13_handshake), \
    TEST_DECL_GROUP("tls13", test_tls13_fail_if_no_psk_dtls13_rejects_no_psk), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_peer_cert_reverify), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_peer_cert_resume), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_enc_too_long), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_set_alloc_fail), \
    TEST_DECL_GROUP("tls13", test_tls13_legacy_session_id_peer_chain), \
    TEST_DECL_GROUP("tls13", test_tls13_clear_preserves_psk_dhe), \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_fuzz_aes128_gcm_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_fuzz_aes256_gcm_sha384), \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_fuzz_chacha20_poly1305_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_fuzz_aes128_ccm_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_cipher_fuzz_aes128_ccm_8_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_AEAD_limit_macros), \
    TEST_DECL_GROUP("tls13", test_tls13_AEAD_limit_KU_aes128_gcm_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_AEAD_limit_KU_aes256_gcm_sha384), \
    TEST_DECL_GROUP("tls13", test_tls13_AEAD_limit_KU_aes128_ccm_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_AEAD_limit_KU_aes128_ccm_8_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_seq_wrap_KU_chacha20_poly1305_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_seq_wrap_KU_aes128_gcm_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_seq_wrap_KU_sha256_sha256), \
    TEST_DECL_GROUP("tls13", test_tls13_seq_wrap_hard_stop), \
    TEST_DECL_GROUP("tls13", test_tls13_KeyUpdate_sender_limit), \
    TEST_DECL_GROUP("tls13", test_tls13_KeyUpdate_limit_ignores_update_requested), \
    TEST_DECL_GROUP("tls13", test_tls13_KeyUpdate_blocked_write), \
    TEST_DECL_GROUP("tls13", test_tls13_KeyUpdate_deferred_want_write), \
    TEST_DECL_GROUP("tls13", test_tls13_KeyUpdate_deferred_want_write_resume), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_group_want_write), \
    TEST_DECL_GROUP("tls13", test_tls13_KeyUpdate_limit_writedup), \
    TEST_DECL_GROUP("tls13", test_tls13_extension_trailing_data_alert), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_AEAD_limit), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_AEAD_limit_partial), \
    TEST_DECL_GROUP("tls13", test_tls13_early_data_AEAD_limit_exact), \
    TEST_DECL_GROUP("tls13", test_tls13_user_canceled_fatal_level), \
    TEST_DECL_GROUP("tls13", test_tls13_user_canceled_encrypted), \
    TEST_DECL_GROUP("tls13", test_tls12_fatal_alert_closes_and_evicts), \
    TEST_DECL_GROUP("tls13", test_tls13_no_app_data_after_fatal_alert), \
    TEST_DECL_GROUP("tls13", test_tls13_warning_error_alert_is_fatal), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_failure_sets_fatal_alert), \
    TEST_DECL_GROUP("tls13", test_tls13_write_after_transport_close), \
    TEST_DECL_GROUP("tls13", test_tls13_no_write_after_close_notify), \
    TEST_DECL_GROUP("tls13", test_tls13_shutdown_after_refused_write), \
    TEST_DECL_GROUP("tls13", test_tls13_no_handshake_after_user_canceled), \
    TEST_DECL_GROUP("tls13", test_tls13_no_key_update_after_close_notify), \
    TEST_DECL_GROUP("tls13", test_tls13_no_key_update_response_after_close_notify), \
    TEST_DECL_GROUP("tls13", test_tls13_no_pha_response_after_close_notify), \
    TEST_DECL_GROUP("tls13", test_tls13_write_dup_no_response_after_close_notify), \
    TEST_DECL_GROUP("tls13", test_tls13_write_dup_send_session_ticket), \
    TEST_DECL_GROUP("tls13", test_tls12_no_renegotiation_after_close_notify), \
    TEST_DECL_GROUP("tls13", test_tls13_refused_write_after_peek), \
    TEST_DECL_GROUP("tls13", test_tls_sni_callback_alerts), \
    TEST_DECL_GROUP("tls13", test_tls13_pqc_hybrid_async_server), \
    TEST_DECL_GROUP("tls13", test_tls13_pqc_hybrid_async_server_hrr), \
    TEST_DECL_GROUP("tls13", test_tls13_pq_nonblock_async), \
    TEST_DECL_GROUP("tls13", test_tls13_mlkem_encap_server), \
    TEST_DECL_GROUP("tls13", test_tls13_nonblock_workspace_wiped), \
    TEST_DECL_GROUP("tls13", test_tls13_x25519_keyshare_masks_reserved_bit), \
    TEST_DECL_GROUP("tls13", test_tls13_is_init_finished_want_write), \
    TEST_DECL_GROUP("tls13", test_tls13_cryptocb_async), \
    TEST_DECL_GROUP("tls13", test_tls13_async_record_size), \
    TEST_DECL_GROUP("tls13", test_tls13_ed25519_dev_private_key), \
    TEST_DECL_GROUP("tls13", test_tls13_ed448_dev_private_key), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_psk_modes), \
    TEST_DECL_GROUP("tls13", test_tls13_send_session_ticket_psk_modes), \
    TEST_DECL_GROUP("tls13", test_tls13_new_session_ticket_ext_framing), \
    TEST_DECL_GROUP("tls13", test_tls13_new_session_ticket_keeps_ems), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_nonce_per_connection), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_nonce_server_reuse), \
    TEST_DECL_GROUP("tls13", test_tls13_stateful_ticket_cache_mode), \
    TEST_DECL_GROUP("tls13", test_tls13_psk_mode_mismatch_falls_back), \
    TEST_DECL_GROUP("tls13", test_tls13_ticket_psk_modes_uses_policy), \
    TEST_DECL_GROUP("tls13", test_tls13_pha_status_request), \
    TEST_DECL_GROUP("tls13", test_tls13_ignore_legacy_record_version), \
    TEST_DECL_GROUP("tls13", test_tls13_hs_secret_zeroized_psk_ke), \
    TEST_DECL_GROUP("tls13", test_tls13_hs_secret_zeroized_sha384), \
    TEST_DECL_GROUP("tls13", test_tls13_early_secret_zeroized), \
    TEST_DECL_GROUP("tls13", test_tls13_psk_key_zeroized), \
    TEST_DECL_GROUP("tls13", test_tls13_export_server_ticket_after_import), \
    TEST_DECL_GROUP("tls13", test_tls13_export_client_ticket_after_import), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_export), \
    TEST_DECL_GROUP("tls13", test_tls12_record_size_limit_export_v6), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_export_v7), \
    TEST_DECL_GROUP("tls13", test_tls13_export_server_key_update), \
    TEST_DECL_GROUP("tls13", test_tls13_export_client_key_update), \
    TEST_DECL_GROUP("tls13", test_tls13_export_keeps_fatal_alert), \
    TEST_DECL_GROUP("tls13", test_tls13_export_keeps_transport_close), \
    TEST_DECL_GROUP("tls13", test_tls12_export_v6_closed_refuses_write), \
    TEST_DECL_GROUP("tls13", test_tls13_chain_verify_cb_rpk), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_hrr_reparse), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_alt_key_reuse), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_alt_key_ctx_check), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_unsolicited), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_native_fallback), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_clear_restores_list), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_server_no_peer_cks), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_ctx_switch), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_client_auth_alt), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_sni_switch), \
    TEST_DECL_GROUP("tls13", test_tls13_cks_chain_too_long), \
    TEST_DECL_GROUP("tls13", test_tls13_update_keys_want_write), \
    TEST_DECL_GROUP("tls13", test_tls13_AEAD_limit_KeyUpdate_want_write), \
    TEST_DECL_GROUP("tls13", test_tls13_exporter_suite_decision_coverage), \
    TEST_DECL_GROUP("tls13", test_tls13_ecdsa_scheme_curve_binding), \
    TEST_DECL_GROUP("tls13", test_tls13_mldsa_scheme_level_binding), \
    TEST_DECL_GROUP("tls13", test_tls13_falcon_scheme_level_binding), \
    TEST_DECL_GROUP("tls13", test_tls13_mldsa_sigalgs_compiled_levels), \
    TEST_DECL_GROUP("tls13", test_tls13_pq_sigalgs_not_offered_in_tls12), \
    TEST_DECL_GROUP("tls13", test_tls13_mldsa_tls12_client_cert_rejected), \
    TEST_DECL_GROUP("tls13", test_tls13_certificate_chain_fragment_retry), \
    TEST_DECL_GROUP("tls13", test_tls13_new_session_ticket_max_fragment), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_chain_max_fragment), \
    TEST_DECL_GROUP("tls13", test_tls13_psk_cb_no_cipher_name), \
    TEST_DECL_GROUP("tls13", test_tls13_sigalgs_cert_offered), \
    TEST_DECL_GROUP("tls13", test_tls13_sigalgs_cert_pha), \
    TEST_DECL_GROUP("tls13", test_tls13_mldsa_peer_min_key_size), \
    TEST_DECL_GROUP("tls13", test_tls13_falcon_peer_min_key_size), \
    TEST_DECL_GROUP("tls13", test_tls13_mldsa_peer_verify_pending), \
    TEST_DECL_GROUP("tls13", test_tls13_key_share_pend), \
    TEST_DECL_GROUP("tls13", test_tls13_ffdhe_keygen_pend), \
    TEST_DECL_GROUP("tls13", test_tls12_sct_clear_keeps_own_list), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_sni_ctx_switch), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_set_in_sni_cb), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_setter_validation), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_response_framing), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_unsolicited_at_server), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_clear_releases_peer_list), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_oversize_list), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_in_cert_request), \
    TEST_DECL_GROUP("tls13", test_tls12_signed_cert_timestamp), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_certificate_msg), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_cert_chain), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_client_cert), \
    TEST_DECL_GROUP("tls13", test_dtls12_sct_mtu), \
    TEST_DECL_GROUP("tls13", test_tls12_sct_psk), \
    TEST_DECL_GROUP("tls13", test_tls13_new_ext_placement), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_sni_ctx_switch_request), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_pha_request_reset), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_with_ocsp_staple), \
    TEST_DECL_GROUP("tls13", test_tls13_sct_set_fail_keeps_list), \
    TEST_DECL_GROUP("tls13", test_tls12_sct_ext_placement), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_ctx), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_early_data), \
    TEST_DECL_GROUP("tls13",                                    \
        test_tls13_record_size_limit_early_data_rejected),      \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_early_data_hs), \
    TEST_DECL_GROUP("tls13", test_tls12_record_size_limit_overflow), \
    TEST_DECL_GROUP("tls13", test_tls12_record_size_limit_plaintext), \
    TEST_DECL_GROUP("tls13", test_tls13_cert_req_ctx_record_size_limit), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_overflow), \
    TEST_DECL_GROUP("tls13",                                            \
        test_tls13_record_size_limit_overflow_handshake),               \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_both_exts), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_vs_mfl), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_fragment), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_nst_pha), \
    TEST_DECL_GROUP("tls13", test_tls13_max_fragment_hs_msg), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit_hrr_order), \
    TEST_DECL_GROUP("tls13", test_tls13_record_size_limit)

#endif /* WOLFCRYPT_TEST_TLS13_H */
