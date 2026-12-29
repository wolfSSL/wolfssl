/* test_dtls.h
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

#ifndef TESTS_API_DTLS_H
#define TESTS_API_DTLS_H

int test_dtls12_wire_mangle(void);
int test_wolfSSL_dtls_cid_arg_guards(void);
int test_dtls12_packet_forgeries(void);
int test_dtls13_packet_forgeries(void);
int test_dtls13_wire_mangle(void);

int test_dtls12_basic_connection_id(void);
int test_dtls12_one_sided_connection_id(void);
int test_wolfSSL_dtls_cid_parse(void);
int test_dtls13_hrr_lost(void);
int test_wolfSSL_dtls_cid_args(void);
int test_wolfSSL_dtls_set_pending_peer(void);
int test_wolfSSL_dtls_set_pending_peer_not_newest(void);
int test_wolfSSL_dtls_pending_peer_app_data_pending(void);
int test_dtls13_new_connection_id(void);
int test_dtls13_new_connection_id_long_cid(void);
int test_dtls13_new_connection_id_not_negotiated(void);
int test_dtls13_request_connection_id(void);
int test_dtls13_cid_msg_malformed(void);
int test_dtls_cid_negotiate_oversize(void);
int test_dtls13_ch_legacy_version(void);
int test_dtls13_cid_oversized_tx(void);
int test_dtls13_cid_oversized_tx_post_hs(void);
int test_dtls_version_checking(void);
int test_dtls_drop_invalid_record_during_handshake(void);
int test_dtls_drop_invalid_hs_header_when_unverified(void);
int test_dtls_short_ciphertext(void);
int test_dtls12_record_length_mismatch(void);
int test_dtls12_short_read(void);
int test_dtls13_longer_length(void);
int test_dtls13_short_read(void);
int test_dtls13_oversized_msg_length(void);
int test_records_span_network_boundaries(void);
int test_dtls_record_cross_boundaries(void);
int test_dtls_rtx_across_epoch_change(void);
int test_dtls_drop_client_ack(void);
int test_dtls13_quick_timeout_no_backoff(void);
int test_dtls_bogus_finished_epoch_zero(void);
int test_dtls_replay(void);
int test_dtls_timeout(void);
int test_dtls_certreq_order(void);
int test_dtls_memio_wolfio(void);
int test_dtls_memio_wolfio_stateless(void);
int test_dtls_recvfrom_timeout_expired(void);
int test_dtls_memio_wolfio_invalid_peer(void);
int test_dtls_memio_wolfio_foreign_peer(void);
int test_dtls_mtu_fragment_headroom(void);
int test_dtls_mtu_split_messages(void);
int test_dtls_set_session_min_downgrade(void);
int test_dtls12_export_import_etm(void);
int test_dtls12_export_import_v6(void);
int test_dtls13_export_import(void);
int test_dtls13_export_unequal_epochs(void);
int test_dtls13_export_restrictions(void);
int test_dtls13_export_key_update_response(void);
int test_dtls13_export_half_sent_fragment(void);
int test_dtls13_export_write_dup(void);
int test_dtls13_export_pending_ticket_lost(void);
int test_dtls13_export_server_ticket_after_import(void);
int test_dtls13_export_client_ticket_after_import(void);
int test_dtls12_export_state_version(void);
int test_dtls13_import_state_restrictions(void);
int test_dtls_export_cid_restored(void);
int test_dtls_export_tight_buffer(void);
int test_dtls_export_no_cid_clears_target(void);
int test_dtls13_export_unacked_flight(void);
int test_dtls13_export_post_handshake_auth(void);
int test_dtls13_export_import_client(void);
int test_dtls13_export_replay_window(void);
int test_dtls13_export_smaller_window(void);
int test_dtls13_export_larger_window(void);
int test_dtls13_export_malformed(void);
int test_dtls13_export_epoch_numbers(void);
int test_dtls13_export_reimport(void);
int test_dtls13_export_failed_epoch_commit(void);
int test_dtls13_export_malformed_epoch_keys(void);
int test_dtls13_export_malformed_specs(void);
int test_dtls13_export_short_epoch_keys(void);
int test_dtls13_export_short_secret(void);
int test_dtls13_export_padded_state_section(void);
int test_dtls13_export_padded_cid_section(void);
int test_dtls_export_import_oversized_buffer(void);
int test_dtls13_export_sha256_suite(void);
int test_dtls13_export_integrity_only_suite(void);
int test_dtls13_export_unequal_epochs_client(void);
int test_dtls13_export_prev_peer_epoch(void);
int test_dtls13_export_invalidate_before(void);
int test_dtls13_export_drop_count(void);
int test_wolfSSL_dtls_create_free_peer(void);
int test_wolfSSL_dtls_scheduled_work(void);
int test_dtls13_no_key_update_after_close_notify(void);
int test_dtls13_scheduled_work_after_shutdown(void);
int test_dtls13_AEAD_limit_KU_aes128_gcm_sha256(void);
int test_dtls13_AEAD_limit_KU_aes256_gcm_sha384(void);
int test_dtls13_AEAD_limit_KU_aes128_ccm_sha256(void);
int test_dtls13_AEAD_limit_KU_aes128_ccm_8_sha256(void);
int test_dtls13_seq_wrap_KU_chacha20_poly1305_sha256(void);
int test_dtls13_seq_wrap_KU_aes128_gcm_sha256(void);
int test_dtls13_seq_wrap_KU_sha256_sha256(void);
int test_dtls13_seq_wrap_hard_stop(void);
int test_dtls13_message_seq_hard_stop(void);
int test_wolfSSL_dtls_get0_peer(void);
int test_wolfSSL_dtls_set_timeout_init(void);
int test_wolfSSL_dtls_retransmit(void);
int test_wolfSSL_DTLSv1_compat_timeouts(void);
int test_wolfSSL_DTLSv1_timer(void);
int test_wolfSSL_dtls13_set_send_more_acks(void);
int test_wolfSSL_dtls_srtp_keying_material(void);
int test_wolfSSL_mcast_peers(void);
int test_wolfSSL_set_dtls_fd_connected(void);
int test_wolfSSL_dtls_get_peer(void);
int test_wolfSSL_dtls_set_peer(void);
int test_wolfSSL_GetDtlsMacSecret(void);
int test_wolfSSL_dtls_get_using_nonblock(void);
int test_wolfSSL_dtls_set_using_nonblock(void);
int test_wolfSSL_set_mtu_compat(void);
int test_wolfSSL_dtls_set_timeout_max(void);
int test_wolfSSL_CTX_mcast_set_member_id(void);
int test_wolfSSL_mcast_read(void);
int test_wolfSSL_dtls_got_timeout(void);
int test_wolfSSL_DTLS_SetCookieSecret(void);
int test_wolfSSL_set_secret(void);
int test_dtls_ccs_malformed_no_alert(void);
int test_wolfSSL_mcast_ccs_peer_entry(void);

/* DTLS tests moved out of tests/api.c. */
int test_dtls_msg_from_other_peer(void);
int test_dtls_ipv6_check(void);
int test_dtls_no_extensions(void);
int test_dtls_1_0_hvr_downgrade(void);
int test_dtls12_hello_verify_request_out_of_order(void);
int test_dtls_downgrade_scr_server(void);
int test_dtls_downgrade_scr(void);
int test_dtls_client_hello_timeout_downgrade(void);
int test_dtls_client_hello_timeout(void);
int test_dtls_dropped_ccs(void);
int test_dtls_seq_num_downgrade(void);
int test_dtls12_hvr_cookie_len(void);
int test_dtls_old_seq_number(void);
int test_dtls12_stateless_window(void);
int test_dtls12_rejected_ch_transcript(void);
int test_dtls13_stateless_bad_fragment(void);
int test_dtls12_seq_num_wrap(void);
int test_dtls12_replay_window_hi_wrap(void);
int test_dtls12_scr_epoch_wrap(void);
int test_dtls12_scr_client_epoch_wrap(void);
int test_dtls12_cid_record_type_swap(void);
int test_dtls12_cid_not_negotiated(void);
int test_dtls_sctp_app_data_size(void);
int test_dtls_client_hello_record_version(void);
int test_dtls_version_options(void);
int test_dtls_version_options_refuse(void);
int test_dtls_max_proto_version(void);
int test_dtls_hello_verify_request_version(void);
int test_dtls_cert_cb_deferred_handshake(void);
int test_dtls_client_cert_cb_deferred(void);
int test_dtls_client_hello_fragmented(void);
int test_dtls_server_ch_frag(void);
int test_dtls_ch_frag_api_no_dtls13(void);
int test_dtls_ch_frag_lower_seq(void);
int test_dtls_ch_frag_lower_seq_complete(void);
int test_dtls_ch_frag_precookie_seq_bound(void);
int test_dtls_ch_frag_slot_hijack(void);
int test_dtls_rx_list_stale_purge(void);
int test_dtls_client_hello_rebuilt_send(void);
int test_dtls_msg_seq_rebuilt_send(void);
int test_dtls12_missing_finished(void);
int test_dtls12_cookie_secret_secondary(void);
int test_dtls12_cookie_secret_secondary_null_primary(void);
int test_dtls12_cookie_secret_secondary_dropped(void);
int test_dtls12_cookie_secret_secondary_cleared(void);
int test_dtls12_cookie_secret_primary_wins(void);
int test_dtls12_cookie_secret_same_as_primary(void);
int test_dtls12_cookie_secret_secondary_replaced(void);
int test_dtls12_cookie_secret_issue_uses_primary(void);
int test_dtls13_hrr_cookie_secret_secondary(void);
int test_dtls13_hrr_cookie_secret_secondary_null_primary(void);
int test_dtls13_hrr_cookie_secret_secondary_dropped(void);
int test_dtls13_hrr_cookie_secret_secondary_cleared(void);
int test_dtls13_hrr_cookie_secret_primary_wins(void);
int test_dtls13_hrr_cookie_secret_same_as_primary(void);
int test_dtls13_hrr_cookie_secret_secondary_replaced(void);
int test_dtls13_hrr_cookie_secret_issue_uses_primary(void);
int test_dtls13_hrr_cookie_secret_secondary_args(void);
int test_dtls13_hrr_cookie_secret_secondary_disabled(void);
int test_dtls13_hrr_cookie_alloc_fail(void);
int test_dtls12_frag_ch_no_cookie(void);
int test_dtls_cookie_policy(void);
int test_dtls_no_cookie_ch_stall(void);
int test_dtls_no_cookie_ch_reject(void);
int test_dtls_cookie_flip_in_cb(void);
int test_dtls12_srtp_cookie_exchange(void);
int test_dtls_cookie_policy_set_side(void);
int test_dtls_set_accept_state_client(void);
int test_dtls_stateless_accept_io(void);
int test_dtls_cookie_policy_neither_end(void);
int test_dtls13_hrr_cookie_state_guard(void);
int test_dtls12_cookie_secret_generate_fail(void);
int test_dtls13_hrr_cookie_secret_generate_fail(void);
int test_dtls13_hrr_cookie_age(void);
int test_dtls12_cookie_age(void);
int test_tls13_hrr_cookie_age(void);
int test_dtls_max_fragment_write(void);
int test_dtls_set_rfd_wfd(void);
int test_dtls13_no_tls13_option(void);
int test_dtls_max_proto_after_clear(void);
int test_dtls_min_tls13_without_dtls13(void);
int test_dtls13_post_handshake_auth_unacked_finished(void);
int test_dtls_ctx_cookie_secret_api(void);
int test_dtls_ctx_cookie_secret_devid(void);
int test_dtls12_ctx_cookie_secret_handoff(void);
int test_dtls13_ctx_cookie_secret_dtls12_fallback(void);
int test_dtls_ctx_cookie_secret_rotate(void);
int test_dtls_ctx_cookie_secret_override(void);
int test_dtls_ctx_cookie_secret_disable_enable(void);
int test_dtls_ctx_cookie_secret_created_before(void);
int test_dtls_ctx_cookie_secret_neither_end(void);
int test_dtls_ctx_cookie_secret_no_rng(void);
int test_dtls_ctx_cookie_secret_none(void);
int test_dtls12_reuse_after_clear(void);
int test_dtls1_suite_version_mismatch(void);
int test_wolfSSL_dtls_export(void);
int test_wolfSSL_dtls_import_dh_key_sz(void);
int test_wolfSSL_dtls_export_peers(void);
int test_wolfSSL_dtls_import_state_extra_window_words(void);
int test_wolfSSL_DTLS_either_side(void);
int test_generate_cookie(void);
int test_wolfSSL_dtls_set_mtu(void);
int test_wolfSSL_dtls_plaintext(void);
int test_wolfSSL_dtls_fragments(void);
int test_wolfSSL_ignore_alert_before_cookie(void);
int test_wolfSSL_dtls_bad_record(void);
int test_wolfSSL_dtls_AEAD_limit(void);
int test_wolfSSL_dtls_stateless(void);
int test_wolfSSL_dtls_stateless_hrr_group(void);
int test_wolfSSL_DtlsUpdateWindow(void);
int test_wolfSSL_DTLS_fragment_buckets(void);
int test_wolfSSL_DTLS_fragment_buckets_random(void);
int test_wolfSSL_DTLS_msg_list_purge(void);
int test_wolfSSL_DTLS_msg_list_order(void);
int test_wolfSSL_DTLS_stale_partial_head(void);
int test_wolfSSL_DTLS_plaintext_record_window(void);
int test_wolfSSL_DTLS_rx_bytes(void);
int test_wolfSSL_DTLS_rx_newest_bytes(void);
int test_wolfSSL_DTLS_rx_contradiction(void);
int test_wolfSSL_DTLS_rx_plaintext_replaced(void);
int test_wolfSSL_DTLS_rx_auth_contradiction(void);
int test_wolfSSL_DTLS_rx_evict(void);
int test_wolfSSL_DTLS_rx_dropped_handshake(void);
int test_wolfSSL_DTLS_rx_evict_handshake(void);
int test_wolfSSL_dtls_stateless2(void);
int test_wolfSSL_dtls_stateless_maxfrag(void);
int test_wolfSSL_dtls_stateless_resume(void);
int test_wolfSSL_dtls_stateless_downgrade(void);
int test_WOLFSSL_dtls_version_alert(void);
int test_dtls13_cid_downgrade_to_dtls12(void);
int test_dtls13_cid_downgrade_not_negotiated(void);
int test_dtls13_psk_stateless_modes(void);

/* Shared with tests/api/test_dtls13.c. */
#define TEST_DTLS13_FOUR_FRAG_CH_SZ 832
extern const unsigned char
    test_dtls13_four_frag_ch[TEST_DTLS13_FOUR_FRAG_CH_SZ];
int test_dtls_no_cookie_ch_good(WOLFSSL* ssl, void* ctx);
int test_dtls_no_cookie_ch_pause(WOLFSSL* ssl, void* ctx);
/* Bytes a receive list or a ClientHello pool counts for a message: a key of
 * keySz bytes, if it has one, and held bytes in buckets fragments. The budget
 * tests get their sizes here. */
#define TEST_DTLS_MSG_RETAINS(keySz, buckets, held) \
    (sizeof(DtlsMsg) + (keySz) + (buckets) * sizeof(DtlsFragBucket) + (held))
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
struct test_memio_ctx;
int test_dtls_take_flight(struct test_memio_ctx* test_ctx, char* flight,
    int flightSz, int* sizes);
int test_dtls_frag_range(const byte* rec, int recSz, word32 fragOff,
    word32 fragLen, word32 recSeqAdd, byte* out, int outSz);
int test_dtls_to_server_flight(struct test_memio_ctx* test_ctx,
    WOLFSSL* ssl_c, WOLFSSL* ssl_s);
#endif
#if (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE)) && \
    !defined(NO_WOLFSSL_SERVER)
int test_dtls_ctx_cookie_key(const unsigned char* secret,
    unsigned int secretSz, int type, unsigned char* key);
int test_dtls_cs_resolves(const WOLFSSL* s, int type, const byte* pri,
    word32 priSz, const byte* sec, word32 secSz);
int test_dtls_cs_uses_ctx(const WOLFSSL* s, int type, const byte* p,
    word32 pSz, const byte* q, word32 qSz);
#endif

#define TEST_DTLS_DECLS                                                        \
        TEST_DECL_GROUP("dtls", test_dtls12_basic_connection_id),              \
        TEST_DECL_GROUP("dtls", test_dtls12_one_sided_connection_id),          \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_cid_parse),                  \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_lost),                         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_cid_args),                   \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_pending_peer),           \
        TEST_DECL_GROUP("dtls", test_dtls12_wire_mangle),                      \
        TEST_DECL_GROUP("dtls", test_dtls13_wire_mangle),                      \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_cid_arg_guards),             \
        TEST_DECL_GROUP("dtls", test_dtls12_packet_forgeries),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_packet_forgeries),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_psk_stateless_modes),              \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_pending_peer_not_newest),\
        TEST_DECL_GROUP("dtls",                                                \
            test_wolfSSL_dtls_pending_peer_app_data_pending),                  \
        TEST_DECL_GROUP("dtls", test_dtls13_new_connection_id),                \
        TEST_DECL_GROUP("dtls", test_dtls13_new_connection_id_long_cid),       \
        TEST_DECL_GROUP("dtls", test_dtls13_new_connection_id_not_negotiated), \
        TEST_DECL_GROUP("dtls", test_dtls13_request_connection_id),            \
        TEST_DECL_GROUP("dtls", test_dtls13_cid_msg_malformed),                \
        TEST_DECL_GROUP("dtls", test_dtls_cid_negotiate_oversize),             \
        TEST_DECL_GROUP("dtls", test_dtls13_ch_legacy_version),                \
        TEST_DECL_GROUP("dtls", test_dtls13_cid_oversized_tx),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_cid_oversized_tx_post_hs),         \
        TEST_DECL_GROUP("dtls", test_dtls_sctp_app_data_size),                 \
        TEST_DECL_GROUP("dtls", test_dtls_version_checking),                   \
        TEST_DECL_GROUP("dtls",                                                \
            test_dtls_drop_invalid_record_during_handshake),                   \
        TEST_DECL_GROUP("dtls",                                                \
            test_dtls_drop_invalid_hs_header_when_unverified),                 \
        TEST_DECL_GROUP("dtls", test_dtls_short_ciphertext),                   \
        TEST_DECL_GROUP("dtls", test_dtls12_record_length_mismatch),           \
        TEST_DECL_GROUP("dtls", test_dtls12_short_read),                       \
        TEST_DECL_GROUP("dtls", test_dtls13_longer_length),                    \
        TEST_DECL_GROUP("dtls", test_dtls13_short_read),                       \
        TEST_DECL_GROUP("dtls", test_dtls13_oversized_msg_length),             \
        TEST_DECL_GROUP("dtls", test_records_span_network_boundaries),         \
        TEST_DECL_GROUP("dtls", test_dtls_record_cross_boundaries),            \
        TEST_DECL_GROUP("dtls", test_dtls_rtx_across_epoch_change),            \
        TEST_DECL_GROUP("dtls", test_dtls_drop_client_ack),                    \
        TEST_DECL_GROUP("dtls", test_dtls13_quick_timeout_no_backoff),         \
        TEST_DECL_GROUP("dtls", test_dtls_bogus_finished_epoch_zero),          \
        TEST_DECL_GROUP("dtls", test_dtls_replay),                             \
        TEST_DECL_GROUP("dtls", test_dtls_certreq_order),                      \
        TEST_DECL_GROUP("dtls", test_dtls_timeout),                            \
        TEST_DECL_GROUP("dtls", test_dtls_memio_wolfio),                       \
        TEST_DECL_GROUP("dtls", test_dtls_mtu_fragment_headroom),              \
        TEST_DECL_GROUP("dtls", test_dtls_mtu_split_messages),                 \
        TEST_DECL_GROUP("dtls", test_dtls_memio_wolfio_stateless),             \
        TEST_DECL_GROUP("dtls", test_dtls_recvfrom_timeout_expired),           \
        TEST_DECL_GROUP("dtls", test_dtls_memio_wolfio_invalid_peer),          \
        TEST_DECL_GROUP("dtls", test_dtls_memio_wolfio_foreign_peer),          \
        TEST_DECL_GROUP("dtls", test_dtls_set_session_min_downgrade),          \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_export),                     \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_import_dh_key_sz),          \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_export_peers),               \
        TEST_DECL_GROUP("dtls",                                                \
                           test_wolfSSL_dtls_import_state_extra_window_words), \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_either_side),                \
        TEST_DECL_GROUP("dtls", test_generate_cookie),                         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_mtu),                    \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_plaintext),                  \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_fragments),                  \
        TEST_DECL_GROUP("dtls", test_wolfSSL_ignore_alert_before_cookie),      \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_bad_record),                 \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_AEAD_limit),                 \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_stateless),                  \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_stateless_hrr_group),        \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DtlsUpdateWindow),                \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_bytes),                   \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_fragment_buckets),           \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_fragment_buckets_random),    \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_msg_list_purge),             \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_msg_list_order),             \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_stale_partial_head),         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_plaintext_record_window),    \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_newest_bytes),            \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_contradiction),           \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_plaintext_replaced),      \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_auth_contradiction),      \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_evict),                   \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_dropped_handshake),       \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_rx_evict_handshake),         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_stateless2),                 \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_stateless_maxfrag),          \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_stateless_resume),           \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_stateless_downgrade),        \
        TEST_DECL_GROUP("dtls", test_WOLFSSL_dtls_version_alert),              \
        TEST_DECL_GROUP("dtls", test_dtls_msg_from_other_peer),                \
        TEST_DECL_GROUP("dtls", test_dtls_ipv6_check),                         \
        TEST_DECL_GROUP("dtls", test_dtls_no_extensions),                      \
        TEST_DECL_GROUP("dtls", test_dtls_1_0_hvr_downgrade),                  \
        TEST_DECL_GROUP("dtls", test_dtls12_hello_verify_request_out_of_order), \
        TEST_DECL_GROUP("dtls", test_dtls_downgrade_scr_server),               \
        TEST_DECL_GROUP("dtls", test_dtls_downgrade_scr),                      \
        TEST_DECL_GROUP("dtls", test_dtls_client_hello_timeout_downgrade),     \
        TEST_DECL_GROUP("dtls", test_dtls_client_hello_timeout),               \
        TEST_DECL_GROUP("dtls", test_dtls_dropped_ccs),                        \
        TEST_DECL_GROUP("dtls", test_dtls_seq_num_downgrade),                  \
        TEST_DECL_GROUP("dtls", test_dtls12_hvr_cookie_len),                   \
        TEST_DECL_GROUP("dtls", test_dtls_old_seq_number),                     \
        TEST_DECL_GROUP("dtls", test_dtls12_stateless_window),                 \
        TEST_DECL_GROUP("dtls", test_dtls12_rejected_ch_transcript),           \
        TEST_DECL_GROUP("dtls", test_dtls13_stateless_bad_fragment),           \
        TEST_DECL_GROUP("dtls", test_dtls12_seq_num_wrap),                     \
        TEST_DECL_GROUP("dtls", test_dtls12_replay_window_hi_wrap),            \
        TEST_DECL_GROUP("dtls", test_dtls12_scr_epoch_wrap),                   \
        TEST_DECL_GROUP("dtls", test_dtls12_scr_client_epoch_wrap),            \
        TEST_DECL_GROUP("dtls", test_dtls12_cid_record_type_swap),             \
        TEST_DECL_GROUP("dtls", test_dtls12_cid_not_negotiated),               \
        TEST_DECL_GROUP("dtls", test_dtls_client_hello_record_version),        \
        TEST_DECL_GROUP("dtls", test_dtls_version_options),                    \
        TEST_DECL_GROUP("dtls", test_dtls_version_options_refuse),           \
        TEST_DECL_GROUP("dtls", test_dtls_max_proto_version),                  \
        TEST_DECL_GROUP("dtls", test_dtls_hello_verify_request_version),      \
        TEST_DECL_GROUP("dtls", test_dtls_cert_cb_deferred_handshake),        \
        TEST_DECL_GROUP("dtls", test_dtls_client_cert_cb_deferred),           \
        TEST_DECL_GROUP("dtls", test_dtls_client_hello_fragmented),          \
        TEST_DECL_GROUP("dtls", test_dtls_server_ch_frag),                   \
        TEST_DECL_GROUP("dtls", test_dtls_ch_frag_api_no_dtls13),            \
        TEST_DECL_GROUP("dtls", test_dtls_ch_frag_lower_seq),                \
    TEST_DECL_GROUP("dtls", test_dtls_ch_frag_lower_seq_complete),            \
        TEST_DECL_GROUP("dtls", test_dtls_ch_frag_precookie_seq_bound),      \
        TEST_DECL_GROUP("dtls", test_dtls_ch_frag_slot_hijack),              \
        TEST_DECL_GROUP("dtls", test_dtls_rx_list_stale_purge),              \
        TEST_DECL_GROUP("dtls", test_dtls_client_hello_rebuilt_send),        \
        TEST_DECL_GROUP("dtls", test_dtls_msg_seq_rebuilt_send),             \
        TEST_DECL_GROUP("dtls", test_dtls12_missing_finished),                 \
        TEST_DECL_GROUP("dtls", test_dtls12_export_import_etm),                \
        TEST_DECL_GROUP("dtls", test_dtls12_export_import_v6),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_export_import),                    \
        TEST_DECL_GROUP("dtls", test_dtls13_export_unequal_epochs),            \
        TEST_DECL_GROUP("dtls", test_dtls13_export_restrictions),              \
        TEST_DECL_GROUP("dtls", test_dtls13_export_key_update_response),       \
        TEST_DECL_GROUP("dtls", test_dtls13_export_half_sent_fragment),        \
        TEST_DECL_GROUP("dtls", test_dtls13_export_write_dup),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_export_pending_ticket_lost),       \
        TEST_DECL_GROUP("dtls", test_dtls13_export_server_ticket_after_import),\
        TEST_DECL_GROUP("dtls", test_dtls13_export_client_ticket_after_import),\
        TEST_DECL_GROUP("dtls", test_dtls12_export_state_version),             \
        TEST_DECL_GROUP("dtls", test_dtls13_import_state_restrictions),        \
        TEST_DECL_GROUP("dtls", test_dtls_export_cid_restored),                \
        TEST_DECL_GROUP("dtls", test_dtls_export_tight_buffer),                \
        TEST_DECL_GROUP("dtls", test_dtls_export_no_cid_clears_target),        \
        TEST_DECL_GROUP("dtls", test_dtls13_export_unacked_flight),            \
        TEST_DECL_GROUP("dtls", test_dtls13_export_post_handshake_auth),       \
        TEST_DECL_GROUP("dtls", test_dtls13_export_import_client),             \
        TEST_DECL_GROUP("dtls", test_dtls13_export_replay_window),             \
        TEST_DECL_GROUP("dtls", test_dtls13_export_smaller_window),            \
        TEST_DECL_GROUP("dtls", test_dtls13_export_larger_window),             \
        TEST_DECL_GROUP("dtls", test_dtls13_export_malformed),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_export_epoch_numbers),             \
        TEST_DECL_GROUP("dtls", test_dtls13_export_reimport),                  \
        TEST_DECL_GROUP("dtls", test_dtls13_export_failed_epoch_commit),       \
        TEST_DECL_GROUP("dtls", test_dtls13_export_malformed_epoch_keys),      \
        TEST_DECL_GROUP("dtls", test_dtls13_export_malformed_specs),           \
        TEST_DECL_GROUP("dtls", test_dtls13_export_short_epoch_keys),          \
        TEST_DECL_GROUP("dtls", test_dtls13_export_short_secret),              \
        TEST_DECL_GROUP("dtls", test_dtls13_export_padded_state_section),      \
        TEST_DECL_GROUP("dtls", test_dtls13_export_padded_cid_section),        \
        TEST_DECL_GROUP("dtls", test_dtls_export_import_oversized_buffer),     \
        TEST_DECL_GROUP("dtls", test_dtls13_export_sha256_suite),              \
        TEST_DECL_GROUP("dtls", test_dtls13_export_integrity_only_suite),      \
        TEST_DECL_GROUP("dtls", test_dtls13_export_unequal_epochs_client),     \
        TEST_DECL_GROUP("dtls", test_dtls13_export_prev_peer_epoch),           \
        TEST_DECL_GROUP("dtls", test_dtls13_export_invalidate_before),         \
        TEST_DECL_GROUP("dtls", test_dtls13_export_drop_count),                \
        TEST_DECL_GROUP("dtls", test_dtls13_min_rtx_interval),                 \
        TEST_DECL_GROUP("dtls", test_dtls13_no_session_id_echo),               \
        TEST_DECL_GROUP("dtls", test_dtls_set_session_min_downgrade),          \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_create_free_peer),           \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_scheduled_work),             \
        TEST_DECL_GROUP("dtls", test_dtls13_no_key_update_after_close_notify), \
        TEST_DECL_GROUP("dtls", test_dtls13_scheduled_work_after_shutdown), \
        TEST_DECL_GROUP("dtls", test_dtls13_AEAD_limit_KU_aes128_gcm_sha256), \
        TEST_DECL_GROUP("dtls", test_dtls13_AEAD_limit_KU_aes256_gcm_sha384), \
        TEST_DECL_GROUP("dtls", test_dtls13_AEAD_limit_KU_aes128_ccm_sha256), \
        TEST_DECL_GROUP("dtls", test_dtls13_AEAD_limit_KU_aes128_ccm_8_sha256), \
        TEST_DECL_GROUP("dtls", test_dtls13_seq_wrap_KU_chacha20_poly1305_sha256), \
        TEST_DECL_GROUP("dtls", test_dtls13_seq_wrap_KU_aes128_gcm_sha256), \
        TEST_DECL_GROUP("dtls", test_dtls13_seq_wrap_KU_sha256_sha256), \
        TEST_DECL_GROUP("dtls", test_dtls13_seq_wrap_hard_stop), \
        TEST_DECL_GROUP("dtls", test_dtls13_message_seq_hard_stop), \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_get0_peer),                  \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_timeout_init),           \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_retransmit),                 \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLSv1_compat_timeouts),          \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLSv1_timer),                    \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls13_set_send_more_acks),       \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_srtp_keying_material),       \
        TEST_DECL_GROUP("dtls", test_wolfSSL_mcast_peers),                     \
        TEST_DECL_GROUP("dtls", test_wolfSSL_set_dtls_fd_connected),           \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_get_peer),                   \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_peer),                   \
        TEST_DECL_GROUP("dtls", test_wolfSSL_GetDtlsMacSecret),                \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_get_using_nonblock),         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_using_nonblock),         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_set_mtu_compat),                  \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_set_timeout_max),            \
        TEST_DECL_GROUP("dtls", test_wolfSSL_CTX_mcast_set_member_id),         \
        TEST_DECL_GROUP("dtls", test_wolfSSL_mcast_read),                      \
        TEST_DECL_GROUP("dtls", test_wolfSSL_dtls_got_timeout),                \
        TEST_DECL_GROUP("dtls", test_wolfSSL_DTLS_SetCookieSecret),            \
        TEST_DECL_GROUP("dtls", test_wolfSSL_set_secret),                      \
        TEST_DECL_GROUP("dtls", test_dtls_ccs_malformed_no_alert),            \
        TEST_DECL_GROUP("dtls", test_wolfSSL_mcast_ccs_peer_entry),            \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_secondary),          \
        TEST_DECL_GROUP("dtls",                                                \
            test_dtls12_cookie_secret_secondary_null_primary),                 \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_secondary_dropped),  \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_secondary_cleared),  \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_primary_wins),       \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_same_as_primary),    \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_secondary_replaced), \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_issue_uses_primary), \
        TEST_DECL_GROUP("dtls", test_dtls12_frag_ch_no_cookie),                \
        TEST_DECL_GROUP("dtls", test_dtls_cookie_policy),                      \
        TEST_DECL_GROUP("dtls", test_dtls_no_cookie_ch_stall),                 \
        TEST_DECL_GROUP("dtls", test_dtls_no_cookie_ch_reject),                \
        TEST_DECL_GROUP("dtls", test_dtls_cookie_flip_in_cb),                  \
        TEST_DECL_GROUP("dtls", test_dtls12_srtp_cookie_exchange),             \
        TEST_DECL_GROUP("dtls", test_dtls_cookie_policy_set_side),             \
        TEST_DECL_GROUP("dtls", test_dtls_set_accept_state_client),            \
        TEST_DECL_GROUP("dtls", test_dtls_stateless_accept_io),               \
        TEST_DECL_GROUP("dtls", test_dtls_cookie_policy_neither_end),          \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_state_guard),           \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_secondary),      \
        TEST_DECL_GROUP("dtls",                                                \
            test_dtls13_hrr_cookie_secret_secondary_null_primary),             \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_secondary_dropped), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_secondary_cleared), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_primary_wins),   \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_same_as_primary), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_secondary_replaced), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_issue_uses_primary), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_secondary_args), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_secondary_disabled), \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_alloc_fail), \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_secret_generate_fail),      \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_secret_generate_fail),  \
        TEST_DECL_GROUP("dtls", test_dtls13_hrr_cookie_age),                   \
        TEST_DECL_GROUP("dtls", test_dtls12_cookie_age),                       \
        TEST_DECL_GROUP("tls13", test_tls13_hrr_cookie_age),                   \
        TEST_DECL_GROUP("dtls", test_dtls_max_fragment_write),                 \
        TEST_DECL_GROUP("dtls", test_dtls_set_rfd_wfd),                        \
        TEST_DECL_GROUP("dtls", test_dtls13_cid_downgrade_to_dtls12),          \
        TEST_DECL_GROUP("dtls", test_dtls13_cid_downgrade_not_negotiated),     \
        TEST_DECL_GROUP("dtls", test_dtls13_no_tls13_option),                  \
        TEST_DECL_GROUP("dtls", test_dtls_max_proto_after_clear),              \
        TEST_DECL_GROUP("dtls", test_dtls_min_tls13_without_dtls13),          \
        TEST_DECL_GROUP("dtls", test_dtls13_post_handshake_auth_unacked_finished), \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_api),              \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_devid),            \
        TEST_DECL_GROUP("dtls", test_dtls12_ctx_cookie_secret_handoff),        \
        TEST_DECL_GROUP("dtls", test_dtls13_ctx_cookie_secret_dtls12_fallback), \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_rotate),           \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_override),         \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_disable_enable),   \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_created_before),   \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_neither_end),      \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_no_rng),           \
        TEST_DECL_GROUP("dtls", test_dtls_ctx_cookie_secret_none),           \
        TEST_DECL_GROUP("dtls", test_dtls12_reuse_after_clear),                \
        TEST_DECL_GROUP("dtls", test_dtls1_suite_version_mismatch)
#endif /* TESTS_API_DTLS_H */
