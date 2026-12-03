/* test_ocsp.h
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

#ifndef WOLFSSL_TEST_OCSP_H
#define WOLFSSL_TEST_OCSP_H

int test_ocsp_certid_enc_dec(void);
int test_ocsp_check_validity(void);
int test_ocsp_certid_dup(void);
int test_ocsp_resp_find_status_serial_prefix(void);
int test_ocsp_resp_times(void);
int test_ocsp_status_callback(void);
int test_ocsp_status_request_scr(void);
int test_ocsp_tls13_staple_too_large(void);
int test_ocsp_basic_verify(void);
int test_ocsp_d2i_reuse_clears_refs(void);
int test_ocsp_check_nonce(void);
int test_ocsp_d2i_reuse_frees_single_chain(void);
int test_ocsp_ctx_stapling_nonce_per_connection(void);
int test_ocsp_ctx_stapling_v2_nonce_per_connection(void);
int test_ocsp_responder_keyhash_binding(void);
int test_ocsp_response_parsing(void);
int test_http_connect_blocking_mode(void);
int test_http_fetch_slow_progress(void);
int test_http_fetch_signal_interrupt(void);
int test_ocsp_tls_cert_cb(void);
int test_ocsp_status_request_v2_multi_revoked_single(void);
int test_ocsp_status_verify_cb_undecodable_staple(void);
int test_ocsp_cert_unknown_crl_fallback(void);
int test_ocsp_cert_unknown_crl_fallback_nonleaf(void);
int test_ocsp_no_url_policy(void);
int test_ocsp_checkall_staple_crl_missing(void);
int test_ocsp_staple_crl_no_checkall(void);
int test_ocsp_checkall_staple_crl_ca_above(void);
int test_ocsp_no_url_crl_fallback(void);
int test_ocsp_no_url_crl_fallback_nonleaf(void);
int test_ocsp_no_url_crl_not_loaded(void);
int test_ocsp_acked_no_leaf_staple_crl(void);
int test_ocsp_acked_no_status_crl_verify_cb(void);
int test_ocsp_acked_no_status_crl_ca_walk(void);
int test_ocsp_staple_crl_verify_cb_reject(void);
int test_ocsp_staple_crl_policy(void);
int test_ocsp_leaf_staple_crl_would_block(void);
int test_ocsp_pha_staple_crl_revoked(void);
int test_ocsp_reneg_staple_crl_revoked(void);
int test_ocsp_acked_no_leaf_staple_ocsp(void);
int test_ocsp_unstapled_chain_crl(void);
int test_ocsp_unstapled_chain_crl_would_block(void);
int test_ocsp_staple_sys_ca_side(void);
int test_crl_get_crl_cb_would_block(void);
int test_ocsp_multi_fallback_no_cdp(void);
int test_ocsp_multi_fallback_waived_leaf(void);
int test_ocsp_revocation_alert(void);
int test_ocsp_stapling_nonce(void);
int test_ocsp_tls13_pha_stapling_server(void);
int test_ocsp_tls13_pha_stapling_rounds(void);
int test_ocsp_tls13_stapling_nonblock(void);
int test_ocsp_tls13_pha_stapling_stale(void);
int test_ocsp_stapling_reuse(void);
int test_ocsp_unstapled_chain_no_url(void);
int test_ocsp_checkall_staple_missing_chain(void);
int test_ocsp_must_staple_acked_no_status(void);
int test_ocsp_must_staple_tls13_no_staple(void);
int test_ocsp_clear_status_request(void);
int test_tls13_nonblock_ocsp_low_mfl(void);
int test_dtls13_nonblock_ocsp_unfragmented_cert(void);
int test_ocsp_status_verify_cb_would_block(void);
int test_dtls12_nonblock_ocsp(void);
int test_ocsp_staple_signed_by_waived_ca(void);
int test_ocsp_ctx_request_cache(void);
int test_ocsp_ctx_request_cache_cert_change(void);
int test_ocsp_ctx_request_cache_drop_in_use(void);
int test_ocsp_chain_stapling_timeout(void);
int test_ocsp_responder(void);
int test_ocsp_ancestor_responder_rejected(void);
int test_ocsp_forged_responder_cert_rejected(void);
int test_ocsp_rsapss_key_params(void);
int test_wolfIO_DecodeUrl_crlf_reject(void);
int test_wolfIO_DecodeUrl_host_bounds(void);
int test_ocsp_stapled_ca_revoked_not_kept(void);
int test_ocsp_stapled_cas_kept(void);
int test_ocsp_stapled_leaf_crl_unlinked_chain(void);
int test_ocsp_stapled_ca_crl_extra_cert(void);
#endif /* WOLFSSL_TEST_OCSP_H */
