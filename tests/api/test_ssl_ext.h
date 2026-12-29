/* test_ssl_ext.h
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

#ifndef TESTS_API_SSL_EXT_H
#define TESTS_API_SSL_EXT_H

int test_wolfSSL_ech_config_api(void);
int test_wolfSSL_api_null_burndown(void);
int test_wolfSSL_session_null_burndown(void);
int test_wolfSSL_api_null_operands(void);
int test_wolfSSL_public_null_operands(void);
int test_wolfSSL_session_lifecycle_guards(void);
int test_ssl_api_decision_coverage(void);
int test_ech_decision_coverage(void);
int test_ssl_api_ext_guards_decision_coverage(void);

int test_wolfSSL_NoTicketTLSv12_ext(void);
int test_wolfSSL_CTX_UseMaxFragment_ext(void);
int test_wolfSSL_CTX_num_tickets_ext(void);
int test_wolfSSL_set1_groups_ext(void);
int test_wolfSSL_set1_groups_list_ext(void);
int test_wolfSSL_CTX_set_TicketHint_ext(void);
int test_wolfSSL_CTX_set_TicketHint_default_cb_limit(void);
int test_wolfSSL_tlsext_max_fragment_length_ext(void);
int test_wolfSSL_DisableExtendedMasterSecret_ext(void);
int test_wolfSSL_EnableRequireExtendedMasterSecret_ext(void);
int test_wolfSSL_set_tlsext_host_name_ext(void);
int test_wolfSSL_CTX_set_tlsext_servername_callback_ext(void);
int test_wolfSSL_set_tlsext_debug_arg_ext(void);
int test_wolfSSL_set_tlsext_debug_callback_ext(void);
int test_wolfSSL_set_tlsext_debug_callback_handshake_ext(void);
int test_wolfSSL_set_SessionTicket_cb_ext(void);
int test_wolfSSL_set1_curves_list_ext(void);
int test_wolfSSL_SecureResume_ext(void);
int test_wolfSSL_CTX_UseSecureRenegotiation_ext(void);
int test_wolfSSL_next_proto_cb_ext(void);
int test_wolfSSL_tlsext_status_exts_ids_ext(void);
int test_wolfSSL_SNI_GetFromBuffer_inval_ext(void);
int test_wolfSSL_UseTrustedCA_inval_ext(void);
int test_wolfSSL_UseMaxFragment_inval_ext(void);
int test_wolfSSL_set1_groups_inval_ext(void);
int test_wolfSSL_UseALPN_inval_ext(void);
int test_wolfSSL_ALPN_GetPeerProtocol_inval_ext(void);
int test_wolfSSL_CTX_set_TicketEncCb_inval_ext(void);
int test_wolfSSL_SessionTicket_inval_ext(void);
int test_wolfSSL_SessionTicket_alloc_fail_ext(void);
int test_wolfSSL_SessionTicket_cb_replace_ext(void);
int test_wolfSSL_CTX_set_servername_arg_inval_ext(void);
int test_wolfSSL_CTX_set_alpn_protos_inval_ext(void);
int test_wolfSSL_dual_alg_cks_parse_ext(void);
int test_wolfSSL_ALPN_FreePeerProtocol_inval_ext(void);
int test_wolfSSL_ALPN_GetPeerProtocol_badlen_ext(void);
int test_wolfSSL_get_secure_renegotiation_support_ext(void);
int test_wolfSSL_set_alpn_protos_badlen_ext(void);
int test_wolfSSL_ticket_key_cb_renew_ext(void);
int test_wolfSSL_ticket_key_cb_zero_name(void);
int test_wolfSSL_server_resume_id_with_ticket_request(void);
int test_wolfSSL_get0_next_proto_negotiated_unset(void);

#define TEST_SSL_EXT_DECLS                                                     \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_NoTicketTLSv12_ext),           \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_CTX_UseMaxFragment_ext),       \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_CTX_num_tickets_ext),          \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set1_groups_ext),              \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set1_groups_list_ext),         \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_CTX_set_TicketHint_ext),       \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_CTX_set_TicketHint_default_cb_limit),                 \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_tlsext_max_fragment_length_ext),                      \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_DisableExtendedMasterSecret_ext),                     \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_EnableRequireExtendedMasterSecret_ext),               \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set_tlsext_host_name_ext),     \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_CTX_set_tlsext_servername_callback_ext),              \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set_tlsext_debug_arg_ext),     \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set_tlsext_debug_callback_ext), \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_set_tlsext_debug_callback_handshake_ext),              \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set_SessionTicket_cb_ext),     \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set1_curves_list_ext),         \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_SecureResume_ext),             \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_CTX_UseSecureRenegotiation_ext),                      \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_next_proto_cb_ext),            \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_tlsext_status_exts_ids_ext),                          \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_SNI_GetFromBuffer_inval_ext),                         \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_UseTrustedCA_inval_ext),       \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_UseMaxFragment_inval_ext),     \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set1_groups_inval_ext),        \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_UseALPN_inval_ext),            \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_ALPN_GetPeerProtocol_inval_ext),                      \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_CTX_set_TicketEncCb_inval_ext),                       \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_SessionTicket_inval_ext),      \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_SessionTicket_alloc_fail_ext),                        \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_SessionTicket_cb_replace_ext),                        \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_CTX_set_servername_arg_inval_ext),                    \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_CTX_set_alpn_protos_inval_ext),                       \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_dual_alg_cks_parse_ext),                              \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_ALPN_FreePeerProtocol_inval_ext),                     \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_ALPN_GetPeerProtocol_badlen_ext),                     \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_get_secure_renegotiation_support_ext),                \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_set_alpn_protos_badlen_ext),   \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_ticket_key_cb_renew_ext),      \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_ech_config_api),               \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_api_null_burndown),            \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_session_null_burndown),        \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_api_null_operands),            \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_public_null_operands),         \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_session_lifecycle_guards),     \
        TEST_DECL_GROUP("ssl_ext", test_ssl_api_decision_coverage),            \
        TEST_DECL_GROUP("ssl_ext", test_ech_decision_coverage),                \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_ssl_api_ext_guards_decision_coverage),                        \
        TEST_DECL_GROUP("ssl_ext", test_wolfSSL_ticket_key_cb_zero_name),      \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_server_resume_id_with_ticket_request),                \
        TEST_DECL_GROUP("ssl_ext",                                             \
            test_wolfSSL_get0_next_proto_negotiated_unset)

#endif /* TESTS_API_SSL_EXT_H */
