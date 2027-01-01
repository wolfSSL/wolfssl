/* test_certman.h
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

#ifndef WOLFCRYPT_TEST_CERTMAN_H
#define WOLFCRYPT_TEST_CERTMAN_H

#include <tests/api/api_decl.h>

int test_wolfSSL_CertManagerAPI(void);
int test_certman_decision_coverage(void);
int test_wolfSSL_CertAlgorithmErrors(void);
int test_wolfSSL_CertParseError(void);
int test_wolfSSL_TlsVerifyOverride(void);
int test_wolfSSL_CertVerifyDetail(void);
int test_wolfSSL_CertVerifyDetail_tls(void);
int test_wolfSSL_CrlDeferredNextUpdate(void);
int test_wolfSSL_CrlVerifyDetail(void);
int test_wolfSSL_CrlDeferredDsa(void);
int test_wolfSSL_CrlChainCheckAllClosed(void);
int test_wolfSSL_CrlLoadWaiver(void);
int test_wolfSSL_CrlNestedDetail(void);
int test_wolfSSL_StoreVerifyDetail(void);
int test_wolfSSL_X509_CRL_sign_loaded(void);
int test_wolfSSL_X509_CRL_add_revoked_reason(void);
int test_wolfSSL_X509_CRL_sign_store(void);
int test_wolfSSL_CertManagerLoadCABuffer(void);
int test_wolfSSL_CertManager_CA_min_key_size(void);
int test_wolfSSL_CertManagerLoadCABuffer_ex(void);
int test_wolfSSL_CertManagerLoadCABufferType(void);
int test_wolfSSL_CertManagerGetCerts(void);
int test_wolfSSL_CertManagerSetVerify(void);
int test_wolfSSL_CertManagerNameConstraint(void);
int test_wolfSSL_CertManagerNameConstraint2(void);
int test_wolfSSL_CertManagerNameConstraint3(void);
int test_wolfSSL_CertManagerNameConstraint4(void);
int test_wolfSSL_CertManagerNameConstraint5(void);
int test_wolfSSL_CertManagerNameConstraint_DNS_CN(void);
int test_wolfSSL_CertManagerNameConstraint_EmptyDNS(void);
int test_wolfSSL_CertManagerNameConstraint_IP_SAN(void);
int test_wolfSSL_CertManagerNameConstraint_RID_SAN(void);
int test_wolfSSL_CertManagerNameConstraint_SubjectEmails(void);
int test_wolfSSL_X509_get_ext_d2i_RID_SAN(void);
int test_wolfSSL_X509_check_host_IP_only_SAN_CN_fallback(void);
int test_wolfSSL_X509_check_host_URI_SAN_not_DNS_match(void);
int test_wolfSSL_X509_check_host_otherName_SAN_not_DNS_match(void);
int test_wolfSSL_CertManagerCRL(void);
int test_wolfSSL_CertManagerFreeCRL_handshake(void);
int test_wolfSSL_CertManagerCheckCRL_out_of_date(void);
int test_wolfSSL_CertManagerCheckCRL_would_block(void);
int test_wolfSSL_CertManagerVerify_crl_date_callback(void);
int test_wolfSSL_CRL_reason_extensions_cleanup(void);
int test_wolfSSL_CRL_static_revoked_list(void);
int test_wolfSSL_CRL_static_revoked_list_dup(void);
int test_wolfSSL_CRL_static_revoked_list_add(void);
int test_wolfSSL_CRL_duplicate_extensions(void);
int test_wolfSSL_CRL_critical_idp(void);
int test_wolfSSL_CRL_unknown_critical_ext(void);
int test_wolfSSL_CRL_unknown_critical_entry_ext(void);
int test_wolfSSL_CRL_unknown_ext_cb_rescues_critical_entry_ext(void);
int test_wolfSSL_CRL_unknown_ext_cb_rescues_critical_crl_ext(void);
int test_wolfSSL_CRL_unknown_ext_cb_positive_return_fails_load(void);
int test_wolfSSL_CRL_unknown_ext_cb_noctx(void);
int test_wolfSSL_CRL_cross_ca_akid(void);
int test_wolfSSL_CRL_unverified_no_evict(void);
int test_wolfSSL_CRL_no_number_update(void);
int test_wolfSSL_cert_critical_policy_constraints(void);
int test_wolfSSL_CRL_unknown_ext_cb_32_preferred(void);
int test_wolfSSL_CertManagerCheckOCSPResponse(void);
int test_various_pathlen_chains(void);
int test_wolfSSL_CertManagerRejectMD5Cert(void);
int test_wolfSSL_CertManager_RsaPssKeyParams(void);
int test_wolfSSL_CertManagerRejectRPK(void);
int test_wolfSSL_X509_V_ERR_strings(void);
int test_wolfSSL_CertManagerNameConstraint_valid_chain(void);
int test_wolfSSL_CertManagerNameConstraint_skid_disambiguates(void);
int test_wolfSSL_CertManagerNameConstraint_selfissued_chain_ca(void);
int test_wolfSSL_CertManagerNameConstraint_akid_name_chain_ca(void);
int test_wolfSSL_CertManagerNameConstraint_akid_skid_chain_ca(void);
int test_wolfSSL_CertManagerNameConstraint_selfloop_chain_ca(void);
int test_wolfSSL_CertManagerNameConstraint_orphan_chain_ca(void);
int test_wolfSSL_trust_peer_cert_dates(void);
int test_wolfSSL_mac_trust_settings(void);
int test_wolfSSL_sys_ca_side_switch(void);
int test_wolfSSL_sys_ca_no_side(void);
int test_wolfSSL_sys_ca_same_name(void);
int test_wolfSSL_sys_ca_nc_barred_root(void);
int test_wolfSSL_win_store_certs(void);

#define TEST_CERTMAN_DECLS                                                  \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerAPI),                \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerLoadCABuffer),       \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManager_CA_min_key_size),      \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerLoadCABuffer_ex),    \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerLoadCABufferType),   \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerGetCerts),           \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerSetVerify),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint),     \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint2),    \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint3),    \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint4),    \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint5),    \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint_DNS_CN), \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint_EmptyDNS), \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint_IP_SAN), \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerNameConstraint_RID_SAN), \
    TEST_DECL_GROUP("certman",                                                \
        test_wolfSSL_CertManagerNameConstraint_SubjectEmails),                \
    TEST_DECL_GROUP("certman", test_wolfSSL_X509_get_ext_d2i_RID_SAN),       \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_X509_check_host_IP_only_SAN_CN_fallback),              \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_X509_check_host_URI_SAN_not_DNS_match),                \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_X509_check_host_otherName_SAN_not_DNS_match),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerCRL),                \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerFreeCRL_handshake),  \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_reason_extensions_cleanup), \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_static_revoked_list),      \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_static_revoked_list_dup),  \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_static_revoked_list_add),  \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_duplicate_extensions),      \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_critical_idp),             \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_unknown_critical_ext),     \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_unknown_critical_entry_ext), \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CRL_unknown_ext_cb_rescues_critical_entry_ext),        \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CRL_unknown_ext_cb_rescues_critical_crl_ext),          \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CRL_unknown_ext_cb_positive_return_fails_load),        \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CRL_unknown_ext_cb_noctx),                             \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_cross_ca_akid),             \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_unverified_no_evict),       \
    TEST_DECL_GROUP("certman", test_wolfSSL_CRL_no_number_update),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_cert_critical_policy_constraints), \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CRL_unknown_ext_cb_32_preferred),                      \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerCheckOCSPResponse),  \
    TEST_DECL_GROUP("certman", test_various_pathlen_chains),                \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerRejectMD5Cert),      \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManager_RsaPssKeyParams),   \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertManagerRejectRPK),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_X509_V_ERR_strings),            \
    TEST_DECL_GROUP("certman",                                             \
        test_wolfSSL_CertManagerNameConstraint_valid_chain),                \
    TEST_DECL_GROUP("certman",                                             \
        test_wolfSSL_CertManagerNameConstraint_skid_disambiguates),         \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CertManagerNameConstraint_selfissued_chain_ca),        \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CertManagerNameConstraint_akid_name_chain_ca),         \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CertManagerNameConstraint_akid_skid_chain_ca),         \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CertManagerNameConstraint_selfloop_chain_ca),          \
    TEST_DECL_GROUP("certman",                                              \
        test_wolfSSL_CertManagerNameConstraint_orphan_chain_ca),            \
    TEST_DECL_GROUP("certman", test_wolfSSL_trust_peer_cert_dates),         \
    TEST_DECL_GROUP("certman", test_wolfSSL_mac_trust_settings),            \
    TEST_DECL_GROUP("certman", test_wolfSSL_sys_ca_side_switch),            \
    TEST_DECL_GROUP("certman", test_wolfSSL_sys_ca_no_side),                \
    TEST_DECL_GROUP("certman", test_wolfSSL_sys_ca_same_name),              \
    TEST_DECL_GROUP("certman", test_wolfSSL_sys_ca_nc_barred_root),         \
    TEST_DECL_GROUP("certman", test_wolfSSL_win_store_certs),               \
    TEST_DECL_GROUP("certman",                                             \
        test_wolfSSL_CertManagerCheckCRL_out_of_date),                      \
    TEST_DECL_GROUP("certman",                                             \
        test_wolfSSL_CertManagerCheckCRL_would_block),                      \
    TEST_DECL_GROUP("certman",                                             \
        test_wolfSSL_CertManagerVerify_crl_date_callback),                      \
    TEST_DECL_GROUP("certman", test_certman_decision_coverage),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertAlgorithmErrors),       \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertParseError),            \
    TEST_DECL_GROUP("certman", test_wolfSSL_TlsVerifyOverride),         \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertVerifyDetail),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_CertVerifyDetail_tls),      \
    TEST_DECL_GROUP("certman", test_wolfSSL_CrlDeferredNextUpdate),  \
    TEST_DECL_GROUP("certman", test_wolfSSL_CrlVerifyDetail),        \
    TEST_DECL_GROUP("certman", test_wolfSSL_CrlDeferredDsa),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_CrlChainCheckAllClosed), \
    TEST_DECL_GROUP("certman", test_wolfSSL_CrlLoadWaiver),          \
    TEST_DECL_GROUP("certman", test_wolfSSL_CrlNestedDetail),       \
    TEST_DECL_GROUP("certman", test_wolfSSL_StoreVerifyDetail),     \
    TEST_DECL_GROUP("certman", test_wolfSSL_X509_CRL_sign_loaded),      \
    TEST_DECL_GROUP("certman", test_wolfSSL_X509_CRL_add_revoked_reason), \
    TEST_DECL_GROUP("certman", test_wolfSSL_X509_CRL_sign_store)

#endif /* WOLFCRYPT_TEST_CERTMAN_H */
