/* test_asn.h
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

#ifndef WOLFCRYPT_TEST_ASN_H
#define WOLFCRYPT_TEST_ASN_H

#include <tests/api/api_decl.h>

int test_SetAsymKeyDer(void);
int test_DecodeAsymKey_lenient_versions(void);
int test_DecodeAsymKey_negative(void);
int test_GetSetShortInt(void);
int test_wc_IndexSequenceOf(void);
int test_wolfssl_local_MatchBaseName(void);
int test_wolfssl_local_MatchDnsConstraintWildcard(void);
int test_wolfssl_local_MatchUriNameConstraint(void);
int test_wc_DecodeRsaPssParams(void);
int test_SerialNumber0_RootCA(void);
int test_DecodeAltNames_length_underflow(void);
int test_DecodeAltNames_dup_hw_module_name(void);
int test_DecodeCertExtensions_dup_certpol(void);
int test_DecodeCertExtensions_crldp_multiple_uri(void);
int test_DecodeCertExtensions_empty_certpol(void);
int test_DecodeCertExtensions_certpol_trailing_junk(void);
int test_DecodeCertExtensions_empty_certpol_trailing(void);
int test_DecodeExtensions_der_boolean(void);
int test_ParseCRLEntryExtensions_der_boolean(void);
int test_wc_PemToDer_trusted_cert(void);
int test_wc_PemPubKeyToDer(void);
int test_wc_PemCertToDer(void);
int test_ParseCertReq_dup_extension_request(void);
int test_wc_FreeDer_wipes_private_key(void);
int test_wc_FreeDer_wipes_pkcs8_tail(void);
int test_ParseCert_pkcs9_not_email(void);
int test_ParseCert_pilot_name_attrs(void);
int test_ParseCert_name_oid_extra_arc(void);
int test_wc_PemToDer_trusted_cert_aux(void);
int test_ParseCert_validity_length_overrun(void);
int test_DecodeCertPolicy_tooMany(void);
int test_ParseCert_SM3wSM2_short_pubkey(void);
int test_ParseCert_dnBufferBoundary(void);
int test_ParseCert_nameComponentIds(void);
int test_ParseCert_issuerNameNoField(void);
int test_ParseCert_tbs_sig_oid_mismatch(void);
int test_ParseCert_empty_san(void);
int test_ParseCert_multi_valued_rdn(void);
int test_ParseCert_selfSigned_bigExponent(void);
int test_ParseCert_critical_qc_statements(void);
int test_ParseCert_nc_before_basic_constraints(void);
int test_SetCertificatePolicies_no_empty_qualifiers(void);
int test_ParseCert_unknownExtCallback32(void);
int test_wc_CheckCertSignature_ex(void);
int test_ParseCertRelative_DecisionCoverage(void);
int test_CheckOtherNameForm_DecisionCoverage(void);
int test_wc_DecodeObjectId32(void);
int test_wc_DecodeObjectId_FIPS16(void);
int test_wc_EncodeObjectId(void);
int test_wc_EncodeObjectId32(void);
int test_ToTraditional_ex_handcrafted(void);
int test_ToTraditional_ex_roundtrip(void);
int test_ToTraditional_ex_negative(void);
int test_ToTraditional_ex_mldsa_bad_params(void);
int test_wc_SignCert_buffer_bounds(void);
int test_wc_MakeCert_generalizedTimeValidity(void);
int test_wc_MakeCert_validityDays(void);
int test_wc_MakeCert_serial_encoding(void);
int test_wc_DecodeKeyUsage_decipherOnly(void);
int test_wc_DecodeExtKeyUsage_ssh(void);
int test_wc_DecodeExtKeyUsage_ssh_oid_collision(void);
int test_wc_DecodeExtKeyUsage_oidSumCollision(void);
int test_wc_AsnDecisionCoverage(void);
int test_wc_AsnFeatureCoverage(void);
int test_wc_Pkcs8EncryptDecisionCoverage(void);
int test_wc_AltNameNewEx(void);

int test_wc_MakeCertReq_version(void);
int test_wc_MakeCertReq_custom_oid_size(void);
int test_wc_SignCert_hash_devId(void);
int test_wc_ParseCert_CaSelfSigned(void);
int test_ParseCert_ecc_leaf_bad_point(void);
int test_ParseCert_rsa_leaf_bad_key(void);
int test_ParseCert_ed25519_leaf_bad_key(void);
int test_ParseCert_ed448_leaf_bad_key(void);
int test_ParseCert_mldsa_leaf_bad_key(void);
int test_ParseCert_slhdsa_leaf_bad_key(void);
int test_ParseCert_mlkem_leaf_bad_key(void);
int test_ParseCert_lms_leaf_bad_key(void);
int test_ParseCert_xmss_leaf_bad_key(void);
int test_ParseCert_falcon_leaf_bad_key(void);
int test_ParseCert_frodokem_leaf_bad_key(void);
int test_ParseCert_dsa_leaf_bad_key(void);
int test_dual_alg_verify_name(void);
int test_dual_alg_verify_name_pk_cb(void);
int test_dual_alg_alt_sig_pending(void);
int test_dual_alg_verify_name_find_pending(void);
int test_dual_alg_alt_sig_pending_msg(void);
int test_wc_KeyPemToDer_EncPkcs8NoPkcs8(void);
int test_wc_DecryptPKCS8Key_pbes1Md5Des(void);
int test_dual_alg_pss_alt_sig(void);
int test_dual_alg_partial_alt_exts(void);
int test_wc_MakeCRL_ex2(void);

#define TEST_ASN_DECLS                                              \
    TEST_DECL_GROUP("asn", test_SetAsymKeyDer),                     \
    TEST_DECL_GROUP("asn", test_DecodeAsymKey_lenient_versions),    \
    TEST_DECL_GROUP("asn", test_DecodeAsymKey_negative),            \
    TEST_DECL_GROUP("asn", test_GetSetShortInt),                    \
    TEST_DECL_GROUP("asn", test_wc_IndexSequenceOf),                \
    TEST_DECL_GROUP("asn", test_wolfssl_local_MatchBaseName),       \
    TEST_DECL_GROUP("asn", test_wolfssl_local_MatchDnsConstraintWildcard), \
    TEST_DECL_GROUP("asn", test_wolfssl_local_MatchUriNameConstraint), \
    TEST_DECL_GROUP("asn", test_wc_DecodeRsaPssParams),             \
    TEST_DECL_GROUP("asn", test_SerialNumber0_RootCA),              \
    TEST_DECL_GROUP("asn", test_DecodeAltNames_length_underflow),   \
    TEST_DECL_GROUP("asn", test_DecodeAltNames_dup_hw_module_name), \
    TEST_DECL_GROUP("asn", test_DecodeCertExtensions_dup_certpol),  \
    TEST_DECL_GROUP("asn", test_DecodeCertExtensions_crldp_multiple_uri), \
    TEST_DECL_GROUP("asn", test_DecodeCertExtensions_empty_certpol), \
    TEST_DECL_GROUP("asn", test_DecodeCertExtensions_certpol_trailing_junk), \
    TEST_DECL_GROUP("asn", test_DecodeCertExtensions_empty_certpol_trailing), \
    TEST_DECL_GROUP("asn", test_DecodeExtensions_der_boolean),      \
    TEST_DECL_GROUP("asn", test_ParseCRLEntryExtensions_der_boolean), \
    TEST_DECL_GROUP("asn", test_wc_PemToDer_trusted_cert), \
    TEST_DECL_GROUP("asn", test_wc_PemPubKeyToDer),                 \
    TEST_DECL_GROUP("asn", test_wc_PemCertToDer),                   \
    TEST_DECL_GROUP("asn", test_ParseCertReq_dup_extension_request), \
    TEST_DECL_GROUP("asn", test_wc_FreeDer_wipes_private_key), \
    TEST_DECL_GROUP("asn", test_wc_FreeDer_wipes_pkcs8_tail), \
    TEST_DECL_GROUP("asn", test_ParseCert_pkcs9_not_email), \
    TEST_DECL_GROUP("asn", test_ParseCert_pilot_name_attrs), \
    TEST_DECL_GROUP("asn", test_ParseCert_name_oid_extra_arc), \
    TEST_DECL_GROUP("asn", test_wc_PemToDer_trusted_cert_aux), \
    TEST_DECL_GROUP("asn", test_ParseCert_validity_length_overrun), \
    TEST_DECL_GROUP("asn", test_DecodeCertPolicy_tooMany),          \
    TEST_DECL_GROUP("asn", test_ParseCert_SM3wSM2_short_pubkey),    \
    TEST_DECL_GROUP("asn", test_ParseCert_dnBufferBoundary),        \
    TEST_DECL_GROUP("asn", test_ParseCert_nameComponentIds),        \
    TEST_DECL_GROUP("asn", test_ParseCert_issuerNameNoField),       \
    TEST_DECL_GROUP("asn", test_ParseCert_tbs_sig_oid_mismatch),    \
    TEST_DECL_GROUP("asn", test_ParseCert_empty_san),               \
    TEST_DECL_GROUP("asn", test_ParseCert_multi_valued_rdn),        \
    TEST_DECL_GROUP("asn", test_ParseCert_selfSigned_bigExponent),  \
    TEST_DECL_GROUP("asn", test_ParseCert_critical_qc_statements),  \
    TEST_DECL_GROUP("asn", test_ParseCert_nc_before_basic_constraints), \
    TEST_DECL_GROUP("asn", test_ParseCert_unknownExtCallback32),    \
    TEST_DECL_GROUP("asn", test_wc_CheckCertSignature_ex), \
    TEST_DECL_GROUP("asn", test_ParseCertRelative_DecisionCoverage), \
    TEST_DECL_GROUP("asn", test_CheckOtherNameForm_DecisionCoverage), \
    TEST_DECL_GROUP("asn", test_wc_DecodeObjectId32),               \
    TEST_DECL_GROUP("asn", test_wc_EncodeObjectId32),               \
    TEST_DECL_GROUP("asn", test_wc_EncodeObjectId),                 \
    TEST_DECL_GROUP("asn", test_wc_DecodeObjectId_FIPS16),          \
    TEST_DECL_GROUP("asn", test_SetCertificatePolicies_no_empty_qualifiers), \
    TEST_DECL_GROUP("asn", test_ToTraditional_ex_handcrafted),      \
    TEST_DECL_GROUP("asn", test_ToTraditional_ex_roundtrip),        \
    TEST_DECL_GROUP("asn", test_ToTraditional_ex_negative),         \
    TEST_DECL_GROUP("asn", test_ToTraditional_ex_mldsa_bad_params), \
    TEST_DECL_GROUP("asn", test_wc_SignCert_buffer_bounds),         \
    TEST_DECL_GROUP("asn", test_wc_MakeCert_generalizedTimeValidity), \
    TEST_DECL_GROUP("asn", test_wc_MakeCert_validityDays), \
    TEST_DECL_GROUP("asn", test_wc_MakeCert_serial_encoding),       \
    TEST_DECL_GROUP("asn", test_wc_DecodeKeyUsage_decipherOnly),    \
    TEST_DECL_GROUP("asn", test_wc_DecodeExtKeyUsage_ssh),          \
    TEST_DECL_GROUP("asn", test_wc_DecodeExtKeyUsage_ssh_oid_collision), \
    TEST_DECL_GROUP("asn", test_wc_DecodeExtKeyUsage_oidSumCollision), \
    TEST_DECL_GROUP("asn", test_wc_AsnDecisionCoverage),           \
    TEST_DECL_GROUP("asn", test_wc_AsnFeatureCoverage),             \
    TEST_DECL_GROUP("asn", test_wc_Pkcs8EncryptDecisionCoverage),   \
    TEST_DECL_GROUP("asn", test_wc_AltNameNewEx),                   \
    TEST_DECL_GROUP("asn", test_wc_MakeCertReq_version),            \
    TEST_DECL_GROUP("asn", test_wc_MakeCertReq_custom_oid_size),    \
    TEST_DECL_GROUP("asn", test_wc_SignCert_hash_devId),            \
    TEST_DECL_GROUP("asn", test_wc_ParseCert_CaSelfSigned),         \
    TEST_DECL_GROUP("asn", test_ParseCert_ecc_leaf_bad_point),      \
    TEST_DECL_GROUP("asn", test_ParseCert_rsa_leaf_bad_key),        \
    TEST_DECL_GROUP("asn", test_ParseCert_ed25519_leaf_bad_key),    \
    TEST_DECL_GROUP("asn", test_ParseCert_ed448_leaf_bad_key),      \
    TEST_DECL_GROUP("asn", test_ParseCert_mldsa_leaf_bad_key),      \
    TEST_DECL_GROUP("asn", test_ParseCert_slhdsa_leaf_bad_key),     \
    TEST_DECL_GROUP("asn", test_ParseCert_mlkem_leaf_bad_key),      \
    TEST_DECL_GROUP("asn", test_ParseCert_lms_leaf_bad_key),        \
    TEST_DECL_GROUP("asn", test_ParseCert_xmss_leaf_bad_key),       \
    TEST_DECL_GROUP("asn", test_ParseCert_falcon_leaf_bad_key),     \
    TEST_DECL_GROUP("asn", test_ParseCert_frodokem_leaf_bad_key),   \
    TEST_DECL_GROUP("asn", test_ParseCert_dsa_leaf_bad_key),        \
    TEST_DECL_GROUP("asn", test_dual_alg_verify_name),              \
    TEST_DECL_GROUP("asn", test_dual_alg_verify_name_pk_cb),        \
    TEST_DECL_GROUP("asn", test_dual_alg_alt_sig_pending),          \
    TEST_DECL_GROUP("asn", test_dual_alg_verify_name_find_pending), \
    TEST_DECL_GROUP("asn", test_dual_alg_alt_sig_pending_msg),      \
    TEST_DECL_GROUP("asn", test_wc_KeyPemToDer_EncPkcs8NoPkcs8),    \
    TEST_DECL_GROUP("asn", test_wc_DecryptPKCS8Key_pbes1Md5Des),    \
    TEST_DECL_GROUP("asn", test_dual_alg_pss_alt_sig),              \
    TEST_DECL_GROUP("asn", test_dual_alg_partial_alt_exts),         \
    TEST_DECL_GROUP("asn", test_wc_MakeCRL_ex2)

#endif /* WOLFCRYPT_TEST_ASN_H */
