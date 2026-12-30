/* test_ecc.h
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

#ifndef WOLFCRYPT_TEST_ECC_H
#define WOLFCRYPT_TEST_ECC_H

#include <tests/api/api_decl.h>

int test_wc_ecc_get_curve_size_from_name(void);
int test_wc_ecc_get_curve_id_from_name(void);
int test_wc_ecc_get_curve_id_from_params(void);
int test_wc_ecc_get_curve_id_from_params_all(void);
int test_wc_ecc_get_curve_id_from_dp_params(void);
int test_wc_ecc_make_key(void);
int test_wc_ecc_init(void);
int test_wc_ecc_check_key(void);
int test_wc_ecc_check_key_zeroizes_priv(void);
int test_wc_ecc_check_key_invalid_pubkey(void);
int test_wc_ecc_sp_pubkey_range(void);
int test_wc_ecc_get_generator(void);
int test_wc_ecc_size(void);
int test_wc_ecc_params(void);
int test_wc_ecc_signVerify_hash(void);
int test_wc_ecc_cracen_hash_truncation(void);
int test_wc_ecc_cracen_blind_k(void);
int test_wc_ecc_deterministic_hash_type(void);
int test_wc_ecc_shared_secret(void);
int test_wc_ecc_shared_secret_custom_curve_match(void);
int test_wc_ecc_order_wider_than_field(void);
int test_wc_ecc_shared_secret_at_infinity(void);
int test_wc_ecc_shared_secret_x_zero(void);
int test_wc_ecc_shared_secret_cofactor_curve(void);
int test_wc_ecc_shared_secret_p521_carry(void);
int test_wc_ecc_shared_secret_unreduced_norm(void);
int test_wc_ecc_verify_hash_unreduced_norm(void);
int test_wc_ecc_shared_secret_add_sub_neg(void);
int test_wc_ecc_verify_hash_add_sub_neg(void);
int test_wc_ecc_shared_secret_ex_peer_point(void);
int test_wc_ecc_shared_secret_size_bounds(void);
int test_wc_ecc_export_x963(void);
int test_wc_ecc_export_x963_ex(void);
int test_wc_ecc_import_x963(void);
int test_wc_ecc_import_compressed_sqrt(void);
int test_wc_ecc_import_compressed_composite(void);
int test_wc_ecc_import_x963_off_curve(void);
int test_wc_ecc_import_x963_oversized(void);
int test_ecc_check_privkey_gen_DecisionCoverage(void);
int test_wc_ecc_import_point_der_ex_DecisionCoverage(void);
int test_ecc_import_x963_custom_DecisionCoverage(void);
int test_wc_ecc_import_x963_non_canonical(void);
int test_wc_ecc_import_private_key(void);
int test_wc_ecc_make_pub_order_minus_1(void);
int test_wc_ecc_fp_cached_matches_uncached(void);
int test_wc_ecc_export_private_only(void);
int test_wc_ecc_export_private_only_fixed_width(void);
int test_wc_ecc_rs_to_sig(void);
int test_wc_ecc_import_raw(void);
int test_wc_ecc_import_privkey_range(void);
int test_wc_ecc_import_unsigned(void);
int test_wc_ecc_sig_size(void);
int test_wc_ecc_ctx_new(void);
int test_wc_ecc_ctx_reset(void);
int test_wc_ecc_ctx_set_peer_salt(void);
int test_wc_ecc_ctx_set_info(void);
int test_wc_ecc_ctx_getters(void);
int test_wc_ecc_encryptDecrypt(void);
int test_wc_ecc_decrypt_pubkey_preserved(void);
int test_wc_ecc_ecies_gcm(void);
int test_wc_ecc_ecies_gcm_no_rng(void);
int test_wc_ecc_ecies_cryptocb(void);
int test_wc_ecc_ecies_devid_not_inherited(void);
int test_wc_ecc_ecies_ctx_devid_steps(void);
int test_wc_ecc_ecies_find_cb(void);
int test_wc_ecc_del_point(void);
int test_wc_ecc_pointFns(void);
int test_wc_ecc_shared_secret_ssh(void);
int test_wc_ecc_verify_hash_ex(void);
int test_wc_ecc_verify_hash_ex_nonblock_resume_r(void);
int test_wc_ecc_shared_secret_nonblock_reset(void);
int test_wc_ecc_nonblock_restart(void);
int test_wc_ecc_mulmod(void);
int test_wc_ecc_mulmod_unreduced(void);
int test_wc_ecc_mulmod_k_len(void);
int test_wc_ecc_mulmod_zero(void);
int test_wc_ecc_mul2add_wide_scalar(void);
int test_wc_ecc_mulmod_negative(void);
int test_wc_ecc_mulmod_curves(void);
int test_wc_ecc_mulmod_projective(void);
int test_wc_ecc_is_valid_idx(void);
int test_wc_ecc_get_curve_id_from_oid(void);
int test_wc_ecc_sig_size_calc(void);
int test_wc_EccPrivateKeyToDer(void);
int test_wc_ecc_gen_k_boundaries(void);
int test_wc_EccDecisionCoverage(void);
int test_wc_EccDecisionCoverage2(void);
int test_wc_EccDecisionCoverage3(void);
int test_wc_EccDecisionCoverage4(void);
int test_wc_EccPublicKeyDecode_explicit_curve_size(void);
int test_wc_EccPublicKeyDecode_specifiedOverflow(void);
int test_wc_ecc_make_key_id_dev(void);
int test_wc_ecc_fp_cache_curve_binding(void);

#define TEST_ECC_DECLS                                                  \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_curve_size_from_name),       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_curve_id_from_name),         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_curve_id_from_params),       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_curve_id_from_params_all),   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_curve_id_from_dp_params),    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_make_key),                       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_init),                           \
    TEST_DECL_GROUP("ecc", test_wc_ecc_check_key),                      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_check_key_zeroizes_priv),        \
    TEST_DECL_GROUP("ecc", test_wc_ecc_check_key_invalid_pubkey),       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_sp_pubkey_range),               \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_generator),                  \
    TEST_DECL_GROUP("ecc", test_wc_ecc_size),                           \
    TEST_DECL_GROUP("ecc", test_wc_ecc_params),                         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_signVerify_hash),                \
    TEST_DECL_GROUP("ecc", test_wc_ecc_cracen_hash_truncation),         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_cracen_blind_k),                 \
    TEST_DECL_GROUP("ecc", test_wc_ecc_deterministic_hash_type),        \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret),                  \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_custom_curve_match), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_order_wider_than_field),         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_at_infinity),      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_x_zero),           \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_cofactor_curve),   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_p521_carry),       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_unreduced_norm),   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_verify_hash_unreduced_norm),     \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_add_sub_neg),      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_verify_hash_add_sub_neg),        \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_ex_peer_point),    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_size_bounds),      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_export_x963),                    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_export_x963_ex),                 \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_x963),                    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_compressed_sqrt),         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_compressed_composite),    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_x963_off_curve),          \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_x963_oversized),          \
    TEST_DECL_GROUP("ecc", test_ecc_check_privkey_gen_DecisionCoverage), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_point_der_ex_DecisionCoverage), \
    TEST_DECL_GROUP("ecc", test_ecc_import_x963_custom_DecisionCoverage), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_x963_non_canonical),      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_private_key),             \
    TEST_DECL_GROUP("ecc", test_wc_ecc_make_pub_order_minus_1),         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_fp_cached_matches_uncached), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_export_private_only),            \
    TEST_DECL_GROUP("ecc", test_wc_ecc_export_private_only_fixed_width), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_rs_to_sig),                      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_raw),                     \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_privkey_range),           \
    TEST_DECL_GROUP("ecc", test_wc_ecc_import_unsigned),                \
    TEST_DECL_GROUP("ecc", test_wc_ecc_sig_size),                       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ctx_new),                        \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ctx_reset),                      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ctx_set_peer_salt),              \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ctx_set_info),                   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ctx_getters),                    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_encryptDecrypt),                 \
    TEST_DECL_GROUP("ecc", test_wc_ecc_decrypt_pubkey_preserved),       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ecies_gcm),                      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ecies_gcm_no_rng),               \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ecies_cryptocb),                 \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ecies_devid_not_inherited),      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ecies_ctx_devid_steps),          \
    TEST_DECL_GROUP("ecc", test_wc_ecc_ecies_find_cb),                  \
    TEST_DECL_GROUP("ecc", test_wc_ecc_del_point),                      \
    TEST_DECL_GROUP("ecc", test_wc_ecc_pointFns),                       \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_ssh),              \
    TEST_DECL_GROUP("ecc", test_wc_ecc_verify_hash_ex),                 \
    TEST_DECL_GROUP("ecc", test_wc_ecc_verify_hash_ex_nonblock_resume_r), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_shared_secret_nonblock_reset),   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_nonblock_restart), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod),                         \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod_unreduced),               \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod_k_len),                   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod_zero),                    \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mul2add_wide_scalar),            \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod_negative),                \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod_curves),                  \
    TEST_DECL_GROUP("ecc", test_wc_ecc_mulmod_projective),              \
    TEST_DECL_GROUP("ecc", test_wc_ecc_is_valid_idx),                   \
    TEST_DECL_GROUP("ecc", test_wc_ecc_get_curve_id_from_oid),          \
    TEST_DECL_GROUP("ecc", test_wc_ecc_sig_size_calc),                  \
    TEST_DECL_GROUP("ecc", test_wc_EccPrivateKeyToDer),                \
    TEST_DECL_GROUP("ecc", test_wc_ecc_gen_k_boundaries),              \
    TEST_DECL_GROUP("ecc", test_wc_EccDecisionCoverage),               \
    TEST_DECL_GROUP("ecc", test_wc_EccDecisionCoverage2),              \
    TEST_DECL_GROUP("ecc", test_wc_EccDecisionCoverage3),              \
    TEST_DECL_GROUP("ecc", test_wc_EccDecisionCoverage4),             \
    TEST_DECL_GROUP("ecc",                                          \
        test_wc_EccPublicKeyDecode_explicit_curve_size),            \
    TEST_DECL_GROUP("ecc", test_wc_EccPublicKeyDecode_specifiedOverflow), \
    TEST_DECL_GROUP("ecc", test_wc_ecc_make_key_id_dev),            \
    TEST_DECL_GROUP("ecc", test_wc_ecc_fp_cache_curve_binding)

#endif /* WOLFCRYPT_TEST_ECC_H */
