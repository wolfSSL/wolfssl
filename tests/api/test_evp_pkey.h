/* test_evp_pkey.h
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

#ifndef WOLFCRYPT_TEST_EVP_PKEY_H
#define WOLFCRYPT_TEST_EVP_PKEY_H

#include <tests/api/api_decl.h>

int test_wolfSSL_EVP_PKEY_CTX_new_id(void);
int test_wolfSSL_EVP_PKEY_CTX_set_rsa_keygen_bits(void);
int test_wolfSSL_QT_EVP_PKEY_CTX_free(void);
int test_wolfSSL_EVP_PKEY_up_ref(void);
int test_wolfSSL_EVP_PKEY_base_id(void);
int test_wolfSSL_EVP_PKEY_rsa_types(void);
int test_wolfSSL_EVP_PKEY_id(void);
int test_wolfSSL_EVP_PKEY_bits(void);
int test_wolfSSL_EVP_MD_pkey_type(void);
int test_wolfSSL_EVP_MD_hmac_signing(void);
int test_wolfSSL_EVP_DigestVerify_HMAC_zero_len_forgery(void);
int test_wolfSSL_EVP_PKEY_new_mac_key(void);
int test_wolfSSL_EVP_PKEY_hkdf(void);
int test_wolfSSL_EVP_PBE_scrypt(void);
int test_EVP_PKEY_cmp(void);
int test_wolfSSL_EVP_PKEY_dup(void);
int test_wolfSSL_EVP_PKEY_set1_get1_DSA(void);
int test_wolfSSL_EVP_PKEY_assign_get1_DSA(void);
int test_wolfSSL_EVP_PKEY_set1_get1_DSA_ref(void);
int test_wolfSSL_EVP_PKEY_set1_get1_EC_KEY (void);
int test_wolfSSL_EVP_PKEY_get0_EC_KEY(void);
int test_wolfSSL_EVP_PKEY_set1_get1_DH (void);
int test_wolfSSL_EVP_PKEY_assign(void);
int test_wolfSSL_EVP_PKEY_assign_DH(void);
int test_EVP_PKEY_rsa(void);
int test_EVP_PKEY_ec(void);
int test_wolfSSL_EVP_PKEY_missing_parameters(void);
int test_wolfSSL_EVP_PKEY_copy_parameters(void);
int test_wolfSSL_EVP_PKEY_paramgen(void);
int test_wolfSSL_EVP_PKEY_param_check(void);
int test_wolfSSL_EVP_PKEY_keygen_init(void);
int test_wolfSSL_EVP_PKEY_keygen(void);
int test_wolfSSL_EVP_PKEY_keygen_reuse(void);
int test_wolfSSL_EVP_PKEY_set1_EC_KEY_no_pkcs8(void);
int test_wolfSSL_EVP_PKEY_set1_shrinking_der(void);
int test_wolfSSL_EVP_PKEY_set1_oversized_pkcs8_header(void);
int test_wolfSSL_EVP_PKEY_pkcs8_header_bounds(void);
int test_wolfSSL_EVP_PKEY_get1_EC_KEY_reuse(void);
int test_wolfSSL_EVP_PKEY_keygen_dh_reuse(void);
int test_wolfSSL_EVP_PKEY_set1_EC_KEY_no_group(void);
int test_wolfSSL_EVP_PKEY_set1_EC_KEY_empty_use(void);
int test_wolfSSL_EVP_SignInit_ex(void);
int test_wolfSSL_EVP_PKEY_sign_verify_rsa(void);
int test_wolfSSL_EVP_PKEY_sign_verify_dsa(void);
int test_wolfSSL_EVP_PKEY_sign_dsa_digest_len(void);
int test_wolfSSL_EVP_PKEY_sign_verify_dsa_der(void);
int test_wolfSSL_i2d_PUBKEY_EC_private(void);
int test_wolfSSL_EVP_PKEY_sign_verify_ec(void);
int test_wolfSSL_EVP_PKEY_verify_dsa_len(void);
int test_wolfSSL_EVP_MD_rsa_signing(void);
int test_wc_RsaPSS_DigitalSignVerify(void);
int test_wolfSSL_EVP_MD_ecc_signing(void);
int test_wolfSSL_EVP_DigestSignFinal_ecc_size(void);
int test_wolfSSL_EVP_DigestSign(void);
int test_wolfSSL_EVP_DigestSign_ecc(void);
int test_wolfSSL_EVP_PKEY_encrypt(void);
int test_wolfSSL_EVP_PKEY_decrypt_outLen(void);
int test_wolfSSL_EVP_PKEY_encrypt_outLen(void);
int test_wolfSSL_EVP_PKEY_derive(void);
int test_wolfSSL_EVP_PKEY_print_public(void);
int test_wolfSSL_EVP_PKEY_ed25519(void);
int test_wolfSSL_CTX_use_PrivateKey_ed25519(void);
int test_wolfSSL_EVP_PKEY_ed448(void);
int test_wolfSSL_d2i_PUBKEY_mldsa_reuse(void);
int test_wolfSSL_d2i_PUBKEY_mldsa_raw(void);
int test_wolfSSL_d2i_PrivateKey_mldsa(void);
int test_wolfSSL_EVP_PKEY_x25519(void);
int test_wolfSSL_EVP_PKEY_x448(void);
int test_wolfSSL_EVP_PKEY_encoded_public_key(void);
int test_wolfSSL_d2i_PrivateKey_reuse_resets_state(void);
int test_wolfSSL_CTX_use_PrivateKey_pkcs8_repopulate(void);

#define TEST_EVP_PKEY_DECLS                                                    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_CTX_new_id),             \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_CTX_set_rsa_keygen_bits),\
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_QT_EVP_PKEY_CTX_free),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_up_ref),                 \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_base_id),                \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_rsa_types),              \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_id),                     \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_bits),                   \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_MD_pkey_type),                \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_MD_hmac_signing),             \
    TEST_DECL_GROUP("evp_pkey",                                                \
        test_wolfSSL_EVP_DigestVerify_HMAC_zero_len_forgery),                  \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_new_mac_key),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_hkdf),                   \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PBE_scrypt),                  \
    TEST_DECL_GROUP("evp_pkey", test_EVP_PKEY_cmp),                            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_dup),                    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_set1_get1_DSA),          \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_assign_get1_DSA),        \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_set1_get1_DSA_ref),      \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_set1_get1_EC_KEY),       \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_get0_EC_KEY),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_set1_get1_DH),           \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_assign),                 \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_assign_DH),              \
    TEST_DECL_GROUP("evp_pkey", test_EVP_PKEY_rsa),                            \
    TEST_DECL_GROUP("evp_pkey", test_EVP_PKEY_ec),                             \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_missing_parameters),     \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_copy_parameters),        \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_paramgen),               \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_param_check),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_keygen_init),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_keygen),                 \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_keygen_reuse),           \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_set1_EC_KEY_no_pkcs8),   \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_set1_shrinking_der),     \
    TEST_DECL_GROUP("evp_pkey",                                                \
        test_wolfSSL_EVP_PKEY_set1_oversized_pkcs8_header),                    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_pkcs8_header_bounds),    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_get1_EC_KEY_reuse),      \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_keygen_dh_reuse),        \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_SignInit_ex),                 \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_sign_verify_rsa),        \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_sign_verify_dsa),        \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_sign_dsa_digest_len),    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_sign_verify_dsa_der),    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_i2d_PUBKEY_EC_private),           \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_sign_verify_ec),         \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_verify_dsa_len),         \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_MD_rsa_signing),              \
    TEST_DECL_GROUP("evp_pkey", test_wc_RsaPSS_DigitalSignVerify),             \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_MD_ecc_signing),              \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_DigestSignFinal_ecc_size),    \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_DigestSign),                  \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_DigestSign_ecc),              \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_encrypt),                \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_decrypt_outLen),         \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_encrypt_outLen),         \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_derive),                 \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_print_public),           \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_ed25519),                \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_CTX_use_PrivateKey_ed25519),      \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_ed448),                  \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_d2i_PUBKEY_mldsa_reuse),          \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_d2i_PUBKEY_mldsa_raw),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_d2i_PrivateKey_mldsa),            \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_x25519),                 \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_x448),                   \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_EVP_PKEY_encoded_public_key),     \
    TEST_DECL_GROUP("evp_pkey", test_wolfSSL_d2i_PrivateKey_reuse_resets_state),\
    TEST_DECL_GROUP("evp_pkey",                                                \
        test_wolfSSL_CTX_use_PrivateKey_pkcs8_repopulate),                     \
    TEST_DECL_GROUP("evp_pkey",                                                \
        test_wolfSSL_EVP_PKEY_set1_EC_KEY_no_group),                     \
    TEST_DECL_GROUP("evp_pkey",                                                \
        test_wolfSSL_EVP_PKEY_set1_EC_KEY_empty_use)

#endif /* WOLFCRYPT_TEST_EVP_PKEY_H */
