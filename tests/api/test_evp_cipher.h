/* test_evp_cipher.h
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

#ifndef WOLFCRYPT_TEST_EVP_CIPHER_H
#define WOLFCRYPT_TEST_EVP_CIPHER_H

#include <tests/api/api_decl.h>

int test_wolfSSL_EVP_CIPHER_CTX(void);
int test_wolfSSL_EVP_CIPHER_CTX_iv_length(void);
int test_wolfSSL_EVP_CIPHER_CTX_key_length(void);
int test_wolfSSL_EVP_CIPHER_CTX_set_iv(void);
int test_wolfSSL_SetInternalIV_aes_ctr(void);
int test_wolfSSL_EVP_get_cipherbynid(void);
int test_wolfSSL_EVP_CIPHER_block_size(void);
int test_wolfSSL_EVP_CIPHER_iv_length(void);
int test_wolfSSL_EVP_CipherUpdate_Null(void);
int test_wolfSSL_EVP_DecryptUpdate_partial(void);
int test_wolfSSL_EVP_CIPHER_type_string(void);
int test_wolfSSL_EVP_BytesToKey(void);
int test_wolfSSL_EVP_Cipher_extra(void);
int test_wolfSSL_EVP_X_STATE(void);
int test_wolfSSL_EVP_X_STATE_LEN(void);
int test_wolfSSL_EVP_aes_256_gcm(void);
int test_wolfSSL_EVP_aes_192_gcm(void);
int test_wolfSSL_EVP_aes_128_gcm(void);
int test_evp_cipher_aes_gcm(void);
int test_evp_cipher_aes_gcm_tag_len(void);
int test_evp_cipher_aes_gcm_iv_fixed(void);
int test_evp_cipher_aes_gcm_used_iv(void);
int test_evp_cipher_aes_ccm_iv_gen(void);
int test_evp_cipher_aead_iv_fixed_tag_len(void);
int test_wolfssl_EVP_aes_gcm(void);
int test_wolfssl_EVP_aes_gcm_AAD_2_parts(void);
int test_wolfssl_EVP_aes_gcm_zeroLen(void);
int test_wolfSSL_EVP_aes_256_ccm(void);
int test_wolfSSL_EVP_aes_192_ccm(void);
int test_wolfSSL_EVP_aes_128_ccm(void);
int test_evp_cipher_aes_ccm_message_iv(void);
int test_evp_cipher_aes_ccm_iv_lifecycle(void);
int test_evp_cipher_aes_ccm_update_msg(void);
int test_wolfssl_EVP_aes_ccm(void);
int test_wolfssl_EVP_aes_ccm_zeroLen(void);
int test_wolfssl_EVP_chacha20(void);
int test_wolfssl_EVP_chacha20_counter_carry(void);
int test_wolfssl_EVP_chacha20_poly1305(void);
int test_wolfssl_EVP_aria_gcm(void);
int test_evp_cipher_aria_gcm_iv_required(void);
int test_evp_cipher_aria_gcm_message_iv(void);
int test_wolfssl_EVP_aria_gcm_iv_gen(void);
int test_wolfssl_EVP_aria_gcm_cipher_aad(void);
int test_wolfssl_EVP_aria_gcm_used_iv(void);
int test_evp_cipher_aria_gcm_exact_buffers(void);
int test_evp_cipher_aead_iv_gen_state(void);
int test_wolfssl_EVP_sm4_ecb(void);
int test_wolfssl_EVP_sm4_cbc(void);
int test_wolfssl_EVP_sm4_ctr(void);
int test_wolfssl_EVP_sm4_iv(void);
int test_wolfssl_EVP_sm4_aead_iv_gen(void);
int test_evp_cipher_sm4_gcm_message_iv(void);
int test_wolfssl_EVP_sm4_gcm_zeroLen(void);
int test_wolfssl_EVP_sm4_gcm(void);
int test_evp_cipher_sm4_ccm_message_iv(void);
int test_wolfssl_EVP_sm4_ccm_zeroLen(void);
int test_wolfssl_EVP_sm4_ccm(void);
int test_wolfSSL_EVP_rc4(void);
int test_wolfSSL_EVP_enc_null(void);
int test_wolfSSL_EVP_rc2_cbc(void);
int test_wolfSSL_EVP_mdc2(void);
int test_wolfSSL_EVP_des_ede3_ecb_no_key(void);
int test_wolfSSL_EVP_Cipher_des_cbc_error(void);
int test_evp_cipher_pkcs7_pad_zero(void);
int test_evp_cipher_aead_cipher_final(void);
int test_evp_cipher_aead_cipher_reuse(void);
int test_evp_cipher_aead_empty_seal(void);
int test_evp_cipher_aead_final_null_out(void);
int test_evp_cipher_aes_gcm_final_size(void);
int test_evp_cipher_ctr_null_iv(void);
int test_evp_cipher_aead_aad_overflow(void);
int test_evp_cipher_update_chunked_bound(void);
int test_evp_cipher_update_no_padding_buffered(void);
int test_evp_cipher_cfb1_length_overflow(void);
int test_evp_cipher_init_change_cipher(void);
int test_evp_cipher_aead_reinit_new_message(void);
int test_evp_cipher_aes_xts_devid(void);
int test_wolfssl_EVP_cipher_reinit(void);
int test_wolfssl_EVP_cipher_name_copy(void);
int test_wolfssl_EVP_cipher_switch_reinit(void);
int test_wolfssl_EVP_chacha20_poly1305_key_free(void);
int test_wolfssl_EVP_CIPHER_CTX_init_wipes(void);
int test_wolfSSL_EVP_get_cipherbyname_names(void);

#define TEST_EVP_CIPHER_DECLS                                               \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_CTX),             \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_CTX_iv_length),   \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_CTX_key_length),  \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_CTX_set_iv),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_SetInternalIV_aes_ctr),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_get_cipherbynid),        \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_block_size),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_iv_length),       \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CipherUpdate_Null),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_DecryptUpdate_partial),  \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_CIPHER_type_string),     \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_BytesToKey),             \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_Cipher_extra),           \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_X_STATE),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_X_STATE_LEN),            \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_aes_256_gcm),            \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_aes_192_gcm),            \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_aes_128_gcm),            \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_gcm),                 \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_gcm_tag_len),         \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_gcm_iv_fixed),        \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_gcm_used_iv),         \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_ccm_iv_gen),          \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_iv_fixed_tag_len),   \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aes_gcm),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aes_gcm_AAD_2_parts),    \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aes_gcm_zeroLen),        \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_aes_256_ccm),            \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_aes_192_ccm),            \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_aes_128_ccm),            \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_ccm_message_iv),      \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_ccm_iv_lifecycle),    \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_ccm_update_msg),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aes_ccm),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aes_ccm_zeroLen),        \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_chacha20),               \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_chacha20_counter_carry), \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_chacha20_poly1305),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aria_gcm),               \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aria_gcm_iv_required),    \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aria_gcm_message_iv),     \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aria_gcm_iv_gen),        \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aria_gcm_cipher_aad),    \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_aria_gcm_used_iv),       \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aria_gcm_exact_buffers), \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_iv_gen_state),       \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_ecb),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_cbc),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_ctr),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_iv),                 \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_aead_iv_gen),        \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_sm4_gcm_message_iv),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_gcm_zeroLen),        \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_gcm),                \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_sm4_ccm_message_iv),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_ccm_zeroLen),        \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_sm4_ccm),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_rc4),                    \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_enc_null),               \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_rc2_cbc),                \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_mdc2),                  \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_des_ede3_ecb_no_key),    \
    TEST_DECL_GROUP("evp_cipher", test_wolfSSL_EVP_Cipher_des_cbc_error),   \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_pkcs7_pad_zero),           \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_cipher_final),     \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_cipher_reuse),     \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_empty_seal),      \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_final_null_out),    \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_gcm_final_size),     \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_ctr_null_iv),            \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_aad_overflow),      \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_update_chunked_bound),   \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_update_no_padding_buffered), \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_cfb1_length_overflow),   \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_init_change_cipher),    \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aead_reinit_new_message), \
    TEST_DECL_GROUP("evp_cipher", test_evp_cipher_aes_xts_devid),         \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_cipher_reinit),         \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_cipher_name_copy),      \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_cipher_switch_reinit),  \
    TEST_DECL_GROUP("evp_cipher",                                          \
        test_wolfssl_EVP_chacha20_poly1305_key_free),                      \
    TEST_DECL_GROUP("evp_cipher", test_wolfssl_EVP_CIPHER_CTX_init_wipes),  \
    TEST_DECL_GROUP("evp_cipher",                                          \
        test_wolfSSL_EVP_get_cipherbyname_names)

#endif /* WOLFCRYPT_TEST_EVP_CIPHER_H */
