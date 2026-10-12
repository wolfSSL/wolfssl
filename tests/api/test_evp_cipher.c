/* test_evp_cipher.c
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

#include <tests/unit.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/openssl/evp.h>
#include <tests/api/api.h>
#include <tests/api/test_evp_cipher.h>
#if defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION == 2)
    #include <wolfssl/wolfcrypt/wc_encrypt.h>
#endif


int test_wolfSSL_EVP_CIPHER_CTX(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    defined(OPENSSL_EXTRA)
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const EVP_CIPHER *init = EVP_aes_128_cbc();
    const EVP_CIPHER *test;
    byte key[AES_BLOCK_SIZE] = {0};
    byte iv[AES_BLOCK_SIZE] = {0};

    ExpectNotNull(ctx);
    wolfSSL_EVP_CIPHER_CTX_init(ctx);
    ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);
    test = EVP_CIPHER_CTX_cipher(ctx);
    ExpectTrue(init == test);
    ExpectIntEQ(EVP_CIPHER_nid(test), NID_aes_128_cbc);
    ExpectIntEQ(EVP_CIPHER_CTX_is_encrypting(ctx), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_encrypting(ctx), 1);
    ExpectIntEQ(EVP_CipherInit(ctx, NULL, key, iv, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_is_encrypting(ctx), 0);
    ExpectIntEQ(EVP_CIPHER_CTX_is_encrypting(NULL), 0);

    ExpectIntEQ(EVP_CIPHER_CTX_reset(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_reset(NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    EVP_CIPHER_CTX_free(ctx);
    /* test EVP_CIPHER_CTX_cleanup with NULL */
    ExpectIntEQ(EVP_CIPHER_CTX_cleanup(NULL), WOLFSSL_SUCCESS);
#endif /* !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_128 && OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_CIPHER_CTX_iv_length(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_AES) && defined(WOLFSSL_AES_128)
    /* This is large enough to be used for all key sizes */
    byte key[AES_256_KEY_SIZE] = {0};
    byte iv[AES_BLOCK_SIZE] = {0};
    int i;
    int nids[] = {
    #ifdef HAVE_AES_CBC
         NID_aes_128_cbc,
    #endif
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2))
    #ifdef HAVE_AESGCM
         NID_aes_128_gcm,
    #endif
    #endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION > 2 */
    #ifdef WOLFSSL_AES_COUNTER
         NID_aes_128_ctr,
    #endif
    #ifndef NO_DES3
         NID_des_cbc,
         NID_des_ede3_cbc,
    #endif
    };
    int iv_lengths[] = {
    #ifdef HAVE_AES_CBC
         AES_BLOCK_SIZE,
    #endif
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2))
    #ifdef HAVE_AESGCM
         GCM_NONCE_MID_SZ,
    #endif
    #endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION > 2 */
    #ifdef WOLFSSL_AES_COUNTER
         AES_BLOCK_SIZE,
    #endif
    #ifndef NO_DES3
         DES_BLOCK_SIZE,
         DES_BLOCK_SIZE,
    #endif
    };
    int nidsLen = (sizeof(nids)/sizeof(int));

    for (i = 0; i < nidsLen; i++) {
        const EVP_CIPHER* init = wolfSSL_EVP_get_cipherbynid(nids[i]);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        wolfSSL_EVP_CIPHER_CTX_init(ctx);

        ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_iv_length(ctx), iv_lengths[i]);

        EVP_CIPHER_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_CIPHER_CTX_key_length(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_AES) && defined(WOLFSSL_AES_128)
    byte key[AES_256_KEY_SIZE] = {0};
    byte iv[AES_BLOCK_SIZE] = {0};
    int i;
    int nids[] = {
    #ifdef HAVE_AES_CBC
        NID_aes_128_cbc,
        #ifdef WOLFSSL_AES_256
        NID_aes_256_cbc,
        #endif
    #endif
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2))
    #ifdef HAVE_AESGCM
        NID_aes_128_gcm,
        #ifdef WOLFSSL_AES_256
        NID_aes_256_gcm,
        #endif
    #endif
    #endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION > 2 */
    #ifdef WOLFSSL_AES_COUNTER
        NID_aes_128_ctr,
        #ifdef WOLFSSL_AES_256
        NID_aes_256_ctr,
        #endif
    #endif
    #ifndef NO_DES3
         NID_des_cbc,
         NID_des_ede3_cbc,
    #endif
    };
    int key_lengths[] = {
    #ifdef HAVE_AES_CBC
        AES_128_KEY_SIZE,
        #ifdef WOLFSSL_AES_256
        AES_256_KEY_SIZE,
        #endif
    #endif
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2))
    #ifdef HAVE_AESGCM
        AES_128_KEY_SIZE,
        #ifdef WOLFSSL_AES_256
        AES_256_KEY_SIZE,
        #endif
    #endif
    #endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION > 2 */
    #ifdef WOLFSSL_AES_COUNTER
        AES_128_KEY_SIZE,
        #ifdef WOLFSSL_AES_256
        AES_256_KEY_SIZE,
        #endif
    #endif
    #ifndef NO_DES3
         DES_KEY_SIZE,
         DES3_KEY_SIZE,
    #endif
    };
    int nidsLen = (sizeof(nids)/sizeof(int));

    for (i = 0; i < nidsLen; i++) {
        const EVP_CIPHER *init = wolfSSL_EVP_get_cipherbynid(nids[i]);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        wolfSSL_EVP_CIPHER_CTX_init(ctx);

        ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_key_length(ctx), key_lengths[i]);

        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_key_length(ctx, key_lengths[i]),
            WOLFSSL_SUCCESS);

        EVP_CIPHER_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_CIPHER_CTX_set_iv(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && !defined(NO_DES3) && defined(OPENSSL_ALL)
    int ivLen, keyLen;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
#ifdef HAVE_AESGCM
    byte key[AES_128_KEY_SIZE] = {0};
    byte iv[AES_BLOCK_SIZE] = {0};
    const EVP_CIPHER *init = EVP_aes_128_gcm();
#else
    byte key[DES3_KEY_SIZE] = {0};
    byte iv[DES_BLOCK_SIZE] = {0};
    const EVP_CIPHER *init = EVP_des_ede3_cbc();
#endif

    wolfSSL_EVP_CIPHER_CTX_init(ctx);
    ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);

    ivLen = wolfSSL_EVP_CIPHER_CTX_iv_length(ctx);
    keyLen = wolfSSL_EVP_CIPHER_CTX_key_length(ctx);

    /* Bad cases */
    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_iv(NULL, iv, ivLen),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_iv(ctx, NULL, ivLen),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_iv(ctx, iv, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_iv(NULL, NULL, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_iv(ctx, iv, keyLen),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Good case */
    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_set_iv(ctx, iv, ivLen), 1);

    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* An IV loaded with wolfSSL_SetInternalIV() after a partial AES-CTR block
 * must start a new key stream. */
int test_wolfSSL_SetInternalIV_aes_ctr(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_COUNTER) && defined(WOLFSSL_AES_128)
    const byte key[AES_128_KEY_SIZE] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const byte iv[AES_BLOCK_SIZE] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    const byte iv2[AES_BLOCK_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const byte msg[2 * AES_BLOCK_SIZE] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
    };
    byte expected[sizeof(msg)];
    byte out[sizeof(msg)];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz = 0;

    XMEMSET(expected, 0, sizeof(expected));
    XMEMSET(out, 0, sizeof(out));

    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv2),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, expected, &outSz, msg, sizeof(msg)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(msg));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outSz, msg, 5), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 5);
    if (ctx != NULL) {
        XMEMCPY(ctx->iv, iv2, sizeof(iv2));
    }
    ExpectIntEQ(wolfSSL_SetInternalIV(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outSz, msg, sizeof(msg)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(msg));
    ExpectBufEQ(out, expected, sizeof(expected));
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_get_cipherbynid(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
#ifndef NO_AES
    const WOLFSSL_EVP_CIPHER* c;

    c = wolfSSL_EVP_get_cipherbynid(419);
    #if (defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)) && \
         defined(WOLFSSL_AES_128)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_128_CBC", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(423);
    #if (defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)) && \
         defined(WOLFSSL_AES_192)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_192_CBC", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(427);
    #if (defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)) && \
         defined(WOLFSSL_AES_256)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_256_CBC", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(904);
    #if defined(WOLFSSL_AES_COUNTER) && defined(WOLFSSL_AES_128)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_128_CTR", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(905);
    #if defined(WOLFSSL_AES_COUNTER) && defined(WOLFSSL_AES_192)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_192_CTR", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(906);
    #if defined(WOLFSSL_AES_COUNTER) && defined(WOLFSSL_AES_256)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_256_CTR", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(418);
    #if defined(HAVE_AES_ECB) && defined(WOLFSSL_AES_128)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_128_ECB", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(422);
    #if defined(HAVE_AES_ECB) && defined(WOLFSSL_AES_192)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_192_ECB", c));
    #else
        ExpectNull(c);
    #endif

    c = wolfSSL_EVP_get_cipherbynid(426);
    #if defined(HAVE_AES_ECB) && defined(WOLFSSL_AES_256)
        ExpectNotNull(c);
        ExpectNotNull(XSTRCMP("EVP_AES_256_ECB", c));
    #else
        ExpectNull(c);
    #endif
#endif /* !NO_AES */

#ifndef NO_DES3
    ExpectNotNull(XSTRCMP("EVP_DES_CBC", wolfSSL_EVP_get_cipherbynid(31)));
#ifdef WOLFSSL_DES_ECB
    ExpectNotNull(XSTRCMP("EVP_DES_ECB", wolfSSL_EVP_get_cipherbynid(29)));
#endif
    ExpectNotNull(XSTRCMP("EVP_DES_EDE3_CBC", wolfSSL_EVP_get_cipherbynid(44)));
#ifdef WOLFSSL_DES_ECB
    ExpectNotNull(XSTRCMP("EVP_DES_EDE3_ECB", wolfSSL_EVP_get_cipherbynid(33)));
#endif
#endif /* !NO_DES3 */

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    ExpectNotNull(XSTRCMP("EVP_CHACHA20_POLY13O5", EVP_get_cipherbynid(1018)));
#endif

    /* test for nid is out of range */
    ExpectNull(wolfSSL_EVP_get_cipherbynid(1));
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_CIPHER_block_size(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
#ifdef HAVE_AES_CBC
    #ifdef WOLFSSL_AES_128
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_128_cbc()), AES_BLOCK_SIZE);
    #endif
    #ifdef WOLFSSL_AES_192
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_192_cbc()), AES_BLOCK_SIZE);
    #endif
    #ifdef WOLFSSL_AES_256
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_256_cbc()), AES_BLOCK_SIZE);
    #endif
#endif

#ifdef HAVE_AESGCM
    #ifdef WOLFSSL_AES_128
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_128_gcm()), 1);
    #endif
    #ifdef WOLFSSL_AES_192
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_192_gcm()), 1);
    #endif
    #ifdef WOLFSSL_AES_256
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_256_gcm()), 1);
    #endif
#endif

#ifdef HAVE_AESCCM
    #ifdef WOLFSSL_AES_128
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_128_ccm()), 1);
    #endif
    #ifdef WOLFSSL_AES_192
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_192_ccm()), 1);
    #endif
    #ifdef WOLFSSL_AES_256
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_256_ccm()), 1);
    #endif
#endif

#ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_128_ctr()), 1);
    #endif
    #ifdef WOLFSSL_AES_192
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_192_ctr()), 1);
    #endif
    #ifdef WOLFSSL_AES_256
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_256_ctr()), 1);
    #endif
#endif

#ifdef HAVE_AES_ECB
    #ifdef WOLFSSL_AES_128
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_128_ecb()), AES_BLOCK_SIZE);
    #endif
    #ifdef WOLFSSL_AES_192
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_192_ecb()), AES_BLOCK_SIZE);
    #endif
    #ifdef WOLFSSL_AES_256
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_256_ecb()), AES_BLOCK_SIZE);
    #endif
#endif

#ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_128_ofb()), 1);
    #endif
    #ifdef WOLFSSL_AES_192
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_192_ofb()), 1);
    #endif
    #ifdef WOLFSSL_AES_256
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_aes_256_ofb()), 1);
    #endif
#endif

#ifndef NO_RC4
    ExpectIntEQ(EVP_CIPHER_block_size(wolfSSL_EVP_rc4()), 1);
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    ExpectIntEQ(EVP_CIPHER_block_size(wolfSSL_EVP_chacha20_poly1305()), 1);
#endif

#ifdef WOLFSSL_SM4_ECB
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_sm4_ecb()), SM4_BLOCK_SIZE);
#endif
#ifdef WOLFSSL_SM4_CBC
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_sm4_cbc()), SM4_BLOCK_SIZE);
#endif
#ifdef WOLFSSL_SM4_CTR
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_sm4_ctr()), 1);
#endif
#ifdef WOLFSSL_SM4_GCM
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_sm4_gcm()), 1);
#endif
#ifdef WOLFSSL_SM4_CCM
    ExpectIntEQ(EVP_CIPHER_block_size(EVP_sm4_ccm()), 1);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_CIPHER_iv_length(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    int nids[] = {
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
        NID_aes_128_cbc,
    #endif
    #ifdef WOLFSSL_AES_192
        NID_aes_192_cbc,
    #endif
    #ifdef WOLFSSL_AES_256
        NID_aes_256_cbc,
    #endif
    #endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2))
    #ifdef HAVE_AESGCM
        #ifdef WOLFSSL_AES_128
            NID_aes_128_gcm,
        #endif
        #ifdef WOLFSSL_AES_192
            NID_aes_192_gcm,
        #endif
        #ifdef WOLFSSL_AES_256
            NID_aes_256_gcm,
        #endif
    #endif /* HAVE_AESGCM */
    #endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION > 2 */
    #ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
         NID_aes_128_ctr,
    #endif
    #ifdef WOLFSSL_AES_192
        NID_aes_192_ctr,
    #endif
    #ifdef WOLFSSL_AES_256
        NID_aes_256_ctr,
    #endif
    #endif
    #ifndef NO_DES3
         NID_des_cbc,
         NID_des_ede3_cbc,
    #endif
    #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
         NID_chacha20_poly1305,
    #endif
    #ifdef WOLFSSL_AES_CFB
    #ifdef WOLFSSL_AES_128
        NID_aes_128_cfb128,
    #endif
    #ifdef WOLFSSL_AES_192
        NID_aes_192_cfb128,
    #endif
    #ifdef WOLFSSL_AES_256
        NID_aes_256_cfb128,
    #endif
    #endif /* WOLFSSL_AES_CFB */
    #ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
        NID_aes_128_ofb,
    #endif
    #ifdef WOLFSSL_AES_192
        NID_aes_192_ofb,
    #endif
    #ifdef WOLFSSL_AES_256
        NID_aes_256_ofb,
    #endif
    #endif /* WOLFSSL_AES_OFB */
    };
    int iv_lengths[] = {
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_192
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_256
            AES_BLOCK_SIZE,
    #endif
    #endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2))
    #ifdef HAVE_AESGCM
        #ifdef WOLFSSL_AES_128
            GCM_NONCE_MID_SZ,
        #endif
        #ifdef WOLFSSL_AES_192
            GCM_NONCE_MID_SZ,
        #endif
        #ifdef WOLFSSL_AES_256
            GCM_NONCE_MID_SZ,
        #endif
    #endif /* HAVE_AESGCM */
    #endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION > 2 */
    #ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_192
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_256
            AES_BLOCK_SIZE,
    #endif
    #endif
    #ifndef NO_DES3
            DES_BLOCK_SIZE,
            DES_BLOCK_SIZE,
    #endif
    #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            CHACHA20_POLY1305_AEAD_IV_SIZE,
    #endif
    #ifdef WOLFSSL_AES_CFB
    #ifdef WOLFSSL_AES_128
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_192
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_256
            AES_BLOCK_SIZE,
    #endif
    #endif /* WOLFSSL_AES_CFB */
    #ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_192
            AES_BLOCK_SIZE,
    #endif
    #ifdef WOLFSSL_AES_256
            AES_BLOCK_SIZE,
    #endif
    #endif /* WOLFSSL_AES_OFB */
    };
    int i;
    int nidsLen = (sizeof(nids)/sizeof(int));

    for (i = 0; i < nidsLen; i++) {
        const EVP_CIPHER *c = EVP_get_cipherbynid(nids[i]);
        ExpectIntEQ(EVP_CIPHER_iv_length(c), iv_lengths[i]);
    }
#endif
    return EXPECT_RESULT();
}

/* Test for NULL_CIPHER_TYPE in wolfSSL_EVP_CipherUpdate() */
int test_wolfSSL_EVP_CipherUpdate_Null(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
    WOLFSSL_EVP_CIPHER_CTX* ctx;
    const char* testData = "Test NULL cipher data";
    unsigned char output[100];
    int outputLen = 0;
    int testDataLen = (int)XSTRLEN(testData);

    /* Create and initialize the cipher context */
    ctx = wolfSSL_EVP_CIPHER_CTX_new();
    ExpectNotNull(ctx);

    /* Initialize with NULL cipher */
    ExpectIntEQ(wolfSSL_EVP_CipherInit_ex(ctx, wolfSSL_EVP_enc_null(),
                                         NULL, NULL, NULL, 1), WOLFSSL_SUCCESS);

    /* Test encryption (which should just copy the data) */
    ExpectIntEQ(wolfSSL_EVP_CipherUpdate(ctx, output, &outputLen,
                                        (const unsigned char*)testData,
                                        testDataLen), WOLFSSL_SUCCESS);

    /* Verify output length matches input length */
    ExpectIntEQ(outputLen, testDataLen);

    /* Verify output data matches input data (no encryption occurred) */
    ExpectIntEQ(XMEMCMP(output, testData, testDataLen), 0);

    /* Clean up */
    wolfSSL_EVP_CIPHER_CTX_free(ctx);
#endif /* OPENSSL_EXTRA */

    return EXPECT_RESULT();
}

/* Decrypting with padding in parts must never write more than
 * inl + block_size bytes into out. */
int test_wolfSSL_EVP_DecryptUpdate_partial(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128)
    WOLFSSL_EVP_CIPHER_CTX* ctx = NULL;
    const byte key[16] = { 0 };
    const byte iv[16] = { 0 };
    byte plain[70];
    byte cipher[80];
    byte dec[96];
    byte out[96];
    int cipherLen = 0;
    int decLen = 0;
    int outl = 0;
    int i;
    /* Part sizes that leave a held back block next to buffered bytes. */
    const int parts[] = { 3, 16, 3, 29, 16, 8, 5 };
    int off = 0;

    for (i = 0; i < (int)sizeof(plain); i++)
        plain[i] = (byte)i;

    ExpectNotNull(ctx = wolfSSL_EVP_CIPHER_CTX_new());
    ExpectIntEQ(wolfSSL_EVP_CipherInit_ex(ctx, wolfSSL_EVP_aes_128_cbc(),
        NULL, key, iv, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_CipherUpdate(ctx, cipher, &outl, plain,
        (int)sizeof(plain)), WOLFSSL_SUCCESS);
    cipherLen = outl;
    ExpectIntEQ(wolfSSL_EVP_CipherFinal(ctx, cipher + cipherLen, &outl),
        WOLFSSL_SUCCESS);
    cipherLen += outl;
    ExpectIntEQ(cipherLen, 80);

    ExpectIntEQ(wolfSSL_EVP_CipherInit_ex(ctx, wolfSSL_EVP_aes_128_cbc(),
        NULL, key, iv, 0), WOLFSSL_SUCCESS);
    for (i = 0; i < (int)(sizeof(parts) / sizeof(parts[0])); i++) {
        int inl = parts[i];
        int j;

        XMEMSET(out, 0xAA, sizeof(out));
        ExpectIntEQ(wolfSSL_EVP_CipherUpdate(ctx, out, &outl, cipher + off,
            inl), WOLFSSL_SUCCESS);
        ExpectIntLE(outl, inl + 16);
        /* Nothing written past inl + block_size. */
        for (j = inl + 16; j < (int)sizeof(out); j++)
            ExpectIntEQ(out[j], 0xAA);
        ExpectIntLE(decLen + outl, (int)sizeof(dec));
        if (EXPECT_SUCCESS())
            XMEMCPY(dec + decLen, out, (size_t)outl);
        decLen += outl;
        off += inl;
    }
    ExpectIntEQ(off, cipherLen);
    ExpectIntEQ(wolfSSL_EVP_CipherFinal(ctx, out, &outl), WOLFSSL_SUCCESS);
    ExpectIntLE(decLen + outl, (int)sizeof(dec));
    if (EXPECT_SUCCESS())
        XMEMCPY(dec + decLen, out, (size_t)outl);
    decLen += outl;
    ExpectIntEQ(decLen, (int)sizeof(plain));
    ExpectBufEQ(dec, plain, sizeof(plain));

    wolfSSL_EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test for wolfSSL_EVP_CIPHER_type_string() */
int test_wolfSSL_EVP_CIPHER_type_string(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
    const char* cipherStr;

    /* Test with valid cipher types */
#ifdef HAVE_AES_CBC
    #ifdef WOLFSSL_AES_128
    cipherStr = wolfSSL_EVP_CIPHER_type_string(WC_AES_128_CBC_TYPE);
    ExpectNotNull(cipherStr);
    ExpectStrEQ(cipherStr, "AES-128-CBC");
    #endif
#endif

#ifndef NO_DES3
    cipherStr = wolfSSL_EVP_CIPHER_type_string(WC_DES_CBC_TYPE);
    ExpectNotNull(cipherStr);
    ExpectStrEQ(cipherStr, "DES-CBC");
#endif

    /* Test with NULL cipher type */
    cipherStr = wolfSSL_EVP_CIPHER_type_string(WC_NULL_CIPHER_TYPE);
    ExpectNotNull(cipherStr);
    ExpectStrEQ(cipherStr, "NULL");

    /* Test with invalid cipher type */
    cipherStr = wolfSSL_EVP_CIPHER_type_string(0xFFFF);
    ExpectNull(cipherStr);
#endif /* OPENSSL_EXTRA */

    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_BytesToKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(OPENSSL_ALL) && \
    defined(WOLFSSL_ENCRYPTED_KEYS) && !defined(NO_PWDBASED) && \
    defined(WOLFSSL_AES_128)
    byte                key[AES_BLOCK_SIZE] = {0};
    byte                iv[AES_BLOCK_SIZE] = {0};
    int                 count = 0;
    const               EVP_MD* md = EVP_sha256();
    const EVP_CIPHER    *type;
    const unsigned char *salt = (unsigned char *)"salt1234";
    int                 sz = 5;
    const byte data[] = {
        0x48,0x65,0x6c,0x6c,0x6f,0x20,0x57,0x6f,
        0x72,0x6c,0x64
    };
    const byte expKeyNoSalt[AES_BLOCK_SIZE] = {
        0x18,0x5f,0x8d,0xb3,0x22,0x71,0xfe,0x25,
        0xf5,0x61,0xa6,0xfc,0x93,0x8b,0x2e,0x26
    };
    const byte expIvNoSalt[AES_BLOCK_SIZE] = {
        0x43,0x06,0xec,0x30,0x4e,0xda,0x51,0x80,
        0x07,0xd1,0x76,0x48,0x26,0x38,0x19,0x69
    };

    type = wolfSSL_EVP_get_cipherbynid(NID_aes_128_cbc);

    /* Bad cases */
    ExpectIntEQ(EVP_BytesToKey(NULL, md, salt, data, sz, count, key, iv),
                 0);
    ExpectIntEQ(EVP_BytesToKey(type, md, salt, NULL, sz, count, key, iv),
                16);
    md = "2";
    ExpectIntEQ(EVP_BytesToKey(type, md, salt, data, sz, count, key, iv),
                 WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Good case */
    md = EVP_sha256();
    ExpectIntEQ(EVP_BytesToKey(type, md, salt, data, sz, count, key, iv),
                 16);

    /* NULL salt: key || IV is SHA-256("Hello") */
    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));
    ExpectIntEQ(EVP_BytesToKey(type, md, NULL, data, sz, count, key, iv),
                 16);
    ExpectBufEQ(key, expKeyNoSalt, sizeof(expKeyNoSalt));
    ExpectBufEQ(iv, expIvNoSalt, sizeof(expIvNoSalt));
#endif
    return EXPECT_RESULT();
}

#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) &&\
    (!defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128))
static void binary_dump(void *ptr, int size)
{
    #ifdef WOLFSSL_EVP_PRINT
    int i = 0;
    unsigned char *p = (unsigned char *) ptr;

    fprintf(stderr, "{");
    while ((p != NULL) && (i < size)) {
        if ((i % 8) == 0) {
            fprintf(stderr, "\n");
            fprintf(stderr, "    ");
        }
        fprintf(stderr, "0x%02x, ", p[i]);
        i++;
    }
    fprintf(stderr, "\n};\n");
    #else
    (void) ptr;
    (void) size;
    #endif
}

static int last_val = 0x0f;

static int check_result(unsigned char *data, int len)
{
    int i;

    for ( ; len; ) {
            last_val = (last_val + 1) % 16;
            for (i = 0; i < 16; len--, i++, data++)
                    if (*data != last_val) {
                            return -1;
                    }
    }
    return 0;
}

static int r_offset;
static int w_offset;

static void init_offset(void)
{
    r_offset = 0;
    w_offset = 0;
}

static void get_record(unsigned char *data, unsigned char *buf, int len)
{
    XMEMCPY(buf, data+r_offset, len);
    r_offset += len;
}

static void set_record(unsigned char *data, unsigned char *buf, int len)
{
    XMEMCPY(data+w_offset, buf, len);
    w_offset += len;
}

static void set_plain(unsigned char *plain, int rec)
{
    int i, j;
    unsigned char *p = plain;

    #define BLOCKSZ 16

    for (i=0; i<(rec/BLOCKSZ); i++) {
        for (j=0; j<BLOCKSZ; j++)
            *p++ = (i % 16);
    }
}
#endif

int test_wolfSSL_EVP_Cipher_extra(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) &&\
    (!defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128))
    /* aes128-cbc, keylen=16, ivlen=16 */
    byte aes128_cbc_key[] = {
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef,
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef,
    };

    byte aes128_cbc_iv[] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };

    /* teset data size table */
    static const int test_drive1[] = {8, 3, 5, 512, 8, 3, 8, 512, 0};
    static const int test_drive2[] = {8, 3, 8, 512, 0};
    static const int test_drive3[] = {512, 512, 504, 512, 512, 8, 512, 0};

    static const int *test_drive[] = { test_drive1, test_drive2, test_drive3,
                                       NULL };

    int test_drive_len[100];

    int ret = 0;
    EVP_CIPHER_CTX *evp = NULL;

    int ilen = 0;
    int klen = 0;
    int i, j;

    const EVP_CIPHER *type;
    byte *iv;
    byte *key;
    int ivlen;
    int keylen;

    #define RECORDS 16
    #define BUFFSZ  512
    byte plain [BUFFSZ * RECORDS];
    byte cipher[BUFFSZ * RECORDS];

    byte inb[BUFFSZ];
    byte outb[BUFFSZ+16];
    int outl = 0;
    int inl;

    iv = aes128_cbc_iv;
    ivlen = sizeof(aes128_cbc_iv);
    key = aes128_cbc_key;
    keylen = sizeof(aes128_cbc_key);
    type = EVP_aes_128_cbc();

    set_plain(plain, BUFFSZ * RECORDS);

    ExpectNotNull(evp = EVP_CIPHER_CTX_new());
    ExpectIntNE((ret = EVP_CipherInit(evp, type, NULL, iv, 0)), 0);

    ExpectIntEQ(EVP_CIPHER_CTX_nid(evp), NID_aes_128_cbc);

    klen = EVP_CIPHER_CTX_key_length(evp);
    if (klen > 0 && keylen != klen) {
        ExpectIntNE(EVP_CIPHER_CTX_set_key_length(evp, keylen), 0);
    }
    ilen = EVP_CIPHER_CTX_iv_length(evp);
    if (ilen > 0 && ivlen != ilen) {
        ExpectIntNE(EVP_CIPHER_CTX_set_iv_length(evp, ivlen), 0);
    }

    ExpectIntNE((ret = EVP_CipherInit(evp, NULL, key, iv, 1)), 0);

    for (j = 0; j<RECORDS; j++)
    {
        inl = BUFFSZ;
        get_record(plain, inb, inl);
        ExpectIntNE((ret = EVP_CipherUpdate(evp, outb, &outl, inb, inl)), 0);
        set_record(cipher, outb, outl);
    }

    for (i = 0; test_drive[i]; i++) {

        ExpectIntNE((ret = EVP_CipherInit(evp, NULL, key, iv, 1)), 0);

        init_offset();
        test_drive_len[i] = 0;
        for (j = 0; test_drive[i][j]; j++)
        {
            inl = test_drive[i][j];
            test_drive_len[i] += inl;

            get_record(plain, inb, inl);
            ExpectIntNE((ret = EVP_EncryptUpdate(evp, outb, &outl, inb, inl)),
                0);
            /* output to cipher buffer, so that following Dec test can detect
               if any error */
            set_record(cipher, outb, outl);
        }

        EVP_CipherFinal(evp, outb, &outl);

        if (outl > 0)
            set_record(cipher, outb, outl);
    }

    for (i = 0; test_drive[i]; i++) {
        last_val = 0x0f;

        ExpectIntNE((ret = EVP_CipherInit(evp, NULL, key, iv, 0)), 0);

        init_offset();

        for (j = 0; test_drive[i][j]; j++) {
            inl = test_drive[i][j];
            get_record(cipher, inb, inl);

            ExpectIntNE((ret = EVP_DecryptUpdate(evp, outb, &outl, inb, inl)),
                0);

            binary_dump(outb, outl);
            ExpectIntEQ((ret = check_result(outb, outl)), 0);
            ExpectFalse(outl > ((inl/16+1)*16) && outl > 16);
        }

        ret = EVP_CipherFinal(evp, outb, &outl);

        binary_dump(outb, outl);

        ret = (((test_drive_len[i] % 16) != 0) && (ret == 0)) ||
                 (((test_drive_len[i] % 16) == 0) && (ret == 1));
        ExpectTrue(ret);
    }

    ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(evp), WOLFSSL_SUCCESS);

    EVP_CIPHER_CTX_free(evp);
    evp = NULL;

    /* Do an extra test to verify correct behavior with empty input. */

    ExpectNotNull(evp = EVP_CIPHER_CTX_new());
    ExpectIntNE((ret = EVP_CipherInit(evp, type, NULL, iv, 0)), 0);

    ExpectIntEQ(EVP_CIPHER_CTX_nid(evp), NID_aes_128_cbc);

    klen = EVP_CIPHER_CTX_key_length(evp);
    if (klen > 0 && keylen != klen) {
        ExpectIntNE(EVP_CIPHER_CTX_set_key_length(evp, keylen), 0);
    }
    ilen = EVP_CIPHER_CTX_iv_length(evp);
    if (ilen > 0 && ivlen != ilen) {
        ExpectIntNE(EVP_CIPHER_CTX_set_iv_length(evp, ivlen), 0);
    }

    ExpectIntNE((ret = EVP_CipherInit(evp, NULL, key, iv, 1)), 0);

    /* outl should be set to 0 after passing NULL, 0 for input args. */
    outl = -1;
    ExpectIntNE((ret = EVP_CipherUpdate(evp, outb, &outl, NULL, 0)), 0);
    ExpectIntEQ(outl, 0);

    EVP_CIPHER_CTX_free(evp);
#endif /* test_EVP_Cipher */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_X_STATE(void)
{
    EXPECT_DECLS;
#if !defined(NO_DES3) && !defined(NO_RC4) && defined(OPENSSL_ALL)
    byte key[DES3_KEY_SIZE] = {0};
    byte iv[DES_IV_SIZE] = {0};
    EVP_CIPHER_CTX *ctx = NULL;
    const EVP_CIPHER *init = NULL;

    /* Bad test cases */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectNotNull(init = EVP_des_ede3_cbc());

    wolfSSL_EVP_CIPHER_CTX_init(ctx);
    ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);

    ExpectNull(wolfSSL_EVP_X_STATE(NULL));
    ExpectNull(wolfSSL_EVP_X_STATE(ctx));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Good test case */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectNotNull(init = wolfSSL_EVP_rc4());

    wolfSSL_EVP_CIPHER_CTX_init(ctx);
    ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);

    ExpectNotNull(wolfSSL_EVP_X_STATE(ctx));
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}
int test_wolfSSL_EVP_X_STATE_LEN(void)
{
    EXPECT_DECLS;
#if !defined(NO_DES3) && !defined(NO_RC4) && defined(OPENSSL_ALL)
    byte key[DES3_KEY_SIZE] = {0};
    byte iv[DES_IV_SIZE] = {0};
    EVP_CIPHER_CTX *ctx = NULL;
    const EVP_CIPHER *init = NULL;

    /* Bad test cases */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectNotNull(init = EVP_des_ede3_cbc());

    wolfSSL_EVP_CIPHER_CTX_init(ctx);
    ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_EVP_X_STATE_LEN(NULL), 0);
    ExpectIntEQ(wolfSSL_EVP_X_STATE_LEN(ctx), 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Good test case */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectNotNull(init = wolfSSL_EVP_rc4());

    wolfSSL_EVP_CIPHER_CTX_init(ctx);
    ExpectIntEQ(EVP_CipherInit(ctx, init, key, iv, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_EVP_X_STATE_LEN(ctx), sizeof(Arc4));
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_EVP_aes_256_gcm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AES_256) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_aes_256_gcm());
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_aes_192_gcm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AES_192) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_aes_192_gcm());
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_aes_128_gcm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_aes_128_gcm());
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_aes_gcm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(OPENSSL_ALL) && ((!defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 2))) && defined(WOLFSSL_AES_256)
    /*
     * This test checks data at various points in the encrypt/decrypt process
     * against known values produced using the same test with OpenSSL. This
     * interop testing is critical for verifying the correctness of our
     * EVP_Cipher implementation with AES-GCM. Specifically, this test exercises
     * a flow supported by OpenSSL that uses the control command
     * EVP_CTRL_GCM_IV_GEN to increment the IV between cipher operations without
     * the need to call EVP_CipherInit. OpenSSH uses this flow, for example. We
     * had a bug with OpenSSH where wolfSSL OpenSSH servers could only talk to
     * wolfSSL OpenSSH clients because there was a bug in this flow that
     * happened to "cancel out" if both sides of the connection had the bug.
     */
    enum {
        NUM_ENCRYPTIONS = 3,
        AAD_SIZE = 4
    };
    static const byte plainText1[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23
    };
    static const byte plainText2[] = {
        0x42, 0x49, 0x3b, 0x27, 0x03, 0x35, 0x59, 0x14, 0x41, 0x47, 0x37, 0x14,
        0x0e, 0x34, 0x0d, 0x28, 0x63, 0x09, 0x0a, 0x5b, 0x22, 0x57, 0x42, 0x22,
        0x0f, 0x5c, 0x1e, 0x53, 0x45, 0x15, 0x62, 0x08, 0x60, 0x43, 0x50, 0x2c
    };
    static const byte plainText3[] = {
        0x36, 0x0d, 0x2b, 0x09, 0x4a, 0x56, 0x3b, 0x4c, 0x21, 0x22, 0x58, 0x0e,
        0x5b, 0x57, 0x10
    };
    static const byte* plainTexts[NUM_ENCRYPTIONS] = {
        plainText1,
        plainText2,
        plainText3
    };
    static const int plainTextSzs[NUM_ENCRYPTIONS] = {
        sizeof(plainText1),
        sizeof(plainText2),
        sizeof(plainText3)
    };
    static const byte aad1[AAD_SIZE] = {
        0x00, 0x00, 0x00, 0x01
    };
    static const byte aad2[AAD_SIZE] = {
        0x00, 0x00, 0x00, 0x10
    };
    static const byte aad3[AAD_SIZE] = {
        0x00, 0x00, 0x01, 0x00
    };
    static const byte* aads[NUM_ENCRYPTIONS] = {
        aad1,
        aad2,
        aad3
    };
    const byte iv[GCM_NONCE_MID_SZ] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF
    };
    byte currentIv[GCM_NONCE_MID_SZ];
    const byte key[] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
    };
    const byte expIvs[NUM_ENCRYPTIONS][GCM_NONCE_MID_SZ] = {
        {
            0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE,
            0xEF
        },
        {
            0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE,
            0xF0
        },
        {
            0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE,
            0xF1
        }
    };
    const byte expTags[NUM_ENCRYPTIONS][AES_BLOCK_SIZE] = {
        {
            0x65, 0x4F, 0xF7, 0xA0, 0xBB, 0x7B, 0x90, 0xB7, 0x9C, 0xC8, 0x14,
            0x3D, 0x32, 0x18, 0x34, 0xA9
        },
        {
            0x50, 0x3A, 0x13, 0x8D, 0x91, 0x1D, 0xEC, 0xBB, 0xBA, 0x5B, 0x57,
            0xA2, 0xFD, 0x2D, 0x6B, 0x7F
        },
        {
            0x3B, 0xED, 0x18, 0x9C, 0xB3, 0xE3, 0x61, 0x1E, 0x11, 0xEB, 0x13,
            0x5B, 0xEC, 0x52, 0x49, 0x32,
        }
    };
    static const byte expCipherText1[] = {
        0xCB, 0x93, 0x4F, 0xC8, 0x22, 0xE2, 0xC0, 0x35, 0xAA, 0x6B, 0x41, 0x15,
        0x17, 0x30, 0x2F, 0x97, 0x20, 0x74, 0x39, 0x28, 0xF8, 0xEB, 0xC5, 0x51,
        0x7B, 0xD9, 0x8A, 0x36, 0xB8, 0xDA, 0x24, 0x80, 0xE7, 0x9E, 0x09, 0xDE
    };
    static const byte expCipherText2[] = {
        0xF9, 0x32, 0xE1, 0x87, 0x37, 0x0F, 0x04, 0xC1, 0xB5, 0x59, 0xF0, 0x45,
        0x3A, 0x0D, 0xA0, 0x26, 0xFF, 0xA6, 0x8D, 0x38, 0xFE, 0xB8, 0xE5, 0xC2,
        0x2A, 0x98, 0x4A, 0x54, 0x8F, 0x1F, 0xD6, 0x13, 0x03, 0xB2, 0x1B, 0xC0
    };
    static const byte expCipherText3[] = {
        0xD0, 0x37, 0x59, 0x1C, 0x2F, 0x85, 0x39, 0x4D, 0xED, 0xC2, 0x32, 0x5B,
        0x80, 0x5E, 0x6B,
    };
    static const byte* expCipherTexts[NUM_ENCRYPTIONS] = {
        expCipherText1,
        expCipherText2,
        expCipherText3
    };
    byte* cipherText = NULL;
    byte* calcPlainText = NULL;
    byte tag[AES_BLOCK_SIZE];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int i, j, outl;

    /****************************************************/
    for (i = 0; i < 3; ++i) {
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());

        /* First iteration, set key before IV. */
        if (i == 0) {
            ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_256_gcm(), key, NULL, 1),
                        SSL_SUCCESS);

            /*
             * The call to EVP_CipherInit below (with NULL key) should clear the
             * authIvGenEnable flag set by EVP_CTRL_GCM_SET_IV_FIXED. As such, a
             * subsequent EVP_CTRL_GCM_IV_GEN should fail. This matches OpenSSL
             * behavior.
             */
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
                        -1, (void*)iv), SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherInit(encCtx, NULL, NULL, iv, 1),
                        SSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                        currentIv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

            ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aes_256_gcm(), key, NULL, 0),
                        SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherInit(decCtx, NULL, NULL, iv, 0),
                        SSL_SUCCESS);
        }
        /* Second iteration, IV before key. */
        else {
            ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_256_gcm(), NULL, iv, 1),
                        SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherInit(encCtx, NULL, key, NULL, 1),
                        SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aes_256_gcm(), NULL, iv, 0),
                        SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherInit(decCtx, NULL, key, NULL, 0),
                        SSL_SUCCESS);
        }

        /*
         * EVP_CTRL_GCM_IV_GEN should fail if EVP_CTRL_GCM_SET_IV_FIXED hasn't
         * been issued first.
         */
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                        currentIv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                    (void*)iv), SSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                    (void*)iv), SSL_SUCCESS);

        for (j = 0; j < NUM_ENCRYPTIONS; ++j) {
            /*************** Encrypt ***************/
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                        currentIv), SSL_SUCCESS);
            /* Check current IV against expected. */
            ExpectIntEQ(XMEMCMP(currentIv, expIvs[j], GCM_NONCE_MID_SZ), 0);

            /* Add AAD. */
            if (i == 2) {
                /* Test streaming API. */
                ExpectIntEQ(EVP_CipherUpdate(encCtx, NULL, &outl, aads[j],
                                             AAD_SIZE), SSL_SUCCESS);
            }
            else {
                ExpectIntEQ(EVP_Cipher(encCtx, NULL, (byte *)aads[j], AAD_SIZE),
                                       AAD_SIZE);
            }

            ExpectNotNull(cipherText = (byte*)XMALLOC(plainTextSzs[j], NULL,
                          DYNAMIC_TYPE_TMP_BUFFER));

            /* Encrypt plaintext. */
            if (i == 2) {
                ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl,
                                             plainTexts[j], plainTextSzs[j]),
                            SSL_SUCCESS);
            }
            else {
                ExpectIntEQ(EVP_Cipher(encCtx, cipherText,
                            (byte *)plainTexts[j], plainTextSzs[j]),
                            plainTextSzs[j]);
            }

            if (i == 2) {
                ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
                            SSL_SUCCESS);
            }
            else {
                /*
                 * Calling EVP_Cipher with NULL input and output for AES-GCM is
                 * akin to calling EVP_CipherFinal.
                 */
                ExpectIntGE(EVP_Cipher(encCtx, NULL, NULL, 0), 0);
            }

            /* Check ciphertext against expected. */
            ExpectIntEQ(XMEMCMP(cipherText, expCipherTexts[j], plainTextSzs[j]),
                        0);

            /* Get and check tag against expected. */
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG,
                        sizeof(tag), tag), SSL_SUCCESS);
            ExpectIntEQ(XMEMCMP(tag, expTags[j], sizeof(tag)), 0);

            /*************** Decrypt ***************/
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, -1,
                        currentIv), SSL_SUCCESS);
            /* Check current IV against expected. */
            ExpectIntEQ(XMEMCMP(currentIv, expIvs[j], GCM_NONCE_MID_SZ), 0);

            /* Add AAD. */
            if (i == 2) {
                /* Test streaming API. */
                ExpectIntEQ(EVP_CipherUpdate(decCtx, NULL, &outl, aads[j],
                                             AAD_SIZE), SSL_SUCCESS);
            }
            else {
                ExpectIntEQ(EVP_Cipher(decCtx, NULL, (byte *)aads[j], AAD_SIZE),
                            AAD_SIZE);
            }

            /* Set expected tag. */
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
                        sizeof(tag), tag), SSL_SUCCESS);

            /* Decrypt ciphertext. */
            ExpectNotNull(calcPlainText = (byte*)XMALLOC(plainTextSzs[j], NULL,
                          DYNAMIC_TYPE_TMP_BUFFER));
            if (i == 2) {
                ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl,
                                             cipherText, plainTextSzs[j]),
                            SSL_SUCCESS);
            }
            else {
                /* This first EVP_Cipher call will check the tag, too. */
                ExpectIntEQ(EVP_Cipher(decCtx, calcPlainText, cipherText,
                        plainTextSzs[j]), plainTextSzs[j]);
            }

            if (i == 2) {
                ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
                            SSL_SUCCESS);
            }
            else {
                ExpectIntGE(EVP_Cipher(decCtx, NULL, NULL, 0), 0);
            }

            /* Check plaintext against expected. */
            ExpectIntEQ(XMEMCMP(calcPlainText, plainTexts[j], plainTextSzs[j]),
                        0);

            XFREE(cipherText, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            cipherText = NULL;
            XFREE(calcPlainText, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            calcPlainText = NULL;
        }

        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;
        EVP_CIPHER_CTX_free(decCtx);
        decCtx = NULL;
    }
#endif
    return EXPECT_RESULT();
}

/* One key carries one tag length, per SP 800-38D section 5.2.1.2, and a
 * reused EVP context is held to it on verify. A new key clears it.
 */
int test_evp_cipher_aes_gcm_tag_len(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_AES_128) && !defined(HAVE_SELFTEST) && \
    WOLFSSL_MIN_AUTH_TAG_SZ <= 12 && \
    !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    EVP_CIPHER_CTX* ctx = NULL;
    byte key[16];
    byte iv1[GCM_NONCE_MID_SZ];
    byte iv2[GCM_NONCE_MID_SZ];
    byte plain[16];
    byte ct1[16];
    byte ct2[16];
    byte tag1[16];
    byte tag2[16];
    byte out[16];
    int len = 0;
    /* allowed by RFC 5084 section 3.2, but not once 16 is associated */
    const int shortTagSz = 12;

    XMEMSET(key, 0xa5, sizeof(key));
    XMEMSET(iv1, 0x01, sizeof(iv1));
    XMEMSET(iv2, 0x02, sizeof(iv2));
    XMEMSET(plain, 0x5a, sizeof(plain));

    /* two messages under one key */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv1), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, ct1, &len, plain, sizeof(plain)), 1);
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, ct1 + len, &len), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
        (int)sizeof(tag1), tag1), 1);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv2), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, ct2, &len, plain, sizeof(plain)), 1);
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, ct2 + len, &len), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
        (int)sizeof(tag2), tag2), 1);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* the first verify associates 16, a shorter one is then refused */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv1), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
        (int)sizeof(tag1), tag1), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &len, ct1, sizeof(ct1)), 1);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + len, &len), 1);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, iv2), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
        shortTagSz, tag2), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &len, ct2, sizeof(ct2)), 1);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + len, &len), 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* handing in the key again clears it, so the shorter one is allowed */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv1), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
        (int)sizeof(tag1), tag1), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &len, ct1, sizeof(ct1)), 1);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + len, &len), 1);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv2), 1);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
        shortTagSz, tag2), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &len, ct2, sizeof(ct2)), 1);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + len, &len), 1);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Records sealed after a fixed-field EVP_CTRL_GCM_SET_IV_FIXED must use the
 * nonce reported by EVP_CTRL_GCM_IV_GEN, and that nonce must advance. */
int test_evp_cipher_aes_gcm_iv_fixed(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(OPENSSL_ALL) && ((!defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 2))) && defined(WOLFSSL_AES_256) && \
    !defined(WC_NO_RNG) && !defined(_WIN32)
    enum {
        NUM_RECORDS = 3,
        FIXED_SZ = 4
    };
    static const byte fixed[FIXED_SZ] = { 0xA1, 0xB2, 0xC3, 0xD4 };
    static const byte key[] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
    };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    byte ivs[NUM_RECORDS][GCM_NONCE_MID_SZ];
    byte expIv[GCM_NONCE_MID_SZ];
    byte cipherText[sizeof(plainText)];
    byte calcPlainText[sizeof(plainText)];
    byte tag[AES_BLOCK_SIZE];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int i, j, k, outl;

    /* i == 0 seals with EVP_Cipher, i == 1 with EVP_CipherUpdate/Final. */
    for (i = 0; i < 2; ++i) {
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_256_gcm(), key, NULL, 1),
                    SSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
                    FIXED_SZ, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
                    FIXED_SZ, (void*)fixed), SSL_SUCCESS);
        /* Installing a new IV abandons an unused generated one. */
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                    expIv), SSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
                    FIXED_SZ, (void*)fixed), SSL_SUCCESS);

        for (j = 0; j < NUM_RECORDS; ++j) {
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                        ivs[j]), SSL_SUCCESS);
            if (j == 0) {
                /* A second IV is refused until the first one is used. */
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN,
                    -1, expIv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            }
            ExpectIntEQ(XMEMCMP(ivs[j], fixed, FIXED_SZ), 0);
            if (j > 0) {
                XMEMCPY(expIv, ivs[j - 1], sizeof(expIv));
                for (k = GCM_NONCE_MID_SZ - 1; k >= 0; k--) {
                    if (++expIv[k] != 0)
                        break;
                }
                ExpectIntEQ(XMEMCMP(ivs[j], expIv, sizeof(expIv)), 0);
            }

            if (i == 0) {
                ExpectIntEQ(EVP_Cipher(encCtx, cipherText, (byte*)plainText,
                            sizeof(plainText)), sizeof(plainText));
                ExpectIntGE(EVP_Cipher(encCtx, NULL, NULL, 0), 0);
            }
            else {
                ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl,
                            plainText, sizeof(plainText)), SSL_SUCCESS);
                ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
                            SSL_SUCCESS);
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG,
                        sizeof(tag), tag), SSL_SUCCESS);

            /* The record must open under the nonce IV_GEN reported. */
            ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aes_256_gcm(), key, ivs[j],
                        0), SSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
                        sizeof(tag), tag), SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl,
                        cipherText, sizeof(cipherText)), SSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
                        SSL_SUCCESS);
            ExpectIntEQ(XMEMCMP(calcPlainText, plainText, sizeof(plainText)),
                        0);
            EVP_CIPHER_CTX_free(decCtx);
            decCtx = NULL;
        }

        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;
    }
#endif
    return EXPECT_RESULT();
}

/* IV_GEN must not reissue an AES-GCM nonce that sealed a record without it,
 * and a key-and-IV re-init must replace both a sealed and a pending IV. */
int test_evp_cipher_aes_gcm_used_iv(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(HAVE_AESGCM) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_128) && !defined(WC_NO_RNG) && !defined(_WIN32) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    EXPECT_DECLS;
    static const byte key[AES_128_KEY_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte fixedIv[GCM_NONCE_MID_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte newIv[GCM_NONCE_MID_SZ] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0
    };
    static const byte wrapIv[GCM_NONCE_MID_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff
    };
    static const byte zeros[8] = { 0 };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f
    };
    byte iv[GCM_NONCE_MID_SZ] = { 0 };
#ifdef WOLFSSL_AESGCM_STREAM
    byte expIv[GCM_NONCE_MID_SZ];
#endif
    byte cipherText[sizeof(plainText)] = { 0 };
    byte calcPlainText[sizeof(plainText)] = { 0 };
    byte tag[WC_AES_BLOCK_SIZE] = { 0 };
    EVP_CIPHER_CTX* ctx = NULL;
    int t, k, outl;

#ifdef WOLFSSL_AESGCM_STREAM
    XMEMCPY(expIv, fixedIv, sizeof(expIv));
    expIv[GCM_NONCE_MID_SZ - 1]++;
#endif

    /* t == 0 seals with EVP_CipherUpdate/Final, t == 1 with EVP_Cipher. */
    for (t = 0; t < 2; t++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_gcm(), key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)fixedIv), WOLFSSL_SUCCESS);
        if (t == 0) {
            ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText, &outl, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, cipherText, &outl),
                WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
                sizeof(plainText)), (int)sizeof(plainText));
            ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
        }
#ifdef WOLFSSL_AESGCM_STREAM
        /* The streaming final already advanced the sealed nonce. */
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, expIv, GCM_NONCE_MID_SZ);
#else
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif
        ExpectIntEQ(EVP_CipherInit(ctx, NULL, key, newIv, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, newIv, GCM_NONCE_MID_SZ);
        /* The generated IV is still pending when the next re-init lands. */
        ExpectIntEQ(EVP_CipherInit(ctx, NULL, key, fixedIv, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, fixedIv, GCM_NONCE_MID_SZ);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    /* The invocation field wraps without carrying into the fixed field. */
    for (t = 0; t < 2; t++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_gcm(), key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)wrapIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, wrapIv, GCM_NONCE_MID_SZ);
        if (t == 0) {
            ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText, &outl, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, cipherText, &outl),
                WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
                sizeof(plainText)), (int)sizeof(plainText));
            ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, wrapIv, GCM_NONCE_MID_SZ - 8);
        ExpectBufEQ(iv + GCM_NONCE_MID_SZ - 8, zeros, sizeof(zeros));
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    /* A failed open keeps the generated IV pending (t == 0 Update/Final,
     * t == 1 EVP_Cipher); the retry succeeds and the next IV follows. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_gcm(), key, fixedIv, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText, &outl, plainText,
        sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CipherFinal(ctx, cipherText, &outl), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag),
        tag), WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
    for (t = 0; t < 2; t++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_gcm(), key, NULL, 0),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)fixedIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, fixedIv, GCM_NONCE_MID_SZ);
        for (k = 0; k < 2; k++) {
            tag[0] ^= 0x01;
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                sizeof(tag), tag), WOLFSSL_SUCCESS);
            if (t == 0) {
                ExpectIntEQ(EVP_CipherUpdate(ctx, calcPlainText, &outl,
                    cipherText, sizeof(cipherText)), WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CipherFinal(ctx, calcPlainText, &outl),
                    (k == 0) ? WOLFSSL_FAILURE : WOLFSSL_SUCCESS);
            }
            else {
#ifdef WOLFSSL_AESGCM_STREAM
                ExpectIntEQ(EVP_Cipher(ctx, calcPlainText, cipherText,
                    sizeof(cipherText)), (int)sizeof(cipherText));
                if (k == 0) {
                    ExpectIntLT(EVP_Cipher(ctx, NULL, NULL, 0), 0);
                }
                else {
                    ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
                }
#else
                if (k == 0) {
                    ExpectIntLT(EVP_Cipher(ctx, calcPlainText, cipherText,
                        sizeof(cipherText)), 0);
                }
                else {
                    ExpectIntEQ(EVP_Cipher(ctx, calcPlainText, cipherText,
                        sizeof(cipherText)), (int)sizeof(cipherText));
                }
#endif
            }
            if (k == 0) {
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                    iv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            }
        }
        ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, fixedIv, GCM_NONCE_MID_SZ - 1);
        ExpectIntEQ(iv[GCM_NONCE_MID_SZ - 1],
            fixedIv[GCM_NONCE_MID_SZ - 1] + 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    /* A failed seal consumes its generated IV (t == 0 Update/Final,
     * t == 1 EVP_Cipher); no GCM build accepts a 3-byte tag. */
    for (t = 0; t < 2; t++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_gcm(), key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)fixedIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, fixedIv, GCM_NONCE_MID_SZ);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 3, tag),
            WOLFSSL_SUCCESS);
        if (t == 0) {
            ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText, &outl, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, cipherText, &outl),
                WOLFSSL_FAILURE);
        }
        else {
#ifdef WOLFSSL_AESGCM_STREAM
            ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
                sizeof(plainText)), (int)sizeof(plainText));
            ExpectIntLT(EVP_Cipher(ctx, NULL, NULL, 0), 0);
#else
            ExpectIntLT(EVP_Cipher(ctx, cipherText, (byte*)plainText,
                sizeof(plainText)), 0);
#endif
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(iv, fixedIv, GCM_NONCE_MID_SZ - 1);
        ExpectIntEQ(iv[GCM_NONCE_MID_SZ - 1],
            fixedIv[GCM_NONCE_MID_SZ - 1] + 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    res = EXPECT_RESULT();
#endif
    return res;
}

/* Each AES-CCM record sealed after EVP_CTRL_GCM_IV_GEN must use the nonce
 * that IV_GEN reported, and that nonce must advance by one per record. */
int test_evp_cipher_aes_ccm_iv_gen(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_AESCCM) && \
    defined(WOLFSSL_AES_128) && !defined(WC_NO_RNG) && !defined(_WIN32) && \
    !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    enum {
        NUM_RECORDS = 3,
        NONCE_SZ = 12,
        SHORT_TAG_SZ = 8
    };
    static const byte key[] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f
    };
    static const byte iv[NONCE_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    static const int fixedLens[2] = { -1, 4 };
    byte ivs[NUM_RECORDS][NONCE_SZ];
    byte expIv[NONCE_SZ];
    byte cipherText[sizeof(plainText)];
    byte calcPlainText[sizeof(plainText)];
    byte tag[AES_BLOCK_SIZE];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int t, f, m, j, k, outl, tagSz;

    /* Bit 0 of t picks EVP_Cipher over EVP_CipherUpdate/Final, bit 1 the
     * fixed-field form, bit 2 a short tag that must hold for every record. */
    XMEMSET(tag, 0, sizeof(tag));
    for (t = 0; t < 8; ++t) {
        m = t % 2;
        f = (t / 2) % 2;
        tagSz = ((t & 4) != 0) ? SHORT_TAG_SZ : (int)sizeof(tag);
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_128_ccm(), key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_SET_TAG, tagSz,
            tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
            fixedLens[f], (void*)iv), WOLFSSL_SUCCESS);

        for (j = 0; j < NUM_RECORDS; ++j) {
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[j]), WOLFSSL_SUCCESS);
            if (j == 0) {
                /* A second IV is refused until the first one is used. */
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN,
                    -1, expIv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            }
            ExpectIntEQ(XMEMCMP(ivs[j], iv, 4), 0);
            if (j > 0) {
                XMEMCPY(expIv, ivs[j - 1], sizeof(expIv));
                for (k = NONCE_SZ - 1; k >= 0; k--) {
                    if (++expIv[k] != 0)
                        break;
                }
                ExpectBufEQ(ivs[j], expIv, sizeof(expIv));
            }

            if (m == 0) {
                ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl,
                    plainText, sizeof(plainText)), WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
                    WOLFSSL_SUCCESS);
            }
            else {
                ExpectIntEQ(EVP_Cipher(encCtx, cipherText, (byte*)plainText,
                    sizeof(plainText)), sizeof(plainText));
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_GET_TAG,
                tagSz, tag), WOLFSSL_SUCCESS);

            /* The record must open under the nonce IV_GEN reported. */
            ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aes_128_ccm(), key, ivs[j],
                0), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_AEAD_SET_TAG,
                tagSz, tag), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl,
                cipherText, sizeof(cipherText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
                WOLFSSL_SUCCESS);
            ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
            EVP_CIPHER_CTX_free(decCtx);
            decCtx = NULL;
        }

        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;
    }

#ifndef HAVE_FIPS
    /* A failed seal consumes its generated IV (m == 0 Update/Final, m == 1
     * EVP_Cipher); CCM rejects an odd tag length when sealing, but the FIPS
     * module's CCM accepts it. */
    for (m = 0; m < 2; m++) {
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_128_ccm(), key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_SET_TAG, 5,
            tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[0]), WOLFSSL_SUCCESS);
        ExpectBufEQ(ivs[0], iv, NONCE_SZ);
        if (m == 0) {
            ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
                WOLFSSL_FAILURE);
        }
        else {
            ExpectIntLT(EVP_Cipher(encCtx, cipherText, (byte*)plainText,
                sizeof(plainText)), 0);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[1]), WOLFSSL_SUCCESS);
        ExpectBufEQ(ivs[1], iv, NONCE_SZ - 1);
        ExpectIntEQ(ivs[1][NONCE_SZ - 1], iv[NONCE_SZ - 1] + 1);
        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;
    }
#endif /* !HAVE_FIPS */
#endif
    return EXPECT_RESULT();
}

/* A tag length set before EVP_CTRL_AEAD_SET_IV_FIXED must survive it. */
int test_evp_cipher_aead_iv_fixed_tag_len(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_AES_128) && \
    (defined(HAVE_AESGCM) || defined(HAVE_AESCCM)) && !defined(WC_NO_RNG) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    enum {
        CCM_SHORT_TAG_SZ = 8,
        GCM_SHORT_TAG_SZ = 12
    };
    static const byte key[] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f
    };
#ifdef HAVE_AESCCM
    static const byte fixed[4] = { 0xA1, 0xB2, 0xC3, 0xD4 };
#endif
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    byte iv[GCM_NONCE_MID_SZ];
    byte tag[AES_BLOCK_SIZE];
    byte cipherText[sizeof(plainText)];
    byte calcPlainText[sizeof(plainText)];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int outl;

    XMEMSET(tag, 0, sizeof(tag));

#ifdef HAVE_AESCCM
    /* CCM binds the tag length into the tag, so a lost short length shows. */
    ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_128_ccm(), key, NULL, 1),
                SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_SET_TAG,
                CCM_SHORT_TAG_SZ, tag), SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
                sizeof(fixed), (void*)fixed), SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1, iv),
                SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl, plainText,
                sizeof(plainText)), SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl), SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_GET_TAG,
                CCM_SHORT_TAG_SZ, tag), SSL_SUCCESS);
    EVP_CIPHER_CTX_free(encCtx);
    encCtx = NULL;

    ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aes_128_ccm(), key, iv, 0),
                SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_AEAD_SET_TAG,
                CCM_SHORT_TAG_SZ, tag), SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl, cipherText,
                sizeof(cipherText)), SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl), SSL_SUCCESS);
    ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(decCtx);
    decCtx = NULL;
#endif

#ifdef HAVE_AESGCM
    XMEMSET(iv, 0x5A, sizeof(iv));
    ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aes_128_gcm(), key, iv, 1),
                SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl, plainText,
                sizeof(plainText)), SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl), SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_GET_TAG,
                sizeof(tag), tag), SSL_SUCCESS);
    EVP_CIPHER_CTX_free(encCtx);
    encCtx = NULL;

    /* Verify a truncated tag that was set before the IV. */
    ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aes_128_gcm(), key, NULL, 0),
                SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_AEAD_SET_TAG,
                GCM_SHORT_TAG_SZ, tag), SSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                iv), SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl, cipherText,
                sizeof(cipherText)), SSL_SUCCESS);
    ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl), SSL_SUCCESS);
    ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(decCtx);
    decCtx = NULL;
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_aes_gcm(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* A 256 bit key, AES_128 will use the first 128 bit*/
    byte *key = (byte*)"01234567890123456789012345678901";
    /* A 128 bit IV */
    byte *iv = (byte*)"0123456789012345";
#ifdef WOLFSSL_AFALG
    /* AF_ALG gcm(aes) only takes a 12-byte IV. */
    int ivSz = GCM_NONCE_MID_SZ;
#else
    int ivSz = AES_BLOCK_SIZE;
#endif
    /* Message to be encrypted */
    byte *plaintxt = (byte*)"for things to change you have to change";
    /* Additional non-confidential data */
    byte *aad = (byte*)"Don't spend major time on minor things.";

    unsigned char tag[AES_BLOCK_SIZE] = {0};
    int plaintxtSz = (int)XSTRLEN((char*)plaintxt);
    int aadSz = (int)XSTRLEN((char*)aad);
    byte ciphertxt[AES_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[AES_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;
    int i = 0;
    EVP_CIPHER_CTX en[2];
    EVP_CIPHER_CTX de[2];

    for (i = 0; i < 2; i++) {
        EVP_CIPHER_CTX_init(&en[i]);
        if (i == 0) {
            /* Default uses 96-bits IV length */
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_128_gcm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_192_gcm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_256_gcm(), NULL,
                key, iv));
#endif
        }
        else {
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_128_gcm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_192_gcm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_256_gcm(), NULL,
                NULL, NULL));
#endif
             /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_GCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
        }
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], ciphertxt, &len, plaintxt,
            plaintxtSz));
        ciphertxtSz = len;
        ExpectIntEQ(1, EVP_EncryptFinal_ex(&en[i], ciphertxt, &len));
        ciphertxtSz += len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_GCM_GET_TAG,
            AES_BLOCK_SIZE, tag));
        wolfSSL_EVP_CIPHER_CTX_cleanup(&en[i]);

        EVP_CIPHER_CTX_init(&de[i]);
        if (i == 0) {
            /* Default uses 96-bits IV length */
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_128_gcm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_192_gcm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_256_gcm(), NULL,
                key, iv));
#endif
        }
        else {
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_128_gcm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_192_gcm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_256_gcm(), NULL,
                NULL, NULL));
#endif
            /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));

        }
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        decryptedtxtSz = len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_TAG,
            AES_BLOCK_SIZE, tag));
        ExpectIntEQ(1, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        decryptedtxtSz += len;
        ExpectIntEQ(ciphertxtSz, decryptedtxtSz);
        ExpectIntEQ(0, XMEMCMP(plaintxt, decryptedtxt, decryptedtxtSz));

        /* modify tag*/
        if (i == 0) {
            /* Default uses 96-bits IV length */
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_128_gcm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_192_gcm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_256_gcm(), NULL,
                key, iv));
#endif
        }
        else {
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_128_gcm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_192_gcm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_256_gcm(), NULL,
                NULL, NULL));
#endif
            /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));

        }
        tag[AES_BLOCK_SIZE-1]+=0xBB;
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_TAG,
            AES_BLOCK_SIZE, tag));
        /* fail due to wrong tag */
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        ExpectIntEQ(0, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        ExpectIntEQ(0, len);

        wolfSSL_EVP_CIPHER_CTX_cleanup(&de[i]);
    }
#endif /* OPENSSL_EXTRA && !NO_AES && HAVE_AESGCM */
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_aes_gcm_AAD_2_parts(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AES_128) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    const byte iv[12] = { 0 };
    const byte key[16] = { 0 };
    const byte cleartext[16] = { 0 };
    const byte aad[] = {
        0x01, 0x10, 0x00, 0x2a, 0x08, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08,
        0x00, 0x00, 0xdc, 0x4d, 0xad, 0x6b, 0x06, 0x93,
        0x4f
    };
    byte out1Part[16];
    byte outTag1Part[16];
    byte out2Part[16];
    byte outTag2Part[16];
    byte decryptBuf[16];
    int len = 0;
    int tlen;
    EVP_CIPHER_CTX* ctx = NULL;

    /* ENCRYPT */
    /* Send AAD and data in 1 part */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    tlen = 0;
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL),
                1);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, NULL, &len, aad, sizeof(aad)), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out1Part, &len, cleartext,
                                  sizeof(cleartext)), 1);
    tlen += len;
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out1Part, &len), 1);
    tlen += len;
    ExpectIntEQ(tlen, sizeof(cleartext));
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16,
                                    outTag1Part), 1);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* DECRYPT */
    /* Send AAD and data in 1 part */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    tlen = 0;
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL),
                1);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, NULL, &len, aad, sizeof(aad)), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptBuf, &len, out1Part,
                                  sizeof(cleartext)), 1);
    tlen += len;
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                                    outTag1Part), 1);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptBuf, &len), 1);
    tlen += len;
    ExpectIntEQ(tlen, sizeof(cleartext));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    ExpectIntEQ(XMEMCMP(decryptBuf, cleartext, len), 0);

    /* ENCRYPT */
    /* Send AAD and data in 2 parts */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    tlen = 0;
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL),
                1);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, NULL, &len, aad, 1), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, NULL, &len, aad + 1, sizeof(aad) - 1),
                1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out2Part, &len, cleartext, 1), 1);
    tlen += len;
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out2Part + tlen, &len, cleartext + 1,
                                  sizeof(cleartext) - 1), 1);
    tlen += len;
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out2Part + tlen, &len), 1);
    tlen += len;
    ExpectIntEQ(tlen, sizeof(cleartext));
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16,
                                    outTag2Part), 1);

    ExpectIntEQ(XMEMCMP(out1Part, out2Part, sizeof(out1Part)), 0);
    ExpectIntEQ(XMEMCMP(outTag1Part, outTag2Part, sizeof(outTag1Part)), 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* DECRYPT */
    /* Send AAD and data in 2 parts */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    tlen = 0;
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL),
                1);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, NULL, &len, aad, 1), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, NULL, &len, aad + 1, sizeof(aad) - 1),
                1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptBuf, &len, out1Part, 1), 1);
    tlen += len;
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptBuf + tlen, &len, out1Part + 1,
                                  sizeof(cleartext) - 1), 1);
    tlen += len;
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                                    outTag1Part), 1);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptBuf + tlen, &len), 1);
    tlen += len;
    ExpectIntEQ(tlen, sizeof(cleartext));

    ExpectIntEQ(XMEMCMP(decryptBuf, cleartext, len), 0);

    /* Test AAD reuse */
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_aes_gcm_zeroLen(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && defined(WOLFSSL_AES_256)
    /* Zero length plain text */
    byte key[] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte iv[]  = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte plaintxt[1];
    int ivSz  = 12;
    int plaintxtSz = 0;
    unsigned char tag[16];
    unsigned char tag_kat[] = {
        0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,
        0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b
    };

    byte ciphertxt[AES_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[AES_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;

    EVP_CIPHER_CTX *en = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *de = EVP_CIPHER_CTX_new();

    ExpectIntEQ(1, EVP_EncryptInit_ex(en, EVP_aes_256_gcm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_EncryptUpdate(en, ciphertxt, &ciphertxtSz , plaintxt,
        plaintxtSz));
    ExpectIntEQ(1, EVP_EncryptFinal_ex(en, ciphertxt, &len));
    ciphertxtSz += len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_GCM_GET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_CIPHER_CTX_cleanup(en));

    ExpectIntEQ(0, ciphertxtSz);
    ExpectIntEQ(0, XMEMCMP(tag, tag_kat, sizeof(tag)));

    EVP_CIPHER_CTX_init(de);
    ExpectIntEQ(1, EVP_DecryptInit_ex(de, EVP_aes_256_gcm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_DecryptUpdate(de, NULL, &len, ciphertxt, len));
    decryptedtxtSz = len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_GCM_SET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_DecryptFinal_ex(de, decryptedtxt, &len));
    decryptedtxtSz += len;
    ExpectIntEQ(0, decryptedtxtSz);

    EVP_CIPHER_CTX_free(en);
    EVP_CIPHER_CTX_free(de);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_aes_256_ccm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_256) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_aes_256_ccm());
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_aes_192_ccm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_192) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_aes_192_ccm());
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_aes_128_ccm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_aes_128_ccm());
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_aes_ccm_message_iv(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_AESCCM) && \
    defined(WOLFSSL_AES_128) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* decryptCtx = EVP_CIPHER_CTX_new();
    byte key[AES_128_KEY_SIZE] = {0};
    byte iv[GCM_NONCE_MID_SZ] = {1};
    byte cycleIv[GCM_NONCE_MID_SZ] = {3};
    byte input[4] = {1, 2, 3, 4};
    byte output[sizeof(input)] = {0};
    byte firstOutput[sizeof(input)] = {0};
    byte tag[WC_AES_BLOCK_SIZE] = {0};
#if defined(HAVE_AESGCM) && !defined(_WIN32) && !defined(WC_NO_RNG)
    byte generated[GCM_NONCE_MID_SZ] = {0};
    byte firstGenerated[GCM_NONCE_MID_SZ] = {0};
#endif
    int len = 0;

    ExpectNotNull(ctx);
    ExpectNotNull(decryptCtx);
    if (ctx != NULL && decryptCtx != NULL) {
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_ccm(), NULL,
                                      key, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);
        XMEMCPY(firstOutput, output, sizeof(firstOutput));

        ExpectIntEQ(EVP_EncryptInit_ex(decryptCtx, EVP_aes_128_ccm(), NULL,
                                      key, cycleIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decryptCtx, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptInit_ex(decryptCtx, NULL, NULL,
                                      key, cycleIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decryptCtx, EVP_CTRL_CCM_SET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(decryptCtx, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(decryptCtx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_FAILURE);

        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectBufNE(output, firstOutput, sizeof(output));

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntLT(EVP_Cipher(ctx, output, input, sizeof(input)), 0);

#if defined(HAVE_AESGCM) && !defined(_WIN32) && !defined(WC_NO_RNG)
        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        XMEMCPY(firstGenerated, generated, sizeof(generated));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        ExpectBufNE(generated, firstGenerated, sizeof(generated));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        XMEMCPY(firstGenerated, generated, sizeof(generated));
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        ExpectBufNE(generated, firstGenerated, sizeof(generated));
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
#endif

    }
    EVP_CIPHER_CTX_free(decryptCtx);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_aes_ccm_iv_lifecycle(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_AESCCM) && \
    defined(WOLFSSL_AES_128) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    EVP_CIPHER_CTX* enc = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* dec = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* fresh = EVP_CIPHER_CTX_new();
    byte key[AES_128_KEY_SIZE] = {0};
    byte iv[GCM_NONCE_MID_SZ] = {5};
    byte gotIv[GCM_NONCE_MID_SZ] = {0};
    byte input[4] = {1, 2, 3, 4};
    byte ct[sizeof(input)] = {0};
    byte pt[sizeof(input)] = {0};
    byte tag[WC_AES_BLOCK_SIZE] = {0};
#if (defined(HAVE_AESGCM) || defined(WOLFSSL_SM4_GCM)) && \
    !defined(_WIN32) && !defined(WC_NO_RNG)
    byte encIv[GCM_NONCE_MID_SZ] = {0};
    byte decIv[GCM_NONCE_MID_SZ] = {0};
    byte seqIv[GCM_NONCE_MID_SZ] = {0xA1, 0xA2, 0xA3, 0xA4};
    byte expIv[GCM_NONCE_MID_SZ] = {0xA1, 0xA2, 0xA3, 0xA4, 0x01};
    byte aad[3] = {7, 8, 9};
    byte refTag[WC_AES_BLOCK_SIZE] = {0};
#endif
    int i;
    int len = 0;

    ExpectNotNull(enc);
    ExpectNotNull(dec);
    ExpectNotNull(fresh);
    if (enc != NULL && dec != NULL && fresh != NULL) {
        /* A key-only init on a new context must not encrypt under ctx->iv. */
        ExpectIntEQ(EVP_EncryptInit_ex(fresh, EVP_aes_128_ccm(), NULL,
                                      key, NULL), WOLFSSL_SUCCESS);
        ExpectIntLT(EVP_Cipher(fresh, ct, input, sizeof(input)), 0);
        ExpectIntEQ(EVP_EncryptUpdate(fresh, ct, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(fresh, ct, &len), WOLFSSL_FAILURE);

        /* Reset keeps ctx->iv, so a key-only re-init must stay blocked. */
        ExpectIntEQ(EVP_EncryptInit_ex(enc, EVP_aes_128_ccm(), NULL,
                                      key, iv), WOLFSSL_SUCCESS);
#if INT_MAX == 0x7FFFFFFF
        ExpectIntLT(EVP_Cipher(enc, ct, input, (word32)INT_MAX + 1U), 0);
#endif
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_reset(enc), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(enc, EVP_aes_128_ccm(), NULL,
                                      key, NULL), WOLFSSL_SUCCESS);
        ExpectIntLT(EVP_Cipher(enc, pt, input, sizeof(input)), 0);

        /* One-shot decrypt consumes the IV for a later encrypt. */
        ExpectIntEQ(EVP_DecryptInit_ex(dec, EVP_aes_128_ccm(), NULL,
                                      key, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_CCM_SET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(dec, pt, ct, sizeof(ct)), (int)sizeof(ct));
        ExpectBufEQ(pt, input, sizeof(input));
        ExpectIntEQ(EVP_EncryptInit_ex(dec, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntLT(EVP_Cipher(dec, ct, input, sizeof(input)), 0);

        /* A NULL-IV reinit keeps the explicit IV for repeated decryption. */
        for (i = 0; i < 2; i++) {
            ExpectIntEQ(EVP_DecryptInit_ex(dec, NULL, NULL, NULL,
                                          i == 0 ? iv : NULL),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_CCM_SET_TAG,
                        sizeof(tag), tag), WOLFSSL_SUCCESS);
            XMEMSET(pt, 0, sizeof(pt));
            ExpectIntEQ(EVP_DecryptUpdate(dec, pt, &len, ct, sizeof(ct)),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_DecryptFinal_ex(dec, pt, &len), WOLFSSL_SUCCESS);
            ExpectIntEQ(len, (int)sizeof(pt));
            ExpectBufEQ(pt, input, sizeof(input));
        }
        ExpectIntEQ(EVP_EncryptInit_ex(dec, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(dec, pt, &len, input, sizeof(input)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(dec, pt, &len), WOLFSSL_FAILURE);

        /* An encrypt Final keeps the IV for a NULL-IV decrypt reinit. */
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(enc, ct, &len, input, sizeof(input)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(enc, ct, &len), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_get_iv(enc, gotIv, sizeof(gotIv)),
                    WOLFSSL_SUCCESS);
        ExpectBufEQ(gotIv, iv, sizeof(iv));
        ExpectIntEQ(EVP_DecryptInit_ex(enc, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_SET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        XMEMSET(pt, 0, sizeof(pt));
        ExpectIntEQ(EVP_DecryptUpdate(enc, pt, &len, ct, sizeof(ct)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptFinal_ex(enc, pt, &len), WOLFSSL_SUCCESS);
        ExpectBufEQ(pt, input, sizeof(input));
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntLT(EVP_Cipher(enc, ct, input, sizeof(input)), 0);

#if (defined(HAVE_AESGCM) || defined(WOLFSSL_SM4_GCM)) && \
    !defined(_WIN32) && !defined(WC_NO_RNG)
        /* A fixed prefix after an explicit-IV message yields a fresh IV. */
        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(enc, ct, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(enc, ct, &len), WOLFSSL_SUCCESS);
        /* A rejected message's AAD must not leak into the next one. */
        ExpectIntEQ(EVP_EncryptUpdate(enc, NULL, &len, aad, sizeof(aad)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(enc, ct, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(enc, ct, &len), WOLFSSL_FAILURE);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       4, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectBufEQ(encIv, iv, 4);
        ExpectIntEQ(EVP_EncryptUpdate(enc, ct, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(enc, ct, &len), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(fresh, EVP_aes_128_ccm(), NULL,
                                      key, encIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(fresh, pt, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(fresh, pt, &len), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(fresh, EVP_CTRL_CCM_GET_TAG,
                    sizeof(refTag), refTag), WOLFSSL_SUCCESS);
        ExpectBufEQ(tag, refTag, sizeof(tag));
        ExpectBufEQ(ct, pt, sizeof(ct));

        /* Same for AAD queued ahead of a rejected one-shot encrypt. */
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_Cipher(enc, NULL, aad, sizeof(aad)), (int)sizeof(aad));
        ExpectIntLT(EVP_Cipher(enc, ct, input, sizeof(input)), 0);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       4, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(fresh, NULL, NULL, NULL, encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(fresh, pt, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(fresh, EVP_CTRL_CCM_GET_TAG,
                    sizeof(refTag), refTag), WOLFSSL_SUCCESS);
        ExpectBufEQ(tag, refTag, sizeof(tag));
        ExpectBufEQ(ct, pt, sizeof(ct));

        /* Both sides step through the same generated IVs. */
        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptInit_ex(dec, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        for (i = 0; i < 2; i++) {
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                           sizeof(encIv), encIv),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_GCM_IV_GEN,
                                           sizeof(decIv), decIv),
                        WOLFSSL_SUCCESS);
            ExpectBufEQ(decIv, encIv, sizeof(encIv));
            ExpectIntEQ(EVP_EncryptUpdate(enc, ct, &len, input,
                                         sizeof(input)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_EncryptFinal_ex(enc, ct, &len), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_GET_TAG,
                        sizeof(tag), tag), WOLFSSL_SUCCESS);
            XMEMSET(pt, 0, sizeof(pt));
            ExpectIntEQ(EVP_DecryptUpdate(dec, pt, &len, ct, sizeof(ct)),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_CCM_SET_TAG,
                        sizeof(tag), tag), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_DecryptFinal_ex(dec, pt, &len), WOLFSSL_SUCCESS);
            ExpectBufEQ(pt, input, sizeof(input));
        }

        /* A carry stays inside the invocation field. */
        XMEMSET(seqIv + 5, 0xff, sizeof(seqIv) - 5);
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, seqIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, seqIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectBufEQ(encIv, expIv, sizeof(expIv));

        /* The invocation field rolls over without touching the fixed field. */
        XMEMSET(seqIv + 4, 0xff, sizeof(seqIv) - 4);
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, seqIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, seqIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        XMEMCPY(expIv, seqIv, 4);
        XMEMSET(expIv + 4, 0, sizeof(expIv) - 4);
        ExpectBufEQ(encIv, expIv, sizeof(expIv));
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));

        /* Replacing a generated IV disarms its pending increment. */
        iv[0]++;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(enc, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntLT(EVP_Cipher(enc, ct, input, sizeof(input)), 0);

        /* AAD from one generated-IV record does not reach the next. */
        iv[0]++;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(enc, NULL, aad, sizeof(aad)),
                    (int)sizeof(aad));
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(encIv), encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(enc, ct, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(enc, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(fresh, NULL, NULL, NULL, encIv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(fresh, pt, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(fresh, EVP_CTRL_CCM_GET_TAG,
                    sizeof(refTag), refTag), WOLFSSL_SUCCESS);
        ExpectBufEQ(tag, refTag, sizeof(tag));
#endif
    }
    EVP_CIPHER_CTX_free(fresh);
    EVP_CIPHER_CTX_free(dec);
    EVP_CIPHER_CTX_free(enc);
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_aes_ccm(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AESCCM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* A 256 bit key, AES_128 will use the first 128 bit*/
    byte *key = (byte*)"01234567890123456789012345678901";
    /* A 128 bit IV */
    byte *iv = (byte*)"0123456789012";
    int ivSz = (int)XSTRLEN((char*)iv);
    /* Message to be encrypted */
    byte *plaintxt = (byte*)"for things to change you have to change";
    /* Additional non-confidential data */
    byte *aad = (byte*)"Don't spend major time on minor things.";

    unsigned char tag[AES_BLOCK_SIZE] = {0};
    int plaintxtSz = (int)XSTRLEN((char*)plaintxt);
    int aadSz = (int)XSTRLEN((char*)aad);
    byte ciphertxt[AES_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[AES_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;
    int i = 0;
    int ret;
    EVP_CIPHER_CTX en[2];
    EVP_CIPHER_CTX de[2];

    for (i = 0; i < 2; i++) {
        EVP_CIPHER_CTX_init(&en[i]);

        if (i == 0) {
            /* Default uses 96-bits IV length */
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_128_ccm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_192_ccm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_256_ccm(), NULL,
                key, iv));
#endif
        }
        else {
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_128_ccm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_192_ccm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aes_256_ccm(), NULL,
                NULL, NULL));
#endif
             /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_CCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
        }
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], ciphertxt, &len, plaintxt,
              plaintxtSz));
        ciphertxtSz = len;
        ExpectIntEQ(1, EVP_EncryptFinal_ex(&en[i], ciphertxt, &len));
        ciphertxtSz += len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_CCM_GET_TAG,
            AES_BLOCK_SIZE, tag));
        ret = wolfSSL_EVP_CIPHER_CTX_cleanup(&en[i]);
        ExpectIntEQ(ret, 1);

        EVP_CIPHER_CTX_init(&de[i]);
        if (i == 0) {
            /* Default uses 96-bits IV length */
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_128_ccm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_192_ccm(), NULL,
                key, iv));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_256_ccm(), NULL,
                key, iv));
#endif
        }
        else {
#ifdef WOLFSSL_AES_128
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_128_ccm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_192)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_192_ccm(), NULL,
                NULL, NULL));
#elif defined(WOLFSSL_AES_256)
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aes_256_ccm(), NULL,
                NULL, NULL));
#endif
            /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_CCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));

        }
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        decryptedtxtSz = len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_CCM_SET_TAG,
            AES_BLOCK_SIZE, tag));
        ExpectIntEQ(1, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        decryptedtxtSz += len;
        ExpectIntEQ(ciphertxtSz, decryptedtxtSz);
        ExpectIntEQ(0, XMEMCMP(plaintxt, decryptedtxt, decryptedtxtSz));

        /* modify tag*/
        tag[AES_BLOCK_SIZE-1]+=0xBB;
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_CCM_SET_TAG,
            AES_BLOCK_SIZE, tag));
        /* fail due to wrong tag */
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        ExpectIntEQ(0, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        ExpectIntEQ(0, len);
        ret = wolfSSL_EVP_CIPHER_CTX_cleanup(&de[i]);
        ExpectIntEQ(ret, 1);
    }
#endif /* OPENSSL_EXTRA && !NO_AES && HAVE_AESCCM */
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_aes_ccm_zeroLen(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AESCCM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && defined(WOLFSSL_AES_256)
    /* Zero length plain text */
    byte key[] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte iv[]  = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte plaintxt[1];
    int ivSz  = 12;
    int plaintxtSz = 0;
    unsigned char tag[16];

    byte ciphertxt[AES_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[AES_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;

    EVP_CIPHER_CTX *en = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *de = EVP_CIPHER_CTX_new();

    ExpectIntEQ(1, EVP_EncryptInit_ex(en, EVP_aes_256_ccm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_CCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_EncryptUpdate(en, ciphertxt, &ciphertxtSz , plaintxt,
                                     plaintxtSz));
    ExpectIntEQ(1, EVP_EncryptFinal_ex(en, ciphertxt, &len));
    ciphertxtSz += len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_CCM_GET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_CIPHER_CTX_cleanup(en));

    ExpectIntEQ(0, ciphertxtSz);

    EVP_CIPHER_CTX_init(de);
    ExpectIntEQ(1, EVP_DecryptInit_ex(de, EVP_aes_256_ccm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_CCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_DecryptUpdate(de, NULL, &len, ciphertxt, len));
    decryptedtxtSz = len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_CCM_SET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_DecryptFinal_ex(de, decryptedtxt, &len));
    decryptedtxtSz += len;
    ExpectIntEQ(0, decryptedtxtSz);

    EVP_CIPHER_CTX_free(en);
    EVP_CIPHER_CTX_free(de);
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_chacha20(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CHACHA)
    byte key[CHACHA_MAX_KEY_SZ];
    byte iv [WOLFSSL_EVP_CHACHA_IV_BYTES];
    byte plainText[] = {0xDE, 0xAD, 0xBE, 0xEF};
    byte cipherText[sizeof(plainText)];
    byte decryptedText[sizeof(plainText)];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));
    /* Encrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, NULL,
                NULL), WOLFSSL_SUCCESS);
    /* Any tag length must fail - not an AEAD cipher. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                16, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, cipherText, &outSz, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, cipherText, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Decrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_chacha20(), NULL, NULL,
                NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
                sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(cipherText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Test partial Inits. CipherInit() allow setting of key and iv
     * in separate calls. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, EVP_chacha20(),
                key, NULL, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, NULL, NULL, iv, 1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
                sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(cipherText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Expected output is from OpenSSL 3.6.3: the 32-bit counter carries into the
 * next IV word instead of wrapping to block 0. */
int test_wolfssl_EVP_chacha20_counter_carry(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CHACHA)
    static const byte key[CHACHA_MAX_KEY_SZ] = { 0 };
    static const byte plain[2 * CHACHA_CHUNK_BYTES] = { 0 };
    static const byte iv32[WOLFSSL_EVP_CHACHA_IV_BYTES] = {
        0xff, 0xff, 0xff, 0xff
    };
    static const byte iv64[WOLFSSL_EVP_CHACHA_IV_BYTES] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    static const byte expected[2 * CHACHA_CHUNK_BYTES] = {
        0xac, 0xe4, 0xcd, 0x09, 0xe2, 0x94, 0xd1, 0x91,
        0x2d, 0x4a, 0xd2, 0x05, 0xd0, 0x6f, 0x95, 0xd9,
        0xc2, 0xf2, 0xbf, 0xcf, 0x45, 0x3e, 0x87, 0x53,
        0xf1, 0x28, 0x76, 0x5b, 0x62, 0x21, 0x5f, 0x4d,
        0x92, 0xc7, 0x4f, 0x2f, 0x62, 0x6c, 0x6a, 0x64,
        0x0c, 0x0b, 0x12, 0x84, 0xd8, 0x39, 0xec, 0x81,
        0xf1, 0x69, 0x62, 0x81, 0xda, 0xfc, 0x3e, 0x68,
        0x45, 0x93, 0x93, 0x70, 0x23, 0xb5, 0x8b, 0x1d,
        0x3d, 0xb4, 0x1d, 0x3a, 0xa0, 0xd3, 0x29, 0x28,
        0x5d, 0xe6, 0xf2, 0x25, 0xe6, 0xe2, 0x4b, 0xd5,
        0x9c, 0x9a, 0x17, 0x00, 0x69, 0x43, 0xd5, 0xc9,
        0xb6, 0x80, 0xe3, 0x87, 0x3b, 0xdc, 0x68, 0x3a,
        0x58, 0x19, 0x46, 0x98, 0x99, 0x98, 0x96, 0x90,
        0xc2, 0x81, 0xcd, 0x17, 0xc9, 0x61, 0x59, 0xaf,
        0x06, 0x82, 0xb5, 0xb9, 0x03, 0x46, 0x8a, 0x61,
        0xf5, 0x02, 0x28, 0xcf, 0x09, 0x62, 0x2b, 0x5a
    };
    static const int splits[] = { 1, 63, 64, 65, 127 };
    byte out[2 * CHACHA_CHUNK_BYTES];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz = 0;
    int outSz2 = 0;
    int i;

    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, iv32),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outSz, plain, sizeof(plain)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plain));
    ExpectBufEQ(out, expected, sizeof(expected));

    for (i = 0; i < (int)(sizeof(splits) / sizeof(splits[0])); i++) {
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv32),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outSz, plain, splits[i]),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, out + splits[i], &outSz2, plain,
            (int)sizeof(plain) - splits[i]), WOLFSSL_SUCCESS);
        ExpectIntEQ(outSz + outSz2, sizeof(plain));
        ExpectBufEQ(out, expected, sizeof(expected));
    }

    /* OpenSSL wraps the 64-bit counter to 0 and repeats keystream: refuse. */
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv64),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outSz, plain,
        CHACHA_CHUNK_BYTES), WOLFSSL_SUCCESS);
    out[0] = 0xA5;
    ExpectIntNE(EVP_EncryptUpdate(ctx, out, &outSz, plain, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(out[0], 0xA5);

    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_chacha20_poly1305(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    byte key[CHACHA20_POLY1305_AEAD_KEYSIZE];
    byte iv [CHACHA20_POLY1305_AEAD_IV_SIZE];
    byte plainText[] = {0xDE, 0xAD, 0xBE, 0xEF};
    byte aad[] = {0xAA, 0XBB, 0xCC, 0xDD, 0xEE, 0xFF};
    byte cipherText[sizeof(plainText)];
    byte decryptedText[sizeof(plainText)];
    byte tag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
    byte badTag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
    byte genIv[CHACHA20_POLY1305_AEAD_IV_SIZE];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));

    /* Encrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL,
                NULL), WOLFSSL_SUCCESS);
    /* Invalid IV length. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                CHACHA20_POLY1305_AEAD_IV_SIZE-1, NULL),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Valid IV length. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                CHACHA20_POLY1305_AEAD_IV_SIZE, NULL), WOLFSSL_SUCCESS);
    /* Invalid tag length. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE-1, NULL),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Valid tag length. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, NULL, &outSz, aad, sizeof(aad)),
               WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(aad));
    ExpectIntEQ(EVP_EncryptUpdate(ctx, cipherText, &outSz, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, cipherText, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    /* Invalid tag length. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE-1, tag),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Valid tag length. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE, tag), WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Decrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL,
                NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                CHACHA20_POLY1305_AEAD_IV_SIZE, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE, tag), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, NULL, &outSz, aad, sizeof(aad)),
               WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(aad));
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
                sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(cipherText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Negative test: forged (all-zero) tag must be rejected. */
    XMEMSET(badTag, 0, sizeof(badTag));
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL,
                NULL, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                CHACHA20_POLY1305_AEAD_IV_SIZE, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE, badTag),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, NULL, &outSz, aad, sizeof(aad)),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
                sizeof(cipherText)), WOLFSSL_SUCCESS);
    /* EVP_DecryptFinal_ex MUST return failure on tag mismatch */
    ExpectIntNE(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
                WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Test partial Inits. CipherInit() allow setting of key and iv
     * in separate calls. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, EVP_chacha20_poly1305(),
                key, NULL, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, NULL, NULL, iv, 1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_CipherUpdate(ctx, NULL, &outSz,
                aad, sizeof(aad)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(aad));
    ExpectIntEQ(outSz, sizeof(aad));
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
                sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(cipherText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* IV generation is only defined for GCM and CCM. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_chacha20_poly1305(), key, iv, 1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1, iv),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, genIv),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_aria_gcm_iv_required(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    byte key[ARIA_128_KEY_SIZE] = {0};
    byte iv[GCM_NONCE_MID_SZ] = {0};
    byte input[4] = {1, 2, 3, 4};
    byte output[WC_ARIA_GCM_GET_CIPHERTEXT_SIZE(sizeof(input))] = {0};
    int len = 0;

    ExpectNotNull(ctx);
    if (ctx != NULL) {
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aria_128_gcm(), NULL,
                                      NULL, NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);
        ExpectIntLT(EVP_Cipher(ctx, output, input, sizeof(input)), 0);

        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);
        ExpectIntLT(EVP_Cipher(ctx, output, input, sizeof(input)), 0);

        iv[0] = 1;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);
        EVP_CIPHER_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_aria_gcm_message_iv(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    byte key[ARIA_128_KEY_SIZE] = {0};
    byte iv[GCM_NONCE_MID_SZ] = {0};
    byte input[4] = {1, 2, 3, 4};
    byte output[WC_ARIA_GCM_GET_CIPHERTEXT_SIZE(sizeof(input))] = {0};
    int len = 0;

    iv[sizeof(iv) - 1] = 1;
    ExpectNotNull(ctx);
    if (ctx != NULL) {
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aria_128_gcm(), NULL,
                                      key, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    0);
        ExpectBufNE(output, input, sizeof(input));
        ExpectIntLT(EVP_Cipher(ctx, output, input, sizeof(input)), 0);
        EVP_CIPHER_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_aria_gcm(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)

    /* A 256 bit key, AES_128 will use the first 128 bit*/
    byte *key = (byte*)"01234567890123456789012345678901";
    /* A 128 bit IV */
    byte *iv = (byte*)"0123456789012345";
    int ivSz = ARIA_BLOCK_SIZE;
    /* Message to be encrypted */
    const int plaintxtSz = 40;
    byte plaintxt[WC_ARIA_GCM_GET_CIPHERTEXT_SIZE(plaintxtSz)];
    XMEMCPY(plaintxt,"for things to change you have to change",plaintxtSz);
    /* Additional non-confidential data */
    byte *aad = (byte*)"Don't spend major time on minor things.";

    unsigned char tag[ARIA_BLOCK_SIZE] = {0};
    int aadSz = (int)XSTRLEN((char*)aad);
    byte ciphertxt[WC_ARIA_GCM_GET_CIPHERTEXT_SIZE(plaintxtSz)];
    byte decryptedtxt[plaintxtSz];
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;
    int i = 0;
    #define TEST_ARIA_GCM_COUNT 6
    EVP_CIPHER_CTX en[TEST_ARIA_GCM_COUNT];
    EVP_CIPHER_CTX de[TEST_ARIA_GCM_COUNT];

    for (i = 0; i < TEST_ARIA_GCM_COUNT; i++) {

        EVP_CIPHER_CTX_init(&en[i]);
        switch (i) {
            case 0:
                /* Default uses 96-bits IV length */
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aria_128_gcm(),
                    NULL, key, iv));
                break;
            case 1:
                /* Default uses 96-bits IV length */
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aria_192_gcm(),
                    NULL, key, iv));
                break;
            case 2:
                /* Default uses 96-bits IV length */
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aria_256_gcm(),
                    NULL, key, iv));
                break;
            case 3:
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aria_128_gcm(),
                    NULL, NULL, NULL));
                /* non-default must to set the IV length first */
                AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i],
                    EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
                break;
            case 4:
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aria_192_gcm(),
                    NULL, NULL, NULL));
                /* non-default must to set the IV length first */
                AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i],
                    EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
                break;
            case 5:
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_aria_256_gcm(),
                    NULL, NULL, NULL));
                /* non-default must to set the IV length first */
                AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i],
                    EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
                AssertIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
                break;
        }
        XMEMSET(ciphertxt,0,sizeof(ciphertxt));
        AssertIntEQ(1, EVP_EncryptUpdate(&en[i], NULL, &len, aad, aadSz));
        AssertIntEQ(1, EVP_EncryptUpdate(&en[i], ciphertxt, &len, plaintxt,
            plaintxtSz));
        ciphertxtSz = len;
        AssertIntEQ(1, EVP_EncryptFinal_ex(&en[i], ciphertxt, &len));
        AssertIntNE(0, XMEMCMP(plaintxt, ciphertxt, plaintxtSz));
        ciphertxtSz += len;
        AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_GCM_GET_TAG,
            ARIA_BLOCK_SIZE, tag));
        AssertIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(&en[i]), 1);

        EVP_CIPHER_CTX_init(&de[i]);
        switch (i) {
            case 0:
                /* Default uses 96-bits IV length */
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aria_128_gcm(),
                    NULL, key, iv));
                break;
            case 1:
                /* Default uses 96-bits IV length */
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aria_192_gcm(),
                    NULL, key, iv));
                break;
            case 2:
                /* Default uses 96-bits IV length */
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aria_256_gcm(),
                    NULL, key, iv));
                break;
            case 3:
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aria_128_gcm(),
                    NULL, NULL, NULL));
                /* non-default must to set the IV length first */
                AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i],
                    EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));
                break;
            case 4:
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aria_192_gcm(),
                    NULL, NULL, NULL));
                /* non-default must to set the IV length first */
                AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i],
                    EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));
                break;
            case 5:
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_aria_256_gcm(),
                    NULL, NULL, NULL));
                /* non-default must to set the IV length first */
                AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i],
                    EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
                AssertIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));
                break;
        }
        XMEMSET(decryptedtxt,0,sizeof(decryptedtxt));
        AssertIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        AssertIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        decryptedtxtSz = len;
        AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_TAG,
            ARIA_BLOCK_SIZE, tag));
        AssertIntEQ(1, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        decryptedtxtSz += len;
        AssertIntEQ(plaintxtSz, decryptedtxtSz);
        AssertIntEQ(0, XMEMCMP(plaintxt, decryptedtxt, decryptedtxtSz));

        XMEMSET(decryptedtxt,0,sizeof(decryptedtxt));
        /* modify tag*/
        tag[AES_BLOCK_SIZE-1]+=0xBB;
        AssertIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        AssertIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_TAG,
            ARIA_BLOCK_SIZE, tag));
        /* fail due to wrong tag */
        AssertIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        AssertIntEQ(0, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        AssertIntEQ(0, len);
        AssertIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(&de[i]), 1);
    }

    res = TEST_RES_CHECK(1);
#endif /* OPENSSL_EXTRA && !NO_AES && HAVE_AESGCM */
    return res;
}
/* ARIA-GCM records sealed after EVP_CTRL_AEAD_SET_IV_FIXED must keep the key
 * and use the nonce that EVP_CTRL_GCM_IV_GEN reported. */
int test_wolfssl_EVP_aria_gcm_iv_gen(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && !defined(WC_NO_RNG) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    EXPECT_DECLS;
    enum {
        NUM_RECORDS = 3
    };
    static const byte key[ARIA_128_KEY_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte iv[GCM_NONCE_MID_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    static const int fixedLens[2] = { -1, 4 };
    byte ivs[NUM_RECORDS][GCM_NONCE_MID_SZ];
    byte expIv[GCM_NONCE_MID_SZ];
    byte cipherText[sizeof(plainText) + ARIA_BLOCK_SIZE];
    byte calcPlainText[sizeof(plainText) + ARIA_BLOCK_SIZE];
    byte tag[ARIA_BLOCK_SIZE];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int t, f, j, k, outl, tagSz;

    /* Bit 0 of t picks the fixed-field form, bit 1 installs the key after
     * EVP_CTRL_AEAD_SET_IV_FIXED instead of before it, bit 2 seals with
     * EVP_Cipher instead of EVP_CipherUpdate/Final, bit 3 uses a short tag
     * that must hold for every record. */
    XMEMSET(tag, 0, sizeof(tag));
    for (t = 0; t < 16; ++t) {
        f = t % 2;
        tagSz = ((t & 8) != 0) ? 12 : (int)sizeof(tag);
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aria_128_gcm(),
            ((t & 2) == 0) ? key : NULL, NULL, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
            fixedLens[f], (void*)iv), WOLFSSL_SUCCESS);
        if ((t & 2) != 0) {
            ExpectIntEQ(EVP_CipherInit(encCtx, NULL, key, NULL, 1),
                WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_TAG, tagSz,
            tag), WOLFSSL_SUCCESS);

        for (j = 0; j < NUM_RECORDS; ++j) {
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[j]), WOLFSSL_SUCCESS);
            if (j == 0) {
                /* A second IV is refused until the first one is used. */
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN,
                    -1, expIv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            }
            ExpectIntEQ(XMEMCMP(ivs[j], iv, 4), 0);
            if (j > 0) {
                XMEMCPY(expIv, ivs[j - 1], sizeof(expIv));
                for (k = GCM_NONCE_MID_SZ - 1; k >= 0; k--) {
                    if (++expIv[k] != 0)
                        break;
                }
                ExpectBufEQ(ivs[j], expIv, sizeof(expIv));
            }

            if ((t & 4) == 0) {
                ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl,
                    plainText, sizeof(plainText)), WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
                    WOLFSSL_SUCCESS);
            }
            else {
                ExpectIntGE(EVP_Cipher(encCtx, cipherText, (byte*)plainText,
                    sizeof(plainText)), 0);
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG,
                tagSz, tag), WOLFSSL_SUCCESS);

            ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aria_128_gcm(), key, ivs[j],
                0), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
                tagSz, tag), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl,
                cipherText, sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
                WOLFSSL_SUCCESS);
            ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
            EVP_CIPHER_CTX_free(decCtx);
            decCtx = NULL;
        }

        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;
    }

    res = EXPECT_RESULT();
#endif
    return res;
}

/* EVP_Cipher must authenticate the ARIA-GCM AAD of its own record and must not
 * carry it into the next record sealed with a generated IV. */
int test_wolfssl_EVP_aria_gcm_cipher_aad(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && !defined(WC_NO_RNG) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    EXPECT_DECLS;
    static const byte key[ARIA_128_KEY_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte fixedIv[GCM_NONCE_MID_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte aad[] = { 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    byte ivs[2][GCM_NONCE_MID_SZ];
    byte cipherText[2][sizeof(plainText) + ARIA_BLOCK_SIZE];
    byte tags[2][ARIA_BLOCK_SIZE];
    byte badTag[ARIA_BLOCK_SIZE];
    byte calcPlainText[sizeof(plainText) + ARIA_BLOCK_SIZE];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int i, outl, rec, withAad;

    ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(encCtx, EVP_aria_128_gcm(), key, NULL, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
        (void*)fixedIv), WOLFSSL_SUCCESS);
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[i]), WOLFSSL_SUCCESS);
        if (i == 0) {
            ExpectIntEQ(EVP_CipherUpdate(encCtx, NULL, &outl, aad,
                sizeof(aad)), WOLFSSL_SUCCESS);
        }
        ExpectIntGE(EVP_Cipher(encCtx, cipherText[i], (byte*)plainText,
            sizeof(plainText)), 0);
        if (encCtx != NULL) {
            ExpectIntEQ(encCtx->authInSz, 0);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG,
            ARIA_BLOCK_SIZE, tags[i]), WOLFSSL_SUCCESS);
    }
    ExpectBufNE(ivs[0], ivs[1], GCM_NONCE_MID_SZ);

    /* Record 0 opens only with its AAD, record 1 only without any. */
    for (i = 0; i < 4; i++) {
        rec = i / 2;
        withAad = i % 2;
        ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aria_128_gcm(), key, ivs[rec],
            0), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
            ARIA_BLOCK_SIZE, tags[rec]), WOLFSSL_SUCCESS);
        if (withAad) {
            ExpectIntEQ(EVP_CipherUpdate(decCtx, NULL, &outl, aad,
                sizeof(aad)), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl,
            cipherText[rec], sizeof(plainText)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
            (withAad == (rec == 0)) ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE);
        EVP_CIPHER_CTX_free(decCtx);
        decCtx = NULL;
    }

    /* A rejected one-shot open keeps its AAD for the retry. */
    XMEMCPY(badTag, tags[0], sizeof(badTag));
    badTag[0] ^= 0x01;
    ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(decCtx, EVP_aria_128_gcm(), key, ivs[0], 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(decCtx, NULL, &outl, aad, sizeof(aad)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
        ARIA_BLOCK_SIZE, badTag), WOLFSSL_SUCCESS);
    ExpectIntLT(EVP_Cipher(decCtx, calcPlainText, cipherText[0],
        sizeof(plainText)), 0);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
        ARIA_BLOCK_SIZE, tags[0]), WOLFSSL_SUCCESS);
    ExpectIntGE(EVP_Cipher(decCtx, calcPlainText, cipherText[0],
        sizeof(plainText)), 0);
    ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(decCtx);

    EVP_CIPHER_CTX_free(encCtx);
    res = EXPECT_RESULT();
#endif
    return res;
}

/* Ciphertext and plaintext buffers sized to the message alone: the tag goes
 * to and from the context, never past the caller's buffers. */
int test_evp_cipher_aria_gcm_exact_buffers(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    byte key[ARIA_128_KEY_SIZE];
    byte iv[GCM_NONCE_MID_SZ];
    byte tag[ARIA_GCM_AUTH_SZ];
    byte* pt = NULL;
    byte* ct = NULL;
    byte* dec = NULL;
    EVP_CIPHER_CTX* ctx = NULL;
    int outl = 0;
    int t;

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0x22, sizeof(iv));
    ExpectNotNull(pt = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(ct = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(dec = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (pt != NULL) {
        XMEMSET(pt, 0x33, 32);
    }

    /* t == 0 with EVP_Cipher, t == 1 with EVP_CipherUpdate/Final */
    for (t = 0; t < 2; t++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aria_128_gcm(), key, iv, 1),
            WOLFSSL_SUCCESS);
        if (t == 0) {
            ExpectIntGE(EVP_Cipher(ctx, ct, pt, 32), 0);
        }
        else {
            ExpectIntEQ(EVP_CipherUpdate(ctx, ct, &outl, pt, 32),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, ct, &outl), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aria_128_gcm(), key, iv, 0),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        if (t == 0) {
            ExpectIntGE(EVP_Cipher(ctx, dec, ct, 32), 0);
        }
        else {
            ExpectIntEQ(EVP_CipherUpdate(ctx, dec, &outl, ct, 32),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, dec, &outl), WOLFSSL_SUCCESS);
        }
        ExpectBufEQ(dec, pt, 32);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    XFREE(pt, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ct, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(dec, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* An ARIA-GCM nonce sealed without EVP_CTRL_GCM_IV_GEN is not advanced, so
 * IV_GEN must not hand it out again. */
int test_wolfssl_EVP_aria_gcm_used_iv(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ARIA) && !defined(WC_NO_RNG) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    EXPECT_DECLS;
    static const byte key[ARIA_128_KEY_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte fixedIv[GCM_NONCE_MID_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f
    };
    byte iv[GCM_NONCE_MID_SZ];
    byte cipherText[sizeof(plainText) + ARIA_BLOCK_SIZE];
    EVP_CIPHER_CTX* ctx = NULL;
    int t, outl;

    /* t == 0 seals with EVP_CipherUpdate/Final, t == 1 with EVP_Cipher. */
    for (t = 0; t < 2; t++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aria_128_gcm(), key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)fixedIv), WOLFSSL_SUCCESS);
        if (t == 0) {
            ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText, &outl, plainText,
                sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, cipherText, &outl),
                WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntGE(EVP_Cipher(ctx, cipherText, (byte*)plainText,
                sizeof(plainText)), 0);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, iv),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    res = EXPECT_RESULT();
#endif
    return res;
}

/* Generated-IV state for the AEAD ciphers that gained EVP_CTRL_GCM_IV_GEN:
 * a keyless re-init disarms it, one-shot AAD stays with its own record, and a
 * failed open keeps the IV pending for a retry. */
int test_evp_cipher_aead_iv_gen_state(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && !defined(WC_NO_RNG) && !defined(_WIN32) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
     defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM))
    EXPECT_DECLS;
    enum {
        NONCE_SZ = 12,
        TAG_SZ = 16,
        MAX_CIPHERS = 4
    };
    static const byte key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte iv[NONCE_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte newIv[NONCE_SZ] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0
    };
    static const byte wrapIv[NONCE_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff
    };
    static const byte zeros[8] = { 0 };
    static const byte aad[] = { 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f
    };
    const EVP_CIPHER* ciphers[MAX_CIPHERS];
    int isGcm[MAX_CIPHERS];
    int oneShot[MAX_CIPHERS];
    int numCiphers = 0;
    byte ivs[2][NONCE_SZ] = {{0}};
    byte expIv[NONCE_SZ];
    /* ARIA's one-shot writes the tag after both src and dst. */
    byte cipherText[2][sizeof(plainText) + TAG_SZ] = {{0}};
    byte tags[2][TAG_SZ] = {{0}};
    byte calcPlainText[sizeof(plainText) + TAG_SZ];
    EVP_CIPHER_CTX* ctx = NULL;
    int c, i, k, rec, withAad, outl;

#if defined(HAVE_AESCCM) && !defined(NO_AES) && defined(WOLFSSL_AES_128)
    ciphers[numCiphers] = EVP_aes_128_ccm();
    isGcm[numCiphers] = 0;
    oneShot[numCiphers++] = 1;
#endif
#ifdef WOLFSSL_SM4_GCM
    ciphers[numCiphers] = EVP_sm4_gcm();
    isGcm[numCiphers] = 1;
    oneShot[numCiphers++] = 1;
#endif
#ifdef WOLFSSL_SM4_CCM
    ciphers[numCiphers] = EVP_sm4_ccm();
    isGcm[numCiphers] = 0;
    oneShot[numCiphers++] = 1;
#endif
#ifdef HAVE_ARIA
    ciphers[numCiphers] = EVP_aria_128_gcm();
    isGcm[numCiphers] = 1;
    oneShot[numCiphers++] = 0;
#endif

    XMEMCPY(expIv, iv, sizeof(expIv));
    for (k = NONCE_SZ - 1; k >= 0; k--) {
        if (++expIv[k] != 0)
            break;
    }

    for (c = 0; c < numCiphers; c++) {
        /* A keyless re-init with a new IV disarms IV_GEN. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherInit(ctx, NULL, NULL, newIv, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, ivs[0]),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, ivs[0]),
            WOLFSSL_SUCCESS);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* The invocation field wraps without carrying into the fixed field. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)wrapIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, ivs[0]),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(ivs[0], wrapIv, NONCE_SZ);
        ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText[0], &outl, plainText,
            sizeof(plainText)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherFinal(ctx, cipherText[0], &outl),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1, ivs[1]),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(ivs[1], wrapIv, NONCE_SZ - 8);
        ExpectBufEQ(ivs[1] + NONCE_SZ - 8, zeros, sizeof(zeros));
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* IV_GEN refuses a nonce sealed without it (i == 0 Update/Final,
         * i == 1 EVP_Cipher) until SET_IV_FIXED installs a new one. */
        for (i = 0; i < 2; i++) {
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, NULL, 1),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                (void*)iv), WOLFSSL_SUCCESS);
            if (i == 0) {
                ExpectIntEQ(EVP_CipherUpdate(ctx, cipherText[0], &outl,
                    plainText, sizeof(plainText)), WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CipherFinal(ctx, cipherText[0], &outl),
                    WOLFSSL_SUCCESS);
            }
            else {
                ExpectIntGE(EVP_Cipher(ctx, cipherText[0], (byte*)plainText,
                    sizeof(plainText)), 0);
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[0]), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            /* A key-and-IV re-init replaces the sealed IV, then the pending
             * one. */
            ExpectIntEQ(EVP_CipherInit(ctx, NULL, key, newIv, 1),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[0]), WOLFSSL_SUCCESS);
            ExpectBufEQ(ivs[0], newIv, NONCE_SZ);
            ExpectIntEQ(EVP_CipherInit(ctx, NULL, key, iv, 1),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[0]), WOLFSSL_SUCCESS);
            ExpectBufEQ(ivs[0], iv, NONCE_SZ);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                (void*)iv), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[0]), WOLFSSL_SUCCESS);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* A failed open keeps the IV pending (i == 0 Update/Final,
         * i == 1 EVP_Cipher); the retry succeeds and the next IV follows. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, iv, 1),
            WOLFSSL_SUCCESS);
        /* ARIA's EVP_Cipher returns 0, not the length, on success. */
        ExpectIntEQ(EVP_Cipher(ctx, cipherText[1], (byte*)plainText,
            sizeof(plainText)), oneShot[c] ? (int)sizeof(plainText) : 0);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SZ,
            tags[1]), WOLFSSL_SUCCESS);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
        for (i = 0; i < 2; i++) {
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, NULL, 0),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                (void*)iv), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[0]), WOLFSSL_SUCCESS);
            ExpectBufEQ(ivs[0], iv, NONCE_SZ);
            for (k = 0; k < 2; k++) {
                tags[1][0] ^= 0x01;
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                    TAG_SZ, tags[1]), WOLFSSL_SUCCESS);
                if (i == 0) {
                    ExpectIntEQ(EVP_CipherUpdate(ctx, calcPlainText, &outl,
                        cipherText[1], sizeof(plainText)), WOLFSSL_SUCCESS);
                    ExpectIntEQ(EVP_CipherFinal(ctx, calcPlainText, &outl),
                        (k == 0) ? WOLFSSL_FAILURE : WOLFSSL_SUCCESS);
                }
                else if (k == 0) {
                    ExpectIntLT(EVP_Cipher(ctx, calcPlainText, cipherText[1],
                        sizeof(plainText)), 0);
                }
                else {
                    ExpectIntEQ(EVP_Cipher(ctx, calcPlainText, cipherText[1],
                        sizeof(plainText)),
                        oneShot[c] ? (int)sizeof(plainText) : 0);
                }
                if (k == 0) {
                    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                        -1, ivs[0]), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
                }
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[0]), WOLFSSL_SUCCESS);
            ExpectBufEQ(ivs[0], expIv, NONCE_SZ);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        if (!oneShot[c])
            continue;

        /* One-shot records: AAD on the first record only. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)iv), WOLFSSL_SUCCESS);
        for (i = 0; i < 2; i++) {
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, -1,
                ivs[i]), WOLFSSL_SUCCESS);
            if (i == 0) {
                ExpectIntGE(EVP_Cipher(ctx, NULL, (byte*)aad, sizeof(aad)),
                    0);
            }
            ExpectIntEQ(EVP_Cipher(ctx, cipherText[i], (byte*)plainText,
                sizeof(plainText)), (int)sizeof(plainText));
            if (isGcm[c]) {
                ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SZ,
                tags[i]), WOLFSSL_SUCCESS);
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
        ExpectBufEQ(ivs[1], expIv, NONCE_SZ);

        /* Record 0 opens only with its AAD, record 1 only without any. */
        for (i = 0; i < 4; i++) {
            rec = i / 2;
            withAad = i % 2;
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, ivs[rec], 0),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SZ,
                tags[rec]), WOLFSSL_SUCCESS);
            if (withAad) {
                ExpectIntEQ(EVP_CipherUpdate(ctx, NULL, &outl, aad,
                    sizeof(aad)), WOLFSSL_SUCCESS);
            }
            ExpectIntEQ(EVP_CipherUpdate(ctx, calcPlainText, &outl,
                cipherText[rec], sizeof(plainText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(ctx, calcPlainText, &outl),
                (withAad == (rec == 0)) ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }
    }

    res = EXPECT_RESULT();
#endif
    return res;
}

int test_wolfssl_EVP_sm4_ecb(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_ECB)
    EXPECT_DECLS;
    byte key[SM4_KEY_SIZE];
    byte plainText[SM4_BLOCK_SIZE] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF
    };
    byte cipherText[sizeof(plainText) + SM4_BLOCK_SIZE];
    byte decryptedText[sizeof(plainText) + SM4_BLOCK_SIZE];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz;

    XMEMSET(key, 0, sizeof(key));

    /* Encrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_ecb(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    /* Any tag length must fail - not an AEAD cipher. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, cipherText, &outSz, plainText,
        sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, cipherText + outSz, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, SM4_BLOCK_SIZE);
    ExpectBufNE(cipherText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    /* Decrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_sm4_ecb(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
        sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText + outSz, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectBufEQ(decryptedText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    res = EXPECT_RESULT();
#endif
    return res;
}

int test_wolfssl_EVP_sm4_cbc(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_CBC)
    EXPECT_DECLS;
    byte key[SM4_KEY_SIZE];
    byte iv[SM4_BLOCK_SIZE];
    byte plainText[SM4_BLOCK_SIZE] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF
    };
    byte cipherText[sizeof(plainText) + SM4_BLOCK_SIZE];
    byte decryptedText[sizeof(plainText) + SM4_BLOCK_SIZE];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));

    /* Encrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    /* Any tag length must fail - not an AEAD cipher. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, cipherText, &outSz, plainText,
        sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, cipherText + outSz, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, SM4_BLOCK_SIZE);
    ExpectBufNE(cipherText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    /* Decrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_sm4_cbc(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
        sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText + outSz, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectBufEQ(decryptedText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    /* Test partial Inits. CipherInit() allow setting of key and iv
     * in separate calls. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, EVP_sm4_cbc(), key, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, NULL, NULL, iv, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
         sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText + outSz, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectBufEQ(decryptedText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    res = EXPECT_RESULT();
#endif
    return res;
}

int test_wolfssl_EVP_sm4_ctr(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_CTR)
    EXPECT_DECLS;
    byte key[SM4_KEY_SIZE];
    byte iv[SM4_BLOCK_SIZE];
    byte plainText[] = {0xDE, 0xAD, 0xBE, 0xEF};
    byte cipherText[sizeof(plainText)];
    byte decryptedText[sizeof(plainText)];
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));

    /* Encrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_ctr(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    /* Any tag length must fail - not an AEAD cipher. */
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, cipherText, &outSz, plainText,
        sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, cipherText, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectBufNE(cipherText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    /* Decrypt. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_sm4_ctr(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
        sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(cipherText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectBufEQ(decryptedText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    /* Test partial Inits. CipherInit() allow setting of key and iv
     * in separate calls. */
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, EVP_sm4_ctr(), key, NULL, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_CipherInit(ctx, NULL, NULL, iv, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, decryptedText, &outSz, cipherText,
         sizeof(cipherText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(cipherText));
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, decryptedText, &outSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectBufEQ(decryptedText, plainText, sizeof(plainText));
    EVP_CIPHER_CTX_free(ctx);

    res = EXPECT_RESULT();
#endif
    return res;
}

/* EVP SM4-CBC/CTR must encrypt under the IV passed at init and keep the
 * chaining state across calls, matching the wolfCrypt SM4 API. */
int test_wolfssl_EVP_sm4_iv(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && \
    (defined(WOLFSSL_SM4_CBC) || defined(WOLFSSL_SM4_CTR))
    EXPECT_DECLS;
    static const byte key[SM4_KEY_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte iv[SM4_BLOCK_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const byte iv2[SM4_BLOCK_SIZE] = {
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f
    };
    static const byte plainText[SM4_BLOCK_SIZE * 3] = {
        0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb,
        0xcc, 0xcc, 0xcc, 0xcc, 0xdd, 0xdd, 0xdd, 0xdd,
        0xee, 0xee, 0xee, 0xee, 0xff, 0xff, 0xff, 0xff,
        0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
    };
    byte expected[sizeof(plainText)];
    byte cipherText[sizeof(plainText)];
    wc_Sm4 sm4;
    EVP_CIPHER_CTX* ctx = NULL;
    int outSz;

    XMEMSET(&sm4, 0, sizeof(sm4));

#ifdef WOLFSSL_SM4_CTR
    ExpectIntEQ(wc_Sm4Init(&sm4, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Sm4SetKey(&sm4, key, sizeof(key)), 0);
    ExpectIntEQ(wc_Sm4SetIV(&sm4, iv), 0);
    ExpectIntEQ(wc_Sm4CtrEncrypt(&sm4, expected, plainText,
        sizeof(plainText)), 0);
    wc_Sm4Free(&sm4);

    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_ctr(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, cipherText, &outSz, plainText,
        sizeof(plainText)), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sizeof(plainText));
    ExpectBufEQ(cipherText, expected, sizeof(expected));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* The counter must carry over between EVP_Cipher calls. */
    XMEMSET(cipherText, 0, sizeof(cipherText));
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_sm4_ctr(), key, iv, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
        SM4_BLOCK_SIZE), SM4_BLOCK_SIZE);
    ExpectIntEQ(EVP_Cipher(ctx, cipherText + SM4_BLOCK_SIZE,
        (byte*)plainText + SM4_BLOCK_SIZE,
        sizeof(plainText) - SM4_BLOCK_SIZE),
        sizeof(plainText) - SM4_BLOCK_SIZE);
    ExpectBufEQ(cipherText, expected, sizeof(expected));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* wolfSSL_SetInternalIV loads a replaced ctx->iv into the cipher. */
    ExpectIntEQ(wc_Sm4Init(&sm4, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Sm4SetKey(&sm4, key, sizeof(key)), 0);
    ExpectIntEQ(wc_Sm4SetIV(&sm4, iv2), 0);
    ExpectIntEQ(wc_Sm4CtrEncrypt(&sm4, expected, plainText,
        sizeof(plainText)), 0);
    wc_Sm4Free(&sm4);

    XMEMSET(cipherText, 0, sizeof(cipherText));
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_sm4_ctr(), key, iv, 1),
        WOLFSSL_SUCCESS);
    if (ctx != NULL) {
        XMEMCPY(ctx->iv, iv2, sizeof(iv2));
    }
    ExpectIntEQ(wolfSSL_SetInternalIV(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
        sizeof(plainText)), sizeof(plainText));
    ExpectBufEQ(cipherText, expected, sizeof(expected));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
#endif

#ifdef WOLFSSL_SM4_CBC
    ExpectIntEQ(wc_Sm4Init(&sm4, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Sm4SetKey(&sm4, key, sizeof(key)), 0);
    ExpectIntEQ(wc_Sm4SetIV(&sm4, iv), 0);
    ExpectIntEQ(wc_Sm4CbcEncrypt(&sm4, expected, plainText,
        sizeof(plainText)), 0);
    wc_Sm4Free(&sm4);

    XMEMSET(cipherText, 0, sizeof(cipherText));
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_sm4_cbc(), key, iv, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
        SM4_BLOCK_SIZE), SM4_BLOCK_SIZE);
    ExpectIntEQ(EVP_Cipher(ctx, cipherText + SM4_BLOCK_SIZE,
        (byte*)plainText + SM4_BLOCK_SIZE,
        sizeof(plainText) - SM4_BLOCK_SIZE),
        sizeof(plainText) - SM4_BLOCK_SIZE);
    ExpectBufEQ(cipherText, expected, sizeof(expected));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* wolfSSL_SetInternalIV loads a replaced ctx->iv into the cipher. */
    ExpectIntEQ(wc_Sm4Init(&sm4, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Sm4SetKey(&sm4, key, sizeof(key)), 0);
    ExpectIntEQ(wc_Sm4SetIV(&sm4, iv2), 0);
    ExpectIntEQ(wc_Sm4CbcEncrypt(&sm4, expected, plainText,
        sizeof(plainText)), 0);
    wc_Sm4Free(&sm4);

    XMEMSET(cipherText, 0, sizeof(cipherText));
    ExpectNotNull((ctx = EVP_CIPHER_CTX_new()));
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_sm4_cbc(), key, iv, 1),
        WOLFSSL_SUCCESS);
    if (ctx != NULL) {
        XMEMCPY(ctx->iv, iv2, sizeof(iv2));
    }
    ExpectIntEQ(wolfSSL_SetInternalIV(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_Cipher(ctx, cipherText, (byte*)plainText,
        sizeof(plainText)), sizeof(plainText));
    ExpectBufEQ(cipherText, expected, sizeof(expected));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
#endif

    res = EXPECT_RESULT();
#endif
    return res;
}

/* Each SM4 AEAD record sealed after EVP_CTRL_GCM_IV_GEN must use the nonce
 * that IV_GEN reported, and that nonce must advance by one per record. */
int test_wolfssl_EVP_sm4_aead_iv_gen(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && \
    (defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)) && \
    !defined(WC_NO_RNG) && !defined(_WIN32) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 2)))
    EXPECT_DECLS;
    enum {
        NUM_RECORDS = 3,
        NONCE_SZ = 12
    };
    static const byte key[SM4_KEY_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const byte iv[NONCE_SZ] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07
    };
    static const byte plainText[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    static const int fixedLens[2] = { -1, 4 };
    const EVP_CIPHER* ciphers[2];
    int numCiphers = 0;
    byte ivs[NUM_RECORDS][NONCE_SZ];
    byte expIv[NONCE_SZ];
    byte cipherText[sizeof(plainText)];
    byte calcPlainText[sizeof(plainText)];
    byte tag[SM4_BLOCK_SIZE];
    EVP_CIPHER_CTX* encCtx = NULL;
    EVP_CIPHER_CTX* decCtx = NULL;
    int t, c, f, m, j, k, outl, tagSz;

#ifdef WOLFSSL_SM4_GCM
    ciphers[numCiphers++] = EVP_sm4_gcm();
#endif
#ifdef WOLFSSL_SM4_CCM
    ciphers[numCiphers++] = EVP_sm4_ccm();
#endif

    /* t selects cipher, short tag, fixed-field form and sealing API
     * (EVP_Cipher when odd, EVP_CipherUpdate/Final when even). */
    XMEMSET(tag, 0, sizeof(tag));
    for (t = 0; t < numCiphers * 8; ++t) {
        c = t / 8;
        tagSz = (((t / 4) % 2) != 0) ? 12 : (int)sizeof(tag);
        f = (t / 2) % 2;
        m = t % 2;
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(encCtx, ciphers[c], key, NULL, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_SET_TAG, tagSz,
            tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED,
            fixedLens[f], (void*)iv), WOLFSSL_SUCCESS);
        if (m == 1) {
            /* No input means nothing was sealed. */
            ExpectIntLE(EVP_Cipher(encCtx, cipherText, NULL,
                sizeof(plainText)), 0);
        }

        for (j = 0; j < NUM_RECORDS; ++j) {
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN,
                -1, ivs[j]), WOLFSSL_SUCCESS);
            if (j == 0) {
                /* A second IV is refused until the first one is used. */
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN,
                    -1, expIv), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            }
            ExpectIntEQ(XMEMCMP(ivs[j], iv, 4), 0);
            if (j > 0) {
                XMEMCPY(expIv, ivs[j - 1], sizeof(expIv));
                for (k = NONCE_SZ - 1; k >= 0; k--) {
                    if (++expIv[k] != 0)
                        break;
                }
                ExpectBufEQ(ivs[j], expIv, sizeof(expIv));
            }

            if (m == 0) {
                ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl,
                    plainText, sizeof(plainText)), WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
                    WOLFSSL_SUCCESS);
            }
            else {
                ExpectIntEQ(EVP_Cipher(encCtx, cipherText,
                    (byte*)plainText, sizeof(plainText)),
                    sizeof(plainText));
                ExpectIntGE(EVP_Cipher(encCtx, NULL, NULL, 0), 0);
            }
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG,
                tagSz, tag), WOLFSSL_SUCCESS);

            /* The record must open under the nonce IV_GEN reported. */
            ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(decCtx, ciphers[c], key, ivs[j], 0),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
                tagSz, tag), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl,
                cipherText, sizeof(cipherText)), WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
                WOLFSSL_SUCCESS);
            ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
            EVP_CIPHER_CTX_free(decCtx);
            decCtx = NULL;
        }

        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;
    }

    /* A record that fails to open leaves its generated IV pending, so a retry
     * under the reported IV succeeds and the next IV follows it. */
    for (c = 0; c < numCiphers; ++c) {
        ExpectNotNull(encCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(encCtx, ciphers[c], key, iv, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherUpdate(encCtx, cipherText, &outl, plainText,
            sizeof(plainText)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherFinal(encCtx, cipherText, &outl),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        EVP_CIPHER_CTX_free(encCtx);
        encCtx = NULL;

        ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(decCtx, ciphers[c], key, NULL, 0),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[0]), WOLFSSL_SUCCESS);
        ExpectBufEQ(ivs[0], iv, sizeof(iv));
        tag[0] ^= 0x01;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl, cipherText,
            sizeof(cipherText)), WOLFSSL_SUCCESS);
        ExpectIntNE(EVP_CipherFinal(decCtx, calcPlainText, &outl),
            WOLFSSL_SUCCESS);
        tag[0] ^= 0x01;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherUpdate(decCtx, calcPlainText, &outl, cipherText,
            sizeof(cipherText)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherFinal(decCtx, calcPlainText, &outl),
            WOLFSSL_SUCCESS);
        ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[1]), WOLFSSL_SUCCESS);
        XMEMCPY(expIv, iv, sizeof(expIv));
        for (k = NONCE_SZ - 1; k >= 0; k--) {
            if (++expIv[k] != 0)
                break;
        }
        ExpectBufEQ(ivs[1], expIv, sizeof(expIv));
        EVP_CIPHER_CTX_free(decCtx);
        decCtx = NULL;

        /* Same through the one-shot EVP_Cipher API. */
        ExpectNotNull(decCtx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(decCtx, ciphers[c], key, NULL, 0),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
            (void*)iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[0]), WOLFSSL_SUCCESS);
        tag[0] ^= 0x01;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntLT(EVP_Cipher(decCtx, calcPlainText, cipherText,
            sizeof(cipherText)), 0);
        tag[0] ^= 0x01;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(decCtx, calcPlainText, cipherText,
            sizeof(cipherText)), sizeof(cipherText));
        ExpectBufEQ(calcPlainText, plainText, sizeof(plainText));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, -1,
            ivs[1]), WOLFSSL_SUCCESS);
        ExpectBufEQ(ivs[1], expIv, sizeof(expIv));
        EVP_CIPHER_CTX_free(decCtx);
        decCtx = NULL;
    }

    res = EXPECT_RESULT();
#endif
    return res;
}

int test_evp_cipher_sm4_gcm_message_iv(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_GCM)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* decryptCtx = EVP_CIPHER_CTX_new();
    byte key[SM4_KEY_SIZE] = {0};
    byte iv[GCM_NONCE_MID_SZ] = {1};
    byte cycleIv[GCM_NONCE_MID_SZ] = {3};
    byte input[4] = {1, 2, 3, 4};
    byte output[sizeof(input)] = {0};
    byte tag[SM4_BLOCK_SIZE] = {0};
#if !defined(_WIN32) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(2,0)) && !defined(WC_NO_RNG)
    byte generated[GCM_NONCE_MID_SZ] = {0};
    byte firstGenerated[GCM_NONCE_MID_SZ] = {0};
#endif
    int len = 0;

    ExpectNotNull(ctx);
    ExpectNotNull(decryptCtx);
    if (ctx != NULL && decryptCtx != NULL) {
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_gcm(), NULL,
                                      key, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        ExpectIntEQ(EVP_EncryptInit_ex(decryptCtx, EVP_sm4_gcm(), NULL,
                                      key, cycleIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decryptCtx, EVP_CTRL_GCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptInit_ex(decryptCtx, NULL, NULL,
                                      key, cycleIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decryptCtx, EVP_CTRL_GCM_SET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(decryptCtx, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(decryptCtx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_FAILURE);

        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectBufNE(output, input, sizeof(input));
        ExpectIntLT(EVP_Cipher(ctx, output, input, sizeof(input)), 0);

#if !defined(_WIN32) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(2,0)) && !defined(WC_NO_RNG)
        iv[0]++;
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                       4, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        ExpectBufEQ(generated, iv, 4);
        XMEMCPY(firstGenerated, generated, sizeof(generated));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        ExpectBufNE(generated, firstGenerated, sizeof(generated));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        XMEMCPY(firstGenerated, generated, sizeof(generated));
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
        ExpectBufNE(generated, firstGenerated, sizeof(generated));
        ExpectBufEQ(generated, iv, 4);
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
#endif
    }
    EVP_CIPHER_CTX_free(decryptCtx);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_sm4_gcm_zeroLen(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_GCM)
    /* Zero length plain text */
    EXPECT_DECLS;
    byte key[] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte iv[]  = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte plaintxt[1];
    int ivSz  = 12;
    int plaintxtSz = 0;
    unsigned char tag[16];
    unsigned char tag_kat[16] = {
        0x23,0x2f,0x0c,0xfe,0x30,0x8b,0x49,0xea,
        0x6f,0xc8,0x82,0x29,0xb5,0xdc,0x85,0x8d
    };

    byte ciphertxt[SM4_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[SM4_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;

    EVP_CIPHER_CTX *en = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *de = EVP_CIPHER_CTX_new();

    ExpectIntEQ(1, EVP_EncryptInit_ex(en, EVP_sm4_gcm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_EncryptUpdate(en, ciphertxt, &ciphertxtSz , plaintxt,
        plaintxtSz));
    ExpectIntEQ(1, EVP_EncryptFinal_ex(en, ciphertxt, &len));
    ciphertxtSz += len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_GCM_GET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_CIPHER_CTX_cleanup(en));

    ExpectIntEQ(0, ciphertxtSz);
    ExpectIntEQ(0, XMEMCMP(tag, tag_kat, sizeof(tag)));

    EVP_CIPHER_CTX_init(de);
    ExpectIntEQ(1, EVP_DecryptInit_ex(de, EVP_sm4_gcm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_GCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_DecryptUpdate(de, NULL, &len, ciphertxt, len));
    decryptedtxtSz = len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_GCM_SET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_DecryptFinal_ex(de, decryptedtxt, &len));
    decryptedtxtSz += len;
    ExpectIntEQ(0, decryptedtxtSz);

    EVP_CIPHER_CTX_free(en);
    EVP_CIPHER_CTX_free(de);

    res = EXPECT_RESULT();
#endif /* OPENSSL_EXTRA && WOLFSSL_SM4_GCM */
    return res;
}

int test_wolfssl_EVP_sm4_gcm(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_GCM)
    EXPECT_DECLS;
    byte *key = (byte*)"0123456789012345";
    /* A 128 bit IV */
    byte *iv = (byte*)"0123456789012345";
    int ivSz = SM4_BLOCK_SIZE;
    /* Message to be encrypted */
    byte *plaintxt = (byte*)"for things to change you have to change";
    /* Additional non-confidential data */
    byte *aad = (byte*)"Don't spend major time on minor things.";

    unsigned char tag[SM4_BLOCK_SIZE] = {0};
    int plaintxtSz = (int)XSTRLEN((char*)plaintxt);
    int aadSz = (int)XSTRLEN((char*)aad);
    byte ciphertxt[SM4_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[SM4_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;
    int i = 0;
    EVP_CIPHER_CTX en[2];
    EVP_CIPHER_CTX de[2];

    for (i = 0; i < 2; i++) {
        EVP_CIPHER_CTX_init(&en[i]);

        if (i == 0) {
            /* Default uses 96-bits IV length */
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_sm4_gcm(), NULL, key,
                iv));
        }
        else {
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_sm4_gcm(), NULL, NULL,
                NULL));
             /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_GCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
        }
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], ciphertxt, &len, plaintxt,
            plaintxtSz));
        ciphertxtSz = len;
        ExpectIntEQ(1, EVP_EncryptFinal_ex(&en[i], ciphertxt, &len));
        ciphertxtSz += len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_GCM_GET_TAG,
            SM4_BLOCK_SIZE, tag));
        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(&en[i]), 1);

        EVP_CIPHER_CTX_init(&de[i]);
        if (i == 0) {
            /* Default uses 96-bits IV length */
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_sm4_gcm(), NULL, key,
                iv));
        }
        else {
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_sm4_gcm(), NULL, NULL,
                NULL));
            /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));

        }
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        decryptedtxtSz = len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_TAG,
            SM4_BLOCK_SIZE, tag));
        ExpectIntEQ(1, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        decryptedtxtSz += len;
        ExpectIntEQ(ciphertxtSz, decryptedtxtSz);
        ExpectIntEQ(0, XMEMCMP(plaintxt, decryptedtxt, decryptedtxtSz));

        /* modify tag*/
        tag[SM4_BLOCK_SIZE-1]+=0xBB;
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_GCM_SET_TAG,
            SM4_BLOCK_SIZE, tag));
        /* fail due to wrong tag */
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        ExpectIntEQ(0, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        ExpectIntEQ(0, len);
        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(&de[i]), 1);
    }

    res = EXPECT_RESULT();
#endif /* OPENSSL_EXTRA && WOLFSSL_SM4_GCM */
    return res;
}

int test_evp_cipher_sm4_ccm_message_iv(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_CCM)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* decryptCtx = EVP_CIPHER_CTX_new();
    byte key[SM4_KEY_SIZE] = {0};
    byte iv[GCM_NONCE_MID_SZ] = {0};
    byte cycleIv[GCM_NONCE_MID_SZ] = {3};
    byte input[4] = {1, 2, 3, 4};
    byte output[sizeof(input)] = {0};
    byte tag[SM4_BLOCK_SIZE] = {0};
#if (defined(HAVE_AESGCM) || defined(WOLFSSL_SM4_GCM)) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(2,0))
    byte generated[GCM_NONCE_MID_SZ] = {0};
#endif
    int len = 0;

    iv[sizeof(iv) - 1] = 1;
    ExpectNotNull(ctx);
    ExpectNotNull(decryptCtx);
    if (ctx != NULL && decryptCtx != NULL) {
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_ccm(), NULL,
                                      key, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        ExpectIntEQ(EVP_EncryptInit_ex(decryptCtx, EVP_sm4_ccm(), NULL,
                                      key, cycleIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decryptCtx, EVP_CTRL_CCM_GET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptInit_ex(decryptCtx, NULL, NULL,
                                      key, cycleIv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(decryptCtx, EVP_CTRL_CCM_SET_TAG,
                    sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_DecryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptInit_ex(decryptCtx, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(decryptCtx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(decryptCtx, output, &len),
                    WOLFSSL_FAILURE);

        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_FAILURE);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, output, &len, input,
                                     sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, output, &len),
                    WOLFSSL_SUCCESS);

        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));
        ExpectBufNE(output, input, sizeof(input));
        ExpectIntLT(EVP_Cipher(ctx, output, input, sizeof(input)), 0);
        ExpectIntEQ(EVP_CIPHER_CTX_reset(ctx), WOLFSSL_SUCCESS);
        ExpectIntEQ(ctx->authIvUsed, 1);
        iv[0]++;
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_sm4_ccm(), NULL, key, iv),
                    WOLFSSL_SUCCESS);
#if (defined(HAVE_AESGCM) || defined(WOLFSSL_SM4_GCM)) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(2,0))
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                       -1, iv), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                       sizeof(generated), generated),
                    WOLFSSL_SUCCESS);
#endif
        ExpectIntEQ(EVP_Cipher(ctx, output, input, sizeof(input)),
                    (int)sizeof(input));

    }
    EVP_CIPHER_CTX_free(decryptCtx);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfssl_EVP_sm4_ccm_zeroLen(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_CCM)
    /* Zero length plain text */
    EXPECT_DECLS;
    byte key[] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte iv[]  = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    }; /* align */
    byte plaintxt[1];
    int ivSz  = 12;
    int plaintxtSz = 0;
    unsigned char tag[16];

    byte ciphertxt[SM4_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[SM4_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;

    EVP_CIPHER_CTX *en = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *de = EVP_CIPHER_CTX_new();

    ExpectIntEQ(1, EVP_EncryptInit_ex(en, EVP_sm4_ccm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_CCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_EncryptUpdate(en, ciphertxt, &ciphertxtSz , plaintxt,
                                     plaintxtSz));
    ExpectIntEQ(1, EVP_EncryptFinal_ex(en, ciphertxt, &len));
    ciphertxtSz += len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(en, EVP_CTRL_CCM_GET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_CIPHER_CTX_cleanup(en));

    ExpectIntEQ(0, ciphertxtSz);

    EVP_CIPHER_CTX_init(de);
    ExpectIntEQ(1, EVP_DecryptInit_ex(de, EVP_sm4_ccm(), NULL, key, iv));
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_CCM_SET_IVLEN, ivSz, NULL));
    ExpectIntEQ(1, EVP_DecryptUpdate(de, NULL, &len, ciphertxt, len));
    decryptedtxtSz = len;
    ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(de, EVP_CTRL_CCM_SET_TAG, 16, tag));
    ExpectIntEQ(1, EVP_DecryptFinal_ex(de, decryptedtxt, &len));
    decryptedtxtSz += len;
    ExpectIntEQ(0, decryptedtxtSz);

    EVP_CIPHER_CTX_free(en);
    EVP_CIPHER_CTX_free(de);

    res = EXPECT_RESULT();
#endif /* OPENSSL_EXTRA && WOLFSSL_SM4_CCM */
    return res;
}

int test_wolfssl_EVP_sm4_ccm(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SM4_CCM)
    EXPECT_DECLS;
    byte *key = (byte*)"0123456789012345";
    byte *iv = (byte*)"0123456789012";
    int ivSz = (int)XSTRLEN((char*)iv);
    /* Message to be encrypted */
    byte *plaintxt = (byte*)"for things to change you have to change";
    /* Additional non-confidential data */
    byte *aad = (byte*)"Don't spend major time on minor things.";

    unsigned char tag[SM4_BLOCK_SIZE] = {0};
    int plaintxtSz = (int)XSTRLEN((char*)plaintxt);
    int aadSz = (int)XSTRLEN((char*)aad);
    byte ciphertxt[SM4_BLOCK_SIZE * 4] = {0};
    byte decryptedtxt[SM4_BLOCK_SIZE * 4] = {0};
    int ciphertxtSz = 0;
    int decryptedtxtSz = 0;
    int len = 0;
    int i = 0;
    EVP_CIPHER_CTX en[2];
    EVP_CIPHER_CTX de[2];

    for (i = 0; i < 2; i++) {
        EVP_CIPHER_CTX_init(&en[i]);

        if (i == 0) {
            /* Default uses 96-bits IV length */
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_sm4_ccm(), NULL, key,
                iv));
        }
        else {
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], EVP_sm4_ccm(), NULL, NULL,
                NULL));
             /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_CCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_EncryptInit_ex(&en[i], NULL, NULL, key, iv));
        }
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_EncryptUpdate(&en[i], ciphertxt, &len, plaintxt,
            plaintxtSz));
        ciphertxtSz = len;
        ExpectIntEQ(1, EVP_EncryptFinal_ex(&en[i], ciphertxt, &len));
        ciphertxtSz += len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&en[i], EVP_CTRL_CCM_GET_TAG,
            SM4_BLOCK_SIZE, tag));
        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(&en[i]), 1);

        EVP_CIPHER_CTX_init(&de[i]);
        if (i == 0) {
            /* Default uses 96-bits IV length */
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_sm4_ccm(), NULL, key,
                iv));
        }
        else {
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], EVP_sm4_ccm(), NULL, NULL,
                NULL));
            /* non-default must to set the IV length first */
            ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_CCM_SET_IVLEN,
                ivSz, NULL));
            ExpectIntEQ(1, EVP_DecryptInit_ex(&de[i], NULL, NULL, key, iv));

        }
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        decryptedtxtSz = len;
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_CCM_SET_TAG,
            SM4_BLOCK_SIZE, tag));
        ExpectIntEQ(1, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        decryptedtxtSz += len;
        ExpectIntEQ(ciphertxtSz, decryptedtxtSz);
        ExpectIntEQ(0, XMEMCMP(plaintxt, decryptedtxt, decryptedtxtSz));

        /* modify tag*/
        tag[SM4_BLOCK_SIZE-1]+=0xBB;
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], NULL, &len, aad, aadSz));
        ExpectIntEQ(1, EVP_CIPHER_CTX_ctrl(&de[i], EVP_CTRL_CCM_SET_TAG,
            SM4_BLOCK_SIZE, tag));
        /* fail due to wrong tag */
        ExpectIntEQ(1, EVP_DecryptUpdate(&de[i], decryptedtxt, &len, ciphertxt,
            ciphertxtSz));
        ExpectIntEQ(0, EVP_DecryptFinal_ex(&de[i], decryptedtxt, &len));
        ExpectIntEQ(0, len);
        ExpectIntEQ(wolfSSL_EVP_CIPHER_CTX_cleanup(&de[i]), 1);
    }

    res = EXPECT_RESULT();
#endif /* OPENSSL_EXTRA && WOLFSSL_SM4_CCM */
    return res;
}


int test_wolfSSL_EVP_rc4(void)
{
    EXPECT_DECLS;
#if !defined(NO_RC4) && defined(OPENSSL_ALL)
    ExpectNotNull(wolfSSL_EVP_rc4());
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_enc_null(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    ExpectNotNull(wolfSSL_EVP_enc_null());
#endif
    return EXPECT_RESULT();
}
int test_wolfSSL_EVP_rc2_cbc(void)

{
    EXPECT_DECLS;
#if defined(WOLFSSL_QT) && !defined(NO_WOLFSSL_STUB)
    ExpectNull(wolfSSL_EVP_rc2_cbc());
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_mdc2(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_STUB) && defined(OPENSSL_ALL)
    ExpectNull(wolfSSL_EVP_mdc2());
#endif
    return EXPECT_RESULT();
}

/*
 * The 3DES ECB entry points reject a context that has no key, and that is
 * visible here: wolfSSL_EVP_CipherInit only calls wc_Des3_SetKey when a key is
 * supplied, so initializing EVP_des_ede3_ecb() with a NULL key and then
 * feeding it data used to run against the zeroed key schedule and report
 * success. It must fail instead. The ordinary two-stage OpenSSL idiom --
 * install the cipher, then install the key -- does key the context and must
 * keep working.
 *
 * FIPS builds use the FIPS-certified DES3 implementation, which does not track
 * key state, so skip the test for FIPS.
 */
int test_wolfSSL_EVP_des_ede3_ecb_no_key(void)
{
    EXPECT_DECLS;
#if !defined(NO_DES3) && !defined(HAVE_FIPS) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_DES_ECB)
    EVP_CIPHER_CTX* ctx = NULL;
    byte out[32];
    int outl = 0;
    const byte key[24] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xde,0xba,0x98,0x76,0x54,0x32,0x10,
        0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67
    };
    const byte in[16] = {
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20
    };

    XMEMSET(out, 0, sizeof(out));

    /* No key ever supplied: the update must not produce ciphertext. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_des_ede3_ecb(), NULL, NULL, 1), 1);
    ExpectIntNE(EVP_CipherUpdate(ctx, out, &outl, in, (int)sizeof(in)), 1);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Cipher first, key second: unaffected. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_des_ede3_ecb(), NULL, NULL, 1), 1);
    ExpectIntEQ(EVP_CipherInit(ctx, NULL, key, NULL, 1), 1);
    ExpectIntEQ(EVP_CipherUpdate(ctx, out, &outl, in, (int)sizeof(in)), 1);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/*
 * The DES-CBC branch of wolfSSL_EVP_Cipher used to discard the return value of
 * wc_Des_CbcEncrypt / wc_Des_CbcDecrypt. Because ret starts at WOLFSSL_FAILURE
 * (numerically zero), the "if (ret == 0)" success path then ran unconditionally
 * and a rounded byte count was reported even when the DES call had rejected the
 * request. A length that is not a multiple of DES_BLOCK_SIZE makes the software
 * DES path return BAD_LENGTH_E, so the one-shot EVP_Cipher call must now fail
 * rather than return a positive length. A block-multiple length still succeeds.
 *
 * FIPS builds use the FIPS-certified DES3 implementation for 3DES, but single
 * DES is not a FIPS algorithm, so skip the test for FIPS.
 */
int test_wolfSSL_EVP_Cipher_des_cbc_error(void)
{
    EXPECT_DECLS;
#if !defined(NO_DES3) && !defined(HAVE_FIPS) && defined(OPENSSL_EXTRA)
    EVP_CIPHER_CTX* ctx = NULL;
    const byte key[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
    const byte iv[8]  = { 0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef };
    const byte in[16] = {
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20
    };
    byte out[16];

    XMEMSET(out, 0, sizeof(out));

    /* Not a multiple of DES_BLOCK_SIZE: the DES call fails and EVP_Cipher must
     * report the failure, not a rounded byte count. Both the encrypt and the
     * decrypt arm of the switch must propagate the error. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_des_cbc(), key, iv, 1), 1);
    ExpectIntLT(EVP_Cipher(ctx, out, in, 15), 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_des_cbc(), key, iv, 0), 1);
    ExpectIntLT(EVP_Cipher(ctx, out, in, 15), 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* A block-multiple length still succeeds and reports the full length. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_des_cbc(), key, iv, 1), 1);
    ExpectIntEQ(EVP_Cipher(ctx, out, in, (word32)sizeof(in)), (int)sizeof(in));
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test for integer overflow in EVP AEAD AAD accumulation.
 *
 * wolfSSL_EVP_CipherUpdate_GCM_AAD (and the CCM/ARIA variants) compute
 * allocation sizes as (ctx->authInSz + inl) where both operands are int.
 * Repeated AAD calls can accumulate authInSz to a value where adding inl
 * overflows the signed int sum. The overflowed value is then cast to size_t
 * for XMALLOC/XREALLOC, producing either:
 *   - A huge allocation on 64-bit (masking the bug as MEMORY_E), or
 *   - A potential heap buffer overflow on 32-bit if the wrapped size is small
 *     enough to succeed but the subsequent XMEMCPY uses the original large
 *     authInSz offset.
 *
 * This test simulates the overflow condition by directly setting authInSz near
 * INT_MAX after legitimate initialization, then calling EVP_EncryptUpdate with
 * AAD that triggers the overflow. A properly-fixed implementation should detect
 * the overflow and return WOLFSSL_FAILURE before attempting the allocation.
 */
int test_evp_cipher_pkcs7_pad_zero(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    defined(OPENSSL_EXTRA)
    EVP_CIPHER_CTX *ctx = NULL;
    /* AES-128-CBC key and IV */
    byte key[AES_BLOCK_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    byte iv[AES_BLOCK_SIZE] = {0};
    /* Two plaintext blocks, with the last byte set to 0x00. When decrypted
     * with padding enabled, the last byte (0x00) will be interpreted as the
     * PKCS#7 padding length, which is invalid (valid range is 1..block_size).
     * Using two blocks ensures CipherUpdate outputs the first block and
     * CipherFinal processes the second (last) block through checkPad. */
    byte plain[AES_BLOCK_SIZE * 2] = {
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00
    };
    byte cipher[AES_BLOCK_SIZE * 3];
    byte decrypted[AES_BLOCK_SIZE * 3];
    int outl = 0;
    int total = 0;

    /* Encrypt two plaintext blocks with padding disabled so the ciphertext
     * is exactly two blocks. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_cbc(), key, iv, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(ctx, cipher, &outl, plain,
        AES_BLOCK_SIZE * 2), WOLFSSL_SUCCESS);
    total = outl;
    ExpectIntEQ(EVP_CipherFinal(ctx, cipher + total, &outl), WOLFSSL_SUCCESS);
    total += outl;
    ExpectIntEQ(total, AES_BLOCK_SIZE * 2);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Decrypt the ciphertext with padding enabled (the default).
     * CipherUpdate should output the first block. CipherFinal processes
     * the last block through checkPad, which should reject padding value 0. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_cbc(), key, iv, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CipherUpdate(ctx, decrypted, &outl, cipher, total),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outl, AES_BLOCK_SIZE);
    ExpectIntNE(EVP_CipherFinal(ctx, decrypted + outl, &outl),
        WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);

#endif /* !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_128 && OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

/* EVP_Cipher(ctx, NULL, NULL, 0) finishes a GCM or ChaCha20-Poly1305 open and
 * must fail on a bad tag, also when the message has no ciphertext. A CCM open
 * of an empty message is an output-only call. */
int test_evp_cipher_aead_cipher_final(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    byte key[32];
    byte iv[12];
    byte aad[] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    byte msg[16];
    byte ct[16];
    byte pt[16];
    byte tag[16];
    byte t[16];
    EVP_CIPHER_CTX* ctx = NULL;
    int outl = 0;
    int m;
    int a;
    int bad;
    int v;

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0x22, sizeof(iv));
    XMEMSET(msg, 0x33, sizeof(msg));

    /* a: no AAD or AAD; m: ciphertext length 0 or 16 */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128)
    /* v: final as (NULL, NULL) or (out, NULL) */
    for (a = 0; a < 2; a++) {
    for (m = 0; m <= 16; m += 16) {
        Aes aes;

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, 16), 0);
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, ct, msg, (word32)m, iv,
            sizeof(iv), tag, sizeof(tag), a ? aad : NULL,
            a ? (word32)sizeof(aad) : 0), 0);
        wc_AesFree(&aes);
        for (bad = 0; bad < 2; bad++) {
            for (v = 0; v < 2; v++) {
                XMEMCPY(t, tag, sizeof(t));
                t[0] ^= (byte)bad;
                ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
                ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_gcm(), key, iv, 0),
                    WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                    sizeof(t), t), WOLFSSL_SUCCESS);
                if (a) {
                    ExpectIntEQ(EVP_Cipher(ctx, NULL, aad, sizeof(aad)),
                        (int)sizeof(aad));
                }
                if ((m > 0) && !bad) {
                    ExpectIntEQ(EVP_Cipher(ctx, pt, ct, (word32)m), m);
                    ExpectBufEQ(pt, msg, m);
                }
                else if (m > 0) {
                    (void)EVP_Cipher(ctx, pt, ct, (word32)m);
                }
                if (bad) {
                    ExpectIntLT(EVP_Cipher(ctx, (v == 0) ? NULL : pt, NULL, 0),
                        0);
                }
                else {
                    ExpectIntEQ(EVP_Cipher(ctx, (v == 0) ? NULL : pt, NULL, 0),
                        0);
                }
                EVP_CIPHER_CTX_free(ctx);
                ctx = NULL;
            }
        }
    }
    }
#endif

#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
    for (a = 0; a < 2; a++) {
        Aes aes;

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, 16), 0);
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, ct, msg, 0, iv, sizeof(iv), tag,
            sizeof(tag), a ? aad : NULL, a ? (word32)sizeof(aad) : 0), 0);
        wc_AesFree(&aes);
        for (bad = 0; bad < 2; bad++) {
            XMEMCPY(t, tag, sizeof(t));
            t[0] ^= (byte)bad;
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_ccm(), key, iv, 0),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG,
                sizeof(t), t), WOLFSSL_SUCCESS);
            if (a) {
                ExpectIntEQ(EVP_Cipher(ctx, NULL, aad, sizeof(aad)),
                    (int)sizeof(aad));
            }
            if (bad) {
                ExpectIntLT(EVP_Cipher(ctx, pt, NULL, 0), 0);
            }
            else {
                ExpectIntEQ(EVP_Cipher(ctx, pt, NULL, 0), 0);
            }
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }
    }
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    /* v: final with EVP_Cipher or EVP_CipherFinal */
    for (a = 0; a < 2; a++) {
    for (m = 0; m <= 16; m += 16) {
        ExpectIntEQ(wc_ChaCha20Poly1305_Encrypt(key, iv, a ? aad : NULL,
            a ? (word32)sizeof(aad) : 0, msg, (word32)m, ct, tag), 0);
        for (bad = 0; bad < 2; bad++) {
            for (v = 0; v < 2; v++) {
                XMEMCPY(t, tag, sizeof(t));
                t[0] ^= (byte)bad;
                ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
                ExpectIntEQ(EVP_CipherInit(ctx, EVP_chacha20_poly1305(), key,
                    iv, 0), WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                    sizeof(t), t), WOLFSSL_SUCCESS);
                if (a) {
                    ExpectIntEQ(EVP_CipherUpdate(ctx, NULL, &outl, aad,
                        sizeof(aad)), WOLFSSL_SUCCESS);
                }
                if (m > 0) {
                    ExpectIntEQ(EVP_CipherUpdate(ctx, pt, &outl, ct, m),
                        WOLFSSL_SUCCESS);
                }
                /* only the final call is supported */
                ExpectIntLT(EVP_Cipher(ctx, NULL, aad, sizeof(aad)), 0);
                if (v == 0) {
                    if (bad) {
                        ExpectIntLT(EVP_Cipher(ctx, NULL, NULL, 0), 0);
                    }
                    else {
                        ExpectIntEQ(EVP_Cipher(ctx, NULL, NULL, 0), 0);
                    }
                }
                else {
                    ExpectIntEQ(EVP_CipherFinal(ctx, pt, &outl),
                        bad ? WOLFSSL_FAILURE : WOLFSSL_SUCCESS);
                }
                if (!bad) {
                    ExpectBufEQ(pt, msg, m);
                }
                EVP_CIPHER_CTX_free(ctx);
                ctx = NULL;
            }
        }
    }
    }
#endif

    (void)ctx;
    (void)outl;
    (void)m;
    (void)a;
    (void)bad;
    (void)v;
    (void)key;
    (void)iv;
    (void)aad;
    (void)msg;
    (void)ct;
    (void)pt;
    (void)tag;
    (void)t;
#endif
    return EXPECT_RESULT();
}

/* A decrypt context reused for a new message under a new IV must not carry
 * over the previous message's verified state to an empty final. */
int test_evp_cipher_aead_cipher_reuse(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    const WOLFSSL_EVP_CIPHER* ciphers[4];
    int isCcm[4];
    int n = 0;
    int c;
    byte key[16];
    byte iv[12];
    byte iv2[12];
    byte msg[16];
    byte ct[16];
    byte pt[16];
    byte tag[16];
    EVP_CIPHER_CTX* ctx = NULL;

#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128)
    ciphers[n] = EVP_aes_128_gcm(); isCcm[n++] = 0;
#endif
#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
    ciphers[n] = EVP_aes_128_ccm(); isCcm[n++] = 1;
#endif
#ifdef WOLFSSL_SM4_GCM
    ciphers[n] = EVP_sm4_gcm(); isCcm[n++] = 0;
#endif
#ifdef WOLFSSL_SM4_CCM
    ciphers[n] = EVP_sm4_ccm(); isCcm[n++] = 1;
#endif

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0x22, sizeof(iv));
    XMEMSET(iv2, 0x44, sizeof(iv2));
    XMEMSET(msg, 0x33, sizeof(msg));

    for (c = 0; c < n; c++) {
        /* seal one 16-byte message */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, iv, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(ctx, ct, msg, sizeof(msg)), (int)sizeof(msg));
        if (!isCcm[c]) {
            ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
        }
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* open it, then reuse the context under a new IV with no tag set
         * for the new, empty message */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, iv, 0),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_Cipher(ctx, pt, ct, sizeof(ct)), (int)sizeof(ct));
        ExpectBufEQ(pt, msg, sizeof(msg));
        /* setting the same tag again does not start a new message */
        ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
            sizeof(tag), tag), WOLFSSL_SUCCESS);
        if (!isCcm[c]) {
            ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
        }
        ExpectIntEQ(EVP_CipherInit(ctx, NULL, NULL, iv2, 0), WOLFSSL_SUCCESS);
        ExpectIntLT(EVP_Cipher(ctx, pt, NULL, 0), 0);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    (void)ciphers;
    (void)isCcm;
    (void)c;
    (void)key;
    (void)iv;
    (void)iv2;
    (void)msg;
    (void)ct;
    (void)pt;
    (void)tag;
#endif
    return EXPECT_RESULT();
}

/* An empty or AAD-only message sealed through EVP_Cipher() gets a tag that
 * opens, and a failed ChaCha20-Poly1305 open does not expose the valid tag. */
int test_evp_cipher_aead_empty_seal(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    const WOLFSSL_EVP_CIPHER* ciphers[4];
    int isCcm[4];
    int n = 0;
    int c;
    int a;
    int bad;
    byte key[32];
    byte iv[12];
    byte aad[5];
    byte buf[16];
    byte tag[16];
    byte t[16];
    EVP_CIPHER_CTX* ctx = NULL;

#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    !defined(WOLFSSL_AESGCM_STREAM)
    ciphers[n] = EVP_aes_128_gcm(); isCcm[n++] = 0;
#endif
#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
    ciphers[n] = EVP_aes_128_ccm(); isCcm[n++] = 1;
#endif
#ifdef WOLFSSL_SM4_GCM
    ciphers[n] = EVP_sm4_gcm(); isCcm[n++] = 0;
#endif
#ifdef WOLFSSL_SM4_CCM
    ciphers[n] = EVP_sm4_ccm(); isCcm[n++] = 1;
#endif

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0x22, sizeof(iv));
    XMEMSET(aad, 0x33, sizeof(aad));

    /* a: no AAD or AAD only */
    for (c = 0; c < n; c++) {
        for (a = 0; a < 2; a++) {
            XMEMSET(tag, 0, sizeof(tag));
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, iv, 1),
                WOLFSSL_SUCCESS);
            if (a) {
                ExpectIntEQ(EVP_Cipher(ctx, NULL, aad, sizeof(aad)),
                    (int)sizeof(aad));
            }
            ExpectIntGE(EVP_Cipher(ctx, isCcm[c] ? buf : NULL, NULL, 0), 0);
            ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                sizeof(tag), tag), WOLFSSL_SUCCESS);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;

            for (bad = 0; bad < 2; bad++) {
                XMEMCPY(t, tag, sizeof(t));
                t[0] ^= (byte)bad;
                ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
                ExpectIntEQ(EVP_CipherInit(ctx, ciphers[c], key, iv, 0),
                    WOLFSSL_SUCCESS);
                ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                    sizeof(t), t), WOLFSSL_SUCCESS);
                if (a) {
                    ExpectIntEQ(EVP_Cipher(ctx, NULL, aad, sizeof(aad)),
                        (int)sizeof(aad));
                }
                if (bad) {
                    ExpectIntLT(EVP_Cipher(ctx, isCcm[c] ? buf : NULL, NULL,
                        0), 0);
                }
                else {
                    ExpectIntGE(EVP_Cipher(ctx, isCcm[c] ? buf : NULL, NULL,
                        0), 0);
                }
                EVP_CIPHER_CTX_free(ctx);
                ctx = NULL;
            }
        }
    }

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_chacha20_poly1305(), key, iv, 1),
        WOLFSSL_SUCCESS);
    ExpectIntGE(EVP_Cipher(ctx, NULL, NULL, 0), 0);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
        sizeof(tag), tag), WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    XMEMCPY(t, tag, sizeof(t));
    t[0] ^= 0x01;
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, EVP_chacha20_poly1305(), key, iv, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
        sizeof(t), t), WOLFSSL_SUCCESS);
    ExpectIntLT(EVP_Cipher(ctx, NULL, NULL, 0), 0);
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
        sizeof(buf), buf), WOLFSSL_SUCCESS);
    ExpectBufEQ(buf, t, sizeof(t));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
#endif

    (void)ciphers;
    (void)isCcm;
    (void)c;
    (void)a;
    (void)bad;
    (void)key;
    (void)iv;
    (void)aad;
    (void)buf;
    (void)tag;
    (void)t;
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_aead_aad_overflow(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AES_256) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_AESGCM_STREAM)

    WOLFSSL_EVP_CIPHER_CTX *ctx = NULL;
    byte key[32] = {0};
    byte iv[12] = {0};
    byte aad[32] = {0};
    int outl = 0;
    int savedAuthInSz;

    /* Initialize AES-256-GCM encryption context */
    ctx = EVP_CIPHER_CTX_new();
    ExpectNotNull(ctx);
    ExpectIntEQ(WOLFSSL_SUCCESS, EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(),
        NULL, key, iv));

    /* Feed a small legitimate AAD to allocate authIn */
    ExpectIntEQ(WOLFSSL_SUCCESS, EVP_EncryptUpdate(ctx, NULL, &outl, aad, 16));

    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ctx->authInSz, 16);

        /* Simulate accumulated AAD near INT_MAX.
         * In a real attack scenario, an attacker controlling AAD input to a
         * server could accumulate authInSz toward INT_MAX through many calls.
         * We set it directly to avoid needing ~2GB of actual allocations.
         */
        savedAuthInSz = ctx->authInSz;
        ctx->authInSz = INT_MAX - 16;

        /* Attempt AAD update that causes overflow:
         *   (INT_MAX - 16) + 32 = INT_MAX + 16
         * This overflows signed int (undefined behavior in C). The result:
         *   - As signed int: wraps to INT_MIN + 15 (on 2's complement)
         *   - Cast to size_t on 64-bit: ~0xFFFFFFFF8000000F (huge)
         *   - Cast to size_t on 32-bit: ~0x8000000F (~2GB)
         *
         * With no overflow check, the code proceeds to XREALLOC with the
         * wrapped size. On 64-bit this fails (MEMORY_E), accidentally
         * preventing corruption. On 32-bit, if the allocation succeeds,
         * XMEMCPY writes at offset (INT_MAX - 16) into the buffer, causing
         * heap corruption.
         */
        ExpectIntNE(WOLFSSL_SUCCESS,
            EVP_EncryptUpdate(ctx, NULL, &outl, aad, 32));

        /* Restore authInSz so cleanup doesn't operate on corrupted state */
        if (ctx != NULL)
            ctx->authInSz = savedAuthInSz;
    }

    EVP_CIPHER_CTX_free(ctx);

#endif /* OPENSSL_EXTRA && HAVE_AESGCM && WOLFSSL_AES_256 */
    return EXPECT_RESULT();
}

int test_evp_cipher_init_change_cipher(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_AESGCM) && \
    ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || FIPS_VERSION_GE(2,0))
    byte key[64];
    byte iv[16];
    byte pt[16];
    byte out[64];
    int outl = 0;
    int total = 0;
    EVP_CIPHER_CTX* ctx = NULL;

    XMEMSET(key, 1, sizeof(key));
    /* AES-XTS requires its two key halves to differ. */
    XMEMSET(key + 32, 2, 32);
    XMEMSET(iv, 3, sizeof(iv));

    /* Re-initializing a used context for a different cipher must report the
     * requested cipher's parameters, matching a fresh context. */

    /* AES-256-CBC then AES-128-GCM: the nonce length is the GCM default. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_iv_length(ctx), GCM_NONCE_MID_SZ);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Same, with a reset in between (the documented reuse path). */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_reset(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_iv_length(ctx), GCM_NONCE_MID_SZ);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Disabling padding then resetting restores default padding, so a
     * block-aligned CBC encryption is padded with a full block again. */
    XMEMSET(pt, 4, sizeof(pt));
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_reset(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, pt, (int)sizeof(pt)),
        WOLFSSL_SUCCESS);
    total = outl;
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out + total, &outl), WOLFSSL_SUCCESS);
    total += outl;
    ExpectIntEQ(total, (int)sizeof(pt) + WC_AES_BLOCK_SIZE);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Changing cipher directly keeps padding disabled, so no padding block. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, pt, (int)sizeof(pt)),
        WOLFSSL_SUCCESS);
    total = outl;
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out + total, &outl), WOLFSSL_SUCCESS);
    total += outl;
    ExpectIntEQ(total, (int)sizeof(pt));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* AES-128-GCM then the null cipher: no GCM mode is left behind. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_enc_null(), NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_flags(ctx) & WOLFSSL_EVP_CIPH_MODE, 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* AES-256-CBC then AES-128-CBC with no IV: a later NULL-IV init must not
     * bring back the first cipher's IV, so the output matches a fresh
     * context. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out + 32, &outl, pt, (int)sizeof(pt)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outl, (int)sizeof(pt));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, pt, (int)sizeof(pt)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outl, (int)sizeof(pt));
    ExpectBufEQ(out, out + 32, sizeof(pt));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

#ifndef NO_RC4
    /* AES-128-CBC decrypt then RC4 encrypt: the direction follows the new
     * init, in both directions. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_is_encrypting(ctx), 1);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_is_encrypting(ctx), 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
#endif /* !NO_RC4 */

#if !defined(NO_DES3)
    /* 3DES-CBC then AES-128-GCM: the nonce length is the GCM default. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_iv_length(ctx), GCM_NONCE_MID_SZ);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* DES-CBC then 3DES-CBC: the key length is the 3DES length. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_key_length(ctx), 24);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
#endif /* !NO_DES3 */

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    /* The ChaCha20-Poly1305 key buffer is wiped by its own size, so a larger
     * key length set afterwards must not make the free write past it. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_CIPHER_CTX_set_key_length(ctx, 64), WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
#endif /* HAVE_CHACHA && HAVE_POLY1305 */
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(HAVE_AESGCM) && \
    ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || FIPS_VERSION_GE(2,0))
    #define TEST_EVP_AEAD_REINIT_GCM
#endif
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(HAVE_AESCCM) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define TEST_EVP_AEAD_REINIT_CCM
#endif

#if defined(TEST_EVP_AEAD_REINIT_GCM) || defined(TEST_EVP_AEAD_REINIT_CCM)
/* Encrypt and decrypt a message on contexts that were given part of an earlier
 * message and check the results match a fresh context. */
static int test_evp_aead_reinit_one(const EVP_CIPHER* cipher)
{
    EXPECT_DECLS;
    EVP_CIPHER_CTX* ctx = NULL;
    byte key[AES_128_KEY_SIZE];
    byte iv1[GCM_NONCE_MID_SZ];
    byte iv2[GCM_NONCE_MID_SZ];
    byte first[48];
    byte msg[16];
    byte refCt[sizeof(first) + sizeof(msg)];
    byte refTag[WC_AES_BLOCK_SIZE];
    byte out[sizeof(first) + sizeof(msg)];
    byte tag[WC_AES_BLOCK_SIZE];
    int len = 0;
    int total = 0;

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv1, 0x22, sizeof(iv1));
    XMEMSET(iv2, 0x33, sizeof(iv2));
    XMEMSET(first, 0x44, sizeof(first));
    XMEMSET(msg, 0x55, sizeof(msg));
    XMEMSET(refCt, 0, sizeof(refCt));
    XMEMSET(refTag, 0, sizeof(refTag));

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv2),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, refCt, &len, msg, (int)sizeof(msg)),
        WOLFSSL_SUCCESS);
    total = len;
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, refCt + total, &len),
        WOLFSSL_SUCCESS);
    total += len;
    ExpectIntEQ(total, (int)sizeof(msg));
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
        (int)sizeof(refTag), refTag), WOLFSSL_SUCCESS);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* An init with a new IV starts a new message, without the data given to
     * Update for the unfinished one. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &len, first, (int)sizeof(first)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv2),
        WOLFSSL_SUCCESS);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &len, msg, (int)sizeof(msg)),
        WOLFSSL_SUCCESS);
    total = len;
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out + total, &len), WOLFSSL_SUCCESS);
    total += len;
    ExpectIntEQ(total, (int)sizeof(msg));
    ExpectBufEQ(out, refCt, sizeof(msg));
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
        (int)sizeof(tag), tag), WOLFSSL_SUCCESS);
    ExpectBufEQ(tag, refTag, sizeof(tag));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &len, first, (int)sizeof(first)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, iv2),
        WOLFSSL_SUCCESS);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &len, refCt, (int)sizeof(msg)),
        WOLFSSL_SUCCESS);
    total = len;
    ExpectIntEQ(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
        (int)sizeof(refTag), refTag), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + total, &len), WOLFSSL_SUCCESS);
    total += len;
    ExpectIntEQ(total, (int)sizeof(msg));
    ExpectBufEQ(out, msg, sizeof(msg));
    EVP_CIPHER_CTX_free(ctx);

    return EXPECT_RESULT();
}
#endif

int test_evp_cipher_aead_reinit_new_message(void)
{
    EXPECT_DECLS;
#ifdef TEST_EVP_AEAD_REINIT_GCM
    ExpectIntEQ(test_evp_aead_reinit_one(EVP_aes_128_gcm()), TEST_SUCCESS);
#endif
#ifdef TEST_EVP_AEAD_REINIT_CCM
    ExpectIntEQ(test_evp_aead_reinit_one(EVP_aes_128_ccm()), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_EVP_AES_KEYWRAP)
/* Wrap in, unwrap back, check we got the original.  Covers lengths the
 * published vectors do not. */
static int aesWrapRoundTrip(const WOLFSSL_EVP_CIPHER* cipher, const byte* kek,
    const byte* data, int dataLen, int padded)
{
    EXPECT_DECLS;
    EVP_CIPHER_CTX* ctx = NULL;
    byte wrapped[128];
    byte back[128];
    int wrappedLen = 0;
    int backLen = 0;
    int finalLen = 0;
    int expectLen = padded ?
        ((((dataLen + 7) / 8) * 8) + 8) : (dataLen + 8);

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, cipher, NULL, kek, NULL), 1);
    ExpectIntEQ(EVP_EncryptUpdate(ctx, wrapped, &wrappedLen, data, dataLen),
        1);
    ExpectIntEQ(wrappedLen, expectLen);
    ExpectIntEQ(EVP_EncryptFinal_ex(ctx, wrapped + wrappedLen, &finalLen), 1);
    ExpectIntEQ(finalLen, 0);
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, cipher, NULL, kek, NULL), 1);
    ExpectIntEQ(EVP_DecryptUpdate(ctx, back, &backLen, wrapped, wrappedLen),
        1);
    /* The padded form reports the original length, not the padded one. */
    ExpectIntEQ(backLen, dataLen);
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, back + backLen, &finalLen), 1);
    ExpectIntEQ(XMEMCMP(back, data, (size_t)dataLen), 0);
    EVP_CIPHER_CTX_free(ctx);

    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_EVP_aes_wrap(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_EVP_AES_KEYWRAP)
    /* RFC 3394 sec. 4.1 / 4.2 / 4.3: a 128 bit key under 128, 192 and 256 bit
     * KEKs. */
#ifdef WOLFSSL_AES_128
    static const byte kek128[] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
    };
#endif
#ifdef WOLFSSL_AES_192
    static const byte kek192[] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17
    };
#endif
#ifdef WOLFSSL_AES_256
    static const byte kek256[] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };
#endif
    static const byte keyData[] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF
    };
#ifdef WOLFSSL_AES_128
    static const byte wrap128[] = {
        0x1F,0xA6,0x8B,0x0A,0x81,0x12,0xB4,0x47,
        0xAE,0xF3,0x4B,0xD8,0xFB,0x5A,0x7B,0x82,
        0x9D,0x3E,0x86,0x23,0x71,0xD2,0xCF,0xE5
    };
#endif
#ifdef WOLFSSL_AES_192
    static const byte wrap192[] = {
        0x96,0x77,0x8B,0x25,0xAE,0x6C,0xA4,0x35,
        0xF9,0x2B,0x5B,0x97,0xC0,0x50,0xAE,0xD2,
        0x46,0x8A,0xB8,0xA1,0x7A,0xD8,0x4E,0x5D
    };
#endif
#ifdef WOLFSSL_AES_256
    static const byte wrap256[] = {
        0x64,0xE8,0xC3,0xF9,0xCE,0x0F,0x5B,0xA2,
        0x63,0xE9,0x77,0x79,0x05,0x81,0x8A,0x2A,
        0x93,0xC8,0x19,0x1E,0x7D,0x6E,0x8A,0xE7
    };
#endif
    struct {
        const char* name;
        const byte* kek;
        int kekLen;
        const byte* expect;
        int nid;
        const WOLFSSL_EVP_CIPHER* (*cipher)(void);
    } cases[] = {
#ifdef WOLFSSL_AES_128
        { "id-aes128-wrap", kek128, 16, wrap128, NID_id_aes128_wrap,
          wolfSSL_EVP_aes_128_wrap },
#endif
#ifdef WOLFSSL_AES_192
        { "id-aes192-wrap", kek192, 24, wrap192, NID_id_aes192_wrap,
          wolfSSL_EVP_aes_192_wrap },
#endif
#ifdef WOLFSSL_AES_256
        { "id-aes256-wrap", kek256, 32, wrap256, NID_id_aes256_wrap,
          wolfSSL_EVP_aes_256_wrap },
#endif
        { NULL, NULL, 0, NULL, 0, NULL }
    };
    /* Lengths the published vectors do not cover; RFC 3394 requires a
     * multiple of 8 and at least 16. */
    static const int lengths[] = { 16, 24, 32, 64 };
    int i;
    int j;

    for (i = 0; cases[i].kek != NULL; i++) {
        EVP_CIPHER_CTX* ctx = NULL;
        byte out[128];
        int outl = 0;
        int finalLen = 0;

        /* The cipher describes itself the way OpenSSL's does. */
        ExpectNotNull(cases[i].cipher());
        ExpectPtrEq(EVP_get_cipherbyname(cases[i].name), cases[i].cipher());
        ExpectIntEQ(EVP_CIPHER_nid(cases[i].cipher()), cases[i].nid);

        /* Looking up by name ignores case, as OpenSSL's vectors check with
         * names like "aes256-WRAP". */
        {
            char upper[32];
            size_t n;
            for (n = 0; n < sizeof(upper) - 1 && cases[i].name[n] != '\0';
                    n++) {
                upper[n] = (char)XTOUPPER((unsigned char)cases[i].name[n]);
            }
            upper[n] = '\0';
            ExpectPtrEq(EVP_get_cipherbyname(upper), cases[i].cipher());
        }

        /* Wrap matches the published answer. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        ExpectIntEQ(EVP_CIPHER_CTX_block_size(ctx), 8);
        ExpectIntEQ(EVP_CIPHER_CTX_key_length(ctx), cases[i].kekLen);
        ExpectIntEQ(EVP_CIPHER_CTX_nid(ctx), cases[i].nid);
        ExpectIntEQ((int)EVP_CIPHER_CTX_mode(ctx), EVP_CIPH_WRAP_MODE);
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, keyData,
            (int)sizeof(keyData)), 1);
        ExpectIntEQ(outl, (int)sizeof(keyData) + 8);
        ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out + outl, &finalLen), 1);
        ExpectIntEQ(finalLen, 0);
        ExpectIntEQ(XMEMCMP(out, cases[i].expect, sizeof(keyData) + 8), 0);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* Unwrap gives the key back. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &outl, cases[i].expect,
            (int)sizeof(keyData) + 8), 1);
        ExpectIntEQ(outl, (int)sizeof(keyData));
        ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + outl, &finalLen), 1);
        ExpectIntEQ(finalLen, 0);
        ExpectIntEQ(XMEMCMP(out, keyData, sizeof(keyData)), 0);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* Round trips at lengths beyond the published vector. */
        for (j = 0; j < (int)(sizeof(lengths) / sizeof(lengths[0])); j++) {
            byte data[64];
            int k;
            for (k = 0; k < lengths[j]; k++) {
                data[k] = (byte)(k * 7 + j);
            }
            ExpectIntEQ(aesWrapRoundTrip(cases[i].cipher(), cases[i].kek,
                data, lengths[j], 0), TEST_SUCCESS);
        }

        /* A supplied integrity check value replaces the RFC 3394 default,
         * and only the same value unwraps it. */
        {
            static const byte altIv[] = {
                0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5
            };
            byte altWrapped[64];
            int altLen = 0;

            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, altIv), 1);
            ExpectIntEQ(EVP_EncryptUpdate(ctx, altWrapped, &altLen, keyData,
                (int)sizeof(keyData)), 1);
            ExpectIntEQ(altLen, (int)sizeof(keyData) + 8);
            /* Different check value, so a different wrapping. */
            ExpectIntNE(XMEMCMP(altWrapped, cases[i].expect,
                sizeof(keyData) + 8), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;

            /* The default check value rejects it. */
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntNE(EVP_DecryptUpdate(ctx, out, &outl, altWrapped,
                altLen), 1);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;

            /* The same one accepts it. */
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, altIv), 1);
            XMEMSET(out, 0, sizeof(out));
            ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &outl, altWrapped,
                altLen), 1);
            ExpectIntEQ(outl, (int)sizeof(keyData));
            ExpectIntEQ(XMEMCMP(out, keyData, sizeof(keyData)), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* A corrupted wrapping fails the integrity check. */
        {
            byte bad[64];
            XMEMCPY(bad, cases[i].expect, sizeof(keyData) + 8);
            bad[0] ^= 0xFF;
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntNE(EVP_DecryptUpdate(ctx, out, &outl, bad,
                (int)sizeof(keyData) + 8), 1);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* Input that is not whole semiblocks, or too short to carry the
         * check value, is refused. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        ExpectIntNE(EVP_EncryptUpdate(ctx, out, &outl, keyData, 15), 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        ExpectIntNE(EVP_DecryptUpdate(ctx, out, &outl, cases[i].expect, 8), 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* The rest of RFC 3394, which are the remaining vectors in OpenSSL's
         * evpciph_aes_wrap.txt. */
        {
            static const byte pt24[] = {
                0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,
                0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
            };
            static const byte pt32[] = {
                0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,
                0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
            };
            /* sec. 4.4: 192 bit key under a 192 bit KEK. */
            static const byte ct192_24[] = {
                0x03,0x1D,0x33,0x26,0x4E,0x15,0xD3,0x32,
                0x68,0xF2,0x4E,0xC2,0x60,0x74,0x3E,0xDC,
                0xE1,0xC6,0xC7,0xDD,0xEE,0x72,0x5A,0x93,
                0x6B,0xA8,0x14,0x91,0x5C,0x67,0x62,0xD2
            };
            /* sec. 4.5: 192 bit key under a 256 bit KEK. */
            static const byte ct256_24[] = {
                0xA8,0xF9,0xBC,0x16,0x12,0xC6,0x8B,0x3F,
                0xF6,0xE6,0xF4,0xFB,0xE3,0x0E,0x71,0xE4,
                0x76,0x9C,0x8B,0x80,0xA3,0x2C,0xB8,0x95,
                0x8C,0xD5,0xD1,0x7D,0x6B,0x25,0x4D,0xA1
            };
            /* sec. 4.6: 256 bit key under a 256 bit KEK. */
            static const byte ct256_32[] = {
                0x28,0xC9,0xF4,0x04,0xC4,0xB8,0x10,0xF4,
                0xCB,0xCC,0xB3,0x5C,0xFB,0x87,0xF8,0x26,
                0x3F,0x57,0x86,0xE2,0xD8,0x0E,0xD3,0x26,
                0xCB,0xC7,0xF0,0xE7,0x1A,0x99,0xF4,0x3B,
                0xFB,0x98,0x8B,0x9B,0x7A,0x02,0xDD,0x21
            };
            const byte* pt = NULL;
            const byte* ct = NULL;
            int ptLen = 0;

            if (cases[i].kekLen == 24) {
                pt = pt24; ptLen = (int)sizeof(pt24); ct = ct192_24;
            }
            else if (cases[i].kekLen == 32) {
                /* Two more for the 256 bit KEK. */
                pt = pt24; ptLen = (int)sizeof(pt24); ct = ct256_24;
            }

            if (pt != NULL) {
                ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
                ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                    cases[i].kek, NULL), 1);
                XMEMSET(out, 0, sizeof(out));
                ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, pt, ptLen), 1);
                ExpectIntEQ(outl, ptLen + 8);
                ExpectIntEQ(XMEMCMP(out, ct, (size_t)ptLen + 8), 0);
                EVP_CIPHER_CTX_free(ctx);
                ctx = NULL;
            }
            if (cases[i].kekLen == 32) {
                ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
                ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                    cases[i].kek, NULL), 1);
                XMEMSET(out, 0, sizeof(out));
                ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, pt32,
                    (int)sizeof(pt32)), 1);
                ExpectIntEQ(outl, (int)sizeof(pt32) + 8);
                ExpectIntEQ(XMEMCMP(out, ct256_32, sizeof(ct256_32)), 0);
                EVP_CIPHER_CTX_free(ctx);
                ctx = NULL;

                /* Unwrapping with the wrong KEK is rejected and emits no
                 * plaintext, as OpenSSL's file calls out. */
                {
                    byte wrongKek[32];
                    XMEMCPY(wrongKek, cases[i].kek, 32);
                    wrongKek[31] ^= 0xFF;
                    XMEMSET(out, 0xEE, sizeof(out));
                    outl = -1;
                    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
                    ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(),
                        NULL, wrongKek, NULL), 1);
                    ExpectIntNE(EVP_DecryptUpdate(ctx, out, &outl, ct256_32,
                        (int)sizeof(ct256_32)), 1);
                    ExpectIntEQ(outl, 0);
                    EVP_CIPHER_CTX_free(ctx);
                    ctx = NULL;
                }
            }
        }

        /* A context can be reset and reused, and enc == -1 leaves the
         * direction alone. */
        {
            byte again[64];
            int againLen = 0;

            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, keyData,
                (int)sizeof(keyData)), 1);
            ExpectIntEQ(outl, (int)sizeof(keyData) + 8);

            ExpectIntEQ(EVP_CIPHER_CTX_reset(ctx), 1);
            ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            XMEMSET(again, 0, sizeof(again));
            ExpectIntEQ(EVP_EncryptUpdate(ctx, again, &againLen, keyData,
                (int)sizeof(keyData)), 1);
            ExpectIntEQ(againLen, (int)sizeof(keyData) + 8);
            ExpectIntEQ(XMEMCMP(again, cases[i].expect,
                sizeof(keyData) + 8), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;

            /* Re-initialising with enc == -1 keeps the direction, so this
             * still decrypts. */
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_CipherInit(ctx, cases[i].cipher(), cases[i].kek,
                NULL, 0), 1);
            ExpectIntEQ(EVP_CipherInit(ctx, NULL, cases[i].kek, NULL, -1), 1);
            XMEMSET(out, 0, sizeof(out));
            ExpectIntEQ(EVP_CipherUpdate(ctx, out, &outl, cases[i].expect,
                (int)sizeof(keyData) + 8), 1);
            ExpectIntEQ(outl, (int)sizeof(keyData));
            ExpectIntEQ(XMEMCMP(out, keyData, sizeof(keyData)), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* A NULL output asks only for the size, as with OpenSSL's other
         * ciphers. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        outl = -1;
        ExpectIntEQ(EVP_EncryptUpdate(ctx, NULL, &outl, keyData,
            (int)sizeof(keyData)), 1);
        ExpectIntEQ(outl, (int)sizeof(keyData) + 8);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* Wrapping in place is allowed, with room for the 8 extra bytes. */
        {
            byte inPlace[64];
            XMEMSET(inPlace, 0, sizeof(inPlace));
            XMEMCPY(inPlace, keyData, sizeof(keyData));
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntEQ(EVP_EncryptUpdate(ctx, inPlace, &outl, inPlace,
                (int)sizeof(keyData)), 1);
            ExpectIntEQ(outl, (int)sizeof(keyData) + 8);
            ExpectIntEQ(XMEMCMP(inPlace, cases[i].expect,
                sizeof(keyData) + 8), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* Key wrapping cannot be streamed, so a second update with data is
         * refused. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, keyData,
            (int)sizeof(keyData)), 1);
        ExpectIntNE(EVP_EncryptUpdate(ctx, out, &outl, keyData,
            (int)sizeof(keyData)), 1);
        EVP_CIPHER_CTX_free(ctx);
    }

    /* One context re-initialised for each wrap cipher in turn.  Reading the
     * stored cipher type first would keep the previous KEK length and wrap
     * under a prefix of the new key. */
    {
        EVP_CIPHER_CTX* ctx = NULL;
        byte out[128];
        int outl = 0;

        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        for (i = 0; cases[i].kek != NULL; i++) {
            XMEMSET(out, 0, sizeof(out));
            outl = 0;
            ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntEQ(EVP_CIPHER_CTX_key_length(ctx), cases[i].kekLen);
            ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, keyData,
                (int)sizeof(keyData)), 1);
            ExpectIntEQ(outl, (int)sizeof(keyData) + 8);
            ExpectIntEQ(XMEMCMP(out, cases[i].expect, sizeof(keyData) + 8),
                0);
        }
        EVP_CIPHER_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_aes_wrap_pad(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_EVP_AES_KEYWRAP) && \
    defined(WOLFSSL_AES_KEYWRAP_PADDING) && !defined(NO_AES)
    /* RFC 5649 sec. 6 for the 192 bit KEK; the 128 and 256 bit answers are
     * the ones wolfCrypt's own aeskeywrap_pad_test() checks. */
#ifdef WOLFSSL_AES_128
    static const byte kek128[] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
#endif
#ifdef WOLFSSL_AES_192
    static const byte kek192[] = {
        0x58,0x40,0xdf,0x6e,0x29,0xb0,0x2a,0xf1,
        0xab,0x49,0x3b,0x70,0x5b,0xf1,0x6e,0xa1,
        0xae,0x83,0x38,0xf4,0xdc,0xc1,0x76,0xa8
    };
#endif
#ifdef WOLFSSL_AES_256
    static const byte kek256[] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
#endif
    /* 20 octets: padded to 24, so the RFC 3394 loop runs. */
    static const byte data20[] = {
        0xc3,0x7b,0x7e,0x64,0x92,0x58,0x43,0x40,
        0xbe,0xd1,0x22,0x07,0x80,0x89,0x41,0x15,
        0x50,0x68,0xf7,0x38
    };
    /* 7 octets: padded to 8, which RFC 5649 wraps as a single block. */
    static const byte data7[] = {
        0x46,0x6f,0x72,0x50,0x61,0x73,0x69
    };
#ifdef WOLFSSL_AES_128
    static const byte v128_20[] = {
        0xe1,0xf7,0x17,0x6e,0xcb,0xd7,0x5d,0x42,
        0xe8,0x2b,0x24,0xf9,0x89,0xa2,0x81,0x6c,
        0x20,0x9c,0x6e,0xf2,0xd1,0xaa,0x94,0xd2,
        0xa3,0xe6,0x02,0x84,0x90,0x0d,0x03,0xa2
    };
#endif
#ifdef WOLFSSL_AES_128
    static const byte v128_7[] = {
        0xbe,0x80,0x53,0x5e,0x12,0xe9,0x39,0x4c,
        0x8f,0x8d,0xf2,0x6b,0xd9,0x52,0x8a,0x35
    };
#endif
#ifdef WOLFSSL_AES_192
    static const byte v192_20[] = {
        0x13,0x8b,0xde,0xaa,0x9b,0x8f,0xa7,0xfc,
        0x61,0xf9,0x77,0x42,0xe7,0x22,0x48,0xee,
        0x5a,0xe6,0xae,0x53,0x60,0xd1,0xae,0x6a,
        0x5f,0x54,0xf3,0x73,0xfa,0x54,0x3b,0x6a
    };
#endif
#ifdef WOLFSSL_AES_192
    static const byte v192_7[] = {
        0xaf,0xbe,0xb0,0xf0,0x7d,0xfb,0xf5,0x41,
        0x92,0x00,0xf2,0xcc,0xb5,0x0b,0xb2,0x4f
    };
#endif
#ifdef WOLFSSL_AES_256
    static const byte v256_20[] = {
        0x29,0xb7,0xfa,0x19,0x1c,0x21,0x65,0x68,
        0x43,0x74,0xee,0xe9,0xf7,0x45,0x95,0xe2,
        0xa4,0x2b,0xac,0xe7,0x5c,0x42,0x5b,0x30,
        0x53,0xef,0xa2,0x6f,0xfe,0x1b,0xb3,0x2f
    };
#endif
#ifdef WOLFSSL_AES_256
    static const byte v256_7[] = {
        0x44,0x3b,0x17,0x83,0x7b,0xb3,0x93,0x48,
        0x61,0x0d,0x19,0x20,0x2d,0xf8,0xa1,0xf9
    };
#endif
    struct {
        const char* name;
        const byte* kek;
        int kekLen;
        const byte* v20;
        const byte* v7;
        int nid;
        const WOLFSSL_EVP_CIPHER* (*cipher)(void);
    } cases[] = {
#ifdef WOLFSSL_AES_128
        { "id-aes128-wrap-pad", kek128, 16, v128_20, v128_7,
          NID_id_aes128_wrap_pad, wolfSSL_EVP_aes_128_wrap_pad },
#endif
#ifdef WOLFSSL_AES_192
        { "id-aes192-wrap-pad", kek192, 24, v192_20, v192_7,
          NID_id_aes192_wrap_pad, wolfSSL_EVP_aes_192_wrap_pad },
#endif
#ifdef WOLFSSL_AES_256
        { "id-aes256-wrap-pad", kek256, 32, v256_20, v256_7,
          NID_id_aes256_wrap_pad, wolfSSL_EVP_aes_256_wrap_pad },
#endif
        { NULL, NULL, 0, NULL, NULL, 0, NULL }
    };
    int i;
    int len;

    for (i = 0; cases[i].kek != NULL; i++) {
        EVP_CIPHER_CTX* ctx = NULL;
        byte out[64];
        int outl = 0;
        int finalLen = 0;
        int c;

        ExpectNotNull(cases[i].cipher());
        ExpectPtrEq(EVP_get_cipherbyname(cases[i].name), cases[i].cipher());
        ExpectIntEQ(EVP_CIPHER_nid(cases[i].cipher()), cases[i].nid);

        /* Both published lengths: 20 octets takes the loop path, 7 the
         * single-block one. */
        for (c = 0; c < 2; c++) {
            const byte* data   = c ? data7 : data20;
            int dataLen        = c ? (int)sizeof(data7) : (int)sizeof(data20);
            const byte* expect = c ? cases[i].v7 : cases[i].v20;
            int expectLen      = c ? 16 : 32;

            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntEQ(EVP_CIPHER_CTX_block_size(ctx), 8);
            ExpectIntEQ(EVP_CIPHER_CTX_key_length(ctx), cases[i].kekLen);
            ExpectIntEQ(EVP_CIPHER_CTX_nid(ctx), cases[i].nid);
            ExpectIntEQ((int)EVP_CIPHER_CTX_mode(ctx), EVP_CIPH_WRAP_MODE);
            XMEMSET(out, 0, sizeof(out));
            ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, data, dataLen), 1);
            ExpectIntEQ(outl, expectLen);
            ExpectIntEQ(EVP_EncryptFinal_ex(ctx, out + outl, &finalLen), 1);
            ExpectIntEQ(finalLen, 0);
            ExpectIntEQ(XMEMCMP(out, expect, (size_t)expectLen), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;

            /* Unwrapping reports the original length, not the padded one. */
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            XMEMSET(out, 0, sizeof(out));
            ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &outl, expect, expectLen),
                1);
            ExpectIntEQ(outl, dataLen);
            ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out + outl, &finalLen), 1);
            ExpectIntEQ(XMEMCMP(out, data, (size_t)dataLen), 0);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* Every length from one octet to past the semiblock boundary. */
        for (len = 1; len <= 64; len++) {
            byte data[64];
            int k;
            for (k = 0; k < len; k++) {
                data[k] = (byte)(k + len);
            }
            ExpectIntEQ(aesWrapRoundTrip(cases[i].cipher(), cases[i].kek,
                data, len, 1), TEST_SUCCESS);
        }

        /* A corrupted wrapping fails its integrity check. */
        {
            byte bad[32];
            XMEMCPY(bad, cases[i].v20, 32);
            bad[0] ^= 0xFF;
            ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
            ExpectIntEQ(EVP_DecryptInit_ex(ctx, cases[i].cipher(), NULL,
                cases[i].kek, NULL), 1);
            ExpectIntNE(EVP_DecryptUpdate(ctx, out, &outl, bad, 32), 1);
            EVP_CIPHER_CTX_free(ctx);
            ctx = NULL;
        }

        /* The padded form takes any length, but still only in one go. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, cases[i].cipher(), NULL,
            cases[i].kek, NULL), 1);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, out, &outl, data20, 3), 1);
        ExpectIntEQ(outl, 16);
        ExpectIntNE(EVP_EncryptUpdate(ctx, out, &outl, data20, 3), 1);
        EVP_CIPHER_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

/* EVP_CIPHER_CTX_iv() and EVP_CIPHER_CTX_iv_noconst() hand back the working
 * IV.  cyrus-sasl needs them, as its own shim is compiled only below
 * OpenSSL 1.1.0 and wolfSSL reports 1.1.1.
 */
int test_wolfSSL_EVP_CIPHER_CTX_iv(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128)
    EVP_CIPHER_CTX* ctx = NULL;
    byte key[AES_128_KEY_SIZE];
    byte iv[AES_BLOCK_SIZE];
    byte got[AES_BLOCK_SIZE];
    const unsigned char* cip = NULL;
    unsigned char* mut = NULL;
    int i;

    for (i = 0; i < (int)sizeof(key); i++) {
        key[i] = (byte)i;
    }
    for (i = 0; i < (int)sizeof(iv); i++) {
        iv[i] = (byte)(0xA0 + i);
    }

    /* A NULL context yields NULL rather than dereferencing. */
    ExpectNull(EVP_CIPHER_CTX_iv(NULL));
    ExpectNull(EVP_CIPHER_CTX_iv_noconst(NULL));

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv), 1);

    /* The IV handed to init is the one reported back. */
    ExpectNotNull(cip = EVP_CIPHER_CTX_iv(ctx));
    ExpectIntEQ(XMEMCMP(cip, iv, sizeof(iv)), 0);

    /* Both accessors describe the same storage. */
    ExpectNotNull(mut = EVP_CIPHER_CTX_iv_noconst(ctx));
    ExpectPtrEq(mut, cip);

    /* And that storage agrees with the copying getter. */
    ExpectIntEQ(EVP_CIPHER_CTX_get_iv(ctx, got, (int)sizeof(got)), 1);
    ExpectIntEQ(XMEMCMP(got, iv, sizeof(iv)), 0);

    /* A write through the mutable pointer is visible to the const one. */
    if (mut != NULL) {
        mut[0] ^= 0xFF;
    }
    ExpectNotNull(cip = EVP_CIPHER_CTX_iv(ctx));
    ExpectIntNE(XMEMCMP(cip, iv, sizeof(iv)), 0);
    ExpectIntEQ(cip[0], (byte)(iv[0] ^ 0xFF));

    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* The chaining value, not the IV that was set: after a CBC encryption
     * the last ciphertext block, as OpenSSL reports. */
    {
        byte in[32];
        byte enc[64];
        int outl = 0;

        XMEMSET(in, 0x5A, sizeof(in));
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
            1);
        ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), 1);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, enc, &outl, in, (int)sizeof(in)), 1);
        ExpectIntEQ(outl, (int)sizeof(in));
        ExpectNotNull(cip = EVP_CIPHER_CTX_iv(ctx));
        ExpectIntEQ(XMEMCMP(cip, enc + 16, AES_BLOCK_SIZE), 0);
        /* EVP_CIPHER_CTX_get_iv() is a wolfSSL addition rather than an
         * OpenSSL API.  It reports the IV as it was set, and reading the
         * working value through the new accessor does not disturb it. */
        ExpectIntEQ(EVP_CIPHER_CTX_get_iv(ctx, got, (int)sizeof(got)), 1);
        ExpectIntEQ(XMEMCMP(got, iv, AES_BLOCK_SIZE), 0);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }


    /* Writing a saved chaining value back through the mutable pointer makes
     * the next block encrypt as if the context had never moved past it. This
     * is how openssh restores cipher state, and OpenSSL behaves the same. */
    {
        byte in[16];
        byte one[32];
        byte two[32];
        byte saved[AES_BLOCK_SIZE];
        int outl = 0;

        XMEMSET(in, 0x5A, sizeof(in));
        XMEMSET(saved, 0, sizeof(saved));
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
            1);
        ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), 1);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, one, &outl, in, (int)sizeof(in)), 1);
        ExpectNotNull(cip = EVP_CIPHER_CTX_iv(ctx));
        if (cip != NULL) {
            XMEMCPY(saved, cip, AES_BLOCK_SIZE);
        }
        ExpectIntEQ(EVP_EncryptUpdate(ctx, one, &outl, in, (int)sizeof(in)), 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
            1);
        ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), 1);
        ExpectNotNull(mut = EVP_CIPHER_CTX_iv_noconst(ctx));
        if (mut != NULL) {
            XMEMCPY(mut, saved, AES_BLOCK_SIZE);
        }
        ExpectIntEQ(EVP_EncryptUpdate(ctx, two, &outl, in, (int)sizeof(in)), 1);
        ExpectIntEQ(XMEMCMP(one, two, AES_BLOCK_SIZE), 0);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }
#endif
    return EXPECT_RESULT();
}

/* Test that a size query cannot answer with a negative length.
 *
 * EVP_DecryptUpdate() with a NULL output is how callers size a buffer. An
 * input too short to be a wrapped key must be refused, as OpenSSL refuses it,
 * rather than reporting inl - 8.
 */
int test_wolfSSL_EVP_aes_wrap_short_input(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && defined(WOLFSSL_AES_128) \
    && defined(OPENSSL_EXTRA)
    EVP_CIPHER_CTX* ctx = NULL;
    byte kek[16];
    byte in[32];
    byte out[64];
    int outl;
    int i;

    XMEMSET(kek, 0, sizeof(kek));
    XMEMSET(in, 0, sizeof(in));

    /* Every length below the RFC 3394 minimum of three semiblocks. */
    for (i = 1; i < 24; i++) {
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek,
            NULL), 1);
        outl = 12345;
        ExpectIntNE(EVP_DecryptUpdate(ctx, NULL, &outl, in, i), 1);
        ExpectIntEQ(outl, 0);
        ExpectIntNE(EVP_DecryptUpdate(ctx, out, &outl, in, i), 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    /* A length that is not a whole number of semiblocks is refused too. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL),
        1);
    outl = 12345;
    ExpectIntNE(EVP_DecryptUpdate(ctx, NULL, &outl, in, 25), 1);
    EVP_CIPHER_CTX_free(ctx);

    /* The smallest valid wrapped key still reports its size. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL),
        1);
    outl = 0;
    ExpectIntEQ(EVP_DecryptUpdate(ctx, NULL, &outl, in, 24), 1);
    ExpectIntEQ(outl, 16);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_EVP_AES_KEYWRAP) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_AES_128)
/* Wrap or unwrap in one shot with the given integrity check value, which may
 * be NULL to ask for the RFC default.  Returns the output length, or -1 if the
 * operation was rejected. */
static int aesWrapWithIv(const WOLFSSL_EVP_CIPHER* cipher, int enc,
    const byte* kek, const byte* iv, const byte* in, int inLen, byte* out)
{
    EVP_CIPHER_CTX* ctx;
    int outLen = 0;
    int rc;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return -1;
    }
    if (EVP_CipherInit_ex(ctx, cipher, NULL, kek, iv, enc) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    rc = EVP_CipherUpdate(ctx, out, &outLen, in, inLen);
    EVP_CIPHER_CTX_free(ctx);

    return (rc == 1) ? outLen : -1;
}
#endif

/* A caller-supplied integrity check value has to be used as given.  It cannot
 * be recovered from the value itself, because all-zero is a legitimate choice
 * that must stay distinct from asking for the RFC default - wrapping with one
 * has to differ from the default, and unwrapping it with the default has to be
 * refused.  OpenSSL 3.5 was the reference for both. */
int test_wolfSSL_EVP_aes_wrap_icv(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_AES_128)
    byte kek[16];
    byte data[32];
    byte deflt[64];
    byte custom[64];
    byte back[64];
    byte zeroIcv[8];
    int i;
    int defLen = 0;
    int cusLen = 0;

    XMEMSET(kek, 0, sizeof(kek));
    XMEMSET(zeroIcv, 0, sizeof(zeroIcv));
    for (i = 0; i < (int)sizeof(data); i++) {
        data[i] = (byte)i;
    }

    /* An explicit all-zero ICV is not the default one. */
    ExpectIntEQ(defLen = aesWrapWithIv(EVP_aes_128_wrap(), 1, kek, NULL, data,
        (int)sizeof(data), deflt), (int)sizeof(data) + 8);
    ExpectIntEQ(cusLen = aesWrapWithIv(EVP_aes_128_wrap(), 1, kek, zeroIcv,
        data, (int)sizeof(data), custom), (int)sizeof(data) + 8);
    ExpectIntNE(XMEMCMP(deflt, custom, (size_t)sizeof(data) + 8), 0);

    /* It round trips with itself and is refused by the default. */
    ExpectIntEQ(aesWrapWithIv(EVP_aes_128_wrap(), 0, kek, zeroIcv, custom,
        cusLen, back), (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(back, data, sizeof(data)), 0);
    ExpectIntEQ(aesWrapWithIv(EVP_aes_128_wrap(), 0, kek, NULL, custom,
        cusLen, back), -1);

    /* A cleaned context has no integrity check value again, so reusing one
     * that had an explicit ICV goes back to the default. */
    {
        EVP_CIPHER_CTX* ctx = NULL;
        int againLen = 0;

        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek,
            zeroIcv), 1);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, back, &againLen, data,
            (int)sizeof(data)), 1);
        ExpectIntEQ(EVP_CIPHER_CTX_reset(ctx), 1);
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek,
            NULL), 1);
        XMEMSET(back, 0, sizeof(back));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, back, &againLen, data,
            (int)sizeof(data)), 1);
        ExpectIntEQ(againLen, defLen);
        ExpectIntEQ(XMEMCMP(back, deflt, (size_t)defLen), 0);
        EVP_CIPHER_CTX_free(ctx);
    }

    /* Re-keying a context that is still live means the same as re-keying one
     * that has been reset: an init carrying a key but no ICV asks for the RFC
     * default, even where the context already holds a custom value.  OpenSSL
     * 3.5 answers the same way, and a caller that got the stale value would
     * emit a wrap the receiver cannot undo. */
    {
        EVP_CIPHER_CTX* ctx = NULL;
        int againLen = 0;

        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek,
            zeroIcv), 1);
        ExpectIntEQ(EVP_EncryptUpdate(ctx, back, &againLen, data,
            (int)sizeof(data)), 1);
        /* No reset in between: this init alone replaces the ICV. */
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek,
            NULL), 1);
        XMEMSET(back, 0, sizeof(back));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, back, &againLen, data,
            (int)sizeof(data)), 1);
        ExpectIntEQ(againLen, defLen);
        ExpectIntEQ(XMEMCMP(back, deflt, (size_t)defLen), 0);

        /* An init carrying neither key nor ICV is a partial one and leaves
         * the recorded value alone, so the custom ICV set here survives. */
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek,
            zeroIcv), 1);
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL), 1);
        XMEMSET(back, 0, sizeof(back));
        ExpectIntEQ(EVP_EncryptUpdate(ctx, back, &againLen, data,
            (int)sizeof(data)), 1);
        ExpectIntEQ(againLen, cusLen);
        ExpectIntEQ(XMEMCMP(back, custom, (size_t)cusLen), 0);
        EVP_CIPHER_CTX_free(ctx);
    }

#ifdef WOLFSSL_AES_KEYWRAP_PADDING
    {
        /* The padded form's 4 byte AIV replaces the constant half only, the
         * low half always carrying the length, so it is given the 4 bytes
         * that EVP_CIPHER_CTX_iv_length() reports for these ciphers. */
        static const byte aiv[4] = { 0xa1, 0xb2, 0xc3, 0xd4 };
        const int padLen = 20;

        ExpectIntEQ(defLen = aesWrapWithIv(EVP_aes_128_wrap_pad(), 1, kek,
            NULL, data, padLen, deflt), 32);
        ExpectIntEQ(cusLen = aesWrapWithIv(EVP_aes_128_wrap_pad(), 1, kek,
            aiv, data, padLen, custom), 32);
        ExpectIntNE(XMEMCMP(deflt, custom, 32), 0);

        ExpectIntEQ(aesWrapWithIv(EVP_aes_128_wrap_pad(), 0, kek, aiv, custom,
            cusLen, back), padLen);
        ExpectIntEQ(XMEMCMP(back, data, (size_t)padLen), 0);
        ExpectIntEQ(aesWrapWithIv(EVP_aes_128_wrap_pad(), 0, kek, NULL, custom,
            cusLen, back), -1);
    }
#endif
#endif
    return EXPECT_RESULT();
}

/* Both mode getters must report the wrap mode.
 *
 * WOLFSSL_EVP_CIPH_WRAP_MODE sits outside WOLFSSL_EVP_CIPH_MODE, so a getter
 * that masks with the latter alone drops it and the cipher-level and
 * context-level answers disagree.
 */
int test_wolfSSL_EVP_CIPHER_mode_wrap(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_AES_128)
    EVP_CIPHER_CTX* ctx = NULL;
    byte kek[16];

    XMEMSET(kek, 0, sizeof(kek));

    ExpectIntEQ((int)EVP_CIPHER_mode(EVP_aes_128_wrap()),
        WOLFSSL_EVP_CIPH_WRAP_MODE);
#ifdef WOLFSSL_AES_KEYWRAP_PADDING
    ExpectIntEQ((int)EVP_CIPHER_mode(EVP_aes_128_wrap_pad()),
        WOLFSSL_EVP_CIPH_WRAP_MODE);
#endif

    /* A context initialised with the same cipher agrees. */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL, 1),
        1);
    ExpectIntEQ((int)EVP_CIPHER_CTX_mode(ctx), WOLFSSL_EVP_CIPH_WRAP_MODE);
    EVP_CIPHER_CTX_free(ctx);

    /* A non-wrap cipher is unaffected by keeping the extra bit. */
#ifdef HAVE_AES_CBC
    ExpectIntEQ((int)EVP_CIPHER_mode(EVP_aes_128_cbc()),
        WOLFSSL_EVP_CIPH_CBC_MODE);
#endif
#endif
    return EXPECT_RESULT();
}

/* Test the IV length reported for the key wrap ciphers.
 *
 * The unpadded form takes the whole 8 byte RFC 3394 integrity check value.
 * The RFC 5649 AIV is 4 bytes of constant followed by the message length, so
 * only the constant half can be supplied.  OpenSSL reports these same two
 * lengths, and a caller sizing a buffer from them must not be over-read.
 */
int test_wolfSSL_EVP_aes_wrap_iv_length(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && defined(OPENSSL_EXTRA)
    EVP_CIPHER_CTX* ctx = NULL;
    byte kek[32];
    byte iv[8];
    size_t i;
    static const struct {
        const char* name;
        int len;
    } wrap[] = {
#ifdef WOLFSSL_AES_128
        { "id-aes128-wrap", 8 },
#endif
#ifdef WOLFSSL_AES_192
        { "id-aes192-wrap", 8 },
#endif
#ifdef WOLFSSL_AES_256
        { "id-aes256-wrap", 8 },
#endif
#ifdef WOLFSSL_AES_KEYWRAP_PADDING
#ifdef WOLFSSL_AES_128
        { "id-aes128-wrap-pad", 4 },
#endif
#ifdef WOLFSSL_AES_256
        { "id-aes256-wrap-pad", 4 },
#endif
#endif
        { NULL, 0 }
    };

    XMEMSET(kek, 0, sizeof(kek));
    XMEMSET(iv, 0xA6, sizeof(iv));

    for (i = 0; wrap[i].name != NULL; i++) {
        const EVP_CIPHER* c = NULL;

        ExpectNotNull(c = EVP_get_cipherbyname(wrap[i].name));
        ExpectIntEQ(EVP_CIPHER_iv_length(c), wrap[i].len);

        /* The context agrees, so EVP_CIPHER_CTX_get_iv() accepts that
         * length and no other. */
        ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
        ExpectIntEQ(EVP_EncryptInit_ex(ctx, c, NULL, kek, iv), 1);
        ExpectIntEQ(EVP_CIPHER_CTX_iv_length(ctx), wrap[i].len);
        ExpectIntEQ(EVP_CIPHER_CTX_get_iv(ctx, iv, wrap[i].len), 1);
        ExpectIntNE(EVP_CIPHER_CTX_get_iv(ctx, iv, wrap[i].len + 1), 1);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }
#endif
    return EXPECT_RESULT();
}


#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128)

#define EVP_CHUNK_CANARY_SZ 32

/* Decrypt with EVP_DecryptUpdate in the given chunk sizes, giving every call
 * its own buffer of exactly inl + block size followed by a canary. */
static int evp_chunked_decrypt(const byte* key, const byte* iv,
    const byte* cipher, const int* chunks, int nchunks, int padding,
    byte* plain, int* plainSz)
{
    EVP_CIPHER_CTX* ctx = NULL;
    byte* out = NULL;
    byte final[AES_BLOCK_SIZE];
    int ret = 0;
    int offset = 0;
    int total = 0;
    int bound = 0;
    int outl = 0;
    int i = 0;
    int j = 0;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) !=
            WOLFSSL_SUCCESS) {
        ret = -1;
    }
    if ((ret == 0) && (padding == 0) &&
            (EVP_CIPHER_CTX_set_padding(ctx, 0) != WOLFSSL_SUCCESS)) {
        ret = -1;
    }

    for (i = 0; (ret == 0) && (i < nchunks); i++) {
        bound = chunks[i] + AES_BLOCK_SIZE;
        out = (byte*)XMALLOC((size_t)(bound + EVP_CHUNK_CANARY_SZ), NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (out == NULL) {
            ret = -1;
            break;
        }
        XMEMSET(out, 0xA5, (size_t)(bound + EVP_CHUNK_CANARY_SZ));

        outl = 0;
        if (EVP_DecryptUpdate(ctx, out, &outl, cipher + offset, chunks[i]) !=
                WOLFSSL_SUCCESS) {
            ret = -1;
        }
        else if ((outl < 0) || (outl > bound)) {
            ret = -2;
        }
        else {
            for (j = bound; j < bound + EVP_CHUNK_CANARY_SZ; j++) {
                if (out[j] != 0xA5)
                    ret = -3;
            }
        }
        if (ret == 0) {
            XMEMCPY(plain + total, out, (size_t)outl);
            total += outl;
            offset += chunks[i];
        }
        XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        out = NULL;
    }

    if (ret == 0) {
        outl = 0;
        if (EVP_DecryptFinal_ex(ctx, final, &outl) != WOLFSSL_SUCCESS) {
            ret = -1;
        }
        else {
            XMEMCPY(plain + total, final, (size_t)outl);
            total += outl;
        }
    }

    *plainSz = total;
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* Encrypt 48 bytes of known plaintext into a 64 byte PKCS#7 padded
 * ciphertext. */
static int evp_chunked_setup(const byte* key, const byte* iv, byte* plain,
    int plainSz, byte* cipher, int* cipherSz)
{
    EVP_CIPHER_CTX* ctx = NULL;
    int ret = 0;
    int outl = 0;
    int total = 0;
    int i = 0;

    for (i = 0; i < plainSz; i++)
        plain[i] = (byte)i;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) !=
            WOLFSSL_SUCCESS) {
        ret = -1;
    }
    if ((ret == 0) && (EVP_EncryptUpdate(ctx, cipher, &outl, plain, plainSz) !=
            WOLFSSL_SUCCESS)) {
        ret = -1;
    }
    if (ret == 0) {
        total = outl;
        if (EVP_EncryptFinal_ex(ctx, cipher + total, &outl) !=
                WOLFSSL_SUCCESS) {
            ret = -1;
        }
        else {
            total += outl;
        }
    }

    *cipherSz = total;
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

#endif /* OPENSSL_EXTRA && !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_128 */

int test_evp_cipher_update_chunked_bound(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128)
    byte key[AES_BLOCK_SIZE];
    byte iv[AES_BLOCK_SIZE];
    byte plain[AES_BLOCK_SIZE * 3];
    byte cipher[AES_BLOCK_SIZE * 4];
    byte out[AES_BLOCK_SIZE * 4];
    int chunks[3];
    int cipherSz = 0;
    int outSz = 0;
    int i;
    int j;

    XMEMSET(key, 0x0b, sizeof(key));
    XMEMSET(iv, 0x0c, sizeof(iv));

    ExpectIntEQ(evp_chunked_setup(key, iv, plain, (int)sizeof(plain), cipher,
        &cipherSz), 0);
    ExpectIntEQ(cipherSz, (int)sizeof(cipher));

    /* EVP_DecryptUpdate must never write more than inl + block size,
     * whatever the input is split into */
    for (i = 1; EXPECT_SUCCESS() && (i < cipherSz); i++) {
        for (j = i + 1; EXPECT_SUCCESS() && (j < cipherSz); j++) {
            chunks[0] = i;
            chunks[1] = j - i;
            chunks[2] = cipherSz - j;
            ExpectIntEQ(evp_chunked_decrypt(key, iv, cipher, chunks, 3, 1, out,
                &outSz), 0);
            ExpectIntEQ(outSz, (int)sizeof(plain));
            ExpectBufEQ(out, plain, sizeof(plain));
        }
    }
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_update_no_padding_buffered(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128)
    byte key[AES_BLOCK_SIZE];
    byte iv[AES_BLOCK_SIZE];
    byte plain[AES_BLOCK_SIZE * 3];
    byte cipher[AES_BLOCK_SIZE * 4];
    byte out[AES_BLOCK_SIZE * 4];
    EVP_CIPHER_CTX* ctx = NULL;
    int chunks[2];
    int cipherSz = 0;
    int outSz = 0;

    XMEMSET(key, 0x0b, sizeof(key));
    XMEMSET(iv, 0x0c, sizeof(iv));

    ExpectIntEQ(evp_chunked_setup(key, iv, plain, (int)sizeof(plain), cipher,
        &cipherSz), 0);

    /* with padding disabled EVP_CipherFinal only checks that nothing is
     * buffered, so a block completed from the buffer has to be returned here */
    chunks[0] = 6;
    chunks[1] = AES_BLOCK_SIZE - 6;
    ExpectIntEQ(evp_chunked_decrypt(key, iv, cipher, chunks, 2, 0, out,
        &outSz), 0);
    ExpectIntEQ(outSz, AES_BLOCK_SIZE);
    ExpectBufEQ(out, plain, AES_BLOCK_SIZE);

    /* padding turned off after Update stored the block must not drop it */
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv),
        WOLFSSL_SUCCESS);
    outSz = -1;
    ExpectIntEQ(EVP_DecryptUpdate(ctx, out, &outSz, cipher, AES_BLOCK_SIZE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    ExpectIntEQ(EVP_CIPHER_CTX_set_padding(ctx, 0), WOLFSSL_SUCCESS);
    outSz = -1;
    ExpectIntEQ(EVP_DecryptFinal_ex(ctx, out, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, AES_BLOCK_SIZE);
    ExpectBufEQ(out, plain, AES_BLOCK_SIZE);
    EVP_CIPHER_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_evp_cipher_cfb1_length_overflow(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AES_CFB) && !defined(WOLFSSL_NO_AES_CFB_1_8) && \
    defined(HAVE_AES_DECRYPT) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    const int boundary = 0x20000000;
    byte key[AES_BLOCK_SIZE] = {0};
    byte iv[AES_BLOCK_SIZE] = {0};
    byte input[2] = {0x12, 0x34};
    byte output[2];
    byte expected[2];
    byte* large = NULL;
    EVP_CIPHER_CTX* ctx = NULL;
    EVP_CIPHER_CTX* reference = NULL;
    int direction;
    int size;
    int outSz;
    int refSz;

    /* The API requires a buffer as large as the supplied length, even though
     * the overflow check must reject the call before accessing it. */
    ExpectNotNull(large = (byte*)XMALLOC((size_t)boundary + 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectNotNull(reference = EVP_CIPHER_CTX_new());

    for (direction = 0; EXPECT_SUCCESS() && direction <= 1; direction++) {
        ExpectIntEQ(EVP_CipherInit(ctx, EVP_aes_128_cfb1(), key, iv,
            direction), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherInit(reference, EVP_aes_128_cfb1(), key, iv,
            direction), WOLFSSL_SUCCESS);
        for (size = boundary; EXPECT_SUCCESS() && size <= boundary + 1;
                size++) {
            large[0] = 0x5a;
            large[size - 1] = 0xa5;
            outSz = -1;
            ExpectIntEQ(EVP_CipherUpdate(ctx, large, &outSz, large, size),
                WOLFSSL_FAILURE);
            ExpectIntEQ(outSz, 0);
            ExpectIntEQ(large[0], 0x5a);
            ExpectIntEQ(large[size - 1], 0xa5);
        }
        /* A rejected update must not advance the CFB feedback state. */
        outSz = refSz = -1;
        ExpectIntEQ(EVP_CipherUpdate(ctx, output, &outSz, input, sizeof(input)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_CipherUpdate(reference, expected, &refSz, input,
            sizeof(input)), WOLFSSL_SUCCESS);
        ExpectIntEQ(outSz, (int)sizeof(input));
        ExpectIntEQ(refSz, outSz);
        ExpectBufEQ(output, expected, sizeof(output));
    }
    EVP_CIPHER_CTX_free(reference);
    EVP_CIPHER_CTX_free(ctx);
    XFREE(large, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLFSSL_AES_XTS) && \
    (defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_256)) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    #define TEST_EVP_AES_XTS_DEVID
#endif

#ifdef TEST_EVP_AES_XTS_DEVID
static int test_evp_xts_devid_one(const EVP_CIPHER* cipher, int keySz)
{
    EXPECT_DECLS;
    EVP_CIPHER_CTX* ctx = NULL;
    byte key[2 * AES_256_KEY_SIZE];
    byte iv[AES_BLOCK_SIZE];
    int i;

    for (i = 0; i < keySz; i++)
        key[i] = (byte)i;
    XMEMSET(iv, 0xa5, sizeof(iv));

    ExpectNotNull(ctx = EVP_CIPHER_CTX_new());
    ExpectIntEQ(EVP_CipherInit(ctx, cipher, key, iv, 1), WOLFSSL_SUCCESS);
    if (ctx != NULL) {
        ExpectIntEQ(ctx->cipher.xts.aes.devId, INVALID_DEVID);
        ExpectIntEQ(ctx->cipher.xts.tweak.devId, INVALID_DEVID);
    #ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        ExpectIntEQ(ctx->cipher.xts.aes_decrypt.devId, INVALID_DEVID);
    #endif
    }
    EVP_CIPHER_CTX_free(ctx);

    return EXPECT_RESULT();
}
#endif

/* EVP AES-XTS contexts are set up with INVALID_DEVID. */
int test_evp_cipher_aes_xts_devid(void)
{
    EXPECT_DECLS;
#ifdef TEST_EVP_AES_XTS_DEVID
#ifdef WOLFSSL_AES_128
    ExpectIntEQ(test_evp_xts_devid_one(EVP_aes_128_xts(),
        2 * AES_128_KEY_SIZE), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_AES_256
    ExpectIntEQ(test_evp_xts_devid_one(EVP_aes_256_xts(),
        2 * AES_256_KEY_SIZE), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}
