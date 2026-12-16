/* test_wc_encrypt.c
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

#include <wolfssl/wolfcrypt/wc_encrypt.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_wc_encrypt.h>

/*
 *  Unit test for wc_Des3_CbcEncryptWithKey and wc_Des3_CbcDecryptWithKey
 */
int test_wc_Des3_CbcEncryptDecryptWithKey(void)
{
    EXPECT_DECLS;
#ifndef NO_DES3
    word32 vectorSz, cipherSz;
    byte cipher[24];
    byte plain[24];
    byte vector[] = { /* Now is the time for all w/o trailing 0 */
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    byte key[] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xde,0xba,0x98,0x76,0x54,0x32,0x10,
        0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67
    };
    byte iv[] = {
        0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef,
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
        0x11,0x21,0x31,0x41,0x51,0x61,0x71,0x81
    };

    vectorSz = sizeof(byte) * 24;
    cipherSz = sizeof(byte) * 24;

    ExpectIntEQ(wc_Des3_CbcEncryptWithKey(cipher, vector, vectorSz, key, iv),
        0);
    ExpectIntEQ(wc_Des3_CbcDecryptWithKey(plain, cipher, cipherSz, key, iv), 0);
    ExpectIntEQ(XMEMCMP(plain, vector, 24), 0);

    /* pass in bad args. */
    ExpectIntEQ(wc_Des3_CbcEncryptWithKey(NULL, vector, vectorSz, key, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des3_CbcEncryptWithKey(cipher, NULL, vectorSz, key, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des3_CbcEncryptWithKey(cipher, vector, vectorSz, NULL, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des3_CbcEncryptWithKey(cipher, vector, vectorSz, key, NULL),
        0);

    ExpectIntEQ(wc_Des3_CbcDecryptWithKey(NULL, cipher, cipherSz, key, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des3_CbcDecryptWithKey(plain, NULL, cipherSz, key, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des3_CbcDecryptWithKey(plain, cipher, cipherSz, NULL, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des3_CbcDecryptWithKey(plain, cipher, cipherSz, key, NULL),
        0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Des3_CbcEncryptDecryptWithKey */

/*
 * Unit test for wc_Des_CbcEncryptWithKey and wc_Des_CbcDecryptWithKey
 * (single DES, not triple-DES)
 */
int test_wc_Des_CbcEncryptDecryptWithKey(void)
{
    EXPECT_DECLS;
#ifndef NO_DES3
    /* "now is the time for all " */
    const byte vector[] = {
        0x6e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    const byte key[] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef
    };
    const byte iv[] = {
        0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef
    };
    /* expected ciphertext matches wolfcrypt des_test */
    const byte verify[] = {
        0x8b,0x7c,0x52,0xb0,0x01,0x2b,0x6c,0xb8,
        0x4f,0x0f,0xeb,0xf3,0xfb,0x5f,0x86,0x73,
        0x15,0x85,0xb3,0x22,0x4b,0x86,0x2b,0x4b
    };
    byte cipher[sizeof(vector)];
    byte plain[sizeof(vector)];

    /* Encrypt */
    ExpectIntEQ(wc_Des_CbcEncryptWithKey(cipher, vector, sizeof(vector),
                                         key, iv), 0);
    ExpectBufEQ(cipher, verify, sizeof(verify));

    /* Decrypt */
    ExpectIntEQ(wc_Des_CbcDecryptWithKey(plain, cipher, sizeof(cipher),
                                         key, iv), 0);
    ExpectBufEQ(plain, vector, sizeof(vector));

    /* Bad args - encrypt */
    ExpectIntEQ(wc_Des_CbcEncryptWithKey(NULL, vector, sizeof(vector), key, iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des_CbcEncryptWithKey(cipher, NULL, sizeof(vector), key, iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des_CbcEncryptWithKey(cipher, vector, sizeof(vector),
                                         NULL, iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL iv is allowed (uses zero IV) */
    ExpectIntEQ(wc_Des_CbcEncryptWithKey(cipher, vector, sizeof(vector),
                                         key, NULL), 0);

    /* Bad args - decrypt */
    ExpectIntEQ(wc_Des_CbcDecryptWithKey(NULL, cipher, sizeof(cipher), key, iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des_CbcDecryptWithKey(plain, NULL, sizeof(cipher), key, iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Des_CbcDecryptWithKey(plain, cipher, sizeof(cipher),
                                         NULL, iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL iv is allowed (uses zero IV) */
    ExpectIntEQ(wc_Des_CbcDecryptWithKey(plain, cipher, sizeof(cipher),
                                         key, NULL), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Des_CbcEncryptDecryptWithKey */

/*
 * wc_AesCbcEncryptWithKey / wc_AesCbcDecryptWithKey round-trip: exercises the
 * WC_ALLOC/wc_AesInit/SetKey/CbcEncrypt ret==0 chains in wc_encrypt.c.
 */
int test_wc_AesCbcEncryptDecryptWithKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT)
    const byte key[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const byte iv[16] = {
        0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,
        0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x00
    };
    const byte plain[16] = {
        'w','o','l','f','s','s','l',' ','a','e','s','c','b','c','!','!'
    };
    byte cipher[16] = {0};
    byte decrypted[16] = {0};

    ExpectIntEQ(wc_AesCbcEncryptWithKey(cipher, plain, (word32)sizeof(plain),
                                        key, (word32)sizeof(key), iv), 0);
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, cipher,
                                        (word32)sizeof(cipher),
                                        key, (word32)sizeof(key), iv), 0);
    ExpectBufEQ(decrypted, plain, (int)sizeof(plain));

    /* invalid key size propagates an error out of the ret==0 chain */
    ExpectIntNE(wc_AesCbcEncryptWithKey(cipher, plain, (word32)sizeof(plain),
                                        key, 5, iv), 0);

    /* wc_AesCbcDecryptWithKey argument-check independence pairs:
     * "out == NULL || in == NULL || key == NULL || iv == NULL" - vary one
     * operand at a time while the other three stay valid. */
    ExpectIntEQ(wc_AesCbcDecryptWithKey(NULL, cipher, (word32)sizeof(cipher),
                                        key, (word32)sizeof(key), iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, NULL,
                                        (word32)sizeof(cipher),
                                        key, (word32)sizeof(key), iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, cipher,
                                        (word32)sizeof(cipher),
                                        NULL, (word32)sizeof(key), iv),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, cipher,
                                        (word32)sizeof(cipher),
                                        key, (word32)sizeof(key), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCbcEncryptDecryptWithKey */

/*
 * wc_BufferKeyEncrypt / wc_BufferKeyDecrypt: argument-check decision coverage
 * (the 5- and 4-operand OR guards) plus the info->cipherType dispatch arms
 * (WC_CIPHER_DES / WC_CIPHER_DES3 / WC_CIPHER_AES_CBC).
 */
int test_wc_BufferKeyEncryptDecryptDecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_ASN) && defined(WOLFSSL_ENCRYPTED_KEYS) && \
    !defined(NO_PWDBASED) && !defined(NO_SHA)
    const byte pw[] = { 'p','a','s','s','w','o','r','d' };
    EncryptedInfo info;
    byte der[32];

    /* ---- wc_BufferKeyEncrypt argument-check independence pairs ---- */
    /* baseline: all operands valid (built per cipher below); here vary one at a
     * time while the others are valid. */
    XMEMSET(&info, 0, sizeof(info));
    info.cipherType = WC_CIPHER_AES_CBC;
    info.keySz = 16;
    info.ivSz  = 16;
    XMEMSET(info.iv, 0x22, 16);
    XMEMSET(der, 0x33, sizeof(der));

    /* der == NULL */
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, NULL, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* password == NULL */
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, (word32)sizeof(der),
                    NULL, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* info == NULL */
    ExpectIntEQ(wc_BufferKeyEncrypt(NULL, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* info->keySz == 0 */
    info.keySz = 0;
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* info->keySz > WC_MAX_SYM_KEY_SIZE */
    info.keySz = WC_MAX_SYM_KEY_SIZE + 1;
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.keySz = 16;
    /* info->ivSz < PKCS5_SALT_SZ */
    info.ivSz = PKCS5_SALT_SZ - 1;
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.ivSz = 16;

    /* ---- wc_BufferKeyDecrypt argument-check independence pairs ---- */
    ExpectIntEQ(wc_BufferKeyDecrypt(&info, NULL, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, (word32)sizeof(der),
                    NULL, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_BufferKeyDecrypt(NULL, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.keySz = 0;
    ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.keySz = WC_MAX_SYM_KEY_SIZE + 1;
    ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.keySz = 16;

    /* ---- cipherType dispatch: AES-CBC encrypt (16-byte block) ---- */
#if defined(HAVE_AES_CBC)
    {
        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_AES_CBC;
        info.keySz = 16;
        info.ivSz  = 16;
        XMEMSET(info.iv, 0x24, 16);
        XMEMSET(der, 0x33, 16);
        ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, 16,
                        pw, (int)sizeof(pw), WC_HASH_TYPE_SHA), 0);
    }
#endif
    /* ---- cipherType dispatch: 3DES and DES encrypt (8-byte block) ---- */
#ifndef NO_DES3
    {
        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_DES3;
        info.keySz = 24;
        info.ivSz  = PKCS5_SALT_SZ;
        XMEMSET(info.iv, 0x25, PKCS5_SALT_SZ);
        XMEMSET(der, 0x33, 24);
        ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, 24,
                        pw, (int)sizeof(pw), WC_HASH_TYPE_SHA), 0);

        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_DES;
        info.keySz = 8;
        info.ivSz  = PKCS5_SALT_SZ;
        XMEMSET(info.iv, 0x26, PKCS5_SALT_SZ);
        XMEMSET(der, 0x33, 24);
        ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, 24,
                        pw, (int)sizeof(pw), WC_HASH_TYPE_SHA), 0);
    }
#else
    {
        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_DES3;
        info.keySz = 16;
        info.ivSz  = PKCS5_SALT_SZ;
        XMEMSET(info.iv, 0x25, PKCS5_SALT_SZ);
        XMEMSET(der, 0x33, 24);
        ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, 16,
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(NOT_COMPILED_IN));

        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_DES;
        info.keySz = 8;
        info.ivSz  = PKCS5_SALT_SZ;
        XMEMSET(info.iv, 0x26, PKCS5_SALT_SZ);
        XMEMSET(der, 0x33, 24);
        ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, 24,
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    }
#endif

    /* ---- decrypt dispatch: iv is hex (Base16-decoded to the PBKDF salt) ---- */
#if defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_BASE16)
    {
        /* 16 hex chars -> 8-byte salt after Base16_Decode */
        const byte hexIv[16] = {
            '1','1','2','2','3','3','4','4',
            '5','5','6','6','7','7','8','8'
        };
        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_AES_CBC;
        info.keySz = 16;
        info.ivSz  = 16;
        XMEMCPY(info.iv, hexIv, 16);
        XMEMSET(der, 0x33, 16);
        ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, 16,
                        pw, (int)sizeof(pw), WC_HASH_TYPE_SHA), 0);

        /* ivSz that decodes below PKCS5_SALT_SZ -> BUFFER_E */
        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_AES_CBC;
        info.keySz = 16;
        info.ivSz  = 4; /* 4 hex chars -> 2-byte salt < PKCS5_SALT_SZ */
        XMEMCPY(info.iv, hexIv, 4);
        XMEMSET(der, 0x33, 16);
        ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, 16,
                        pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                    WC_NO_ERR_TRACE(BUFFER_E));
    }
#endif
#if !defined(HAVE_AES_CBC) || !defined(HAVE_AES_DECRYPT)
    {
        /* 16 hex chars -> 8-byte salt after Base16_Decode */
        const byte hexIv[16] = {
            '1','1','2','2','3','3','4','4',
            '5','5','6','6','7','7','8','8'
        };
        XMEMSET(&info, 0, sizeof(info));
        info.cipherType = WC_CIPHER_AES_CBC;
        info.keySz = 16;
        info.ivSz  = 16;
        XMEMCPY(info.iv, hexIv, 16);
        XMEMSET(der, 0x33, 16);
        ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, 16,
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    }
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_BufferKeyEncryptDecryptDecisionCoverage */

/*
 * wc_BufferKeyEncrypt / wc_BufferKeyDecrypt: an unknown info->cipherType
 * value should return ALGO_ID_E.
 */
int test_wc_BufferKeyEncryptDecryptUnknownCipher(void)
{
    EXPECT_DECLS;
#if !defined(NO_ASN) && defined(WOLFSSL_ENCRYPTED_KEYS) && \
    !defined(NO_PWDBASED) && !defined(NO_SHA)
    const byte pw[] = { 'p','a','s','s','w','o','r','d' };
    /* decrypt Base16-decodes info->iv in place, so it must be hex:
     * 16 hex chars -> 8-byte salt */
    const byte hexIv[16] = {
        '1','1','2','2','3','3','4','4',
        '5','5','6','6','7','7','8','8'
    };
    EncryptedInfo info;
    byte der[16];

    XMEMSET(&info, 0, sizeof(info));
    info.cipherType = WC_CIPHER_NONE;
    info.keySz = 16;
    info.ivSz  = 16;
    XMEMSET(info.iv, 0x27, 16);
    XMEMSET(der, 0x33, sizeof(der));
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(ALGO_ID_E));

    XMEMSET(&info, 0, sizeof(info));
    info.cipherType = WC_CIPHER_NONE;
    info.keySz = 16;
    info.ivSz  = 16;
    XMEMCPY(info.iv, hexIv, 16);
    XMEMSET(der, 0x33, sizeof(der));
    ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(ALGO_ID_E));
#endif
    return EXPECT_RESULT();
} /* END test_wc_BufferKeyEncryptDecryptUnknownCipher */

/* Without a KDF there is no key, so both must fail instead of using zeros. */
int test_wc_BufferKeyEncryptDecryptNoPwdBased(void)
{
    EXPECT_DECLS;
#if !defined(NO_ASN) && defined(WOLFSSL_ENCRYPTED_KEYS) && \
    defined(NO_PWDBASED)
    const byte pw[] = { 'p','a','s','s','w','o','r','d' };
    const byte hexIv[16] = {
        '1','1','2','2','3','3','4','4',
        '5','5','6','6','7','7','8','8'
    };
    EncryptedInfo info;
    byte der[16];
    byte plain[16];

    XMEMSET(plain, 0x33, sizeof(plain));

    XMEMSET(&info, 0, sizeof(info));
    info.cipherType = WC_CIPHER_AES_CBC;
    info.keySz = 16;
    info.ivSz  = 16;
    XMEMSET(info.iv, 0x24, 16);
    XMEMCPY(der, plain, sizeof(der));
    ExpectIntEQ(wc_BufferKeyEncrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectBufEQ(der, plain, sizeof(der));

    XMEMSET(&info, 0, sizeof(info));
    info.cipherType = WC_CIPHER_AES_CBC;
    info.keySz = 16;
    info.ivSz  = 16;
    XMEMCPY(info.iv, hexIv, 16);
    ExpectIntEQ(wc_BufferKeyDecrypt(&info, der, (word32)sizeof(der),
                    pw, (int)sizeof(pw), WC_HASH_TYPE_SHA),
                WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectBufEQ(der, plain, sizeof(der));
#endif
    return EXPECT_RESULT();
} /* END test_wc_BufferKeyEncryptDecryptNoPwdBased */

#if !defined(NO_ASN) && defined(HAVE_PKCS8) && !defined(NO_PWDBASED) && \
    defined(HAVE_PBKDF2) && !defined(NO_HMAC)
#define TEST_PBES2_PRF

/* At least HMAC_FIPS_MIN_KEY (14) bytes. */
static const char pbes2_password[] = "wolfssl-pkcs8-password";

/* Ed25519 key from RFC 8410, section 10.3. */
static const byte pbes2_plain[] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20, 0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x13, 0x58, 0x4a,
    0xd5, 0xb6, 0xd8, 0xf1, 0xf7, 0x69, 0xf8, 0xad, 0x3a, 0xfe, 0x7c, 0x28,
    0xcb, 0xf1, 0xd4, 0xfb, 0xe0, 0x97, 0xa8, 0x8f, 0x44, 0x75, 0x58, 0x42,
};

#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT)
    #ifdef WOLFSSL_AES_128
        #define TEST_PBES2_AES128
    #endif
    #ifdef WOLFSSL_AES_256
        #define TEST_PBES2_AES256
    #endif
#endif

/* Made with openssl pkcs8 -topk8 -v2prf, except SHA-1, which it leaves out. */
#ifdef TEST_PBES2_AES128
static const byte pbes2_aes128_default[] = {
    0x30, 0x81, 0x95, 0x30, 0x51, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x44, 0x30, 0x23, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x16, 0x04, 0x10, 0x22,
    0x25, 0xc8, 0x4b, 0x48, 0x5c, 0x72, 0xab, 0x0d, 0x3f, 0xec, 0x69, 0x7c,
    0xda, 0x65, 0x9d, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x1d, 0x06, 0x09, 0x60,
    0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10, 0x50, 0xc7,
    0x83, 0xa3, 0x8a, 0xdb, 0x7e, 0xa0, 0xde, 0x1a, 0x5d, 0x7a, 0xa4, 0x93,
    0x7c, 0x56, 0x04, 0x40, 0x2b, 0x13, 0x8f, 0x79, 0x2f, 0x8e, 0xa5, 0x50,
    0xb3, 0x42, 0xaf, 0x33, 0xf0, 0xdf, 0xe1, 0x3e, 0xb3, 0xdc, 0xbc, 0xbc,
    0x99, 0x92, 0x5f, 0x28, 0x5c, 0xdd, 0x3c, 0xb4, 0x74, 0x2d, 0x56, 0x43,
    0x14, 0xeb, 0xbe, 0x51, 0x1a, 0x30, 0xa8, 0x0f, 0x24, 0xd9, 0xf5, 0x12,
    0x73, 0xc3, 0x45, 0x80, 0x85, 0xcf, 0xe1, 0x97, 0x6e, 0x17, 0x06, 0x75,
    0x36, 0xcb, 0xf8, 0x30, 0xea, 0x88, 0x69, 0x5a,
};
static const byte pbes2_aes128_sha1[] = {
    0x30, 0x81, 0xa3, 0x30, 0x5f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x52, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0x3e,
    0x08, 0x00, 0xec, 0xb3, 0xe1, 0xce, 0xe7, 0xdd, 0x80, 0x14, 0x06, 0x5c,
    0xfc, 0xb9, 0x9d, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07, 0x05, 0x00, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x46, 0x00, 0x6a, 0x0f, 0x9b, 0x25, 0x46, 0xff, 0xb0, 0x34, 0x3e, 0xa2,
    0xca, 0xb9, 0x2a, 0xe3, 0x04, 0x40, 0x4f, 0xb7, 0xe9, 0x3d, 0x4c, 0x79,
    0x5d, 0x7d, 0xe0, 0xfd, 0xaa, 0x65, 0xca, 0x6a, 0xa8, 0x41, 0x03, 0x4a,
    0xfc, 0x3d, 0x87, 0x0a, 0x34, 0x03, 0x81, 0x95, 0x83, 0xe7, 0x8b, 0x6b,
    0xba, 0x22, 0x9f, 0x26, 0x84, 0xb9, 0xa2, 0xe0, 0xb6, 0x1f, 0xac, 0xb3,
    0x30, 0x0d, 0xdc, 0x37, 0x6d, 0x2f, 0x0c, 0xd5, 0x35, 0x24, 0x79, 0xd2,
    0x8b, 0xa2, 0x41, 0x25, 0x87, 0x82, 0x11, 0x60, 0x90, 0x68,
};
/* pbes2_aes128_sha1 with a PRF OID longer than MAX_OID_SZ. */
static const byte pbes2_aes128_long_oid[] = {
    0x30, 0x81, 0xbc, 0x30, 0x78, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x6b, 0x30, 0x4a, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x3d, 0x04, 0x10, 0x3e,
    0x08, 0x00, 0xec, 0xb3, 0xe1, 0xce, 0xe7, 0xdd, 0x80, 0x14, 0x06, 0x5c,
    0xfc, 0xb9, 0x9d, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x25, 0x06, 0x21, 0x2a,
    0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
    0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
    0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x05, 0x00, 0x30, 0x1d,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04,
    0x10, 0x46, 0x00, 0x6a, 0x0f, 0x9b, 0x25, 0x46, 0xff, 0xb0, 0x34, 0x3e,
    0xa2, 0xca, 0xb9, 0x2a, 0xe3, 0x04, 0x40, 0x4f, 0xb7, 0xe9, 0x3d, 0x4c,
    0x79, 0x5d, 0x7d, 0xe0, 0xfd, 0xaa, 0x65, 0xca, 0x6a, 0xa8, 0x41, 0x03,
    0x4a, 0xfc, 0x3d, 0x87, 0x0a, 0x34, 0x03, 0x81, 0x95, 0x83, 0xe7, 0x8b,
    0x6b, 0xba, 0x22, 0x9f, 0x26, 0x84, 0xb9, 0xa2, 0xe0, 0xb6, 0x1f, 0xac,
    0xb3, 0x30, 0x0d, 0xdc, 0x37, 0x6d, 0x2f, 0x0c, 0xd5, 0x35, 0x24, 0x79,
    0xd2, 0x8b, 0xa2, 0x41, 0x25, 0x87, 0x82, 0x11, 0x60, 0x90, 0x68,
};
static const byte pbes2_aes128_sha224[] = {
    0x30, 0x81, 0xa3, 0x30, 0x5f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x52, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0x2e,
    0x59, 0xed, 0x77, 0xbb, 0xce, 0xea, 0xdf, 0xa2, 0xa1, 0x18, 0xcf, 0x35,
    0x9c, 0x77, 0xdc, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x08, 0x05, 0x00, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x35, 0xc5, 0x87, 0x28, 0x5a, 0xe1, 0x81, 0x75, 0x48, 0x08, 0x86, 0x46,
    0x6c, 0x03, 0x88, 0x23, 0x04, 0x40, 0x0c, 0xb4, 0xb0, 0xe3, 0xbf, 0x7e,
    0xb9, 0xf9, 0x89, 0xa2, 0x9f, 0x62, 0xd2, 0xa6, 0x97, 0x41, 0xaf, 0x94,
    0xf8, 0x32, 0x99, 0x7b, 0xc8, 0xa4, 0x9e, 0xca, 0xfa, 0x0f, 0x20, 0x00,
    0x92, 0xc0, 0x02, 0x49, 0x48, 0xaa, 0xc0, 0x2a, 0x95, 0x59, 0x6e, 0xbd,
    0x50, 0xe5, 0x00, 0xd9, 0xb6, 0x7b, 0x61, 0xaa, 0x56, 0x1b, 0x8e, 0x85,
    0x29, 0xbe, 0x5d, 0x92, 0x83, 0x42, 0x37, 0xf7, 0xcf, 0xcc,
};
static const byte pbes2_aes128_sha256[] = {
    0x30, 0x81, 0xa3, 0x30, 0x5f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x52, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0x3b,
    0x39, 0xa3, 0xa2, 0x5b, 0x99, 0x0a, 0x21, 0x49, 0x9c, 0xa0, 0xca, 0xe4,
    0x02, 0x68, 0x5a, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x7b, 0x4a, 0xe4, 0x38, 0x59, 0x1d, 0xe9, 0x6a, 0x24, 0xcf, 0xa6, 0xef,
    0xf7, 0x51, 0xc4, 0x7e, 0x04, 0x40, 0x35, 0x7e, 0x25, 0xcd, 0x2b, 0xcf,
    0x5f, 0xda, 0x49, 0x0c, 0xee, 0x1b, 0x11, 0x04, 0x64, 0x52, 0x52, 0xa0,
    0xa5, 0x59, 0x21, 0x7b, 0xc4, 0x02, 0x1f, 0x62, 0xc0, 0xaf, 0x73, 0x7b,
    0x3f, 0xd8, 0x57, 0xf2, 0xbe, 0xd4, 0x0a, 0x3f, 0xf4, 0x8f, 0x04, 0x01,
    0x26, 0xc3, 0x89, 0x5d, 0x24, 0x42, 0x50, 0x20, 0xe0, 0x25, 0xd1, 0xe9,
    0xfa, 0xcf, 0x2a, 0xc0, 0x1d, 0x50, 0xa6, 0x40, 0xcf, 0x01,
};
static const byte pbes2_aes128_sha384[] = {
    0x30, 0x81, 0xa3, 0x30, 0x5f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x52, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0x9d,
    0x3e, 0x5a, 0xb4, 0x38, 0x93, 0xd0, 0xb8, 0x24, 0x61, 0x6e, 0x8c, 0x6d,
    0x4f, 0xa2, 0x26, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a, 0x05, 0x00, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0xd4, 0xc7, 0x0e, 0x3e, 0x51, 0x4c, 0x95, 0xe6, 0xf2, 0x30, 0xc8, 0x30,
    0x25, 0xe0, 0x31, 0xe2, 0x04, 0x40, 0x42, 0x0b, 0xe5, 0xa3, 0x75, 0xe5,
    0xa9, 0x3f, 0x98, 0x5a, 0x55, 0x0b, 0x5e, 0xb3, 0x1a, 0x74, 0xb4, 0x1a,
    0x60, 0x2f, 0x1a, 0x73, 0xfe, 0xd8, 0x10, 0x7f, 0xa8, 0x1d, 0x4f, 0x9b,
    0x03, 0x4a, 0x49, 0xc2, 0x4b, 0x9f, 0xb0, 0xc7, 0xff, 0x2d, 0x36, 0x71,
    0x92, 0xa6, 0x94, 0x9e, 0x8b, 0x35, 0xf5, 0x1b, 0x44, 0x1a, 0xb4, 0x10,
    0xc3, 0x3c, 0x11, 0xa0, 0x01, 0xe7, 0xb9, 0x6d, 0xe6, 0x19,
};
#endif /* TEST_PBES2_AES128 */
#ifdef TEST_PBES2_AES256
static const byte pbes2_aes256_sha512[] = {
    0x30, 0x81, 0xa3, 0x30, 0x5f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x52, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0xcc,
    0xe9, 0x92, 0xc9, 0xdb, 0x42, 0xfa, 0xf8, 0x31, 0xfb, 0x72, 0x14, 0x66,
    0xde, 0xd4, 0x32, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b, 0x05, 0x00, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a, 0x04, 0x10,
    0x67, 0xd4, 0x95, 0xf7, 0xc5, 0xf1, 0x6e, 0x5c, 0x38, 0x82, 0xe7, 0x6d,
    0xa3, 0x67, 0x4d, 0xfc, 0x04, 0x40, 0x21, 0x2f, 0x73, 0x3f, 0x16, 0xb5,
    0x20, 0x51, 0xdf, 0xd6, 0xde, 0xb9, 0x97, 0xc1, 0x27, 0x3b, 0x53, 0xaa,
    0xe6, 0x25, 0xd4, 0x40, 0x46, 0x44, 0x14, 0xf0, 0x00, 0x1b, 0xe7, 0x7c,
    0xf2, 0x45, 0xbe, 0x8d, 0xb7, 0x2b, 0xf2, 0xe5, 0xc0, 0x32, 0x66, 0x12,
    0x1e, 0x68, 0x35, 0xf0, 0x5e, 0x75, 0x9d, 0xed, 0x75, 0x73, 0x26, 0xf3,
    0x9b, 0x94, 0x38, 0x6f, 0xfb, 0x65, 0x89, 0xf9, 0xf7, 0x5b,
};
#endif /* TEST_PBES2_AES256 */
#ifndef NO_DES3
static const byte pbes2_des_sha256[] = {
    0x30, 0x81, 0x8f, 0x30, 0x53, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x46, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0x3b,
    0x66, 0xc5, 0x65, 0xe1, 0x33, 0x88, 0x57, 0xec, 0xdc, 0x8f, 0xb3, 0x5b,
    0x40, 0xdb, 0x1a, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00, 0x30, 0x11, 0x06,
    0x05, 0x2b, 0x0e, 0x03, 0x02, 0x07, 0x04, 0x08, 0xe3, 0xe9, 0x92, 0x81,
    0xb5, 0x93, 0x18, 0xb5, 0x04, 0x38, 0x64, 0xba, 0x19, 0x26, 0x43, 0x1e,
    0x82, 0xa5, 0x1a, 0x00, 0xbc, 0x6f, 0x05, 0x04, 0x5a, 0xf1, 0xc5, 0x10,
    0xf5, 0xe6, 0xdd, 0x29, 0xd6, 0x36, 0x39, 0x91, 0x56, 0x01, 0xdb, 0x56,
    0x9a, 0xf4, 0x2f, 0x51, 0xa7, 0x4a, 0xd6, 0x3d, 0x6f, 0x53, 0x94, 0x56,
    0x5d, 0xe7, 0x20, 0xca, 0x49, 0xcc, 0x23, 0x4c, 0x79, 0x3c, 0x96, 0x27,
    0x01, 0xf4,
};
static const byte pbes2_des3_sha256[] = {
    0x30, 0x81, 0x92, 0x30, 0x56, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x05, 0x0d, 0x30, 0x49, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x24, 0x04, 0x10, 0x0f,
    0x1f, 0xdb, 0x28, 0x7f, 0x8c, 0xbf, 0x5c, 0xc8, 0xf8, 0x6e, 0xa7, 0x36,
    0x20, 0xb7, 0x82, 0x02, 0x02, 0x03, 0xe8, 0x30, 0x0c, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00, 0x30, 0x14, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07, 0x04, 0x08, 0x27,
    0x43, 0x25, 0x97, 0x19, 0x22, 0xa1, 0xc1, 0x04, 0x38, 0x57, 0x06, 0xa7,
    0xea, 0x72, 0x19, 0x25, 0xf1, 0x2a, 0x08, 0x4f, 0x9e, 0x9d, 0xf6, 0x9c,
    0x20, 0x5f, 0x62, 0x01, 0x0e, 0x5e, 0x7f, 0x93, 0x1e, 0xf9, 0x3c, 0x10,
    0x60, 0x24, 0x49, 0x6d, 0xf3, 0x96, 0x47, 0xa2, 0x53, 0x83, 0x0d, 0x77,
    0xc1, 0xaa, 0xdf, 0x95, 0x3e, 0xf2, 0xd8, 0x7e, 0x32, 0xc3, 0xe4, 0x0e,
    0x54, 0x3c, 0xaa, 0xac, 0x45,
};
#endif /* !NO_DES3 */

typedef struct {
    const byte* der;
    word32 derSz;
    enum wc_HashType hash;
} Pbes2Key;

/* Keys that name their PRF. */
static const Pbes2Key pbes2_keys[] = {
#ifdef TEST_PBES2_AES128
    { pbes2_aes128_sha1, (word32)sizeof(pbes2_aes128_sha1),
        WC_HASH_TYPE_SHA },
    { pbes2_aes128_sha224, (word32)sizeof(pbes2_aes128_sha224),
        WC_HASH_TYPE_SHA224 },
    { pbes2_aes128_sha256, (word32)sizeof(pbes2_aes128_sha256),
        WC_HASH_TYPE_SHA256 },
    { pbes2_aes128_sha384, (word32)sizeof(pbes2_aes128_sha384),
        WC_HASH_TYPE_SHA384 },
#endif
#ifdef TEST_PBES2_AES256
    { pbes2_aes256_sha512, (word32)sizeof(pbes2_aes256_sha512),
        WC_HASH_TYPE_SHA512 },
#endif
#ifndef NO_DES3
    { pbes2_des_sha256, (word32)sizeof(pbes2_des_sha256),
        WC_HASH_TYPE_SHA256 },
    { pbes2_des3_sha256, (word32)sizeof(pbes2_des3_sha256),
        WC_HASH_TYPE_SHA256 },
#endif
    { NULL, 0, WC_HASH_TYPE_NONE }
};

/* Expected result of decrypting: an error when the hash is not compiled in. */
static int pbes2_expected(enum wc_HashType hash)
{
    return (wc_HashGetDigestSize(hash) > 0) ? (int)sizeof(pbes2_plain) :
        WC_NO_ERR_TRACE(ALGO_ID_E);
}

/* Decrypt in place and check the result. */
static int pkcs8_prf_decrypt(byte* der, word32 derSz, int expected)
{
    EXPECT_DECLS;

    ExpectIntEQ(wc_DecryptPKCS8Key(der, derSz, pbes2_password,
        (int)XSTRLEN(pbes2_password)), expected);
    if (expected > 0) {
        ExpectBufEQ(der, pbes2_plain, sizeof(pbes2_plain));
    }

    return EXPECT_RESULT();
}

#ifndef WC_NO_RNG
typedef struct {
    int oid;
    enum wc_HashType hash;
} Pbes2Prf;

/* HMAC OIDs to encrypt with. 0 is the default PRF. */
static const Pbes2Prf pbes2_prfs[] = {
    { 0, WC_HASH_TYPE_SHA },
    { HMAC_SHA1_OID, WC_HASH_TYPE_SHA },
    { HMAC_SHA224_OID, WC_HASH_TYPE_SHA224 },
    { HMAC_SHA256_OID, WC_HASH_TYPE_SHA256 },
    { HMAC_SHA384_OID, WC_HASH_TYPE_SHA384 },
    { HMAC_SHA512_OID, WC_HASH_TYPE_SHA512 },
    { -1, WC_HASH_TYPE_NONE }
};

static const int pbes2_ciphers[] = {
#ifdef TEST_PBES2_AES128
    AES128CBCb,
#endif
#ifdef TEST_PBES2_AES256
    AES256CBCb,
#endif
#ifndef NO_DES3
    DESb,
    DES3b,
#endif
    -1
};

/* Encrypt pbes2_plain, decrypt it and compare. */
static int pkcs8_prf_round_trip(WC_RNG* rng, int vPKCS, int pbeOid,
    int encAlgId, int hmacOid, enum wc_HashType hash)
{
    EXPECT_DECLS;
    const int expected = pbes2_expected(hash);
    byte key[sizeof(pbes2_plain)];
    byte enc[256];
    word32 encSz = (word32)sizeof(enc);
    int ret;

    XMEMCPY(key, pbes2_plain, sizeof(key));
    ret = wc_EncryptPKCS8Key_ex(key, (word32)sizeof(key), enc, &encSz,
        pbes2_password, (int)XSTRLEN(pbes2_password), vPKCS, pbeOid, encAlgId,
        NULL, 0, 1000, hmacOid, rng, HEAP_HINT);
    if (expected > 0) {
        ExpectIntGT(ret, 0);
        EXPECT_TEST(pkcs8_prf_decrypt(enc, (word32)ret, expected));
    }
    else {
        ExpectIntEQ(ret, expected);
    }

    return EXPECT_RESULT();
}
#endif /* !WC_NO_RNG */
#endif /* !NO_ASN && HAVE_PKCS8 && !NO_PWDBASED && HAVE_PBKDF2 && !NO_HMAC */

/* wc_DecryptPKCS8Key with the PRF that a PBES2 key names. */
int test_wc_DecryptPKCS8Key_Pbes2Prf(void)
{
    EXPECT_DECLS;
#ifdef TEST_PBES2_PRF
    /* Index of the last byte of the PRF OID, the same in all the keys. */
    const word32 prfIdx = 66;
    byte der[256];
    const Pbes2Key* key;
#ifdef TEST_PBES2_AES128
    /* The default OID sum of these bytes is 0. */
    static const byte zeroSumOid[] = {
        0x2a, 0x03, 0x04, 0x05, 0x2a, 0x03, 0x04, 0x05
    };
#endif

    for (key = pbes2_keys; key->der != NULL; key++) {
        XMEMCPY(der, key->der, key->derSz);
        EXPECT_TEST(pkcs8_prf_decrypt(der, key->derSz,
            pbes2_expected(key->hash)));

        /* hmacWithMD5 is not a supported PRF. */
        XMEMCPY(der, key->der, key->derSz);
        der[prfIdx] = 0x06;
        EXPECT_TEST(pkcs8_prf_decrypt(der, key->derSz,
            WC_NO_ERR_TRACE(ALGO_ID_E)));
    }

#ifdef TEST_PBES2_AES128
    /* No PRF in the key, so the default of HMAC-SHA1. */
    XMEMCPY(der, pbes2_aes128_default, sizeof(pbes2_aes128_default));
    EXPECT_TEST(pkcs8_prf_decrypt(der, (word32)sizeof(pbes2_aes128_default),
        pbes2_expected(WC_HASH_TYPE_SHA)));

    /* An unknown PRF is not the same as no PRF. */
    XMEMCPY(der, pbes2_aes128_sha1, sizeof(pbes2_aes128_sha1));
    XMEMCPY(der + prfIdx + 1 - sizeof(zeroSumOid), zeroSumOid,
        sizeof(zeroSumOid));
    ExpectIntLT(wc_DecryptPKCS8Key(der, (word32)sizeof(pbes2_aes128_sha1),
        pbes2_password, (int)XSTRLEN(pbes2_password)), 0);
    XMEMCPY(der, pbes2_aes128_long_oid, sizeof(pbes2_aes128_long_oid));
    ExpectIntLT(wc_DecryptPKCS8Key(der, (word32)sizeof(pbes2_aes128_long_oid),
        pbes2_password, (int)XSTRLEN(pbes2_password)), 0);

    /* Cipher OID changed to AES-192-CBC, which is not supported. */
    XMEMCPY(der, pbes2_aes128_sha256, sizeof(pbes2_aes128_sha256));
    der[81] = 0x16;
    ExpectIntLT(wc_DecryptPKCS8Key(der, (word32)sizeof(pbes2_aes128_sha256),
        pbes2_password, (int)XSTRLEN(pbes2_password)), 0);
#endif /* TEST_PBES2_AES128 */
#endif /* TEST_PBES2_PRF */
    return EXPECT_RESULT();
} /* END test_wc_DecryptPKCS8Key_Pbes2Prf */

/* wc_EncryptPKCS8Key_ex with each cipher and PRF. */
int test_wc_EncryptPKCS8Key_ex_Prf(void)
{
    EXPECT_DECLS;
#if defined(TEST_PBES2_PRF) && !defined(WC_NO_RNG)
    WC_RNG rng;
    const int* cipher;
    const Pbes2Prf* prf;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng_ex(&rng, HEAP_HINT, INVALID_DEVID), 0);

    for (cipher = pbes2_ciphers; *cipher != -1; cipher++) {
        for (prf = pbes2_prfs; prf->oid != -1; prf++) {
            EXPECT_TEST(pkcs8_prf_round_trip(&rng, PKCS5, PBES2, *cipher,
                prf->oid, prf->hash));
        }
    }
#if !defined(NO_DES3) && !defined(NO_SHA)
    /* The PRF is only for PBES2. */
    EXPECT_TEST(pkcs8_prf_round_trip(&rng, PKCS5, PBES1_SHA1_DES, 0,
        HMAC_SHA256_OID, WC_HASH_TYPE_SHA));
#ifdef HAVE_PKCS12
    EXPECT_TEST(pkcs8_prf_round_trip(&rng, 1, PBE_SHA1_DES3, 0,
        HMAC_SHA256_OID, WC_HASH_TYPE_SHA));
#endif
#endif /* !NO_DES3 && !NO_SHA */

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif /* TEST_PBES2_PRF && !WC_NO_RNG */
    return EXPECT_RESULT();
} /* END test_wc_EncryptPKCS8Key_ex_Prf */
