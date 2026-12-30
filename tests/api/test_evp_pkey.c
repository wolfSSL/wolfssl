/* test_evp_pkey.c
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
#include <wolfssl/openssl/kdf.h>
#include <wolfssl/openssl/pem.h>
#ifdef WOLFSSL_HAVE_MLDSA
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif
#ifdef HAVE_CURVE25519
    #include <wolfssl/wolfcrypt/curve25519.h>
#endif
#ifdef HAVE_ED25519
    #include <wolfssl/wolfcrypt/ed25519.h>
#endif
#ifdef HAVE_CURVE448
    #include <wolfssl/wolfcrypt/curve448.h>
#endif
#ifdef HAVE_ED448
    #include <wolfssl/wolfcrypt/ed448.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_evp_pkey.h>


int test_wolfSSL_EVP_PKEY_CTX_new_id(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_ENGINE* e = NULL;
    int id = 0;
    EVP_PKEY_CTX *ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_EVP_PKEY_CTX_new_id(id, e));

    EVP_PKEY_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_CTX_set_rsa_keygen_bits(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_EVP_PKEY*   pkey = NULL;
    EVP_PKEY_CTX*       ctx = NULL;
    int                 bits = 2048;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));

    ExpectIntEQ(wolfSSL_EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits),
        WOLFSSL_SUCCESS);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_QT_EVP_PKEY_CTX_free(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(OPENSSL_ALL)
    EVP_PKEY*     pkey = NULL;
    EVP_PKEY_CTX* ctx = NULL;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));

#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
    /* void */
    EVP_PKEY_CTX_free(ctx);
#else
    /* int */
    ExpectIntEQ(EVP_PKEY_CTX_free(ctx), WOLFSSL_SUCCESS);
#endif

    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_up_ref(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL)
    EVP_PKEY* pkey;

    pkey = EVP_PKEY_new();
    ExpectNotNull(pkey);
    ExpectIntEQ(EVP_PKEY_up_ref(NULL), 0);
    ExpectIntEQ(EVP_PKEY_up_ref(pkey), 1);
    EVP_PKEY_free(pkey);
    ExpectIntEQ(EVP_PKEY_up_ref(pkey), 1);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_base_id(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());

    ExpectIntEQ(wolfSSL_EVP_PKEY_base_id(NULL), NID_undef);

    ExpectIntEQ(wolfSSL_EVP_PKEY_base_id(pkey), EVP_PKEY_RSA);

    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}
int test_wolfSSL_EVP_PKEY_rsa_types(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && \
    defined(USE_CERT_BUFFERS_2048)
    EVP_PKEY* pkey = NULL;
    const unsigned char* in = client_key_der_2048;

    /* Distinct values, so all three can be case labels in one switch. */
    ExpectIntNE(EVP_PKEY_RSA2, EVP_PKEY_RSA);
    ExpectIntNE(EVP_PKEY_RSA_PSS, EVP_PKEY_RSA);
    ExpectIntNE(EVP_PKEY_RSA2, EVP_PKEY_RSA_PSS);
    ExpectIntEQ(EVP_PKEY_RSA_PSS, NID_rsassaPss);

    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)sizeof_client_key_der_2048));
    ExpectIntEQ(EVP_PKEY_base_id(pkey), EVP_PKEY_RSA);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_id(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());

    ExpectIntEQ(wolfSSL_EVP_PKEY_id(NULL), 0);

    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_RSA);

    ExpectIntEQ(EVP_PKEY_RSA_PSS, NID_rsassaPss);
    ExpectIntNE(EVP_PKEY_RSA_PSS, EVP_PKEY_RSA);

    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_bits(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
    WOLFSSL_EVP_PKEY* pkey = NULL;
#ifndef NO_RSA
    /* SubjectPublicKeyInfo of a 2047-bit RSA key. */
    static const unsigned char rsa2047[] = {
    0x30, 0x82, 0x01, 0x21, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0e, 0x00,
    0x30, 0x82, 0x01, 0x09, 0x02, 0x82, 0x01, 0x00, 0x6f, 0xf6, 0x46, 0xe2,
    0xdf, 0xc7, 0x2f, 0xbf, 0x13, 0x69, 0x6b, 0xd1, 0xd5, 0x47, 0x28, 0x41,
    0x2e, 0xc7, 0x13, 0xe5, 0x66, 0x56, 0xb6, 0x38, 0x93, 0xef, 0xf6, 0xeb,
    0xe1, 0x7e, 0x65, 0x8e, 0xde, 0x61, 0xe8, 0x89, 0x43, 0xf8, 0x1b, 0x9a,
    0x98, 0xd0, 0xf5, 0xd7, 0x53, 0x63, 0xab, 0x47, 0x03, 0x69, 0x88, 0xac,
    0x93, 0x7b, 0xba, 0xe7, 0x07, 0xe6, 0xd9, 0x09, 0x56, 0x22, 0x38, 0xfc,
    0x67, 0xe7, 0xa4, 0x40, 0xee, 0x86, 0x15, 0x67, 0xf5, 0x7c, 0x81, 0x4b,
    0xd5, 0xa8, 0x3d, 0x9d, 0xb6, 0xea, 0xd6, 0x37, 0x59, 0x41, 0x19, 0x80,
    0x61, 0x9b, 0x13, 0xba, 0x4a, 0xae, 0x9b, 0x4f, 0x5e, 0xec, 0x8e, 0x06,
    0xa2, 0xdc, 0x52, 0x6b, 0x14, 0x01, 0x17, 0x83, 0x4c, 0x2f, 0x68, 0xe3,
    0x91, 0x3a, 0x5c, 0x41, 0xca, 0xdc, 0xe3, 0x06, 0x8d, 0xad, 0x3d, 0x8a,
    0xba, 0xfc, 0x50, 0x0b, 0x2d, 0x34, 0xbc, 0x98, 0x47, 0xe3, 0x5b, 0x01,
    0x5c, 0x50, 0x37, 0x5e, 0x9c, 0x45, 0x98, 0xea, 0xd3, 0xc0, 0x89, 0x1e,
    0xc2, 0xf8, 0xc3, 0xce, 0x35, 0x90, 0xff, 0xb8, 0xa1, 0x18, 0x5c, 0x27,
    0x7b, 0xc2, 0xf7, 0xba, 0x52, 0x7e, 0xf2, 0x5e, 0x0f, 0x8d, 0x1e, 0xf0,
    0xf6, 0xcd, 0xb4, 0x5c, 0x4f, 0x7b, 0xce, 0xa1, 0x9f, 0xeb, 0x42, 0x2a,
    0xa8, 0x43, 0x3d, 0x35, 0x63, 0x9f, 0xde, 0x00, 0xb7, 0x11, 0x0f, 0x38,
    0xac, 0x3f, 0xb8, 0x13, 0x70, 0x25, 0xd3, 0x96, 0x2c, 0xde, 0x59, 0x8c,
    0xb2, 0x25, 0x9d, 0xa2, 0x25, 0xc5, 0xb3, 0x0e, 0x33, 0x0b, 0x62, 0xd9,
    0x2c, 0xa2, 0xdc, 0xb6, 0xa5, 0xaa, 0x8c, 0x09, 0x16, 0xe3, 0x52, 0x15,
    0xdb, 0x3d, 0xfe, 0xf7, 0x65, 0xc5, 0x04, 0x40, 0x1f, 0x0a, 0x87, 0xb6,
    0xce, 0xe4, 0xf0, 0xdf, 0x6b, 0xa0, 0xa5, 0x75, 0xc8, 0xa8, 0x15, 0xcb,
    0x02, 0x03, 0x01, 0x00, 0x01
    };
    const unsigned char* p = rsa2047;
#endif
#if defined(HAVE_ECC) && (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) \
    && ECC_MIN_KEY_SZ <= 521
    WOLFSSL_EC_KEY* ecKey = NULL;
#endif
#if defined(HAVE_CURVE25519)
    static const unsigned char x25519Pub[CURVE25519_PUB_KEY_SIZE] = { 9 };
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
    /* RFC 8032 section 7.1 test 1 public key. */
    static const unsigned char ed25519Pub[ED25519_PUB_KEY_SIZE] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3,
    0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
#endif
#if defined(HAVE_CURVE448)
    static const unsigned char x448Pub[CURVE448_PUB_KEY_SIZE] = { 5 };
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
    /* RFC 8032 section 7.4 blank message public key. */
    static const unsigned char ed448Pub[ED448_PUB_KEY_SIZE] = {
    0x5f, 0xd7, 0x44, 0x9b, 0x59, 0xb4, 0x61, 0xfd, 0x2c, 0xe7, 0x87, 0xec,
    0x61, 0x6a, 0xd4, 0x6a, 0x1d, 0xa1, 0x34, 0x24, 0x85, 0xa7, 0x0e, 0x1f,
    0x8a, 0x0e, 0xa7, 0x5d, 0x80, 0xe9, 0x67, 0x78, 0xed, 0xf1, 0x24, 0x76,
    0x9b, 0x46, 0xc7, 0x06, 0x1b, 0xd6, 0x78, 0x3d, 0xf1, 0xe5, 0x0f, 0x6c,
    0xd1, 0xfa, 0x1a, 0xbe, 0xaf, 0xe8, 0x25, 0x61, 0x80
    };
#endif

    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(NULL), 0);

#ifndef NO_RSA
    /* Modulus bits, not rounded up to a whole byte. */
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &p, (long)sizeof(rsa2047)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(pkey), 2047);
    ExpectIntEQ(wolfSSL_EVP_PKEY_size(pkey), 256);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif

#if defined(HAVE_ECC) && (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) \
    && ECC_MIN_KEY_SZ <= 521
    ExpectNotNull(ecKey = wolfSSL_EC_KEY_new_by_curve_name(NID_secp521r1));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ecKey), 1);
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign_EC_KEY(pkey, ecKey), 1);
    if (EXPECT_FAIL())
        wolfSSL_EC_KEY_free(ecKey);
    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(pkey), 521);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif

#if defined(HAVE_CURVE25519)
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
        WC_EVP_PKEY_X25519, NULL, x25519Pub, sizeof(x25519Pub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(pkey), 253);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
        WC_EVP_PKEY_ED25519, NULL, ed25519Pub, sizeof(ed25519Pub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(pkey), 256);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif
#if defined(HAVE_CURVE448)
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
        WC_EVP_PKEY_X448, NULL, x448Pub, sizeof(x448Pub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(pkey), 448);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
        WC_EVP_PKEY_ED448, NULL, ed448Pub, sizeof(ed448Pub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_bits(pkey), 456);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif
    (void)pkey;
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_MD_pkey_type(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
    const WOLFSSL_EVP_MD* md;

#ifndef NO_MD5
    ExpectNotNull(md = EVP_md5());
    ExpectIntEQ(EVP_MD_pkey_type(md), NID_md5WithRSAEncryption);
#endif
#ifndef NO_SHA
    ExpectNotNull(md = EVP_sha1());
    ExpectIntEQ(EVP_MD_pkey_type(md), NID_sha1WithRSAEncryption);
#endif
#ifdef WOLFSSL_SHA224
    ExpectNotNull(md = EVP_sha224());
    ExpectIntEQ(EVP_MD_pkey_type(md), NID_sha224WithRSAEncryption);
#endif
    ExpectNotNull(md = EVP_sha256());
    ExpectIntEQ(EVP_MD_pkey_type(md), NID_sha256WithRSAEncryption);
#ifdef WOLFSSL_SHA384
    ExpectNotNull(md = EVP_sha384());
    ExpectIntEQ(EVP_MD_pkey_type(md), NID_sha384WithRSAEncryption);
#endif
#ifdef WOLFSSL_SHA512
    ExpectNotNull(md = EVP_sha512());
    ExpectIntEQ(EVP_MD_pkey_type(md), NID_sha512WithRSAEncryption);
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef OPENSSL_EXTRA
static int test_hmac_signing(const WOLFSSL_EVP_MD *type, const byte* testKey,
        size_t testKeySz, const char* testData, size_t testDataSz,
        const byte* testResult, size_t testResultSz)
{
    EXPECT_DECLS;
    unsigned char check[WC_MAX_DIGEST_SIZE];
    size_t checkSz = 0;
    WOLFSSL_EVP_PKEY* key = NULL;
    WOLFSSL_EVP_MD_CTX mdCtx;

    ExpectNotNull(key = wolfSSL_EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL,
                                                      testKey, (int)testKeySz));
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, type, NULL, key), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData,
                                                  (unsigned int)testDataSz), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
    ExpectIntEQ((int)checkSz, (int)testResultSz);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ((int)checkSz,(int)testResultSz);
    ExpectIntEQ(XMEMCMP(testResult, check, testResultSz), 0);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);

    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, type, NULL, key), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData,
                                                  (unsigned int)testDataSz), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, testResult, checkSz), 1);

    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, type, NULL, key), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData, 4), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
    ExpectIntEQ((int)checkSz, (int)testResultSz);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ((int)checkSz,(int)testResultSz);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData + 4,
                                              (unsigned int)testDataSz - 4), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ((int)checkSz,(int)testResultSz);
    ExpectIntEQ(XMEMCMP(testResult, check, testResultSz), 0);

    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, type, NULL, key), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData, 4), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData + 4,
                                              (unsigned int)testDataSz - 4), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, testResult, checkSz), 1);

    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);

    wolfSSL_EVP_PKEY_free(key);

    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_EVP_MD_hmac_signing(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
    static const unsigned char testKey[] =
    {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b
    };
    static const char testData[] = "Hi There";
#ifdef WOLFSSL_SHA224
    static const unsigned char testResultSha224[] =
    {
        0x89, 0x6f, 0xb1, 0x12, 0x8a, 0xbb, 0xdf, 0x19,
        0x68, 0x32, 0x10, 0x7c, 0xd4, 0x9d, 0xf3, 0x3f,
        0x47, 0xb4, 0xb1, 0x16, 0x99, 0x12, 0xba, 0x4f,
        0x53, 0x68, 0x4b, 0x22
    };
#endif
#ifndef NO_SHA256
    static const unsigned char testResultSha256[] =
    {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
    };
#endif
#ifdef WOLFSSL_SHA384
    static const unsigned char testResultSha384[] =
    {
        0xaf, 0xd0, 0x39, 0x44, 0xd8, 0x48, 0x95, 0x62,
        0x6b, 0x08, 0x25, 0xf4, 0xab, 0x46, 0x90, 0x7f,
        0x15, 0xf9, 0xda, 0xdb, 0xe4, 0x10, 0x1e, 0xc6,
        0x82, 0xaa, 0x03, 0x4c, 0x7c, 0xeb, 0xc5, 0x9c,
        0xfa, 0xea, 0x9e, 0xa9, 0x07, 0x6e, 0xde, 0x7f,
        0x4a, 0xf1, 0x52, 0xe8, 0xb2, 0xfa, 0x9c, 0xb6
    };
#endif
#ifdef WOLFSSL_SHA512
    static const unsigned char testResultSha512[] =
    {
        0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d,
        0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
        0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78,
        0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
        0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02,
        0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
        0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70,
        0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54
    };
#endif
#ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
    static const unsigned char testResultSha3_224[] =
    {
        0x3b, 0x16, 0x54, 0x6b, 0xbc, 0x7b, 0xe2, 0x70,
        0x6a, 0x03, 0x1d, 0xca, 0xfd, 0x56, 0x37, 0x3d,
        0x98, 0x84, 0x36, 0x76, 0x41, 0xd8, 0xc5, 0x9a,
        0xf3, 0xc8, 0x60, 0xf7
    };
    #endif
    #ifndef WOLFSSL_NOSHA3_256
    static const unsigned char testResultSha3_256[] =
    {
        0xba, 0x85, 0x19, 0x23, 0x10, 0xdf, 0xfa, 0x96,
        0xe2, 0xa3, 0xa4, 0x0e, 0x69, 0x77, 0x43, 0x51,
        0x14, 0x0b, 0xb7, 0x18, 0x5e, 0x12, 0x02, 0xcd,
        0xcc, 0x91, 0x75, 0x89, 0xf9, 0x5e, 0x16, 0xbb
    };
    #endif
    #ifndef WOLFSSL_NOSHA3_384
    static const unsigned char testResultSha3_384[] =
    {
        0x68, 0xd2, 0xdc, 0xf7, 0xfd, 0x4d, 0xdd, 0x0a,
        0x22, 0x40, 0xc8, 0xa4, 0x37, 0x30, 0x5f, 0x61,
        0xfb, 0x73, 0x34, 0xcf, 0xb5, 0xd0, 0x22, 0x6e,
        0x1b, 0xc2, 0x7d, 0xc1, 0x0a, 0x2e, 0x72, 0x3a,
        0x20, 0xd3, 0x70, 0xb4, 0x77, 0x43, 0x13, 0x0e,
        0x26, 0xac, 0x7e, 0x3d, 0x53, 0x28, 0x86, 0xbd
    };
    #endif
    #ifndef WOLFSSL_NOSHA3_512
    static const unsigned char testResultSha3_512[] =
    {
        0xeb, 0x3f, 0xbd, 0x4b, 0x2e, 0xaa, 0xb8, 0xf5,
        0xc5, 0x04, 0xbd, 0x3a, 0x41, 0x46, 0x5a, 0xac,
        0xec, 0x15, 0x77, 0x0a, 0x7c, 0xab, 0xac, 0x53,
        0x1e, 0x48, 0x2f, 0x86, 0x0b, 0x5e, 0xc7, 0xba,
        0x47, 0xcc, 0xb2, 0xc6, 0xf2, 0xaf, 0xce, 0x8f,
        0x88, 0xd2, 0x2b, 0x6d, 0xc6, 0x13, 0x80, 0xf2,
        0x3a, 0x66, 0x8f, 0xd3, 0x88, 0x8b, 0xb8, 0x05,
        0x37, 0xc0, 0xa0, 0xb8, 0x64, 0x07, 0x68, 0x9e
    };
    #endif
#endif

#ifndef NO_SHA256
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha256(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha256,
        sizeof(testResultSha256)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SHA224
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha224(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha224,
        sizeof(testResultSha224)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SHA384
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha384(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha384,
        sizeof(testResultSha384)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SHA512
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha512(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha512,
        sizeof(testResultSha512)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha3_224(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha3_224,
        sizeof(testResultSha3_224)), TEST_SUCCESS);
    #endif
    #ifndef WOLFSSL_NOSHA3_256
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha3_256(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha3_256,
        sizeof(testResultSha3_256)), TEST_SUCCESS);
    #endif
    #ifndef WOLFSSL_NOSHA3_384
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha3_384(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha3_384,
        sizeof(testResultSha3_384)), TEST_SUCCESS);
    #endif
    #ifndef WOLFSSL_NOSHA3_512
    ExpectIntEQ(test_hmac_signing(wolfSSL_EVP_sha3_512(), testKey,
        sizeof(testKey), testData, XSTRLEN(testData), testResultSha3_512,
        sizeof(testResultSha3_512)), TEST_SUCCESS);
    #endif
#endif
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

/* Verify that EVP_DigestVerifyFinal rejects zero-length HMAC tags. */
int test_wolfSSL_EVP_DigestVerify_HMAC_zero_len_forgery(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_HMAC) && !defined(NO_SHA256)
    static const unsigned char key[] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const char message[] = "wolfSSL DigestVerifyFinal forgery probe";
    static const unsigned char zeros[WC_MAX_DIGEST_SIZE] = { 0 };

    WOLFSSL_EVP_PKEY*  pkey = NULL;
    WOLFSSL_EVP_MD_CTX mdCtx;
    unsigned char      tag[WC_MAX_DIGEST_SIZE];
    size_t             tagLen = sizeof(tag);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL,
                                                      key, (int)sizeof(key)));

    /* Compute the genuine HMAC-SHA256 tag for the message. */
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                           NULL, pkey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, message,
                                             (unsigned int)XSTRLEN(message)),
                1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, tag, &tagLen), 1);
    ExpectIntEQ((int)tagLen, WC_SHA256_DIGEST_SIZE);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);

    /* Full-length genuine tag verifies. */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                             NULL, pkey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, message,
                                               (unsigned int)XSTRLEN(message)),
                1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, tag, tagLen), 1);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);

    /* Wrong full-length tag is rejected. */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                             NULL, pkey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, message,
                                               (unsigned int)XSTRLEN(message)),
                1);
    ExpectIntNE(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, zeros,
                                              WC_SHA256_DIGEST_SIZE), 1);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);

    /* Zero-length tag must be rejected. */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                             NULL, pkey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, message,
                                               (unsigned int)XSTRLEN(message)),
                1);
    ExpectIntNE(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, zeros, 0), 1);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);

    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_new_mac_key(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_EXTRA
    static const unsigned char pw[] = "password";
    static const int pwSz = sizeof(pw) - 1;
    size_t checkPwSz = 0;
    const unsigned char* checkPw = NULL;
    WOLFSSL_EVP_PKEY* key = NULL;

    ExpectNull(key = wolfSSL_EVP_PKEY_new_mac_key(0, NULL, pw, pwSz));
    ExpectNull(key = wolfSSL_EVP_PKEY_new_mac_key(0, NULL, NULL, pwSz));

    ExpectNotNull(key = wolfSSL_EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, pw,
        pwSz));
    if (key != NULL) {
        ExpectIntEQ(key->type, EVP_PKEY_HMAC);
        ExpectIntEQ(key->save_type, EVP_PKEY_HMAC);
        ExpectIntEQ(key->pkey_sz, pwSz);
        ExpectIntEQ(XMEMCMP(key->pkey.ptr, pw, pwSz), 0);
    }
    ExpectNotNull(checkPw = wolfSSL_EVP_PKEY_get0_hmac(key, &checkPwSz));
    ExpectIntEQ((int)checkPwSz, pwSz);
    ExpectIntEQ(XMEMCMP(checkPw, pw, pwSz), 0);
    wolfSSL_EVP_PKEY_free(key);
    key = NULL;

    ExpectNotNull(key = wolfSSL_EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, pw,
        0));
    ExpectIntEQ(key->pkey_sz, 0);
    if (EXPECT_SUCCESS()) {
        /* Allocation for key->pkey.ptr may fail - OK key len is 0 */
        checkPw = wolfSSL_EVP_PKEY_get0_hmac(key, &checkPwSz);
    }
    ExpectTrue((checkPwSz == 0) || (checkPw != NULL));
    ExpectIntEQ((int)checkPwSz, 0);
    wolfSSL_EVP_PKEY_free(key);
    key = NULL;

    ExpectNotNull(key = wolfSSL_EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, NULL,
        0));
    ExpectIntEQ(key->pkey_sz, 0);
    if (EXPECT_SUCCESS()) {
        /* Allocation for key->pkey.ptr may fail - OK key len is 0 */
        checkPw = wolfSSL_EVP_PKEY_get0_hmac(key, &checkPwSz);
    }
    ExpectTrue((checkPwSz == 0) || (checkPw != NULL));
    ExpectIntEQ((int)checkPwSz, 0);
    wolfSSL_EVP_PKEY_free(key);
    key = NULL;

    /* EVP_PKEY_new_raw_private_key accepts HMAC keys too. */
    ExpectNotNull(key = wolfSSL_EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC,
        NULL, pw, (size_t)pwSz));
    ExpectIntEQ(EVP_PKEY_id(key), EVP_PKEY_HMAC);
    checkPw = NULL;
    checkPwSz = 0;
    ExpectNotNull(checkPw = wolfSSL_EVP_PKEY_get0_hmac(key, &checkPwSz));
    ExpectIntEQ((int)checkPwSz, pwSz);
    ExpectIntEQ(XMEMCMP(checkPw, pw, pwSz), 0);
    wolfSSL_EVP_PKEY_free(key);
    key = NULL;

    ExpectNotNull(key = wolfSSL_EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC,
        NULL, NULL, 0));
    ExpectIntEQ(key->pkey_sz, 0);
    wolfSSL_EVP_PKEY_free(key);
    key = NULL;
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_hkdf(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_HKDF)
    EVP_PKEY_CTX* ctx = NULL;
    byte salt[]  = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    byte key[]   = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    byte info[]  = {0X01, 0x02, 0x03, 0x04, 0x05};
    byte info2[] = {0X06, 0x07, 0x08, 0x09, 0x0A};
    byte outKey[34];
    size_t outKeySz = sizeof(outKey);
    /* These expected outputs were gathered by running the same test below using
     * OpenSSL. */
    const byte extractAndExpand[] = {
        0x8B, 0xEB, 0x90, 0xA9, 0x04, 0xFF, 0x05, 0x10, 0xE4, 0xB5, 0xB1, 0x10,
        0x31, 0x34, 0xFF, 0x07, 0x5B, 0xE3, 0xC6, 0x93, 0xD4, 0xF8, 0xC7, 0xEE,
        0x96, 0xDA, 0x78, 0x7A, 0xE2, 0x9A, 0x2D, 0x05, 0x4B, 0xF6
    };
    const byte extractOnly[] = {
        0xE7, 0x6B, 0x9E, 0x0F, 0xE4, 0x02, 0x1D, 0x62, 0xEA, 0x97, 0x74, 0x5E,
        0xF4, 0x3C, 0x65, 0x4D, 0xC1, 0x46, 0x98, 0xAA, 0x79, 0x9A, 0xCB, 0x9C,
        0xCC, 0x3E, 0x7F, 0x2A, 0x2B, 0x41, 0xA1, 0x9E
    };
    const byte expandOnly[] = {
        0xFF, 0x29, 0x29, 0x56, 0x9E, 0xA7, 0x66, 0x02, 0xDB, 0x4F, 0xDB, 0x53,
        0x7D, 0x21, 0x67, 0x52, 0xC3, 0x0E, 0xF3, 0xFC, 0x71, 0xCE, 0x67, 0x2B,
        0xEA, 0x3B, 0xE9, 0xFC, 0xDD, 0xC8, 0xCC, 0xB7, 0x42, 0x74
    };
    const byte extractAndExpandAddInfo[] = {
        0x5A, 0x74, 0x79, 0x83, 0xA3, 0xA4, 0x2E, 0xB7, 0xD4, 0x08, 0xC2, 0x6A,
        0x2F, 0xA5, 0xE3, 0x4E, 0xF1, 0xF4, 0x87, 0x3E, 0xA6, 0xC7, 0x88, 0x45,
        0xD7, 0xE2, 0x15, 0xBC, 0xB8, 0x10, 0xEF, 0x6C, 0x4D, 0x7A
    };

    ExpectNotNull((ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL)));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), WOLFSSL_SUCCESS);
    /* NULL ctx. */
    ExpectIntEQ(EVP_PKEY_CTX_set_hkdf_md(NULL, EVP_sha256()),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* NULL md. */
    ExpectIntEQ(EVP_PKEY_CTX_set_hkdf_md(ctx, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()), WOLFSSL_SUCCESS);
    /* NULL ctx. */
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_salt(NULL, salt, sizeof(salt)),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* NULL salt is ok. */
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_salt(ctx, NULL, sizeof(salt)),
                WOLFSSL_SUCCESS);
    /* Salt length <= 0. */
    /* Length 0 salt is ok. */
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, -1),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)),
                WOLFSSL_SUCCESS);
    /* NULL ctx. */
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_key(NULL, key, sizeof(key)),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* NULL key. */
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_key(ctx, NULL, sizeof(key)),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Key length <= 0 */
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_key(ctx, key, 0),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_key(ctx, key, -1),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_CTX_set1_hkdf_key(ctx, key, sizeof(key)),
                WOLFSSL_SUCCESS);
    /* NULL ctx. */
    ExpectIntEQ(EVP_PKEY_CTX_add1_hkdf_info(NULL, info, sizeof(info)),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* NULL info is ok. */
    ExpectIntEQ(EVP_PKEY_CTX_add1_hkdf_info(ctx, NULL, sizeof(info)),
                WOLFSSL_SUCCESS);
    /* Info length <= 0 */
    /* Length 0 info is ok. */
    ExpectIntEQ(EVP_PKEY_CTX_add1_hkdf_info(ctx, info, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_add1_hkdf_info(ctx, info, -1),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_CTX_add1_hkdf_info(ctx, info, sizeof(info)),
                WOLFSSL_SUCCESS);
    /* NULL ctx. */
    ExpectIntEQ(EVP_PKEY_CTX_hkdf_mode(NULL, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Extract and expand (default). */
    ExpectIntEQ(EVP_PKEY_derive(ctx, outKey, &outKeySz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outKeySz, sizeof(extractAndExpand));
    ExpectIntEQ(XMEMCMP(outKey, extractAndExpand, outKeySz), 0);
    /* Extract only. */
    ExpectIntEQ(EVP_PKEY_CTX_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive(ctx, outKey, &outKeySz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outKeySz, sizeof(extractOnly));
    ExpectIntEQ(XMEMCMP(outKey, extractOnly, outKeySz), 0);
    outKeySz = sizeof(outKey);
    /* Expand only. */
    ExpectIntEQ(EVP_PKEY_CTX_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive(ctx, outKey, &outKeySz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outKeySz, sizeof(expandOnly));
    ExpectIntEQ(XMEMCMP(outKey, expandOnly, outKeySz), 0);
    outKeySz = sizeof(outKey);
    /* Extract and expand with appended additional info. */
    ExpectIntEQ(EVP_PKEY_CTX_add1_hkdf_info(ctx, info2, sizeof(info2)),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_hkdf_mode(ctx,
                EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive(ctx, outKey, &outKeySz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outKeySz, sizeof(extractAndExpandAddInfo));
    ExpectIntEQ(XMEMCMP(outKey, extractAndExpandAddInfo, outKeySz), 0);

    EVP_PKEY_CTX_free(ctx);
#endif /* OPENSSL_EXTRA && HAVE_HKDF */
    return EXPECT_RESULT();
}


int test_wolfSSL_EVP_PBE_scrypt(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SCRYPT) && defined(HAVE_PBKDF2) && \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 5))
#if !defined(NO_PWDBASED) &&  !defined(NO_SHA256)
    int ret;

    const char  pwd[]    = {'p','a','s','s','w','o','r','d'};
    int         pwdlen   = sizeof(pwd);
    const byte  salt[]   = {'N','a','C','l'};
    int         saltlen  = sizeof(salt);
    byte        key[80];
    word64      numOvr32 = (word64)INT32_MAX + 1;

    /* expected derived key for N:16, r:1, p:1 */
    const byte expectedKey[] = {
        0xAE, 0xC6, 0xB7, 0x48, 0x3E, 0xD2, 0x6E, 0x08, 0x80, 0x2B,
        0x41, 0xF4, 0x03, 0x20, 0x86, 0xA0, 0xE8, 0x86, 0xBE, 0x7A,
        0xC4, 0x8F, 0xCF, 0xD9, 0x2F, 0xF0, 0xCE, 0xF8, 0x10, 0x97,
        0x52, 0xF4, 0xAC, 0x74, 0xB0, 0x77, 0x26, 0x32, 0x56, 0xA6,
        0x5A, 0x99, 0x70, 0x1B, 0x7A, 0x30, 0x4D, 0x46, 0x61, 0x1C,
        0x8A, 0xA3, 0x91, 0xE7, 0x99, 0xCE, 0x10, 0xA2, 0x77, 0x53,
        0xE7, 0xE9, 0xC0, 0x9A};

    /*                                               N  r  p  mx key keylen */
    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 0, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 0); /* N must be greater than 1 */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 3, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 0); /* N must be power of 2 */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 0, 1, 0, key, 64);
    ExpectIntEQ(ret, 0); /* r must be greater than 0 */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 1, 0, 0, key, 64);
    ExpectIntEQ(ret, 0); /* p must be greater than 0 */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 1, 1, 0, key, 0);
    ExpectIntEQ(ret, 0); /* keylen must be greater than 0 */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 9, 1, 0, key, 64);
    ExpectIntEQ(ret, 0); /* r must be smaller than 9 */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 1, 1, 0, NULL, 64);
    ExpectIntEQ(ret, 1); /* should succeed if key is NULL  */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 1); /* should succeed */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, numOvr32, 1, 0,
                                                                    key, 64);
    ExpectIntEQ(ret, 0); /* should fail since r is greater than INT32_MAC */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 2, 1, numOvr32, 0,
                                                                    key, 64);
    ExpectIntEQ(ret, 0); /* should fail since p is greater than INT32_MAC */

    ret = EVP_PBE_scrypt(pwd, pwdlen, NULL, 0, 2, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 1); /* should succeed even if salt is NULL */

    ret = EVP_PBE_scrypt(pwd, pwdlen, NULL, 4, 2, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 0); /* if salt is NULL, saltlen must be 0, otherwise fail*/

    ret = EVP_PBE_scrypt(NULL, 0, salt, saltlen, 2, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 1); /* should succeed if pwd is NULL and pwdlen is 0*/

    ret = EVP_PBE_scrypt(NULL, 4, salt, saltlen, 2, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 0); /* if pwd is NULL, pwdlen must be 0 */

    ret = EVP_PBE_scrypt(NULL, 0, NULL, 0, 2, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 1); /* should succeed even both pwd and salt are NULL */

    ret = EVP_PBE_scrypt(pwd, pwdlen, salt, saltlen, 16, 1, 1, 0, key, 64);
    ExpectIntEQ(ret, 1);

    ret = XMEMCMP(expectedKey, key, sizeof(expectedKey));
    ExpectIntEQ(ret, 0); /* derived key must be the same as expected-key */
#endif /* !NO_PWDBASED && !NO_SHA256 */
#endif /* OPENSSL_EXTRA && HAVE_SCRYPT && HAVE_PBKDF2 */
    return EXPECT_RESULT();
}

int test_EVP_PKEY_cmp(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    EVP_PKEY *a = NULL;
    EVP_PKEY *b = NULL;
    const unsigned char *in;

#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)
    in = client_key_der_2048;
    ExpectNotNull(a = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
        &in, (long)sizeof_client_key_der_2048));
    in = client_key_der_2048;
    ExpectNotNull(b = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
        &in, (long)sizeof_client_key_der_2048));

    /* Test success case RSA */
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ExpectIntEQ(EVP_PKEY_cmp(a, b), 1);
#else
    ExpectIntEQ(EVP_PKEY_cmp(a, b), 0);
#endif /* WOLFSSL_ERROR_CODE_OPENSSL */

    EVP_PKEY_free(b);
    b = NULL;
    EVP_PKEY_free(a);
    a = NULL;
#endif

#if defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)
    in = ecc_clikey_der_256;
    ExpectNotNull(a = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL,
        &in, (long)sizeof_ecc_clikey_der_256));
    in = ecc_clikey_der_256;
    ExpectNotNull(b = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL,
        &in, (long)sizeof_ecc_clikey_der_256));

    /* Test success case ECC */
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ExpectIntEQ(EVP_PKEY_cmp(a, b), 1);
#else
    ExpectIntEQ(EVP_PKEY_cmp(a, b), 0);
#endif /* WOLFSSL_ERROR_CODE_OPENSSL */

    EVP_PKEY_free(b);
    b = NULL;
    EVP_PKEY_free(a);
    a = NULL;
#endif

    /* Test failure cases */
#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048) && \
     defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)

    in = client_key_der_2048;
    ExpectNotNull(a = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
        &in, (long)sizeof_client_key_der_2048));
    in = ecc_clikey_der_256;
    ExpectNotNull(b = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL,
        &in, (long)sizeof_ecc_clikey_der_256));

#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ExpectIntEQ(EVP_PKEY_cmp(a, b), -1);
#else
    ExpectIntNE(EVP_PKEY_cmp(a, b), 0);
#endif /* WOLFSSL_ERROR_CODE_OPENSSL */
    EVP_PKEY_free(b);
    b = NULL;
    EVP_PKEY_free(a);
    a = NULL;
#endif

    /* invalid or empty failure cases */
    a = EVP_PKEY_new();
    b = EVP_PKEY_new();
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ExpectIntEQ(EVP_PKEY_cmp(NULL, NULL), 0);
    ExpectIntEQ(EVP_PKEY_cmp(a, NULL), 0);
    ExpectIntEQ(EVP_PKEY_cmp(NULL, b), 0);
#ifdef NO_RSA
    /* Type check will fail since RSA is the default EVP key type */
    ExpectIntEQ(EVP_PKEY_cmp(a, b), -2);
#else
    ExpectIntEQ(EVP_PKEY_cmp(a, b), 0);
#endif
#else
    ExpectIntNE(EVP_PKEY_cmp(NULL, NULL), 0);
    ExpectIntNE(EVP_PKEY_cmp(a, NULL), 0);
    ExpectIntNE(EVP_PKEY_cmp(NULL, b), 0);
    ExpectIntNE(EVP_PKEY_cmp(a, b), 0);
#endif
    EVP_PKEY_free(b);
    EVP_PKEY_free(a);

    (void)in;
#endif
    return EXPECT_RESULT();
}

/* i2d_PrivateKey()/i2d_PUBKEY() need the DER encoders. */
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN) && !defined(NO_PWDBASED) && \
    ((!defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)) || \
     (defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)))
    #define TEST_EVP_PKEY_DUP_I2D
#endif

#ifdef TEST_EVP_PKEY_DUP_I2D
/* Check dup is a distinct key with identical encoding, usable after src is
 * freed. */
static int test_EVP_PKEY_dup_check(EVP_PKEY** src, int id, int priv)
{
    EXPECT_DECLS;
    EVP_PKEY* dup = NULL;
    unsigned char* srcDer = NULL;
    unsigned char* dupDer = NULL;
    int srcSz = 0;
    int dupSz = 0;

    ERR_clear_error();
    ExpectNotNull(dup = EVP_PKEY_dup(*src));
    /* A successful dup must not leave anything on the error queue. */
    ExpectIntEQ(ERR_peek_error(), 0);
    ExpectPtrNE(dup, *src);
    ExpectIntEQ(EVP_PKEY_id(dup), id);
    if (priv) {
        ExpectIntGT(srcSz = i2d_PrivateKey(*src, &srcDer), 0);
    }
    else {
        ExpectIntGT(srcSz = i2d_PUBKEY(*src, &srcDer), 0);
    }
    EVP_PKEY_free(*src);
    *src = NULL;
    if (priv) {
        ExpectIntGT(dupSz = i2d_PrivateKey(dup, &dupDer), 0);
    }
    else {
        ExpectIntGT(dupSz = i2d_PUBKEY(dup, &dupDer), 0);
    }
    ExpectIntEQ(srcSz, dupSz);
    ExpectIntEQ(XMEMCMP(srcDer, dupDer, (size_t)srcSz), 0);
#ifndef NO_RSA
    if (id == EVP_PKEY_RSA) {
        ExpectNotNull(EVP_PKEY_get0_RSA(dup));
    }
#endif
#ifdef HAVE_ECC
    if (id == EVP_PKEY_EC) {
        ExpectNotNull(EVP_PKEY_get0_EC_KEY(dup));
    }
#endif
    XFREE(srcDer, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(dupDer, NULL, DYNAMIC_TYPE_OPENSSL);
    EVP_PKEY_free(dup);

    return EXPECT_RESULT();
}
#endif /* TEST_EVP_PKEY_DUP_I2D */

/* d2i_evp_pkey() only knows DSA and DH in these builds. */
#if defined(OPENSSL_EXTRA) && !defined(NO_DSA) && \
    defined(USE_CERT_BUFFERS_2048) && (defined(WOLFSSL_QT) || \
    defined(OPENSSL_ALL) || defined(WOLFSSL_OPENSSH))
    #define TEST_EVP_PKEY_DUP_DSA
#endif
#if defined(OPENSSL_EXTRA) && !defined(NO_DH) && \
    defined(USE_CERT_BUFFERS_2048) && (defined(WOLFSSL_QT) || \
    defined(OPENSSL_ALL) || defined(WOLFSSL_OPENSSH)) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    #define TEST_EVP_PKEY_DUP_DH
#endif

/* Key types EVP_PKEY_new_raw_*_key() supports in these builds. */
#if defined(OPENSSL_EXTRA) && ((defined(HAVE_ED25519) && \
    defined(HAVE_ED25519_KEY_IMPORT)) || (defined(HAVE_ED448) && \
    defined(HAVE_ED448_KEY_IMPORT)) || defined(HAVE_CURVE25519) || \
    defined(HAVE_CURVE448))
    #define TEST_EVP_PKEY_DUP_RAW
#endif

/* X509_get_pubkey() re-encodes ML-DSA keys as an SPKI in these builds. */
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_MLDSA) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    defined(WC_ENABLE_ASYM_KEY_EXPORT) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS)
    #define TEST_EVP_PKEY_DUP_MLDSA_CERT
#endif

#if defined(TEST_EVP_PKEY_DUP_DSA) || defined(TEST_EVP_PKEY_DUP_DH) || \
    defined(TEST_EVP_PKEY_DUP_RAW) || defined(TEST_EVP_PKEY_DUP_MLDSA_CERT)
/* Check dup carries the same cached key data in the same format and the same
 * private/public state, and that it left the error queue clean. */
static int test_EVP_PKEY_dup_data_check(EVP_PKEY* src, int id, int priv)
{
    EXPECT_DECLS;
    EVP_PKEY* dup = NULL;

    ERR_clear_error();
    ExpectNotNull(dup = EVP_PKEY_dup(src));
    /* A successful dup must not leave anything on the error queue. */
    ExpectIntEQ(ERR_peek_error(), 0);
    ExpectPtrNE(dup, src);
    ExpectIntEQ(EVP_PKEY_id(dup), id);
    ExpectIntEQ(dup->isPriv, priv);
    ExpectIntEQ(dup->isRaw, src->isRaw);
    ExpectIntEQ(dup->pkey_sz, src->pkey_sz);
    ExpectIntEQ(XMEMCMP(dup->pkey.ptr, src->pkey.ptr, (size_t)src->pkey_sz),
        0);

    EVP_PKEY_free(dup);

    return EXPECT_RESULT();
}
#endif /* TEST_EVP_PKEY_DUP_DSA || TEST_EVP_PKEY_DUP_DH ||
        * TEST_EVP_PKEY_DUP_RAW || TEST_EVP_PKEY_DUP_MLDSA_CERT */

#ifdef TEST_EVP_PKEY_DUP_RAW
/* Dup a raw key and, when hdr is given, the same key wrapped in DER. Both
 * are close in length, so dup has to go by the stored format. */
static int test_EVP_PKEY_dup_raw_check(int id, int priv,
    const unsigned char* raw, size_t rawSz, const unsigned char* hdr,
    size_t hdrSz)
{
    EXPECT_DECLS;
    EVP_PKEY* key = NULL;
    unsigned char der[80];
    const unsigned char* p = der;

    if (priv) {
        ExpectNotNull(key = EVP_PKEY_new_raw_private_key(id, NULL, raw,
            rawSz));
    }
    else {
        ExpectNotNull(key = EVP_PKEY_new_raw_public_key(id, NULL, raw,
            rawSz));
    }
    ExpectIntEQ(key->isRaw, 1);
    ExpectIntEQ(key->pkey_sz, (int)rawSz);
    ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, id, priv), TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;

    if (hdr != NULL) {
        ExpectIntLE(hdrSz + rawSz, sizeof(der));
        if (EXPECT_SUCCESS()) {
            XMEMCPY(der, hdr, hdrSz);
            XMEMCPY(der + hdrSz, raw, rawSz);
        }
        if (priv) {
            ExpectNotNull(key = d2i_PrivateKey(id, NULL, &p,
                (long)(hdrSz + rawSz)));
        }
        else {
            ExpectNotNull(key = d2i_PublicKey(id, NULL, &p,
                (long)(hdrSz + rawSz)));
        }
        ExpectIntEQ(key->isRaw, 0);
        ExpectIntEQ(key->pkey_sz, (int)(hdrSz + rawSz));
        ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, id, priv),
            TEST_SUCCESS);
        EVP_PKEY_free(key);
    }

    return EXPECT_RESULT();
}
#endif /* TEST_EVP_PKEY_DUP_RAW */

int test_wolfSSL_EVP_PKEY_dup(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    EVP_PKEY* key = NULL;
    EVP_PKEY* dup = NULL;
    const unsigned char* in;
#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048) && \
    defined(WOLFSSL_KEY_TO_DER)
    EVP_PKEY* set1 = NULL;
    RSA* rsa = NULL;
#endif

#if defined(TEST_EVP_PKEY_DUP_I2D) && !defined(NO_RSA) && \
    defined(USE_CERT_BUFFERS_2048)
    in = client_key_der_2048;
    ExpectNotNull(key = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)sizeof_client_key_der_2048));
    ExpectIntEQ(test_EVP_PKEY_dup_check(&key, EVP_PKEY_RSA, 1),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;

    in = client_keypub_der_2048;
    ExpectNotNull(key = d2i_PUBKEY(NULL, &in,
        (long)sizeof_client_keypub_der_2048));
    ExpectIntEQ(test_EVP_PKEY_dup_check(&key, EVP_PKEY_RSA, 0),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;
#endif

#if defined(TEST_EVP_PKEY_DUP_I2D) && defined(HAVE_ECC) && \
    defined(USE_CERT_BUFFERS_256)
    in = ecc_clikey_der_256;
    ExpectNotNull(key = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &in,
        (long)sizeof_ecc_clikey_der_256));
    ExpectIntEQ(test_EVP_PKEY_dup_check(&key, EVP_PKEY_EC, 1),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;

    in = ecc_clikeypub_der_256;
    ExpectNotNull(key = d2i_PUBKEY(NULL, &in,
        (long)sizeof_ecc_clikeypub_der_256));
    ExpectIntEQ(test_EVP_PKEY_dup_check(&key, EVP_PKEY_EC, 0),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;
#endif

#ifdef TEST_EVP_PKEY_DUP_DSA
    in = dsa_key_der_2048;
    ExpectNotNull(key = d2i_PrivateKey(EVP_PKEY_DSA, NULL, &in,
        (long)sizeof_dsa_key_der_2048));
    ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, EVP_PKEY_DSA, 1),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;

    in = dsa_pub_key_der_2048;
    ExpectNotNull(key = d2i_PublicKey(EVP_PKEY_DSA, NULL, &in,
        (long)sizeof_dsa_pub_key_der_2048));
    ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, EVP_PKEY_DSA, 0),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;
#endif /* TEST_EVP_PKEY_DUP_DSA */

#ifdef TEST_EVP_PKEY_DUP_DH
    in = dh_key_der_2048;
    ExpectNotNull(key = d2i_PrivateKey(EVP_PKEY_DH, NULL, &in,
        (long)sizeof_dh_key_der_2048));
    ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, EVP_PKEY_DH, 1),
        TEST_SUCCESS);
    EVP_PKEY_free(key);
    key = NULL;
#endif /* TEST_EVP_PKEY_DUP_DH */

    /* HMAC key */
    ExpectNotNull(key = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL,
        (const unsigned char*)"password", 8));
    ExpectNotNull(dup = EVP_PKEY_dup(key));
    ExpectPtrNE(dup, key);
    ExpectIntEQ(EVP_PKEY_id(dup), EVP_PKEY_HMAC);
    ExpectIntEQ(dup->pkey_sz, 8);
    ExpectIntEQ(XMEMCMP(dup->pkey.ptr, "password", 8), 0);
    EVP_PKEY_free(dup);
    dup = NULL;
    EVP_PKEY_free(key);
    key = NULL;

    /* An empty HMAC key is still a key. */
    ExpectNotNull(key = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, NULL, 0));
    ExpectNotNull(dup = EVP_PKEY_dup(key));
    ExpectPtrNE(dup, key);
    ExpectIntEQ(EVP_PKEY_id(dup), EVP_PKEY_HMAC);
    ExpectIntEQ(dup->pkey_sz, 0);
    EVP_PKEY_free(dup);
    dup = NULL;
    EVP_PKEY_free(key);
    key = NULL;

    /* Raw keys cache the raw bytes, DER keys cache DER. Keys from RFC 8032
     * and RFC 7748. */
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
    {
        static const unsigned char priv[] = {
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
            0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
            0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
            0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
        };
        static const unsigned char pub[] = {
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
            0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
            0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
        };
        /* PKCS#8 and SPKI headers for Ed25519. */
        static const unsigned char privHdr[] = {
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
        };
        static const unsigned char pubHdr[] = {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
            0x70, 0x03, 0x21, 0x00
        };

        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_ED25519, 1, priv,
            sizeof(priv), privHdr, sizeof(privHdr)), TEST_SUCCESS);
        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_ED25519, 0, pub,
            sizeof(pub), pubHdr, sizeof(pubHdr)), TEST_SUCCESS);

        /* dup goes by the stored format, not the length. */
        ExpectNotNull(key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,
            NULL, pub, sizeof(pub)));
        if (key != NULL) {
            key->isRaw = 0;
        }
        ExpectNull(dup = EVP_PKEY_dup(key));
        EVP_PKEY_free(dup);
        dup = NULL;
        EVP_PKEY_free(key);
        key = NULL;
    }

    /* X509_get_pubkey() caches the raw key from the certificate. */
    {
        X509* x509 = NULL;

        in = server_ed25519_cert;
        ExpectNotNull(x509 = d2i_X509(NULL, &in,
            (long)sizeof_server_ed25519_cert));
        ExpectNotNull(key = X509_get_pubkey(x509));
        ExpectIntEQ(key->isRaw, 1);
        ExpectIntEQ(key->pkey_sz, ED25519_PUB_KEY_SIZE);
        ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, EVP_PKEY_ED25519, 0),
            TEST_SUCCESS);
        EVP_PKEY_free(key);
        key = NULL;
        X509_free(x509);
    }
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
    {
        static const unsigned char priv[] = {
            0x6c, 0x82, 0xa5, 0x62, 0xcb, 0x80, 0x8d, 0x10,
            0xd6, 0x32, 0xbe, 0x89, 0xc8, 0x51, 0x3e, 0xbf,
            0x6c, 0x92, 0x9f, 0x34, 0xdd, 0xfa, 0x8c, 0x9f,
            0x63, 0xc9, 0x96, 0x0e, 0xf6, 0xe3, 0x48, 0xa3,
            0x52, 0x8c, 0x8a, 0x3f, 0xcc, 0x2f, 0x04, 0x4e,
            0x39, 0xa3, 0xfc, 0x5b, 0x94, 0x49, 0x2f, 0x8f,
            0x03, 0x2e, 0x75, 0x49, 0xa2, 0x00, 0x98, 0xf9,
            0x5b
        };
        static const unsigned char pub[] = {
            0x5f, 0xd7, 0x44, 0x9b, 0x59, 0xb4, 0x61, 0xfd,
            0x2c, 0xe7, 0x87, 0xec, 0x61, 0x6a, 0xd4, 0x6a,
            0x1d, 0xa1, 0x34, 0x24, 0x85, 0xa7, 0x0e, 0x1f,
            0x8a, 0x0e, 0xa7, 0x5d, 0x80, 0xe9, 0x67, 0x78,
            0xed, 0xf1, 0x24, 0x76, 0x9b, 0x46, 0xc7, 0x06,
            0x1b, 0xd6, 0x78, 0x3d, 0xf1, 0xe5, 0x0f, 0x6c,
            0xd1, 0xfa, 0x1a, 0xbe, 0xaf, 0xe8, 0x25, 0x61,
            0x80
        };
        /* PKCS#8 and SPKI headers for Ed448. */
        static const unsigned char privHdr[] = {
            0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2b, 0x65, 0x71, 0x04, 0x3b, 0x04, 0x39
        };
        static const unsigned char pubHdr[] = {
            0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
            0x71, 0x03, 0x3a, 0x00
        };

        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_ED448, 1, priv,
            sizeof(priv), privHdr, sizeof(privHdr)), TEST_SUCCESS);
        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_ED448, 0, pub,
            sizeof(pub), pubHdr, sizeof(pubHdr)), TEST_SUCCESS);
    }

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    /* X509_get_pubkey() caches the raw key from the certificate. */
    {
        X509* x509 = NULL;

        ExpectNotNull(x509 = X509_load_certificate_file(
            "./certs/ed448/server-ed448.pem", SSL_FILETYPE_PEM));
        ExpectNotNull(key = X509_get_pubkey(x509));
        ExpectIntEQ(key->isRaw, 1);
        ExpectIntEQ(key->pkey_sz, ED448_PUB_KEY_SIZE);
        ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, EVP_PKEY_ED448, 0),
            TEST_SUCCESS);
        EVP_PKEY_free(key);
        key = NULL;
        X509_free(x509);
    }
#endif
#endif
#ifdef HAVE_CURVE25519
    {
        static const unsigned char priv[] = {
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
        };
        static const unsigned char pub[] = {
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
            0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
            0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
            0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
        };

        /* X25519 has no DER decoder for EVP_PKEY. */
        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_X25519, 1, priv,
            sizeof(priv), NULL, 0), TEST_SUCCESS);
        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_X25519, 0, pub,
            sizeof(pub), NULL, 0), TEST_SUCCESS);
    }
#endif
#ifdef HAVE_CURVE448
    {
        static const unsigned char priv[] = {
            0x9a, 0x8f, 0x49, 0x25, 0xd1, 0x51, 0x9f, 0x57,
            0x75, 0xcf, 0x46, 0xb0, 0x4b, 0x58, 0x00, 0xd4,
            0xee, 0x9e, 0xe8, 0xba, 0xe8, 0xbc, 0x55, 0x65,
            0xd4, 0x98, 0xc2, 0x8d, 0xd9, 0xc9, 0xba, 0xf5,
            0x74, 0xa9, 0x41, 0x97, 0x44, 0x89, 0x73, 0x91,
            0x00, 0x63, 0x82, 0xa6, 0xf1, 0x27, 0xab, 0x1d,
            0x9a, 0xc2, 0xd8, 0xc0, 0xa5, 0x98, 0x72, 0x6b
        };
        static const unsigned char pub[] = {
            0x9b, 0x08, 0xf7, 0xcc, 0x31, 0xb7, 0xe3, 0xe6,
            0x7d, 0x22, 0xd5, 0xae, 0xa1, 0x21, 0x07, 0x4a,
            0x27, 0x3b, 0xd2, 0xb8, 0x3d, 0xe0, 0x9c, 0x63,
            0xfa, 0xa7, 0x3d, 0x2c, 0x22, 0xc5, 0xd9, 0xbb,
            0xc8, 0x36, 0x64, 0x72, 0x41, 0xd9, 0x53, 0xd4,
            0x0c, 0x5b, 0x12, 0xda, 0x88, 0x12, 0x0d, 0x53,
            0x17, 0x7f, 0x80, 0xe5, 0x32, 0xc4, 0x1f, 0xa0
        };

        /* X448 has no DER decoder for EVP_PKEY. */
        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_X448, 1, priv,
            sizeof(priv), NULL, 0), TEST_SUCCESS);
        ExpectIntEQ(test_EVP_PKEY_dup_raw_check(EVP_PKEY_X448, 0, pub,
            sizeof(pub), NULL, 0), TEST_SUCCESS);
    }
#endif
#ifdef TEST_EVP_PKEY_DUP_MLDSA_CERT
    /* X509_get_pubkey() replaces the raw ML-DSA key with an SPKI. */
    {
        X509* x509 = NULL;

        ExpectNotNull(x509 = X509_load_certificate_file(
            "./certs/mldsa/mldsa44-cert.pem", SSL_FILETYPE_PEM));
        ExpectNotNull(key = X509_get_pubkey(x509));
        ExpectIntEQ(key->isRaw, 0);
        ExpectIntEQ(test_EVP_PKEY_dup_data_check(key, EVP_PKEY_DILITHIUM, 0),
            TEST_SUCCESS);
        EVP_PKEY_free(key);
        key = NULL;
        X509_free(x509);
    }
#endif

#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048) && \
    defined(WOLFSSL_KEY_TO_DER)
    /* EVP_PKEY_set1_RSA() re-encodes the RSA key, so the flag has to follow
     * the encoder it picks. */
    in = client_keypub_der_2048;
    ExpectNotNull(key = d2i_PUBKEY(NULL, &in,
        (long)sizeof_client_keypub_der_2048));
    ExpectNotNull(rsa = EVP_PKEY_get1_RSA(key));
    ExpectNotNull(set1 = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_set1_RSA(set1, rsa), WOLFSSL_SUCCESS);
    ExpectIntEQ(set1->isPriv, 0);
    ExpectNotNull(dup = EVP_PKEY_dup(set1));
    ExpectIntEQ(dup->isPriv, 0);
    EVP_PKEY_free(dup);
    dup = NULL;
    EVP_PKEY_free(set1);
    set1 = NULL;
    RSA_free(rsa);
    rsa = NULL;
    EVP_PKEY_free(key);
    key = NULL;

    in = client_key_der_2048;
    ExpectNotNull(key = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)sizeof_client_key_der_2048));
    ExpectNotNull(rsa = EVP_PKEY_get1_RSA(key));
    ExpectNotNull(set1 = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_set1_RSA(set1, rsa), WOLFSSL_SUCCESS);
    ExpectIntEQ(set1->isPriv, 1);
    ExpectNotNull(dup = EVP_PKEY_dup(set1));
    ExpectIntEQ(dup->isPriv, 1);
    EVP_PKEY_free(dup);
    dup = NULL;
    EVP_PKEY_free(set1);
    set1 = NULL;
    RSA_free(rsa);
    rsa = NULL;
    EVP_PKEY_free(key);
    key = NULL;
#endif /* !NO_RSA && USE_CERT_BUFFERS_2048 && WOLFSSL_KEY_TO_DER */

    /* The constructors record whether the key holds private material. */
#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)
    in = client_key_der_2048;
    ExpectNotNull(key = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)sizeof_client_key_der_2048));
    ExpectIntEQ(key->isPriv, 1);
    EVP_PKEY_free(key);
    key = NULL;

    in = client_keypub_der_2048;
    ExpectNotNull(key = d2i_PublicKey(EVP_PKEY_RSA, NULL, &in,
        (long)sizeof_client_keypub_der_2048));
    ExpectIntEQ(key->isPriv, 0);
    EVP_PKEY_free(key);
    key = NULL;
#endif
    ExpectNotNull(key = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL,
        (const unsigned char*)"password", 8));
    ExpectIntEQ(key->isPriv, 1);
    EVP_PKEY_free(key);
    key = NULL;

    /* A new key holds nothing, so it is public by default. */
    ExpectNotNull(key = EVP_PKEY_new());
    ExpectIntEQ(key->isPriv, 0);
    EVP_PKEY_free(key);
    key = NULL;

    /* Bad cases */
    ExpectNull(EVP_PKEY_dup(NULL));
    ExpectNotNull(key = EVP_PKEY_new());
    ExpectNull(EVP_PKEY_dup(key));
    EVP_PKEY_free(key);

    (void)in;
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_set1_get1_DSA(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined (NO_DSA) && !defined(HAVE_SELFTEST) && \
    !defined(WC_FIPS_186_5_PLUS) && defined(WOLFSSL_KEY_GEN)
    DSA       *dsa  = NULL;
    DSA       *setDsa  = NULL;
    EVP_PKEY  *pkey = NULL;
    EVP_PKEY  *set1Pkey = NULL;

    SHA_CTX sha;
    byte    signature[DSA_SIG_SIZE];
    byte    hash[WC_SHA_DIGEST_SIZE];
    word32  bytes;
    int     answer;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* dsaKeyDer = dsa_key_der_1024;
    int dsaKeySz  = sizeof_dsa_key_der_1024;
    byte    tmp[ONEK_BUF];

    XMEMSET(tmp, 0, sizeof(tmp));
    XMEMCPY(tmp, dsaKeyDer , dsaKeySz);
    bytes = dsaKeySz;
#elif defined(USE_CERT_BUFFERS_2048)
    const unsigned char* dsaKeyDer = dsa_key_der_2048;
    int dsaKeySz  = sizeof_dsa_key_der_2048;
    byte    tmp[TWOK_BUF];

    XMEMSET(tmp, 0, sizeof(tmp));
    XMEMCPY(tmp, dsaKeyDer , dsaKeySz);
    bytes = (word32)dsaKeySz;
#else
    byte    tmp[TWOK_BUF];
    const unsigned char* dsaKeyDer = (const unsigned char*)tmp;
    int dsaKeySz;
    XFILE fp = XBADFILE;

    XMEMSET(tmp, 0, sizeof(tmp));
    ExpectTrue((fp = XFOPEN("./certs/dsa2048.der", "rb")) != XBADFILE);
    ExpectIntGT(dsaKeySz = bytes = (word32) XFREAD(tmp, 1, sizeof(tmp), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
#endif /* END USE_CERT_BUFFERS_1024 */

    /* Create hash to later Sign and Verify */
    ExpectIntEQ(SHA1_Init(&sha), WOLFSSL_SUCCESS);
    ExpectIntEQ(SHA1_Update(&sha, tmp, bytes), WOLFSSL_SUCCESS);
    ExpectIntEQ(SHA1_Final(hash,&sha), WOLFSSL_SUCCESS);

    /* Initialize pkey with der format dsa key */
    ExpectNotNull(d2i_PrivateKey(EVP_PKEY_DSA, &pkey, &dsaKeyDer,
        (long)dsaKeySz));

    /* Test wolfSSL_EVP_PKEY_get1_DSA */
    /* Should Fail: NULL argument */
    ExpectNull(dsa = EVP_PKEY_get0_DSA(NULL));
    ExpectNull(dsa = EVP_PKEY_get1_DSA(NULL));
    /* Should Pass: Initialized pkey argument */
    ExpectNotNull(dsa = EVP_PKEY_get0_DSA(pkey));
    ExpectNotNull(dsa = EVP_PKEY_get1_DSA(pkey));

#ifdef USE_CERT_BUFFERS_1024
    ExpectIntEQ(DSA_bits(dsa), 1024);
#else
    ExpectIntEQ(DSA_bits(dsa), 2048);
#endif

    /* Sign */
    ExpectIntEQ(wolfSSL_DSA_do_sign(hash, signature, dsa), WOLFSSL_SUCCESS);
    /* Verify. */
    ExpectIntEQ(wolfSSL_DSA_do_verify(hash, signature, dsa, &answer),
                WOLFSSL_SUCCESS);

    /* Test wolfSSL_EVP_PKEY_set1_DSA */
    /* Should Fail: set1Pkey not initialized */
    ExpectIntNE(EVP_PKEY_set1_DSA(set1Pkey, dsa), WOLFSSL_SUCCESS);

    /* Initialize set1Pkey */
    set1Pkey = EVP_PKEY_new();

    /* Should Fail Verify: setDsa not initialized from set1Pkey */
    ExpectIntNE(wolfSSL_DSA_do_verify(hash,signature,setDsa,&answer),
                WOLFSSL_SUCCESS);

    /* Should Pass: set dsa into set1Pkey */
    ExpectIntEQ(EVP_PKEY_set1_DSA(set1Pkey, dsa), WOLFSSL_SUCCESS);

    DSA_free(dsa);
    DSA_free(setDsa);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(set1Pkey);
#endif /* OPENSSL_ALL && !NO_DSA && !HAVE_SELFTEST && !WC_FIPS_186_5_PLUS */
       /* && WOLFSSL_KEY_GEN */
    return EXPECT_RESULT();
} /* END test_EVP_PKEY_set1_get1_DSA */

int test_wolfSSL_EVP_PKEY_assign_get1_DSA(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_DSA) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WC_FIPS_186_5_PLUS) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_FILESYSTEM)
    DSA* dsa = NULL;
    DSA* dsa2 = NULL;
    EVP_PKEY* pkey = NULL;
    DSA_SIG* sig = NULL;
    const BIGNUM* priv = NULL;
    unsigned char digest[WC_SHA_DIGEST_SIZE];
    byte der[TWOK_BUF];
    int derSz = 0;
    XFILE fp = XBADFILE;

    XMEMSET(digest, 0x5a, sizeof(digest));
    ExpectTrue((fp = XFOPEN("./certs/dsa2048.der", "rb")) != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);

    /* Free the pkey before the key returned by get1. */
    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_LoadDer(dsa, der, derSz), 1);
    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_DSA(pkey, dsa), 1);
    if (EXPECT_FAIL()) {
        DSA_free(dsa);
    }
    dsa = NULL;
    /* get1 returns the key of the pkey with a reference for the caller. */
    ExpectNotNull(dsa2 = EVP_PKEY_get1_DSA(pkey));
    ExpectPtrEq(dsa2, EVP_PKEY_get0_DSA(pkey));
    EVP_PKEY_free(pkey);
    pkey = NULL;
    DSA_get0_key(dsa2, NULL, &priv);
    ExpectNotNull(priv);
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest), dsa2));
    ExpectIntEQ(DSA_do_verify(digest, (int)sizeof(digest), sig, dsa2), 1);
    DSA_SIG_free(sig);
    sig = NULL;
    DSA_free(dsa2);
    dsa2 = NULL;

    /* Free the key returned by get1 before the pkey. */
    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_LoadDer(dsa, der, derSz), 1);
    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_DSA(pkey, dsa), 1);
    if (EXPECT_FAIL()) {
        DSA_free(dsa);
    }
    dsa = NULL;
    ExpectNotNull(dsa2 = EVP_PKEY_get1_DSA(pkey));
    ExpectPtrEq(dsa2, EVP_PKEY_get0_DSA(pkey));
    DSA_free(dsa2);
    dsa2 = NULL;
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest),
        EVP_PKEY_get0_DSA(pkey)));
    ExpectIntEQ(DSA_do_verify(digest, (int)sizeof(digest), sig,
        EVP_PKEY_get0_DSA(pkey)), 1);
    DSA_SIG_free(sig);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_set1_get1_DSA_ref(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_DSA) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WC_FIPS_186_5_PLUS) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_FILESYSTEM)
    DSA* dsa = NULL;
    DSA* dsa2 = NULL;
    DSA* get1 = NULL;
    EVP_PKEY* pkey = NULL;
    DSA_SIG* sig = NULL;
    const unsigned char* p = NULL;
    unsigned char digest[WC_SHA_DIGEST_SIZE];
    byte der[TWOK_BUF];
    int derSz = 0;
    XFILE fp = XBADFILE;

    XMEMSET(digest, 0x5a, sizeof(digest));
    ExpectTrue((fp = XFOPEN("./certs/dsa2048.der", "rb")) != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_LoadDer(dsa, der, derSz), 1);
    ExpectNotNull(dsa2 = DSA_new());
    ExpectIntEQ(DSA_LoadDer(dsa2, der, derSz), 1);
    ExpectNotNull(pkey = EVP_PKEY_new());

    /* set1 takes a reference, so the key outlives the caller's one. */
    ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, dsa), 1);
    ExpectPtrEq(EVP_PKEY_get0_DSA(pkey), dsa);
    DSA_free(dsa);
    dsa = NULL;
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest),
        EVP_PKEY_get0_DSA(pkey)));
    ExpectIntEQ(DSA_do_verify(digest, (int)sizeof(digest), sig,
        EVP_PKEY_get0_DSA(pkey)), 1);
    DSA_SIG_free(sig);
    sig = NULL;

    /* get1 after set1 returns the same key. */
    ExpectNotNull(get1 = EVP_PKEY_get1_DSA(pkey));
    ExpectPtrEq(get1, EVP_PKEY_get0_DSA(pkey));
    DSA_free(get1);
    get1 = NULL;

    /* set1 with the key the pkey already holds must not free it. */
    ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, EVP_PKEY_get0_DSA(pkey)), 1);
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest),
        EVP_PKEY_get0_DSA(pkey)));
    DSA_SIG_free(sig);
    sig = NULL;

    /* Replacing the key drops only the reference the pkey held. */
    ExpectNotNull(get1 = EVP_PKEY_get1_DSA(pkey));
    ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, dsa2), 1);
    ExpectPtrEq(EVP_PKEY_get0_DSA(pkey), dsa2);
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest), get1));
    ExpectIntEQ(DSA_do_verify(digest, (int)sizeof(digest), sig, get1), 1);
    DSA_SIG_free(sig);
    sig = NULL;
    DSA_free(get1);
    get1 = NULL;
    DSA_free(dsa2);
    dsa2 = NULL;
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest),
        EVP_PKEY_get0_DSA(pkey)));
    DSA_SIG_free(sig);
    sig = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

    /* get1 on a pkey with only the DER decodes the key once and keeps it.
     * Decoding always sets the DSA object, so drop it here. */
    p = der;
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_DSA, NULL, &p,
        (long)derSz));
    if (pkey != NULL) {
        DSA_free(pkey->dsa);
        pkey->dsa = NULL;
        pkey->ownDsa = 0;
    }
    ExpectNotNull(get1 = EVP_PKEY_get1_DSA(pkey));
    ExpectPtrEq(get1, EVP_PKEY_get0_DSA(pkey));
    ExpectNotNull(dsa = EVP_PKEY_get1_DSA(pkey));
    ExpectPtrEq(dsa, get1);
    DSA_free(dsa);
    dsa = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;
    ExpectNotNull(sig = DSA_do_sign(digest, (int)sizeof(digest), get1));
    ExpectIntEQ(DSA_do_verify(digest, (int)sizeof(digest), sig, get1), 1);
    DSA_SIG_free(sig);
    DSA_free(get1);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_set1_get1_EC_KEY(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(OPENSSL_ALL)
    WOLFSSL_EC_KEY* ecKey  = NULL;
    WOLFSSL_EC_KEY* ecGet1  = NULL;
    EVP_PKEY* pkey = NULL;

    ExpectNotNull(ecKey = wolfSSL_EC_KEY_new());
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());

    /* Test wolfSSL_EVP_PKEY_set1_EC_KEY */
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(NULL, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Should fail since ecKey is empty */
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ecKey), 1);
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, ecKey), WOLFSSL_SUCCESS);

    /* Test wolfSSL_EVP_PKEY_get1_EC_KEY */
    ExpectNull(wolfSSL_EVP_PKEY_get1_EC_KEY(NULL));
    ExpectNotNull(ecGet1 = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey));

    wolfSSL_EC_KEY_free(ecKey);
    wolfSSL_EC_KEY_free(ecGet1);
    EVP_PKEY_free(pkey);
#endif /* HAVE_ECC && OPENSSL_ALL */
    return EXPECT_RESULT();
} /* END test_EVP_PKEY_set1_get1_EC_KEY */

int test_wolfSSL_EVP_PKEY_get0_EC_KEY(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(OPENSSL_ALL)
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNull(EVP_PKEY_get0_EC_KEY(NULL));

    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectNull(EVP_PKEY_get0_EC_KEY(pkey));
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_set1_get1_DH(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM)
    DH       *dh    = NULL;
    DH       *setDh = NULL;
    EVP_PKEY *pkey  = NULL;

    XFILE f = XBADFILE;
    unsigned char buf[4096];
    const unsigned char* pt = buf;
    const char* dh2048 = "./certs/dh2048.der";
    long len = 0;
    int code = -1;

    XMEMSET(buf, 0, sizeof(buf));

    ExpectTrue((f = XFOPEN(dh2048, "rb")) != XBADFILE);
    ExpectTrue((len = (long)XFREAD(buf, 1, sizeof(buf), f)) > 0);
    if (f != XBADFILE)
        XFCLOSE(f);

    /* Load dh2048.der into DH with internal format */
    ExpectNotNull(setDh = wolfSSL_d2i_DHparams(NULL, &pt, len));

    ExpectIntEQ(wolfSSL_DH_check(setDh, &code), WOLFSSL_SUCCESS);
    ExpectIntEQ(code, 0);
    code = -1;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());

    /* Set DH into PKEY */
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_DH(pkey, setDh), WOLFSSL_SUCCESS);

    /* Get DH from PKEY */
    ExpectNotNull(dh = wolfSSL_EVP_PKEY_get1_DH(pkey));

    ExpectIntEQ(wolfSSL_DH_check(dh, &code), WOLFSSL_SUCCESS);
    ExpectIntEQ(code, 0);

    EVP_PKEY_free(pkey);
    DH_free(setDh);
    setDh = NULL;
    DH_free(dh);
    dh = NULL;
#endif /* !NO_DH && WOLFSSL_DH_EXTRA && !NO_FILESYSTEM */
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* OPENSSL_ALL || WOLFSSL_QT || WOLFSSL_OPENSSH */
    return EXPECT_RESULT();
} /* END test_EVP_PKEY_set1_get1_DH */

int test_wolfSSL_EVP_PKEY_assign(void)
{
    EXPECT_DECLS;
#if (!defined(NO_RSA) || !defined(NO_DSA) || defined(HAVE_ECC)) && \
    defined(OPENSSL_ALL)
    int type;
    WOLFSSL_EVP_PKEY* pkey = NULL;
#ifndef NO_RSA
    WOLFSSL_RSA* rsa = NULL;
#endif
#ifndef NO_DSA
    WOLFSSL_DSA* dsa = NULL;
#endif
#ifdef HAVE_ECC
    WOLFSSL_EC_KEY* ecKey = NULL;
#endif

#ifndef NO_RSA
    type = EVP_PKEY_RSA;
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(rsa = wolfSSL_RSA_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(NULL, type, rsa),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, -1, rsa),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, rsa),  WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_RSA_free(rsa);
    }
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif /* NO_RSA */

#ifndef NO_DSA
    type = EVP_PKEY_DSA;
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(dsa = wolfSSL_DSA_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(NULL, type, dsa),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, -1, dsa),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, dsa),  WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_DSA_free(dsa);
    }
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif /* NO_DSA */

#ifdef HAVE_ECC
    type = EVP_PKEY_EC;
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(ecKey = wolfSSL_EC_KEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(NULL, type, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, -1, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ecKey), 1);
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, type, ecKey), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_EC_KEY_free(ecKey);
    }
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif /* HAVE_ECC */
#endif /* (!NO_RSA || !NO_DSA || HAVE_ECC) && OPENSSL_ALL */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_assign_DH(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(OPENSSL_ALL) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2)))
    XFILE                   f = XBADFILE;
    unsigned char           buf[4096];
    const unsigned char*    pt = buf;
    const char*             params1 = "./certs/dh2048.der";
    long                    len = 0;
    WOLFSSL_DH*             dh = NULL;
    WOLFSSL_EVP_PKEY*       pkey = NULL;
    XMEMSET(buf, 0, sizeof(buf));

    /* Load DH parameters DER. */
    ExpectTrue((f = XFOPEN(params1, "rb")) != XBADFILE);
    ExpectTrue((len = (long)XFREAD(buf, 1, sizeof(buf), f)) > 0);
    if (f != XBADFILE)
        XFCLOSE(f);

    ExpectNotNull(dh = wolfSSL_d2i_DHparams(NULL, &pt, len));
    ExpectIntEQ(DH_generate_key(dh), WOLFSSL_SUCCESS);

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());

    /* Bad cases */
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign_DH(NULL, dh),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign_DH(pkey, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign_DH(NULL, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Good case */
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign_DH(pkey, dh), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_DH_free(dh);
    }

    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_EVP_PKEY_rsa(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    WOLFSSL_RSA* rsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNotNull(rsa = wolfSSL_RSA_new());
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_RSA(NULL, rsa),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_assign_RSA(pkey, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_assign_RSA(pkey, rsa), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_RSA_free(rsa);
    }
    ExpectPtrEq(EVP_PKEY_get0_RSA(pkey), rsa);
    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_EVP_PKEY_ec(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    WOLFSSL_EC_KEY* ecKey = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNotNull(ecKey = wolfSSL_EC_KEY_new());
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_EC_KEY(NULL, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_assign_EC_KEY(pkey, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Should fail since ecKey is empty */
    ExpectIntEQ(EVP_PKEY_assign_EC_KEY(pkey, ecKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ecKey), 1);
    ExpectIntEQ(EVP_PKEY_assign_EC_KEY(pkey, ecKey), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_EC_KEY_free(ecKey);
    }
    wolfSSL_EVP_PKEY_free(pkey);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_missing_parameters(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_WOLFSSL_STUB)
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());

    ExpectIntEQ(wolfSSL_EVP_PKEY_missing_parameters(pkey), 0);
    ExpectIntEQ(wolfSSL_EVP_PKEY_missing_parameters(NULL), 0);

    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_copy_parameters(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_DH) && defined(WOLFSSL_KEY_GEN) && \
    !defined(WOLFSSL_NO_DH_GEN_PARAMS) && \
    !defined(HAVE_SELFTEST) && defined(WOLFSSL_DH_EXTRA) && \
     (defined(OPENSSL_ALL) || defined(WOLFSSL_QT)) && !defined(NO_FILESYSTEM)
    WOLFSSL_EVP_PKEY* params = NULL;
    WOLFSSL_EVP_PKEY* copy = NULL;
    DH* dh = NULL;
    BIGNUM* p1;
    BIGNUM* g1;
    BIGNUM* q1;
    BIGNUM* p2;
    BIGNUM* g2;
    BIGNUM* q2;

    /* create DH with DH_get_2048_256 params */
    ExpectNotNull(params = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(dh = DH_get_2048_256());
    ExpectIntEQ(EVP_PKEY_set1_DH(params, dh), WOLFSSL_SUCCESS);
    DH_get0_pqg(dh, (const BIGNUM**)&p1,
                    (const BIGNUM**)&q1,
                    (const BIGNUM**)&g1);
    DH_free(dh);
    dh = NULL;

    /* create DH with random generated DH params */
    ExpectNotNull(copy = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(dh = DH_generate_parameters(2048, 2, NULL, NULL));
    ExpectIntEQ(EVP_PKEY_set1_DH(copy, dh), WOLFSSL_SUCCESS);
    DH_free(dh);
    dh = NULL;

    ExpectIntEQ(EVP_PKEY_copy_parameters(copy, params), WOLFSSL_SUCCESS);
    ExpectNotNull(dh = EVP_PKEY_get1_DH(copy));
    ExpectNotNull(dh->p);
    ExpectNotNull(dh->g);
    ExpectNotNull(dh->q);
    DH_get0_pqg(dh, (const BIGNUM**)&p2,
                    (const BIGNUM**)&q2,
                    (const BIGNUM**)&g2);

    ExpectIntEQ(BN_cmp(p1, p2), 0);
    ExpectIntEQ(BN_cmp(q1, q2), 0);
    ExpectIntEQ(BN_cmp(g1, g2), 0);

    DH_free(dh);
    dh = NULL;
    EVP_PKEY_free(copy);
    EVP_PKEY_free(params);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_paramgen(void)
{
    EXPECT_DECLS;
    /* ECC check taken from ecc.c. It is the condition that defines ECC256 */
#if defined(OPENSSL_ALL) && !defined(NO_ECC_SECP) && \
    ((!defined(NO_ECC256)  || defined(HAVE_ALL_CURVES)) && \
            ECC_MIN_KEY_SZ <= 256)
    EVP_PKEY_CTX* ctx = NULL;
    EVP_PKEY*     pkey = NULL;

    /* Test error conditions. */
    ExpectIntEQ(EVP_PKEY_paramgen(NULL, &pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectNotNull(ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL));
    ExpectIntEQ(EVP_PKEY_paramgen(ctx, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

#ifndef NO_RSA
    EVP_PKEY_CTX_free(ctx);
    /* Parameter generation for RSA not supported yet. */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL));
    ExpectIntEQ(EVP_PKEY_paramgen(ctx, &pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif

#ifdef HAVE_ECC
    EVP_PKEY_CTX_free(ctx);
    ExpectNotNull(ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL));
    ExpectIntEQ(EVP_PKEY_paramgen_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
        NID_X9_62_prime256v1), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_paramgen(ctx, &pkey), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_ec_param_enc(ctx, OPENSSL_EC_NAMED_CURVE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(ctx, &pkey), WOLFSSL_SUCCESS);
#endif

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_param_check(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM)

    DH       *dh    = NULL;
    DH       *setDh = NULL;
    EVP_PKEY *pkey  = NULL;
    EVP_PKEY_CTX*   ctx = NULL;

    FILE* f = NULL;
    unsigned char buf[512];
    const unsigned char* pt = buf;
    const char* dh2048 = "./certs/dh2048.der";
    long len = 0;
    int code = -1;

    XMEMSET(buf, 0, sizeof(buf));

    ExpectTrue((f = XFOPEN(dh2048, "rb")) != XBADFILE);
    ExpectTrue((len = (long)XFREAD(buf, 1, sizeof(buf), f)) > 0);
    if (f != XBADFILE)
        XFCLOSE(f);

    /* Load dh2048.der into DH with internal format */
    ExpectNotNull(setDh = d2i_DHparams(NULL, &pt, len));
    ExpectIntEQ(DH_check(setDh, &code), WOLFSSL_SUCCESS);
    ExpectIntEQ(code, 0);
    code = -1;

    pkey = wolfSSL_EVP_PKEY_new();
    /* Set DH into PKEY */
    ExpectIntEQ(EVP_PKEY_set1_DH(pkey, setDh), WOLFSSL_SUCCESS);
    /* create ctx from pkey */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_param_check(ctx), 1/* valid */);

    /* TODO: more invalid cases */
    ExpectIntEQ(EVP_PKEY_param_check(NULL), 0);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    DH_free(setDh);
    setDh = NULL;
    DH_free(dh);
    dh = NULL;
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_keygen_init(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_EVP_PKEY*   pkey = NULL;
    EVP_PKEY_CTX        *ctx = NULL;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));

    ExpectIntEQ(wolfSSL_EVP_PKEY_keygen_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_PKEY_keygen_init(NULL), WOLFSSL_SUCCESS);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_keygen(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX*     ctx = NULL;
#if !defined(NO_DH) && (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    WOLFSSL_EVP_PKEY* params = NULL;
    DH* dh = NULL;
    const BIGNUM* pubkey = NULL;
    const BIGNUM* privkey = NULL;
    ASN1_INTEGER* asn1int = NULL;
    unsigned int length = 0;
    byte* derBuffer = NULL;
#endif

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));

    /* Bad cases */
    ExpectIntEQ(wolfSSL_EVP_PKEY_keygen(NULL, &pkey), 0);
    ExpectIntEQ(wolfSSL_EVP_PKEY_keygen(ctx, NULL), 0);
    ExpectIntEQ(wolfSSL_EVP_PKEY_keygen(NULL, NULL), 0);

    /* Good case */
    ExpectIntEQ(wolfSSL_EVP_PKEY_keygen(ctx, &pkey), 0);

    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

#if !defined(NO_DH) && (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    /* Test DH keygen */
    {
        ExpectNotNull(params = wolfSSL_EVP_PKEY_new());
        ExpectNotNull(dh = DH_get_2048_256());
        ExpectIntEQ(EVP_PKEY_set1_DH(params, dh), WOLFSSL_SUCCESS);
        ExpectNotNull(ctx = EVP_PKEY_CTX_new(params, NULL));
        ExpectIntEQ(EVP_PKEY_keygen_init(ctx), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_keygen(ctx, &pkey), WOLFSSL_SUCCESS);

        DH_free(dh);
        dh = NULL;
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(params);

        /* try exporting generated key to DER, to verify */
        ExpectNotNull(dh = EVP_PKEY_get1_DH(pkey));
        DH_get0_key(dh, &pubkey, &privkey);
        ExpectNotNull(pubkey);
        ExpectNotNull(privkey);
        ExpectNotNull(asn1int = BN_to_ASN1_INTEGER(pubkey, NULL));
        ExpectIntGT((length = i2d_ASN1_INTEGER(asn1int, &derBuffer)), 0);

        ASN1_INTEGER_free(asn1int);
        DH_free(dh);
        dh = NULL;
        XFREE(derBuffer, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        EVP_PKEY_free(pkey);
    }
#endif
#endif
    return EXPECT_RESULT();
}

/*
 * wolfSSL_EVP_PKEY_keygen() has to replace whatever the caller supplied
 * EVP_PKEY already holds.
 *
 * The RSA branch used to pass &pkey->pkey.ptr straight to
 * wolfSSL_i2d_RSAPrivateKey(). A non-NULL pointer there means "caller supplied
 * buffer" to i2d, so the freshly generated key DER was written into the DER
 * already on the pkey without a size check, and the pointer was left pointing
 * past the encoding.
 */
int test_wolfSSL_EVP_PKEY_keygen_reuse(void)
{
    EXPECT_DECLS;
/* wolfSSL_i2d_PrivateKey() needs OPENSSL_EXTRA plus !NO_ASN, and nothing here
 * is OPENSSL_ALL only. */
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(HAVE_SELFTEST) && \
    !defined(NO_ASN)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY* decoded = NULL;
    EVP_PKEY_CTX*     ctx = NULL;
    const unsigned char* in;
    unsigned char*    der = NULL;
    int               derSz = 0;
/* load_file() is compiled only when certificates are available. */
#if defined(HAVE_PKCS8) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    byte*             p8 = NULL;
    size_t            p8Sz = 0;
#endif

    /* Populate the pkey with a public key DER much smaller than the private
     * key DER that keygen will produce. */
    in = client_keypub_der_2048;
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &in,
        (long)sizeof_client_keypub_der_2048));

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_keygen_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(ctx, &pkey), WOLFSSL_SUCCESS);

    /* The DER on the pkey has to be the generated private key, held in a
     * buffer that starts where pkey.ptr points. */
    ExpectIntGT(derSz = wolfSSL_i2d_PrivateKey(pkey, &der), 0);
    in = der;
    ExpectNotNull(decoded = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)derSz));
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ExpectIntEQ(EVP_PKEY_cmp(pkey, decoded), 1);
#else
    ExpectIntEQ(EVP_PKEY_cmp(pkey, decoded), 0);
#endif

    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    der = NULL;
    EVP_PKEY_free(decoded);
    decoded = NULL;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

#if defined(HAVE_PKCS8) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    /* Same again, seeded from a PKCS#8 wrapped key. That gives the pkey a
     * non-zero pkcs8HeaderSz, which does not describe the bare PKCS#1
     * encoding keygen installs, so it has to be cleared. */
    ExpectIntEQ(load_file("./certs/server-keyPkcs8.der", &p8, &p8Sz), 0);
    in = p8;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)p8Sz));

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_keygen_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(ctx, &pkey), WOLFSSL_SUCCESS);

    ExpectIntGT(derSz = wolfSSL_i2d_PrivateKey(pkey, &der), 0);
    in = der;
    ExpectNotNull(decoded = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)derSz));
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ExpectIntEQ(EVP_PKEY_cmp(pkey, decoded), 1);
#else
    ExpectIntEQ(EVP_PKEY_cmp(pkey, decoded), 0);
#endif

    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(p8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    EVP_PKEY_free(decoded);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
#endif /* HAVE_PKCS8 && !NO_FILESYSTEM && !NO_CERTS */
#endif
    return EXPECT_RESULT();
}

/*
 * Replacing a PKCS#8 wrapped key on an EVP_PKEY with an EC key that carries no
 * wrapper has to drop pkcs8HeaderSz along with the encoding it described.
 *
 * ECC_populate_EVP_PKEY() writes a bare SEC1 ECPrivateKey when the EC key has
 * no header size of its own. Everything that exports the key, from
 * wolfSSL_EVP_PKEY_get_der() to the PKCS#8 encryption in
 * wolfSSL_PEM_write_bio_PKCS8PrivateKey(), skips pkcs8HeaderSz bytes of the
 * stored buffer, so a size left from the previous key makes them start inside
 * the new encoding and hand out a truncated one.
 */
int test_wolfSSL_EVP_PKEY_set1_EC_KEY_no_pkcs8(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_ASN)
    WOLFSSL_EVP_PKEY* wrapped = NULL;
    WOLFSSL_EVP_PKEY* fresh = NULL;
    WOLFSSL_EC_KEY*   ec = NULL;
    const unsigned char* in;
    unsigned char*    wrappedDer = NULL;
    unsigned char*    freshDer = NULL;
    int               wrappedSz = 0;
    int               freshSz = 0;
    byte*             buf = NULL;
    size_t            bufSz = 0;

    /* Seed a pkey from a PKCS#8 wrapped key so that pkcs8HeaderSz starts out
     * non-zero. */
    ExpectIntEQ(load_file("./certs/ecc-keyPkcs8.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(wrapped = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &in,
        (long)bufSz));

    /* A generated key carries no PKCS#8 header, so setting it takes the
     * traditional branch of ECC_populate_EVP_PKEY(). */
    ExpectNotNull(ec = wolfSSL_EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ec), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(wrapped, ec), WOLFSSL_SUCCESS);

    /* The same key on a pkey that never held a wrapped one is the reference:
     * both have to export the identical encoding. */
    ExpectNotNull(fresh = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(fresh, ec), WOLFSSL_SUCCESS);

    ExpectIntGT(freshSz = wolfSSL_i2d_PrivateKey(fresh, &freshDer), 0);
    ExpectIntGT(wrappedSz = wolfSSL_i2d_PrivateKey(wrapped, &wrappedDer), 0);
    ExpectIntEQ(wrappedSz, freshSz);
    ExpectNotNull(wrappedDer);
    ExpectNotNull(freshDer);
    ExpectBufEQ(wrappedDer, freshDer, (size_t)freshSz);

    XFREE(wrappedDer, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(freshDer, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_EC_KEY_free(ec);
    wolfSSL_EVP_PKEY_free(fresh);
    wolfSSL_EVP_PKEY_free(wrapped);
#endif
    return EXPECT_RESULT();
}

/*
 * Replacing the key on an EVP_PKEY with one whose DER is SHORTER has to shrink
 * the stored encoding without writing past the new buffer.
 *
 * Under WOLFSSL_NO_REALLOC, PopulateRSAEvpPkeyDer() and ECC_populate_EVP_PKEY()
 * emulate XREALLOC by allocating a buffer sized for the new encoding and
 * copying pkey_sz bytes, the size of the OLD one, into it. The CI job
 * opensslextra-norealloc-asan builds exactly that configuration under ASan, so
 * this test is where such an over-copy gets caught.
 */
int test_wolfSSL_EVP_PKEY_set1_shrinking_der(void)
{
    EXPECT_DECLS;
/* settings.h defines WOLFSSL_KEY_TO_DER only when RSA is enabled, so gating the
 * whole test on it would compile the ECC half out of an RSA-less build, and
 * that half is the only coverage for the ECC_populate_EVP_PKEY() over-copy.
 * Gate on the union and keep the per-algorithm guards inside. */
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_ASN) && \
    ((!defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)) || defined(HAVE_ECC))
    const unsigned char* in;
    byte*             buf = NULL;
    size_t            bufSz = 0;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
    WOLFSSL_EVP_PKEY* rsaPkey = NULL;
    WOLFSSL_RSA*      rsaPub = NULL;
    int               rsaPrivSz = 0;
#endif
#ifdef HAVE_ECC
    WOLFSSL_EVP_PKEY* ecPkey = NULL;
    WOLFSSL_EC_KEY*   ecPriv = NULL;
    WOLFSSL_EC_KEY*   ecPub = NULL;
    int               ecPrivSz = 0;
#endif

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
    /* Private key DER first, then a public-only key whose DER is about a
     * quarter of the size. */
    ExpectIntEQ(load_file("./certs/client-key.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(rsaPkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)bufSz));
    ExpectIntGT(rsaPrivSz = wolfSSL_i2d_PrivateKey(rsaPkey, NULL), 0);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    buf = NULL;

    ExpectIntEQ(load_file("./certs/client-keyPub.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(rsaPub = wolfSSL_d2i_RSAPublicKey(NULL, &in, (long)bufSz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(rsaPkey, rsaPub), WOLFSSL_SUCCESS);
    /* Confirm the stored encoding really did shrink, so the test keeps
     * exercising the direction that overruns. */
    ExpectIntLT(wolfSSL_i2d_PrivateKey(rsaPkey, NULL), rsaPrivSz);

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    buf = NULL;
    wolfSSL_RSA_free(rsaPub);
    wolfSSL_EVP_PKEY_free(rsaPkey);
#endif

#ifdef HAVE_ECC
    /* Same shape for ECC: the private key encoding is longer than the public
     * one for the same curve. The seed is PKCS#8 wrapped rather than a bare
     * SEC1 key, so pkcs8HeaderSz starts non-zero and the exact size assertion
     * below catches a header size carried over onto the public encoding. */
    ExpectIntEQ(load_file("./certs/ecc-keyPkcs8.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(ecPkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &in,
        (long)bufSz));
    ExpectIntGT(ecPrivSz = wolfSSL_i2d_PrivateKey(ecPkey, NULL), 0);
    ExpectNotNull(ecPriv = wolfSSL_EVP_PKEY_get1_EC_KEY(ecPkey));

    /* A key holding only the public point takes ECC_populate_EVP_PKEY's
     * public branch. */
    ExpectNotNull(ecPub = wolfSSL_EC_KEY_new_by_curve_name(
        NID_X9_62_prime256v1));
    ExpectIntEQ(wolfSSL_EC_KEY_set_public_key(ecPub,
        wolfSSL_EC_KEY_get0_public_key(ecPriv)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(ecPkey, ecPub), WOLFSSL_SUCCESS);
    ExpectIntLT(wolfSSL_i2d_PrivateKey(ecPkey, NULL), ecPrivSz);
    /* Exact rather than "smaller", so that an export starting at a stale
     * pkcs8HeaderSz shows up as a size mismatch instead of passing. */
    ExpectIntEQ(wolfSSL_i2d_PrivateKey(ecPkey, NULL),
        wc_EccPublicKeyDerSize((ecc_key*)ecPub->internal, 1));

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    buf = NULL;
    wolfSSL_EC_KEY_free(ecPub);
    wolfSSL_EC_KEY_free(ecPriv);
    wolfSSL_EVP_PKEY_free(ecPkey);
#endif
#endif /* OPENSSL_EXTRA && WOLFSSL_KEY_TO_DER && !NO_FILESYSTEM */
    return EXPECT_RESULT();
}

/* Guards shared by the two tests below. The oversized parameters SEQUENCE the
 * first one builds is only part of the PKCS#8 ASN.1 template when WC_RSA_PSS
 * is defined, and that is what makes a header size this large reachable. */
#if defined(OPENSSL_EXTRA) && defined(HAVE_PKCS8) && \
    defined(WOLFSSL_ASN_TEMPLATE) && defined(WC_RSA_PSS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_ASN) && \
    !defined(NO_PWDBASED) && \
    (defined(HAVE_ECC) || (!defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)))
#define TEST_EVP_PKEY_OVERSIZED_PKCS8

/* Number of bytes of tag and length that der_put_hdr() writes for len. */
static word32 der_hdr_sz(word32 len)
{
    return (len < 0x80) ? 2 : ((len <= 0xFF) ? 3 : 4);
}

/* Write a DER tag and definite length. Returns the number of bytes written. */
static word32 der_put_hdr(byte* out, byte tag, word32 len)
{
    word32 i = 0;

    out[i++] = tag;
    if (len < 0x80) {
        out[i++] = (byte)len;
    }
    else if (len <= 0xFF) {
        out[i++] = 0x81;
        out[i++] = (byte)len;
    }
    else {
        out[i++] = 0x82;
        out[i++] = (byte)(len >> 8);
        out[i++] = (byte)len;
    }
    return i;
}

/* Wrap a traditional private key in a PKCS#8 PrivateKeyInfo whose
 * AlgorithmIdentifier ends in a padSz byte parameters SEQUENCE.
 *
 * alg/algSz is the encoded content of the AlgorithmIdentifier that precedes
 * the parameters: the algorithm OID, the curve OID for ECC, the NULL for RSA.
 * ToTraditionalInline_ex() skips the parameters without looking inside, so
 * padSz is what the decoder records as pkcs8HeaderSz. The buffer is allocated
 * with XMALLOC and its length returned through outSz.
 */
static byte* der_wrap_pkcs8_padded(const byte* alg, word32 algSz,
    const byte* inner, word32 innerSz, word32 padSz, word32* outSz)
{
    byte*  out;
    word32 paramSz  = der_hdr_sz(padSz) + padSz;
    word32 algSeqSz = der_hdr_sz(algSz + paramSz) + algSz + paramSz;
    word32 keySz    = der_hdr_sz(innerSz) + innerSz;
    /* 3 bytes for the version INTEGER. */
    word32 bodySz   = 3 + algSeqSz + keySz;
    word32 i        = 0;

    out = (byte*)XMALLOC(der_hdr_sz(bodySz) + bodySz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (out == NULL) {
        return NULL;
    }

    i += der_put_hdr(out + i, 0x30, bodySz);            /* PrivateKeyInfo */
    out[i++] = 0x02; out[i++] = 0x01; out[i++] = 0x00;  /* version v1 */
    i += der_put_hdr(out + i, 0x30, algSz + paramSz);   /* algorithm */
    XMEMCPY(out + i, alg, algSz);
    i += algSz;
    i += der_put_hdr(out + i, 0x30, padSz);             /* parameters */
    XMEMSET(out + i, 0, padSz);
    i += padSz;
    i += der_put_hdr(out + i, 0x04, innerSz);           /* privateKey */
    XMEMCPY(out + i, inner, innerSz);
    i += innerSz;

    *outSz = i;
    return out;
}

/* Decode der into an EVP_PKEY and hand the key object it yields to a second,
 * empty EVP_PKEY. That second one, returned through fresh, is the object under
 * test: taking the key over runs the producer that re-encodes it,
 * ECC_populate_EVP_PKEY() or PopulateRSAEvpPkeyDer().
 *
 * srcHdrSz gets the header size the decoder recorded for der, so the caller
 * can confirm a crafted wrapper really did inflate it. */
static int evp_pkey_take_over_key(int keyType, const byte* der, long derSz,
    WOLFSSL_EVP_PKEY** fresh, word16* srcHdrSz)
{
    EXPECT_DECLS;
    const unsigned char* in = der;
    WOLFSSL_EVP_PKEY* src = NULL;

    *fresh = NULL;
    *srcHdrSz = 0;
    ExpectNotNull(src = wolfSSL_d2i_PrivateKey(keyType, NULL, &in, derSz));
    if (src != NULL) {
        *srcHdrSz = src->pkcs8HeaderSz;
    }
    ExpectNotNull(*fresh = wolfSSL_EVP_PKEY_new());
#ifdef HAVE_ECC
    if (keyType == EVP_PKEY_EC) {
        WOLFSSL_EC_KEY* ec = NULL;

        ExpectNotNull(ec = wolfSSL_EVP_PKEY_get1_EC_KEY(src));
        ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(*fresh, ec),
            WOLFSSL_SUCCESS);
        wolfSSL_EC_KEY_free(ec);
    }
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
    if (keyType == EVP_PKEY_RSA) {
        WOLFSSL_RSA* rsa = NULL;

        ExpectNotNull(rsa = wolfSSL_EVP_PKEY_get1_RSA(src));
        ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(*fresh, rsa), WOLFSSL_SUCCESS);
        wolfSSL_RSA_free(rsa);
    }
#endif
    wolfSSL_EVP_PKEY_free(src);
    return EXPECT_RESULT();
}

/* bad came from the crafted wrapper, ref from the well-formed one. Both hold
 * the same key, so the producer has to have left them identical. */
static int evp_pkey_match_reencoded(WOLFSSL_EVP_PKEY* bad,
    WOLFSSL_EVP_PKEY* ref)
{
    EXPECT_DECLS;
    unsigned char* badDer = NULL;
    unsigned char* refDer = NULL;
    int badSz = 0;
    int refSz = 0;

    /* The invariant the producers have to restore: the header size lies
     * inside the encoding it describes. Asserted before anything exports the
     * key, so a regression fails here instead of reading off the end of the
     * buffer. */
    ExpectIntGT(bad->pkey_sz, 0);
    ExpectIntLT((int)bad->pkcs8HeaderSz, bad->pkey_sz);
    /* Not just inside it: the crafted wrapper must leave exactly what the
     * well-formed one does. */
    ExpectIntEQ(bad->pkey_sz, ref->pkey_sz);
    ExpectIntEQ((int)bad->pkcs8HeaderSz, (int)ref->pkcs8HeaderSz);

    ExpectIntGT(refSz = wolfSSL_i2d_PrivateKey(ref, &refDer), 0);
    ExpectIntGT(badSz = wolfSSL_i2d_PrivateKey(bad, &badDer), 0);
    ExpectIntEQ(badSz, refSz);
    ExpectNotNull(badDer);
    ExpectNotNull(refDer);
    ExpectBufEQ(badDer, refDer, (size_t)refSz);
    XFREE(badDer, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(refDer, NULL, DYNAMIC_TYPE_OPENSSL);
    badDer = NULL;
    refDer = NULL;

/* pkcs8_encode()/pkcs8_encrypt() and the PKCS#8 PEM writer that reaches them
 * are built only for OPENSSL_ALL. */
#if defined(OPENSSL_ALL) && !defined(NO_BIO)
    {
        WOLFSSL_BIO* badBio = NULL;
        WOLFSSL_BIO* refBio = NULL;
        char* badPem = NULL;
        char* refPem = NULL;

        /* wolfSSL_PEM_write_bio_PKCS8PrivateKey() is the sink: pkcs8_encode()
         * hands wc_CreatePKCS8Key() pkey.ptr + pkcs8HeaderSz and
         * pkey_sz - pkcs8HeaderSz. */
        ExpectNotNull(badBio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectNotNull(refBio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(refBio, ref, NULL,
            NULL, 0, NULL, NULL), 0);
        ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(badBio, bad, NULL,
            NULL, 0, NULL, NULL), 0);
        ExpectIntGT(refSz = wolfSSL_BIO_get_mem_data(refBio, &refPem), 0);
        ExpectIntEQ(wolfSSL_BIO_get_mem_data(badBio, &badPem), refSz);
        ExpectNotNull(refPem);
        ExpectNotNull(badPem);
        ExpectBufEQ(badPem, refPem, (size_t)refSz);
        wolfSSL_BIO_free(badBio);
        wolfSSL_BIO_free(refBio);
    }

#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) \
    && defined(HAVE_PBKDF2) && !defined(NO_HMAC)
    {
        WOLFSSL_BIO* bio = NULL;
        char pkcs8Pass[] = "wolfssl-pkcs8-password";

        /* The encrypting twin reaches pkcs8_encrypt(), which slices the same
         * buffer at the same offset. The output carries a random salt and IV,
         * so only the call itself can be checked.
         *
         * PBES2 derives the key with PBKDF2, which uses the password as an
         * HMAC key, and a FIPS build rejects an HMAC key shorter than
         * HMAC_FIPS_MIN_KEY (14 bytes) with HMAC_MIN_KEYLEN_E. Keep the
         * password above that or the call fails for the wrong reason.
         *
         * Guarded on HAVE_PBKDF2 && !NO_HMAC to match the PKCS5v2 case of
         * wc_CryptKey() in wc_encrypt.c: PBES2 is the only version that can
         * carry AES-256-CBC, so without it this call cannot succeed. */
        ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, bad,
            wolfSSL_EVP_aes_256_cbc(), pkcs8Pass, (int)XSTRLEN(pkcs8Pass),
            NULL, NULL), 0);
        wolfSSL_BIO_free(bio);
    }
#endif
#endif /* OPENSSL_ALL && !NO_BIO */

    return EXPECT_RESULT();
}
#endif /* TEST_EVP_PKEY_OVERSIZED_PKCS8 */

/*
 * A PKCS#8 AlgorithmIdentifier may carry a parameters SEQUENCE that
 * ToTraditionalInline_ex() skips without inspecting, so the inner-key offset
 * it reports - what wolfSSL_EC_KEY_LoadDer_ex() and wolfSSL_RSA_LoadDer_ex()
 * store as pkcs8HeaderSz - is attacker controlled and effectively unbounded.
 *
 * ECC_populate_EVP_PKEY() and PopulateRSAEvpPkeyDer() build a FRESH PKCS#8
 * blob for the EVP_PKEY, which never carries those parameters, but copied
 * pkcs8HeaderSz straight off the EC_KEY/RSA object. The header then described
 * a buffer that is gone: every export computes pkey.ptr + pkcs8HeaderSz and
 * pkey_sz - pkcs8HeaderSz, so it read past the end of the new blob and handed
 * wc_CreatePKCS8Key() a length of nearly 4 GiB.
 */
int test_wolfSSL_EVP_PKEY_set1_oversized_pkcs8_header(void)
{
    EXPECT_DECLS;
#ifdef TEST_EVP_PKEY_OVERSIZED_PKCS8
    /* Large enough that the header cannot fall inside the re-encoded blob for
     * either algorithm, and larger than any of the keys involved. */
    const word32 padSz = 2000;
    byte*  inner = NULL;
    size_t innerSz = 0;
    byte*  wrapped = NULL;
    word32 wrappedSz = 0;
    byte*  p8 = NULL;
    size_t p8Sz = 0;
    word16 srcHdrSz = 0;
    WOLFSSL_EVP_PKEY* bad = NULL;
    WOLFSSL_EVP_PKEY* ref = NULL;

#ifdef HAVE_ECC
    {
        static const byte ecAlg[] = {
            /* id-ecPublicKey */
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            /* prime256v1 */
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
        };

        /* ecc-key.der and ecc-keyPkcs8.der hold the same key, one bare and
         * one wrapped. */
        ExpectIntEQ(load_file("./certs/ecc-key.der", &inner, &innerSz), 0);
        ExpectNotNull(wrapped = der_wrap_pkcs8_padded(ecAlg, (word32)sizeof(
            ecAlg), inner, (word32)innerSz, padSz, &wrappedSz));
        ExpectIntEQ(load_file("./certs/ecc-keyPkcs8.der", &p8, &p8Sz), 0);
        ExpectIntEQ(evp_pkey_take_over_key(EVP_PKEY_EC, p8, (long)p8Sz, &ref,
            &srcHdrSz), TEST_SUCCESS);
        ExpectIntEQ(evp_pkey_take_over_key(EVP_PKEY_EC, wrapped,
            (long)wrappedSz, &bad, &srcHdrSz), TEST_SUCCESS);
        /* The crafted wrapper is accepted and the decoder did record the
         * inflated header, so the check below is not vacuous. */
        ExpectIntGE((int)srcHdrSz, (int)padSz);
        ExpectIntEQ(evp_pkey_match_reencoded(bad, ref), TEST_SUCCESS);

        wolfSSL_EVP_PKEY_free(bad);
        wolfSSL_EVP_PKEY_free(ref);
        bad = NULL;
        ref = NULL;
        XFREE(wrapped, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(inner, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(p8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        wrapped = NULL;
        inner = NULL;
        p8 = NULL;
    }
#endif /* HAVE_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
    {
        static const byte rsaAlg[] = {
            /* rsaEncryption */
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
            /* parameters NULL, required for rsaEncryption */
            0x05, 0x00
        };

        /* As above: server-key.der and server-keyPkcs8.der are one key. */
        ExpectIntEQ(load_file("./certs/server-key.der", &inner, &innerSz), 0);
        ExpectNotNull(wrapped = der_wrap_pkcs8_padded(rsaAlg, (word32)sizeof(
            rsaAlg), inner, (word32)innerSz, padSz, &wrappedSz));
        ExpectIntEQ(load_file("./certs/server-keyPkcs8.der", &p8, &p8Sz), 0);
        ExpectIntEQ(evp_pkey_take_over_key(EVP_PKEY_RSA, p8, (long)p8Sz, &ref,
            &srcHdrSz), TEST_SUCCESS);
        ExpectIntEQ(evp_pkey_take_over_key(EVP_PKEY_RSA, wrapped,
            (long)wrappedSz, &bad, &srcHdrSz), TEST_SUCCESS);
        /* As above: the header really is the crafted one. */
        ExpectIntGE((int)srcHdrSz, (int)padSz);
        ExpectIntEQ(evp_pkey_match_reencoded(bad, ref), TEST_SUCCESS);

        wolfSSL_EVP_PKEY_free(bad);
        wolfSSL_EVP_PKEY_free(ref);
        XFREE(wrapped, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(inner, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(p8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif /* !NO_RSA && WOLFSSL_KEY_TO_DER */
#endif /* TEST_EVP_PKEY_OVERSIZED_PKCS8 */
    return EXPECT_RESULT();
}

/*
 * pkcs8_encode() and pkcs8_encrypt() slice the cached DER at pkcs8HeaderSz and
 * pass the remainder, pkey_sz - pkcs8HeaderSz, on as a word32. A header size
 * that does not lie inside the encoding makes that subtraction underflow, so
 * they reject it rather than trusting whoever populated the pkey - the same
 * bound wolfssl_i_evp_pkey_get_der() already applies.
 *
 * The producers keep the two in step (see
 * test_wolfSSL_EVP_PKEY_set1_oversized_pkcs8_header()), so the only way to
 * reach the guard is to put the pkey in that state directly.
 */
int test_wolfSSL_EVP_PKEY_pkcs8_header_bounds(void)
{
    EXPECT_DECLS;
/* pkcs8_encode(), pkcs8_encrypt(), wolfSSL_PEM_write_bio_PKCS8PrivateKey() and
 * wolfSSL_i2d_PKCS8_PKEY() are all built only for OPENSSL_ALL. */
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS8) && defined(HAVE_ECC) && \
    !defined(NO_BIO) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_ASN) && !defined(NO_PWDBASED)
    const unsigned char* in;
    byte*  buf = NULL;
    size_t bufSz = 0;
    word16 hdrSz = 0;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) \
    && defined(HAVE_PBKDF2) && !defined(NO_HMAC)
    char   pkcs8Pass[] = "wolfssl-pkcs8-password";
#endif
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_BIO* bio = NULL;

    ExpectIntEQ(load_file("./certs/ecc-keyPkcs8.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &in,
        (long)bufSz));
    ExpectIntGT(pkey->pkey_sz, 0);

    /* Baseline: the key exports while the header is the decoded one. */
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
    wolfSSL_BIO_free(bio);
    bio = NULL;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) \
    && defined(HAVE_PBKDF2) && !defined(NO_HMAC)
    /* The same baseline with encryption. pkcs8_encrypt() bounds the header
     * itself, in a separate decision from pkcs8_encode()'s, so it has to see a
     * header that lies inside the encoding as well as the out-of-range ones
     * below - otherwise only the rejecting outcome is ever exercised. */
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey,
        wolfSSL_EVP_aes_256_cbc(), pkcs8Pass, (int)XSTRLEN(pkcs8Pass), NULL,
        NULL), 0);
    wolfSSL_BIO_free(bio);
    bio = NULL;
#endif

    if (pkey != NULL) {
        hdrSz = pkey->pkcs8HeaderSz;
        /* The boundary: the header ends exactly where the encoding does, so
         * there is no key left to wrap. Checked first because it is the one
         * out-of-range value that stays inside the buffer - an unguarded
         * build fails here rather than reading off the end of it. */
        pkey->pkcs8HeaderSz = (word16)pkey->pkey_sz;
    }
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) \
    && defined(HAVE_PBKDF2) && !defined(NO_HMAC)
    /* At least HMAC_FIPS_MIN_KEY (14) bytes, or a FIPS build rejects the
     * PBKDF2 password before the header bound is ever reached. The guard
     * above keeps this out of builds with no PBES2 at all, where the call
     * would return 0 without the header bound deciding anything. */
    ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey,
        wolfSSL_EVP_aes_256_cbc(), pkcs8Pass, (int)XSTRLEN(pkcs8Pass), NULL,
        NULL), 0);
#endif
    ExpectIntLT(wolfSSL_i2d_PKCS8_PKEY(pkey, NULL), 0);

    /* Past the end, where pkey_sz - pkcs8HeaderSz underflows to nearly 4 GiB.
     * The Expect macros stop evaluating after a failure, so these calls are
     * only made once the boundary above has been rejected. */
    if (pkey != NULL) {
        pkey->pkcs8HeaderSz = (word16)(pkey->pkey_sz + 1);
    }
    ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
    ExpectIntLT(wolfSSL_i2d_PKCS8_PKEY(pkey, NULL), 0);
    wolfSSL_BIO_free(bio);
    bio = NULL;

    /* Put the real header back: the cases below need the header bound out of
     * the way, so that what each of them changes is what decides. */
    if (pkey != NULL) {
        pkey->pkcs8HeaderSz = hdrSz;
    }

    /* pkcs8_encode() bounds more than the header, and nothing an application
     * can call makes those come out the other way - a key that loaded always
     * has a buffer, a positive size, and a type pkcs8_encode() knows. Set each
     * by hand and put it straight back. */
    if (pkey != NULL) {
        char* savedPtr  = pkey->pkey.ptr;
        int   savedSz   = pkey->pkey_sz;
        int   savedType = pkey->type;

        /* No buffer. The EC arm takes the curve OID from pkey->ecc and never
         * reads pkey->pkey.ptr, so nothing dereferences it before the bound. */
        pkey->pkey.ptr = NULL;
        ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL,
            NULL, 0, NULL, NULL), 0);
        wolfSSL_BIO_free(bio);
        bio = NULL;
        pkey->pkey.ptr = savedPtr;

        /* A buffer holding nothing. */
        pkey->pkey_sz = 0;
        ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL,
            NULL, 0, NULL, NULL), 0);
        wolfSSL_BIO_free(bio);
        bio = NULL;
        pkey->pkey_sz = savedSz;

        /* A type pkcs8_encode() does not encode, which leaves it reporting
         * NOT_COMPILED_IN. The bound has to keep out of the way of a result
         * that is already an error. */
        pkey->type = -1;
        ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL,
            NULL, 0, NULL, NULL), 0);
        wolfSSL_BIO_free(bio);
        bio = NULL;
        pkey->type = savedType;
    }

#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_PBKDF2) && !defined(NO_HMAC) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    /* pkcs8_encrypt() bounds the header in a decision of its own. The
     * encrypting calls above reach it with a header that is inside the
     * encoding; getting it to reject one takes a DH key. Its only caller sizes
     * the output with pkcs8_encode(pkey, NULL, ...) first and gives up unless
     * that answers LENGTH_ONLY_E, and for every other type pkcs8_encode()'s
     * own bound has already rejected these inputs by then. The DH arm answers
     * LENGTH_ONLY_E before any bound, so there pkcs8_encrypt()'s is the bound
     * that decides.
     *
     * A DH key does not export as encrypted PKCS#8 even with a good header -
     * a separate, pre-existing failure further along - so these record that
     * the bound is reached and rejects, not that the call would otherwise have
     * succeeded. Only encrypting calls are made: with no cipher the DH arm
     * copies pkey_sz bytes from pkey->pkey.ptr, which is what is doctored
     * here. */
    {
        WOLFSSL_DH*       dh = NULL;
        WOLFSSL_EVP_PKEY* dhKey = NULL;
        EVP_PKEY_CTX*     dhCtx = NULL;
        byte*             dhBuf = NULL;
        size_t            dhBufSz = 0;
        char*             dhPtr = NULL;
        int               dhSz = 0;
        int               i;

        ExpectIntEQ(load_file("./certs/dh2048.der", &dhBuf, &dhBufSz), 0);
        ExpectNotNull(dh = wolfSSL_DH_new());
        ExpectIntEQ(wolfSSL_DH_LoadDer(dh, dhBuf, (int)dhBufSz),
            WOLFSSL_SUCCESS);
        ExpectNotNull(dhKey = wolfSSL_EVP_PKEY_new());
        ExpectIntEQ(wolfSSL_EVP_PKEY_set1_DH(dhKey, dh), WOLFSSL_SUCCESS);
        ExpectNotNull(dhCtx = EVP_PKEY_CTX_new(dhKey, NULL));
        ExpectIntEQ(EVP_PKEY_keygen_init(dhCtx), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_keygen(dhCtx, &dhKey), WOLFSSL_SUCCESS);
        ExpectIntGT(dhKey->pkey_sz, 0);
        if (dhKey != NULL) {
            dhPtr = dhKey->pkey.ptr;
            dhSz = dhKey->pkey_sz;
        }

        /* In turn: a header ending where the encoding does, a buffer holding
         * nothing, and no buffer at all. Each leaves the one before it put
         * back, so only the field being tried is out of range. */
        for (i = 0; i < 3; i++) {
            if (dhKey != NULL) {
                dhKey->pkcs8HeaderSz = (i == 0) ? (word16)dhSz : 0;
                dhKey->pkey_sz = (i == 1) ? 0 : dhSz;
                dhKey->pkey.ptr = (i == 2) ? NULL : dhPtr;
            }
            ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
            ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, dhKey,
                wolfSSL_EVP_aes_256_cbc(), pkcs8Pass, (int)XSTRLEN(pkcs8Pass),
                NULL, NULL), 0);
            wolfSSL_BIO_free(bio);
            bio = NULL;
        }

        /* Put the key back so it frees cleanly. */
        if (dhKey != NULL) {
            dhKey->pkcs8HeaderSz = 0;
            dhKey->pkey_sz = dhSz;
            dhKey->pkey.ptr = dhPtr;
        }
        EVP_PKEY_CTX_free(dhCtx);
        wolfSSL_DH_free(dh);
        wolfSSL_EVP_PKEY_free(dhKey);
        XFREE(dhBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

    wolfSSL_EVP_PKEY_free(pkey);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/*
 * wolfSSL_EVP_PKEY_get1_EC_KEY() hands the caller a reference of its own, so
 * releasing it has to leave the copy the EVP_PKEY holds intact and usable.
 *
 * This covers the path where the pkey already carries the EC_KEY, which is
 * what every decode entry point produces. It passes with and without the
 * reference fix in the branch that builds the key instead, since no decode
 * path reaches that branch; it is here to pin the reference contract rather
 * than as a regression test for it.
 */
int test_wolfSSL_EVP_PKEY_get1_EC_KEY_reuse(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_ASN)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EC_KEY*   ec1 = NULL;
    WOLFSSL_EC_KEY*   ec2 = NULL;
    const unsigned char* in;
    byte*             buf = NULL;
    size_t            bufSz = 0;

    /* A pkey decoded from DER carries no EC_KEY yet, so the first get1 is the
     * call that builds and caches one. */
    ExpectIntEQ(load_file("./certs/ecc-client-key.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &in,
        (long)bufSz));

    ExpectNotNull(ec1 = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey));
    wolfSSL_EC_KEY_free(ec1);
    ec1 = NULL;

    /* The pkey still holds a live key, so this neither reads freed memory nor
     * returns NULL. */
    ExpectNotNull(ec2 = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey));
    ExpectNotNull(wolfSSL_EC_KEY_get0_public_key(ec2));
    wolfSSL_EC_KEY_free(ec2);

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

/*
 * EVP_PKEY_keygen() on a pkey that already carries a DH object has to release
 * it rather than overwrite the only reference to it.
 */
int test_wolfSSL_EVP_PKEY_keygen_dh_reuse(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || \
     defined(WOLFSSL_OPENSSH)) && !defined(NO_DH) && \
    defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_DH*       dh = NULL;
    EVP_PKEY_CTX*     ctx = NULL;
    byte*             buf = NULL;
    size_t            bufSz = 0;

    ExpectIntEQ(load_file("./certs/dh2048.der", &buf, &bufSz), 0);
    ExpectNotNull(dh = wolfSSL_DH_new());
    ExpectIntEQ(wolfSSL_DH_LoadDer(dh, buf, (int)bufSz), WOLFSSL_SUCCESS);

    /* set1 leaves the pkey holding a reference of its own, which keygen has to
     * release when it installs the generated key. */
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_DH(pkey, dh), WOLFSSL_SUCCESS);

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_keygen_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(ctx, &pkey), WOLFSSL_SUCCESS);

    EVP_PKEY_CTX_free(ctx);
    wolfSSL_DH_free(dh);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_SignInit_ex(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    WOLFSSL_EVP_MD_CTX mdCtx;
    WOLFSSL_ENGINE*    e = 0;
    const EVP_MD*      md = EVP_sha256();

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_SignInit_ex(&mdCtx, md, e), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_EVP_MD_CTX_cleanup(&mdCtx), 1);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    #ifndef TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
        #define TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
    #endif
#endif
#endif
#if defined(OPENSSL_EXTRA)
#if !defined (NO_DSA) && !defined(HAVE_SELFTEST) && defined(WOLFSSL_KEY_GEN)
    #ifndef TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
        #define TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
    #endif
#endif
#endif
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    #ifndef TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
        #define TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
    #endif
#endif
#endif

#ifdef TEST_WOLFSSL_EVP_PKEY_SIGN_VERIFY
static int test_wolfSSL_EVP_PKEY_sign_verify(int keyType)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    WOLFSSL_RSA* rsa = NULL;
#endif
#endif
#if !defined (NO_DSA) && !defined(HAVE_SELFTEST) && defined(WOLFSSL_KEY_GEN)
    WOLFSSL_DSA* dsa = NULL;
#endif /* !NO_DSA && !HAVE_SELFTEST && WOLFSSL_KEY_GEN */
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    WOLFSSL_EC_KEY* ecKey = NULL;
#endif
#endif
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx_verify = NULL;
    const char* in = "What is easy to do is easy not to do.";
    size_t inlen = XSTRLEN(in);
    byte hash[SHA256_DIGEST_LENGTH] = {0};
    byte zero[SHA256_DIGEST_LENGTH] = {0};
    SHA256_CTX c;
    byte*  sig = NULL;
    byte*  sigVerify = NULL;
    size_t siglen;
    size_t siglenOnlyLen;
    size_t keySz = 2048/8;  /* Bytes */

    ExpectNotNull(sig =
        (byte*)XMALLOC(keySz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(sigVerify =
        (byte*)XMALLOC(keySz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));

    siglen = keySz;
    ExpectNotNull(XMEMSET(sig, 0, keySz));
    ExpectNotNull(XMEMSET(sigVerify, 0, keySz));

    /* Generate hash */
    SHA256_Init(&c);
    SHA256_Update(&c, in, inlen);
    SHA256_Final(hash, &c);
#ifdef WOLFSSL_SMALL_STACK_CACHE
    /* workaround for small stack cache case */
    wc_Sha256Free((wc_Sha256*)&c);
#endif

    /* Generate key */
    ExpectNotNull(pkey = EVP_PKEY_new());
    switch (keyType) {
        case EVP_PKEY_RSA:
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
        {
#ifdef HAVE_FIPS
            ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
#else
            ExpectNotNull(rsa = RSA_generate_key(2048, 3, NULL, NULL));
#endif
            ExpectIntEQ(EVP_PKEY_assign_RSA(pkey, rsa), WOLFSSL_SUCCESS);
        }
#endif
#endif
            break;
        case EVP_PKEY_DSA:
#if !defined (NO_DSA) && !defined(HAVE_SELFTEST) && defined(WOLFSSL_KEY_GEN)
            ExpectNotNull(dsa = DSA_new());
            ExpectIntEQ(DSA_generate_parameters_ex(dsa, 2048,
                NULL, 0, NULL, NULL, NULL), 1);
            ExpectIntEQ(DSA_generate_key(dsa), 1);
            ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, dsa), WOLFSSL_SUCCESS);
#endif /* !NO_DSA && !HAVE_SELFTEST && WOLFSSL_KEY_GEN */
            break;
        case EVP_PKEY_EC:
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
        {
            ExpectNotNull(ecKey = EC_KEY_new());
            ExpectIntEQ(EC_KEY_generate_key(ecKey), 1);
            ExpectIntEQ(
                EVP_PKEY_assign_EC_KEY(pkey, ecKey), WOLFSSL_SUCCESS);
            if (EXPECT_FAIL()) {
                EC_KEY_free(ecKey);
            }
        }
#endif
#endif
            break;
    }
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    if (keyType == EVP_PKEY_RSA)
        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING),
                    WOLFSSL_SUCCESS);
#endif
#endif

    /* Check returning only length */
    ExpectIntEQ(EVP_PKEY_sign(ctx, NULL, &siglenOnlyLen, hash,
        SHA256_DIGEST_LENGTH), WOLFSSL_SUCCESS);
    ExpectIntGT(siglenOnlyLen, 0);
    /* Sign data */
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &siglen, hash,
        SHA256_DIGEST_LENGTH), WOLFSSL_SUCCESS);
    ExpectIntGE(siglenOnlyLen, siglen);

    /* Verify signature */
    ExpectNotNull(ctx_verify = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_verify_init(ctx_verify), WOLFSSL_SUCCESS);
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    if (keyType == EVP_PKEY_RSA)
        ExpectIntEQ(
            EVP_PKEY_CTX_set_rsa_padding(ctx_verify, RSA_PKCS1_PADDING),
            WOLFSSL_SUCCESS);
#endif
#endif
    ExpectIntEQ(EVP_PKEY_verify(
        ctx_verify, sig, siglen, hash, SHA256_DIGEST_LENGTH),
        WOLFSSL_SUCCESS);

    if (keyType == EVP_PKEY_EC) {
#ifdef WC_TEST_NO_ECC_SIGN_VERIFY_ZERO_DIGEST
        /* wolfSSL differs from OpenSSL in that it treats a hash of all 0's as a
         * fatal error and does not attempt to verify */
        ExpectIntEQ(EVP_PKEY_verify(
            ctx_verify, sig, siglen, zero, SHA256_DIGEST_LENGTH),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
#else
        ExpectIntEQ(EVP_PKEY_verify(
            ctx_verify, sig, siglen, zero, SHA256_DIGEST_LENGTH),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif
    }
    else {
        ExpectIntEQ(EVP_PKEY_verify(
            ctx_verify, sig, siglen, zero, SHA256_DIGEST_LENGTH),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    }

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    if (keyType == EVP_PKEY_RSA) {
    #if defined(WC_RSA_NO_PADDING) || defined(WC_RSA_DIRECT)
        /* Try RSA sign/verify with no padding. */
        ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_sign(ctx, sigVerify, &siglen, sig,
            siglen), WOLFSSL_SUCCESS);
        ExpectIntGE(siglenOnlyLen, siglen);
        ExpectIntEQ(EVP_PKEY_verify_init(ctx_verify), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx_verify,
            RSA_NO_PADDING), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_verify(ctx_verify, sigVerify, siglen, sig,
            siglen), WOLFSSL_SUCCESS);
   #endif

        /* Wrong padding schemes. */
        ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx,
            RSA_PKCS1_OAEP_PADDING), WOLFSSL_SUCCESS);
        ExpectIntNE(EVP_PKEY_sign(ctx, sigVerify, &siglen, sig,
            siglen), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_verify_init(ctx_verify), WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx_verify,
            RSA_PKCS1_OAEP_PADDING), WOLFSSL_SUCCESS);
        ExpectIntNE(EVP_PKEY_verify(ctx_verify, sigVerify, siglen, sig,
            siglen), WOLFSSL_SUCCESS);

        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx_verify,
            RSA_PKCS1_PADDING), WOLFSSL_SUCCESS);
    }
#endif
#endif

    /* error cases */
    siglen = keySz; /* Reset because sig size may vary slightly */
    ExpectIntNE(EVP_PKEY_sign_init(NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntNE(EVP_PKEY_sign(NULL, sig, &siglen, (byte*)in, inlen),
                              WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &siglen, (byte*)in, inlen),
                              WOLFSSL_SUCCESS);

    EVP_PKEY_free(pkey);
    pkey = NULL;
#if !defined (NO_DSA) && !defined(HAVE_SELFTEST) && defined(WOLFSSL_KEY_GEN)
    DSA_free(dsa);
    dsa = NULL;
#endif /* !NO_DSA && !HAVE_SELFTEST && WOLFSSL_KEY_GEN */
    EVP_PKEY_CTX_free(ctx_verify);
    ctx_verify = NULL;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sigVerify, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_EVP_PKEY_sign_verify_rsa(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(HAVE_SELFTEST)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    ExpectIntEQ(test_wolfSSL_EVP_PKEY_sign_verify(EVP_PKEY_RSA), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}
#if defined(OPENSSL_EXTRA) && !defined (NO_DSA) && \
    !defined(WC_FIPS_186_5_PLUS) && !defined(HAVE_SELFTEST) && \
    defined(WOLFSSL_KEY_GEN)
/*
 * The EVP layer is the only place that knows the caller's tbslen and siglen,
 * so it has to bound them before handing the pointers to
 * wolfssl_dsa_do_sign()/wolfssl_dsa_do_verify().
 *
 * Those helpers take the digest length, so a digest shorter than the hash
 * wolfCrypt would otherwise assume is signed as given rather than over-read.
 * What still has to be rejected is a digest longer than WC_MAX_DIGEST_SIZE
 * (the length goes down as an int), a digest shorter than the
 * WC_SHA_DIGEST_SIZE that verify reads, and a signature buffer shorter than
 * the 2 * |q| bytes verify reads.
 *
 * The buffers below are allocated at exactly the length handed to the API, so
 * a missing bound shows up as a heap over-read under a sanitizer as well as in
 * the return value.
 */
static int test_evp_pkey_dsa_bad_lengths(void)
{
    EXPECT_DECLS;
    WOLFSSL_DSA* dsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;
    /* WC_MAX_DIGEST_SIZE, not WC_SHA_DIGEST_SIZE: this is the baseline digest
     * that the success cases sign and verify, so its length has to be accepted
     * in every build this test runs in. wc_DsaSign_ex() rejects anything below
     * WC_MIN_DIGEST_SIZE_FOR_SIGN, which a build may raise above 20, and
     * WC_MAX_DIGEST_SIZE is by definition at or above it. DSA truncates the
     * digest to |q| identically on sign and verify, so a longer one still
     * round-trips. The rejection cases below allocate their own buffers at
     * exactly the short length they pass. */
    byte   digest[WC_MAX_DIGEST_SIZE];
    byte*  sig = NULL;
    byte*  tmp = NULL;
    size_t siglen = 0;
    size_t sigBufSz = 0;

    XMEMSET(digest, 0x5a, sizeof(digest));

    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_generate_parameters_ex(dsa, 2048, NULL, 0, NULL, NULL,
        NULL), 1);
    ExpectIntEQ(DSA_generate_key(dsa), 1);
    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, dsa), WOLFSSL_SUCCESS);

    /* The length query reports the maximum DER signature size. */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_sign(ctx, NULL, &siglen, digest, sizeof(digest)),
        WOLFSSL_SUCCESS);
    ExpectIntGT((int)siglen, 0);
    sigBufSz = siglen;
    ExpectNotNull(sig = (byte*)XMALLOC(siglen, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* No digest at all fails. As in OpenSSL, failure is 0 or negative. */
    ExpectIntLE(EVP_PKEY_sign(ctx, sig, &siglen, NULL, sizeof(digest)), 0);
    ExpectIntLE(EVP_PKEY_sign(ctx, sig, &siglen, digest, 0), 0);

    /* Longer than the length can carry down as an int. */
    ExpectNotNull(tmp = (byte*)XMALLOC(WC_MAX_DIGEST_SIZE + 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
        XMEMSET(tmp, 0x5a, WC_MAX_DIGEST_SIZE + 1);
    }
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &siglen, tmp,
        WC_MAX_DIGEST_SIZE + 1), WOLFSSL_FAILURE);
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = NULL;

    /* A digest shorter than WC_SHA_DIGEST_SIZE is signed as given: the length
     * is forwarded, so there is nothing to over-read. Whether it is accepted
     * depends on the build - wc_DsaSign_ex() rejects anything below the
     * smallest enabled hash, which is 20 when SHA-1 is the smallest and in
     * FIPS 186-4 builds. Either way the point is that the length decides, not
     * a fixed read of WC_SHA_DIGEST_SIZE bytes. A build can also raise the
     * minimum past 20 with WC_MIN_DIGEST_SIZE_FOR_SIGN; nothing else can,
     * since settings.h requires SHA-1 whenever DSA is enabled. The comparison
     * is made at run time because old FIPS headers define the minimum as an
     * enum, which the preprocessor cannot compare. */
    ExpectNotNull(tmp = (byte*)XMALLOC(WC_SHA_DIGEST_SIZE - 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
        XMEMCPY(tmp, digest, WC_SHA_DIGEST_SIZE - 1);
    }
    if ((WC_SHA_DIGEST_SIZE - 1) >= (int)WC_MIN_DIGEST_SIZE_FOR_SIGN) {
        ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &siglen, tmp,
            WC_SHA_DIGEST_SIZE - 1), WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntLE(EVP_PKEY_sign(ctx, sig, &siglen, tmp,
            WC_SHA_DIGEST_SIZE - 1), 0);
    }
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = NULL;

    /* Sign the full digest for the verify cases below. A DER signature can
     * be shorter than the buffer, so pass the buffer size again. */
    siglen = sigBufSz;
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &siglen, digest, sizeof(digest)),
        WOLFSSL_SUCCESS);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_verify_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, siglen, digest, sizeof(digest)),
        WOLFSSL_SUCCESS);

    /* Absent signature or digest. */
    ExpectIntEQ(EVP_PKEY_verify(ctx, NULL, siglen, digest, sizeof(digest)),
        WOLFSSL_FAILURE);
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, siglen, NULL, sizeof(digest)),
        WOLFSSL_FAILURE);

    /* A shorter digest is rejected, not read past - in a buffer holding only
     * what is claimed. */
    ExpectNotNull(tmp = (byte*)XMALLOC(WC_SHA_DIGEST_SIZE - 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
        XMEMCPY(tmp, digest, WC_SHA_DIGEST_SIZE - 1);
    }
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, siglen, tmp,
        WC_SHA_DIGEST_SIZE - 1), WOLFSSL_FAILURE);
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = NULL;

    /* And a digest longer than the length can carry down as an int. */
    ExpectNotNull(tmp = (byte*)XMALLOC(WC_MAX_DIGEST_SIZE + 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
        XMEMSET(tmp, 0x5a, WC_MAX_DIGEST_SIZE + 1);
    }
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, siglen, tmp,
        WC_MAX_DIGEST_SIZE + 1), WOLFSSL_FAILURE);
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = NULL;

    /* A truncated DER signature, again in a buffer holding only what is
     * claimed. */
    ExpectNotNull(tmp = (byte*)XMALLOC(siglen - 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
        XMEMCPY(tmp, sig, siglen - 1);
    }
    ExpectIntEQ(EVP_PKEY_verify(ctx, tmp, siglen - 1, digest, sizeof(digest)),
        WOLFSSL_FAILURE);
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = NULL;

    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, 0, digest, sizeof(digest)),
        WOLFSSL_FAILURE);

    /* Trailing bytes after the DER signature are rejected, as in OpenSSL. */
    ExpectNotNull(tmp = (byte*)XMALLOC(siglen + 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
        XMEMCPY(tmp, sig, siglen);
        tmp[siglen] = 0x00;
    }
    ExpectIntEQ(EVP_PKEY_verify(ctx, tmp, siglen + 1, digest, sizeof(digest)),
        WOLFSSL_FAILURE);
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = NULL;

    XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    DSA_free(dsa);
    return EXPECT_RESULT();
}
#endif /* OPENSSL_EXTRA && !NO_DSA && !WC_FIPS_186_5_PLUS && !HAVE_SELFTEST &&
        * WOLFSSL_KEY_GEN */

int test_wolfSSL_EVP_PKEY_sign_verify_dsa(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
#if !defined (NO_DSA) && !defined(WC_FIPS_186_5_PLUS) && \
    !defined(HAVE_SELFTEST) && defined(WOLFSSL_KEY_GEN)
    ExpectIntEQ(test_wolfSSL_EVP_PKEY_sign_verify(EVP_PKEY_DSA), TEST_SUCCESS);
    ExpectIntEQ(test_evp_pkey_dsa_bad_lengths(), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}
/* FIPS 186-4 4.6: a DSA signature covers the leftmost min(N, outlen) bits of
 * the digest. A 2048-bit key has a 256-bit q, so a SHA-256 digest is used
 * whole and two digests that agree only on their first 20 bytes must not share
 * a signature. */
int test_wolfSSL_EVP_PKEY_sign_dsa_digest_len(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_DSA) && \
    !defined(WC_FIPS_186_5_PLUS) && !defined(HAVE_SELFTEST) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_SHA256)
    WOLFSSL_DSA* dsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctxVerify = NULL;
    WOLFSSL_EVP_MD_CTX* mdCtx = NULL;
    byte   digest[SHA256_DIGEST_LENGTH];
    byte   other[SHA256_DIGEST_LENGTH];
    /* EVP_PKEY_sign() writes DER, EVP_SignFinal() raw r and s. */
    byte   sig[DSA_MAX_SIG_SIZE + 16];
    byte   rawSig[DSA_MAX_SIG_SIZE];
    byte   msg[16];
    size_t siglen = sizeof(sig);
    unsigned int sigFinalLen = sizeof(rawSig);
    SHA256_CTX shaCtx;
    DSA_SIG* dsaSig = NULL;
    BIGNUM* r = NULL;
    BIGNUM* s = NULL;
    unsigned char* der = NULL;
    int derSz = 0;

    XMEMSET(msg, 0x33, sizeof(msg));
    XMEMSET(digest, 0x5a, sizeof(digest));
    XMEMCPY(other, digest, sizeof(other));
    /* Differ only beyond the first WC_SHA_DIGEST_SIZE bytes. */
    other[WC_SHA_DIGEST_SIZE] = (byte)~other[WC_SHA_DIGEST_SIZE];

    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_generate_parameters_ex(dsa, 2048, NULL, 0, NULL, NULL,
        NULL), 1);
    ExpectIntEQ(DSA_generate_key(dsa), 1);
    ExpectIntEQ(wolfSSL_BN_num_bytes(dsa->q), SHA256_DIGEST_LENGTH);

    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, dsa), WOLFSSL_SUCCESS);
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectNotNull(ctxVerify = EVP_PKEY_CTX_new(pkey, NULL));

    ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &siglen, digest, sizeof(digest)),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(EVP_PKEY_verify_init(ctxVerify), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_verify(ctxVerify, sig, siglen, digest,
        sizeof(digest)), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_verify(ctxVerify, sig, siglen, other, sizeof(other)),
        WOLFSSL_FAILURE);

    /* EVP_SignFinal() hands the digest over separately: what it signs has to
     * be what EVP_PKEY_verify() checks. */
    ExpectNotNull(mdCtx = EVP_MD_CTX_new());
    ExpectIntEQ(EVP_SignInit(mdCtx, EVP_sha256()), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_SignUpdate(mdCtx, msg, sizeof(msg)), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_SignFinal(mdCtx, rawSig, &sigFinalLen, pkey),
        WOLFSSL_SUCCESS);
    SHA256_Init(&shaCtx);
    SHA256_Update(&shaCtx, msg, sizeof(msg));
    SHA256_Final(digest, &shaCtx);
#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha256Free((wc_Sha256*)&shaCtx);
#endif
    /* EVP_PKEY_verify() takes only the DER encoding. */
    ExpectIntEQ(sigFinalLen, 2 * SHA256_DIGEST_LENGTH);
    ExpectNotNull(dsaSig = DSA_SIG_new());
    ExpectNotNull(r = BN_bin2bn(rawSig, SHA256_DIGEST_LENGTH, NULL));
    ExpectNotNull(s = BN_bin2bn(rawSig + SHA256_DIGEST_LENGTH,
        SHA256_DIGEST_LENGTH, NULL));
    ExpectIntEQ(DSA_SIG_set0(dsaSig, r, s), 1);
    if (EXPECT_SUCCESS()) {
        r = NULL;
        s = NULL;
    }
    ExpectIntGT(derSz = i2d_DSA_SIG(dsaSig, &der), 0);
    ExpectIntEQ(EVP_PKEY_verify(ctxVerify, der, (size_t)derSz, digest,
        sizeof(digest)), WOLFSSL_SUCCESS);
    XFREE(der, NULL, DYNAMIC_TYPE_ASN1);
    BN_free(r);
    BN_free(s);
    DSA_SIG_free(dsaSig);
    EVP_MD_CTX_free(mdCtx);

    EVP_PKEY_CTX_free(ctxVerify);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    DSA_free(dsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_i2d_PUBKEY_EC_private(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && \
    defined(USE_CERT_BUFFERS_256) && !defined(NO_ECC256) && \
    !defined(NO_ECC_SECP)
    /* RFC 5915 ECPrivateKey of a P-256 key without the public key. */
    static const unsigned char privOnly[] = {
        0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20,
        0x51, 0x9b, 0x42, 0x3d, 0x71, 0x5f, 0x8b, 0x58,
        0x1f, 0x4f, 0xa8, 0xee, 0x59, 0xf4, 0x77, 0x1a,
        0x5b, 0x44, 0xc8, 0x13, 0x0b, 0x4e, 0x3e, 0xac,
        0xca, 0x54, 0xa5, 0x6d, 0xda, 0x72, 0xb4, 0x64,
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
    };
    /* Its public point, x and y. */
    static const unsigned char privOnlyPub[] = {
        0x1c, 0xcb, 0xe9, 0x1c, 0x07, 0x5f, 0xc7, 0xf4,
        0xf0, 0x33, 0xbf, 0xa2, 0x48, 0xdb, 0x8f, 0xcc,
        0xd3, 0x56, 0x5d, 0xe9, 0x4b, 0xbf, 0xb1, 0x2f,
        0x3c, 0x59, 0xff, 0x46, 0xc2, 0x71, 0xbf, 0x83,
        0xce, 0x40, 0x14, 0xc6, 0x88, 0x11, 0xf9, 0xa2,
        0x1a, 0x1f, 0xdb, 0x2c, 0x0e, 0x61, 0x13, 0xe0,
        0x6d, 0xb7, 0xca, 0x93, 0xb7, 0x40, 0x4e, 0x78,
        0xdc, 0x7c, 0xcd, 0x5c, 0xa8, 0x9a, 0x4c, 0xa9
    };
#if defined(HAVE_ECC_BRAINPOOL) && (!defined(WOLFSSL_ASN_TEMPLATE) || \
    defined(HAVE_PKCS8) || defined(HAVE_PKCS12) || defined(WOLFSSL_SM2))
    /* PKCS#8 brainpoolP256r1 key: the curve is only in the header. */
    static const unsigned char bpP8[] = {
        0x30, 0x81, 0x88, 0x02, 0x01, 0x00, 0x30, 0x14, 0x06, 0x07, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02,
        0x08, 0x01, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04,
        0x20, 0x3a, 0x2f, 0x65, 0x24, 0x08, 0x72, 0x6c, 0x87, 0xa6, 0xb0, 0xe1,
        0x88, 0xac, 0x31, 0x74, 0xd1, 0xc0, 0x41, 0x92, 0xe6, 0xd1, 0x3f, 0x40,
        0xb5, 0x49, 0x7a, 0xa9, 0x0d, 0xe3, 0x58, 0x1e, 0xf4, 0xa1, 0x44, 0x03,
        0x42, 0x00, 0x04, 0x69, 0x46, 0x8e, 0xee, 0x68, 0x80, 0xa4, 0xae, 0x02,
        0x86, 0x6b, 0xc1, 0xef, 0xfe, 0xd1, 0xc6, 0xaa, 0x10, 0x85, 0x5d, 0xbd,
        0xc9, 0x28, 0x88, 0x3e, 0xd1, 0xdd, 0xad, 0xfe, 0x0f, 0x65, 0xc7, 0x2f,
        0xf7, 0xa2, 0x73, 0xd0, 0xe6, 0xae, 0x4e, 0x09, 0x9b, 0x34, 0xf6, 0xfa,
        0x85, 0x97, 0x05, 0xfd, 0xc5, 0xfc, 0x7e, 0x43, 0xfd, 0x24, 0xf4, 0xad,
        0x0e, 0x9d, 0x22, 0x6e, 0xf7, 0x7f, 0xd0
    };
#endif
    EVP_PKEY* pkey = NULL;
    EVP_PKEY* pub = NULL;
    const unsigned char* p = ecc_key_der_256;
    unsigned char* der = NULL;
    unsigned char* der2 = NULL;
    int derSz = 0;
    EC_KEY* ec = NULL;
    unsigned char point[65];
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    byte* buf = NULL;
    size_t bufSz = 0;
#endif

    /* The SubjectPublicKeyInfo of a private key. */
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p,
        (long)sizeof_ecc_key_der_256));
    ExpectIntEQ(i2d_PUBKEY(pkey, NULL), (int)sizeof_ecc_key_pub_der_256);
    ExpectIntEQ(derSz = i2d_PUBKEY(pkey, &der),
        (int)sizeof_ecc_key_pub_der_256);
    ExpectBufEQ(der, ecc_key_pub_der_256, sizeof_ecc_key_pub_der_256);
    /* The public key reads back. */
    p = der;
    ExpectNotNull(pub = d2i_PUBKEY(NULL, &p, derSz));
    ExpectIntEQ(i2d_PUBKEY(pub, &der2), derSz);
    ExpectBufEQ(der2, der, derSz);
    EVP_PKEY_free(pub);
    XFREE(der2, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    der2 = NULL;

    /* The encoding follows the current EC key. */
    ExpectNotNull(ec = EVP_PKEY_get0_EC_KEY(pkey));
    ExpectIntEQ(EC_KEY_generate_key(ec), 1);
    ExpectIntEQ(i2d_PUBKEY(pkey, &der2), derSz);
    ExpectIntNE(XMEMCMP(der2, der, (size_t)derSz), 0);
    ExpectIntEQ(EC_POINT_point2oct(EC_KEY_get0_group(ec),
        EC_KEY_get0_public_key(ec), POINT_CONVERSION_UNCOMPRESSED, point,
        sizeof(point), NULL), sizeof(point));
    if (EXPECT_SUCCESS()) {
        ExpectBufEQ(der2 + derSz - sizeof(point), point, sizeof(point));
    }
    XFREE(der2, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    XFREE(der, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    der = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

    /* The public key is computed when the encoding does not have it. */
    p = privOnly;
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p,
        (long)sizeof(privOnly)));
    ExpectIntEQ(derSz = i2d_PUBKEY(pkey, &der),
        (int)sizeof_ecc_key_pub_der_256);
    ExpectBufEQ(der, ecc_key_pub_der_256, 27);
    if (EXPECT_SUCCESS()) {
        ExpectBufEQ(der + derSz - sizeof(privOnlyPub), privOnlyPub,
            sizeof(privOnlyPub));
    }
    XFREE(der, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    der = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    /* PKCS#8: the inner key has no curve parameters. */
    ExpectIntEQ(load_file("./certs/ecc-keyPkcs8.der", &buf, &bufSz), 0);
    p = buf;
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p,
        (long)bufSz));
    ExpectIntEQ(i2d_PUBKEY(pkey, &der), (int)sizeof_ecc_key_pub_der_256);
    ExpectBufEQ(der, ecc_key_pub_der_256, sizeof_ecc_key_pub_der_256);
    XFREE(der, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    der = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

#if defined(HAVE_ECC_BRAINPOOL) && (!defined(WOLFSSL_ASN_TEMPLATE) || \
    defined(HAVE_PKCS8) || defined(HAVE_PKCS12) || defined(WOLFSSL_SM2))
    /* The curve of a PKCS#8 key is taken from the header, where the decoder
     * reads it. */
    p = bpP8;
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p,
        (long)sizeof(bpP8)));
    ExpectIntEQ(derSz = i2d_PUBKEY(pkey, &der), 92);
    /* Same AlgorithmIdentifier and public point. */
    ExpectBufEQ(der + 2, bpP8 + 6, 22);
    if (EXPECT_SUCCESS()) {
        ExpectBufEQ(der + derSz - 65, bpP8 + sizeof(bpP8) - 65, 65);
    }
    XFREE(der, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    EVP_PKEY_free(pkey);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_sign_verify_dsa_der(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_DSA) && !defined(HAVE_SELFTEST) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    /* SHA-256 of "What is easy to do is easy not to do." signed by OpenSSL
     * with dsa_key_der_2048. */
    static const unsigned char sigOssl[] = {
        0x30, 0x2c, 0x02, 0x14, 0x29, 0x47, 0x2d, 0xb8, 0x5e, 0xf9, 0x13, 0x8f,
        0xd3, 0x32, 0x70, 0x8e, 0x6b, 0x0b, 0x3d, 0x1f, 0xd2, 0xa5, 0x3c, 0x3c,
        0x02, 0x14, 0x16, 0xb7, 0xed, 0xab, 0x52, 0x90, 0x74, 0xf6, 0x09, 0x6a,
        0x66, 0x70, 0x69, 0xf7, 0x43, 0xd0, 0xdc, 0x87, 0x8b, 0x94,
    };
#if !defined(NO_FILESYSTEM) && (defined(WOLFSSL_QT) || \
    defined(OPENSSL_ALL) || defined(WOLFSSL_OPENSSH))
    /* The same digest signed by OpenSSL with certs/dsa3072.der (256-bit q). */
    static const unsigned char sigOssl256[] = {
        0x30, 0x44, 0x02, 0x20, 0x23, 0x11, 0xc8, 0xeb, 0x07, 0x67, 0xbd, 0xf2,
        0x59, 0xaa, 0x92, 0x28, 0x56, 0x13, 0x8c, 0xee, 0x72, 0x53, 0x8f, 0x01,
        0x1e, 0xf5, 0x7e, 0x8d, 0x32, 0x99, 0xf3, 0x60, 0x05, 0xec, 0xa6, 0x7a,
        0x02, 0x20, 0x04, 0x30, 0x3f, 0x84, 0xeb, 0x64, 0x28, 0xa1, 0x64, 0x30,
        0x34, 0x98, 0x91, 0x34, 0x2d, 0x06, 0x1d, 0xad, 0x93, 0x38, 0x91, 0xfc,
        0xff, 0x3f, 0xd8, 0xfd, 0xb9, 0xb0, 0x2e, 0xd3, 0x9c, 0x66,
    };
    unsigned char key[TWOK_BUF];
    int keySz = 0;
    XFILE fp = XBADFILE;
#endif
    const char* in = "What is easy to do is easy not to do.";
    const unsigned char* der = dsa_key_der_2048;
    const unsigned char* p = NULL;
    unsigned char hash[WC_SHA256_DIGEST_SIZE];
    unsigned char sig[128];
    unsigned char bad[sizeof(sigOssl) + 1];
    unsigned char raw[40];
    size_t sigLen = 0;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    DSA* dsa = NULL;
    DSA_SIG* dsaSig = NULL;
    /* dsa_key_der_2048 has a 160-bit q */
    int signQ160 = (WC_MIN_DIGEST_SIZE_FOR_SIGN <= 20);

    ExpectNotNull(SHA256((const unsigned char*)in, XSTRLEN(in), hash));
    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_LoadDer(dsa, der, (int)sizeof_dsa_key_der_2048), 1);
    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_set1_DSA(pkey, dsa), 1);

    /* Verify a DER signature made by OpenSSL. */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_verify_init(ctx), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()), 1);
    ExpectIntEQ(EVP_PKEY_verify(ctx, sigOssl, sizeof(sigOssl), hash,
        sizeof(hash)), 1);
    XMEMCPY(bad, sigOssl, sizeof(sigOssl));
    bad[sizeof(sigOssl) - 1] ^= 0x01;
    ExpectIntNE(EVP_PKEY_verify(ctx, bad, sizeof(sigOssl), hash,
        sizeof(hash)), 1);
    ExpectIntNE(EVP_PKEY_verify(ctx, sigOssl, sizeof(sigOssl) - 1, hash,
        sizeof(hash)), 1);
    /* Raw r|s is not DER. */
    XMEMCPY(raw, sigOssl + 4, 20);
    XMEMCPY(raw + 20, sigOssl + 26, 20);
    ExpectIntNE(EVP_PKEY_verify(ctx, raw, sizeof(raw), hash, sizeof(hash)),
        1);
    /* r longer than q: r * 256 + 0x5a. */
    bad[0] = 0x30;
    bad[1] = 0x2d;
    bad[2] = 0x02;
    bad[3] = 0x15;
    XMEMCPY(bad + 4, sigOssl + 4, 20);
    bad[24] = 0x5a;
    XMEMCPY(bad + 25, sigOssl + 24, 22);
    ExpectIntNE(EVP_PKEY_verify(ctx, bad, sizeof(bad), hash, sizeof(hash)),
        1);
    /* s longer than q: s * 256 + 0xa5. */
    XMEMCPY(bad, sigOssl, sizeof(sigOssl));
    bad[1] = 0x2d;
    bad[25] = 0x15;
    bad[46] = 0xa5;
    ExpectIntNE(EVP_PKEY_verify(ctx, bad, sizeof(bad), hash, sizeof(hash)),
        1);
    hash[0] ^= 0x01;
    ExpectIntNE(EVP_PKEY_verify(ctx, sigOssl, sizeof(sigOssl), hash,
        sizeof(hash)), 1);
    hash[0] ^= 0x01;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    /* Sign: DER of r and s, at most DSA_size() bytes. */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_sign_init(ctx), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()), 1);
    ExpectIntEQ(EVP_PKEY_sign(ctx, NULL, &sigLen, hash, sizeof(hash)), 1);
    ExpectIntEQ((int)sigLen, DSA_size(dsa));
    sigLen = (size_t)DSA_size(dsa) - 1;
    ExpectIntNE(EVP_PKEY_sign(ctx, sig, &sigLen, hash, sizeof(hash)), 1);
    sigLen = sizeof(sig);
    if (signQ160) {
        ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &sigLen, hash, sizeof(hash)), 1);
        ExpectIntLE((int)sigLen, DSA_size(dsa));
        ExpectIntEQ(sig[0], 0x30);
        p = sig;
        ExpectNotNull(dsaSig = d2i_DSA_SIG(NULL, &p, (long)sigLen));
        ExpectPtrEq(p, sig + sigLen);
        ExpectIntEQ(DSA_do_verify(hash, (int)sizeof(hash), dsaSig, dsa), 1);
        DSA_SIG_free(dsaSig);
        dsaSig = NULL;
    }
    else {
        /* The digest cut to a 160-bit q is too short to sign, as in FIPS
         * 186-5. */
        ExpectIntNE(EVP_PKEY_sign(ctx, sig, &sigLen, hash, sizeof(hash)), 1);
    }
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    if (signQ160) {
        ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
        ExpectIntEQ(EVP_PKEY_verify_init(ctx), 1);
        ExpectIntEQ(EVP_PKEY_verify(ctx, sig, sigLen, hash, sizeof(hash)), 1);
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;
    }
    EVP_PKEY_free(pkey);
    pkey = NULL;
    DSA_free(dsa);
    dsa = NULL;

#if !defined(NO_FILESYSTEM) && (defined(WOLFSSL_QT) || \
    defined(OPENSSL_ALL) || defined(WOLFSSL_OPENSSH))
    /* 256-bit q: all of the SHA-256 digest is used.
     * d2i_PrivateKey decodes DSA keys only in these builds. */
    ExpectTrue((fp = XFOPEN("./certs/dsa3072.der", "rb")) != XBADFILE);
    ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof(key), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
    p = key;
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_DSA, NULL, &p, keySz));
    ExpectNotNull(dsa = EVP_PKEY_get0_DSA(pkey));

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_verify_init(ctx), 1);
    ExpectIntEQ(EVP_PKEY_verify(ctx, sigOssl256, sizeof(sigOssl256), hash,
        sizeof(hash)), 1);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_sign_init(ctx), 1);
    sigLen = sizeof(sig);
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &sigLen, hash, sizeof(hash)), 1);
    p = sig;
    ExpectNotNull(dsaSig = d2i_DSA_SIG(NULL, &p, (long)sigLen));
    ExpectIntEQ(DSA_do_verify(hash, (int)sizeof(hash), dsaSig, dsa), 1);
    DSA_SIG_free(dsaSig);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
#endif
#endif
    return EXPECT_RESULT();
}
int test_wolfSSL_EVP_PKEY_sign_verify_ec(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    ExpectIntEQ(test_wolfSSL_EVP_PKEY_sign_verify(EVP_PKEY_EC), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* EVP_PKEY_verify() with a DSA key must only use the signature and digest
 * lengths it is given. */
int test_wolfSSL_EVP_PKEY_verify_dsa_len(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_DSA) && !defined(HAVE_SELFTEST) && \
    !defined(WC_FIPS_186_5_PLUS) && defined(USE_CERT_BUFFERS_2048)
    DSA* dsa = NULL;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    byte hash[WC_SHA_DIGEST_SIZE];
    byte sig[DSA_MAX_SIG_SIZE];
    size_t sigLen = sizeof(sig);
    byte* shortSig = NULL;

    XMEMSET(hash, 0x5a, sizeof(hash));
    ExpectNotNull(dsa = DSA_new());
    ExpectIntEQ(DSA_LoadDer(dsa, dsa_key_der_2048,
        (int)sizeof_dsa_key_der_2048), 1);
    ExpectNotNull(pkey = EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_DSA(pkey, dsa), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        DSA_free(dsa);
    }
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_sign(ctx, sig, &sigLen, hash, sizeof(hash)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_verify_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, sigLen, hash, sizeof(hash)),
        WOLFSSL_SUCCESS);

    ExpectNotNull(shortSig = (byte*)XMALLOC(sigLen - 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (shortSig != NULL)
        XMEMCPY(shortSig, sig, sigLen - 1);
    ExpectIntEQ(EVP_PKEY_verify(ctx, shortSig, sigLen - 1, hash,
        sizeof(hash)), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    XFREE(shortSig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    /* A valid signature and digest do not verify when the lengths given
     * leave part of them out. */
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, sigLen - 1, hash, sizeof(hash)),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(EVP_PKEY_verify(ctx, sig, sigLen, hash, sizeof(hash) - 1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_EVP_MD_rsa_signing(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)
    WOLFSSL_EVP_PKEY* privKey = NULL;
    WOLFSSL_EVP_PKEY* pubKey = NULL;
    WOLFSSL_EVP_PKEY_CTX* keyCtx = NULL;
    const char testData[] = "Hi There";
    WOLFSSL_EVP_MD_CTX mdCtx;
    WOLFSSL_EVP_MD_CTX mdCtxCopy;
    int ret;
    size_t checkSz = -1;
    int sz = 2048 / 8;
    const unsigned char* cp;
    const unsigned char* p;
    unsigned char check[2048/8];
    size_t i;
    int paddings[] = {
            RSA_PKCS1_PADDING,
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && defined(WC_RSA_PSS)
            RSA_PKCS1_PSS_PADDING,
#endif
    };


    cp = client_key_der_2048;
    ExpectNotNull((privKey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &cp,
                                                  sizeof_client_key_der_2048)));
    p = client_keypub_der_2048;
    ExpectNotNull((pubKey = wolfSSL_d2i_PUBKEY(NULL, &p,
                                               sizeof_client_keypub_der_2048)));

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    wolfSSL_EVP_MD_CTX_init(&mdCtxCopy);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData,
                                          (unsigned int)XSTRLEN(testData)), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
    ExpectIntEQ((int)checkSz, sz);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ((int)checkSz,sz);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_copy_ex(&mdCtxCopy, &mdCtx), 1);
    ExpectIntEQ(wolfSSL_EVP_MD_CTX_copy_ex(&mdCtxCopy, &mdCtx), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtxCopy);
    ExpectIntEQ(ret, 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                              NULL, pubKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData,
                                               (unsigned int)XSTRLEN(testData)),
                1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, check, checkSz), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData, 4), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
    ExpectIntEQ((int)checkSz, sz);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ((int)checkSz, sz);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData + 4,
                                      (unsigned int)XSTRLEN(testData) - 4), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ((int)checkSz, sz);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                              NULL, pubKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData, 4), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData + 4,
                                           (unsigned int)XSTRLEN(testData) - 4),
                1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, check, checkSz), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    /* Check all signing padding types */
    for (i = 0; i < sizeof(paddings)/sizeof(int); i++) {
        wolfSSL_EVP_MD_CTX_init(&mdCtx);
        ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, &keyCtx,
                wolfSSL_EVP_sha256(), NULL, privKey), 1);
        ExpectIntEQ(wolfSSL_EVP_PKEY_CTX_set_rsa_padding(keyCtx,
                paddings[i]), 1);
        ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData,
                (unsigned int)XSTRLEN(testData)), 1);
        checkSz = sizeof(check);
        ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
        ExpectIntEQ((int)checkSz, sz);
        checkSz = sizeof(check);
        ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
        ExpectIntEQ((int)checkSz,sz);
        ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
        ExpectIntEQ(ret, 1);

        wolfSSL_EVP_MD_CTX_init(&mdCtx);
        ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, &keyCtx,
                wolfSSL_EVP_sha256(), NULL, pubKey), 1);
        ExpectIntEQ(wolfSSL_EVP_PKEY_CTX_set_rsa_padding(keyCtx,
                paddings[i]), 1);
        ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData,
                (unsigned int)XSTRLEN(testData)), 1);
        ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, check, checkSz), 1);
        ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
        ExpectIntEQ(ret, 1);
    }

    wolfSSL_EVP_PKEY_free(pubKey);
    wolfSSL_EVP_PKEY_free(privKey);
#endif
    return EXPECT_RESULT();
}

/* Test RSA-PSS digital signature creation and verification */
int test_wc_RsaPSS_DigitalSignVerify(void)
{
    EXPECT_DECLS;

    /* Early FIPS did not support PSS. */
#if (!defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION > 2))) && \
    (!defined(HAVE_SELFTEST) || (defined(HAVE_SELFTEST_VERSION) && \
    (HAVE_SELFTEST_VERSION > 2))) && \
    !defined(NO_RSA) && defined(WC_RSA_PSS) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_KEY_GEN) && defined(WC_RSA_NO_PADDING) && \
    !defined(NO_SHA256)

    /* Test digest */
    const unsigned char test_digest[32] = {
        0x08, 0x09, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x00, 0x01,
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09
    };
    const unsigned int digest_len = sizeof(test_digest);

    /* Variables for RSA key generation and signature operations */
    EVP_PKEY_CTX *pkctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *sign_ctx = NULL;
    EVP_PKEY_CTX *verify_ctx = NULL;
    unsigned char signature[256+MAX_DER_DIGEST_ASN_SZ] = {0};
    size_t signature_len = sizeof(signature);
    int modulus_bits = 2048;

    /* Generate RSA key pair to avoid file dependencies */
    ExpectNotNull(pkctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL));
    ExpectIntEQ(EVP_PKEY_keygen_init(pkctx), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_keygen_bits(pkctx, modulus_bits), 1);
    ExpectIntEQ(EVP_PKEY_keygen(pkctx, &pkey), 1);

    /* Create signing context */
    ExpectNotNull(sign_ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_sign_init(sign_ctx), 1);

    /* Configure RSA-PSS parameters for signing. */
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(sign_ctx, RSA_PKCS1_PSS_PADDING),
        1);
    /* Default salt length matched hash so use 32 for SHA256 */
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_pss_saltlen(sign_ctx, 32), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_mgf1_md(sign_ctx, EVP_sha256()), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_signature_md(sign_ctx, EVP_sha256()), 1);

    /* Create the digital signature */
    ExpectIntEQ(EVP_PKEY_sign(sign_ctx, signature, &signature_len, test_digest,
                              digest_len), 1);
    ExpectIntGT((int)signature_len, 0);

    /* Create verification context */
    ExpectNotNull(verify_ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_verify_init(verify_ctx), 1);

    /* Configure RSA-PSS parameters for verification */
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(verify_ctx, RSA_PKCS1_PSS_PADDING),
        1);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_pss_saltlen(verify_ctx, 32), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_mgf1_md(verify_ctx, EVP_sha256()), 1);
    ExpectIntEQ(EVP_PKEY_CTX_set_signature_md(verify_ctx, EVP_sha256()), 1);

    /* Verify the digital signature */
    ExpectIntEQ(EVP_PKEY_verify(verify_ctx, signature, signature_len,
                                test_digest, digest_len), 1);

    /* Test with wrong digest to ensure verification fails (negative test) */
    {
        const unsigned char wrong_digest[32] = {
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 0x09, 0x00, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08, 0x09, 0x00, 0x01, 0x02
        };
        ExpectIntNE(EVP_PKEY_verify(verify_ctx, signature, signature_len,
                    wrong_digest, digest_len), 1);
    }

    /* Clean up */
    if (verify_ctx)
        EVP_PKEY_CTX_free(verify_ctx);
    if (sign_ctx)
        EVP_PKEY_CTX_free(sign_ctx);
    if (pkey)
        EVP_PKEY_free(pkey);
    if (pkctx)
        EVP_PKEY_CTX_free(pkctx);

#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_MD_ecc_signing(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)
    WOLFSSL_EVP_PKEY* privKey = NULL;
    WOLFSSL_EVP_PKEY* pubKey = NULL;
    const char testData[] = "Hi There";
    WOLFSSL_EVP_MD_CTX mdCtx;
    int ret;
    const unsigned char* cp;
    const unsigned char* p;
    unsigned char check[2048/8];
    size_t checkSz = sizeof(check);

    XMEMSET(check, 0, sizeof(check));

    cp = ecc_clikey_der_256;
    ExpectNotNull(privKey = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &cp,
                                                   sizeof_ecc_clikey_der_256));
    p = ecc_clikeypub_der_256;
    ExpectNotNull((pubKey = wolfSSL_d2i_PUBKEY(NULL, &p,
                                                sizeof_ecc_clikeypub_der_256)));

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData,
                                          (unsigned int)XSTRLEN(testData)), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
    ExpectIntEQ((int)checkSz, wolfSSL_EVP_PKEY_size(privKey));
    /* A buffer too small for the signature is an error. */
    checkSz = 8;
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 0);
    ExpectIntEQ((int)checkSz, 8);
    ExpectIntEQ(check[0], 0);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                              NULL, pubKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData,
                                               (unsigned int)XSTRLEN(testData)),
                1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, check, checkSz), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData, 4), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &checkSz), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(&mdCtx, testData + 4,
                                      (unsigned int)XSTRLEN(testData) - 4), 1);
    checkSz = sizeof(check);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, check, &checkSz), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                              NULL, pubKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData, 4), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyUpdate(&mdCtx, testData + 4,
                                           (unsigned int)XSTRLEN(testData) - 4),
                1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyFinal(&mdCtx, check, checkSz), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_PKEY_free(pubKey);
    wolfSSL_EVP_PKEY_free(privKey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_DigestSignFinal_ecc_size(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && !defined(NO_SHA256) && \
    defined(HAVE_ECC_BRAINPOOL) && \
    (defined(HAVE_ECC512) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 512 && FIPS_VERSION3_LT(6,0,0)
    WOLFSSL_EC_KEY* ecKey = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_MD_CTX mdCtx;
    size_t sigSz = 0;
    int ret;

    ExpectNotNull(ecKey = wolfSSL_EC_KEY_new_by_curve_name(
        NID_brainpoolP512r1));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ecKey), 1);
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign_EC_KEY(pkey, ecKey), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        wolfSSL_EC_KEY_free(ecKey);
    }

    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
        NULL, pkey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(&mdCtx, NULL, &sigSz), 1);
    /* r and s may need a leading zero and the SEQ length is two bytes. */
    ExpectIntEQ((int)sigSz, 137);
    ExpectIntEQ((int)sigSz, wolfSSL_EVP_PKEY_size(pkey));
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_EVP_DigestSign(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)
    WOLFSSL_EVP_PKEY* privKey = NULL;
    WOLFSSL_EVP_PKEY* pubKey = NULL;
    const unsigned char testData[] = "Hi There";
    WOLFSSL_EVP_MD_CTX mdCtx;
    int ret;
    const unsigned char* cp;
    const unsigned char* p;
    unsigned char sig[2048/8];
    size_t sigSz;

    cp = client_key_der_2048;
    ExpectNotNull((privKey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &cp,
                                                  sizeof_client_key_der_2048)));
    p = client_keypub_der_2048;
    ExpectNotNull((pubKey = wolfSSL_d2i_PUBKEY(NULL, &p,
                                               sizeof_client_keypub_der_2048)));

    /* One-shot sign: query size first */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    sigSz = 0;
    ExpectIntEQ(wolfSSL_EVP_DigestSign(&mdCtx, NULL, &sigSz, testData,
                                       (unsigned int)XSTRLEN((const char*)testData)), 1);
    ExpectIntGT((int)sigSz, 0);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    /* One-shot sign: actually produce the signature */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    sigSz = sizeof(sig);
    ExpectIntEQ(wolfSSL_EVP_DigestSign(&mdCtx, sig, &sigSz, testData,
                                       (unsigned int)XSTRLEN((const char*)testData)), 1);
    ExpectIntGT((int)sigSz, 0);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    /* One-shot verify */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL,
                wolfSSL_EVP_sha256(), NULL, pubKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerify(&mdCtx, sig, sigSz, testData,
                                         (unsigned int)XSTRLEN((const char*)testData)), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    /* One-shot sign + verify with NULL ctx should fail */
    ExpectIntEQ(wolfSSL_EVP_DigestSign(NULL, sig, &sigSz, testData,
                                       (unsigned int)XSTRLEN((const char*)testData)),
                WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_EVP_DigestVerify(NULL, sig, sigSz, testData,
                                         (unsigned int)XSTRLEN((const char*)testData)),
                WOLFSSL_FAILURE);

    wolfSSL_EVP_PKEY_free(pubKey);
    wolfSSL_EVP_PKEY_free(privKey);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_EVP_DigestSign_ecc(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)
    WOLFSSL_EVP_PKEY* privKey = NULL;
    WOLFSSL_EVP_PKEY* pubKey = NULL;
    const unsigned char testData[] = "ECC one-shot test";
    WOLFSSL_EVP_MD_CTX mdCtx;
    int ret;
    const unsigned char* cp;
    const unsigned char* p;
    unsigned char sig[256];
    size_t sigSz;

    cp = ecc_clikey_der_256;
    ExpectNotNull(privKey = wolfSSL_d2i_PrivateKey(EVP_PKEY_EC, NULL, &cp,
                                                   sizeof_ecc_clikey_der_256));
    p = ecc_clikeypub_der_256;
    ExpectNotNull((pubKey = wolfSSL_d2i_PUBKEY(NULL, &p,
                                                sizeof_ecc_clikeypub_der_256)));

    /* One-shot sign */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(&mdCtx, NULL, wolfSSL_EVP_sha256(),
                                                             NULL, privKey), 1);
    sigSz = sizeof(sig);
    ExpectIntEQ(wolfSSL_EVP_DigestSign(&mdCtx, sig, &sigSz, testData,
                                       (unsigned int)XSTRLEN((const char*)testData)), 1);
    ExpectIntGT((int)sigSz, 0);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    /* One-shot verify */
    wolfSSL_EVP_MD_CTX_init(&mdCtx);
    ExpectIntEQ(wolfSSL_EVP_DigestVerifyInit(&mdCtx, NULL,
                wolfSSL_EVP_sha256(), NULL, pubKey), 1);
    ExpectIntEQ(wolfSSL_EVP_DigestVerify(&mdCtx, sig, sigSz, testData,
                                         (unsigned int)XSTRLEN((const char*)testData)), 1);
    ret = wolfSSL_EVP_MD_CTX_cleanup(&mdCtx);
    ExpectIntEQ(ret, 1);

    wolfSSL_EVP_PKEY_free(pubKey);
    wolfSSL_EVP_PKEY_free(privKey);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_EVP_PKEY_encrypt(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    WOLFSSL_RSA* rsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;
    const char* in = "What is easy to do is easy not to do.";
    size_t inlen = XSTRLEN(in);
    size_t outEncLen = 0;
    byte*  outEnc = NULL;
    byte*  outDec = NULL;
    size_t outDecLen = 0;
    size_t rsaKeySz = 2048/8;  /* Bytes */
#if !defined(HAVE_FIPS) && defined(WC_RSA_NO_PADDING)
    byte*  inTmp = NULL;
    byte*  outEncTmp = NULL;
    byte*  outDecTmp = NULL;
#endif

    ExpectNotNull(outEnc = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (outEnc != NULL) {
        XMEMSET(outEnc, 0, rsaKeySz);
    }
    ExpectNotNull(outDec = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (outDec != NULL) {
        XMEMSET(outDec, 0, rsaKeySz);
    }

#ifdef HAVE_FIPS
    ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
#else
    ExpectNotNull(rsa = RSA_generate_key(2048, 3, NULL, NULL));
#endif
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_RSA(pkey, rsa), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        RSA_free(rsa);
    }
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_encrypt_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING),
        WOLFSSL_SUCCESS);

    /* Test pkey references count is decremented. pkey shouldn't be destroyed
     since ctx uses it.*/
    ExpectIntEQ(pkey->ref.count, 2);
    EVP_PKEY_free(pkey);
    ExpectIntEQ(pkey->ref.count, 1);

    /* Encrypt data */
    /* Check that we can get the required output buffer length by passing in a
     * NULL output buffer. */
    ExpectIntEQ(EVP_PKEY_encrypt(ctx, NULL, &outEncLen,
                            (const unsigned char*)in, inlen), WOLFSSL_SUCCESS);
    ExpectIntEQ(rsaKeySz, outEncLen);
    /* Now do the actual encryption. */
    ExpectIntEQ(EVP_PKEY_encrypt(ctx, outEnc, &outEncLen,
                            (const unsigned char*)in, inlen), WOLFSSL_SUCCESS);

    /* Decrypt data */
    ExpectIntEQ(EVP_PKEY_decrypt_init(ctx), WOLFSSL_SUCCESS);
    /* Check that we can get the required output buffer length by passing in a
     * NULL output buffer. */
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, NULL, &outDecLen, outEnc, outEncLen),
                                 WOLFSSL_SUCCESS);
    ExpectIntEQ(rsaKeySz, outDecLen);
    /* Now do the actual decryption. */
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, outDec, &outDecLen, outEnc, outEncLen),
                                 WOLFSSL_SUCCESS);

    ExpectIntEQ(XMEMCMP(in, outDec, outDecLen), 0);

#if !defined(HAVE_FIPS) && defined(WC_RSA_NO_PADDING)
    /* The input length must be the same size as the RSA key.*/
    ExpectNotNull(inTmp = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (inTmp != NULL) {
        XMEMSET(inTmp, 9, rsaKeySz);
    }
    ExpectNotNull(outEncTmp = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (outEncTmp != NULL) {
        XMEMSET(outEncTmp, 0, rsaKeySz);
   }
    ExpectNotNull(outDecTmp = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (outDecTmp != NULL) {
        XMEMSET(outDecTmp, 0, rsaKeySz);
    }
    ExpectIntEQ(EVP_PKEY_encrypt_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_encrypt(ctx, outEncTmp, &outEncLen, inTmp, rsaKeySz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_decrypt_init(ctx), WOLFSSL_SUCCESS);
    /* Still holds the plaintext length from the decrypt above. */
    outDecLen = rsaKeySz;
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, outDecTmp, &outDecLen, outEncTmp,
        outEncLen), WOLFSSL_SUCCESS);
    ExpectIntEQ(XMEMCMP(inTmp, outDecTmp, outDecLen), 0);
#endif
    EVP_PKEY_CTX_free(ctx);
    XFREE(outEnc, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(outDec, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#if !defined(HAVE_FIPS) && defined(WC_RSA_NO_PADDING)
    XFREE(inTmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(outEncTmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(outDecTmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
#endif
    return EXPECT_RESULT();
}

/* On input *outLen is the size of out, so a plaintext longer than that must be
 * refused rather than written out. */
int test_wolfSSL_EVP_PKEY_decrypt_outLen(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    WOLFSSL_RSA* rsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;
    const size_t rsaKeySz = 2048/8;  /* Bytes */
    const size_t bufSz = 32;         /* What the caller says it has room for */
    byte   in[200];                  /* Over bufSz, under the key size */
    byte*  enc = NULL;
    byte*  dec = NULL;
    size_t encLen = 2048/8;
    size_t decLen = 0;
    size_t i = 0;

    XMEMSET(in, 0x5a, sizeof(in));

    ExpectNotNull(enc = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (enc != NULL) {
        XMEMSET(enc, 0, rsaKeySz);
    }
    /* Only the first bufSz bytes are the caller's, the rest is a guard. */
    ExpectNotNull(dec = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (dec != NULL) {
        XMEMSET(dec, 0xa5, rsaKeySz);
    }

    ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_RSA(pkey, rsa), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        RSA_free(rsa);
    }
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    if (pkey != NULL) {
        EVP_PKEY_free(pkey);
    }

    ExpectIntEQ(EVP_PKEY_encrypt_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_encrypt(ctx, enc, &encLen, in, sizeof(in)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(encLen, rsaKeySz);

    ExpectIntEQ(EVP_PKEY_decrypt_init(ctx), WOLFSSL_SUCCESS);

    decLen = bufSz;
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, dec, &decLen, enc, encLen),
        WOLFSSL_FAILURE);
    if (dec != NULL) {
        for (i = 0; i < rsaKeySz; i++) {
            if (dec[i] != 0xa5)
                break;
        }
    }
    ExpectIntEQ(i, rsaKeySz);

    /* The same ciphertext decrypts once there is room for the plaintext. */
    decLen = rsaKeySz;
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, dec, &decLen, enc, encLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(decLen, sizeof(in));
    ExpectIntEQ(XMEMCMP(dec, in, sizeof(in)), 0);

    /* A ciphertext that does not decrypt fails rather than reporting a
     * length. */
    if (enc != NULL)
        enc[rsaKeySz / 2] = (byte)~enc[rsaKeySz / 2];
    decLen = rsaKeySz;
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, dec, &decLen, enc, encLen),
        WOLFSSL_FAILURE);

    EVP_PKEY_CTX_free(ctx);
    XFREE(enc, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(dec, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_encrypt_outLen(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    WOLFSSL_RSA* rsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;
    const size_t rsaKeySz = 2048/8;
    const size_t bufSz = 32;
    byte   in[200];
    byte*  enc = NULL;
    byte*  dec = NULL;
    size_t encLen = 2048/8;
    size_t decLen = 0;
    size_t i = 0;

    XMEMSET(in, 0x5a, sizeof(in));

    ExpectNotNull(enc = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (enc != NULL) {
        XMEMSET(enc, 0xa5, rsaKeySz);
    }
    ExpectNotNull(dec = (byte*)XMALLOC(rsaKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (dec != NULL) {
        XMEMSET(dec, 0, rsaKeySz);
    }

    ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(EVP_PKEY_assign_RSA(pkey, rsa), WOLFSSL_SUCCESS);
    if (EXPECT_FAIL()) {
        RSA_free(rsa);
    }
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    if (pkey != NULL) {
        EVP_PKEY_free(pkey);
    }

    ExpectIntEQ(EVP_PKEY_encrypt_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING),
        WOLFSSL_SUCCESS);

    encLen = bufSz;
    ExpectIntEQ(EVP_PKEY_encrypt(ctx, enc, &encLen, in, sizeof(in)),
        WOLFSSL_FAILURE);
    if (enc != NULL) {
        for (i = 0; i < rsaKeySz; i++) {
            if (enc[i] != 0xa5)
                break;
        }
    }
    ExpectIntEQ(i, rsaKeySz);

    encLen = rsaKeySz;
    ExpectIntEQ(EVP_PKEY_encrypt(ctx, enc, &encLen, in, sizeof(in)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(encLen, rsaKeySz);

    ExpectIntEQ(EVP_PKEY_decrypt_init(ctx), WOLFSSL_SUCCESS);
    decLen = rsaKeySz;
    ExpectIntEQ(EVP_PKEY_decrypt(ctx, dec, &decLen, enc, encLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(decLen, sizeof(in));
    ExpectIntEQ(XMEMCMP(dec, in, sizeof(in)), 0);

    EVP_PKEY_CTX_free(ctx);
    XFREE(enc, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(dec, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_derive(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || defined(WOLFSSL_OPENSSH)
#if (!defined(NO_DH) && defined(WOLFSSL_DH_EXTRA)) || defined(HAVE_ECC)
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char *skey = NULL;
    size_t skeylen;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY *peerkey = NULL;
    const unsigned char* key;

#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA)
    /* DH */
    key = dh_key_der_2048;
    ExpectNotNull((pkey = d2i_PrivateKey(EVP_PKEY_DH, NULL, &key,
        sizeof_dh_key_der_2048)));
    ExpectIntEQ(DH_generate_key(EVP_PKEY_get0_DH(pkey)), 1);
    key = dh_key_der_2048;
    ExpectNotNull((peerkey = d2i_PrivateKey(EVP_PKEY_DH, NULL, &key,
        sizeof_dh_key_der_2048)));
    ExpectIntEQ(DH_generate_key(EVP_PKEY_get0_DH(peerkey)), 1);
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), 1);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, peerkey), 1);
    ExpectIntEQ(EVP_PKEY_derive(ctx, NULL, &skeylen), 1);
    ExpectNotNull(skey = (unsigned char*)XMALLOC(skeylen, NULL,
        DYNAMIC_TYPE_OPENSSL));
    ExpectIntEQ(EVP_PKEY_derive(ctx, skey, &skeylen), 1);

    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    EVP_PKEY_free(peerkey);
    peerkey = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;
    XFREE(skey, NULL, DYNAMIC_TYPE_OPENSSL);
    skey = NULL;
#endif

#ifdef HAVE_ECC
    /* ECDH */
    key = ecc_clikey_der_256;
    ExpectNotNull((pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &key,
        sizeof_ecc_clikey_der_256)));
    key = ecc_clikeypub_der_256;
    ExpectNotNull((peerkey = d2i_PUBKEY(NULL, &key,
        sizeof_ecc_clikeypub_der_256)));
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), 1);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, peerkey), 1);
    ExpectIntEQ(EVP_PKEY_derive(ctx, NULL, &skeylen), 1);
    ExpectNotNull(skey = (unsigned char*)XMALLOC(skeylen, NULL,
        DYNAMIC_TYPE_OPENSSL));
    ExpectIntEQ(EVP_PKEY_derive(ctx, skey, &skeylen), 1);
    /* the context can be initialised again for another agreement */
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), 1);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, peerkey), 1);
    ExpectIntEQ(EVP_PKEY_derive(ctx, skey, &skeylen), 1);
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), 1);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peerkey);
    EVP_PKEY_free(pkey);
    XFREE(skey, NULL, DYNAMIC_TYPE_OPENSSL);
#endif /* HAVE_ECC */
#endif /* (!NO_DH && WOLFSSL_DH_EXTRA) || HAVE_ECC */
#endif /* OPENSSL_ALL || WOLFSSL_QT || WOLFSSL_OPENSSH */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_print_public(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_BIO)
    WOLFSSL_BIO* rbio = NULL;
    WOLFSSL_BIO* wbio = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    char line[256] = { 0 };
    char line1[256] = { 0 };
    int i = 0;

    /* test error cases */
    ExpectIntEQ( EVP_PKEY_print_public(NULL,NULL,0,NULL),0L);

    /*
     *  test RSA public key print
     *  in this test, pass '3' for indent
     */
#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_1024)

    ExpectNotNull(rbio = BIO_new_mem_buf( client_keypub_der_1024,
        sizeof_client_keypub_der_1024));

    ExpectNotNull(wolfSSL_d2i_PUBKEY_bio(rbio, &pkey));

    ExpectNotNull(wbio = BIO_new(BIO_s_mem()));

    ExpectIntEQ(EVP_PKEY_print_public(wbio, pkey,3,NULL),1);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "   RSA Public-Key: (1024 bit)\n");
    ExpectIntEQ(XSTRNCMP(line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "   Modulus:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "       00:bc:73:0e:a8:49:f3:74:a2:a9:ef:18:a5:da:55:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of modulus element*/
    for (i = 0; i < 8 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "   Exponent: 65537 (0x010001)\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);


    /* should reach EOF */
    ExpectIntLE(BIO_gets(wbio, line, sizeof(line)), 0);

    EVP_PKEY_free(pkey);
    pkey = NULL;
    BIO_free(rbio);
    BIO_free(wbio);
    rbio = NULL;
    wbio = NULL;

#endif  /* !NO_RSA && USE_CERT_BUFFERS_1024*/

    /*
     *  test DSA public key print
     */
#if !defined(NO_DSA) && defined(USE_CERT_BUFFERS_2048)
    ExpectNotNull(rbio = BIO_new_mem_buf( dsa_pub_key_der_2048,
        sizeof_dsa_pub_key_der_2048));

    ExpectNotNull(wolfSSL_d2i_PUBKEY_bio(rbio, &pkey));

    ExpectNotNull(wbio = BIO_new(BIO_s_mem()));

    ExpectIntEQ(EVP_PKEY_print_public(wbio, pkey,0,NULL),1);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "DSA Public-Key: (2048 bit)\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "pub:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1,
        "    00:C2:35:2D:EC:83:83:6C:73:13:9E:52:7C:74:C8:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of pub element*/
    for (i = 0; i < 17 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "P:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of P element*/
    for (i = 0; i < 18 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "Q:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of Q element*/
    for (i = 0; i < 3 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }
    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "G:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of G element*/
    for (i = 0; i < 18 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }
    /* should reach EOF */
    ExpectIntLE(BIO_gets(wbio, line, sizeof(line)), 0);

    EVP_PKEY_free(pkey);
    pkey = NULL;
    BIO_free(rbio);
    BIO_free(wbio);
    rbio = NULL;
    wbio = NULL;

#endif /* !NO_DSA && USE_CERT_BUFFERS_2048 */

    /*
     *  test ECC public key print
     */
#if defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)

    ExpectNotNull(rbio = BIO_new_mem_buf( ecc_clikeypub_der_256,
        sizeof_ecc_clikeypub_der_256));

    ExpectNotNull(wolfSSL_d2i_PUBKEY_bio(rbio, &pkey));

    ExpectNotNull(wbio = BIO_new(BIO_s_mem()));

    ExpectIntEQ(EVP_PKEY_print_public(wbio, pkey,0,NULL),1);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    ExpectStrEQ(line, "Public-Key: (256 bit)\n");

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "pub:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1,
            "    04:55:BF:F4:0F:44:50:9A:3D:CE:9B:B7:F0:C5:4D:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of pub element*/
    for (i = 0; i < 4 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "ASN1 OID: prime256v1\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "NIST CURVE: P-256\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);


    /* should reach EOF */
    ExpectIntLE(BIO_gets(wbio, line, sizeof(line)), 0);

    EVP_PKEY_free(pkey);
    pkey = NULL;
    BIO_free(rbio);
    BIO_free(wbio);
    rbio = NULL;
    wbio = NULL;

#endif /* HAVE_ECC && USE_CERT_BUFFERS_256 */

    /*
     *  test DH public key print
     */
#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && \
    defined(USE_CERT_BUFFERS_2048)

    ExpectNotNull(rbio = BIO_new_mem_buf( dh_pub_key_der_2048,
        sizeof_dh_pub_key_der_2048));

    ExpectNotNull(wolfSSL_d2i_PUBKEY_bio(rbio, &pkey));

    ExpectNotNull(wbio = BIO_new(BIO_s_mem()));

    ExpectIntEQ(EVP_PKEY_print_public(wbio, pkey,0,NULL), 1);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "DH Public-Key: (2048 bit)\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "public-key:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1,
        "    34:41:BF:E9:F2:11:BF:05:DB:B2:72:A8:29:CC:BD:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of public-key element*/
    for (i = 0; i < 17 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "prime:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1,
        "    00:D3:B2:99:84:5C:0A:4C:E7:37:CC:FC:18:37:01:\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* skip to the end of prime element*/
    for (i = 0; i < 17 ;i++) {
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    }

    ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
    strcpy(line1, "generator: 2 (0x02)\n");
    ExpectIntEQ(XSTRNCMP( line, line1, XSTRLEN(line1)), 0);

    /* should reach EOF */
    ExpectIntLE(BIO_gets(wbio, line, sizeof(line)), 0);

    EVP_PKEY_free(pkey);
    pkey = NULL;
    BIO_free(rbio);
    BIO_free(wbio);
    rbio = NULL;
    wbio = NULL;

#endif /* !NO_DH && WOLFSSL_DH_EXTRA && USE_CERT_BUFFERS_2048 */

    /*
     *  test Ed25519 public key print from a SubjectPublicKeyInfo
     */
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT) && \
    !defined(NO_CERTS)
    {
        WOLFSSL_X509* x509 = NULL;
        const unsigned char* p = ca_ed25519_cert;
        unsigned char spki[64];
        int spkiSz = (int)sizeof(spki);

        ExpectNotNull(x509 = wolfSSL_d2i_X509(NULL, &p,
            (int)sizeof_ca_ed25519_cert));
        ExpectIntEQ(wolfSSL_X509_get_pubkey_buffer(x509, spki, &spkiSz),
            WOLFSSL_SUCCESS);
        wolfSSL_X509_free(x509);
        p = spki;
        ExpectNotNull(wolfSSL_d2i_PUBKEY(&pkey, &p, spkiSz));
        ExpectNotNull(wbio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(EVP_PKEY_print_public(wbio, pkey, 2, NULL), 1);

        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
        ExpectStrEQ(line, "  ED25519 Public-Key:\n");
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
        ExpectStrEQ(line, "  pub:\n");
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
        ExpectStrEQ(line,
            "      42:3B:7A:F9:82:CF:F9:DF:19:DD:F3:F0:32:29:6D:\n");
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
        ExpectStrEQ(line,
            "      FA:FD:76:4F:68:C2:C2:E0:6C:47:AE:C2:55:68:AC:\n");
        ExpectIntGT(BIO_gets(wbio, line, sizeof(line)), 0);
        ExpectStrEQ(line, "      0D:4D\n");
        /* should reach EOF */
        ExpectIntLE(BIO_gets(wbio, line, sizeof(line)), 0);

        EVP_PKEY_free(pkey);
        pkey = NULL;
        BIO_free(wbio);
        wbio = NULL;
    }
#endif /* HAVE_ED25519 && HAVE_ED25519_KEY_IMPORT && !NO_CERTS */

    /*
     *  test Ed448 key holding only the private seed: no public key to print
     */
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
    {
        static const unsigned char seed[ED448_KEY_SIZE] = { 1 };

        ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_private_key(
            WC_EVP_PKEY_ED448, NULL, seed, sizeof(seed)));
        if (pkey != NULL) {
            ExpectNotNull(pkey->ed448);
            if (pkey->ed448 != NULL) {
                ExpectIntEQ(pkey->ed448->pubKeySet, 0);
            }
        }
        ExpectNotNull(wbio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(EVP_PKEY_print_public(wbio, pkey, 0, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_UNKNOWN));
        ExpectIntEQ(BIO_pending(wbio), 0);

        EVP_PKEY_free(pkey);
        pkey = NULL;
        BIO_free(wbio);
        wbio = NULL;
    }
#endif /* HAVE_ED448 && HAVE_ED448_KEY_IMPORT */

    /* to prevent "unused variable" warning */
    (void)pkey;
    (void)wbio;
    (void)rbio;
    (void)line;
    (void)line1;
    (void)i;
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_ed25519(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ED25519) && \
    defined(HAVE_ED25519_KEY_IMPORT)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;

    /* Known-valid Ed25519 public key matching server_ed25519_key. The bytes
     * are the raw 32-byte BIT STRING contents from
     * ./certs/ed25519/server-ed25519-key.der so the import succeeds even
     * under strict point-validation. */
    static const unsigned char rawPub[32] = {
        0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3,
        0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc, 0x4a, 0xfe,
        0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05,
        0xef, 0x5a, 0x41, 0x25, 0xce, 0x1b, 0x53, 0x78
    };

    /* SPKI wrapper around the same known-valid public key (the full
     * contents of ./certs/ed25519/server-ed25519-key.der). */
    static const unsigned char spkiPub[] = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3,
        0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc, 0x4a, 0xfe,
        0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05,
        0xef, 0x5a, 0x41, 0x25, 0xce, 0x1b, 0x53, 0x78
    };

    /* Exercise the WC_EVP_PKEY_ED25519 case in d2i_evp_pkey()
     * including the algId match for the PKCS#8 wrapper. */
    p = server_ed25519_key;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_ED25519, NULL,
        &p, (long)sizeof_server_ed25519_key));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED25519);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    p = spkiPub;
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &p, (long)sizeof(spkiPub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED25519);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    /* Exercise EVP_PKEY_new_raw_public_key to parse 32 raw BIT STRING bytes */
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
        WC_EVP_PKEY_ED25519, NULL, rawPub, sizeof(rawPub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED25519);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)
    {
        /* Reuse: after decoding an RSA key, reusing the same EVP_PKEY for
         * an Ed25519 SPKI must re-populate type and DER and release the
         * RSA object. */
        p = client_keypub_der_2048;
        ExpectNotNull(wolfSSL_d2i_PUBKEY(&pkey, &p,
            (long)sizeof_client_keypub_der_2048));
        ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_RSA);
        p = spkiPub;
        ExpectNotNull(wolfSSL_d2i_PUBKEY(&pkey, &p, (long)sizeof(spkiPub)));
        ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED25519);
        if (pkey != NULL) {
            /* The stored DER length is how far the Ed25519 decoder advanced
             * its index, which differs between the ASN template and
             * original implementations - only require that the previous RSA
             * DER (larger than the whole SPKI) was replaced. */
            ExpectIntGT(pkey->pkey_sz, 0);
            ExpectIntLE(pkey->pkey_sz, (int)sizeof(spkiPub));
            ExpectNull(wolfSSL_EVP_PKEY_get0_RSA(pkey));
        }
        wolfSSL_EVP_PKEY_free(pkey);
        pkey = NULL;
    }
#endif

    {
        static const unsigned char junk[16] = { 0 };
        const unsigned char* jp = junk;
        ExpectNull(wolfSSL_d2i_PUBKEY(NULL, &jp, (long)sizeof(junk)));
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CTX_use_PrivateKey_ed25519(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ED25519) && \
    defined(HAVE_ED25519_KEY_IMPORT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));

     /* Load the matching Ed25519 server cert */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, server_ed25519_cert,
        (long)sizeof_server_ed25519_cert, WOLFSSL_FILETYPE_ASN1),
        WOLFSSL_SUCCESS);

    /* Decode the Ed25519 private key as a WOLFSSL_EVP_PKEY */
    p = server_ed25519_key;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_ED25519, NULL,
        &p, (long)sizeof_server_ed25519_key));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED25519);

    /* Load the pkey and check for success */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey(ctx, pkey), WOLFSSL_SUCCESS);

    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_ed448(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ED448) && \
    defined(HAVE_ED448_KEY_IMPORT)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;

    /* Known-valid Ed448 public key: the raw 57-byte BIT STRING contents
     * from ./certs/ed448/server-ed448-key.der so the import succeeds even
     * under strict point-validation. */
    static const unsigned char rawPub[57] = {
        0x54, 0x81, 0x39, 0x01, 0xeb, 0x37, 0xd9, 0xa9,
        0x07, 0xcd, 0x01, 0xbc, 0x9d, 0x70, 0x16, 0xc2,
        0x2c, 0x2b, 0x75, 0x5b, 0x63, 0xdb, 0xee, 0x3a,
        0x2d, 0x44, 0x92, 0x46, 0xb4, 0x7b, 0x07, 0x03,
        0x4f, 0xa2, 0xae, 0x86, 0x86, 0xdc, 0x8b, 0x4b,
        0x2c, 0x7f, 0xe8, 0x6b, 0x14, 0x8d, 0x58, 0xdd,
        0x6d, 0xe7, 0x6f, 0x3a, 0x05, 0x95, 0xa8, 0xef,
        0x00
    };

    /* SPKI wrapper around the same known-valid public key (the full
     * contents of ./certs/ed448/server-ed448-key.der). */
    static const unsigned char spkiPub[] = {
        0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00,
        0x54, 0x81, 0x39, 0x01, 0xeb, 0x37, 0xd9, 0xa9,
        0x07, 0xcd, 0x01, 0xbc, 0x9d, 0x70, 0x16, 0xc2,
        0x2c, 0x2b, 0x75, 0x5b, 0x63, 0xdb, 0xee, 0x3a,
        0x2d, 0x44, 0x92, 0x46, 0xb4, 0x7b, 0x07, 0x03,
        0x4f, 0xa2, 0xae, 0x86, 0x86, 0xdc, 0x8b, 0x4b,
        0x2c, 0x7f, 0xe8, 0x6b, 0x14, 0x8d, 0x58, 0xdd,
        0x6d, 0xe7, 0x6f, 0x3a, 0x05, 0x95, 0xa8, 0xef,
        0x00
    };

    /* SPKI path. */
    p = spkiPub;
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &p, (long)sizeof(spkiPub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED448);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    /* Parse raw bytes */
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
        WC_EVP_PKEY_ED448, NULL, rawPub, sizeof(rawPub)));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_ED448);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif
    return EXPECT_RESULT();
}

/* Decoding into a caller-supplied EVP_PKEY must re-populate the object
 * (documented OpenSSL reuse semantics). An ML-DSA decode into a key that
 * previously held another key must not return success while leaving the
 * old key data in place. */
int test_wolfSSL_d2i_PUBKEY_mldsa_reuse(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_MLDSA) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_NO_ML_DSA_65) && \
    !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_FILESYSTEM)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;
    unsigned char* der44 = NULL;
    unsigned char* der65 = NULL;
    int der44Sz = 0;
    int der65Sz = 0;
    XFILE f = XBADFILE;

    ExpectNotNull(der44 = (unsigned char*)XMALLOC(2048, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(der65 = (unsigned char*)XMALLOC(2600, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((f = XFOPEN("./certs/mldsa/mldsa44_pub-spki.der", "rb"))
        != XBADFILE);
    ExpectIntGT(der44Sz = (int)XFREAD(der44, 1, 2048, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectTrue((f = XFOPEN("./certs/mldsa/mldsa65_pub-spki.der", "rb"))
        != XBADFILE);
    ExpectIntGT(der65Sz = (int)XFREAD(der65, 1, 2600, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

#ifdef HAVE_CURVE25519
    {
        /* Start from a raw X25519 key: the RSA decode below repurposes the
         * EVP_PKEY and must release the curve25519 object too. */
        static const unsigned char x25519Base[CURVE25519_PUB_KEY_SIZE] =
            { 9 };
        ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new_raw_public_key(
            WC_EVP_PKEY_X25519, NULL, x25519Base, sizeof(x25519Base)));
        ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_X25519);
    }
#endif

    /* Decode an RSA SPKI first so pkey holds a non-ML-DSA key. */
    p = client_keypub_der_2048;
    ExpectNotNull(wolfSSL_d2i_PUBKEY(&pkey, &p,
        (long)sizeof_client_keypub_der_2048));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_RSA);
#ifdef HAVE_CURVE25519
    if (pkey != NULL) {
        /* The X25519 object must have been released and detached when the
         * key was repurposed to RSA. */
        ExpectNull(pkey->curve25519);
    }
#endif

    /* Reuse the same EVP_PKEY for an ML-DSA SPKI and check the object was
     * re-populated with the new key. */
    p = der44;
    ExpectNotNull(wolfSSL_d2i_PUBKEY(&pkey, &p, (long)der44Sz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_DILITHIUM);
    if (pkey != NULL) {
        ExpectIntEQ(pkey->pkey_sz, der44Sz);
        ExpectNotNull(pkey->pkey.ptr);
        if (pkey->pkey.ptr != NULL) {
            ExpectIntEQ(XMEMCMP(pkey->pkey.ptr, der44, (size_t)der44Sz), 0);
        }
        /* The RSA object from the first decode must have been released
         * and detached when the key was repurposed. */
        ExpectNull(wolfSSL_EVP_PKEY_get0_RSA(pkey));
    }

    /* Reuse again with a different ML-DSA level: same type, new key data. */
    p = der65;
    ExpectNotNull(wolfSSL_d2i_PUBKEY(&pkey, &p, (long)der65Sz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_DILITHIUM);
    if (pkey != NULL) {
        ExpectIntEQ(pkey->pkey_sz, der65Sz);
        ExpectNotNull(pkey->pkey.ptr);
        if (pkey->pkey.ptr != NULL) {
            ExpectIntEQ(XMEMCMP(pkey->pkey.ptr, der65, (size_t)der65Sz), 0);
        }
    }

    wolfSSL_EVP_PKEY_free(pkey);
    XFREE(der65, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(der44, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Raw ML-DSA public key bytes must decode into an EVP_PKEY holding the
 * whole key. */
int test_wolfSSL_d2i_PUBKEY_mldsa_raw(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_MLDSA) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY) && !defined(WOLFSSL_NO_ML_DSA_44) && \
    !defined(NO_FILESYSTEM)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;
    const unsigned char* raw = NULL;
    unsigned char* der = NULL;
    int derSz = 0;
    XFILE f = XBADFILE;

    ExpectNotNull(der = (unsigned char*)XMALLOC(2048, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((f = XFOPEN("./certs/mldsa/mldsa44_pub-spki.der", "rb"))
        != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, 2048, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
    }
    /* The raw key is the tail of the SPKI BIT STRING. */
    ExpectIntGT(derSz, WC_MLDSA_44_PUB_KEY_SIZE);
    if (EXPECT_SUCCESS()) {
        raw = der + derSz - WC_MLDSA_44_PUB_KEY_SIZE;
    }

    p = raw;
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &p,
        (long)WC_MLDSA_44_PUB_KEY_SIZE));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_DILITHIUM);
#if defined(WC_ENABLE_ASYM_KEY_EXPORT) && !defined(WOLFSSL_MLDSA_NO_ASN1)
    /* Raw input is cached as SPKI DER. */
    if (pkey != NULL) {
        ExpectIntEQ(pkey->pkey_sz, derSz);
        ExpectNotNull(pkey->pkey.ptr);
        if (pkey->pkey.ptr != NULL) {
            ExpectIntEQ(XMEMCMP(pkey->pkey.ptr, der, (size_t)derSz), 0);
        }
    }
#endif

    wolfSSL_EVP_PKEY_free(pkey);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Typed d2i entry points for ML-DSA: a PKCS#8 key of another algorithm
 * and raw (non-DER) bytes must both be rejected; a matching PKCS#8
 * ML-DSA key must decode. */
int test_wolfSSL_d2i_PrivateKey_mldsa(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_MLDSA) && \
    defined(WOLFSSL_MLDSA_PRIVATE_KEY) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;
    unsigned char* mldsaDer = NULL;
    unsigned char* rsaDer = NULL;
    unsigned char* rawBlob = NULL;
    int mldsaSz = 0;
    int rsaSz = 0;
    XFILE f = XBADFILE;

    ExpectNotNull(mldsaDer = (unsigned char*)XMALLOC(4096, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(rsaDer = (unsigned char*)XMALLOC(2048, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    /* 2560 = ML-DSA-44 raw private key size */
    ExpectNotNull(rawBlob = (unsigned char*)XMALLOC(2560, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((f = XFOPEN("./certs/mldsa/mldsa44-key.der", "rb"))
        != XBADFILE);
    ExpectIntGT(mldsaSz = (int)XFREAD(mldsaDer, 1, 4096, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectTrue((f = XFOPEN("./certs/server-keyPkcs8.der", "rb")) != XBADFILE);
    ExpectIntGT(rsaSz = (int)XFREAD(rsaDer, 1, 2048, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* PKCS#8 ML-DSA private key decodes with the matching type. */
    p = mldsaDer;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_DILITHIUM, NULL,
        &p, (long)mldsaSz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_DILITHIUM);

    /* i2d must emit the full PKCS#8 wrapper (the parameter set only exists
     * in the AlgorithmIdentifier) so the output round-trips through d2i. */
    {
        WOLFSSL_EVP_PKEY* pkey2 = NULL;
        unsigned char* out = NULL;

        ExpectIntEQ(wolfSSL_i2d_PrivateKey(pkey, &out), mldsaSz);
        ExpectNotNull(out);
        if (out != NULL) {
            ExpectIntEQ(XMEMCMP(out, mldsaDer, (size_t)mldsaSz), 0);
            p = out;
            ExpectNotNull(pkey2 = wolfSSL_d2i_PrivateKey(
                WC_EVP_PKEY_DILITHIUM, NULL, &p, (long)mldsaSz));
            wolfSSL_EVP_PKEY_free(pkey2);
        }
        XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    }
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    /* PKCS#8 RSA key requested as ML-DSA is rejected by the algId check. */
    p = rsaDer;
    ExpectNull(wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_DILITHIUM, NULL, &p,
        (long)rsaSz));

    /* Raw (non-DER) private key bytes are rejected: d2i is a DER API, the
     * size-keyed raw import is for the auto-detect path only. Use genuine
     * raw bytes so the rejection is due to the format, not the contents. */
    {
        wc_MlDsaKey* mldsa = NULL;
        word32 idx = 0;
        word32 rawSz = 2560;
        int keyRet = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

        ExpectNotNull(mldsa = (wc_MlDsaKey*)XMALLOC(sizeof(*mldsa), NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(keyRet = wc_MlDsaKey_Init(mldsa, NULL, INVALID_DEVID), 0);
        PRIVATE_KEY_UNLOCK();
        ExpectIntEQ(wc_MlDsaKey_PrivateKeyDecode(mldsa, mldsaDer,
            (word32)mldsaSz, &idx), 0);
        ExpectIntEQ(wc_MlDsaKey_ExportPrivRaw(mldsa, rawBlob, &rawSz), 0);
        PRIVATE_KEY_LOCK();
        if (keyRet == 0) {
            wc_MlDsaKey_Free(mldsa);
        }
        XFREE(mldsa, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        p = rawBlob;
        ExpectNull(wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_DILITHIUM, NULL, &p,
            (long)rawSz));
    }

    /* Typed public-key entry point decodes an ML-DSA SPKI. Reuse the
     * mldsaDer buffer for the SPKI bytes. */
    {
        int spkiSz = 0;

        ExpectTrue((f = XFOPEN("./certs/mldsa/mldsa44_pub-spki.der", "rb"))
            != XBADFILE);
        ExpectIntGT(spkiSz = (int)XFREAD(mldsaDer, 1, 4096, f), 0);
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
        p = mldsaDer;
        ExpectNotNull(pkey = wolfSSL_d2i_PublicKey(WC_EVP_PKEY_DILITHIUM,
            NULL, &p, (long)spkiSz));
        ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_DILITHIUM);
        wolfSSL_EVP_PKEY_free(pkey);
        pkey = NULL;
    }

    XFREE(rawBlob, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(rsaDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(mldsaDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_x25519(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CURVE25519)
    EVP_PKEY* pkey = NULL;
    EVP_PKEY* peer = NULL;
    EVP_PKEY_CTX* genCtx = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    unsigned char rawPriv[32];
    unsigned char rawPub[32];
    unsigned char secretA[32];
    unsigned char secretB[32];
    size_t secretLen;
    int i;

    for (i = 0; i < 32; i++) {
        rawPriv[i] = (unsigned char)i;
        rawPub[i]  = (unsigned char)(0x40 + i);
    }

    /* Raw import with the correct length reports the X25519 type. */
    ExpectNotNull(pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, NULL, rawPub, sizeof(rawPub)));
    ExpectIntEQ(EVP_PKEY_id(pkey), EVP_PKEY_X25519);
    EVP_PKEY_free(pkey);
    pkey = NULL;

    ExpectNotNull(pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, NULL, rawPriv, sizeof(rawPriv)));
    ExpectIntEQ(EVP_PKEY_id(pkey), EVP_PKEY_X25519);

    /* X25519 is key-agreement only: signing must be rejected. */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntNE(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

    /* Wrong raw lengths are rejected. */
    ExpectNull(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, NULL, rawPub, 16));
    ExpectNull(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, NULL, rawPriv, 16));

    /* Generate two key pairs and confirm ECDH agreement is symmetric. This
     * also exercises the little-endian convention used on import/derive. */
    ExpectNotNull(genCtx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL));
    ExpectIntEQ(EVP_PKEY_keygen_init(genCtx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(genCtx, &pkey), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(genCtx, &peer), WOLFSSL_SUCCESS);
    EVP_PKEY_CTX_free(genCtx);
    genCtx = NULL;

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, peer), WOLFSSL_SUCCESS);
    secretLen = sizeof(secretA);
    ExpectIntEQ(EVP_PKEY_derive(ctx, secretA, &secretLen), WOLFSSL_SUCCESS);
    ExpectIntEQ((int)secretLen, 32);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(peer, NULL));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, pkey), WOLFSSL_SUCCESS);
    secretLen = sizeof(secretB);
    ExpectIntEQ(EVP_PKEY_derive(ctx, secretB, &secretLen), WOLFSSL_SUCCESS);
    ExpectIntEQ((int)secretLen, 32);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    ExpectIntEQ(XMEMCMP(secretA, secretB, 32), 0);

    EVP_PKEY_free(peer);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_x448(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CURVE448)
    EVP_PKEY* pkey = NULL;
    EVP_PKEY* peer = NULL;
    EVP_PKEY_CTX* genCtx = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    unsigned char rawPriv[56];
    unsigned char rawPub[56];
    unsigned char secretA[56];
    unsigned char secretB[56];
    size_t secretLen;
    int i;

    for (i = 0; i < 56; i++) {
        rawPriv[i] = (unsigned char)i;
        rawPub[i]  = (unsigned char)(0x40 + i);
    }

    /* Raw import with the correct length reports the X448 type. */
    ExpectNotNull(pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X448, NULL, rawPub, sizeof(rawPub)));
    ExpectIntEQ(EVP_PKEY_id(pkey), EVP_PKEY_X448);
    EVP_PKEY_free(pkey);
    pkey = NULL;

    ExpectNotNull(pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X448, NULL, rawPriv, sizeof(rawPriv)));
    ExpectIntEQ(EVP_PKEY_id(pkey), EVP_PKEY_X448);

    /* X448 is key-agreement only: signing must be rejected. */
    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntNE(EVP_PKEY_sign_init(ctx), WOLFSSL_SUCCESS);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    EVP_PKEY_free(pkey);
    pkey = NULL;

    /* Wrong raw lengths are rejected. */
    ExpectNull(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X448, NULL, rawPub, 16));
    ExpectNull(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X448, NULL, rawPriv, 16));

    /* Generate two key pairs and confirm ECDH agreement is symmetric. */
    ExpectNotNull(genCtx = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL));
    ExpectIntEQ(EVP_PKEY_keygen_init(genCtx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(genCtx, &pkey), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_keygen(genCtx, &peer), WOLFSSL_SUCCESS);
    EVP_PKEY_CTX_free(genCtx);
    genCtx = NULL;

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, peer), WOLFSSL_SUCCESS);
    secretLen = sizeof(secretA);
    ExpectIntEQ(EVP_PKEY_derive(ctx, secretA, &secretLen), WOLFSSL_SUCCESS);
    ExpectIntEQ((int)secretLen, 56);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = EVP_PKEY_CTX_new(peer, NULL));
    ExpectIntEQ(EVP_PKEY_derive_init(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, pkey), WOLFSSL_SUCCESS);
    secretLen = sizeof(secretB);
    ExpectIntEQ(EVP_PKEY_derive(ctx, secretB, &secretLen), WOLFSSL_SUCCESS);
    ExpectIntEQ((int)secretLen, 56);
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    ExpectIntEQ(XMEMCMP(secretA, secretB, 56), 0);

    EVP_PKEY_free(peer);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_EVP_PKEY_encoded_public_key(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && (defined(HAVE_ECC) || defined(HAVE_CURVE25519) || \
    defined(HAVE_CURVE448))
    /* Type-independent bad-argument handling. The deprecated tls_encodedpoint
     * names are macro aliases of these, so exercising one covers both. */
    {
        unsigned char* p = NULL;
        ExpectIntEQ((int)EVP_PKEY_get1_encoded_public_key(NULL, &p), 0);
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(NULL,
            (const unsigned char*)"abc", 3), 0);
    }

#ifdef HAVE_ECC
    {
        EC_KEY* ec1 = NULL;
        EC_KEY* ec2 = NULL;
        EVP_PKEY* pkey1 = NULL;
        EVP_PKEY* pkey2 = NULL;
        unsigned char* enc = NULL;
        unsigned char* enc2 = NULL;
        unsigned char* encTls = NULL;
        size_t encLen = 0;
        size_t encLen2 = 0;
        size_t encLenTls = 0;

        /* EVP_PKEY holding a generated P-256 key. */
        ExpectNotNull(ec1 = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        ExpectIntEQ(EC_KEY_generate_key(ec1), 1);
        ExpectNotNull(pkey1 = EVP_PKEY_new());
        ExpectIntEQ(EVP_PKEY_set1_EC_KEY(pkey1, ec1), 1);

        /* Bad arguments with a valid key. */
        ExpectIntEQ((int)EVP_PKEY_get1_encoded_public_key(pkey1, NULL), 0);
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(pkey1, NULL, 10), 0);
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(pkey1, enc, 0), 0);

        /* get1 returns the uncompressed point: 0x04 || X || Y == 65 bytes. */
        ExpectIntEQ((int)(encLen =
            EVP_PKEY_get1_encoded_public_key(pkey1, &enc)), 65);
        ExpectNotNull(enc);
        if (enc != NULL) {
            ExpectIntEQ(enc[0], 0x04);
        }

        /* Deprecated alias must produce identical output. */
        ExpectIntEQ((int)(encLenTls =
            EVP_PKEY_get1_tls_encodedpoint(pkey1, &encTls)), (int)encLen);
        ExpectBufEQ(encTls, enc, encLen);

        /* set1 into a second key with the same curve, then round-trip get1. */
        ExpectNotNull(ec2 = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        ExpectIntEQ(EC_KEY_generate_key(ec2), 1);
        ExpectNotNull(pkey2 = EVP_PKEY_new());
        ExpectIntEQ(EVP_PKEY_set1_EC_KEY(pkey2, ec2), 1);
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(pkey2, enc, encLen), 1);
        ExpectIntEQ((int)(encLen2 =
            EVP_PKEY_get1_encoded_public_key(pkey2, &enc2)), (int)encLen);
        ExpectBufEQ(enc2, enc, encLen);

        OPENSSL_free(enc);
        OPENSSL_free(enc2);
        OPENSSL_free(encTls);
        EC_KEY_free(ec1);
        EC_KEY_free(ec2);
        EVP_PKEY_free(pkey1);
        EVP_PKEY_free(pkey2);
    }

#ifndef WOLF_CRYPTO_CB_ONLY_ECC
    /* set1 must produce a peer key usable for ECDH, i.e. the internal wolfCrypt
     * key (consumed by EVP_PKEY_derive) is synced, not just the wire bytes. */
    {
        EC_KEY* aKey = NULL;
        EC_KEY* bKey = NULL;
        EC_KEY* pKey = NULL;
        EVP_PKEY* alice = NULL;
        EVP_PKEY* bob = NULL;
        EVP_PKEY* peer = NULL;
        EVP_PKEY_CTX* ctx = NULL;
        unsigned char* bobEnc = NULL;
        size_t bobEncLen = 0;
        unsigned char secretRef[80];
        unsigned char secret[80];
        size_t refLen = sizeof(secretRef);
        size_t secLen = sizeof(secret);

        ExpectNotNull(aKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        ExpectIntEQ(EC_KEY_generate_key(aKey), 1);
        ExpectNotNull(alice = EVP_PKEY_new());
        ExpectIntEQ(EVP_PKEY_set1_EC_KEY(alice, aKey), 1);

        ExpectNotNull(bKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        ExpectIntEQ(EC_KEY_generate_key(bKey), 1);
        ExpectNotNull(bob = EVP_PKEY_new());
        ExpectIntEQ(EVP_PKEY_set1_EC_KEY(bob, bKey), 1);

        /* Reference shared secret: alice + the real bob. */
        ExpectNotNull(ctx = EVP_PKEY_CTX_new(alice, NULL));
        ExpectIntEQ(EVP_PKEY_derive_init(ctx), 1);
        ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, bob), 1);
        ExpectIntEQ(EVP_PKEY_derive(ctx, secretRef, &refLen), 1);
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;

        /* Load bob's public point into a fresh peer key (using the deprecated
         * set name to also cover that alias). */
        ExpectIntGT((int)(bobEncLen =
            EVP_PKEY_get1_encoded_public_key(bob, &bobEnc)), 0);
        ExpectNotNull(pKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        ExpectIntEQ(EC_KEY_generate_key(pKey), 1);
        ExpectNotNull(peer = EVP_PKEY_new());
        ExpectIntEQ(EVP_PKEY_set1_EC_KEY(peer, pKey), 1);
        ExpectIntEQ(EVP_PKEY_set1_tls_encodedpoint(peer, bobEnc, bobEncLen), 1);

        /* Secret with the set1-loaded peer must match the reference. */
        ExpectNotNull(ctx = EVP_PKEY_CTX_new(alice, NULL));
        ExpectIntEQ(EVP_PKEY_derive_init(ctx), 1);
        ExpectIntEQ(EVP_PKEY_derive_set_peer(ctx, peer), 1);
        ExpectIntEQ(EVP_PKEY_derive(ctx, secret, &secLen), 1);
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;

        ExpectIntEQ((int)secLen, (int)refLen);
        ExpectBufEQ(secret, secretRef, refLen);

        OPENSSL_free(bobEnc);
        EC_KEY_free(aKey);
        EC_KEY_free(bKey);
        EC_KEY_free(pKey);
        EVP_PKEY_free(alice);
        EVP_PKEY_free(bob);
        EVP_PKEY_free(peer);
    }
#endif /* !WOLF_CRYPTO_CB_ONLY_ECC */
#endif /* HAVE_ECC */

#ifdef HAVE_CURVE25519
    {
        EVP_PKEY_CTX* genCtx = NULL;
        EVP_PKEY* pkey = NULL;
        EVP_PKEY* peer = NULL;
        unsigned char* enc = NULL;
        unsigned char* enc2 = NULL;
        unsigned char* encTls = NULL;
        size_t encLen = 0;
        size_t encLen2 = 0;
        size_t encLenTls = 0;

        ExpectNotNull(genCtx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL));
        ExpectIntEQ(EVP_PKEY_keygen_init(genCtx), 1);
        ExpectIntEQ(EVP_PKEY_keygen(genCtx, &pkey), 1);
        ExpectIntEQ(EVP_PKEY_keygen(genCtx, &peer), 1);
        EVP_PKEY_CTX_free(genCtx);
        genCtx = NULL;

        /* Raw X25519 public key is 32 bytes. */
        ExpectIntEQ((int)(encLen =
            EVP_PKEY_get1_encoded_public_key(pkey, &enc)), 32);
        ExpectNotNull(enc);

        /* Deprecated alias parity. */
        ExpectIntEQ((int)(encLenTls =
            EVP_PKEY_get1_tls_encodedpoint(pkey, &encTls)), (int)encLen);
        ExpectBufEQ(encTls, enc, encLen);

        /* set1 into the peer key and round-trip. */
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(peer, enc, encLen), 1);
        ExpectIntEQ((int)(encLen2 =
            EVP_PKEY_get1_encoded_public_key(peer, &enc2)), (int)encLen);
        ExpectBufEQ(enc2, enc, encLen);

        /* A failed set1 (wrong length) must leave the existing key intact. */
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(peer, enc, encLen - 1), 0);
        {
            unsigned char* enc3 = NULL;
            size_t encLen3 = 0;
            ExpectIntEQ((int)(encLen3 =
                EVP_PKEY_get1_encoded_public_key(peer, &enc3)), (int)encLen);
            ExpectBufEQ(enc3, enc, encLen);
            OPENSSL_free(enc3);
        }

        OPENSSL_free(enc);
        OPENSSL_free(enc2);
        OPENSSL_free(encTls);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
    }
#endif /* HAVE_CURVE25519 */

#ifdef HAVE_CURVE448
    {
        EVP_PKEY_CTX* genCtx = NULL;
        EVP_PKEY* pkey = NULL;
        EVP_PKEY* peer = NULL;
        unsigned char* enc = NULL;
        unsigned char* enc2 = NULL;
        size_t encLen = 0;
        size_t encLen2 = 0;

        ExpectNotNull(genCtx = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL));
        ExpectIntEQ(EVP_PKEY_keygen_init(genCtx), 1);
        ExpectIntEQ(EVP_PKEY_keygen(genCtx, &pkey), 1);
        ExpectIntEQ(EVP_PKEY_keygen(genCtx, &peer), 1);
        EVP_PKEY_CTX_free(genCtx);
        genCtx = NULL;

        /* Raw X448 public key is 56 bytes. */
        ExpectIntEQ((int)(encLen =
            EVP_PKEY_get1_encoded_public_key(pkey, &enc)), 56);
        ExpectNotNull(enc);

        /* set1 into the peer key and round-trip. */
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(peer, enc, encLen), 1);
        ExpectIntEQ((int)(encLen2 =
            EVP_PKEY_get1_encoded_public_key(peer, &enc2)), (int)encLen);
        ExpectBufEQ(enc2, enc, encLen);

        /* A failed set1 (wrong length) must leave the existing key intact. */
        ExpectIntEQ(EVP_PKEY_set1_encoded_public_key(peer, enc, encLen - 1), 0);
        {
            unsigned char* enc3 = NULL;
            size_t encLen3 = 0;
            ExpectIntEQ((int)(encLen3 =
                EVP_PKEY_get1_encoded_public_key(peer, &enc3)), (int)encLen);
            ExpectBufEQ(enc3, enc, encLen);
            OPENSSL_free(enc3);
        }

        OPENSSL_free(enc);
        OPENSSL_free(enc2);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
    }
#endif /* HAVE_CURVE448 */
#endif /* OPENSSL_EXTRA && (HAVE_ECC || HAVE_CURVE25519 || HAVE_CURVE448) */
    return EXPECT_RESULT();
}


int test_wolfSSL_d2i_PrivateKey_reuse_resets_state(void)
{
    EXPECT_DECLS;
/* wolfSSL_d2i_PrivateKey_EVP() and wolfSSL_PEM_write_bio_PKCS8PrivateKey() are
 * both OPENSSL_ALL, and the latter also needs PKCS#8 and a password based key
 * derivation. */
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS8) && !defined(NO_PWDBASED) && \
    defined(HAVE_ECC) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO) && defined(WOLFSSL_DER_TO_PEM)
    WOLFSSL_EVP_PKEY* pkey = NULL;
    unsigned char* rsaDer = NULL;
    unsigned char* eccDer = NULL;
    unsigned char* freshPem = NULL;
    const unsigned char* p = NULL;
    unsigned char* q = NULL;
    WOLFSSL_BIO* bio = NULL;
    char* pem = NULL;
    int rsaSz = 0;
    int eccSz = 0;
    int freshSz = 0;
    XFILE f = XBADFILE;

    ExpectNotNull(rsaDer = (unsigned char*)XMALLOC(4096, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(eccDer = (unsigned char*)XMALLOC(4096, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectTrue((f = XFOPEN("./certs/server-keyPkcs8.der", "rb")) != XBADFILE);
    ExpectIntGT(rsaSz = (int)XFREAD(rsaDer, 1, 4096, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectTrue((f = XFOPEN("./certs/ecc-key.der", "rb")) != XBADFILE);
    ExpectIntGT(eccSz = (int)XFREAD(eccDer, 1, 4096, f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* Baseline: decode the traditional ECC key into a new object and record
     * its PKCS#8 PEM. */
    q = eccDer;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey_EVP(NULL, &q, (long)eccSz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_EC);
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
    ExpectIntGT(freshSz = (int)wolfSSL_BIO_get_mem_data(bio, &pem), 0);
    ExpectNotNull(freshPem = (unsigned char*)XMALLOC((size_t)freshSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (freshPem != NULL && pem != NULL) {
        XMEMCPY(freshPem, pem, (size_t)freshSz);
    }
    wolfSSL_BIO_free(bio);
    bio = NULL;
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    /* A PKCS#8 RSA key records a non-zero pkcs8HeaderSz. */
    p = rsaDer;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_RSA, NULL, &p,
        (long)rsaSz));
    ExpectIntGT((int)pkey->pkcs8HeaderSz, 0);

    /* Reusing that object for the traditional ECC key must clear it, so the
     * re-encoded key is not sliced at the previous key's header offset. */
    q = eccDer;
    ExpectNotNull(wolfSSL_d2i_PrivateKey_EVP(&pkey, &q, (long)eccSz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), WC_EVP_PKEY_EC);
    ExpectIntEQ((int)pkey->pkcs8HeaderSz, 0);

    /* The reused object must encode exactly like the fresh one. */
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
    ExpectIntEQ((int)wolfSSL_BIO_get_mem_data(bio, &pem), freshSz);
    ExpectBufEQ(pem, freshPem, freshSz);

    wolfSSL_BIO_free(bio);
    wolfSSL_EVP_PKEY_free(pkey);
    XFREE(freshPem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(eccDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(rsaDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_CTX_use_PrivateKey() re-encodes the key already held by the EVP_PKEY
 * through PopulateRSAEvpPkeyDer(), which sizes its buffer from the unwrapped
 * PKCS#1 encoding while a PKCS#8 loaded key's cached DER carries the wrapper.
 * Under WOLFSSL_NO_REALLOC the old contents were copied into that smaller
 * buffer, so one call on a wrapped key overran it, with no key replacement.
 *
 * test_wolfSSL_EVP_PKEY_set1_shrinking_der() covers the same sink through
 * EVP_PKEY_set1_*; this covers the only other caller. The overrun needs a
 * sanitizer on a WOLFSSL_NO_REALLOC build to see; the sizes below hold either
 * way. WOLFSSL_KEY_TO_DER is required. */
int test_wolfSSL_CTX_use_PrivateKey_pkcs8_repopulate(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_KEY_TO_DER) && \
    defined(HAVE_PKCS8) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX*      ctx = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* in;
    byte*  buf = NULL;
    size_t bufSz = 0;
    int    wrappedSz = 0;

    ExpectIntEQ(load_file("./certs/server-keyPkcs8.der", &buf, &bufSz), 0);
    in = buf;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &in,
        (long)bufSz));
    /* Premise: without the wrapper the re-encode is the same size and the
     * shrink is never exercised. */
    ExpectIntGT((int)pkey->pkcs8HeaderSz, 0);
    ExpectIntGT(wrappedSz = wolfSSL_i2d_PrivateKey(pkey, NULL), 0);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey(ctx, pkey), WOLFSSL_SUCCESS);
    /* Exact: a dropped or stale wrapper shows up as a size mismatch. */
    ExpectIntEQ(wolfSSL_i2d_PrivateKey(pkey, NULL), wrappedSz);

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_CTX_free(ctx);
    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

/*
 * EVP_PKEY_set1_EC_KEY() with an EC_KEY with no group is rejected, leaving the
 * new pkey with no key. Readers of the pkey must then fail, not dereference
 * NULL.
 */
int test_wolfSSL_EVP_PKEY_set1_EC_KEY_no_group(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_ECC) && !defined(NO_BIO) && \
    !defined(NO_PWDBASED) && defined(HAVE_PKCS8)
    WOLFSSL_EC_KEY*   ec = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_BIO*      bio = NULL;

    ExpectNotNull(ec = wolfSSL_EC_KEY_new());
    /* Remove the empty group EC_KEY_new() makes. */
    if (ec != NULL) {
        wolfSSL_EC_GROUP_free(ec->group);
        ec->group = NULL;
    }
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    /* Rejected: there is no key. */
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, ec),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    /* Refused, not a crash. */
    ExpectIntEQ(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0,
        NULL, NULL), 0);
    /* And the encoding cannot be handed out either. */
    ExpectIntLE(wolfSSL_i2d_PrivateKey(pkey, NULL), 0);

    wolfSSL_BIO_free(bio);
    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_EC_KEY_free(ec);
#endif
    return EXPECT_RESULT();
}

/*
 * EVP_PKEY_set1_EC_KEY() rejects an EC_KEY with a group but no key yet, and
 * leaves the pkey holding the key it had. Setting a generated key afterwards
 * replaces it.
 */
int test_wolfSSL_EVP_PKEY_set1_EC_KEY_empty_use(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && !defined(NO_ECC256) && \
    !defined(NO_SHA256) && !defined(NO_BIO)
    WOLFSSL_EC_KEY*     ec = NULL;
    WOLFSSL_EC_KEY*     got = NULL;
    WOLFSSL_EC_KEY*     old = NULL;
    WOLFSSL_EVP_PKEY*   pkey = NULL;
    WOLFSSL_EVP_MD_CTX* md = NULL;
    const byte          msg[] = "message";
    byte                sig[128];
    size_t              sigSz;
    unsigned char*      der = NULL;
    unsigned char*      der2 = NULL;
    int                 derSz = 0;
    int                 derSz2 = 0;

    /* Start with a pkey that holds a real key. */
    ExpectNotNull(old = wolfSSL_EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(old), 1);
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, old), WOLFSSL_SUCCESS);
    ExpectIntGT(derSz = wolfSSL_i2d_PrivateKey(pkey, &der), 0);

    /* Setting an empty key is rejected. */
    ExpectNotNull(ec = wolfSSL_EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, ec),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* The pkey still holds the old key and its encoding. */
    ExpectPtrEq(got = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey), old);
    wolfSSL_EC_KEY_free(got);
    got = NULL;
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), EVP_PKEY_EC);
    ExpectIntEQ(derSz2 = wolfSSL_i2d_PrivateKey(pkey, &der2), derSz);
    if ((der != NULL) && (der2 != NULL) && (derSz2 == derSz)) {
        ExpectBufEQ(der2, der, derSz);
    }
    XFREE(der2, NULL, DYNAMIC_TYPE_OPENSSL);
    der2 = NULL;

    /* And it still signs with the old key. */
    ExpectNotNull(md = wolfSSL_EVP_MD_CTX_new());
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(md, NULL, wolfSSL_EVP_sha256(),
        NULL, pkey), WOLFSSL_SUCCESS);
    sigSz = sizeof(sig);
    ExpectIntEQ(wolfSSL_EVP_DigestSign(md, sig, &sigSz, msg, sizeof(msg)),
        WOLFSSL_SUCCESS);
    wolfSSL_EVP_MD_CTX_free(md);
    md = NULL;

    /* Setting the key the pkey already holds keeps it usable. */
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, old), WOLFSSL_SUCCESS);
    wolfSSL_EC_KEY_free(old);
    old = NULL;
    ExpectIntEQ(derSz2 = wolfSSL_i2d_PrivateKey(pkey, &der2), derSz);
    if ((der != NULL) && (der2 != NULL) && (derSz2 == derSz)) {
        ExpectBufEQ(der2, der, derSz);
    }
    XFREE(der2, NULL, DYNAMIC_TYPE_OPENSSL);
    der2 = NULL;

    /* With a key generated and set, the new key replaces the old one. */
    ExpectIntEQ(wolfSSL_EC_KEY_generate_key(ec), 1);
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_EC_KEY(pkey, ec), WOLFSSL_SUCCESS);
    ExpectPtrEq(got = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey), ec);
    wolfSSL_EC_KEY_free(got);
    got = NULL;
    ExpectIntGT(wolfSSL_i2d_PUBKEY(pkey, NULL), 0);
    ExpectNotNull(md = wolfSSL_EVP_MD_CTX_new());
    ExpectIntEQ(wolfSSL_EVP_DigestSignInit(md, NULL, wolfSSL_EVP_sha256(),
        NULL, pkey), WOLFSSL_SUCCESS);
    sigSz = sizeof(sig);
    ExpectIntEQ(wolfSSL_EVP_DigestSign(md, sig, &sigSz, msg, sizeof(msg)),
        WOLFSSL_SUCCESS);

    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    wolfSSL_EVP_MD_CTX_free(md);
    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_EC_KEY_free(old);
    wolfSSL_EC_KEY_free(ec);
#endif
    return EXPECT_RESULT();
}
