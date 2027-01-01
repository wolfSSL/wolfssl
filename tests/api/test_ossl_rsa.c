/* test_ossl_rsa.c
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

#include <wolfssl/openssl/rsa.h>
#include <wolfssl/openssl/pem.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_rsa.h>

/* Encrypted PEM keys use PBKDF1 with MD5.  The v7.0 service layer
 * allowlists the inner hash to the algorithms the module holds (fips.c
 * wc_PBKDF1_ex_fips()) and refuses MD5 outright; the v7.1+ taint-layer
 * module admits it with the non-approved indication (PBKDF1 is
 * non-approved as a whole), which the compat layer carries as success. */
#if defined(WC_FIPS_V7_PAIRING) && !defined(NO_MD5)
    /* The v7.0 pairing: indicator service layer without the taint layer. */
    #define PEM_ENC_RET 0
#elif FIPS_VERSION3_GE(7,0,0) && FIPS_VERSION3_LT(7,1,0) && \
    !defined(FIPS_NO_WRAPPERS) && !defined(NO_MD5)
    #define PEM_ENC_RET 0
#else
    #define PEM_ENC_RET 1
#endif

/*******************************************************************************
 * RSA OpenSSL compatibility API Testing
 ******************************************************************************/

int test_wolfSSL_RSA(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RSA* rsa = NULL;
    const BIGNUM *n = NULL;
    const BIGNUM *e = NULL;
    const BIGNUM *d = NULL;
    const BIGNUM *p = NULL;
    const BIGNUM *q = NULL;
    const BIGNUM *dmp1 = NULL;
    const BIGNUM *dmq1 = NULL;
    const BIGNUM *iqmp = NULL;

    ExpectNotNull(rsa = RSA_new());
    ExpectIntEQ(RSA_size(NULL), 0);
    ExpectIntEQ(RSA_size(rsa), 0);
    ExpectIntEQ(RSA_set0_key(rsa, NULL, NULL, NULL), 0);
    ExpectIntEQ(RSA_set0_crt_params(rsa, NULL, NULL, NULL), 0);
    ExpectIntEQ(RSA_set0_factors(rsa, NULL, NULL), 0);
#ifdef WOLFSSL_RSA_KEY_CHECK
    ExpectIntEQ(RSA_check_key(rsa), 0);
#endif

    RSA_free(rsa);
    rsa = NULL;
#ifdef HAVE_FIPS
    ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
#else
    ExpectNotNull(rsa = RSA_generate_key(2048, 3, NULL, NULL));
#endif
    ExpectIntEQ(RSA_size(rsa), 256);

#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GT(6,0,0)) && !defined(HAVE_SELFTEST)
    {
        /* Test setting only subset of parameters */
        RSA *rsa2 = NULL;
        unsigned char hash[SHA256_DIGEST_LENGTH];
        unsigned char signature[2048/8];
        unsigned int signatureLen = 0;
        BIGNUM* n2 = NULL;
        BIGNUM* e2 = NULL;
        BIGNUM* d2 = NULL;
        BIGNUM* p2 = NULL;
        BIGNUM* q2 = NULL;
        BIGNUM* dmp12 = NULL;
        BIGNUM* dmq12 = NULL;
        BIGNUM* iqmp2 = NULL;

        XMEMSET(hash, 0, sizeof(hash));
        RSA_get0_key(rsa, &n, &e, &d);
        RSA_get0_factors(rsa, &p, &q);
        RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);

        ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
            &signatureLen, rsa), 1);
        /* Quick sanity check */
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa), 1);

        /* Verifying */
        ExpectNotNull(n2 = BN_dup(n));
        ExpectNotNull(e2 = BN_dup(e));
        ExpectNotNull(p2 = BN_dup(p));
        ExpectNotNull(q2 = BN_dup(q));
        ExpectNotNull(dmp12 = BN_dup(dmp1));
        ExpectNotNull(dmq12 = BN_dup(dmq1));
        ExpectNotNull(iqmp2 = BN_dup(iqmp));

        ExpectNotNull(rsa2 = RSA_new());
        ExpectIntEQ(RSA_set0_key(rsa2, n2, e2, NULL), 1);
        if (EXPECT_SUCCESS()) {
            n2 = NULL;
            e2 = NULL;
        }
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa2), 1);
        ExpectIntEQ(RSA_set0_factors(rsa2, p2, q2), 1);
        if (EXPECT_SUCCESS()) {
            p2 = NULL;
            q2 = NULL;
        }
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa2), 1);
        ExpectIntEQ(RSA_set0_crt_params(rsa2, dmp12, dmq12, iqmp2), 1);
        if (EXPECT_SUCCESS()) {
            dmp12 = NULL;
            dmq12 = NULL;
            iqmp2 = NULL;
        }
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa2), 1);
        RSA_free(rsa2);
        rsa2 = NULL;

        BN_free(iqmp2);
        iqmp2 = NULL;
        BN_free(dmq12);
        dmq12 = NULL;
        BN_free(dmp12);
        dmp12 = NULL;
        BN_free(q2);
        q2 = NULL;
        BN_free(p2);
        p2 = NULL;
        BN_free(e2);
        e2 = NULL;
        BN_free(n2);
        n2 = NULL;

        ExpectNotNull(n2 = BN_dup(n));
        ExpectNotNull(e2 = BN_dup(e));
        ExpectNotNull(d2 = BN_dup(d));
        ExpectNotNull(p2 = BN_dup(p));
        ExpectNotNull(q2 = BN_dup(q));
        ExpectNotNull(dmp12 = BN_dup(dmp1));
        ExpectNotNull(dmq12 = BN_dup(dmq1));
        ExpectNotNull(iqmp2 = BN_dup(iqmp));

        /* Signing */
        XMEMSET(signature, 0, sizeof(signature));
        ExpectNotNull(rsa2 = RSA_new());
        ExpectIntEQ(RSA_set0_key(rsa2, n2, e2, d2), 1);
        if (EXPECT_SUCCESS()) {
            n2 = NULL;
            e2 = NULL;
            d2 = NULL;
        }
#if defined(WOLFSSL_SP_MATH) && !defined(RSA_LOW_MEM)
        /* SP is not support signing without CRT parameters. */
        ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
            &signatureLen, rsa2), 0);
        ExpectIntEQ(RSA_set0_factors(rsa2, p2, q2), 1);
        if (EXPECT_SUCCESS()) {
            p2 = NULL;
            q2 = NULL;
        }
        ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
            &signatureLen, rsa2), 0);
#else
        ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
            &signatureLen, rsa2), 1);
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa), 1);
        ExpectIntEQ(RSA_set0_factors(rsa2, p2, q2), 1);
        if (EXPECT_SUCCESS()) {
            p2 = NULL;
            q2 = NULL;
        }
        XMEMSET(signature, 0, sizeof(signature));
        ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
            &signatureLen, rsa2), 1);
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa), 1);
#endif
        ExpectIntEQ(RSA_set0_crt_params(rsa2, dmp12, dmq12, iqmp2), 1);
        if (EXPECT_SUCCESS()) {
            dmp12 = NULL;
            dmq12 = NULL;
            iqmp2 = NULL;
        }
        ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
            &signatureLen, rsa2), 1);
        ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
            signatureLen, rsa), 1);
        RSA_free(rsa2);
        rsa2 = NULL;

        BN_free(iqmp2);
        BN_free(dmq12);
        BN_free(dmp12);
        BN_free(q2);
        BN_free(p2);
        BN_free(d2);
        BN_free(e2);
        BN_free(n2);
    }
#endif

#ifdef WOLFSSL_RSA_KEY_CHECK
    ExpectIntEQ(RSA_check_key(NULL), 0);
    ExpectIntEQ(RSA_check_key(rsa), 1);
#endif

    /* sanity check */
    ExpectIntEQ(RSA_bits(NULL), 0);

    /* key */
    ExpectIntEQ(RSA_bits(rsa), 2048);
    RSA_get0_key(rsa, &n, &e, &d);
    ExpectPtrEq(rsa->n, n);
    ExpectPtrEq(rsa->e, e);
    ExpectPtrEq(rsa->d, d);
    n = NULL;
    e = NULL;
    d = NULL;
    ExpectNotNull(n = BN_new());
    ExpectNotNull(e = BN_new());
    ExpectNotNull(d = BN_new());
    ExpectIntEQ(RSA_set0_key(rsa, (BIGNUM*)n, (BIGNUM*)e, (BIGNUM*)d), 1);
    if (EXPECT_FAIL()) {
        BN_free((BIGNUM*)n);
        BN_free((BIGNUM*)e);
        BN_free((BIGNUM*)d);
    }
    ExpectPtrEq(rsa->n, n);
    ExpectPtrEq(rsa->e, e);
    ExpectPtrEq(rsa->d, d);
    ExpectIntEQ(RSA_set0_key(rsa, NULL, NULL, NULL), 1);
    ExpectIntEQ(RSA_set0_key(NULL, (BIGNUM*)n, (BIGNUM*)e, (BIGNUM*)d), 0);

    /* crt_params */
    RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);
    ExpectPtrEq(rsa->dmp1, dmp1);
    ExpectPtrEq(rsa->dmq1, dmq1);
    ExpectPtrEq(rsa->iqmp, iqmp);
    dmp1 = NULL;
    dmq1 = NULL;
    iqmp = NULL;
    ExpectNotNull(dmp1 = BN_new());
    ExpectNotNull(dmq1 = BN_new());
    ExpectNotNull(iqmp = BN_new());
    ExpectIntEQ(RSA_set0_crt_params(rsa, (BIGNUM*)dmp1, (BIGNUM*)dmq1,
        (BIGNUM*)iqmp), 1);
    if (EXPECT_FAIL()) {
        BN_free((BIGNUM*)dmp1);
        BN_free((BIGNUM*)dmq1);
        BN_free((BIGNUM*)iqmp);
    }
    ExpectPtrEq(rsa->dmp1, dmp1);
    ExpectPtrEq(rsa->dmq1, dmq1);
    ExpectPtrEq(rsa->iqmp, iqmp);
    ExpectIntEQ(RSA_set0_crt_params(rsa, NULL, NULL, NULL), 1);
    ExpectIntEQ(RSA_set0_crt_params(NULL, (BIGNUM*)dmp1, (BIGNUM*)dmq1,
        (BIGNUM*)iqmp), 0);
    RSA_get0_crt_params(NULL, NULL, NULL, NULL);
    RSA_get0_crt_params(rsa, NULL, NULL, NULL);
    RSA_get0_crt_params(NULL, &dmp1, &dmq1, &iqmp);
    ExpectNull(dmp1);
    ExpectNull(dmq1);
    ExpectNull(iqmp);

    /* factors */
    RSA_get0_factors(rsa, NULL, NULL);
    RSA_get0_factors(rsa, &p, &q);
    ExpectPtrEq(rsa->p, p);
    ExpectPtrEq(rsa->q, q);
    p = NULL;
    q = NULL;
    ExpectNotNull(p = BN_new());
    ExpectNotNull(q = BN_new());
    ExpectIntEQ(RSA_set0_factors(rsa, (BIGNUM*)p, (BIGNUM*)q), 1);
    if (EXPECT_FAIL()) {
        BN_free((BIGNUM*)p);
        BN_free((BIGNUM*)q);
    }
    ExpectPtrEq(rsa->p, p);
    ExpectPtrEq(rsa->q, q);
    ExpectIntEQ(RSA_set0_factors(rsa, NULL, NULL), 1);
    ExpectIntEQ(RSA_set0_factors(NULL, (BIGNUM*)p, (BIGNUM*)q), 0);
    RSA_get0_factors(NULL, NULL, NULL);
    RSA_get0_factors(NULL, &p, &q);
    ExpectNull(p);
    ExpectNull(q);

    ExpectIntEQ(BN_hex2bn(&rsa->n, "1FFFFF"), 1);
    ExpectIntEQ(RSA_bits(rsa), 21);
    RSA_free(rsa);
    rsa = NULL;

#if !defined(USE_FAST_MATH) || (FP_MAX_BITS >= (3072*2))
#ifdef HAVE_FIPS
    ExpectNotNull(rsa = RSA_generate_key(3072, WC_RSA_EXPONENT, NULL, NULL));
#else
    ExpectNotNull(rsa = RSA_generate_key(3072, 17, NULL, NULL));
#endif
    ExpectIntEQ(RSA_size(rsa), 384);
    ExpectIntEQ(RSA_bits(rsa), 3072);
    RSA_free(rsa);
    rsa = NULL;
#endif

    /* remove for now with odd key size until adjusting rsa key size check with
       wc_MakeRsaKey()
    ExpectNotNull(rsa = RSA_generate_key(2999, 65537, NULL, NULL));
    RSA_free(rsa);
    rsa = NULL;
    */

    ExpectNull(RSA_generate_key(-1, 3, NULL, NULL));
    ExpectNull(RSA_generate_key(RSA_MIN_SIZE - 1, 3, NULL, NULL));
    ExpectNull(RSA_generate_key(RSA_MAX_SIZE + 1, 3, NULL, NULL));
    ExpectNull(RSA_generate_key(2048, 0, NULL, NULL));


#if !defined(NO_FILESYSTEM) && !defined(NO_ASN)
    {
        byte buff[FOURK_BUF];
        byte der[FOURK_BUF];
        const char PrivKeyPemFile[] = "certs/client-keyEnc.pem";

        XFILE f = XBADFILE;
        int bytes = 0;

        /* test loading encrypted RSA private pem w/o password */
        ExpectTrue((f = XFOPEN(PrivKeyPemFile, "rb")) != XBADFILE);
        ExpectIntGT(bytes = (int)XFREAD(buff, 1, sizeof(buff), f), 0);
        if (f != XBADFILE)
            XFCLOSE(f);
        XMEMSET(der, 0, sizeof(der));
        /* test that error value is returned with no password */
        ExpectIntLT(wc_KeyPemToDer(buff, bytes, der, (word32)sizeof(der), ""),
            0);
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_DER(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_KEY_GEN) && !defined(NO_RSA) && defined(OPENSSL_EXTRA)
    RSA *rsa = NULL;
    int i;
    const unsigned char *buff = NULL;
    unsigned char *newBuff = NULL;

    struct tbl_s
    {
        const unsigned char *der;
        int sz;
    } tbl[] = {

#ifdef USE_CERT_BUFFERS_1024
        {client_key_der_1024, sizeof_client_key_der_1024},
        {server_key_der_1024, sizeof_server_key_der_1024},
#endif
#ifdef USE_CERT_BUFFERS_2048
        {client_key_der_2048, sizeof_client_key_der_2048},
        {server_key_der_2048, sizeof_server_key_der_2048},
#endif
        {NULL, 0}
    };

    /* Public Key DER */
    struct tbl_s pub[] = {
#ifdef USE_CERT_BUFFERS_1024
        {client_keypub_der_1024, sizeof_client_keypub_der_1024},
#endif
#ifdef USE_CERT_BUFFERS_2048
        {client_keypub_der_2048, sizeof_client_keypub_der_2048},
#endif
        {NULL, 0}
    };

    ExpectNull(d2i_RSAPublicKey(&rsa, NULL, pub[0].sz));
    buff = pub[0].der;
    ExpectNull(d2i_RSAPublicKey(&rsa, &buff, 1));
    ExpectNull(d2i_RSAPrivateKey(&rsa, NULL, tbl[0].sz));
    buff = tbl[0].der;
    ExpectNull(d2i_RSAPrivateKey(&rsa, &buff, 1));

    ExpectIntEQ(i2d_RSAPublicKey(NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    rsa = RSA_new();
    ExpectIntEQ(i2d_RSAPublicKey(rsa, NULL), 0);
    RSA_free(rsa);
    rsa = NULL;

    for (i = 0; tbl[i].der != NULL; i++)
    {
        /* d2i_RSAPublicKey should fail when given private key DER.
         * wc_RsaPublicKeyDecode correctly rejects private key format. */
        buff = tbl[i].der;
        ExpectNull(d2i_RSAPublicKey(&rsa, &buff, tbl[i].sz));
        ExpectNull(rsa);
    }
    for (i = 0; tbl[i].der != NULL; i++)
    {
        /* Passing in pointer results in pointer moving. */
        buff = tbl[i].der;
        ExpectNotNull(d2i_RSAPrivateKey(&rsa, &buff, tbl[i].sz));
        ExpectNotNull(rsa);
        RSA_free(rsa);
        rsa = NULL;
    }

    for (i = 0; pub[i].der != NULL; i++)
    {
        buff = pub[i].der;
        ExpectNotNull(d2i_RSAPublicKey(&rsa, &buff, pub[i].sz));
        ExpectNotNull(rsa);
        ExpectIntEQ(i2d_RSAPublicKey(rsa, NULL), pub[i].sz);
        newBuff = NULL;
        ExpectIntEQ(i2d_RSAPublicKey(rsa, &newBuff), pub[i].sz);
        ExpectNotNull(newBuff);
        ExpectIntEQ(XMEMCMP((void *)newBuff, (void *)pub[i].der, pub[i].sz), 0);
        XFREE((void *)newBuff, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        RSA_free(rsa);
        rsa = NULL;
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_print(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
   !defined(NO_STDIO_FILESYSTEM) && \
   !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
   !defined(NO_BIO) && defined(XFPRINTF)
    BIO *bio = NULL;
    WOLFSSL_RSA* rsa = NULL;

    ExpectNotNull(bio = BIO_new_fd(STDERR_FILENO, BIO_NOCLOSE));
    ExpectNotNull(rsa = RSA_new());

    ExpectIntEQ(RSA_print(NULL, rsa, 0), -1);
    ExpectIntEQ(RSA_print_fp(XBADFILE, rsa, 0), 0);
    ExpectIntEQ(RSA_print(bio, NULL, 0), -1);
    ExpectIntEQ(RSA_print_fp(stderr, NULL, 0), 0);
    /* Some very large number of indent spaces. */
    ExpectIntEQ(RSA_print(bio, rsa, 128), -1);
    /* RSA is empty. */
    ExpectIntEQ(RSA_print(bio, rsa, 0), 0);
    ExpectIntEQ(RSA_print_fp(stderr, rsa, 0), 0);

    RSA_free(rsa);
    rsa = NULL;
#ifdef HAVE_FIPS
    ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
#else
    ExpectNotNull(rsa = RSA_generate_key(2048, 3, NULL, NULL));
#endif

    ExpectIntEQ(RSA_print(bio, rsa, 0), 1);
    ExpectIntEQ(RSA_print(bio, rsa, 4), 1);
    ExpectIntEQ(RSA_print(bio, rsa, -1), 1);
    ExpectIntEQ(RSA_print_fp(stderr, rsa, 0), 1);
    ExpectIntEQ(RSA_print_fp(stderr, rsa, 4), 1);
    ExpectIntEQ(RSA_print_fp(stderr, rsa, -1), 1);

    BIO_free(bio);
    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_RSA_padding_add_PKCS1_PSS(void)
{
    EXPECT_DECLS;
#ifndef NO_RSA
#if defined(OPENSSL_ALL) && defined(WC_RSA_PSS) && !defined(WC_NO_RNG)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
/* These ask for the longest salt the modulus allows: 222 bytes here, once
 * long salts are compiled in.  FIPS 186-5 sec 5.4(g) caps the salt at the
 * hash length, so a v7 module must refuse it and a success is the defect.
 * Both halves of the test matter: without long salts the same request
 * resolves to the hash length and is accepted on any version. */
#if defined(WOLFSSL_PSS_LONG_SALT) && FIPS_VERSION3_GE(7,0,0)
    #define TEST_PSS_MAX_SALT_RESULT 0
#else
    #define TEST_PSS_MAX_SALT_RESULT 1
#endif
    RSA *rsa = NULL;
    const unsigned char *derBuf = client_key_der_2048;
    unsigned char em[256] = {0}; /* len = 2048/8 */
    /* Random data simulating a hash */
    const unsigned char mHash[WC_SHA256_DIGEST_SIZE] = {
        0x28, 0x6e, 0xfd, 0xf8, 0x76, 0xc7, 0x00, 0x3d, 0x91, 0x4e, 0x59, 0xe4,
        0x8e, 0xb7, 0x40, 0x7b, 0xd1, 0x0c, 0x98, 0x4b, 0xe3, 0x3d, 0xb3, 0xeb,
        0x6f, 0x8a, 0x3c, 0x42, 0xab, 0x21, 0xad, 0x28
    };

    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &derBuf, sizeof_client_key_der_2048));
    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(NULL, em, mHash, EVP_sha256(),
        RSA_PSS_SALTLEN_DIGEST), 0);
    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, NULL, mHash, EVP_sha256(),
        RSA_PSS_SALTLEN_DIGEST), 0);
    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, NULL, EVP_sha256(),
        RSA_PSS_SALTLEN_DIGEST), 0);
    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, mHash, NULL,
        RSA_PSS_SALTLEN_DIGEST), 0);
    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, mHash, EVP_sha256(), -5), 0);

    ExpectIntEQ(RSA_verify_PKCS1_PSS(NULL, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_MAX_SIGN), 0);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, NULL, EVP_sha256(), em,
        RSA_PSS_SALTLEN_MAX_SIGN), 0);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, NULL, em,
        RSA_PSS_SALTLEN_MAX_SIGN), 0);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), NULL,
        RSA_PSS_SALTLEN_MAX_SIGN), 0);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_MAX_SIGN), 0);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em, -5), 0);

    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, mHash, EVP_sha256(),
        RSA_PSS_SALTLEN_DIGEST), 1);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_DIGEST), 1);

    /* Negative test: a tampered PSS encoding must be rejected. Flip a byte in
     * the encoded message, confirm failure, then restore and re-verify. */
    em[0] ^= 0xFFU;
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_DIGEST), 0);
    em[0] ^= 0xFFU;
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_DIGEST), 1);

    /* Negative test: a tampered hash must be rejected by PSS verification. */
    {
        unsigned char badHash[WC_SHA256_DIGEST_SIZE];
        XMEMCPY(badHash, mHash, sizeof(badHash));
        badHash[0] ^= 0xFFU;
        ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, badHash, EVP_sha256(), em,
            RSA_PSS_SALTLEN_DIGEST), 0);
    }

    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, mHash, EVP_sha256(),
        RSA_PSS_SALTLEN_MAX_SIGN), TEST_PSS_MAX_SALT_RESULT);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_MAX_SIGN), TEST_PSS_MAX_SALT_RESULT);

    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, mHash, EVP_sha256(),
        RSA_PSS_SALTLEN_MAX), TEST_PSS_MAX_SALT_RESULT);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em,
        RSA_PSS_SALTLEN_MAX), TEST_PSS_MAX_SALT_RESULT);
#undef TEST_PSS_MAX_SALT_RESULT

    ExpectIntEQ(RSA_padding_add_PKCS1_PSS(rsa, em, mHash, EVP_sha256(), 10), 1);
    ExpectIntEQ(RSA_verify_PKCS1_PSS(rsa, mHash, EVP_sha256(), em, 10), 1);

    RSA_free(rsa);
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* OPENSSL_ALL && WC_RSA_PSS && !WC_NO_RNG*/
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_sign_sha3(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
#if defined(OPENSSL_ALL) && defined(WC_RSA_PSS) && !defined(WC_NO_RNG)
    RSA* rsa = NULL;
    const unsigned char *derBuf = client_key_der_2048;
    unsigned char sigRet[256] = {0};
    unsigned int sigLen = sizeof(sigRet);
    /* Random data simulating a hash */
    const unsigned char mHash[WC_SHA3_256_DIGEST_SIZE] = {
        0x28, 0x6e, 0xfd, 0xf8, 0x76, 0xc7, 0x00, 0x3d, 0x91, 0x4e, 0x59, 0xe4,
        0x8e, 0xb7, 0x40, 0x7b, 0xd1, 0x0c, 0x98, 0x4b, 0xe3, 0x3d, 0xb3, 0xeb,
        0x6f, 0x8a, 0x3c, 0x42, 0xab, 0x21, 0xad, 0x28
    };

    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &derBuf, sizeof_client_key_der_2048));
    ExpectIntEQ(RSA_sign(NID_sha3_256, mHash, sizeof(mHash), sigRet, &sigLen,
        rsa), 1);

    RSA_free(rsa);
#endif /* OPENSSL_ALL && WC_RSA_PSS && !WC_NO_RNG*/
#endif /* !NO_RSA && WOLFSSL_SHA3 && !WOLFSSL_NOSHA3_256*/
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_get0_key(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa = NULL;
    const BIGNUM* n = NULL;
    const BIGNUM* e = NULL;
    const BIGNUM* d = NULL;

    const unsigned char* der;
    int derSz;

#ifdef USE_CERT_BUFFERS_1024
    der = client_key_der_1024;
    derSz = sizeof_client_key_der_1024;
#elif defined(USE_CERT_BUFFERS_2048)
    der = client_key_der_2048;
    derSz = sizeof_client_key_der_2048;
#else
    der = NULL;
    derSz = 0;
#endif

    if (der != NULL) {
        RSA_get0_key(NULL, NULL, NULL, NULL);
        RSA_get0_key(rsa, NULL, NULL, NULL);
        RSA_get0_key(NULL, &n, &e, &d);
        ExpectNull(n);
        ExpectNull(e);
        ExpectNull(d);

        ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, derSz));
        ExpectNotNull(rsa);

        RSA_get0_key(rsa, NULL, NULL, NULL);
        RSA_get0_key(rsa, &n, NULL, NULL);
        ExpectNotNull(n);
        RSA_get0_key(rsa, NULL, &e, NULL);
        ExpectNotNull(e);
        RSA_get0_key(rsa, NULL, NULL, &d);
        ExpectNotNull(d);
        RSA_get0_key(rsa, &n, &e, &d);
        ExpectNotNull(n);
        ExpectNotNull(e);
        ExpectNotNull(d);

        RSA_free(rsa);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_meth(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa = NULL;
    RSA_METHOD *rsa_meth = NULL;

#ifdef WOLFSSL_KEY_GEN
#ifdef HAVE_FIPS
    ExpectNotNull(rsa = RSA_generate_key(2048, WC_RSA_EXPONENT, NULL, NULL));
#else
    ExpectNotNull(rsa = RSA_generate_key(2048, 3, NULL, NULL));
#endif
    RSA_free(rsa);
    rsa = NULL;
#else
    ExpectNull(rsa = RSA_generate_key(2048, 3, NULL, NULL));
#endif

    ExpectNotNull(RSA_get_default_method());

    wolfSSL_RSA_meth_free(NULL);

    ExpectNull(wolfSSL_RSA_meth_new(NULL, 0));

    ExpectNotNull(rsa_meth = RSA_meth_new("placeholder RSA method",
        RSA_METHOD_FLAG_NO_CHECK));

#ifndef NO_WOLFSSL_STUB
    ExpectIntEQ(RSA_meth_set_pub_enc(rsa_meth, NULL), 1);
    ExpectIntEQ(RSA_meth_set_pub_dec(rsa_meth, NULL), 1);
    ExpectIntEQ(RSA_meth_set_priv_enc(rsa_meth, NULL), 1);
    ExpectIntEQ(RSA_meth_set_priv_dec(rsa_meth, NULL), 1);
    ExpectIntEQ(RSA_meth_set_init(rsa_meth, NULL), 1);
    ExpectIntEQ(RSA_meth_set_finish(rsa_meth, NULL), 1);
    ExpectIntEQ(RSA_meth_set0_app_data(rsa_meth, NULL), 1);
#endif

    ExpectIntEQ(RSA_flags(NULL), 0);
    RSA_set_flags(NULL, RSA_FLAG_CACHE_PUBLIC);
    RSA_clear_flags(NULL, RSA_FLAG_CACHE_PUBLIC);
    ExpectIntEQ(RSA_test_flags(NULL, RSA_FLAG_CACHE_PUBLIC), 0);

    ExpectNotNull(rsa = RSA_new());
    /* No method set. */
    ExpectIntEQ(RSA_flags(rsa), 0);
    RSA_set_flags(rsa, RSA_FLAG_CACHE_PUBLIC);
    RSA_clear_flags(rsa, RSA_FLAG_CACHE_PUBLIC);
    ExpectIntEQ(RSA_test_flags(rsa, RSA_FLAG_CACHE_PUBLIC), 0);

    ExpectIntEQ(RSA_set_method(NULL, rsa_meth), 1);
    ExpectIntEQ(RSA_set_method(rsa, rsa_meth), 1);
    if (EXPECT_FAIL()) {
        wolfSSL_RSA_meth_free(rsa_meth);
    }
    ExpectNull(RSA_get_method(NULL));
    ExpectPtrEq(RSA_get_method(rsa), rsa_meth);
    ExpectIntEQ(RSA_flags(rsa), RSA_METHOD_FLAG_NO_CHECK);
    RSA_set_flags(rsa, RSA_FLAG_CACHE_PUBLIC);
    ExpectIntNE(RSA_test_flags(rsa, RSA_FLAG_CACHE_PUBLIC), 0);
    ExpectIntEQ(RSA_flags(rsa), RSA_FLAG_CACHE_PUBLIC |
                                RSA_METHOD_FLAG_NO_CHECK);
    RSA_clear_flags(rsa, RSA_FLAG_CACHE_PUBLIC);
    ExpectIntEQ(RSA_test_flags(rsa, RSA_FLAG_CACHE_PUBLIC), 0);
    ExpectIntNE(RSA_flags(rsa), RSA_FLAG_CACHE_PUBLIC);

    /* rsa_meth is freed here */
    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_verify(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
#ifndef NO_BIO
    XFILE fp = XBADFILE;
    RSA *pKey = NULL;
    RSA *pubKey = NULL;
    X509 *cert = NULL;
    const char *text = "Hello wolfSSL !";
    unsigned char hash[SHA256_DIGEST_LENGTH] = {0};
    unsigned char signature[2048/8] = {0};
    unsigned int signatureLength;
    byte *buf = NULL;
    BIO *bio = NULL;
    SHA256_CTX c;
    EVP_PKEY *evpPkey = NULL;
    EVP_PKEY *evpPubkey = NULL;
    long lsz = 0;
    size_t sz;

    /* generate hash */
    SHA256_Init(&c);
    SHA256_Update(&c, text, strlen(text));
    SHA256_Final(hash, &c);
#ifdef WOLFSSL_SMALL_STACK_CACHE
    /* workaround for small stack cache case */
    wc_Sha256Free((wc_Sha256*)&c);
#endif

    /* read private key file */
    ExpectTrue((fp = XFOPEN(svrKeyFile, "rb")) != XBADFILE);
    ExpectIntEQ(XFSEEK(fp, 0, XSEEK_END), 0);
    ExpectTrue((lsz = XFTELL(fp)) > 0);
    sz = (size_t)lsz;
    ExpectIntEQ(XFSEEK(fp, 0, XSEEK_SET), 0);
    ExpectNotNull(buf = (byte*)XMALLOC(sz, NULL, DYNAMIC_TYPE_FILE));
    ExpectIntEQ(XFREAD(buf, 1, sz, fp), sz);
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    /* read private key and sign hash data */
    ExpectNotNull(bio = BIO_new_mem_buf(buf, (int)sz));
    ExpectNotNull(evpPkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL));
    ExpectNotNull(pKey = EVP_PKEY_get1_RSA(evpPkey));
    ExpectIntEQ(RSA_sign(NID_sha256, hash, SHA256_DIGEST_LENGTH,
        signature, &signatureLength, pKey), SSL_SUCCESS);

    /* read public key and verify signed data */
    ExpectTrue((fp = XFOPEN(svrCertFile,"rb")) != XBADFILE);
    ExpectNotNull(cert = PEM_read_X509(fp, 0, 0, 0 ));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectNull(X509_get_pubkey(NULL));
    ExpectNotNull(evpPubkey = X509_get_pubkey(cert));
    ExpectNotNull(pubKey = EVP_PKEY_get1_RSA(evpPubkey));
    ExpectIntEQ(RSA_verify(NID_sha256, hash, SHA256_DIGEST_LENGTH, signature,
        signatureLength, pubKey), SSL_SUCCESS);

    /* Negative test: a tampered signature must be rejected. Flip a byte in the
     * signature, confirm verification fails, then restore it. */
    signature[0] ^= 0xFFU;
    ExpectIntEQ(RSA_verify(NID_sha256, hash, SHA256_DIGEST_LENGTH, signature,
        signatureLength, pubKey), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    signature[0] ^= 0xFFU;
    /* Sanity: the restored signature verifies again. */
    ExpectIntEQ(RSA_verify(NID_sha256, hash, SHA256_DIGEST_LENGTH, signature,
        signatureLength, pubKey), SSL_SUCCESS);

    /* Negative test: a tampered hash must be rejected (the encoded comparison
     * string differs). Flip a byte in the hash, confirm failure, then
     * restore it. */
    hash[0] ^= 0xFFU;
    ExpectIntEQ(RSA_verify(NID_sha256, hash, SHA256_DIGEST_LENGTH, signature,
        signatureLength, pubKey), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    hash[0] ^= 0xFFU;

    ExpectIntEQ(RSA_verify(NID_sha256, NULL, SHA256_DIGEST_LENGTH, NULL,
        signatureLength, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(RSA_verify(NID_sha256, NULL, SHA256_DIGEST_LENGTH, signature,
        signatureLength, pubKey), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(RSA_verify(NID_sha256, hash, SHA256_DIGEST_LENGTH, NULL,
        signatureLength, pubKey), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(RSA_verify(NID_sha256, hash, SHA256_DIGEST_LENGTH, signature,
        signatureLength, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));


    RSA_free(pKey);
    EVP_PKEY_free(evpPkey);
    RSA_free(pubKey);
    EVP_PKEY_free(evpPubkey);
    X509_free(cert);
    BIO_free(bio);
    XFREE(buf, NULL, DYNAMIC_TYPE_FILE);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO) && !defined(NO_SHA256) && !defined(WC_NO_RNG) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSL_NO_PEM)
#define TEST_RSA_THREADS
#define RSA_THREADS       4
#define RSA_THREAD_ROUNDS 200
#define RSA_FIRST_USE_ROUNDS 8
#ifdef WOLFSSL_CERT_GEN
    #define TEST_RSA_THREADS_X509
    #if defined(HAVE_CRL) && !defined(NO_ASN_TIME)
        #define TEST_RSA_THREADS_CRL
    #endif
#endif
#if defined(XFPRINTF) && !defined(NO_STDIO_FILESYSTEM)
    #define TEST_RSA_THREADS_PRINT
#endif
#if defined(WC_RSA_PSS) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_ASIO) || defined(WOLFSSL_HAPROXY) || \
    defined(WOLFSSL_NGINX)) && (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    #define TEST_RSA_THREADS_PSS
#endif
/* ASan before LLVM 18 and GCC 15 does not lock its allocator across fork(): a
 * child that uses a key can block for good on a lock another thread held. */
#if defined(__SANITIZE_ADDRESS__)
    #define TEST_RSA_ASAN
#elif defined(__has_feature)
    #if __has_feature(address_sanitizer)
        #define TEST_RSA_ASAN
    #endif
#endif
#if defined(TEST_RSA_ASAN) && (defined(__clang__) ? (__clang_major__ < 18) : \
    (!defined(__GNUC__) || (__GNUC__ < 15)))
    #define TEST_RSA_NO_FORK_ALLOC
    /* The child did not use the key: only a failure in the parent counts. */
    #define TEST_RSA_FORK_RESULT() \
        (EXPECT_SUCCESS() ? TEST_SKIPPED : EXPECT_RESULT())
#endif
/* Without the fork handlers a lock held by another thread stays held. */
#if defined(WC_RNG_LOCK_ATFORK) && !defined(__STRICT_ANSI__)
    #define TEST_RSA_THREADS_FORK
    #define RSA_FORKS 20
    #include <signal.h>
    #include <time.h>
    #include <unistd.h>
    #include <sys/wait.h>
    /* Async hands a key with a devId to the async device, not to software. */
    #if defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_ASYNC_CRYPT)
        #define TEST_RSA_THREADS_FORK_GATE
        #define RSA_GATE_DEVID 0x6a7e
        /* Fil-C has pthread_cancel() fail with ENOSYS. */
        #if defined(PTHREAD_CANCEL_DISABLE) && !defined(__FILC__)
            #define TEST_RSA_THREADS_FORK_CANCEL
        #endif
        /* Without atomics a fork only polls a busy key, and the flags these
         * tests share between threads would race. */
        #ifndef WOLFSSL_NO_ATOMICS
            #define TEST_RSA_THREADS_FORK_ATOMIC
        #endif
        #include <wolfssl/wolfcrypt/cryptocb.h>
        #if defined(WC_RNG_SEED_CB) && defined(HAVE_HASHDRBG)
            #define TEST_RSA_THREADS_FORK_SEED
            #define RSA_SEED_DEVID 0x5eed
        #endif
    #endif
#endif
/* A crypto callback holds the key's lock while its thread is cancelled, then
 * falls back to software RSA. */
#if defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID)) && defined(WOLFSSL_PTHREADS) && \
    !defined(USE_WINDOWS_API) && defined(PTHREAD_CANCEL_DISABLE) && \
    !defined(__FILC__) && !defined(WOLFSSL_NO_ATOMICS) && \
    !defined(__STRICT_ANSI__)
    #define TEST_RSA_THREADS_CANCEL
    #define RSA_CANCEL_DEVID 0xca9c
    #include <time.h>
    #include <unistd.h>
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

typedef struct RsaThreadData {
    RSA* rsa;
    const unsigned char* hash;
    const unsigned char* sig;
    const unsigned char* der;
#ifdef TEST_RSA_THREADS_PRINT
    XFILE fp;
#endif
#ifdef TEST_RSA_THREADS_FORK
    wolfSSL_Atomic_Int* stop;
#endif
#ifdef TEST_RSA_THREADS_X509
    WOLFSSL_EVP_PKEY* pkey;
    WOLFSSL_X509* x509;
#endif
#ifdef TEST_RSA_THREADS_CRL
    WOLFSSL_X509_CRL* crl;
#endif
#ifdef TEST_RSA_THREADS_CANCEL
    unsigned char* out;
#endif
    unsigned int sigLen;
    int derSz;
    int wrap;
    int external;
    int ok;
} RsaThreadData;

/* Round trip msg through public encrypt and private decrypt, and through
 * private encrypt and public decrypt; an invalid ciphertext fails. */
static int test_RSA_thread_crypt(RSA* rsa, const unsigned char* msg)
{
    unsigned char enc[2048 / 8];
    unsigned char dec[2048 / 8];
    int ok;

    ok = (RSA_public_encrypt(SHA256_DIGEST_LENGTH, msg, enc, rsa,
            RSA_PKCS1_PADDING) == (int)sizeof(enc)) &&
         (RSA_private_decrypt((int)sizeof(enc), enc, dec, rsa,
            RSA_PKCS1_PADDING) == SHA256_DIGEST_LENGTH) &&
         (XMEMCMP(dec, msg, SHA256_DIGEST_LENGTH) == 0);
    if (ok) {
        /* Zero decrypts to zero, never a valid PKCS #1 v1.5 block. */
        XMEMSET(enc, 0, sizeof(enc));
        ok = (RSA_private_decrypt((int)sizeof(enc), enc, dec, rsa,
            RSA_PKCS1_PADDING) <= 0);
    }
    if (ok) {
        ok = (RSA_private_encrypt(SHA256_DIGEST_LENGTH, msg, enc, rsa,
                RSA_PKCS1_PADDING) == (int)sizeof(enc)) &&
             (RSA_public_decrypt((int)sizeof(enc), enc, dec, rsa,
                RSA_PKCS1_PADDING) == SHA256_DIGEST_LENGTH) &&
             (XMEMCMP(dec, msg, SHA256_DIGEST_LENGTH) == 0);
    }
    return ok;
}

static THREAD_RETURN WOLFSSL_THREAD test_RSA_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    unsigned char bad[2048 / 8];
    unsigned char sig[2048 / 8];
    unsigned int sigLen;
    int ok = (data->sigLen == sizeof(bad));
    int i;

    if (ok) {
        XMEMCPY(bad, data->sig, sizeof(bad));
        bad[sizeof(bad) - 1] ^= 0x01;
    }
    for (i = 0; ok && (i < RSA_THREAD_ROUNDS); i++) {
        ok = (RSA_verify(NID_sha256, data->hash, SHA256_DIGEST_LENGTH,
                data->sig, data->sigLen, data->rsa) == 1) &&
             (RSA_verify(NID_sha256, data->hash, SHA256_DIGEST_LENGTH,
                bad, data->sigLen, data->rsa) != 1);
        if (ok && ((i % 16) == 0)) {
            sigLen = sizeof(sig);
            ok = (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig,
                    &sigLen, data->rsa) == 1) &&
                 (sigLen == data->sigLen) &&
                 (XMEMCMP(sig, data->sig, sigLen) == 0);
        }
        if (ok && ((i % 16) == 8)) {
            ok = test_RSA_thread_crypt(data->rsa, data->hash);
        }
    /* v7.0.0-user-space checks the supplied private exponent against the
     * canonical range verbatim, refusing legacy phi(n)-based keys like
     * this one; that line is frozen, so the arm is skipped there. */
    #if defined(WOLFSSL_RSA_KEY_CHECK) && \
        !(defined(HAVE_FIPS) && FIPS_VERSION_EQ(7,0))
        if (ok && ((i % 16) == 4)) {
            ok = (RSA_check_key(data->rsa) == 1);
        }
    #endif
    #ifdef TEST_RSA_THREADS_X509
        if (ok && ((i % 16) == 12)) {
            ok = (wolfSSL_X509_sign(data->x509, data->pkey,
                wolfSSL_EVP_sha256()) > 0);
        }
    #endif
    #ifdef TEST_RSA_THREADS_CRL
        if (ok && ((i % 16) == 14)) {
            ok = (wolfSSL_X509_CRL_sign(data->crl, data->pkey,
                wolfSSL_EVP_sha256()) == WOLFSSL_SUCCESS);
        }
    #endif
    }
    data->ok = ok;
    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* Copy rsa by setting the fields of a new object, as OpenSSL 1.0 code does, so
 * the wolfCrypt key is only set when the copy is first used. */
static RSA* test_RSA_field_copy(const RSA* rsa)
{
    RSA* copy = RSA_new();

    if (copy != NULL) {
        copy->n = BN_dup(rsa->n);
        copy->e = BN_dup(rsa->e);
        copy->d = BN_dup(rsa->d);
        copy->p = BN_dup(rsa->p);
        copy->q = BN_dup(rsa->q);
        copy->dmp1 = BN_dup(rsa->dmp1);
        copy->dmq1 = BN_dup(rsa->dmq1);
        copy->iqmp = BN_dup(rsa->iqmp);
        if ((copy->n == NULL) || (copy->e == NULL) || (copy->d == NULL) ||
                (copy->p == NULL) || (copy->q == NULL) ||
                (copy->dmp1 == NULL) || (copy->dmq1 == NULL) ||
                (copy->iqmp == NULL)) {
            RSA_free(copy);
            copy = NULL;
        }
    }
    return copy;
}

static THREAD_RETURN WOLFSSL_THREAD test_RSA_first_use_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    unsigned char* der = NULL;
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    int ok = 1;

    if (data->der != NULL) {
        ok = (i2d_RSAPrivateKey(data->rsa, &der) == data->derSz) &&
            (XMEMCMP(der, data->der, (size_t)data->derSz) == 0);
        XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    }
    if (ok && data->wrap) {
        pkey = wolfSSL_EVP_PKEY_new();
        ok = (pkey != NULL) &&
            (wolfSSL_EVP_PKEY_set1_RSA(pkey, data->rsa) == WOLFSSL_SUCCESS);
    }
    data->ok = ok && (RSA_size(data->rsa) == (int)sizeof(sig)) &&
        (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig, &sigLen,
            data->rsa) == 1) &&
        (sigLen == data->sigLen) && (XMEMCMP(sig, data->sig, sigLen) == 0);
    wolfSSL_EVP_PKEY_free(pkey);
    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* Copy rsa with the set functions, which set the wolfCrypt key only, so the
 * fields are set from it again when the copy is printed or PSS padded. */
static RSA* test_RSA_set0_copy(const RSA* rsa)
{
    RSA* copy = RSA_new();
    BIGNUM* n = BN_dup(rsa->n);
    BIGNUM* e = BN_dup(rsa->e);
    BIGNUM* d = BN_dup(rsa->d);
    BIGNUM* p = BN_dup(rsa->p);
    BIGNUM* q = BN_dup(rsa->q);
    BIGNUM* dmp1 = BN_dup(rsa->dmp1);
    BIGNUM* dmq1 = BN_dup(rsa->dmq1);
    BIGNUM* iqmp = BN_dup(rsa->iqmp);
    int ok;

    ok = (copy != NULL) && (n != NULL) && (e != NULL) && (d != NULL) &&
        (p != NULL) && (q != NULL) && (dmp1 != NULL) && (dmq1 != NULL) &&
        (iqmp != NULL);
    if (ok && (RSA_set0_key(copy, n, e, d) == 1)) {
        n = e = d = NULL;
    }
    else {
        ok = 0;
    }
    if (ok && (RSA_set0_factors(copy, p, q) == 1)) {
        p = q = NULL;
    }
    else {
        ok = 0;
    }
    if (ok && (RSA_set0_crt_params(copy, dmp1, dmq1, iqmp) == 1)) {
        dmp1 = dmq1 = iqmp = NULL;
    }
    else {
        ok = 0;
    }
    BN_free(iqmp);
    BN_free(dmq1);
    BN_free(dmp1);
    BN_free(q);
    BN_free(p);
    BN_free(d);
    BN_free(e);
    BN_free(n);
    if (!ok) {
        RSA_free(copy);
        copy = NULL;
    }
    return copy;
}

static THREAD_RETURN WOLFSSL_THREAD test_RSA_set0_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    int ok = 1;

    if (!data->external) {
        ok = (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig,
                &sigLen, data->rsa) == 1) &&
             (sigLen == data->sigLen) && (XMEMCMP(sig, data->sig, sigLen) == 0);
    }
#ifdef TEST_RSA_THREADS_PRINT
    if (ok && data->external) {
        ok = (RSA_print_fp(data->fp, data->rsa, 0) == 1);
    }
#endif
#ifdef TEST_RSA_THREADS_PSS
    if (ok && data->external) {
        ok = (RSA_padding_add_PKCS1_PSS(data->rsa, sig, data->hash,
                EVP_sha256(), RSA_PSS_SALTLEN_DIGEST) == 1) &&
             (RSA_verify_PKCS1_PSS(data->rsa, data->hash, EVP_sha256(), sig,
                RSA_PSS_SALTLEN_DIGEST) == 1);
    }
#endif
    data->ok = ok;
    WOLFSSL_RETURN_FROM_THREAD(0);
}

#ifdef TEST_RSA_THREADS_CANCEL
static wolfSSL_Atomic_Int test_RSA_cancelStage =
    WOLFSSL_ATOMIC_INITIALIZER(0);

/* nanosleep() is a cancellation point. */
static void test_RSA_cancel_sleep_ms(long ms)
{
    struct timespec t;

    t.tv_sec = ms / 1000;
    t.tv_nsec = (ms % 1000) * 1000000L;
    (void)nanosleep(&t, NULL);
}

/* Runs with the RSA lock held: wait, past the watchdog if need be, for the
 * cancel, then reach a cancellation point and get past it to stage 4. */
static int test_RSA_cancel_cryptocb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    int i;

    (void)devId;
    (void)ctx;
    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_RSA) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_cancelStage) == 1)) {
        WOLFSSL_ATOMIC_STORE(test_RSA_cancelStage, 2);
        for (i = 0; (i < 60000) &&
                (WOLFSSL_ATOMIC_LOAD(test_RSA_cancelStage) < 3); i++) {
            test_RSA_cancel_sleep_ms(1);
        }
        if (WOLFSSL_ATOMIC_LOAD(test_RSA_cancelStage) == 3) {
            pthread_testcancel();
            WOLFSSL_ATOMIC_STORE(test_RSA_cancelStage, 4);
        }
    }
    return CRYPTOCB_UNAVAILABLE;
}

/* Sign once; a cancel held off under the lock must act after it.  The buffers
 * live in data: a cancel skips the epilogue that clears their ASan redzones. */
static void* test_RSA_cancel_sign_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;

    data->ok = (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH,
        data->out, &data->sigLen, data->rsa) == 1);
    pthread_testcancel();
    return NULL;
}
#endif

#ifdef TEST_RSA_THREADS_FORK
#ifdef TEST_RSA_NO_FORK_ALLOC
/* In a child that may not use a key: report on fd that it runs, then wait to
 * be killed. */
static WC_NORETURN void test_RSA_child_report(int fd)
{
    byte ok = 1;

    if (write(fd, &ok, 1) == 1) {
        for (;;)
            pause();
    }
    _exit(1);
}
#endif

static THREAD_RETURN WOLFSSL_THREAD test_RSA_fork_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    unsigned char sig[2048 / 8];
    unsigned int sigLen;
    int ok = 1;

    while (ok && !WOLFSSL_ATOMIC_LOAD(*data->stop)) {
        sigLen = sizeof(sig);
        ok = (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig,
                &sigLen, data->rsa) == 1);
    }
    data->ok = ok;
    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* In a child forked while other threads were signing: report on fd whether
 * the key can be used, then wait to be killed, as exiting would have valgrind
 * report the parent's allocations as leaks. */
static WC_NORETURN void test_RSA_fork_child(const RsaThreadData* data, int fd)
{
#ifdef TEST_RSA_NO_FORK_ALLOC
    (void)data;
    test_RSA_child_report(fd);
#else
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    byte ok;

    (void)alarm(10);
    ok = (RSA_size(data->rsa) == (int)sizeof(sig)) &&
        (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig, &sigLen,
            data->rsa) == 1) &&
        (sigLen == data->sigLen) && (XMEMCMP(sig, data->sig, sigLen) == 0);
    (void)alarm(0);
    if (ok && (write(fd, &ok, 1) == 1)) {
        for (;;)
            pause();
    }
    _exit(1);
#endif
}

#ifdef TEST_RSA_THREADS_FORK_SEED
static WC_RNG test_RSA_seedRng;
static wolfSSL_Atomic_Int test_RSA_seedStage = WOLFSSL_ATOMIC_INITIALIZER(0);
static pid_t test_RSA_seedPid = -1;
static RSA* test_RSA_seedBusy = NULL;
static RSA* test_RSA_seedIdle = NULL;
static int test_RSA_seedFd = -1;

/* Wait, for up to ten seconds, for the stage to reach at least stage. */
static void test_RSA_seed_wait(int stage)
{
    int i;

    for (i = 0; (i < 10000) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_seedStage) < stage); i++) {
        (void)usleep(1000);
    }
}

/* Runs with the RSA lock held: once the seed callback holds the shared RNG,
 * wait on that RNG, then leave the operation to software. */
static int test_RSA_seed_cryptocb(int devId, wc_CryptoInfo* info, void* ctx)
{
    byte out[8];

    (void)devId;
    (void)ctx;
    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_RSA) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_seedStage) == 1)) {
        WOLFSSL_ATOMIC_STORE(test_RSA_seedStage, 2);
        test_RSA_seed_wait(3);
        (void)wc_RNG_GenerateBlock(&test_RSA_seedRng, out, sizeof(out));
    }
    return CRYPTOCB_UNAVAILABLE;
}

/* In the child: the key the other thread held fails closed, an idle one still
 * signs. Report on the pipe, then wait to be killed. */
static WC_NORETURN void test_RSA_seed_child(void)
{
#ifdef TEST_RSA_NO_FORK_ALLOC
    test_RSA_child_report(test_RSA_seedFd);
#else
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    byte ok;

    (void)alarm(10);
    XMEMSET(hash, 0x5a, sizeof(hash));
    ok = (RSA_size(test_RSA_seedBusy) == 0) &&
        (RSA_size(test_RSA_seedIdle) == (int)sizeof(sig)) &&
        (RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen,
            test_RSA_seedIdle) == 1);
    (void)alarm(0);
    if (ok && (write(test_RSA_seedFd, &ok, 1) == 1)) {
        for (;;)
            pause();
    }
    _exit(1);
#endif
}

/* Reseeding the shared RNG, so with its lock held: fork once the other thread
 * holds the RSA lock and is about to wait on this RNG. */
static int test_RSA_fork_seed(OS_Seed* os, byte* seed, word32 sz)
{
    int stage = WOLFSSL_ATOMIC_LOAD(test_RSA_seedStage);

    if ((os == &test_RSA_seedRng.seed) && ((stage == 1) || (stage == 2))) {
        test_RSA_seed_wait(2);
        WOLFSSL_ATOMIC_STORE(test_RSA_seedStage, 3);
        test_RSA_seedPid = fork();
        if (test_RSA_seedPid == 0) {
            test_RSA_seed_child();
        }
    }
    return wc_GenerateSeed(os, seed, sz);
}

static pid_t test_RSA_ownPid = -1;

/* Seeding the RNG an RSA operation sets up for its key, so holding that key's
 * lock and the new RNG's: fork() once. */
static int test_RSA_fork_own_seed(OS_Seed* os, byte* seed, word32 sz)
{
    if (test_RSA_ownPid == -1) {
        test_RSA_ownPid = fork();
        if (test_RSA_ownPid == 0) {
            (void)alarm(30);   /* the child's watchdog: fork() cleared ours */
        }
    }
    return wc_GenerateSeed(os, seed, sz);
}
#endif

#ifdef TEST_RSA_THREADS_FORK_GATE
static WC_RNG test_RSA_gateRng;
static wolfSSL_Mutex test_RSA_gateMutex;
static wolfSSL_Atomic_Int test_RSA_gateStage = WOLFSSL_ATOMIC_INITIALIZER(0);

/* Wait, for up to ten seconds, for the stage to reach at least stage. */
static void test_RSA_gate_wait(int stage)
{
    int i;

    for (i = 0; (i < 10000) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage) < stage); i++) {
        (void)usleep(1000);
    }
}

/* Runs with the RSA lock held: wait on the mutex the other thread holds. */
static int test_RSA_gate_cryptocb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_RSA) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage) == 1)) {
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 2);
        if (wc_LockMutex(&test_RSA_gateMutex) == 0) {
            (void)wc_UnLockMutex(&test_RSA_gateMutex);
        }
    }
    return CRYPTOCB_UNAVAILABLE;
}

/* One use of the RNG, or of the other key when there is one. */
static int test_RSA_gate_use(const RsaThreadData* data)
{
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    byte out[8];

    if (data->rsa != NULL) {
        return RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig,
            &sigLen, data->rsa) == 1;
    }
    return wc_RNG_GenerateBlock(&test_RSA_gateRng, out, sizeof(out)) == 0;
}

/* Holding the mutex, use an RNG or key until two uses in a row meet the
 * fork() waiting on the RSA lock, which can't finish meanwhile: the gate holds
 * each about 100 ms, an uncontended use far less. */
static THREAD_RETURN WOLFSSL_THREAD test_RSA_gate_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    struct timespec t0;
    struct timespec t1;
    long ms;
    int slow = 0;
    int ok = 0;
    int i;

    XMEMSET(&t0, 0, sizeof(t0));
    XMEMSET(&t1, 0, sizeof(t1));
    if (wc_LockMutex(&test_RSA_gateMutex) == 0) {
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 1);
        test_RSA_gate_wait(3);
        ok = (WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage) == 3);
        for (i = 0; ok && (slow < 2) && (i < 1000); i++) {
            (void)usleep(10000);
            ok = (clock_gettime(CLOCK_MONOTONIC, &t0) == 0) &&
                test_RSA_gate_use(data) &&
                (clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
            ms = (long)(t1.tv_sec - t0.tv_sec) * 1000 +
                (long)(t1.tv_nsec - t0.tv_nsec) / 1000000;
            slow = (ms >= 50) ? (slow + 1) : 0;
        }
        ok &= (slow == 2);
        ok &= (wc_UnLockMutex(&test_RSA_gateMutex) == 0);
    }
    data->ok = ok;
    WOLFSSL_RETURN_FROM_THREAD(0);
}

static THREAD_RETURN WOLFSSL_THREAD test_RSA_sign_once_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);

    data->ok = (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig,
        &sigLen, data->rsa) == 1);
    WOLFSSL_RETURN_FROM_THREAD(0);
}

#ifdef TEST_RSA_THREADS_FORK_ATOMIC
static wolfSSL_Atomic_Int test_RSA_slowHeld = WOLFSSL_ATOMIC_INITIALIZER(0);
static wolfSSL_Atomic_Int test_RSA_signing = WOLFSSL_ATOMIC_INITIALIZER(0);

/* Every signature with the key takes 200 ms, as with small, slow math. */
static int test_RSA_slow_cryptocb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_RSA) &&
            (info->pk.rsa.type == RSA_PRIVATE_ENCRYPT)) {
        (void)wolfSSL_Atomic_Int_AddFetch(&test_RSA_slowHeld, 1);
        (void)usleep(200000);
        (void)wolfSSL_Atomic_Int_SubFetch(&test_RSA_slowHeld, 1);
    }
    return CRYPTOCB_UNAVAILABLE;
}

/* Sign in a loop, counted in test_RSA_signing while each signature runs. */
static THREAD_RETURN WOLFSSL_THREAD test_RSA_contend_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    unsigned char sig[2048 / 8];
    unsigned int sigLen;
    int ok = 1;

    while (ok && !WOLFSSL_ATOMIC_LOAD(*data->stop)) {
        sigLen = sizeof(sig);
        (void)wolfSSL_Atomic_Int_AddFetch(&test_RSA_signing, 1);
        ok = (RSA_sign(NID_sha256, data->hash, SHA256_DIGEST_LENGTH, sig,
                &sigLen, data->rsa) == 1);
        (void)wolfSSL_Atomic_Int_SubFetch(&test_RSA_signing, 1);
    }
    data->ok = ok;
    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* Wait, for up to ten seconds, until one thread has held the key and the
 * other waited on it in two checks 10 ms apart. */
static int test_RSA_contended_wait(void)
{
    int i;
    int seen = 0;

    for (i = 0; (i < 1000) && (seen < 2); i++) {
        if ((WOLFSSL_ATOMIC_LOAD(test_RSA_slowHeld) == 1) &&
                (WOLFSSL_ATOMIC_LOAD(test_RSA_signing) == 2)) {
            seen++;
        }
        else {
            seen = 0;
        }
        if (seen < 2) {
            (void)usleep(10000);
        }
    }
    return seen == 2;
}
#endif

/* Runs with the RSA lock held: keep it until the fork() has returned. */
static int test_RSA_busy_cryptocb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_RSA) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage) == 1)) {
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 2);
        test_RSA_gate_wait(3);
    }
    return CRYPTOCB_UNAVAILABLE;
}

#ifdef TEST_RSA_THREADS_FORK_ATOMIC
static wolfSSL_Atomic_Int test_RSA_inFork = WOLFSSL_ATOMIC_INITIALIZER(0);

/* Registered after the library's, so it runs just before its prepare. */
static void test_RSA_fork_start(void)
{
    WOLFSSL_ATOMIC_STORE(test_RSA_inFork, 1);
}

static void test_RSA_fork_end(void)
{
    WOLFSSL_ATOMIC_STORE(test_RSA_inFork, 0);
}

/* Runs with the RSA lock held: once the fork() is under way, make and free
 * a key, which takes the registry the fork() polls with. */
static int test_RSA_new_cryptocb(int devId, wc_CryptoInfo* info, void* ctx)
{
    RSA* rsa;
    int made;
    int i;

    (void)devId;
    (void)ctx;
    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_RSA) &&
            (WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage) == 1)) {
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 2);
        for (i = 0; (i < 10000) && !WOLFSSL_ATOMIC_LOAD(test_RSA_inFork);
                i++) {
            (void)usleep(1000);
        }
        /* Time for prepare, which runs next, to find this key busy. */
        (void)usleep(50000);
        rsa = RSA_new();
        made = (rsa != NULL);
        RSA_free(rsa);
        if (made && WOLFSSL_ATOMIC_LOAD(test_RSA_inFork)) {
            WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 3);
        }
    }
    return CRYPTOCB_UNAVAILABLE;
}
#endif

/* In the child: the busy key fails closed, the idle one still signs. Report
 * on fd, then wait to be killed. */
static WC_NORETURN void test_RSA_busy_child(RSA* busy, RSA* idle, int fd)
{
#ifdef TEST_RSA_NO_FORK_ALLOC
    (void)busy;
    (void)idle;
    test_RSA_child_report(fd);
#else
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    byte ok;

    (void)alarm(10);
    XMEMSET(hash, 0x5a, sizeof(hash));
    ok = (RSA_size(busy) == 0) && (RSA_size(idle) == (int)sizeof(sig)) &&
        (RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, idle) == 1);
    /* Leaves the busy key, which may be half changed. */
    RSA_free(busy);
    (void)alarm(0);
    if (ok && (write(fd, &ok, 1) == 1)) {
        for (;;)
            pause();
    }
    _exit(1);
#endif
}

#ifdef TEST_RSA_THREADS_FORK_CANCEL
static pid_t test_RSA_cancelPid = -1;
static wolfSSL_Atomic_Int test_RSA_forking = WOLFSSL_ATOMIC_INITIALIZER(0);

/* In a child forked by a thread with a cancel pending: spin until killed, as
 * a cancellation point would act on it and exiting has valgrind report the
 * parent's allocations as leaks. */
static WC_NORETURN void test_RSA_idle_child(void)
{
    (void)alarm(10);
    for (;;) {
    }
}

/* fork() while a busy key holds up prepare, then wait to be cancelled. */
static THREAD_RETURN WOLFSSL_THREAD test_RSA_cancel_thread(void* arg)
{
    RsaThreadData* data = (RsaThreadData*)arg;
    int i;

    WOLFSSL_ATOMIC_STORE(test_RSA_forking, 1);
    test_RSA_cancelPid = fork();
    if (test_RSA_cancelPid == 0) {
        test_RSA_idle_child();
    }
    for (i = 0; i < 10000; i++) {
        (void)usleep(1000);
    }
    data->ok = 1;   /* never cancelled */
    WOLFSSL_RETURN_FROM_THREAD(0);
}
#endif
#endif
#endif
#endif

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(HAVE_EX_DATA) && \
    defined(HAVE_EX_DATA_CLEANUP_HOOKS)
static int test_RSA_ex_data_size = -1;

static void test_RSA_ex_data_cleanup(void* data)
{
    test_RSA_ex_data_size = RSA_size((RSA*)data);
}
#endif

/* Threads signing, verifying, encrypting, decrypting, checking and signing
 * certificates and CRLs with one shared RSA object get the same results as a
 * single thread does. */
int test_wolfSSL_RSA_threads(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_THREADS
    RsaThreadData data[RSA_THREADS];
    THREAD_TYPE threads[RSA_THREADS];
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    BIO* bio = NULL;
    RSA* rsa = NULL;
#ifdef TEST_RSA_THREADS_X509
    WOLFSSL_EVP_PKEY* pkey = NULL;
#endif
#ifdef TEST_RSA_THREADS_CRL
    BIO* crlBio = NULL;
#endif
    int started = 0;
    int joinRet;
    int i;

    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(data, 0, sizeof(data));
    ExpectNotNull(bio = BIO_new_file(cliKeyFile, "rb"));
    ExpectNotNull(rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL));
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);
#ifdef TEST_RSA_THREADS_X509
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(pkey, rsa), WOLFSSL_SUCCESS);
    for (i = 0; i < RSA_THREADS; i++) {
        ExpectNotNull(data[i].x509 = wolfSSL_X509_load_certificate_file(
            svrCertFile, WOLFSSL_FILETYPE_PEM));
    #ifdef TEST_RSA_THREADS_CRL
        ExpectNotNull(crlBio = BIO_new_file("./certs/crl/crl.pem", "rb"));
        ExpectNotNull(data[i].crl = wolfSSL_PEM_read_bio_X509_CRL(crlBio,
            NULL, NULL, NULL));
        BIO_free(crlBio);
        crlBio = NULL;
    #endif
    }
#endif

    while ((started < RSA_THREADS) && EXPECT_SUCCESS()) {
        data[started].rsa = rsa;
        data[started].hash = hash;
        data[started].sig = sig;
        data[started].sigLen = sigLen;
    #ifdef TEST_RSA_THREADS_X509
        data[started].pkey = pkey;
    #endif
        ExpectIntEQ(wolfSSL_NewThread(&threads[started], test_RSA_thread,
            &data[started]), 0);
        if (EXPECT_SUCCESS()) {
            started++;
        }
    }
    /* Join outside the check: a failed Expect skips its arguments. */
    for (i = 0; i < started; i++) {
        joinRet = wolfSSL_JoinThread(threads[i]);
        ExpectIntEQ(joinRet, 0);
    }
    for (i = 0; i < started; i++) {
        ExpectIntEQ(data[i].ok, 1);
    }

#ifdef TEST_RSA_THREADS_X509
    for (i = 0; i < RSA_THREADS; i++) {
        wolfSSL_X509_free(data[i].x509);
    #ifdef TEST_RSA_THREADS_CRL
        wolfSSL_X509_CRL_free(data[i].crl);
    #endif
    }
    wolfSSL_EVP_PKEY_free(pkey);
#endif
    RSA_free(rsa);
    BIO_free(bio);
#endif
    return EXPECT_RESULT();
}

/* Threads that start using a shared key whose fields were set directly, half
 * of them by wrapping it in a pkey of their own, get the same size and
 * signature as from the key it was copied from. */
int test_wolfSSL_RSA_threads_first_use(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_THREADS
    RsaThreadData data[RSA_THREADS];
    THREAD_TYPE threads[RSA_THREADS];
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    BIO* bio = NULL;
    RSA* rsa = NULL;
    RSA* copy = NULL;
    unsigned char* der = NULL;
    int derSz = 0;
    int started;
    int round;
    int joinRet;
    int i;

    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(data, 0, sizeof(data));
    ExpectNotNull(bio = BIO_new_file(cliKeyFile, "rb"));
    ExpectNotNull(rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL));
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);
    ExpectIntGT(derSz = i2d_RSAPrivateKey(rsa, &der), 0);

    for (round = 0; EXPECT_SUCCESS() && (round < RSA_FIRST_USE_ROUNDS);
            round++) {
        ExpectNotNull(copy = test_RSA_field_copy(rsa));
        started = 0;
        while ((started < RSA_THREADS) && EXPECT_SUCCESS()) {
            data[started].rsa = copy;
            data[started].hash = hash;
            data[started].sig = sig;
            data[started].sigLen = sigLen;
            data[started].wrap = started & 1;
            /* These first use the key by encoding it. */
            data[started].der = (started & 2) ? der : NULL;
            data[started].derSz = derSz;
            data[started].ok = 0;
            ExpectIntEQ(wolfSSL_NewThread(&threads[started],
                test_RSA_first_use_thread, &data[started]), 0);
            if (EXPECT_SUCCESS()) {
                started++;
            }
        }
        /* Join outside the check: a failed Expect skips its arguments. */
        for (i = 0; i < started; i++) {
            joinRet = wolfSSL_JoinThread(threads[i]);
            ExpectIntEQ(joinRet, 0);
        }
        for (i = 0; i < started; i++) {
            ExpectIntEQ(data[i].ok, 1);
        }
        RSA_free(copy);
        copy = NULL;
    }

    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    RSA_free(rsa);
    BIO_free(bio);
#endif
    return EXPECT_RESULT();
}

/* Threads printing and PSS padding with a key built by the set functions,
 * which set its fields again from the wolfCrypt key, while other threads sign
 * with it get the same signature as from the key it was copied from. */
int test_wolfSSL_RSA_threads_set0(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_THREADS
    RsaThreadData data[RSA_THREADS];
    THREAD_TYPE threads[RSA_THREADS];
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    BIO* bio = NULL;
    RSA* rsa = NULL;
    RSA* copy = NULL;
#ifdef TEST_RSA_THREADS_PRINT
    const char* printFile = "./test-rsa-threads-print.txt";
    XFILE fp = XBADFILE;
#endif
    int started;
    int round;
    int joinRet;
    int i;

    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(data, 0, sizeof(data));
    ExpectNotNull(bio = BIO_new_file(cliKeyFile, "rb"));
    ExpectNotNull(rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL));
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);
#ifdef TEST_RSA_THREADS_PRINT
    ExpectTrue((fp = XFOPEN(printFile, "wb")) != XBADFILE);
#endif

    for (round = 0; EXPECT_SUCCESS() && (round < RSA_FIRST_USE_ROUNDS);
            round++) {
        ExpectNotNull(copy = test_RSA_set0_copy(rsa));
        started = 0;
        while ((started < RSA_THREADS) && EXPECT_SUCCESS()) {
            data[started].rsa = copy;
            data[started].hash = hash;
            data[started].sig = sig;
            data[started].sigLen = sigLen;
        #ifdef TEST_RSA_THREADS_PRINT
            data[started].fp = fp;
        #endif
            data[started].external = started & 1;
            data[started].ok = 0;
            ExpectIntEQ(wolfSSL_NewThread(&threads[started],
                test_RSA_set0_thread, &data[started]), 0);
            if (EXPECT_SUCCESS()) {
                started++;
            }
        }
        /* Join outside the check: a failed Expect skips its arguments. */
        for (i = 0; i < started; i++) {
            joinRet = wolfSSL_JoinThread(threads[i]);
            ExpectIntEQ(joinRet, 0);
        }
        for (i = 0; i < started; i++) {
            ExpectIntEQ(data[i].ok, 1);
        }
        RSA_free(copy);
        copy = NULL;
    }

#ifdef TEST_RSA_THREADS_PRINT
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        (void)remove(printFile);
    }
#endif
    RSA_free(rsa);
    BIO_free(bio);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK)
/* helgrind reports every failed sem_trywait(), EAGAIN included, and a fork()
 * while another thread holds a lock is meant to see one. */
static int test_RSA_under_helgrind(void)
{
#ifdef XGETENV
    const char* preload = XGETENV("LD_PRELOAD");
    return (preload != NULL) &&
        (XSTRSTR(preload, "vgpreload_helgrind") != NULL);
#else
    return 0;
#endif
}
#endif

#ifndef TEST_RSA_FORK_RESULT
    #define TEST_RSA_FORK_RESULT() EXPECT_RESULT()
#endif

/* A child forked while other threads sign with a shared key can use the key:
 * the fork waits for the key to be free. */
int test_wolfSSL_RSA_threads_fork(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK)
    RsaThreadData data[RSA_THREADS];
    THREAD_TYPE threads[RSA_THREADS];
    wolfSSL_Atomic_Int stop = WOLFSSL_ATOMIC_INITIALIZER(0);
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    BIO* bio = NULL;
    RSA* rsa = NULL;
    int fds[2] = { -1, -1 };
    pid_t pid;
    byte ok;
    int started = 0;
    int joinRet;
    int i;

    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(data, 0, sizeof(data));
    ExpectNotNull(bio = BIO_new_file(cliKeyFile, "rb"));
    ExpectNotNull(rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL));
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);

    while ((started < RSA_THREADS) && EXPECT_SUCCESS()) {
        data[started].rsa = rsa;
        data[started].hash = hash;
        data[started].sig = sig;
        data[started].sigLen = sigLen;
        data[started].stop = &stop;
        ExpectIntEQ(wolfSSL_NewThread(&threads[started], test_RSA_fork_thread,
            &data[started]), 0);
        if (EXPECT_SUCCESS()) {
            started++;
        }
    }
    for (i = 0; EXPECT_SUCCESS() && (i < RSA_FORKS); i++) {
        ExpectIntEQ(pipe(fds), 0);
        pid = EXPECT_SUCCESS() ? fork() : -1;
        if (pid == 0) {
            close(fds[0]);
            test_RSA_fork_child(&data[0], fds[1]);
        }
        ExpectIntGT(pid, 0);
        if (pid > 0) {
            ok = 0;
            close(fds[1]);
            ExpectIntEQ(read(fds[0], &ok, 1), 1);
            ExpectIntEQ(ok, 1);
            DoExpectIntEQ(kill(pid, SIGKILL), 0);
            DoExpectIntEQ(waitpid(pid, NULL, 0), pid);
            close(fds[0]);
        }
        else if (fds[0] >= 0) {
            close(fds[0]);
            close(fds[1]);
        }
        fds[0] = fds[1] = -1;
    }
    WOLFSSL_ATOMIC_STORE(stop, 1);
    /* Join outside the check: a failed Expect skips its arguments. */
    for (i = 0; i < started; i++) {
        joinRet = wolfSSL_JoinThread(threads[i]);
        ExpectIntEQ(joinRet, 0);
    }
    for (i = 0; i < started; i++) {
        ExpectIntEQ(data[i].ok, 1);
    }

    RSA_free(rsa);
    BIO_free(bio);
#endif
    return TEST_RSA_FORK_RESULT();
}

/* A fork() from a seed callback holding an RNG that another thread, holding
 * an RSA lock, waits on goes ahead without that RSA lock; in the child only
 * that key fails closed. */
int test_wolfSSL_RSA_fork_seed_cb(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_SEED)
    RsaThreadData data;
    THREAD_TYPE thread;
    unsigned char hash[SHA256_DIGEST_LENGTH];
    const unsigned char* der = client_key_der_2048;
    byte out[8];
    byte ok = 0;
    RSA* rsa = NULL;
    RSA* idle = NULL;
    int fds[2] = { -1, -1 };
    int registered = 0;
    int started = 0;
    int joinRet;

    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(&data, 0, sizeof(data));
    XMEMSET(&test_RSA_seedRng, 0, sizeof(test_RSA_seedRng));
    WOLFSSL_ATOMIC_STORE(test_RSA_seedStage, 0);
    test_RSA_seedPid = -1;
    /* Shared between threads, so locked even where that is not the default. */
    ExpectIntEQ(wc_InitRng_ex2(&test_RSA_seedRng, HEAP_HINT, INVALID_DEVID,
        WC_RNG_INIT_FLAG_USE_AUTO_LOCK), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_SEED_DEVID,
        test_RSA_seed_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(rsa = wolfSSL_RSA_new_ex(NULL, RSA_SEED_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(rsa, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);
    ExpectNotNull(d2i_RSAPrivateKey(&idle, &der, sizeof_client_key_der_2048));
    ExpectIntEQ(pipe(fds), 0);
    ExpectIntEQ(wc_SetSeed_Cb(test_RSA_fork_seed), 0);

    if (EXPECT_SUCCESS()) {
        test_RSA_seedBusy = rsa;
        test_RSA_seedIdle = idle;
        test_RSA_seedFd = fds[1];
        data.rsa = rsa;
        data.hash = hash;
        /* A deadlock fails the run rather than hanging it. */
        (void)alarm(30);
        WOLFSSL_ATOMIC_STORE(test_RSA_seedStage, 1);
        ExpectIntEQ(wolfSSL_NewThread(&thread, test_RSA_sign_once_thread,
            &data), 0);
        started = EXPECT_SUCCESS();
    }
    if (started) {
        /* Reseed on the next generate, as after a fork. */
        test_RSA_seedRng.pid = 0;
        ExpectIntEQ(wc_RNG_GenerateBlock(&test_RSA_seedRng, out, sizeof(out)),
            0);
        joinRet = wolfSSL_JoinThread(thread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(data.ok, 1);
    }
    (void)alarm(0);
    if (fds[1] >= 0) {
        close(fds[1]);
    }
    ExpectIntGT(test_RSA_seedPid, 0);
    if (test_RSA_seedPid > 0) {
        ExpectIntEQ(read(fds[0], &ok, 1), 1);
        ExpectIntEQ(ok, 1);
        DoExpectIntEQ(kill(test_RSA_seedPid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(test_RSA_seedPid, NULL, 0), test_RSA_seedPid);
    }
    if (fds[0] >= 0) {
        close(fds[0]);
    }
    DoExpectIntEQ(wc_SetSeed_Cb(WC_GENERATE_SEED_DEFAULT), 0);
    RSA_free(idle);
    RSA_free(rsa);
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_SEED_DEVID);
    }
    DoExpectIntEQ(wc_FreeRng(&test_RSA_seedRng), 0);
#endif
    return TEST_RSA_FORK_RESULT();
}

/* A fork() from a seed callback run while an operation sets up an RSA key's
 * RNG, so holding that key's lock, goes ahead, and the key works in both. */
int test_wolfSSL_RSA_fork_seed_held(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_SEED)
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    const unsigned char* der = client_key_der_2048;
    byte ok = 0;
    RSA* rsa = NULL;
    int fds[2] = { -1, -1 };
    int signRet = 0;

    XMEMSET(hash, 0x5a, sizeof(hash));
    test_RSA_ownPid = -1;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, sizeof_client_key_der_2048));
    ExpectIntEQ(pipe(fds), 0);
    ExpectIntEQ(wc_SetSeed_Cb(test_RSA_fork_own_seed), 0);
    if (EXPECT_SUCCESS()) {
        /* A deadlock fails the run rather than hanging it. */
        (void)alarm(30);
        signRet = RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa);
        if (test_RSA_ownPid == 0) {
            ok = (signRet == 1) && (RSA_size(rsa) == (int)sizeof(sig));
            if (ok && (write(fds[1], &ok, 1) == 1)) {
                for (;;)
                    pause();
            }
            _exit(1);
        }
        ExpectIntEQ(signRet, 1);
    }
    DoExpectIntEQ(wc_SetSeed_Cb(WC_GENERATE_SEED_DEFAULT), 0);
    if (fds[1] >= 0) {
        close(fds[1]);
    }
    ExpectIntGT(test_RSA_ownPid, 0);
    if (test_RSA_ownPid > 0) {
        ExpectIntEQ(read(fds[0], &ok, 1), 1);
        ExpectIntEQ(ok, 1);
        DoExpectIntEQ(kill(test_RSA_ownPid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(test_RSA_ownPid, NULL, 0), test_RSA_ownPid);
    }
    (void)alarm(0);
    if (fds[0] >= 0) {
        close(fds[0]);
    }
    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_GATE)
/* A fork() waiting on an RSA lock whose crypto callback waits on a mutex does
 * not hang the thread holding that mutex and using an RNG or another key. */
static int test_RSA_fork_gate(int otherKey)
{
    EXPECT_DECLS;
    RsaThreadData signData;
    RsaThreadData rngData;
    THREAD_TYPE signThread;
    THREAD_TYPE rngThread;
    unsigned char hash[SHA256_DIGEST_LENGTH];
    const unsigned char* der = client_key_der_2048;
    RSA* rsa = NULL;
    RSA* other = NULL;
    pid_t pid = -1;
    int mutexInit = 0;
    int registered = 0;
    int rngStarted = 0;
    int signStarted = 0;
    int joinRet;

    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(&signData, 0, sizeof(signData));
    XMEMSET(&rngData, 0, sizeof(rngData));
    XMEMSET(&test_RSA_gateRng, 0, sizeof(test_RSA_gateRng));
    WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 0);
    /* Shared between threads, so locked even where that is not the default. */
    ExpectIntEQ(wc_InitRng_ex2(&test_RSA_gateRng, HEAP_HINT, INVALID_DEVID,
        WC_RNG_INIT_FLAG_USE_AUTO_LOCK), 0);
    ExpectIntEQ(wc_InitMutex(&test_RSA_gateMutex), 0);
    mutexInit = EXPECT_SUCCESS();
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_GATE_DEVID,
        test_RSA_gate_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(rsa = wolfSSL_RSA_new_ex(NULL, RSA_GATE_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(rsa, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);
    if (otherKey) {
        /* Made last, so first in the list: the fork() takes it before it
         * reaches the busy key. */
        ExpectNotNull(d2i_RSAPrivateKey(&other, &der,
            sizeof_client_key_der_2048));
        rngData.rsa = other;
        rngData.hash = hash;
    }

    if (EXPECT_SUCCESS()) {
        signData.rsa = rsa;
        signData.hash = hash;
        /* A deadlock fails the run rather than hanging it. */
        (void)alarm(30);
        ExpectIntEQ(wolfSSL_NewThread(&rngThread, test_RSA_gate_thread,
            &rngData), 0);
        rngStarted = EXPECT_SUCCESS();
    }
    if (rngStarted) {
        test_RSA_gate_wait(1);
        ExpectIntEQ(wolfSSL_NewThread(&signThread, test_RSA_sign_once_thread,
            &signData), 0);
        signStarted = EXPECT_SUCCESS();
    }
    if (signStarted) {
        test_RSA_gate_wait(2);
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 3);
        pid = fork();
        if (pid == 0) {
            for (;;)
                pause();
        }
        ExpectIntGT(pid, 0);
        joinRet = wolfSSL_JoinThread(signThread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(signData.ok, 1);
    }
    if (rngStarted) {
        joinRet = wolfSSL_JoinThread(rngThread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(rngData.ok, 1);
    }
    (void)alarm(0);
    if (pid > 0) {
        DoExpectIntEQ(kill(pid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(pid, NULL, 0), pid);
    }
    RSA_free(other);
    RSA_free(rsa);
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_GATE_DEVID);
    }
    if (mutexInit) {
        DoExpectIntEQ(wc_FreeMutex(&test_RSA_gateMutex), 0);
    }
    DoExpectIntEQ(wc_FreeRng(&test_RSA_gateRng), 0);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_RSA_fork_gate_cb(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_GATE)
    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    ExpectIntEQ(test_RSA_fork_gate(0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_fork_gate_rsa_cb(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_GATE)
    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    ExpectIntEQ(test_RSA_fork_gate(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A fork() gets a key that two threads keep busy with slow signatures: the
 * thread blocked on it hands it over instead of taking it ahead of the fork. */
int test_wolfSSL_RSA_fork_contended(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_ATOMIC)
    RsaThreadData data[2];
    THREAD_TYPE threads[2];
    wolfSSL_Atomic_Int stop = WOLFSSL_ATOMIC_INITIALIZER(0);
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    RSA* rsa = NULL;
    int fds[2] = { -1, -1 };
    pid_t pid;
    byte ok;
    int registered = 0;
    int started = 0;
    int joinRet;
    int i;

    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(data, 0, sizeof(data));
    WOLFSSL_ATOMIC_STORE(test_RSA_slowHeld, 0);
    WOLFSSL_ATOMIC_STORE(test_RSA_signing, 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_GATE_DEVID,
        test_RSA_slow_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(rsa = wolfSSL_RSA_new_ex(NULL, RSA_GATE_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(rsa, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);

    while ((started < 2) && EXPECT_SUCCESS()) {
        data[started].rsa = rsa;
        data[started].hash = hash;
        data[started].sig = sig;
        data[started].sigLen = sigLen;
        data[started].stop = &stop;
        ExpectIntEQ(wolfSSL_NewThread(&threads[started],
            test_RSA_contend_thread, &data[started]), 0);
        if (EXPECT_SUCCESS()) {
            started++;
        }
    }
    for (i = 0; EXPECT_SUCCESS() && (i < 3); i++) {
        ExpectIntEQ(test_RSA_contended_wait(), 1);
        ExpectIntEQ(pipe(fds), 0);
        pid = EXPECT_SUCCESS() ? fork() : -1;
        if (pid == 0) {
            close(fds[0]);
            test_RSA_fork_child(&data[0], fds[1]);
        }
        ExpectIntGT(pid, 0);
        if (pid > 0) {
            ok = 0;
            close(fds[1]);
            ExpectIntEQ(read(fds[0], &ok, 1), 1);
            ExpectIntEQ(ok, 1);
            DoExpectIntEQ(kill(pid, SIGKILL), 0);
            DoExpectIntEQ(waitpid(pid, NULL, 0), pid);
            close(fds[0]);
        }
        else if (fds[0] >= 0) {
            close(fds[0]);
            close(fds[1]);
        }
        fds[0] = fds[1] = -1;
    }
    WOLFSSL_ATOMIC_STORE(stop, 1);
    /* Join outside the check: a failed Expect skips its arguments. */
    for (i = 0; i < started; i++) {
        joinRet = wolfSSL_JoinThread(threads[i]);
        ExpectIntEQ(joinRet, 0);
    }
    for (i = 0; i < started; i++) {
        ExpectIntEQ(data[i].ok, 1);
    }
    RSA_free(rsa);
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_GATE_DEVID);
    }
#endif
    return TEST_RSA_FORK_RESULT();
}

/* A thread cancelled while its fork() waits on a busy key still forks, and
 * a later fork() is not blocked. */
int test_wolfSSL_RSA_fork_cancel(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_CANCEL)
    RsaThreadData signData;
    RsaThreadData forkData;
    THREAD_TYPE signThread;
    THREAD_TYPE forkThread;
    unsigned char hash[SHA256_DIGEST_LENGTH];
    RSA* busy = NULL;
    pid_t pid = -1;
    int registered = 0;
    int signStarted = 0;
    int forkStarted = 0;
    int joinRet;
    int i;

    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(&signData, 0, sizeof(signData));
    XMEMSET(&forkData, 0, sizeof(forkData));
    WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 0);
    WOLFSSL_ATOMIC_STORE(test_RSA_forking, 0);
    test_RSA_cancelPid = -1;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_GATE_DEVID,
        test_RSA_busy_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(busy = wolfSSL_RSA_new_ex(NULL, RSA_GATE_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(busy, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);

    if (EXPECT_SUCCESS()) {
        signData.rsa = busy;
        signData.hash = hash;
        /* A stranded fork gate fails the run rather than hanging it. */
        (void)alarm(30);
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 1);
        ExpectIntEQ(wolfSSL_NewThread(&signThread, test_RSA_sign_once_thread,
            &signData), 0);
        signStarted = EXPECT_SUCCESS();
    }
    if (signStarted) {
        test_RSA_gate_wait(2);
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage), 2);
        ExpectIntEQ(wolfSSL_NewThread(&forkThread, test_RSA_cancel_thread,
            &forkData), 0);
        forkStarted = EXPECT_SUCCESS();
    }
    if (forkStarted) {
        for (i = 0; (i < 10000) && !WOLFSSL_ATOMIC_LOAD(test_RSA_forking);
                i++) {
            (void)usleep(1000);
        }
        /* Well inside prepare's retries on the busy key. */
        (void)usleep(100000);
        ExpectIntEQ(pthread_cancel(forkThread), 0);
    }
    if (signStarted) {
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 3);
        joinRet = wolfSSL_JoinThread(signThread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(signData.ok, 1);
    }
    if (forkStarted) {
        joinRet = wolfSSL_JoinThread(forkThread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(forkData.ok, 0);
        ExpectIntGT(test_RSA_cancelPid, 0);
    }
    if (test_RSA_cancelPid > 0) {
        DoExpectIntEQ(kill(test_RSA_cancelPid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(test_RSA_cancelPid, NULL, 0),
            test_RSA_cancelPid);
    }
    if (forkStarted) {
        pid = fork();
        if (pid == 0) {
            test_RSA_idle_child();
        }
        ExpectIntGT(pid, 0);
    }
    if (pid > 0) {
        DoExpectIntEQ(kill(pid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(pid, NULL, 0), pid);
    }
    (void)alarm(0);
    RSA_free(busy);
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_GATE_DEVID);
    }
#endif
    return EXPECT_RESULT();
}

/* A fork() stops waiting for a key a crypto callback keeps busy: in the child
 * that key fails closed and an idle one still signs. */
int test_wolfSSL_RSA_fork_busy_key(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_GATE)
    RsaThreadData signData;
    THREAD_TYPE signThread;
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    const unsigned char* der = client_key_der_2048;
    RSA* busy = NULL;
    RSA* idle = NULL;
    pid_t pid = -1;
    int fds[2] = { -1, -1 };
    int registered = 0;
    int started = 0;
    int joinRet;
    byte ok = 0;

    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(&signData, 0, sizeof(signData));
    WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_GATE_DEVID,
        test_RSA_busy_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(busy = wolfSSL_RSA_new_ex(NULL, RSA_GATE_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(busy, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);
    ExpectNotNull(d2i_RSAPrivateKey(&idle, &der, sizeof_client_key_der_2048));
    /* Sets up the idle key's RNG: the child must not make one. */
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, idle),
        1);
    ExpectIntEQ(pipe(fds), 0);

    if (EXPECT_SUCCESS()) {
        signData.rsa = busy;
        signData.hash = hash;
        /* A deadlock fails the run rather than hanging it. */
        (void)alarm(30);
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 1);
        ExpectIntEQ(wolfSSL_NewThread(&signThread, test_RSA_sign_once_thread,
            &signData), 0);
        started = EXPECT_SUCCESS();
    }
    if (started) {
        test_RSA_gate_wait(2);
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage), 2);
        if (EXPECT_SUCCESS()) {
            pid = fork();
            if (pid == 0) {
                test_RSA_busy_child(busy, idle, fds[1]);
            }
            ExpectIntGT(pid, 0);
        }
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 3);
        joinRet = wolfSSL_JoinThread(signThread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(signData.ok, 1);
    }
    if (fds[1] >= 0) {
        close(fds[1]);
    }
    if (pid > 0) {
        ExpectIntEQ(read(fds[0], &ok, 1), 1);
        ExpectIntEQ(ok, 1);
        DoExpectIntEQ(kill(pid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(pid, NULL, 0), pid);
    }
    (void)alarm(0);
    if (fds[0] >= 0) {
        close(fds[0]);
    }
    RSA_free(idle);
    RSA_free(busy);
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_GATE_DEVID);
    }
#endif
    return TEST_RSA_FORK_RESULT();
}

/* A fork() waiting on a key whose callback makes and frees another key gets
 * the key once the callback returns. */
int test_wolfSSL_RSA_fork_new_in_cb(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_FORK_ATOMIC)
    RsaThreadData data;
    THREAD_TYPE thread;
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    RSA* rsa = NULL;
    pid_t pid = -1;
    int fds[2] = { -1, -1 };
    int registered = 0;
    int started = 0;
    int joinRet;
    byte ok = 0;

    if (test_RSA_under_helgrind())
        return TEST_SKIPPED;
    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(&data, 0, sizeof(data));
    WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_GATE_DEVID,
        test_RSA_new_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(rsa = wolfSSL_RSA_new_ex(NULL, RSA_GATE_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(rsa, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);
    ExpectIntEQ(pipe(fds), 0);
    ExpectIntEQ(pthread_atfork(test_RSA_fork_start, test_RSA_fork_end,
        test_RSA_fork_end), 0);

    if (EXPECT_SUCCESS()) {
        data.rsa = rsa;
        data.hash = hash;
        data.sig = sig;
        data.sigLen = sigLen;
        /* A deadlock fails the run rather than hanging it. */
        (void)alarm(30);
        WOLFSSL_ATOMIC_STORE(test_RSA_gateStage, 1);
        ExpectIntEQ(wolfSSL_NewThread(&thread, test_RSA_sign_once_thread,
            &data), 0);
        started = EXPECT_SUCCESS();
    }
    if (started) {
        test_RSA_gate_wait(2);
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage), 2);
        if (EXPECT_SUCCESS()) {
            pid = fork();
            if (pid == 0) {
                close(fds[0]);
                test_RSA_fork_child(&data, fds[1]);
            }
            ExpectIntGT(pid, 0);
        }
        joinRet = wolfSSL_JoinThread(thread);
        ExpectIntEQ(joinRet, 0);
        ExpectIntEQ(data.ok, 1);
        /* The key was made and freed while the fork() waited. */
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(test_RSA_gateStage), 3);
    }
    if (fds[1] >= 0) {
        close(fds[1]);
    }
    if (pid > 0) {
        ExpectIntEQ(read(fds[0], &ok, 1), 1);
        ExpectIntEQ(ok, 1);
        DoExpectIntEQ(kill(pid, SIGKILL), 0);
        DoExpectIntEQ(waitpid(pid, NULL, 0), pid);
    }
    (void)alarm(0);
    if (fds[0] >= 0) {
        close(fds[0]);
    }
    RSA_free(rsa);
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_GATE_DEVID);
    }
#endif
    return TEST_RSA_FORK_RESULT();
}

/* With a shared key's lock refused, signing with it and wrapping it in a pkey
 * fail, and work again once the lock can be taken. */
int test_wolfSSL_RSA_lock_fail(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(WC_RNG_LOCK_ATFORK)
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    BIO* bio = NULL;
    RSA* rsa = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY* other = NULL;
#ifdef TEST_RSA_THREADS_X509
    WOLFSSL_X509* x509 = NULL;
#endif
#ifdef TEST_RSA_THREADS_CRL
    WOLFSSL_X509_CRL* crl = NULL;
#endif

    XMEMSET(hash, 0x5a, sizeof(hash));
    ExpectNotNull(bio = BIO_new_file(cliKeyFile, "rb"));
    ExpectNotNull(rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL));
    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(pkey, rsa), WOLFSSL_SUCCESS);
    ExpectNotNull(other = wolfSSL_EVP_PKEY_new());
#ifdef TEST_RSA_THREADS_X509
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));
#endif
#ifdef TEST_RSA_THREADS_CRL
    BIO_free(bio);
    bio = NULL;
    ExpectNotNull(bio = BIO_new_file("./certs/crl/crl.pem", "rb"));
    ExpectNotNull(crl = wolfSSL_PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL));
#endif

    if (rsa != NULL) {
        wc_ForkLock_SetBroken(rsa->opLock, 1);
    }
    ExpectIntEQ(RSA_size(rsa), 0);
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        0);
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(other, rsa), WOLFSSL_FAILURE);
#ifdef TEST_RSA_THREADS_X509
    ExpectIntLE(wolfSSL_X509_sign(x509, pkey, wolfSSL_EVP_sha256()), 0);
#endif
#ifdef TEST_RSA_THREADS_CRL
    ExpectIntNE(wolfSSL_X509_CRL_sign(crl, pkey, wolfSSL_EVP_sha256()),
        WOLFSSL_SUCCESS);
#endif

    if (rsa != NULL) {
        wc_ForkLock_SetBroken(rsa->opLock, 0);
    }
    sigLen = sizeof(sig);
    ExpectIntEQ(RSA_size(rsa), (int)sizeof(sig));
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);
    ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(other, rsa), WOLFSSL_SUCCESS);
#ifdef TEST_RSA_THREADS_X509
    ExpectIntGT(wolfSSL_X509_sign(x509, pkey, wolfSSL_EVP_sha256()), 0);
    wolfSSL_X509_free(x509);
#endif
#ifdef TEST_RSA_THREADS_CRL
    ExpectIntEQ(wolfSSL_X509_CRL_sign(crl, pkey, wolfSSL_EVP_sha256()),
        WOLFSSL_SUCCESS);
    wolfSSL_X509_CRL_free(crl);
#endif

    wolfSSL_EVP_PKEY_free(other);
    wolfSSL_EVP_PKEY_free(pkey);
    RSA_free(rsa);
    BIO_free(bio);
#endif
    return EXPECT_RESULT();
}

/* A thread cancelled while it holds a key's lock, in its first signature,
 * leaves the key unlocked and is cancelled once it lets go. */
int test_wolfSSL_RSA_lock_cancel(void)
{
    EXPECT_DECLS;
#if defined(TEST_RSA_THREADS) && defined(TEST_RSA_THREADS_CANCEL)
    RsaThreadData data;
    pthread_t thread;
    void* res = NULL;
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned char sig[2048 / 8];
    unsigned char threadSig[2048 / 8];
    unsigned int sigLen = sizeof(sig);
    RSA* rsa = NULL;
    int registered = 0;
    int started = 0;
    int joined = 0;
    int unlocked = 0;
    int oldState = 0;
    int state = 0;
    int i;

    XMEMSET(hash, 0x5a, sizeof(hash));
    XMEMSET(&data, 0, sizeof(data));
    XMEMSET(&thread, 0, sizeof(thread));
    WOLFSSL_ATOMIC_STORE(test_RSA_cancelStage, 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(RSA_CANCEL_DEVID,
        test_RSA_cancel_cryptocb, NULL), 0);
    registered = EXPECT_SUCCESS();
    ExpectNotNull(rsa = wolfSSL_RSA_new_ex(NULL, RSA_CANCEL_DEVID));
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(rsa, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_RSA_LOAD_PRIVATE), 1);

    if (EXPECT_SUCCESS()) {
        data.rsa = rsa;
        data.hash = hash;
        data.out = threadSig;
        data.sigLen = sizeof(threadSig);
        /* A key left locked fails the run rather than hanging it. */
        (void)alarm(30);
        WOLFSSL_ATOMIC_STORE(test_RSA_cancelStage, 1);
        ExpectIntEQ(pthread_create(&thread, NULL, test_RSA_cancel_sign_thread,
            &data), 0);
        started = EXPECT_SUCCESS();
    }
    if (started) {
        for (i = 0; (i < 1000) &&
                (WOLFSSL_ATOMIC_LOAD(test_RSA_cancelStage) < 2); i++) {
            test_RSA_cancel_sleep_ms(10);
        }
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(test_RSA_cancelStage), 2);
        ExpectIntEQ(pthread_cancel(thread), 0);
        WOLFSSL_ATOMIC_STORE(test_RSA_cancelStage, 3);
        joined = (pthread_join(thread, &res) == 0);
        ExpectTrue(joined);
        /* Held off under the lock, the cancel acted once it was let go. */
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(test_RSA_cancelStage), 4);
        ExpectTrue(res == PTHREAD_CANCELED);
    }

    ExpectIntEQ(RSA_size(rsa), (int)sizeof(sig));
    unlocked = EXPECT_SUCCESS();
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), sig, &sigLen, rsa),
        1);
    /* A caller that had cancellation off still has it off. */
    ExpectIntEQ(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &oldState), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(RSA_size(rsa), (int)sizeof(sig));
        DoExpectIntEQ(pthread_setcancelstate(oldState, &state), 0);
        ExpectIntEQ(state, PTHREAD_CANCEL_DISABLE);
    }
    (void)alarm(0);
    /* A key whose lock a cancelled thread may still hold is left. */
    if (!started || unlocked || (joined && (res != PTHREAD_CANCELED))) {
        RSA_free(rsa);
    }
    if (registered) {
        wc_CryptoCb_UnRegisterDevice(RSA_CANCEL_DEVID);
    }
#endif
    return EXPECT_RESULT();
}

/* An ex_data cleanup callback can still use the key being freed. */
int test_wolfSSL_RSA_free_ex_data(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(HAVE_EX_DATA) && \
    defined(HAVE_EX_DATA_CLEANUP_HOOKS)
    const unsigned char* der = client_key_der_2048;
    RSA* rsa = NULL;

    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, sizeof_client_key_der_2048));
    ExpectIntEQ(wolfSSL_RSA_set_ex_data_with_cleanup(rsa, 0, rsa,
        test_RSA_ex_data_cleanup), 1);
    RSA_free(rsa);
    ExpectIntEQ(test_RSA_ex_data_size, 2048 / 8);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_sign(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa;
    unsigned char hash[SHA256_DIGEST_LENGTH];
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
    const unsigned char* pubDer = client_keypub_der_1024;
    size_t pubDerSz = sizeof_client_keypub_der_1024;
    unsigned char signature[1024/8];
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
    const unsigned char* pubDer = client_keypub_der_2048;
    size_t pubDerSz = sizeof_client_keypub_der_2048;
    unsigned char signature[2048/8];
#endif
    unsigned int signatureLen;
    const unsigned char* der;

    XMEMSET(hash, 0, sizeof(hash));

    der = privDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    /* Invalid parameters. */
    ExpectIntEQ(RSA_sign(NID_rsaEncryption, NULL, 0, NULL, NULL, NULL), 0);
    ExpectIntEQ(RSA_sign(NID_rsaEncryption, hash, sizeof(hash), signature,
        &signatureLen, rsa), 0);
    ExpectIntEQ(RSA_sign(NID_sha256, NULL, sizeof(hash), signature,
        &signatureLen, rsa), 0);
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), NULL,
        &signatureLen, rsa), 0);
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
        NULL, rsa), 0);
    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
        &signatureLen, NULL), 0);

    ExpectIntEQ(RSA_sign(NID_sha256, hash, sizeof(hash), signature,
        &signatureLen, rsa), 1);

    RSA_free(rsa);
    der = pubDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPublicKey(&rsa, &der, pubDerSz));

    ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
        signatureLen, rsa), 1);

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_sign_ex(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa = NULL;
    unsigned char hash[SHA256_DIGEST_LENGTH];
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
    const unsigned char* pubDer = client_keypub_der_1024;
    size_t pubDerSz = sizeof_client_keypub_der_1024;
    unsigned char signature[1024/8];
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
    const unsigned char* pubDer = client_keypub_der_2048;
    size_t pubDerSz = sizeof_client_keypub_der_2048;
    unsigned char signature[2048/8];
#endif
    unsigned int signatureLen;
    const unsigned char* der;
    unsigned char encodedHash[51];
    unsigned int encodedHashLen;
    const unsigned char expEncHash[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20,
        /* Hash data */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };

    XMEMSET(hash, 0, sizeof(hash));

    ExpectNotNull(rsa = wolfSSL_RSA_new());
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), signature,
        &signatureLen, rsa, 1), 0);
    wolfSSL_RSA_free(rsa);

    der = privDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_rsaEncryption,NULL, 0, NULL, NULL, NULL,
        -1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_rsaEncryption, hash, sizeof(hash),
        signature, &signatureLen, rsa, 1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, NULL, sizeof(hash), signature,
        &signatureLen, rsa, 1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), NULL,
        &signatureLen, rsa, 1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), signature,
        NULL, rsa, 1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), signature,
        &signatureLen, NULL, 1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), signature,
        &signatureLen, rsa, -1), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, NULL, sizeof(hash), signature,
        &signatureLen, rsa, 0), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), NULL,
        &signatureLen, rsa, 0), 0);
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), signature,
        NULL, rsa, 0), 0);

    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), signature,
        &signatureLen, rsa, 1), 1);
    /* Test returning encoded hash. */
    ExpectIntEQ(wolfSSL_RSA_sign_ex(NID_sha256, hash, sizeof(hash), encodedHash,
        &encodedHashLen, rsa, 0), 1);
    ExpectIntEQ(encodedHashLen, sizeof(expEncHash));
    ExpectIntEQ(XMEMCMP(encodedHash, expEncHash, sizeof(expEncHash)), 0);

    RSA_free(rsa);
    der = pubDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPublicKey(&rsa, &der, pubDerSz));

    ExpectIntEQ(RSA_verify(NID_sha256, hash, sizeof(hash), signature,
        signatureLen, rsa), 1);

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_RSA_public_decrypt(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa;
    unsigned char msg[SHA256_DIGEST_LENGTH];
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* pubDer = client_keypub_der_1024;
    size_t pubDerSz = sizeof_client_keypub_der_1024;
    unsigned char decMsg[1024/8];
    const unsigned char encMsg[] = {
        0x45, 0x8e, 0x6e, 0x7a, 0x9c, 0xe1, 0x67, 0x36,
        0x72, 0xfc, 0x9d, 0x05, 0xdf, 0xc2, 0xaf, 0x54,
        0xc5, 0x2f, 0x94, 0xb8, 0xc7, 0x82, 0x40, 0xfa,
        0xa7, 0x8c, 0xb1, 0x89, 0x40, 0xc3, 0x59, 0x5a,
        0x77, 0x08, 0x54, 0x93, 0x43, 0x7f, 0xc4, 0xb7,
        0xc4, 0x78, 0xf1, 0xf8, 0xab, 0xbf, 0xc2, 0x81,
        0x5d, 0x97, 0xea, 0x7a, 0x60, 0x90, 0x51, 0xb7,
        0x47, 0x78, 0x48, 0x1e, 0x88, 0x6b, 0x89, 0xde,
        0xce, 0x41, 0x41, 0xae, 0x49, 0xf6, 0xfd, 0x2d,
        0x2d, 0x9c, 0x70, 0x7d, 0xf9, 0xcf, 0x77, 0x5f,
        0x06, 0xc7, 0x20, 0xe3, 0x57, 0xd4, 0xd8, 0x1a,
        0x96, 0xa2, 0x39, 0xb0, 0x6e, 0x8e, 0x68, 0xf8,
        0x57, 0x7b, 0x26, 0x88, 0x17, 0xc4, 0xb7, 0xf1,
        0x59, 0xfa, 0xb6, 0x95, 0xdd, 0x1e, 0xe8, 0xd8,
        0x4e, 0xbd, 0xcd, 0x41, 0xad, 0xc7, 0xe2, 0x39,
        0xb8, 0x00, 0xca, 0xf5, 0x59, 0xdf, 0xf8, 0x43
    };
#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2)) && \
    defined(WC_RSA_NO_PADDING)
    const unsigned char encMsgNoPad[] = {
        0x0d, 0x41, 0x5a, 0xc7, 0x60, 0xd7, 0xbe, 0xb6,
        0x42, 0xd1, 0x65, 0xb1, 0x7e, 0x59, 0x54, 0xcc,
        0x76, 0x62, 0xd0, 0x2f, 0x4d, 0xe3, 0x23, 0x62,
        0xc8, 0x14, 0xfe, 0x5e, 0xa1, 0xc7, 0x05, 0xee,
        0x9e, 0x28, 0x2e, 0xf5, 0xfd, 0xa4, 0xc0, 0x43,
        0x55, 0xa2, 0x6b, 0x6b, 0x16, 0xa7, 0x63, 0x06,
        0xa7, 0x78, 0x4f, 0xda, 0xae, 0x10, 0x6d, 0xd1,
        0x2e, 0x1d, 0xbb, 0xbc, 0xc4, 0x1d, 0x82, 0xe4,
        0xc6, 0x76, 0x77, 0xa6, 0x0a, 0xef, 0xd2, 0x89,
        0xff, 0x30, 0x85, 0x22, 0xa0, 0x68, 0x88, 0x54,
        0xa3, 0xd1, 0x92, 0xd1, 0x3f, 0x57, 0xe4, 0xc7,
        0x43, 0x5a, 0x8b, 0xb3, 0x86, 0xaf, 0xd5, 0x6d,
        0x07, 0xe1, 0xa0, 0x5f, 0xe1, 0x9a, 0x06, 0xba,
        0x56, 0xd2, 0xb0, 0x73, 0xf5, 0xb3, 0xd0, 0x5f,
        0xc0, 0xbf, 0x22, 0x4c, 0x54, 0x4e, 0x11, 0xe2,
        0xc5, 0xf8, 0x66, 0x39, 0x9d, 0x70, 0x90, 0x31
    };
#endif
#else
    const unsigned char* pubDer = client_keypub_der_2048;
    size_t pubDerSz = sizeof_client_keypub_der_2048;
    unsigned char decMsg[2048/8];
    const unsigned char encMsg[] = {
        0x16, 0x5d, 0xbb, 0x00, 0x38, 0x73, 0x01, 0x34,
        0xca, 0x59, 0xc6, 0x8b, 0x64, 0x70, 0x89, 0xf5,
        0x50, 0x2d, 0x1d, 0x69, 0x1f, 0x07, 0x1e, 0x31,
        0xae, 0x9b, 0xa6, 0x6e, 0xee, 0x80, 0xd9, 0x9e,
        0x59, 0x33, 0x70, 0x30, 0x28, 0x42, 0x7d, 0x24,
        0x36, 0x95, 0x6b, 0xf9, 0x0a, 0x23, 0xcb, 0xce,
        0x66, 0xa5, 0x07, 0x5e, 0x11, 0xa7, 0xdc, 0xfb,
        0xd9, 0xc2, 0x51, 0xf0, 0x05, 0xc9, 0x39, 0xb3,
        0xae, 0xff, 0xfb, 0xe9, 0xb1, 0x9a, 0x54, 0xac,
        0x1d, 0xca, 0x42, 0x1a, 0xfd, 0x7c, 0x97, 0xa0,
        0x60, 0x2b, 0xcd, 0xb6, 0x36, 0x33, 0xfc, 0x44,
        0x69, 0xf7, 0x2e, 0x8c, 0x3b, 0x5f, 0xb4, 0x9f,
        0xa7, 0x02, 0x8f, 0x6d, 0x6b, 0x79, 0x10, 0x32,
        0x7d, 0xf4, 0x5d, 0xa1, 0x63, 0x22, 0x59, 0xc4,
        0x44, 0x8e, 0x44, 0x24, 0x8b, 0x14, 0x9d, 0x2b,
        0xb5, 0xd3, 0xad, 0x9a, 0x87, 0x0d, 0xe7, 0x70,
        0x6d, 0xe9, 0xae, 0xaa, 0x52, 0xbf, 0x1a, 0x9b,
        0xc8, 0x3d, 0x45, 0x7c, 0xd1, 0x90, 0xe3, 0xd9,
        0x57, 0xcf, 0xc3, 0x29, 0x69, 0x05, 0x07, 0x96,
        0x2e, 0x46, 0x74, 0x0a, 0xa7, 0x76, 0x8b, 0xc0,
        0x1c, 0x04, 0x80, 0x08, 0xa0, 0x94, 0x7e, 0xbb,
        0x2d, 0x99, 0xe9, 0xab, 0x18, 0x4d, 0x48, 0x2d,
        0x94, 0x5e, 0x50, 0x21, 0x42, 0xdf, 0xf5, 0x61,
        0x42, 0x7d, 0x86, 0x5d, 0x9e, 0x89, 0xc9, 0x5b,
        0x24, 0xab, 0xa1, 0xd8, 0x20, 0x45, 0xcb, 0x81,
        0xcf, 0xc5, 0x25, 0x7d, 0x11, 0x6e, 0xbd, 0x80,
        0xac, 0xba, 0xdc, 0xef, 0xb9, 0x05, 0x9c, 0xd5,
        0xc2, 0x26, 0x57, 0x69, 0x8b, 0x08, 0x27, 0xc7,
        0xea, 0xbe, 0xaf, 0x52, 0x21, 0x95, 0x9f, 0xa0,
        0x2f, 0x2f, 0x53, 0x7c, 0x2f, 0xa3, 0x0b, 0x79,
        0x39, 0x01, 0xa3, 0x37, 0x46, 0xa8, 0xc4, 0x34,
        0x41, 0x20, 0x7c, 0x3f, 0x70, 0x9a, 0x47, 0xe8
    };
#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2)) && \
    defined(WC_RSA_NO_PADDING)
    const unsigned char encMsgNoPad[] = {
        0x79, 0x69, 0xdc, 0x0d, 0xff, 0x09, 0xeb, 0x91,
        0xbc, 0xda, 0xe4, 0xd3, 0xcd, 0xd5, 0xd3, 0x1c,
        0xb9, 0x66, 0xa8, 0x02, 0xf3, 0x75, 0x40, 0xf1,
        0x38, 0x4a, 0x37, 0x7b, 0x19, 0xc8, 0xcd, 0xea,
        0x79, 0xa8, 0x51, 0x32, 0x00, 0x3f, 0x4c, 0xde,
        0xaa, 0xe5, 0xe2, 0x7c, 0x10, 0xcd, 0x6e, 0x00,
        0xc6, 0xc4, 0x63, 0x98, 0x58, 0x9b, 0x38, 0xca,
        0xf0, 0x5d, 0xc8, 0xf0, 0x57, 0xf6, 0x21, 0x50,
        0x3f, 0x63, 0x05, 0x9f, 0xbf, 0xb6, 0x3b, 0x50,
        0x85, 0x06, 0x34, 0x08, 0x57, 0xb9, 0x44, 0xce,
        0xe4, 0x66, 0xbf, 0x0c, 0xfe, 0x36, 0xa4, 0x5b,
        0xed, 0x2d, 0x7d, 0xed, 0xf1, 0xbd, 0xda, 0x3e,
        0x19, 0x1f, 0x99, 0xc8, 0xe4, 0xc2, 0xbb, 0xb5,
        0x6c, 0x83, 0x22, 0xd1, 0xe7, 0x57, 0xcf, 0x1b,
        0x91, 0x0c, 0xa5, 0x47, 0x06, 0x71, 0x8f, 0x93,
        0xf3, 0xad, 0xdb, 0xe3, 0xf8, 0xa0, 0x0b, 0xcd,
        0x89, 0x4e, 0xa5, 0xb5, 0x03, 0x68, 0x61, 0x89,
        0x0b, 0xe2, 0x03, 0x8b, 0x1f, 0x54, 0xae, 0x0f,
        0xfa, 0xf0, 0xb7, 0x0f, 0x8c, 0x84, 0x35, 0x13,
        0x8d, 0x65, 0x1f, 0x2c, 0xd5, 0xce, 0xc4, 0x6c,
        0x98, 0x67, 0xe4, 0x1a, 0x85, 0x67, 0x69, 0x17,
        0x17, 0x5a, 0x5d, 0xfd, 0x23, 0xdd, 0x03, 0x3f,
        0x6d, 0x7a, 0xb6, 0x8b, 0x99, 0xc0, 0xb6, 0x70,
        0x86, 0xac, 0xf6, 0x02, 0xc2, 0x28, 0x42, 0xed,
        0x06, 0xcf, 0xca, 0x3d, 0x07, 0x16, 0xf0, 0x0e,
        0x04, 0x55, 0x1e, 0x59, 0x3f, 0x32, 0xc7, 0x12,
        0xc5, 0x0d, 0x9d, 0x64, 0x7d, 0x2e, 0xd4, 0xbc,
        0x8c, 0x24, 0x42, 0x94, 0x2b, 0xf6, 0x11, 0x7f,
        0xb1, 0x1c, 0x09, 0x12, 0x6f, 0x5e, 0x2e, 0x7a,
        0xc6, 0x01, 0xe0, 0x98, 0x31, 0xb7, 0x13, 0x03,
        0xce, 0x29, 0xe1, 0xef, 0x9d, 0xdf, 0x9b, 0xa5,
        0xba, 0x0b, 0xad, 0xf2, 0xeb, 0x2f, 0xf9, 0xd1
    };
#endif
#endif
    const unsigned char* der;
#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2)) && \
    defined(WC_RSA_NO_PADDING)
    int i;
#endif

    XMEMSET(msg, 0, sizeof(msg));

    der = pubDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPublicKey(&rsa, &der, pubDerSz));

    ExpectIntEQ(RSA_public_decrypt(0, NULL, NULL, NULL, 0), -1);
    ExpectIntEQ(RSA_public_decrypt(-1, encMsg, decMsg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_decrypt(sizeof(encMsg), NULL, decMsg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_decrypt(sizeof(encMsg), encMsg, NULL, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_decrypt(sizeof(encMsg), encMsg, decMsg, NULL,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_decrypt(sizeof(encMsg), encMsg, decMsg, rsa,
        RSA_PKCS1_PSS_PADDING), -1);

    ExpectIntEQ(RSA_public_decrypt(sizeof(encMsg), encMsg, decMsg, rsa,
        RSA_PKCS1_PADDING), 32);
    ExpectIntEQ(XMEMCMP(decMsg, msg, sizeof(msg)), 0);

#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2)) && \
    defined(WC_RSA_NO_PADDING)
    ExpectIntEQ(RSA_public_decrypt(sizeof(encMsgNoPad), encMsgNoPad, decMsg,
        rsa, RSA_NO_PADDING), sizeof(decMsg));
    /* Zeros before actual data. */
    for (i = 0; i < (int)(sizeof(decMsg) - sizeof(msg)); i += sizeof(msg)) {
        ExpectIntEQ(XMEMCMP(decMsg + i, msg, sizeof(msg)), 0);
    }
    /* Check actual data. */
    XMEMSET(msg, 0x01, sizeof(msg));
    ExpectIntEQ(XMEMCMP(decMsg + i, msg, sizeof(msg)), 0);
#endif

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_private_encrypt(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa;
    unsigned char msg[SHA256_DIGEST_LENGTH];
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
    unsigned char encMsg[1024/8];
    const unsigned char expEncMsg[] = {
        0x45, 0x8e, 0x6e, 0x7a, 0x9c, 0xe1, 0x67, 0x36,
        0x72, 0xfc, 0x9d, 0x05, 0xdf, 0xc2, 0xaf, 0x54,
        0xc5, 0x2f, 0x94, 0xb8, 0xc7, 0x82, 0x40, 0xfa,
        0xa7, 0x8c, 0xb1, 0x89, 0x40, 0xc3, 0x59, 0x5a,
        0x77, 0x08, 0x54, 0x93, 0x43, 0x7f, 0xc4, 0xb7,
        0xc4, 0x78, 0xf1, 0xf8, 0xab, 0xbf, 0xc2, 0x81,
        0x5d, 0x97, 0xea, 0x7a, 0x60, 0x90, 0x51, 0xb7,
        0x47, 0x78, 0x48, 0x1e, 0x88, 0x6b, 0x89, 0xde,
        0xce, 0x41, 0x41, 0xae, 0x49, 0xf6, 0xfd, 0x2d,
        0x2d, 0x9c, 0x70, 0x7d, 0xf9, 0xcf, 0x77, 0x5f,
        0x06, 0xc7, 0x20, 0xe3, 0x57, 0xd4, 0xd8, 0x1a,
        0x96, 0xa2, 0x39, 0xb0, 0x6e, 0x8e, 0x68, 0xf8,
        0x57, 0x7b, 0x26, 0x88, 0x17, 0xc4, 0xb7, 0xf1,
        0x59, 0xfa, 0xb6, 0x95, 0xdd, 0x1e, 0xe8, 0xd8,
        0x4e, 0xbd, 0xcd, 0x41, 0xad, 0xc7, 0xe2, 0x39,
        0xb8, 0x00, 0xca, 0xf5, 0x59, 0xdf, 0xf8, 0x43
    };
#ifdef WC_RSA_NO_PADDING
    const unsigned char expEncMsgNoPad[] = {
        0x0d, 0x41, 0x5a, 0xc7, 0x60, 0xd7, 0xbe, 0xb6,
        0x42, 0xd1, 0x65, 0xb1, 0x7e, 0x59, 0x54, 0xcc,
        0x76, 0x62, 0xd0, 0x2f, 0x4d, 0xe3, 0x23, 0x62,
        0xc8, 0x14, 0xfe, 0x5e, 0xa1, 0xc7, 0x05, 0xee,
        0x9e, 0x28, 0x2e, 0xf5, 0xfd, 0xa4, 0xc0, 0x43,
        0x55, 0xa2, 0x6b, 0x6b, 0x16, 0xa7, 0x63, 0x06,
        0xa7, 0x78, 0x4f, 0xda, 0xae, 0x10, 0x6d, 0xd1,
        0x2e, 0x1d, 0xbb, 0xbc, 0xc4, 0x1d, 0x82, 0xe4,
        0xc6, 0x76, 0x77, 0xa6, 0x0a, 0xef, 0xd2, 0x89,
        0xff, 0x30, 0x85, 0x22, 0xa0, 0x68, 0x88, 0x54,
        0xa3, 0xd1, 0x92, 0xd1, 0x3f, 0x57, 0xe4, 0xc7,
        0x43, 0x5a, 0x8b, 0xb3, 0x86, 0xaf, 0xd5, 0x6d,
        0x07, 0xe1, 0xa0, 0x5f, 0xe1, 0x9a, 0x06, 0xba,
        0x56, 0xd2, 0xb0, 0x73, 0xf5, 0xb3, 0xd0, 0x5f,
        0xc0, 0xbf, 0x22, 0x4c, 0x54, 0x4e, 0x11, 0xe2,
        0xc5, 0xf8, 0x66, 0x39, 0x9d, 0x70, 0x90, 0x31
    };
#endif
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
    unsigned char encMsg[2048/8];
    const unsigned char expEncMsg[] = {
        0x16, 0x5d, 0xbb, 0x00, 0x38, 0x73, 0x01, 0x34,
        0xca, 0x59, 0xc6, 0x8b, 0x64, 0x70, 0x89, 0xf5,
        0x50, 0x2d, 0x1d, 0x69, 0x1f, 0x07, 0x1e, 0x31,
        0xae, 0x9b, 0xa6, 0x6e, 0xee, 0x80, 0xd9, 0x9e,
        0x59, 0x33, 0x70, 0x30, 0x28, 0x42, 0x7d, 0x24,
        0x36, 0x95, 0x6b, 0xf9, 0x0a, 0x23, 0xcb, 0xce,
        0x66, 0xa5, 0x07, 0x5e, 0x11, 0xa7, 0xdc, 0xfb,
        0xd9, 0xc2, 0x51, 0xf0, 0x05, 0xc9, 0x39, 0xb3,
        0xae, 0xff, 0xfb, 0xe9, 0xb1, 0x9a, 0x54, 0xac,
        0x1d, 0xca, 0x42, 0x1a, 0xfd, 0x7c, 0x97, 0xa0,
        0x60, 0x2b, 0xcd, 0xb6, 0x36, 0x33, 0xfc, 0x44,
        0x69, 0xf7, 0x2e, 0x8c, 0x3b, 0x5f, 0xb4, 0x9f,
        0xa7, 0x02, 0x8f, 0x6d, 0x6b, 0x79, 0x10, 0x32,
        0x7d, 0xf4, 0x5d, 0xa1, 0x63, 0x22, 0x59, 0xc4,
        0x44, 0x8e, 0x44, 0x24, 0x8b, 0x14, 0x9d, 0x2b,
        0xb5, 0xd3, 0xad, 0x9a, 0x87, 0x0d, 0xe7, 0x70,
        0x6d, 0xe9, 0xae, 0xaa, 0x52, 0xbf, 0x1a, 0x9b,
        0xc8, 0x3d, 0x45, 0x7c, 0xd1, 0x90, 0xe3, 0xd9,
        0x57, 0xcf, 0xc3, 0x29, 0x69, 0x05, 0x07, 0x96,
        0x2e, 0x46, 0x74, 0x0a, 0xa7, 0x76, 0x8b, 0xc0,
        0x1c, 0x04, 0x80, 0x08, 0xa0, 0x94, 0x7e, 0xbb,
        0x2d, 0x99, 0xe9, 0xab, 0x18, 0x4d, 0x48, 0x2d,
        0x94, 0x5e, 0x50, 0x21, 0x42, 0xdf, 0xf5, 0x61,
        0x42, 0x7d, 0x86, 0x5d, 0x9e, 0x89, 0xc9, 0x5b,
        0x24, 0xab, 0xa1, 0xd8, 0x20, 0x45, 0xcb, 0x81,
        0xcf, 0xc5, 0x25, 0x7d, 0x11, 0x6e, 0xbd, 0x80,
        0xac, 0xba, 0xdc, 0xef, 0xb9, 0x05, 0x9c, 0xd5,
        0xc2, 0x26, 0x57, 0x69, 0x8b, 0x08, 0x27, 0xc7,
        0xea, 0xbe, 0xaf, 0x52, 0x21, 0x95, 0x9f, 0xa0,
        0x2f, 0x2f, 0x53, 0x7c, 0x2f, 0xa3, 0x0b, 0x79,
        0x39, 0x01, 0xa3, 0x37, 0x46, 0xa8, 0xc4, 0x34,
        0x41, 0x20, 0x7c, 0x3f, 0x70, 0x9a, 0x47, 0xe8
    };
#ifdef WC_RSA_NO_PADDING
    const unsigned char expEncMsgNoPad[] = {
        0x79, 0x69, 0xdc, 0x0d, 0xff, 0x09, 0xeb, 0x91,
        0xbc, 0xda, 0xe4, 0xd3, 0xcd, 0xd5, 0xd3, 0x1c,
        0xb9, 0x66, 0xa8, 0x02, 0xf3, 0x75, 0x40, 0xf1,
        0x38, 0x4a, 0x37, 0x7b, 0x19, 0xc8, 0xcd, 0xea,
        0x79, 0xa8, 0x51, 0x32, 0x00, 0x3f, 0x4c, 0xde,
        0xaa, 0xe5, 0xe2, 0x7c, 0x10, 0xcd, 0x6e, 0x00,
        0xc6, 0xc4, 0x63, 0x98, 0x58, 0x9b, 0x38, 0xca,
        0xf0, 0x5d, 0xc8, 0xf0, 0x57, 0xf6, 0x21, 0x50,
        0x3f, 0x63, 0x05, 0x9f, 0xbf, 0xb6, 0x3b, 0x50,
        0x85, 0x06, 0x34, 0x08, 0x57, 0xb9, 0x44, 0xce,
        0xe4, 0x66, 0xbf, 0x0c, 0xfe, 0x36, 0xa4, 0x5b,
        0xed, 0x2d, 0x7d, 0xed, 0xf1, 0xbd, 0xda, 0x3e,
        0x19, 0x1f, 0x99, 0xc8, 0xe4, 0xc2, 0xbb, 0xb5,
        0x6c, 0x83, 0x22, 0xd1, 0xe7, 0x57, 0xcf, 0x1b,
        0x91, 0x0c, 0xa5, 0x47, 0x06, 0x71, 0x8f, 0x93,
        0xf3, 0xad, 0xdb, 0xe3, 0xf8, 0xa0, 0x0b, 0xcd,
        0x89, 0x4e, 0xa5, 0xb5, 0x03, 0x68, 0x61, 0x89,
        0x0b, 0xe2, 0x03, 0x8b, 0x1f, 0x54, 0xae, 0x0f,
        0xfa, 0xf0, 0xb7, 0x0f, 0x8c, 0x84, 0x35, 0x13,
        0x8d, 0x65, 0x1f, 0x2c, 0xd5, 0xce, 0xc4, 0x6c,
        0x98, 0x67, 0xe4, 0x1a, 0x85, 0x67, 0x69, 0x17,
        0x17, 0x5a, 0x5d, 0xfd, 0x23, 0xdd, 0x03, 0x3f,
        0x6d, 0x7a, 0xb6, 0x8b, 0x99, 0xc0, 0xb6, 0x70,
        0x86, 0xac, 0xf6, 0x02, 0xc2, 0x28, 0x42, 0xed,
        0x06, 0xcf, 0xca, 0x3d, 0x07, 0x16, 0xf0, 0x0e,
        0x04, 0x55, 0x1e, 0x59, 0x3f, 0x32, 0xc7, 0x12,
        0xc5, 0x0d, 0x9d, 0x64, 0x7d, 0x2e, 0xd4, 0xbc,
        0x8c, 0x24, 0x42, 0x94, 0x2b, 0xf6, 0x11, 0x7f,
        0xb1, 0x1c, 0x09, 0x12, 0x6f, 0x5e, 0x2e, 0x7a,
        0xc6, 0x01, 0xe0, 0x98, 0x31, 0xb7, 0x13, 0x03,
        0xce, 0x29, 0xe1, 0xef, 0x9d, 0xdf, 0x9b, 0xa5,
        0xba, 0x0b, 0xad, 0xf2, 0xeb, 0x2f, 0xf9, 0xd1
    };
#endif
#endif
    const unsigned char* der;

    XMEMSET(msg, 0x00, sizeof(msg));

    der = privDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    ExpectIntEQ(RSA_private_encrypt(0, NULL, NULL, NULL, 0), -1);
    ExpectIntEQ(RSA_private_encrypt(0, msg, encMsg, rsa, RSA_PKCS1_PADDING),
        -1);
    ExpectIntEQ(RSA_private_encrypt(sizeof(msg), NULL, encMsg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_encrypt(sizeof(msg), msg, NULL, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_encrypt(sizeof(msg), msg, encMsg, NULL,
         RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_encrypt(sizeof(msg), msg, encMsg, rsa,
         RSA_PKCS1_PSS_PADDING), -1);

    ExpectIntEQ(RSA_private_encrypt(sizeof(msg), msg, encMsg, rsa,
         RSA_PKCS1_PADDING), sizeof(encMsg));
    ExpectIntEQ(XMEMCMP(encMsg, expEncMsg, sizeof(expEncMsg)), 0);

#ifdef WC_RSA_NO_PADDING
    /* Non-zero message. */
    XMEMSET(msg, 0x01, sizeof(msg));
    ExpectIntEQ(RSA_private_encrypt(sizeof(msg), msg, encMsg, rsa,
         RSA_NO_PADDING), sizeof(encMsg));
    ExpectIntEQ(XMEMCMP(encMsg, expEncMsgNoPad, sizeof(expEncMsgNoPad)), 0);
#endif

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_public_encrypt(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA* rsa = NULL;
    const unsigned char msg[2048/8] = { 0 };
    unsigned char encMsg[2048/8];

    ExpectNotNull(rsa = RSA_new());

    ExpectIntEQ(RSA_public_encrypt(-1, msg, encMsg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_encrypt(sizeof(msg), NULL, encMsg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_encrypt(sizeof(msg), msg, NULL, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_encrypt(sizeof(msg), msg, encMsg, NULL,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_public_encrypt(sizeof(msg), msg, encMsg, rsa,
        RSA_PKCS1_PSS_PADDING), -1);
    /* Empty RSA key. */
    ExpectIntEQ(RSA_public_encrypt(sizeof(msg), msg, encMsg, rsa,
        RSA_PKCS1_PADDING), -1);

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_private_decrypt(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA* rsa = NULL;
    unsigned char msg[2048/8];
    const unsigned char encMsg[2048/8] = { 0 };
#if !defined(WOLFSSL_NO_MALLOC) && !defined(WC_NO_RNG)
    static const unsigned char plain[] = "message";
    static const int pads[][2] = {
        { RSA_PKCS1_PADDING, 11 },
    #if !defined(HAVE_FIPS) && !defined(WC_NO_RSA_OAEP) && !defined(NO_SHA)
        { RSA_PKCS1_OAEP_PADDING, 42 },
    #endif
    };
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* der = client_key_der_1024;
    long derSz = sizeof_client_key_der_1024;
#else
    const unsigned char* der = client_key_der_2048;
    long derSz = sizeof_client_key_der_2048;
#endif
    unsigned char* dec = NULL;
    int sz = 0;
    size_t i;
#endif

    ExpectNotNull(rsa = RSA_new());

    ExpectIntEQ(RSA_private_decrypt(-1, encMsg, msg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_decrypt(sizeof(encMsg), NULL, msg, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_decrypt(sizeof(encMsg), encMsg, NULL, rsa,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_decrypt(sizeof(encMsg), encMsg, msg, NULL,
        RSA_PKCS1_PADDING), -1);
    ExpectIntEQ(RSA_private_decrypt(sizeof(encMsg), encMsg, msg, rsa,
        RSA_PKCS1_PSS_PADDING), -1);
    /* Empty RSA key. */
    ExpectIntEQ(RSA_private_decrypt(sizeof(encMsg), encMsg, msg, rsa,
        RSA_PKCS1_PADDING), -1);

    RSA_free(rsa);
#if !defined(WOLFSSL_NO_MALLOC) && !defined(WC_NO_RNG)
    /* A buffer of the longest message the padding allows gets the message. */
    rsa = NULL;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, derSz));
    ExpectIntGT(sz = RSA_size(rsa), 42);
    for (i = 0; EXPECT_SUCCESS() && i < sizeof(pads) / sizeof(pads[0]);
         i++) {
        ExpectIntEQ(RSA_public_encrypt(sizeof(plain), plain, msg, rsa,
            pads[i][0]), sz);
        ExpectNotNull(dec = (unsigned char*)XMALLOC((size_t)(sz - pads[i][1]),
            NULL, DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(RSA_private_decrypt(sz, msg, dec, rsa, pads[i][0]),
            (int)sizeof(plain));
        ExpectBufEQ(dec, plain, sizeof(plain));
        XFREE(dec, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        dec = NULL;
    }
    RSA_free(rsa);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_GenAdd(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA *rsa;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
    const unsigned char* pubDer = client_keypub_der_1024;
    size_t pubDerSz = sizeof_client_keypub_der_1024;
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
    const unsigned char* pubDer = client_keypub_der_2048;
    size_t pubDerSz = sizeof_client_keypub_der_2048;
#endif
    const unsigned char* der;

    der = privDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    ExpectIntEQ(wolfSSL_RSA_GenAdd(NULL), -1);
#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
    !defined(RSA_LOW_MEM)
    ExpectIntEQ(wolfSSL_RSA_GenAdd(rsa), 1);
#else
    /* dmp1 and dmq1 are not set (allocated) in this config */
    ExpectIntEQ(wolfSSL_RSA_GenAdd(rsa), -1);
#endif

    RSA_free(rsa);
    der = pubDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPublicKey(&rsa, &der, pubDerSz));
    /* Need private values. */
    ExpectIntEQ(wolfSSL_RSA_GenAdd(rsa), -1);

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_blinding_on(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_WOLFSSL_STUB)
    RSA *rsa;
    WOLFSSL_BN_CTX *bnCtx = NULL;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
#endif
    const unsigned char* der;

    der = privDer;
    rsa = NULL;
    ExpectNotNull(d2i_RSAPrivateKey(&rsa, &der, privDerSz));
    ExpectNotNull(bnCtx = wolfSSL_BN_CTX_new());

    /* Does nothing so all parameters are valid. */
    ExpectIntEQ(wolfSSL_RSA_blinding_on(NULL, NULL), 1);
    ExpectIntEQ(wolfSSL_RSA_blinding_on(rsa, NULL), 1);
    ExpectIntEQ(wolfSSL_RSA_blinding_on(NULL, bnCtx), 1);
    ExpectIntEQ(wolfSSL_RSA_blinding_on(rsa, bnCtx), 1);

    wolfSSL_BN_CTX_free(bnCtx);
    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_ex_data(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(OPENSSL_EXTRA)
    RSA* rsa = NULL;
    unsigned char data[1];

    ExpectNotNull(rsa = RSA_new());

    ExpectNull(wolfSSL_RSA_get_ex_data(NULL, 0));
    ExpectNull(wolfSSL_RSA_get_ex_data(rsa, 0));
#ifdef MAX_EX_DATA
    ExpectNull(wolfSSL_RSA_get_ex_data(rsa, MAX_EX_DATA));
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(rsa, MAX_EX_DATA, data), 0);
#endif
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(NULL, 0, NULL), 0);
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(NULL, 0, data), 0);

#ifdef HAVE_EX_DATA
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(rsa, 0, NULL), 1);
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(rsa, 0, data), 1);
    ExpectPtrEq(wolfSSL_RSA_get_ex_data(rsa, 0), data);
#else
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(rsa, 0, NULL), 0);
    ExpectIntEQ(wolfSSL_RSA_set_ex_data(rsa, 0, data), 0);
    ExpectNull(wolfSSL_RSA_get_ex_data(rsa, 0));
#endif

    RSA_free(rsa);
#endif /* !NO_RSA && OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_RSA_LoadDer(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL))
    RSA *rsa = NULL;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
#endif

    ExpectNotNull(rsa = RSA_new());

    ExpectIntEQ(wolfSSL_RSA_LoadDer(NULL, privDer, (int)privDerSz), -1);
    ExpectIntEQ(wolfSSL_RSA_LoadDer(rsa, NULL, (int)privDerSz), -1);
    ExpectIntEQ(wolfSSL_RSA_LoadDer(rsa, privDer, 0), -1);

    ExpectIntEQ(wolfSSL_RSA_LoadDer(rsa, privDer, (int)privDerSz), 1);

    RSA_free(rsa);
#endif /* !NO_RSA && OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

/* Local API. */
int test_wolfSSL_RSA_To_Der(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_TEST_STATIC_BUILD
#if defined(WOLFSSL_KEY_GEN) && defined(OPENSSL_EXTRA) && !defined(NO_RSA)
    RSA* rsa;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
    const unsigned char* pubDer = client_keypub_der_1024;
    size_t pubDerSz = sizeof_client_keypub_der_1024;
    unsigned char out[sizeof(client_key_der_1024)];
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
    const unsigned char* pubDer = client_keypub_der_2048;
    size_t pubDerSz = sizeof_client_keypub_der_2048;
    unsigned char out[sizeof(client_key_der_2048)];
#endif
    const unsigned char* der;
    unsigned char* outDer = NULL;

    der = privDer;
    rsa = NULL;
    ExpectNotNull(wolfSSL_d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    ExpectIntEQ(wolfSSL_RSA_To_Der(NULL, &outDer, 0, HEAP_HINT),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 2, HEAP_HINT),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, NULL, 0, HEAP_HINT), privDerSz);
    outDer = out;
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 0, HEAP_HINT), privDerSz);
    ExpectIntEQ(XMEMCMP(out, privDer, privDerSz), 0);
    outDer = NULL;
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 0, HEAP_HINT), privDerSz);
    ExpectNotNull(outDer);
    ExpectIntEQ(XMEMCMP(outDer, privDer, privDerSz), 0);
    XFREE(outDer, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, NULL, 1, HEAP_HINT), pubDerSz);
    outDer = out;
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 1, HEAP_HINT), pubDerSz);
    ExpectIntEQ(XMEMCMP(out, pubDer, pubDerSz), 0);

    RSA_free(rsa);

    ExpectNotNull(rsa = RSA_new());
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 0, HEAP_HINT),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 1, HEAP_HINT),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    RSA_free(rsa);

    der = pubDer;
    rsa = NULL;
    ExpectNotNull(wolfSSL_d2i_RSAPublicKey(&rsa, &der, pubDerSz));
    ExpectIntEQ(wolfSSL_RSA_To_Der(rsa, &outDer, 0, HEAP_HINT),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    RSA_free(rsa);
#endif
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_PEM_read_RSAPublicKey is a stub function. */
int test_wolfSSL_PEM_read_RSAPublicKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM)
    XFILE file = XBADFILE;
    const char* fname = "./certs/server-keyPub.pem";
    RSA *rsa = NULL;

    ExpectNull(wolfSSL_PEM_read_RSAPublicKey(XBADFILE, NULL, NULL, NULL));

    ExpectTrue((file = XFOPEN(fname, "rb")) != XBADFILE);
    ExpectNotNull(rsa = PEM_read_RSA_PUBKEY(file, NULL, NULL, NULL));
    ExpectIntEQ(RSA_size(rsa), 256);
    RSA_free(rsa);
    if (file != XBADFILE)
        XFCLOSE(file);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_PEM_read_RSAPublicKey is a stub function. */
int test_wolfSSL_PEM_write_RSA_PUBKEY(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
    defined(WOLFSSL_KEY_GEN)
    RSA* rsa = NULL;

    ExpectIntEQ(wolfSSL_PEM_write_RSA_PUBKEY(XBADFILE, NULL), 0);
    ExpectIntEQ(wolfSSL_PEM_write_RSA_PUBKEY(stderr, NULL), 0);
    /* Valid but stub so returns 0. */
    ExpectIntEQ(wolfSSL_PEM_write_RSA_PUBKEY(stderr, rsa), 0);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PEM_write_RSAPrivateKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(OPENSSL_EXTRA) && defined(WOLFSSL_KEY_GEN) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(WOLFSSL_DER_TO_PEM)) && \
    !defined(NO_FILESYSTEM)
    RSA* rsa = NULL;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
#endif
    const unsigned char* der;
#ifndef NO_AES
    unsigned char passwd[] = "password";
#endif

    ExpectNotNull(rsa = RSA_new());
    ExpectIntEQ(wolfSSL_PEM_write_RSAPrivateKey(stderr, rsa, NULL, NULL, 0,
        NULL, NULL), 0);
    RSA_free(rsa);

    der = privDer;
    rsa = NULL;
    ExpectNotNull(wolfSSL_d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    ExpectIntEQ(wolfSSL_PEM_write_RSAPrivateKey(XBADFILE, rsa, NULL, NULL, 0,
        NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_PEM_write_RSAPrivateKey(stderr, NULL, NULL, NULL, 0,
        NULL, NULL), 0);

    ExpectIntEQ(wolfSSL_PEM_write_RSAPrivateKey(stderr, rsa, NULL, NULL, 0,
        NULL, NULL), 1);
#if !defined(NO_AES) && defined(HAVE_AES_CBC)
    ExpectIntEQ(wolfSSL_PEM_write_RSAPrivateKey(stderr, rsa, EVP_aes_128_cbc(),
        NULL, 0, NULL, NULL), 1);
    ExpectIntEQ(wolfSSL_PEM_write_RSAPrivateKey(stderr, rsa, EVP_aes_128_cbc(),
        passwd, sizeof(passwd) - 1, NULL, NULL), PEM_ENC_RET);
#endif

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PEM_write_mem_RSAPrivateKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(OPENSSL_EXTRA) && defined(WOLFSSL_KEY_GEN) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(WOLFSSL_DER_TO_PEM))
    RSA* rsa = NULL;
#ifdef USE_CERT_BUFFERS_1024
    const unsigned char* privDer = client_key_der_1024;
    size_t privDerSz = sizeof_client_key_der_1024;
#else
    const unsigned char* privDer = client_key_der_2048;
    size_t privDerSz = sizeof_client_key_der_2048;
#endif
    const unsigned char* der;
#ifndef NO_AES
    unsigned char passwd[] = "password";
#endif
    unsigned char* pem = NULL;
    int plen;

    ExpectNotNull(rsa = RSA_new());
    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(rsa, NULL, NULL, 0, &pem,
        &plen), 0);
    RSA_free(rsa);

    der = privDer;
    rsa = NULL;
    ExpectNotNull(wolfSSL_d2i_RSAPrivateKey(&rsa, &der, privDerSz));

    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(NULL, NULL, NULL, 0, &pem,
        &plen), 0);
    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(rsa, NULL, NULL, 0, NULL,
        &plen), 0);
    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(rsa, NULL, NULL, 0, &pem,
        NULL), 0);

    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(rsa, NULL, NULL, 0, &pem,
        &plen), 1);
    XFREE(pem, NULL, DYNAMIC_TYPE_KEY);
    pem = NULL;
#if !defined(NO_AES) && defined(HAVE_AES_CBC)
    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(rsa, EVP_aes_128_cbc(),
        NULL, 0, &pem, &plen), 1);
    XFREE(pem, NULL, DYNAMIC_TYPE_KEY);
    pem = NULL;
    ExpectIntEQ(wolfSSL_PEM_write_mem_RSAPrivateKey(rsa, EVP_aes_128_cbc(),
        passwd, sizeof(passwd) - 1, &pem, &plen), PEM_ENC_RET);
    XFREE(pem, NULL, DYNAMIC_TYPE_KEY);
#endif

    RSA_free(rsa);
#endif
    return EXPECT_RESULT();
}


/*
 * The RSA blinding RNG is created on first use, so each private key operation
 * must set it up. Each case uses a fresh key, so no earlier operation can have
 * done it.
 */
int test_wolfSSL_RSA_lazy_blinding_rng(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && \
    defined(WOLFSSL_KEY_GEN)
    byte*  der = NULL;
    size_t derSz = 0;
    byte   msg[32];
    byte   digest[32];
    unsigned int digestSz = 0;
    int    i;
    int    which;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)(i + 1);
    }
    ExpectIntEQ(load_file("./certs/client-key.der", &der, &derSz), 0);
    ExpectIntEQ(wolfSSL_EVP_Digest(msg, (int)sizeof(msg), digest, &digestSz,
        wolfSSL_EVP_sha256(), NULL), 1);

    /* One operation per freshly decoded key. */
    for (which = 0; which < 4; which++) {
        WOLFSSL_RSA*         rsa = NULL;
        const unsigned char* p = (const unsigned char*)der;
        byte                 sig[256];
        unsigned int         sigSz = (unsigned int)sizeof(sig);

        ExpectNotNull(rsa = wolfSSL_d2i_RSAPrivateKey(NULL, &p, (long)derSz));

        switch (which) {
            case 0:
                ExpectIntEQ(wolfSSL_RSA_sign(NID_sha256, digest, digestSz, sig,
                    &sigSz, rsa), 1);
                break;
            case 1:
                ExpectIntGT(wolfSSL_RSA_private_encrypt((int)sizeof(msg), msg,
                    sig, rsa, RSA_PKCS1_PADDING), 0);
                break;
            case 2: {
                /* Decrypt on a fresh key; encrypt with a different one. */
                WOLFSSL_RSA*         enc = NULL;
                const unsigned char* q = (const unsigned char*)der;
                byte                 ct[256];
                byte                 pt[256];
                int                  ctLen = 0;

                ExpectNotNull(enc = wolfSSL_d2i_RSAPrivateKey(NULL, &q,
                    (long)derSz));
                ExpectIntGT(ctLen = wolfSSL_RSA_public_encrypt(
                    (int)sizeof(msg), msg, ct, enc, RSA_PKCS1_PADDING), 0);
                wolfSSL_RSA_free(enc);

                ExpectIntEQ(wolfSSL_RSA_private_decrypt(ctLen, ct, pt, rsa,
                    RSA_PKCS1_PADDING), (int)sizeof(msg));
                ExpectBufEQ(pt, msg, sizeof(msg));
                break;
            }
            default: {
                /* Through EVP, which is a different route to the same key. */
                WOLFSSL_EVP_PKEY* pkey = NULL;
                WOLFSSL_EVP_MD_CTX* mdCtx = NULL;
                size_t sl = sizeof(sig);

                ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
                ExpectIntEQ(wolfSSL_EVP_PKEY_set1_RSA(pkey, rsa), 1);
                ExpectNotNull(mdCtx = wolfSSL_EVP_MD_CTX_new());
                ExpectIntEQ(wolfSSL_EVP_DigestSignInit(mdCtx, NULL,
                    wolfSSL_EVP_sha256(), NULL, pkey), 1);
                ExpectIntEQ(wolfSSL_EVP_DigestSignUpdate(mdCtx, msg,
                    (unsigned int)sizeof(msg)), 1);
                ExpectIntEQ(wolfSSL_EVP_DigestSignFinal(mdCtx, sig, &sl), 1);
                wolfSSL_EVP_MD_CTX_free(mdCtx);
                wolfSSL_EVP_PKEY_free(pkey);
                /* The RSA key outlives the pkey, and its RNG with it. */
                ExpectIntEQ(wolfSSL_RSA_sign(NID_sha256, digest, digestSz, sig,
                    &sigSz, rsa), 1);
                break;
            }
        }

        wolfSSL_RSA_free(rsa);
    }

    /* A public key verifies without an RNG. */
    {
        WOLFSSL_RSA*         rsa = NULL;
        WOLFSSL_RSA*         pub = NULL;
        const unsigned char* p = (const unsigned char*)der;
        byte                 sig[256];
        unsigned int         sigSz = (unsigned int)sizeof(sig);
        byte*                pubDer = NULL;
        int                  pubSz = 0;

        ExpectNotNull(rsa = wolfSSL_d2i_RSAPrivateKey(NULL, &p, (long)derSz));
        ExpectIntEQ(wolfSSL_RSA_sign(NID_sha256, digest, digestSz, sig, &sigSz,
            rsa), 1);
        ExpectIntGT(pubSz = wolfSSL_i2d_RSAPublicKey(rsa, &pubDer), 0);
        if (pubDer != NULL) {
            const unsigned char* q = (const unsigned char*)pubDer;
            ExpectNotNull(pub = wolfSSL_d2i_RSAPublicKey(NULL, &q,
                (long)pubSz));
            ExpectIntEQ(wolfSSL_RSA_verify(NID_sha256, digest, digestSz, sig,
                sigSz, pub), 1);
            wolfSSL_RSA_free(pub);
            XFREE(pubDer, NULL, DYNAMIC_TYPE_OPENSSL);
        }
        wolfSSL_RSA_free(rsa);
    }

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}
