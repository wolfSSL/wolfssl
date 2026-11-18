/* test_ossl_p7p12.c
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

#include <wolfssl/openssl/pkcs7.h>
#include <wolfssl/openssl/pkcs12.h>
#include <wolfssl/openssl/pem.h>
#include <wolfssl/internal.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_p7p12.h>

/* getpid() gives the detached-content test file a per-process name */
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
#include <unistd.h>
#endif

int test_wolfssl_PKCS7(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_RSA)
    PKCS7* pkcs7 = NULL;
    byte   data[FOURK_BUF];
    word32 len = sizeof(data);
    const byte*  p = data;
    byte   content[] = "Test data to encode.";
#if !defined(NO_RSA) & defined(USE_CERT_BUFFERS_2048)
    BIO*   bio = NULL;
    byte   key[sizeof(client_key_der_2048)];
    word32 keySz = (word32)sizeof(key);
    byte*  out = NULL;
#endif

    ExpectIntGT((len = (word32)CreatePKCS7SignedData(data, (int)len, content,
        (word32)sizeof(content), 0, 0, 0, RSA_TYPE)), 0);

    ExpectNull(pkcs7 = d2i_PKCS7(NULL, NULL, (int)len));
    ExpectNull(pkcs7 = d2i_PKCS7(NULL, &p, 0));
    ExpectNotNull(pkcs7 = d2i_PKCS7(NULL, &p, (int)len));
    ExpectIntEQ(wolfSSL_PKCS7_verify(NULL, NULL, NULL, NULL, NULL,
        PKCS7_NOVERIFY), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    PKCS7_free(pkcs7);
    pkcs7 = NULL;

    /* fail case, without PKCS7_NOVERIFY */
    p = data;
    ExpectNotNull(pkcs7 = d2i_PKCS7(NULL, &p, (int)len));
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, NULL, NULL,
        0), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    PKCS7_free(pkcs7);
    pkcs7 = NULL;

    /* success case, with PKCS7_NOVERIFY */
    p = data;
    ExpectNotNull(pkcs7 = d2i_PKCS7(NULL, &p, (int)len));
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, NULL, NULL,
        PKCS7_NOVERIFY), WOLFSSL_SUCCESS);

#if !defined(NO_RSA) & defined(USE_CERT_BUFFERS_2048)
    /* test i2d */
    XMEMCPY(key, client_key_der_2048, keySz);
    if (pkcs7 != NULL) {
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        pkcs7->encryptOID = RSAk;
    #ifdef NO_SHA
        pkcs7->hashOID = SHA256h;
    #else
        pkcs7->hashOID = SHAh;
    #endif
    }
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(i2d_PKCS7_bio(bio, pkcs7), 1);
#ifndef NO_ASN_TIME
    ExpectIntEQ(i2d_PKCS7(pkcs7, &out), 656);
#else
    ExpectIntEQ(i2d_PKCS7(pkcs7, &out), 626);
#endif
    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    BIO_free(bio);
#endif

    PKCS7_free(NULL);
    PKCS7_free(pkcs7);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PKCS7_certs(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && !defined(NO_BIO) && \
   !defined(NO_FILESYSTEM) && !defined(NO_RSA) && defined(HAVE_PKCS7)
    STACK_OF(X509)* sk = NULL;
    STACK_OF(X509_INFO)* info_sk = NULL;
    PKCS7 *p7 = NULL;
    BIO* bio = NULL;
    const byte* p = NULL;
    int buflen = 0;
    int i;

    /* Test twice. Once with d2i and once without to test
     * that everything is free'd correctly. */
    for (i = 0; i < 2; i++) {
        ExpectNotNull(p7 = PKCS7_new());
        if (p7 != NULL) {
            p7->version = 1;
        #ifdef NO_SHA
            p7->hashOID = SHA256h;
        #else
            p7->hashOID = SHAh;
        #endif
        }
        ExpectNotNull(bio = BIO_new(BIO_s_file()));
        ExpectIntGT(BIO_read_filename(bio, svrCertFile), 0);
        ExpectNotNull(info_sk = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL));
        ExpectIntEQ(sk_X509_INFO_num(info_sk), 2);
        ExpectNotNull(sk = sk_X509_new_null());
        while (EXPECT_SUCCESS() && (sk_X509_INFO_num(info_sk) > 0)) {
            X509_INFO* info = NULL;
            ExpectNotNull(info = sk_X509_INFO_shift(info_sk));
            if (EXPECT_SUCCESS() && info != NULL) {
                ExpectIntGT(sk_X509_push(sk, info->x509), 0);
                if (EXPECT_SUCCESS()) {
                    info->x509 = NULL;
                }
            }
            X509_INFO_free(info);
        }
        sk_X509_INFO_pop_free(info_sk, X509_INFO_free);
        info_sk = NULL;
        BIO_free(bio);
        bio = NULL;
        ExpectNotNull(bio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(wolfSSL_PKCS7_encode_certs(p7, sk, bio), 1);
        /* encode_certs takes sk only on success. */
        if (EXPECT_SUCCESS()) {
            sk = NULL;
        }
        else if (sk != NULL) {
            sk_X509_pop_free(sk, X509_free);
            sk = NULL;
        }
        ExpectIntGT((buflen = BIO_get_mem_data(bio, &p)), 0);

        if (i == 0) {
            PKCS7_free(p7);
            p7 = NULL;
            ExpectNotNull(d2i_PKCS7(&p7, &p, buflen));
            if (p7 != NULL) {
                /* Reset certs to force wolfSSL_PKCS7_to_stack to regenerate
                 * them */
                ((WOLFSSL_PKCS7*)p7)->certs = NULL;
            }
            /* PKCS7_free free's the certs */
            ExpectNotNull(wolfSSL_PKCS7_to_stack(p7));
        }

        BIO_free(bio);
        bio = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }
#endif /* defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
         !defined(NO_FILESYSTEM) && !defined(NO_RSA) && defined(HAVE_PKCS7) */
    return EXPECT_RESULT();
}

/* d2i_PKCS7() loads a certificates-only bundle that fills cert[] and refuses
 * one with more certificates instead of returning a truncated stack. */
int test_wolfSSL_PKCS7_certs_over_limit(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && !defined(NO_BIO) && \
    !defined(NO_RSA) && defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048)
    STACK_OF(X509)* sk = NULL;
    STACK_OF(X509)* certs = NULL;
    X509* x509 = NULL;
    PKCS7* p7 = NULL;
    BIO* bio = NULL;
    const byte* p = NULL;
    const byte* der = NULL;
    int buflen = 0;
    int count;
    int i;

    for (count = MAX_PKCS7_CERTS; count <= MAX_PKCS7_CERTS + 1; count++) {
        ExpectNotNull(p7 = PKCS7_new());
        if (p7 != NULL) {
            p7->version = 1;
        #ifdef NO_SHA
            p7->hashOID = SHA256h;
        #else
            p7->hashOID = SHAh;
        #endif
        }
        ExpectNotNull(sk = sk_X509_new_null());
        for (i = 0; EXPECT_SUCCESS() && i < count; i++) {
            der = client_cert_der_2048;
            ExpectNotNull(x509 = d2i_X509(NULL, &der,
                sizeof_client_cert_der_2048));
            ExpectIntGT(sk_X509_push(sk, x509), 0);
            if (EXPECT_FAIL()) {
                X509_free(x509);
            }
            x509 = NULL;
        }
        ExpectNotNull(bio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(wolfSSL_PKCS7_encode_certs(p7, sk, bio), 1);
        /* encode_certs takes sk only on success. */
        if (EXPECT_SUCCESS()) {
            sk = NULL;
        }
        else if (sk != NULL) {
            sk_X509_pop_free(sk, X509_free);
            sk = NULL;
        }
        ExpectIntGT((buflen = BIO_get_mem_data(bio, &p)), 0);
        PKCS7_free(p7);
        p7 = NULL;

        if (count == MAX_PKCS7_CERTS) {
            ExpectNotNull(p7 = d2i_PKCS7(NULL, &p, buflen));
            ExpectNotNull(certs = wolfSSL_PKCS7_to_stack(p7));
            ExpectIntEQ(sk_X509_num(certs), count);
        }
        else {
            ExpectNull(p7 = d2i_PKCS7(NULL, &p, buflen));
        }

        /* PKCS7_free frees the certs */
        PKCS7_free(p7);
        p7 = NULL;
        certs = NULL;
        BIO_free(bio);
        bio = NULL;
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PKCS7_sign(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)

    PKCS7* p7 = NULL;
    PKCS7* p7Ver = NULL;
    byte* out = NULL;
    byte* tmpPtr = NULL;
    int outLen = 0;
    int flags = 0;
    byte data[] = "Test data to encode.";

    const char* cert = "./certs/server-cert.pem";
    const char* key  = "./certs/server-key.pem";
    const char* ca   = "./certs/ca-cert.pem";

    WOLFSSL_BIO* certBio = NULL;
    WOLFSSL_BIO* keyBio = NULL;
    WOLFSSL_BIO* caBio = NULL;
    WOLFSSL_BIO* inBio = NULL;
    X509* signCert = NULL;
    EVP_PKEY* signKey = NULL;
    X509* caCert = NULL;
    X509_STORE* store = NULL;
#ifndef NO_PKCS7_STREAM
    int z;
    int ret;
#endif /* !NO_PKCS7_STREAM */

    /* read signer cert/key into BIO */
    ExpectNotNull(certBio = BIO_new_file(cert, "r"));
    ExpectNotNull(keyBio = BIO_new_file(key, "r"));
    ExpectNotNull(signCert = PEM_read_bio_X509(certBio, NULL, 0, NULL));
    ExpectNotNull(signKey = PEM_read_bio_PrivateKey(keyBio, NULL, 0, NULL));

    /* read CA cert into store (for verify) */
    ExpectNotNull(caBio = BIO_new_file(ca, "r"));
    ExpectNotNull(caCert = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, caCert), 1);

    /* data to be signed into BIO */
    ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
    ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

    /* PKCS7_sign, bad args: signer NULL */
    ExpectNull(p7 = PKCS7_sign(NULL, signKey, NULL, inBio, 0));
    /* PKCS7_sign, bad args: signer key NULL */
    ExpectNull(p7 = PKCS7_sign(signCert, NULL, NULL, inBio, 0));
    /* PKCS7_sign, bad args: in data NULL without PKCS7_STREAM */
    ExpectNull(p7 = PKCS7_sign(signCert, signKey, NULL, NULL, 0));
    /* PKCS7_sign, bad args: PKCS7_NOCERTS flag not supported */
    ExpectNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, PKCS7_NOCERTS));
    /* PKCS7_sign, bad args: PKCS7_PARTIAL flag not supported */
    ExpectNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, PKCS7_PARTIAL));

    /* TEST SUCCESS: Not detached, not streaming, not MIME */
    {
        flags = PKCS7_BINARY;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectIntGT((outLen = i2d_PKCS7(p7, &out)), 0);

        /* verify with d2i_PKCS7 */
        tmpPtr = out;
        ExpectNotNull(p7Ver = d2i_PKCS7(NULL, (const byte**)&tmpPtr, outLen));
        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, NULL, NULL, flags), 1);
        PKCS7_free(p7Ver);
        p7Ver = NULL;

        /* verify with wc_PKCS7_VerifySignedData */
        ExpectNotNull(p7Ver = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(p7Ver, HEAP_HINT, INVALID_DEVID), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(p7Ver, out, (word32)outLen), 0);

    #ifndef NO_PKCS7_STREAM
        /* verify with wc_PKCS7_VerifySignedData streaming */
        wc_PKCS7_Free(p7Ver);
        p7Ver = NULL;
        ExpectNotNull(p7Ver = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(p7Ver, HEAP_HINT, INVALID_DEVID), 0);
        /* test for streaming */
        ret = -1;
        for (z = 0; z < outLen && ret != 0; z++) {
            ret = wc_PKCS7_VerifySignedData(p7Ver, out + z, 1);
            if (ret < 0){
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
            }
        }
        ExpectIntEQ(ret, 0);
    #endif /* !NO_PKCS7_STREAM */

        /* compare the signer found to expected signer */
        ExpectIntNE(p7Ver->verifyCertSz, 0);
        tmpPtr = NULL;
        ExpectIntEQ(i2d_X509(signCert, &tmpPtr), p7Ver->verifyCertSz);
        ExpectIntEQ(XMEMCMP(tmpPtr, p7Ver->verifyCert, p7Ver->verifyCertSz), 0);
        XFREE(tmpPtr, NULL, DYNAMIC_TYPE_OPENSSL);
        tmpPtr = NULL;

        wc_PKCS7_Free(p7Ver);
        p7Ver = NULL;

        ExpectNotNull(out);
        XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        out = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    /* TEST SUCCESS: Not detached, streaming, not MIME. Also bad arg
     * tests for PKCS7_final() while we have a PKCS7 pointer to use */
    {
        /* re-populate input BIO, may have been consumed */
        BIO_free(inBio);
        inBio = NULL;
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_BINARY | PKCS7_STREAM;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectIntEQ(PKCS7_final(p7, inBio, flags), 1);
        ExpectIntGT((outLen = i2d_PKCS7(p7, &out)), 0);

        /* PKCS7_final, bad args: PKCS7 null */
        ExpectIntEQ(PKCS7_final(NULL, inBio, 0), 0);
        /* PKCS7_final, bad args: PKCS7 null */
        ExpectIntEQ(PKCS7_final(p7, NULL, 0), 0);

        tmpPtr = out;
        ExpectNotNull(p7Ver = d2i_PKCS7(NULL, (const byte**)&tmpPtr, outLen));
        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, NULL, NULL, flags), 1);
        PKCS7_free(p7Ver);
        p7Ver = NULL;

        ExpectNotNull(out);
        XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        out = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    /* TEST SUCCESS: Detached, not streaming, not MIME */
    {
        /* re-populate input BIO, may have been consumed */
        BIO_free(inBio);
        inBio = NULL;
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_BINARY | PKCS7_DETACHED;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectIntGT((outLen = i2d_PKCS7(p7, &out)), 0);
        ExpectNotNull(out);

        /* verify with wolfCrypt, d2i_PKCS7 does not support detached content */
        ExpectNotNull(p7Ver = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (p7Ver != NULL) {
            p7Ver->content = data;
            p7Ver->contentSz = sizeof(data);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(p7Ver, out, (word32)outLen), 0);
        wc_PKCS7_Free(p7Ver);
        p7Ver = NULL;

    #ifndef NO_PKCS7_STREAM
        /* verify with wc_PKCS7_VerifySignedData streaming */
        ExpectNotNull(p7Ver = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (p7Ver != NULL) {
            p7Ver->content = data;
            p7Ver->contentSz = sizeof(data);
        }
        /* test for streaming */
        if (EXPECT_SUCCESS()) {
            ret = -1;
            for (z = 0; z < outLen && ret != 0; z++) {
                ret = wc_PKCS7_VerifySignedData(p7Ver, out + z, 1);
                if (ret < 0){
                    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
                }
            }
            ExpectIntEQ(ret, 0);
        }
        wc_PKCS7_Free(p7Ver);
        p7Ver = NULL;
    #endif /* !NO_PKCS7_STREAM */

        /* verify expected failure (NULL return) from d2i_PKCS7, it does not
         * yet support detached content */
        tmpPtr = out;
        ExpectNull(p7Ver = d2i_PKCS7(NULL, (const byte**)&tmpPtr, outLen));
        PKCS7_free(p7Ver);
        p7Ver = NULL;

        XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        out = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    /* TEST SUCCESS: Detached, streaming, not MIME */
    {
        /* re-populate input BIO, may have been consumed */
        BIO_free(inBio);
        inBio = NULL;
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_BINARY | PKCS7_DETACHED | PKCS7_STREAM;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectIntEQ(PKCS7_final(p7, inBio, flags), 1);
        ExpectIntGT((outLen = i2d_PKCS7(p7, &out)), 0);

        /* verify with wolfCrypt, d2i_PKCS7 does not support detached content */
        ExpectNotNull(p7Ver = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (p7Ver != NULL) {
            p7Ver->content = data;
            p7Ver->contentSz = sizeof(data);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(p7Ver, out, (word32)outLen), 0);
        wc_PKCS7_Free(p7Ver);
        p7Ver = NULL;

        ExpectNotNull(out);

    #ifndef NO_PKCS7_STREAM
        /* verify with wc_PKCS7_VerifySignedData streaming */
        ExpectNotNull(p7Ver = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (p7Ver != NULL) {
            p7Ver->content = data;
            p7Ver->contentSz = sizeof(data);
        }
        /* test for streaming */
        if (EXPECT_SUCCESS()) {
            ret = -1;
            for (z = 0; z < outLen && ret != 0; z++) {
                ret = wc_PKCS7_VerifySignedData(p7Ver, out + z, 1);
                if (ret < 0){
                    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
                }
            }
            ExpectIntEQ(ret, 0);
        }
        wc_PKCS7_Free(p7Ver);
        p7Ver = NULL;
    #endif /* !NO_PKCS7_STREAM */

        XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        PKCS7_free(p7);
        p7 = NULL;
    }

    X509_STORE_free(store);
    X509_free(caCert);
    X509_free(signCert);
    EVP_PKEY_free(signKey);
    BIO_free(inBio);
    BIO_free(keyBio);
    BIO_free(certBio);
    BIO_free(caBio);
#endif
    return EXPECT_RESULT();
}

/* Regression test for CMS SignedData signer-identity forgery.
 *
 * The embedded DER is a CMS SignedData message crafted so that the
 * certificates SET contains two certificates:
 *   cert[0] = certs/ca-cert.pem (trusted wolfSSL CA; attacker does NOT hold
 *             its private key)
 *   cert[1] = a self-signed "attacker" P-256 certificate (attacker holds
 *             the private key)
 * The signerInfo sid names the attacker certificate, and the signature
 * was produced with the attacker's key over "Hello World".
 *
 * The bug that was present: wolfSSL_PKCS7_verify() iterated all bundled
 * certificates trying each public key against the signature. When the
 * attacker's key verified, it still reported cert[0] (the trusted CA cert,
 * via singleCert) as the signer, and chain validation therefore succeeded
 * on an unrelated trusted cert - a full signer-identity forgery.
 *
 * The expected, correct behavior: the CMS message is rejected because the
 * signer certificate named by the sid (the attacker cert) does not chain
 * to any certificate in the trust store. */
int test_wolfSSL_PKCS7_verify_signer_forgery(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && defined(HAVE_ECC)
    static const byte forgedSignedData[] = {
        0x30, 0x82, 0x07, 0x9c, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x02, 0xa0, 0x82, 0x07, 0x8d, 0x30, 0x82, 0x07, 0x89, 0x02,
        0x01, 0x01, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x1b, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x0e, 0x04, 0x0c, 0x48, 0x65,
        0x6c, 0x6c, 0x6f, 0x20, 0x57, 0x6f, 0x72, 0x6c, 0x64, 0x0a, 0xa0, 0x82,
        0x06, 0xab, 0x30, 0x82, 0x04, 0xff, 0x30, 0x82, 0x03, 0xe7, 0xa0, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x14, 0x3f, 0x29, 0x11, 0x20, 0x57, 0x71, 0xe7,
        0x8e, 0xf9, 0x18, 0x0d, 0xca, 0x70, 0x4d, 0x5b, 0x15, 0x2a, 0x43, 0xd6,
        0x24, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x0b, 0x05, 0x00, 0x30, 0x81, 0x94, 0x31, 0x0b, 0x30, 0x09, 0x06,
        0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61,
        0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c,
        0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x11, 0x30, 0x0f,
        0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x08, 0x53, 0x61, 0x77, 0x74, 0x6f,
        0x6f, 0x74, 0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x0a, 0x43, 0x6f, 0x6e, 0x73, 0x75, 0x6c, 0x74, 0x69, 0x6e, 0x67,
        0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77,
        0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63,
        0x6f, 0x6d, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6e, 0x66, 0x6f, 0x40,
        0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x30,
        0x1e, 0x17, 0x0d, 0x32, 0x35, 0x31, 0x31, 0x31, 0x33, 0x32, 0x30, 0x34,
        0x31, 0x31, 0x31, 0x5a, 0x17, 0x0d, 0x32, 0x38, 0x30, 0x38, 0x30, 0x39,
        0x32, 0x30, 0x34, 0x31, 0x31, 0x31, 0x5a, 0x30, 0x81, 0x94, 0x31, 0x0b,
        0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f,
        0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55,
        0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31,
        0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x08, 0x53, 0x61,
        0x77, 0x74, 0x6f, 0x6f, 0x74, 0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03,
        0x55, 0x04, 0x0b, 0x0c, 0x0a, 0x43, 0x6f, 0x6e, 0x73, 0x75, 0x6c, 0x74,
        0x69, 0x6e, 0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6e,
        0x66, 0x6f, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63,
        0x6f, 0x6d, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01,
        0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xbf,
        0x0c, 0xca, 0x2d, 0x14, 0xb2, 0x1e, 0x84, 0x42, 0x5b, 0xcd, 0x38, 0x1f,
        0x4a, 0xf2, 0x4d, 0x75, 0x10, 0xf1, 0xb6, 0x35, 0x9f, 0xdf, 0xca, 0x7d,
        0x03, 0x98, 0xd3, 0xac, 0xde, 0x03, 0x66, 0xee, 0x2a, 0xf1, 0xd8, 0xb0,
        0x7d, 0x6e, 0x07, 0x54, 0x0b, 0x10, 0x98, 0x21, 0x4d, 0x80, 0xcb, 0x12,
        0x20, 0xe7, 0xcc, 0x4f, 0xde, 0x45, 0x7d, 0xc9, 0x72, 0x77, 0x32, 0xea,
        0xca, 0x90, 0xbb, 0x69, 0x52, 0x10, 0x03, 0x2f, 0xa8, 0xf3, 0x95, 0xc5,
        0xf1, 0x8b, 0x62, 0x56, 0x1b, 0xef, 0x67, 0x6f, 0xa4, 0x10, 0x41, 0x95,
        0xad, 0x0a, 0x9b, 0xe3, 0xa5, 0xc0, 0xb0, 0xd2, 0x70, 0x76, 0x50, 0x30,
        0x5b, 0xa8, 0xe8, 0x08, 0x2c, 0x7c, 0xed, 0xa7, 0xa2, 0x7a, 0x8d, 0x38,
        0x29, 0x1c, 0xac, 0xc7, 0xed, 0xf2, 0x7c, 0x95, 0xb0, 0x95, 0x82, 0x7d,
        0x49, 0x5c, 0x38, 0xcd, 0x77, 0x25, 0xef, 0xbd, 0x80, 0x75, 0x53, 0x94,
        0x3c, 0x3d, 0xca, 0x63, 0x5b, 0x9f, 0x15, 0xb5, 0xd3, 0x1d, 0x13, 0x2f,
        0x19, 0xd1, 0x3c, 0xdb, 0x76, 0x3a, 0xcc, 0xb8, 0x7d, 0xc9, 0xe5, 0xc2,
        0xd7, 0xda, 0x40, 0x6f, 0xd8, 0x21, 0xdc, 0x73, 0x1b, 0x42, 0x2d, 0x53,
        0x9c, 0xfe, 0x1a, 0xfc, 0x7d, 0xab, 0x7a, 0x36, 0x3f, 0x98, 0xde, 0x84,
        0x7c, 0x05, 0x67, 0xce, 0x6a, 0x14, 0x38, 0x87, 0xa9, 0xf1, 0x8c, 0xb5,
        0x68, 0xcb, 0x68, 0x7f, 0x71, 0x20, 0x2b, 0xf5, 0xa0, 0x63, 0xf5, 0x56,
        0x2f, 0xa3, 0x26, 0xd2, 0xb7, 0x6f, 0xb1, 0x5a, 0x17, 0xd7, 0x38, 0x99,
        0x08, 0xfe, 0x93, 0x58, 0x6f, 0xfe, 0xc3, 0x13, 0x49, 0x08, 0x16, 0x0b,
        0xa7, 0x4d, 0x67, 0x00, 0x52, 0x31, 0x67, 0x23, 0x4e, 0x98, 0xed, 0x51,
        0x45, 0x1d, 0xb9, 0x04, 0xd9, 0x0b, 0xec, 0xd8, 0x28, 0xb3, 0x4b, 0xbd,
        0xed, 0x36, 0x79, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x82, 0x01, 0x45,
        0x30, 0x82, 0x01, 0x41, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
        0x16, 0x04, 0x14, 0x27, 0x8e, 0x67, 0x11, 0x74, 0xc3, 0x26, 0x1d, 0x3f,
        0xed, 0x33, 0x63, 0xb3, 0xa4, 0xd8, 0x1d, 0x30, 0xe5, 0xe8, 0xd5, 0x30,
        0x81, 0xd4, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x81, 0xcc, 0x30, 0x81,
        0xc9, 0x80, 0x14, 0x27, 0x8e, 0x67, 0x11, 0x74, 0xc3, 0x26, 0x1d, 0x3f,
        0xed, 0x33, 0x63, 0xb3, 0xa4, 0xd8, 0x1d, 0x30, 0xe5, 0xe8, 0xd5, 0xa1,
        0x81, 0x9a, 0xa4, 0x81, 0x97, 0x30, 0x81, 0x94, 0x31, 0x0b, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30,
        0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74,
        0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07,
        0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x11, 0x30,
        0x0f, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x08, 0x53, 0x61, 0x77, 0x74,
        0x6f, 0x6f, 0x74, 0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04,
        0x0b, 0x0c, 0x0a, 0x43, 0x6f, 0x6e, 0x73, 0x75, 0x6c, 0x74, 0x69, 0x6e,
        0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f,
        0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e,
        0x63, 0x6f, 0x6d, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6e, 0x66, 0x6f,
        0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d,
        0x82, 0x14, 0x3f, 0x29, 0x11, 0x20, 0x57, 0x71, 0xe7, 0x8e, 0xf9, 0x18,
        0x0d, 0xca, 0x70, 0x4d, 0x5b, 0x15, 0x2a, 0x43, 0xd6, 0x24, 0x30, 0x0c,
        0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
        0x30, 0x1c, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x15, 0x30, 0x13, 0x82,
        0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
        0x25, 0x04, 0x16, 0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05,
        0x07, 0x03, 0x01, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03,
        0x02, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x0f, 0xae, 0x89,
        0xd5, 0x68, 0xe4, 0x41, 0xf8, 0x9b, 0xe0, 0xc5, 0x61, 0x06, 0x57, 0xff,
        0xa0, 0x92, 0x0f, 0xb2, 0xed, 0xd3, 0x99, 0x5b, 0x99, 0x5e, 0x32, 0x7e,
        0x97, 0xc7, 0xaf, 0x6c, 0xfe, 0x8c, 0xa6, 0xae, 0x32, 0xa1, 0x0d, 0xca,
        0xcd, 0xfc, 0x18, 0xe5, 0xd1, 0xf8, 0x20, 0x5b, 0x5a, 0x38, 0x81, 0x46,
        0x5b, 0x48, 0x87, 0xa5, 0x3f, 0x3b, 0x7b, 0xc7, 0xea, 0xf5, 0x35, 0x29,
        0x31, 0x15, 0x39, 0x38, 0x5d, 0x48, 0xe6, 0x01, 0x81, 0x5c, 0x5e, 0x7c,
        0x10, 0xf5, 0x16, 0xe3, 0x59, 0xaf, 0x44, 0xc8, 0xb5, 0x8d, 0xc1, 0x32,
        0x23, 0xb3, 0xb8, 0x12, 0x6e, 0x5c, 0x8d, 0xe6, 0xc2, 0xd2, 0x41, 0x03,
        0xeb, 0x17, 0x42, 0xe2, 0x7f, 0xbc, 0x00, 0x5d, 0xa5, 0x31, 0xef, 0xc6,
        0x48, 0xee, 0xdb, 0xcc, 0xe0, 0xf1, 0x56, 0xf5, 0xd4, 0xca, 0x45, 0xa1,
        0x59, 0xb5, 0xe4, 0xd7, 0x60, 0x9c, 0x57, 0xe0, 0xa7, 0x5a, 0xf2, 0x35,
        0x1e, 0xa0, 0x22, 0xdb, 0x5e, 0x1c, 0x0c, 0x61, 0xbd, 0xa1, 0xc5, 0x7b,
        0x9f, 0x69, 0xf2, 0xd5, 0x95, 0xe2, 0xbc, 0x52, 0xb9, 0x1d, 0x9c, 0x2c,
        0xda, 0xb6, 0x73, 0x75, 0x4a, 0x84, 0xe5, 0x94, 0xb8, 0x19, 0x4d, 0xdd,
        0x70, 0xbd, 0x7f, 0x4c, 0xb9, 0x17, 0x6a, 0x58, 0x16, 0x89, 0x22, 0x44,
        0x37, 0x57, 0x55, 0x26, 0x42, 0xe3, 0xb7, 0xe5, 0xc7, 0x2b, 0x40, 0x0c,
        0xe9, 0xe4, 0x7f, 0x52, 0x75, 0xdf, 0x06, 0xc9, 0xfb, 0x01, 0x44, 0x34,
        0xac, 0x20, 0x3c, 0xb4, 0xbe, 0x2b, 0x3e, 0xef, 0x85, 0x38, 0x96, 0x5b,
        0x9b, 0x1e, 0x25, 0x86, 0x18, 0x4c, 0xa4, 0x06, 0x70, 0x06, 0x6a, 0xc8,
        0x4b, 0x6f, 0x5f, 0xc4, 0x05, 0x1f, 0x03, 0x62, 0x30, 0x11, 0x61, 0xbc,
        0xc1, 0x40, 0x31, 0x66, 0xdc, 0x64, 0xf0, 0x4f, 0x6b, 0xb9, 0xec, 0xc8,
        0x29, 0x30, 0x82, 0x01, 0xa4, 0x30, 0x82, 0x01, 0x49, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x14, 0x62, 0x4d, 0x11, 0x9c, 0xcf, 0x5d, 0xe5, 0x71,
        0xa2, 0x82, 0xd9, 0x8f, 0xe0, 0x04, 0xb8, 0x5f, 0x0e, 0x4d, 0x07, 0xad,
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        0x30, 0x27, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
        0x08, 0x61, 0x74, 0x74, 0x61, 0x63, 0x6b, 0x65, 0x72, 0x31, 0x12, 0x30,
        0x10, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09, 0x75, 0x6e, 0x74, 0x72,
        0x75, 0x73, 0x74, 0x65, 0x64, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30,
        0x34, 0x32, 0x31, 0x31, 0x31, 0x31, 0x36, 0x32, 0x38, 0x5a, 0x17, 0x0d,
        0x33, 0x36, 0x30, 0x34, 0x31, 0x38, 0x31, 0x31, 0x31, 0x36, 0x32, 0x38,
        0x5a, 0x30, 0x27, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x08, 0x61, 0x74, 0x74, 0x61, 0x63, 0x6b, 0x65, 0x72, 0x31, 0x12,
        0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09, 0x75, 0x6e, 0x74,
        0x72, 0x75, 0x73, 0x74, 0x65, 0x64, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xae, 0xdb, 0xf7,
        0x3b, 0x7e, 0x82, 0x88, 0xfc, 0x1a, 0xfb, 0x86, 0x56, 0x83, 0x03, 0xdd,
        0x05, 0x14, 0x79, 0x51, 0x0f, 0x3c, 0x86, 0x85, 0x2d, 0xeb, 0x18, 0x17,
        0x20, 0x3b, 0x37, 0x6f, 0x7f, 0x78, 0x19, 0x3b, 0xf6, 0x71, 0xad, 0xc9,
        0x65, 0x81, 0x7e, 0xe0, 0xa9, 0x29, 0xdd, 0xfd, 0xf0, 0xff, 0x04, 0x7d,
        0x5a, 0x59, 0xd6, 0x6c, 0xe2, 0xde, 0xc5, 0xd5, 0xb6, 0x1f, 0x69, 0xd9,
        0x33, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
        0x04, 0x16, 0x04, 0x14, 0xf7, 0xab, 0x3f, 0x49, 0xcf, 0x7d, 0x48, 0x9c,
        0x04, 0x49, 0x1a, 0xac, 0x8f, 0x26, 0x16, 0x09, 0xa8, 0x2a, 0x74, 0xf5,
        0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
        0x14, 0xf7, 0xab, 0x3f, 0x49, 0xcf, 0x7d, 0x48, 0x9c, 0x04, 0x49, 0x1a,
        0xac, 0x8f, 0x26, 0x16, 0x09, 0xa8, 0x2a, 0x74, 0xf5, 0x30, 0x0f, 0x06,
        0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01,
        0x01, 0xff, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
        0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0x8d, 0xbf,
        0x36, 0xe5, 0x51, 0x9a, 0xde, 0xf4, 0x7f, 0xbf, 0xbd, 0x7f, 0x71, 0x66,
        0xc1, 0x67, 0xfa, 0x71, 0x0d, 0x79, 0xc6, 0x60, 0x3a, 0x6c, 0xeb, 0x43,
        0xc3, 0xf2, 0x5e, 0xe8, 0x74, 0xb6, 0x02, 0x21, 0x00, 0xfa, 0xdb, 0x40,
        0x47, 0x72, 0xf0, 0x15, 0x52, 0xc1, 0x78, 0x11, 0x6b, 0x76, 0xc5, 0x1f,
        0xcf, 0xb6, 0x09, 0x6d, 0x8f, 0xcb, 0x92, 0x2f, 0x1b, 0x3c, 0xc3, 0x28,
        0x48, 0x61, 0x0f, 0x60, 0x71, 0x31, 0x81, 0xa8, 0x30, 0x81, 0xa5, 0x02,
        0x01, 0x01, 0x30, 0x3f, 0x30, 0x27, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x08, 0x61, 0x74, 0x74, 0x61, 0x63, 0x6b, 0x65,
        0x72, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09,
        0x75, 0x6e, 0x74, 0x72, 0x75, 0x73, 0x74, 0x65, 0x64, 0x02, 0x14, 0x62,
        0x4d, 0x11, 0x9c, 0xcf, 0x5d, 0xe5, 0x71, 0xa2, 0x82, 0xd9, 0x8f, 0xe0,
        0x04, 0xb8, 0x5f, 0x0e, 0x4d, 0x07, 0xad, 0x30, 0x0b, 0x06, 0x09, 0x60,
        0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x0a, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x04, 0x46, 0x30, 0x44,
        0x02, 0x20, 0x22, 0x4a, 0x99, 0xb1, 0xbc, 0xa9, 0xee, 0x24, 0x60, 0x81,
        0xb9, 0x64, 0xba, 0x86, 0x00, 0xae, 0xb5, 0xd7, 0xb8, 0x72, 0xb9, 0x8c,
        0xb3, 0xe7, 0x78, 0x29, 0xdb, 0xa8, 0x27, 0xf7, 0x30, 0xf0, 0x02, 0x20,
        0x19, 0x2d, 0xd3, 0x17, 0x9a, 0xc1, 0xf9, 0xd2, 0x63, 0x92, 0x8e, 0x78,
        0xcc, 0xa4, 0x0b, 0x91, 0x12, 0xa5, 0xb2, 0xbc, 0x35, 0x87, 0x8e, 0x33,
        0xa7, 0xe0, 0x5e, 0xab, 0x95, 0xb2, 0x2a, 0xf4
    };
    PKCS7* p7 = NULL;
    X509_STORE* store = NULL;
    X509* caCert = NULL;
    WOLFSSL_BIO* caBio = NULL;
    const byte* p = forgedSignedData;
    const char* ca = "./certs/ca-cert.pem";

    /* Load the same CA into the trust store that the attacker bundled at
     * cert[0] in the forged message. */
    ExpectNotNull(caBio = BIO_new_file(ca, "r"));
    ExpectNotNull(caCert = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, caCert), 1);

    /* Parse the forged message. d2i_PKCS7 internally runs
     * wc_PKCS7_VerifySignedData, which must NOT accept the attacker's
     * signature under any bundled cert other than the one named by the
     * signerInfo sid. Since the sid names the attacker cert (which does
     * not chain to the trusted CA), the parse may succeed but verification
     * against the trust store must fail. */
    ExpectNotNull(p7 = d2i_PKCS7(NULL, &p, (int)sizeof(forgedSignedData)));

    /* PKCS7_verify() MUST fail: the only certificate in the trust store
     * is the wolfSSL CA - it is bundled at cert[0] but did NOT sign this
     * message. The actual signer (the attacker's self-signed cert at
     * cert[1]) cannot chain to any trust anchor. */
    ExpectIntEQ(PKCS7_verify(p7, NULL, store, NULL, NULL, 0),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    PKCS7_free(p7);
    X509_STORE_free(store);
    X509_free(caCert);
    BIO_free(caBio);
#endif
    return EXPECT_RESULT();
}

/* Detached content must be accepted through any BIO type, not just a
 * memory BIO. */
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
/* Load a DER PKCS#7 bundle without d2i_PKCS7(), which verifies while decoding
 * and cannot be handed detached content. */
static WOLFSSL_PKCS7* test_pkcs7_load_der(const byte* der, int derSz)
{
    WOLFSSL_PKCS7* p7 = (WOLFSSL_PKCS7*)PKCS7_new();

    if (p7 != NULL) {
        p7->data = (byte*)XMALLOC((size_t)derSz, NULL, DYNAMIC_TYPE_PKCS7);
        if (p7->data == NULL) {
            PKCS7_free((PKCS7*)p7);
            return NULL;
        }
        XMEMCPY(p7->data, der, (size_t)derSz);
        p7->len = derSz;
    }
    return p7;
}

/* Write sz bytes of data (none when sz is 0) to file. */
static int test_pkcs7_write_file(const char* file, const void* data, size_t sz)
{
    XFILE fp = XFOPEN(file, "wb");
    int ok;

    if (fp == XBADFILE)
        return 0;
    ok = (sz == 0) || (XFWRITE(data, 1, sz, fp) == sz);
    XFCLOSE(fp);
    return ok;
}
#endif

int test_wolfSSL_PKCS7_verify_detached_bio(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    const char* signerCertFile = "./certs/server-cert.pem";
    const char* signerKeyFile  = "./certs/server-key.pem";
    const char* caFile         = "./certs/ca-cert.pem";
    char  contentFile[64];
    byte  content[] = "Detached content to verify.";

    WOLFSSL_BIO* certBio = NULL;
    WOLFSSL_BIO* keyBio = NULL;
    WOLFSSL_BIO* caBio = NULL;
    WOLFSSL_BIO* signBio = NULL;
    WOLFSSL_BIO* inBio = NULL;
    X509* signCert = NULL;
    EVP_PKEY* signKey = NULL;
    X509* caCert = NULL;
    X509_STORE* store = NULL;
    PKCS7* p7 = NULL;
    WOLFSSL_PKCS7* p7Ver = NULL;
    byte* der = NULL;
    int derSz = 0;
    XFILE fp = XBADFILE;

    /* per-process name so parallel test runs do not share the file */
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    (void)XSNPRINTF(contentFile, sizeof(contentFile),
        "./test_pkcs7_detached_%d.bin", (int)getpid());
#else
    (void)XSNPRINTF(contentFile, sizeof(contentFile),
        "./test_pkcs7_detached.bin");
#endif

    ExpectNotNull(certBio = BIO_new_file(signerCertFile, "r"));
    ExpectNotNull(keyBio = BIO_new_file(signerKeyFile, "r"));
    ExpectNotNull(caBio = BIO_new_file(caFile, "r"));
    ExpectNotNull(signCert = PEM_read_bio_X509(certBio, NULL, 0, NULL));
    ExpectNotNull(signKey = PEM_read_bio_PrivateKey(keyBio, NULL, 0, NULL));
    ExpectNotNull(caCert = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, caCert), 1);

    /* create a detached signature over 'content' */
    ExpectNotNull(signBio = BIO_new(BIO_s_mem()));
    ExpectIntGT(BIO_write(signBio, content, sizeof(content)), 0);
    ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, signBio,
                                  PKCS7_BINARY | PKCS7_DETACHED));
    ExpectIntGT((derSz = i2d_PKCS7(p7, &der)), 0);
    ExpectNotNull(der);

    /* write the detached content out so it can be fed back as a file BIO */
    ExpectTrue((fp = XFOPEN(contentFile, "wb")) != XBADFILE);
    ExpectIntEQ(XFWRITE(content, 1, sizeof(content), fp), sizeof(content));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    /* d2i_PKCS7() cannot be used here: it verifies while decoding and has no
     * way to be handed the detached content, so load the bundle directly. */
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(p7Ver = (WOLFSSL_PKCS7*)PKCS7_new());
        if (p7Ver != NULL) {
            ExpectNotNull(p7Ver->data = (byte*)XMALLOC((size_t)derSz, NULL,
                                                       DYNAMIC_TYPE_PKCS7));
            if (p7Ver->data != NULL) {
                XMEMCPY(p7Ver->data, der, (size_t)derSz);
                p7Ver->len = derSz;
            }
        }
    }

    /* a file BIO must work just like a memory BIO */
    ExpectNotNull(inBio = BIO_new_file(contentFile, "rb"));
    ExpectIntEQ(PKCS7_verify((PKCS7*)p7Ver, NULL, store, inBio, NULL,
                             PKCS7_BINARY), 1);
    BIO_free(inBio);
    inBio = NULL;

    /* the memory BIO path must keep working */
    ExpectNotNull(inBio = BIO_new_mem_buf(content, sizeof(content)));
    ExpectIntEQ(PKCS7_verify((PKCS7*)p7Ver, NULL, store, inBio, NULL,
                             PKCS7_BINARY), 1);
    BIO_free(inBio);
    inBio = NULL;

    /* wrong content must still fail, from a file BIO too */
    ExpectTrue((fp = XFOPEN(contentFile, "wb")) != XBADFILE);
    ExpectIntEQ(XFWRITE("bogus content", 1, 13, fp), 13);
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectNotNull(inBio = BIO_new_file(contentFile, "rb"));
    ExpectIntEQ(PKCS7_verify((PKCS7*)p7Ver, NULL, store, inBio, NULL,
                             PKCS7_BINARY),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    BIO_free(inBio);
    inBio = NULL;

    /* an empty file BIO is empty detached content, not a read error: it is
     * handed to the verify (and fails there, as the signature is over
     * non-empty content) without being rejected up front */
    ExpectTrue((fp = XFOPEN(contentFile, "wb")) != XBADFILE);
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectNotNull(inBio = BIO_new_file(contentFile, "rb"));
    ExpectIntEQ(PKCS7_verify((PKCS7*)p7Ver, NULL, store, inBio, NULL,
                             PKCS7_BINARY),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    BIO_free(inBio);
    inBio = NULL;

    /* the detached content must not be left pointing into the freed BIO */
    if (p7Ver != NULL) {
        ExpectNull(p7Ver->pkcs7.content);
        ExpectIntEQ(p7Ver->pkcs7.contentSz, 0);
    }

    /* ...and verifying again after that still works */
    ExpectNotNull(inBio = BIO_new_mem_buf(content, sizeof(content)));
    ExpectIntEQ(PKCS7_verify((PKCS7*)p7Ver, NULL, store, inBio, NULL,
                             PKCS7_BINARY), 1);
    BIO_free(inBio);
    inBio = NULL;
    if (p7Ver != NULL) {
        ExpectNull(p7Ver->pkcs7.content);
    }

    /* filter BIO over an open BIO pair: retry is set only on the source, and
     * the content is incomplete even if it matches the signature so far */
    {
        WOLFSSL_BIO* mdBio = NULL;
        WOLFSSL_BIO* pairW = NULL;
        WOLFSSL_BIO* pairR = NULL;
        int pushed = 0;
        EVP_MD_CTX* mdCtx = NULL;

        ExpectIntEQ(BIO_new_bio_pair(&pairW, 0, &pairR, 0), 1);
        ExpectIntEQ(BIO_write(pairW, content, sizeof(content)),
                    sizeof(content));
        ExpectNotNull(mdBio = BIO_new(BIO_f_md()));
        ExpectIntEQ(BIO_get_md_ctx(mdBio, &mdCtx), 1);
        ExpectIntEQ(EVP_DigestInit(mdCtx, EVP_sha256()), 1);
        if (mdBio != NULL && pairR != NULL) {
            ExpectPtrEq(BIO_push(mdBio, pairR), mdBio);
            pushed = 1;
        }
        ExpectIntNE(PKCS7_verify((PKCS7*)p7Ver, NULL, store, mdBio, NULL,
                                 PKCS7_BINARY), 1);
        ExpectIntEQ(BIO_should_retry(mdBio), 0);
        ExpectIntNE(BIO_should_retry(pairR), 0);
        if (p7Ver != NULL) {
            ExpectNull(p7Ver->pkcs7.content);
        }

        if (pushed) {
            BIO_free_all(mdBio);   /* frees the MD BIO and pairR */
        }
        else {
            BIO_free(mdBio);
            BIO_free(pairR);
        }
        BIO_free(pairW);
    }

    /* An empty BIO is empty content, not absent content: a bundle with
     * non-empty embedded content must not verify against it. */
    {
        WOLFSSL_BIO* embBio = NULL;
        PKCS7* embP7 = NULL;
        WOLFSSL_PKCS7* embVer = NULL;
        byte* embDer = NULL;
        int embDerSz = 0;

        ExpectNotNull(embBio = BIO_new_mem_buf(content, sizeof(content)));
        ExpectNotNull(embP7 = PKCS7_sign(signCert, signKey, NULL, embBio,
                                         PKCS7_BINARY));
        ExpectIntGT((embDerSz = i2d_PKCS7(embP7, &embDer)), 0);
        if (EXPECT_SUCCESS()) {
            ExpectNotNull(embVer = test_pkcs7_load_der(embDer, embDerSz));
        }
        /* sanity: the bundle verifies on its own */
        ExpectIntEQ(PKCS7_verify((PKCS7*)embVer, NULL, store, NULL, NULL,
                                 PKCS7_BINARY), 1);

        ExpectTrue(test_pkcs7_write_file(contentFile, NULL, 0));
        ExpectNotNull(inBio = BIO_new_file(contentFile, "rb"));
        ExpectIntNE(PKCS7_verify((PKCS7*)embVer, NULL, store, inBio, NULL,
                                 PKCS7_BINARY), 1);
        BIO_free(inBio);
        inBio = NULL;

        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntNE(PKCS7_verify((PKCS7*)embVer, NULL, store, inBio, NULL,
                                 PKCS7_BINARY), 1);
        BIO_free(inBio);
        inBio = NULL;

        PKCS7_free((PKCS7*)embVer);
        PKCS7_free(embP7);
        XFREE(embDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        BIO_free(embBio);
    }

    /* A valid detached signature over empty content, without signed
     * attributes, must verify against an empty BIO. */
    {
        WOLFSSL_BIO* emptyBio = NULL;
        PKCS7* emptyP7 = NULL;
        WOLFSSL_PKCS7* emptyVer = NULL;
        byte* emptyDer = NULL;
        int emptyDerSz = 0;
        int sFlags = PKCS7_BINARY | PKCS7_DETACHED;

        ExpectNotNull(emptyBio = BIO_new(BIO_s_mem()));
        ExpectNotNull(emptyP7 = PKCS7_sign(signCert, signKey, NULL, emptyBio,
                                           sFlags | PKCS7_STREAM));
        /* PKCS7_final() rejects empty input, so set the content directly */
        if (emptyP7 != NULL) {
            ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(
                            &((WOLFSSL_PKCS7*)emptyP7)->pkcs7), 0);
            ((WOLFSSL_PKCS7*)emptyP7)->pkcs7.content = content;
            ((WOLFSSL_PKCS7*)emptyP7)->pkcs7.contentSz = 0;
        }
        ExpectIntGT((emptyDerSz = i2d_PKCS7(emptyP7, &emptyDer)), 0);
        if (EXPECT_SUCCESS()) {
            ExpectNotNull(emptyVer = test_pkcs7_load_der(emptyDer,
                                                         emptyDerSz));
        }

        ExpectTrue(test_pkcs7_write_file(contentFile, NULL, 0));
        ExpectNotNull(inBio = BIO_new_file(contentFile, "rb"));
        ExpectIntEQ(PKCS7_verify((PKCS7*)emptyVer, NULL, store, inBio, NULL,
                                 PKCS7_BINARY), 1);
        BIO_free(inBio);
        inBio = NULL;

        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(PKCS7_verify((PKCS7*)emptyVer, NULL, store, inBio, NULL,
                                 PKCS7_BINARY), 1);
        BIO_free(inBio);
        inBio = NULL;

        /* ...and non-empty content still fails */
        ExpectNotNull(inBio = BIO_new_mem_buf(content, sizeof(content)));
        ExpectIntNE(PKCS7_verify((PKCS7*)emptyVer, NULL, store, inBio, NULL,
                                 PKCS7_BINARY), 1);
        BIO_free(inBio);
        inBio = NULL;
        if (emptyVer != NULL) {
            ExpectNull(emptyVer->pkcs7.content);
        }

        PKCS7_free((PKCS7*)emptyVer);
        PKCS7_free(emptyP7);
        XFREE(emptyDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        BIO_free(emptyBio);
    }

    /* Expect*() never returns early, so this runs on failure too */
    (void)remove(contentFile);

    PKCS7_free((PKCS7*)p7Ver);
    PKCS7_free(p7);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    X509_STORE_free(store);
    X509_free(caCert);
    X509_free(signCert);
    EVP_PKEY_free(signKey);
    BIO_free(signBio);
    BIO_free(certBio);
    BIO_free(keyBio);
    BIO_free(caBio);
#endif
    return EXPECT_RESULT();
}

/* A degenerate (certs-only) PKCS#7 - one with an empty signerInfos SET and
 * therefore no signature at all - must NOT be reported as verified, even when
 * the embedded certificate chains to a trusted CA, and even when
 * PKCS7_NOVERIFY is set (which only suppresses signer-cert chain validation,
 * not the requirement that a signature exist). */
int test_wolfSSL_PKCS7_verify_degenerate(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    const char* signerCertFile = "./certs/server-cert.pem";
    const char* caFile         = "./certs/ca-cert.pem";
    const byte  attackerContent[] = "ATTACKER-CONTENT";
    PKCS7* encodeP7 = NULL;
    PKCS7* p7 = NULL;
    X509*  signerCert = NULL;
    X509*  caCert = NULL;
    STACK_OF(X509)* sk = NULL;
    X509_STORE* store = NULL;
    BIO* certBio = NULL;
    BIO* caBio = NULL;
    BIO* derBio = NULL;
    BIO* inBio = NULL;
    BIO* outBio = NULL;
    const byte* der = NULL;
    const byte* outData = NULL;
    int derSz = 0;

    /* ---- Build a degenerate certs-only PKCS#7 wrapping server-cert. ---- */
    ExpectNotNull(certBio = BIO_new_file(signerCertFile, "r"));
    ExpectNotNull(signerCert = PEM_read_bio_X509(certBio, NULL, 0, NULL));
    ExpectNotNull(sk = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(sk, signerCert), 0);
    if (EXPECT_SUCCESS())
        signerCert = NULL; /* now owned by sk */

    ExpectNotNull(encodeP7 = PKCS7_new());
    if (encodeP7 != NULL) {
        encodeP7->version = 1;
    #ifdef NO_SHA
        encodeP7->hashOID = SHA256h;
    #else
        encodeP7->hashOID = SHAh;
    #endif
    }
    ExpectNotNull(derBio = BIO_new(BIO_s_mem()));
    /* encode_certs takes sk only on success; cleanup frees it otherwise. */
    ExpectIntEQ(wolfSSL_PKCS7_encode_certs(encodeP7, sk, derBio), 1);
    if (EXPECT_SUCCESS())
        sk = NULL;
    ExpectIntGT((derSz = BIO_get_mem_data(derBio, &der)), 0);

    /* ---- Re-parse it; a degenerate bundle parses successfully. ---- */
    ExpectNotNull(p7 = d2i_PKCS7(NULL, &der, derSz));

    /* ---- Trust store contains the embedded cert's issuer (ca-cert). ---- */
    ExpectNotNull(caBio = BIO_new_file(caFile, "r"));
    ExpectNotNull(caCert = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, caCert), 1);

    /* ---- Attacker-supplied detached content + capture of any output. ---- */
    ExpectNotNull(inBio = BIO_new_mem_buf(attackerContent,
        (int)sizeof(attackerContent) - 1));
    ExpectNotNull(outBio = BIO_new(BIO_s_mem()));

    /* With a trust store (flags = 0): must be rejected, and the attacker
     * content must NOT be emitted through the output BIO. */
    ExpectIntEQ(PKCS7_verify(p7, NULL, store, inBio, outBio, 0),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntLE(BIO_get_mem_data(outBio, &outData), 0);

    /* PKCS7_NOVERIFY must not turn a signature-less bundle into a pass. */
    ExpectIntEQ(PKCS7_verify(p7, NULL, store, inBio, NULL, PKCS7_NOVERIFY),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    PKCS7_free(p7);
    PKCS7_free(encodeP7);          /* frees sk + signerCert once owned */
    X509_STORE_free(store);
    X509_free(caCert);
    sk_X509_pop_free(sk, X509_free); /* no-op if ownership passed to encodeP7 */
    X509_free(signerCert);         /* no-op if pushed onto sk */
    BIO_free(certBio);
    BIO_free(caBio);
    BIO_free(derBio);
    BIO_free(inBio);
    BIO_free(outBio);
#endif
    return EXPECT_RESULT();
}

/* Exercise the SignerInfo-sid binding enforcement end-to-end.
 *
 * For both supported sid encodings (v1 = IssuerAndSerialNumber, v3 =
 * SubjectKeyIdentifier), this builds a valid CMS SignedData message with
 * two certificates in the bundle:
 *   cert[0] = ca-cert (extra, non-signing)
 *   cert[1] = server-cert (actual signer)
 * and checks that:
 *   - parsing + signature verification succeeds,
 *   - chain validation against a trust store containing ca-cert succeeds,
 *   - PKCS7_get0_signers() returns the *signer* (server-cert), not the
 *     extra cert at cert[0] - which would be the pre-fix behavior and the
 *     core of the signer-identity forgery bug. */
int test_wolfSSL_PKCS7_verify_sid_binding(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    const char* signerCertFile = "./certs/server-cert.pem";
    const char* signerKeyFile  = "./certs/server-key.pem";
    const char* caFile         = "./certs/ca-cert.pem";
    const byte  content[] = "sid-binding test content";
    /* Build both variants: default v1 (IssuerAndSerialNumber) and v3
     * (SubjectKeyIdentifier). */
    const int   sidTypes[2] = { CMS_ISSUER_AND_SERIAL_NUMBER, CMS_SKID };
    int         variant;

    BIO* signerCertBio = NULL;
    BIO* caBio = NULL;
    X509* signerCertX509 = NULL;
    X509* caX509 = NULL;
    byte* signerCertDer = NULL;
    byte* caDer = NULL;
    byte* signerKey = NULL;
    int   signerCertDerSz = 0;
    int   caDerSz = 0;
    size_t signerKeySz = 0;
    XFILE keyFile = XBADFILE;
    WC_RNG rng;
    int rngInited = 0;

    /* ---- Load signer cert + key and the CA cert. ---- */
    ExpectNotNull(signerCertBio = BIO_new_file(signerCertFile, "r"));
    ExpectNotNull(signerCertX509 = PEM_read_bio_X509(signerCertBio, NULL, 0,
                                                    NULL));
    ExpectIntGT(signerCertDerSz = i2d_X509(signerCertX509, &signerCertDer), 0);

    ExpectNotNull(caBio = BIO_new_file(caFile, "r"));
    ExpectNotNull(caX509 = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectIntGT(caDerSz = i2d_X509(caX509, &caDer), 0);

    /* Slurp the DER private key straight from a PEM->DER round-trip via
     * wc_KeyPemToDer. The test only needs the bytes in a form
     * wc_PKCS7_EncodeSignedData can consume. */
    {
        long   filePemLen = 0;
        byte*  keyPem = NULL;
        int    derLen = 0;

        ExpectTrue((keyFile = XFOPEN(signerKeyFile, "rb")) != XBADFILE);
        if (keyFile != XBADFILE) {
            (void)XFSEEK(keyFile, 0, XSEEK_END);
            filePemLen = XFTELL(keyFile);
            (void)XFSEEK(keyFile, 0, XSEEK_SET);
            ExpectIntGT(filePemLen, 0);
            keyPem = (byte*)XMALLOC((size_t)filePemLen, NULL,
                                    DYNAMIC_TYPE_TMP_BUFFER);
            ExpectNotNull(keyPem);
            if (keyPem != NULL) {
                ExpectIntEQ(XFREAD(keyPem, 1, (size_t)filePemLen, keyFile),
                            (size_t)filePemLen);
                /* First call sizes the output buffer. */
                derLen = wc_KeyPemToDer(keyPem, (word32)filePemLen, NULL, 0,
                                        NULL);
                ExpectIntGT(derLen, 0);
                if (derLen > 0) {
                    signerKey = (byte*)XMALLOC((size_t)derLen, NULL,
                                               DYNAMIC_TYPE_TMP_BUFFER);
                    ExpectNotNull(signerKey);
                    if (signerKey != NULL) {
                        derLen = wc_KeyPemToDer(keyPem, (word32)filePemLen,
                                                signerKey, (word32)derLen,
                                                NULL);
                        ExpectIntGT(derLen, 0);
                        signerKeySz = (size_t)derLen;
                    }
                }
            }
            XFREE(keyPem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            XFCLOSE(keyFile);
            keyFile = XBADFILE;
        }
    }

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS())
        rngInited = 1;

    for (variant = 0; variant < 2; variant++) {
        wc_PKCS7* p7Enc = NULL;
        byte      encoded[4096];
        int       encodedSz = 0;
        PKCS7*    p7Ver = NULL;
        X509_STORE* store = NULL;
        const byte* encodedPtr = NULL;
        STACK_OF(X509)* signers = NULL;
        X509* reportedSigner = NULL;
        byte* reportedSignerDer = NULL;
        int   reportedSignerDerSz = 0;
        X509* caForStore = NULL;
        BIO*  caForStoreBio = NULL;

        /* ---- Encode: signer=server-cert, extra bundle cert=ca. ---- */
        ExpectNotNull(p7Enc = wc_PKCS7_New(HEAP_HINT, INVALID_DEVID));
        ExpectIntEQ(wc_PKCS7_Init(p7Enc, HEAP_HINT, INVALID_DEVID), 0);
        ExpectIntEQ(wc_PKCS7_InitWithCert(p7Enc, signerCertDer,
                                          (word32)signerCertDerSz), 0);
        /* wc_PKCS7_AddCertificate prepends to the cert list - the encoded
         * SET therefore ends up [ca, signer], putting the actual signer
         * at index 1 and exercising the sid-selection path (cert[0] is
         * NOT the signer and must be skipped). */
        ExpectIntEQ(wc_PKCS7_AddCertificate(p7Enc, caDer, (word32)caDerSz), 0);

        if (p7Enc != NULL) {
            p7Enc->content      = (byte*)content;
            p7Enc->contentSz    = (word32)sizeof(content);
            p7Enc->encryptOID   = RSAk;
            p7Enc->hashOID      = SHA256h;
            p7Enc->privateKey   = signerKey;
            p7Enc->privateKeySz = (word32)signerKeySz;
            p7Enc->rng          = &rng;
        }

        ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(p7Enc, sidTypes[variant]),
                    0);

        ExpectIntGT((encodedSz = wc_PKCS7_EncodeSignedData(p7Enc, encoded,
                                                           sizeof(encoded))),
                    0);
        wc_PKCS7_Free(p7Enc);
        p7Enc = NULL;

        /* ---- Parse + verify through the OpenSSL compat layer. ---- */
        encodedPtr = encoded;
        ExpectNotNull(p7Ver = d2i_PKCS7(NULL, &encodedPtr, encodedSz));

        /* Trust store holds only ca-cert. Reload it rather than reusing
         * caX509, since X509_STORE_free takes ownership-like semantics. */
        ExpectNotNull(caForStoreBio = BIO_new_file(caFile, "r"));
        ExpectNotNull(caForStore = PEM_read_bio_X509(caForStoreBio, NULL, 0,
                                                    NULL));
        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, caForStore), 1);

        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, NULL, NULL, 0), 1);

        /* Snapshot the singleCert / verifyCert pointers and sizes after
         * PKCS7_verify has finished re-parsing the message. A buggy
         * implementation that passes &p7->pkcs7.singleCert (or verifyCert)
         * directly to wolfSSL_d2i_X509 permanently advances the struct
         * field, which corrupts it for any subsequent use - producing a
         * heap-OOB read on the next call since the size isn't advanced.
         * These pointers must stay exactly where they are across repeated
         * get0_signers calls. */
        if (p7Ver != NULL) {
            wc_PKCS7* wcP7 = &((WOLFSSL_PKCS7*)p7Ver)->pkcs7;
            byte*  singleBefore    = wcP7->singleCert;
            word32 singleSzBefore  = wcP7->singleCertSz;
            byte*  verifyBefore    = wcP7->verifyCert;
            word32 verifySzBefore  = wcP7->verifyCertSz;
            int    i;

            /* Call get0_signers repeatedly. Each invocation must return
             * the correct cert and must not mutate singleCert/verifyCert.
             * Three iterations so the "second call reads past the end"
             * pattern (the exact OOB the reporter hit) is exercised. */
            for (i = 0; i < 3; i++) {
                ExpectNotNull(signers = PKCS7_get0_signers(p7Ver, NULL, 0));
                ExpectIntEQ(sk_X509_num(signers), 1);
                ExpectNotNull(reportedSigner = sk_X509_value(signers, 0));
                ExpectIntGT(reportedSignerDerSz = i2d_X509(reportedSigner,
                                                      &reportedSignerDer), 0);
                /* DER-compare: reportedSigner must equal server-cert and
                 * must NOT equal ca-cert (the pre-fix signer-confusion
                 * outcome). */
                ExpectIntEQ(reportedSignerDerSz, signerCertDerSz);
                if (reportedSignerDer != NULL && signerCertDer != NULL) {
                    ExpectIntEQ(XMEMCMP(reportedSignerDer, signerCertDer,
                                        (size_t)signerCertDerSz), 0);
                    if (reportedSignerDerSz == caDerSz) {
                        ExpectIntNE(XMEMCMP(reportedSignerDer, caDer,
                                            (size_t)caDerSz), 0);
                    }
                }
                XFREE(reportedSignerDer, NULL, DYNAMIC_TYPE_OPENSSL);
                reportedSignerDer = NULL;
                sk_X509_pop_free(signers, NULL);
                signers = NULL;

                /* Struct fields must survive every call unchanged. */
                ExpectPtrEq(wcP7->singleCert,   singleBefore);
                ExpectIntEQ(wcP7->singleCertSz, singleSzBefore);
                ExpectPtrEq(wcP7->verifyCert,   verifyBefore);
                ExpectIntEQ(wcP7->verifyCertSz, verifySzBefore);
            }
        }

        PKCS7_free(p7Ver);
        X509_STORE_free(store);
        X509_free(caForStore);
        BIO_free(caForStoreBio);
    }

    if (rngInited)
        wc_FreeRng(&rng);

    XFREE(signerKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(signerCertDer, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(caDer, NULL, DYNAMIC_TYPE_OPENSSL);
    X509_free(signerCertX509);
    X509_free(caX509);
    BIO_free(signerCertBio);
    BIO_free(caBio);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PKCS7_SIGNED_new(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7)
    PKCS7_SIGNED* pkcs7 = NULL;

    ExpectNotNull(pkcs7 = PKCS7_SIGNED_new());
    ExpectIntEQ(pkcs7->contentOID, SIGNED_DATA);

    PKCS7_SIGNED_free(pkcs7);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PEM_write_bio_PKCS7(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO)
    PKCS7* pkcs7 = NULL;
    BIO* bio = NULL;
    const byte* cert_buf = NULL;
    int ret = 0;
    WC_RNG rng;
    const byte data[] = { /* Hello World */
        0x48,0x65,0x6c,0x6c,0x6f,0x20,0x57,0x6f,
        0x72,0x6c,0x64
    };
#ifndef NO_RSA
    #if defined(USE_CERT_BUFFERS_2048)
        byte        key[sizeof(client_key_der_2048)];
        byte        cert[sizeof(client_cert_der_2048)];
        word32      keySz = (word32)sizeof(key);
        word32      certSz = (word32)sizeof(cert);
        XMEMSET(key, 0, keySz);
        XMEMSET(cert, 0, certSz);
        XMEMCPY(key, client_key_der_2048, keySz);
        XMEMCPY(cert, client_cert_der_2048, certSz);
    #elif defined(USE_CERT_BUFFERS_1024)
        byte        key[sizeof_client_key_der_1024];
        byte        cert[sizeof(sizeof_client_cert_der_1024)];
        word32      keySz = (word32)sizeof(key);
        word32      certSz = (word32)sizeof(cert);
        XMEMSET(key, 0, keySz);
        XMEMSET(cert, 0, certSz);
        XMEMCPY(key, client_key_der_1024, keySz);
        XMEMCPY(cert, client_cert_der_1024, certSz);
    #else
        /* cert file is larger than ONEK_BUF */
        unsigned char   cert[TWOK_BUF];
        unsigned char   key[ONEK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz;
        int             keySz;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof(cert), fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof(key), fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
    #endif
#elif defined(HAVE_ECC)
    #if defined(USE_CERT_BUFFERS_256)
        unsigned char    cert[sizeof(cliecc_cert_der_256)];
        unsigned char    key[sizeof(ecc_clikey_der_256)];
        int              certSz = (int)sizeof(cert);
        int              keySz = (int)sizeof(key);
        XMEMSET(cert, 0, certSz);
        XMEMSET(key, 0, keySz);
        XMEMCPY(cert, cliecc_cert_der_256, sizeof_cliecc_cert_der_256);
        XMEMCPY(key, ecc_clikey_der_256, sizeof_ecc_clikey_der_256);
    #else
        unsigned char   cert[ONEK_BUF];
        unsigned char   key[ONEK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz, keySz;

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof_cliecc_cert_der_256,
            fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof_ecc_clikey_der_256, fp),
            0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
    #endif
#else
    #error PKCS7 requires ECC or RSA
#endif

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    /* initialize with DER encoded cert */
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)cert, (word32)certSz), 0);

    /* init rng */
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    if (pkcs7 != NULL) {
        pkcs7->rng = &rng;
        pkcs7->content   = (byte*)data; /* not used for ex */
        pkcs7->contentSz = (word32)sizeof(data);
        pkcs7->contentOID = SIGNED_DATA;
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        pkcs7->encryptOID = RSAk;
    #ifdef NO_SHA
        pkcs7->hashOID = SHA256h;
    #else
        pkcs7->hashOID = SHAh;
    #endif
        pkcs7->signedAttribs   = NULL;
        pkcs7->signedAttribsSz = 0;
    }

    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    /* Write PKCS#7 PEM to BIO, the function converts the DER to PEM cert*/
    ExpectIntEQ(PEM_write_bio_PKCS7(bio, pkcs7), WOLFSSL_SUCCESS);

    /* Read PKCS#7 PEM from BIO */
    ret = wolfSSL_BIO_get_mem_data(bio, &cert_buf);
    ExpectIntGE(ret, 0);

    BIO_free(bio);
    wc_PKCS7_Free(pkcs7);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PEM_write_bio_encryptedKey(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_RSA) && \
    defined(WOLFSSL_ENCRYPTED_KEYS) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(WOLFSSL_DER_TO_PEM)) && \
    !defined(NO_FILESYSTEM) && !defined(NO_BIO) && !defined(NO_CERTS) && \
    !defined(NO_DES3)
    RSA* rsaKey = NULL;
    RSA* retKey = NULL;
    const EVP_CIPHER *cipher = NULL;
    BIO* bio = NULL;
    BIO* retbio = NULL;
    byte* out;
    const char* password = "wolfssl";
    word32 passwordSz =(word32)XSTRLEN((char*)password);
    int membufSz = 0;

#if defined(USE_CERT_BUFFERS_2048)
    const byte* key = client_key_der_2048;
    word32      keySz = sizeof_client_key_der_2048;
#elif defined(USE_CERT_BUFFERS_1024)
    const byte* key = client_key_der_1024;
    word32      keySz = sizeof_client_key_der_1024;
#endif
    /* Import Rsa Key */
    ExpectNotNull(rsaKey = wolfSSL_RSA_new());
    ExpectIntEQ(wolfSSL_RSA_LoadDer_ex(rsaKey, key, keySz,
                                        WOLFSSL_RSA_LOAD_PRIVATE), 1);

    ExpectNotNull(cipher = EVP_des_ede3_cbc());
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(PEM_write_bio_RSAPrivateKey(bio, rsaKey, cipher,
                                (byte*)password, passwordSz, NULL, NULL), 1);
    ExpectIntGT((membufSz = BIO_get_mem_data(bio, &out)), 0);
    ExpectNotNull(retbio = BIO_new_mem_buf(out, membufSz));
    ExpectNotNull((retKey = PEM_read_bio_RSAPrivateKey(retbio, NULL,
                                NULL, (void*)password)));
    if (bio != NULL) {
        BIO_free(bio);
    }
    if (retbio != NULL) {
        BIO_free(retbio);
    }
    if (retKey != NULL) {
        RSA_free(retKey);
    }
    if (rsaKey != NULL) {
        RSA_free(rsaKey);
    }
#endif
    return EXPECT_RESULT();
}

/* // NOLINTBEGIN(clang-analyzer-unix.Stream) */
int test_wolfSSL_SMIME_read_PKCS7(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && !defined(NO_BIO) && defined(HAVE_SMIME)
    PKCS7* pkcs7 = NULL;
    BIO* bio = NULL;
    BIO* bcont = NULL;
    BIO* out = NULL;
    const byte* outBuf = NULL;
    int outBufLen = 0;
    static const char contTypeText[] = "Content-Type: text/plain\r\n\r\n";
    XFILE smimeTestFile = XBADFILE;

    ExpectTrue((smimeTestFile = XFOPEN("./certs/test/smime-test.p7s", "rb")) !=
        XBADFILE);

    /* smime-test.p7s */
    bio = wolfSSL_BIO_new(wolfSSL_BIO_s_file());
    ExpectNotNull(bio);
    ExpectIntEQ(wolfSSL_BIO_set_fp(bio, smimeTestFile, BIO_CLOSE), SSL_SUCCESS);
    pkcs7 = wolfSSL_SMIME_read_PKCS7(bio, &bcont);
    ExpectNotNull(pkcs7);
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, bcont, NULL,
        PKCS7_NOVERIFY), SSL_SUCCESS);
    if (smimeTestFile != XBADFILE) {
        XFCLOSE(smimeTestFile);
        smimeTestFile = XBADFILE;
    }
    if (bcont) BIO_free(bcont);
    bcont = NULL;
    wolfSSL_PKCS7_free(pkcs7);
    pkcs7 = NULL;

    /* smime-test-multipart.p7s */
    smimeTestFile = XFOPEN("./certs/test/smime-test-multipart.p7s", "rb");
    ExpectFalse(smimeTestFile == XBADFILE);
    ExpectIntEQ(wolfSSL_BIO_set_fp(bio, smimeTestFile, BIO_CLOSE), SSL_SUCCESS);
    pkcs7 = wolfSSL_SMIME_read_PKCS7(bio, &bcont);
    ExpectNotNull(pkcs7);
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, bcont, NULL,
        PKCS7_NOVERIFY), SSL_SUCCESS);
    if (smimeTestFile != XBADFILE) {
        XFCLOSE(smimeTestFile);
        smimeTestFile = XBADFILE;
    }
    if (bcont) BIO_free(bcont);
    bcont = NULL;
    wolfSSL_PKCS7_free(pkcs7);
    pkcs7 = NULL;

    /* smime-test-multipart-badsig.p7s */
    smimeTestFile = XFOPEN("./certs/test/smime-test-multipart-badsig.p7s",
        "rb");
    ExpectFalse(smimeTestFile == XBADFILE);
    ExpectIntEQ(wolfSSL_BIO_set_fp(bio, smimeTestFile, BIO_CLOSE), SSL_SUCCESS);
    pkcs7 = wolfSSL_SMIME_read_PKCS7(bio, &bcont);
    ExpectNotNull(pkcs7); /* can read in the unverified smime bundle */
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, bcont, NULL,
        PKCS7_NOVERIFY), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    if (smimeTestFile != XBADFILE) {
        XFCLOSE(smimeTestFile);
        smimeTestFile = XBADFILE;
    }
    if (bcont) BIO_free(bcont);
    bcont = NULL;
    wolfSSL_PKCS7_free(pkcs7);
    pkcs7 = NULL;

    /* smime-test-canon.p7s */
    smimeTestFile = XFOPEN("./certs/test/smime-test-canon.p7s", "rb");
    ExpectFalse(smimeTestFile == XBADFILE);
    ExpectIntEQ(wolfSSL_BIO_set_fp(bio, smimeTestFile, BIO_CLOSE), SSL_SUCCESS);
    pkcs7 = wolfSSL_SMIME_read_PKCS7(bio, &bcont);
    ExpectNotNull(pkcs7);
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, bcont, NULL,
        PKCS7_NOVERIFY), SSL_SUCCESS);
    if (smimeTestFile != XBADFILE) {
        XFCLOSE(smimeTestFile);
        smimeTestFile = XBADFILE;
    }
    if (bcont) BIO_free(bcont);
   bcont = NULL;
    wolfSSL_PKCS7_free(pkcs7);
    pkcs7 = NULL;

    /* Test PKCS7_TEXT, PKCS7_verify() should remove Content-Type: text/plain */
    smimeTestFile = XFOPEN("./certs/test/smime-test-canon.p7s", "rb");
    ExpectFalse(smimeTestFile == XBADFILE);
    ExpectIntEQ(wolfSSL_BIO_set_fp(bio, smimeTestFile, BIO_CLOSE), SSL_SUCCESS);
    pkcs7 = wolfSSL_SMIME_read_PKCS7(bio, &bcont);
    ExpectNotNull(pkcs7);
    out = wolfSSL_BIO_new(BIO_s_mem());
    ExpectNotNull(out);
    ExpectIntEQ(wolfSSL_PKCS7_verify(pkcs7, NULL, NULL, bcont, out,
        PKCS7_NOVERIFY | PKCS7_TEXT), SSL_SUCCESS);
    ExpectIntGT((outBufLen = BIO_get_mem_data(out, &outBuf)), 0);
    /* Content-Type should not show up at beginning of output buffer */
    ExpectIntGT(outBufLen, XSTRLEN(contTypeText));
    ExpectIntGT(XMEMCMP(outBuf, contTypeText, XSTRLEN(contTypeText)), 0);

    BIO_free(out);
    BIO_free(bio);
    if (bcont) BIO_free(bcont);
    wolfSSL_PKCS7_free(pkcs7);
#endif
    return EXPECT_RESULT();
}
/* // NOLINTEND(clang-analyzer-unix.Stream) */

int test_wolfSSL_SMIME_write_PKCS7(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    !defined(NO_BIO) && defined(HAVE_SMIME)
    PKCS7* p7 = NULL;
    PKCS7* p7Ver = NULL;
    int flags = 0;
    byte data[] = "Test data to encode.";

    const char* cert = "./certs/server-cert.pem";
    const char* key  = "./certs/server-key.pem";
    const char* ca   = "./certs/ca-cert.pem";

    WOLFSSL_BIO* certBio = NULL;
    WOLFSSL_BIO* keyBio  = NULL;
    WOLFSSL_BIO* caBio   = NULL;
    WOLFSSL_BIO* inBio   = NULL;
    WOLFSSL_BIO* outBio  = NULL;
    WOLFSSL_BIO* content = NULL;
    X509* signCert = NULL;
    EVP_PKEY* signKey = NULL;
    X509* caCert = NULL;
    X509_STORE* store = NULL;

    /* read signer cert/key into BIO */
    ExpectNotNull(certBio = BIO_new_file(cert, "r"));
    ExpectNotNull(keyBio = BIO_new_file(key, "r"));
    ExpectNotNull(signCert = PEM_read_bio_X509(certBio, NULL, 0, NULL));
    ExpectNotNull(signKey = PEM_read_bio_PrivateKey(keyBio, NULL, 0, NULL));

    /* read CA cert into store (for verify) */
    ExpectNotNull(caBio = BIO_new_file(ca, "r"));
    ExpectNotNull(caCert = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, caCert), 1);


    /* generate and verify SMIME: not detached */
    {
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_STREAM;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectNotNull(outBio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(SMIME_write_PKCS7(outBio, p7, inBio, flags), 1);

        /* bad arg: out NULL */
        ExpectIntEQ(SMIME_write_PKCS7(NULL, p7, inBio, flags), 0);
        /* bad arg: pkcs7 NULL */
        ExpectIntEQ(SMIME_write_PKCS7(outBio, NULL, inBio, flags), 0);

        ExpectNotNull(p7Ver = SMIME_read_PKCS7(outBio, &content));
        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, NULL, NULL, flags), 1);

        BIO_free(content);
        content = NULL;
        BIO_free(inBio);
        inBio = NULL;
        BIO_free(outBio);
        outBio = NULL;
        PKCS7_free(p7Ver);
        p7Ver = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    /* generate and verify SMIME: not detached, add Content-Type */
    {
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_STREAM | PKCS7_TEXT;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectNotNull(outBio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(SMIME_write_PKCS7(outBio, p7, inBio, flags), 1);

        ExpectNotNull(p7Ver = SMIME_read_PKCS7(outBio, &content));
        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, NULL, NULL, flags), 1);

        BIO_free(content);
        content = NULL;
        BIO_free(inBio);
        inBio = NULL;
        BIO_free(outBio);
        outBio = NULL;
        PKCS7_free(p7Ver);
        p7Ver = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    /* generate and verify SMIME: detached */
    {
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_DETACHED | PKCS7_STREAM;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectNotNull(outBio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(SMIME_write_PKCS7(outBio, p7, inBio, flags), 1);

        ExpectNotNull(p7Ver = SMIME_read_PKCS7(outBio, &content));
        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, content, NULL, flags), 1);

        BIO_free(content);
        content = NULL;
        BIO_free(inBio);
        inBio = NULL;
        BIO_free(outBio);
        outBio = NULL;
        PKCS7_free(p7Ver);
        p7Ver = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    /* generate and verify SMIME: PKCS7_TEXT to add Content-Type header */
    {
        ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
        ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);

        flags = PKCS7_STREAM | PKCS7_DETACHED | PKCS7_TEXT;
        ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, flags));
        ExpectNotNull(outBio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(SMIME_write_PKCS7(outBio, p7, inBio, flags), 1);

        ExpectNotNull(p7Ver = SMIME_read_PKCS7(outBio, &content));
        ExpectIntEQ(PKCS7_verify(p7Ver, NULL, store, content, NULL, flags), 1);

        BIO_free(content);
        content = NULL;
        BIO_free(inBio);
        inBio = NULL;
        BIO_free(outBio);
        outBio = NULL;
        PKCS7_free(p7Ver);
        p7Ver = NULL;
        PKCS7_free(p7);
        p7 = NULL;
    }

    X509_STORE_free(store);
    X509_free(caCert);
    X509_free(signCert);
    EVP_PKEY_free(signKey);
    BIO_free(keyBio);
    BIO_free(certBio);
    BIO_free(caBio);
#endif
    return EXPECT_RESULT();
}

/* PKCS7_NOINTERN means the signer must be found in the certs argument, not
 * among the certificates embedded in the message.
 */
int test_wolfSSL_PKCS7_verify_nointern(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    !defined(NO_BIO) && !defined(NO_FILESYSTEM) && defined(HAVE_SMIME)
    byte data[] = "Test data to encode.";
    const char* cert = "./certs/server-cert.pem";
    const char* key  = "./certs/server-key.pem";
    const char* ca   = "./certs/ca-cert.pem";
    int signFlags = PKCS7_DETACHED | PKCS7_STREAM;
    WOLFSSL_BIO* certBio = NULL;
    WOLFSSL_BIO* keyBio  = NULL;
    WOLFSSL_BIO* caBio   = NULL;
    WOLFSSL_BIO* inBio   = NULL;
    WOLFSSL_BIO* smimeBio = NULL;
    WOLFSSL_BIO* readBio = NULL;
    WOLFSSL_BIO* content = NULL;
    X509* signCert = NULL;
    EVP_PKEY* signKey = NULL;
    X509* caCert = NULL;
    X509_STORE* store = NULL;
    STACK_OF(X509)* signerSk = NULL;
    STACK_OF(X509)* caSk = NULL;
    STACK_OF(X509)* signers = NULL;
    PKCS7* p7 = NULL;
    PKCS7* p7Ver = NULL;
    const byte* smime = NULL;
    int smimeSz = 0;
    int i;
    struct {
        int certsSel;   /* 0 = NULL, 1 = { ca-cert }, 2 = { server-cert } */
        int useStore;
        int flags;
        int expectOk;
    } cases[] = {
        /* Signer only embedded in the message: rejected. */
        { 1, 0, PKCS7_NOVERIFY | PKCS7_NOINTERN, 0 },
        { 0, 0, PKCS7_NOVERIFY | PKCS7_NOINTERN, 0 },
        { 1, 1, PKCS7_NOINTERN,                  0 },
        /* Signer present in certs: accepted. */
        { 2, 0, PKCS7_NOVERIFY | PKCS7_NOINTERN, 1 },
        { 2, 1, PKCS7_NOINTERN,                  1 },
        /* Without PKCS7_NOINTERN the embedded signer may be used. */
        { 1, 0, PKCS7_NOVERIFY,                  1 },
    };

    ExpectNotNull(certBio = BIO_new_file(cert, "r"));
    ExpectNotNull(keyBio  = BIO_new_file(key, "r"));
    ExpectNotNull(caBio   = BIO_new_file(ca, "r"));
    ExpectNotNull(signCert = PEM_read_bio_X509(certBio, NULL, 0, NULL));
    ExpectNotNull(signKey  = PEM_read_bio_PrivateKey(keyBio, NULL, 0, NULL));
    ExpectNotNull(caCert   = PEM_read_bio_X509(caBio, NULL, 0, NULL));
    ExpectNotNull(store    = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, caCert), 1);

    /* Stacks only borrow the certs; freed with sk_X509_free(). */
    ExpectNotNull(signerSk = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(signerSk, signCert), 0);
    ExpectNotNull(caSk = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(caSk, caCert), 0);

    /* Detached S/MIME message signed by server-cert, which is embedded. */
    ExpectNotNull(inBio = BIO_new(BIO_s_mem()));
    ExpectIntGT(BIO_write(inBio, data, sizeof(data)), 0);
    ExpectNotNull(p7 = PKCS7_sign(signCert, signKey, NULL, inBio, signFlags));
    ExpectNotNull(smimeBio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(SMIME_write_PKCS7(smimeBio, p7, inBio, signFlags), 1);
    ExpectIntGT((smimeSz = BIO_get_mem_data(smimeBio, &smime)), 0);

    /* Run through the various combinations of flags and test against the
     * expected results. */
    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        STACK_OF(X509)* certs = (cases[i].certsSel == 1) ? caSk :
                                (cases[i].certsSel == 2) ? signerSk : NULL;

        ExpectNotNull(readBio = BIO_new_mem_buf(smime, smimeSz));
        ExpectNotNull(p7Ver = SMIME_read_PKCS7(readBio, &content));
        ExpectIntEQ(PKCS7_verify(p7Ver, certs,
                                 cases[i].useStore ? store : NULL,
                                 content, NULL, cases[i].flags),
                    cases[i].expectOk ? WOLFSSL_SUCCESS :
                                        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

        BIO_free(content);
        content = NULL;
        BIO_free(readBio);
        readBio = NULL;
        PKCS7_free(p7Ver);
        p7Ver = NULL;
    }

    /* PKCS7_get0_signers() honors PKCS7_NOINTERN after a verify. */
    ExpectNotNull(readBio = BIO_new_mem_buf(smime, smimeSz));
    ExpectNotNull(p7Ver = SMIME_read_PKCS7(readBio, &content));
    ExpectIntEQ(PKCS7_verify(p7Ver, NULL, NULL, content, NULL,
                             PKCS7_NOVERIFY), WOLFSSL_SUCCESS);
    ExpectNull(PKCS7_get0_signers(p7Ver, caSk, PKCS7_NOINTERN));
    ExpectNull(PKCS7_get0_signers(p7Ver, NULL, PKCS7_NOINTERN));
    ExpectNotNull(signers = PKCS7_get0_signers(p7Ver, signerSk,
                                               PKCS7_NOINTERN));
    ExpectIntEQ(sk_X509_num(signers), 1);
    sk_X509_pop_free(signers, X509_free);

    BIO_free(content);
    BIO_free(readBio);
    PKCS7_free(p7Ver);
    PKCS7_free(p7);
    BIO_free(smimeBio);
    BIO_free(inBio);
    sk_X509_free(caSk);
    sk_X509_free(signerSk);
    X509_STORE_free(store);
    X509_free(caCert);
    X509_free(signCert);
    EVP_PKEY_free(signKey);
    BIO_free(keyBio);
    BIO_free(certBio);
    BIO_free(caBio);
#endif
    return EXPECT_RESULT();
}

/* Testing functions dealing with PKCS12 parsing out X509 certs */
int test_wolfSSL_PKCS12(void)
{
    EXPECT_DECLS;
    /* .p12 file is encrypted with DES3 */
#ifndef HAVE_FIPS /* Password used in cert "wolfSSL test" is only 12-bytes
                   * (96-bit) FIPS mode requires Minimum of 14-byte (112-bit)
                   * Password Key
                   */
#if defined(OPENSSL_EXTRA) && !defined(NO_DES3) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_TLS) && \
    !defined(NO_ASN) && !defined(NO_PWDBASED) && !defined(NO_RSA) && \
    !defined(NO_SHA) && defined(HAVE_PKCS12) && !defined(NO_BIO) && \
    defined(WOLFSSL_AES_256) && defined(HAVE_PBKDF2)
    byte buf[6000];
    char file[] = "./certs/test-servercert.p12";
    char order[] = "./certs/ecc-rsa-server.p12";
#ifdef WC_RC2
    char rc2p12[] = "./certs/test-servercert-rc2.p12";
#endif
    char pass[] = "a password";
    const char goodPsw[] = "wolfSSL test";
    const char badPsw[] = "bad";
#ifdef HAVE_ECC
    WOLFSSL_X509_NAME *subject = NULL;
    WOLFSSL_X509      *x509 = NULL;
#endif
    XFILE f = XBADFILE;
    int  bytes = 0, ret = 0, goodPswLen = 0, badPswLen = 0;
    WOLFSSL_BIO      *bio = NULL;
    WOLFSSL_EVP_PKEY *pkey = NULL;
    WC_PKCS12        *pkcs12 = NULL;
    WC_PKCS12        *pkcs12_2 = NULL;
    WOLFSSL_X509     *cert = NULL;
    WOLFSSL_X509     *tmp = NULL;
    WOLF_STACK_OF(WOLFSSL_X509) *ca = NULL;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_ASIO) || defined(WOLFSSL_HAPROXY) \
    || defined(WOLFSSL_NGINX)) && defined(SESSION_CERTS)
    WOLFSSL_CTX      *ctx = NULL;
    WOLFSSL          *ssl = NULL;
    WOLF_STACK_OF(WOLFSSL_X509) *tmp_ca = NULL;
#endif

    ExpectTrue((f = XFOPEN(file, "rb")) != XBADFILE);
    ExpectIntGT(bytes = (int)XFREAD(buf, 1, sizeof(buf), f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    goodPswLen = (int)XSTRLEN(goodPsw);
    badPswLen = (int)XSTRLEN(badPsw);

    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));

    ExpectIntEQ(BIO_write(bio, buf, bytes), bytes); /* d2i consumes BIO */
    ExpectNotNull(d2i_PKCS12_bio(bio, &pkcs12));
    ExpectNotNull(pkcs12);
    BIO_free(bio);
    bio = NULL;

    /* check verify MAC directly */
    ExpectIntEQ(ret = PKCS12_verify_mac(pkcs12, goodPsw, goodPswLen), 1);

    /* check verify MAC fail case directly */
    ExpectIntEQ(ret = PKCS12_verify_mac(pkcs12, badPsw, badPswLen), 0);

    /* check verify MAC fail case */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "bad", &pkey, &cert, NULL), 0);
    ExpectNull(pkey);
    ExpectNull(cert);

    /* check parse with no extra certs kept */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, NULL),
        1);
    ExpectNotNull(pkey);
    ExpectNotNull(cert);

    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;

    /* check parse with extra certs kept */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, &ca),
        1);
    ExpectNotNull(pkey);
    ExpectNotNull(cert);
    ExpectNotNull(ca);

#if (defined(OPENSSL_ALL) || defined(WOLFSSL_ASIO) || defined(WOLFSSL_HAPROXY) \
    || defined(WOLFSSL_NGINX)) && defined(SESSION_CERTS)

    /* Check that SSL_CTX_set0_chain correctly sets the certChain buffer */
#if !defined(NO_WOLFSSL_CLIENT) || !defined(NO_WOLFSSL_SERVER)
#if !defined(NO_WOLFSSL_CLIENT) && defined(SESSION_CERTS)
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#endif
    /* Copy stack structure */
    ExpectNotNull(tmp_ca = X509_chain_up_ref(ca));
    ExpectIntEQ(SSL_CTX_set0_chain(ctx, tmp_ca), 1);
    /* CTX now owns the tmp_ca stack structure */
    tmp_ca = NULL;
    ExpectIntEQ(wolfSSL_CTX_get_extra_chain_certs(ctx, &tmp_ca), 1);
    ExpectNotNull(tmp_ca);
    ExpectIntEQ(sk_X509_num(tmp_ca), sk_X509_num(ca));
    /* Check that the main cert is also set */
    ExpectNotNull(SSL_CTX_get0_certificate(ctx));
    ExpectNotNull(ssl = SSL_new(ctx));
    ExpectNotNull(SSL_get_certificate(ssl));
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    ctx = NULL;
#endif
#endif /* !NO_WOLFSSL_CLIENT || !NO_WOLFSSL_SERVER */
    /* should be 2 other certs on stack */
    ExpectNotNull(tmp = sk_X509_pop(ca));
    X509_free(tmp);
    ExpectNotNull(tmp = sk_X509_pop(ca));
    X509_free(tmp);
    ExpectNull(sk_X509_pop(ca));

    EVP_PKEY_free(pkey);
    pkey = NULL;
    X509_free(cert);
    cert = NULL;
    sk_X509_pop_free(ca, X509_free);
    ca = NULL;

    /* check PKCS12_create */
    ExpectNull(PKCS12_create(pass, NULL, NULL, NULL, NULL, -1, -1, -1, -1,0));
    ExpectIntEQ(PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, &ca),
            SSL_SUCCESS);
    ExpectNotNull((pkcs12_2 = PKCS12_create(pass, NULL, pkey, cert, ca,
                    -1, -1, 100, -1, 0)));
    EVP_PKEY_free(pkey);
    pkey = NULL;
    X509_free(cert);
    cert = NULL;
    sk_X509_pop_free(ca, NULL);
    ca = NULL;

    ExpectIntEQ(PKCS12_parse(pkcs12_2, "a password", &pkey, &cert, &ca),
            SSL_SUCCESS);
    PKCS12_free(pkcs12_2);
    pkcs12_2 = NULL;
    ExpectNotNull((pkcs12_2 = PKCS12_create(pass, NULL, pkey, cert, ca,
             NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
             NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
             2000, 1, 0)));
    EVP_PKEY_free(pkey);
    pkey = NULL;
    X509_free(cert);
    cert = NULL;
    sk_X509_pop_free(ca, NULL);
    ca = NULL;

    /* convert to DER then back and parse */
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(i2d_PKCS12_bio(bio, pkcs12_2), SSL_SUCCESS);
    PKCS12_free(pkcs12_2);
    pkcs12_2 = NULL;

    ExpectNotNull(pkcs12_2 = d2i_PKCS12_bio(bio, NULL));
    BIO_free(bio);
    bio = NULL;
    ExpectIntEQ(PKCS12_parse(pkcs12_2, "a password", &pkey, &cert, &ca),
            SSL_SUCCESS);

    /* should be 2 other certs on stack */
    ExpectNotNull(tmp = sk_X509_pop(ca));
    X509_free(tmp);
    ExpectNotNull(tmp = sk_X509_pop(ca));
    X509_free(tmp);
    ExpectNull(sk_X509_pop(ca));


#ifndef NO_RC4
    PKCS12_free(pkcs12_2);
    pkcs12_2 = NULL;
    ExpectNotNull((pkcs12_2 = PKCS12_create(pass, NULL, pkey, cert, NULL,
             NID_pbe_WithSHA1And128BitRC4,
             NID_pbe_WithSHA1And128BitRC4,
             2000, 1, 0)));
    EVP_PKEY_free(pkey);
    pkey = NULL;
    X509_free(cert);
    cert = NULL;
    sk_X509_pop_free(ca, NULL);
    ca = NULL;

    ExpectIntEQ(PKCS12_parse(pkcs12_2, "a password", &pkey, &cert, &ca),
            SSL_SUCCESS);

#endif /* NO_RC4 */

    EVP_PKEY_free(pkey);
    pkey = NULL;
    X509_free(cert);
    cert = NULL;
    PKCS12_free(pkcs12);
    pkcs12 = NULL;
    PKCS12_free(pkcs12_2);
    pkcs12_2 = NULL;
    sk_X509_pop_free(ca, NULL);
    ca = NULL;

#ifdef HAVE_ECC
    /* test order of parsing */
    ExpectTrue((f = XFOPEN(order, "rb")) != XBADFILE);
    ExpectIntGT(bytes = (int)XFREAD(buf, 1, sizeof(buf), f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    ExpectNotNull(bio = BIO_new_mem_buf((void*)buf, bytes));
    ExpectNotNull(pkcs12 = d2i_PKCS12_bio(bio, NULL));
    ExpectIntEQ((ret = PKCS12_parse(pkcs12, "", &pkey, &cert, &ca)),
            WOLFSSL_SUCCESS);

    /* check use of pkey after parse */
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_ASIO) || defined(WOLFSSL_HAPROXY) \
    || defined(WOLFSSL_NGINX)) && defined(SESSION_CERTS)
#if !defined(NO_WOLFSSL_CLIENT) || !defined(NO_WOLFSSL_SERVER)
#if !defined(NO_WOLFSSL_CLIENT) && defined(SESSION_CERTS)
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#endif
    ExpectIntEQ(SSL_CTX_use_PrivateKey(ctx, pkey), WOLFSSL_SUCCESS);
    SSL_CTX_free(ctx);
#endif /* !NO_WOLFSSL_CLIENT || !NO_WOLFSSL_SERVER */
#endif

    ExpectNotNull(pkey);
    ExpectNotNull(cert);
    ExpectNotNull(ca);

    /* compare subject lines of certificates */
    ExpectNotNull(subject = wolfSSL_X509_get_subject_name(cert));
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(eccRsaCertFile,
                SSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_NAME_cmp((const WOLFSSL_X509_NAME*)subject,
            (const WOLFSSL_X509_NAME*)wolfSSL_X509_get_subject_name(x509)), 0);
    X509_free(x509);
    x509 = NULL;

    /* test expected fail case */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(eccCertFile,
                SSL_FILETYPE_PEM));
    ExpectIntNE(wolfSSL_X509_NAME_cmp((const WOLFSSL_X509_NAME*)subject,
            (const WOLFSSL_X509_NAME*)wolfSSL_X509_get_subject_name(x509)), 0);
    X509_free(x509);
    x509 = NULL;
    X509_free(cert);
    cert = NULL;

    /* get subject line from ca stack */
    ExpectNotNull(cert = sk_X509_pop(ca));
    ExpectNotNull(subject = wolfSSL_X509_get_subject_name(cert));

    /* compare subject from certificate in ca to expected */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(eccCertFile,
                SSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_NAME_cmp((const WOLFSSL_X509_NAME*)subject,
            (const WOLFSSL_X509_NAME*)wolfSSL_X509_get_subject_name(x509)), 0);

    /* modify case and compare subject from certificate in ca to expected.
     * The first bit of the name is:
     * /C=US/ST=Washington
     * So we'll change subject->name[1] to 'c' (lower case) */
    if (subject != NULL) {
        subject->name[1] = 'c';
        ExpectIntEQ(wolfSSL_X509_NAME_cmp((const WOLFSSL_X509_NAME*)subject,
            (const WOLFSSL_X509_NAME*)wolfSSL_X509_get_subject_name(x509)), 0);
    }

    EVP_PKEY_free(pkey);
    pkey = NULL;
    X509_free(x509);
    x509 = NULL;
    X509_free(cert);
    cert = NULL;
    BIO_free(bio);
    bio = NULL;
    PKCS12_free(pkcs12);
    pkcs12 = NULL;
    sk_X509_pop_free(ca, NULL); /* TEST d2i_PKCS12_fp */
    ca = NULL;

    /* test order of parsing */
    ExpectTrue((f = XFOPEN(file, "rb")) != XBADFILE);
    ExpectNotNull(pkcs12 = d2i_PKCS12_fp(f, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* check verify MAC fail case */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "bad", &pkey, &cert, NULL), 0);
    ExpectNull(pkey);
    ExpectNull(cert);

    /* check parse with no extra certs kept */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, NULL),
        1);
    ExpectNotNull(pkey);
    ExpectNotNull(cert);

    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;

    /* check parse with extra certs kept */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, &ca),
        1);
    ExpectNotNull(pkey);
    ExpectNotNull(cert);
    ExpectNotNull(ca);

    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;
    sk_X509_pop_free(ca, NULL);
    ca = NULL;

    PKCS12_free(pkcs12);
    pkcs12 = NULL;
#endif /* HAVE_ECC */

#ifdef WC_RC2
    /* test PKCS#12 with RC2 encryption */
    ExpectTrue((f = XFOPEN(rc2p12, "rb")) != XBADFILE);
    ExpectIntGT(bytes = (int)XFREAD(buf, 1, sizeof(buf), f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    ExpectNotNull(bio = BIO_new_mem_buf((void*)buf, bytes));
    ExpectNotNull(pkcs12 = d2i_PKCS12_bio(bio, NULL));

    /* check verify MAC fail case */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "bad", &pkey, &cert, NULL), 0);
    ExpectNull(pkey);
    ExpectNull(cert);

    /* check parse with not extra certs kept */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, NULL),
        WOLFSSL_SUCCESS);
    ExpectNotNull(pkey);
    ExpectNotNull(cert);

    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;

    /* check parse with extra certs kept */
    ExpectIntEQ(ret = PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, &ca),
        WOLFSSL_SUCCESS);
    ExpectNotNull(pkey);
    ExpectNotNull(cert);
    ExpectNotNull(ca);

    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_X509_free(cert);
    sk_X509_pop_free(ca, NULL);

    BIO_free(bio);
    bio = NULL;
    PKCS12_free(pkcs12);
    pkcs12 = NULL;
#endif /* WC_RC2 */

    /* Test i2d_PKCS12_bio */
    ExpectTrue((f = XFOPEN(file, "rb")) != XBADFILE);
    ExpectNotNull(pkcs12 = d2i_PKCS12_fp(f, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    ExpectNotNull(bio = BIO_new(BIO_s_mem()));

    ExpectIntEQ(ret = i2d_PKCS12_bio(bio, pkcs12), 1);

    ExpectIntEQ(ret = i2d_PKCS12_bio(NULL, pkcs12), 0);

    ExpectIntEQ(ret = i2d_PKCS12_bio(bio, NULL), 0);

    PKCS12_free(pkcs12);
    BIO_free(bio);

    (void)order;
#endif /* OPENSSL_EXTRA */
#endif /* HAVE_FIPS */
    return EXPECT_RESULT();
}

/* PKCS12_create() mac_iter: 0 selects the default count, -1 omits the MAC,
 * and below -1 fails */
int test_wolfSSL_PKCS12_create_mac(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_PKCS12) && !defined(NO_ASN) && \
    !defined(NO_PWDBASED) && !defined(NO_RSA) && !defined(NO_ASN_CRYPT) && \
    !defined(NO_HMAC) && !defined(NO_CERTS) && \
    defined(USE_CERT_BUFFERS_2048) && \
    (!defined(NO_SHA256) || !defined(NO_SHA) || defined(WOLFSSL_SHA384) || \
     defined(WOLFSSL_SHA512))
    char pass[] = "test_PKCS12_create_mac";
    int passSz = (int)XSTRLEN(pass);
    const unsigned char* p;
    EVP_PKEY* pkey = NULL;
    X509* cert = NULL;
    PKCS12* pkcs12 = NULL;
    byte* der = NULL;
    int derSz = 0;
    /* MacData iterations is the last field of the PFX: INTEGER 2048 */
    const byte defaultItt[] = { ASN_INTEGER, 2,
        (byte)(WC_PKCS12_ITT_DEFAULT >> 8), (byte)WC_PKCS12_ITT_DEFAULT };

    p = server_key_der_2048;
    ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p,
            sizeof_server_key_der_2048));
    p = server_cert_der_2048;
    ExpectNotNull(cert = d2i_X509(NULL, &p, sizeof_server_cert_der_2048));

    ExpectNotNull(pkcs12 = PKCS12_create(pass, NULL, pkey, cert, NULL,
            -1, -1, 0, 0, 0));
    ExpectIntEQ(PKCS12_verify_mac(pkcs12, pass, passSz), WOLFSSL_SUCCESS);
    ExpectIntGE(derSz = wc_i2d_PKCS12(pkcs12, &der, NULL),
            (int)sizeof(defaultItt));
    ExpectBufEQ(der + derSz - (int)sizeof(defaultItt), defaultItt,
            sizeof(defaultItt));
    XFREE(der, NULL, DYNAMIC_TYPE_PKCS);
    der = NULL;
    PKCS12_free(pkcs12);
    pkcs12 = NULL;

    ExpectNotNull(pkcs12 = PKCS12_create(pass, NULL, pkey, cert, NULL,
            -1, -1, 0, -1, 0));
    ExpectIntEQ(PKCS12_verify_mac(pkcs12, pass, passSz), WOLFSSL_FAILURE);
    PKCS12_free(pkcs12);
    pkcs12 = NULL;

    ExpectNull(PKCS12_create(pass, NULL, pkey, cert, NULL, -1, -1, 0, -2, 0));

    X509_free(cert);
    EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

#if !defined(HAVE_FIPS) && defined(OPENSSL_EXTRA) && !defined(NO_DES3) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(NO_ASN) && !defined(NO_PWDBASED) && !defined(NO_RSA) && \
    !defined(NO_SHA) && defined(HAVE_PKCS12) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_PBKDF2) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_AFALG_HASH)
/* Not with AF_ALG: every parse repeats the PBKDF2 key derivations, and with
 * each hash a round trip to the kernel, failing each allocation in turn took
 * 46s against 0.1s without, too long for the afalg CI job. What is tested,
 * the handling of allocation failures in wolfSSL_PKCS12_parse(), does not
 * depend on the crypto backend, and every other build runs it. */
#define TEST_PKCS12_PARSE_OOM

static int pkcs12_fail_alloc_at = -1;
static int pkcs12_alloc_seen = 0;
/* Allocators in place before the test, used for all real allocations so
 * memory can be freed after they are restored. */
static wolfSSL_Malloc_cb  pkcs12_prev_malloc = NULL;
static wolfSSL_Free_cb    pkcs12_prev_free = NULL;
static wolfSSL_Realloc_cb pkcs12_prev_realloc = NULL;

/* Fail only the allocation at index pkcs12_fail_alloc_at. */
#ifdef WOLFSSL_DEBUG_MEMORY
static void* pkcs12_oom_malloc_cb(size_t size, const char* func,
    unsigned int line)
{
    if (pkcs12_alloc_seen++ == pkcs12_fail_alloc_at) {
        return NULL;
    }
    return (pkcs12_prev_malloc != NULL) ?
        pkcs12_prev_malloc(size, func, line) : malloc(size);
}
#else
static void* pkcs12_oom_malloc_cb(size_t size)
{
    if (pkcs12_alloc_seen++ == pkcs12_fail_alloc_at) {
        return NULL;
    }
    return (pkcs12_prev_malloc != NULL) ? pkcs12_prev_malloc(size) :
        malloc(size);
}
#endif

#ifdef WOLFSSL_DEBUG_MEMORY
static void pkcs12_oom_free_cb(void* ptr, const char* func, unsigned int line)
{
    if (pkcs12_prev_free != NULL) {
        pkcs12_prev_free(ptr, func, line);
    }
    else {
        free(ptr);
    }
}
#else
static void pkcs12_oom_free_cb(void* ptr)
{
    if (pkcs12_prev_free != NULL) {
        pkcs12_prev_free(ptr);
    }
    else {
        free(ptr);
    }
}
#endif

#ifdef WOLFSSL_DEBUG_MEMORY
static void* pkcs12_oom_realloc_cb(void* ptr, size_t size, const char* func,
    unsigned int line)
{
    return (pkcs12_prev_realloc != NULL) ?
        pkcs12_prev_realloc(ptr, size, func, line) : realloc(ptr, size);
}
#else
static void* pkcs12_oom_realloc_cb(void* ptr, size_t size)
{
    return (pkcs12_prev_realloc != NULL) ? pkcs12_prev_realloc(ptr, size) :
        realloc(ptr, size);
}
#endif

/* Parse a new PKCS#12 object with custom allocators in place.
 *
 * The object is decoded before the allocators are set so that only
 * wolfSSL_PKCS12_parse() sees the failure.
 */
static int pkcs12_oom_parse(const byte* der, word32 derSz, int failAt,
    WOLFSSL_EVP_PKEY** pkey, WOLFSSL_X509** cert)
{
    EXPECT_DECLS;
    WC_PKCS12* pkcs12 = NULL;
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    ExpectNotNull(pkcs12 = wc_PKCS12_new());
    ExpectIntEQ(wc_d2i_PKCS12(der, derSz, pkcs12), 0);
    ExpectIntEQ(wolfSSL_GetAllocators(&pkcs12_prev_malloc, &pkcs12_prev_free,
                                    &pkcs12_prev_realloc), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(pkcs12_oom_malloc_cb, pkcs12_oom_free_cb,
        pkcs12_oom_realloc_cb), 0);

    if (EXPECT_SUCCESS()) {
        pkcs12_alloc_seen = 0;
        pkcs12_fail_alloc_at = failAt;
        ret = wolfSSL_PKCS12_parse(pkcs12, "wolfSSL test", pkey, cert, NULL);
        pkcs12_fail_alloc_at = -1;
    }

    (void)wolfSSL_SetAllocators(pkcs12_prev_malloc, pkcs12_prev_free,
                                pkcs12_prev_realloc);
    wc_PKCS12_free(pkcs12);

    return EXPECT_SUCCESS() ? ret : TEST_FAIL;
}
#endif /* TEST_PKCS12_PARSE_OOM */

/* A failure to parse the main certificate must be a failure of
 * wolfSSL_PKCS12_parse() and not a success with a partially populated X509.
 *
 * wc_PKCS12_parse() only selects a certificate that it has parsed, so malformed
 * data doesn't reach the second parse in wolfSSL_PKCS12_parse(). An allocation
 * failure does. Each allocation is failed in turn.
 */
int test_wolfSSL_PKCS12_parse_main_cert_oom(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS12_PARSE_OOM
    byte der[6000];
    int derSz = 0;
    int total = 0;
    int i;
    XFILE f = XBADFILE;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_X509* cert = NULL;

    ExpectTrue((f = XFOPEN("./certs/test-servercert.p12", "rb")) != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
    }

    /* Get the number of allocations. */
    ExpectIntEQ(pkcs12_oom_parse(der, (word32)derSz, -1, &pkey, &cert),
        WOLFSSL_SUCCESS);
    ExpectNotNull(cert);
    total = pkcs12_alloc_seen;
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;

    for (i = 0; (i < total) && EXPECT_SUCCESS(); i++) {
        int ret = pkcs12_oom_parse(der, (word32)derSz, i, &pkey, &cert);

        /* The public key is missing when the parse stopped early. Names aren't
         * checked as CopyDecodedToX509() doesn't report all failures to copy
         * them. No certificate is returned when the pair search can't parse
         * it. */
        if ((ret == WOLFSSL_SUCCESS) && (cert != NULL)) {
            WOLFSSL_EVP_PKEY* certKey = NULL;

            ExpectNotNull(certKey = wolfSSL_X509_get_pubkey(cert));
            wolfSSL_EVP_PKEY_free(certKey);
        }
        wolfSSL_EVP_PKEY_free(pkey);
        pkey = NULL;
        wolfSSL_X509_free(cert);
        cert = NULL;
    }
#endif /* TEST_PKCS12_PARSE_OOM */
    return EXPECT_RESULT();
}

int test_wolfSSL_PKCS12_alias_keyid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_PKCS12) && !defined(HAVE_FIPS) && \
    !defined(NO_ASN) && !defined(NO_PWDBASED) && defined(HAVE_ECC) && \
    defined(WOLFSSL_AES_256) && defined(HAVE_AES_CBC) && \
    defined(HAVE_PBKDF2) && !defined(NO_SHA256) && !defined(NO_HMAC) && \
    !defined(NO_BIO)
    /* certs/ecc-key.pem, certs/server-ecc.pem and certs/ca-ecc-cert.pem
     * exported by OpenSSL with friendlyName "wolfSSL e-acute euro", CA
     * friendlyName "wolfSSL CA" and password "wolfSSL test". */
    static const unsigned char p12Der[] = {
        0x30, 0x82, 0x08, 0x71, 0x02, 0x01, 0x03, 0x30, 0x82, 0x08, 0x27, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82,
        0x08, 0x18, 0x04, 0x82, 0x08, 0x14, 0x30, 0x82, 0x08, 0x10, 0x30, 0x82,
        0x06, 0xa2, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
        0x06, 0xa0, 0x82, 0x06, 0x93, 0x30, 0x82, 0x06, 0x8f, 0x02, 0x01, 0x00,
        0x30, 0x82, 0x06, 0x88, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x01, 0x30, 0x57, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x05, 0x0d, 0x30, 0x4a, 0x30, 0x29, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x1c, 0x04, 0x08, 0xe3,
        0x7a, 0xf6, 0xc3, 0x04, 0x02, 0x3a, 0x27, 0x02, 0x02, 0x08, 0x00, 0x30,
        0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05,
        0x00, 0x30, 0x1d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x01, 0x2a, 0x04, 0x10, 0xfd, 0x28, 0x04, 0xb1, 0xe9, 0xe7, 0x98, 0x9d,
        0x18, 0x42, 0x8f, 0x77, 0xfc, 0x4a, 0xf7, 0xf5, 0x80, 0x82, 0x06, 0x20,
        0x01, 0xf8, 0xc3, 0x28, 0x3e, 0x45, 0x4e, 0x7a, 0xf1, 0x22, 0xa4, 0x7f,
        0xfa, 0x54, 0x72, 0xaa, 0x3c, 0x47, 0x39, 0xd0, 0x01, 0xdc, 0x10, 0x2b,
        0x2c, 0x4c, 0x45, 0xff, 0x7b, 0xd2, 0x20, 0x1e, 0xb4, 0x3a, 0xb1, 0xc4,
        0x9c, 0xa4, 0x07, 0x14, 0x81, 0x4f, 0xdb, 0xd4, 0x58, 0x2b, 0x2d, 0x6c,
        0xfe, 0xec, 0x68, 0x79, 0xc3, 0x15, 0x38, 0x84, 0x26, 0x6f, 0xc9, 0xb9,
        0x7b, 0xbc, 0x91, 0x9e, 0xa9, 0xea, 0xb3, 0x86, 0x13, 0x35, 0xb7, 0x0c,
        0xee, 0xde, 0x4f, 0xb1, 0x9a, 0x41, 0x5b, 0xc9, 0x3c, 0xfe, 0xd0, 0x1a,
        0xf0, 0x13, 0x62, 0xbb, 0xd4, 0x9d, 0xda, 0xca, 0x91, 0xca, 0x7c, 0x16,
        0x46, 0x6b, 0xad, 0x29, 0x76, 0x29, 0x92, 0x70, 0xfd, 0x1f, 0x8d, 0xfb,
        0x55, 0xf6, 0x3d, 0xd6, 0xdd, 0x72, 0x19, 0xb6, 0x7b, 0x52, 0x42, 0x70,
        0xd8, 0x48, 0x6a, 0x70, 0x79, 0x5f, 0xf8, 0x95, 0xef, 0xb9, 0xe0, 0x01,
        0x5b, 0x69, 0xe8, 0xf4, 0xa8, 0x1f, 0xdc, 0x13, 0x95, 0x08, 0xf2, 0x9a,
        0x87, 0xa2, 0x56, 0x0c, 0x69, 0x18, 0x9e, 0xf7, 0x47, 0x17, 0xcf, 0x53,
        0x9d, 0x58, 0x7f, 0x01, 0xf2, 0x03, 0x8c, 0x0f, 0xe9, 0x71, 0x0e, 0x89,
        0x8f, 0x27, 0x62, 0x29, 0x37, 0xdc, 0xd0, 0x2d, 0x31, 0x53, 0x31, 0x0d,
        0x96, 0xd5, 0x82, 0xd4, 0xe9, 0xba, 0xec, 0xe8, 0x55, 0x38, 0xaa, 0xb6,
        0x82, 0x8a, 0xcf, 0x63, 0x6a, 0xb6, 0x15, 0x75, 0x76, 0x77, 0x7e, 0x5b,
        0xae, 0xf2, 0x1d, 0xf8, 0x45, 0x38, 0x67, 0x63, 0x9f, 0x18, 0xb1, 0x85,
        0x65, 0x74, 0x5c, 0xa0, 0x12, 0x6f, 0xed, 0x55, 0xd6, 0x35, 0xbe, 0x8e,
        0x62, 0x57, 0x9f, 0xae, 0x87, 0xee, 0x75, 0x24, 0x6b, 0x21, 0x3b, 0x18,
        0xd6, 0xcc, 0xbe, 0x01, 0x4b, 0x7c, 0x40, 0xfb, 0x35, 0xbc, 0x1e, 0x6d,
        0xfa, 0xc9, 0x2b, 0x35, 0xcd, 0x84, 0xb5, 0x9a, 0x26, 0x11, 0xb2, 0x13,
        0x69, 0x27, 0x4f, 0xf9, 0x08, 0x6d, 0x25, 0x10, 0xfb, 0x88, 0x0c, 0xef,
        0xfb, 0x9e, 0x18, 0x6e, 0x14, 0x2b, 0xe1, 0x4c, 0x14, 0x0f, 0xe8, 0x16,
        0xee, 0x91, 0x1c, 0x79, 0x3a, 0x36, 0x8b, 0x45, 0x3c, 0xdc, 0x53, 0xf5,
        0x60, 0x26, 0xe5, 0xf5, 0x75, 0x32, 0xdd, 0xb0, 0x40, 0x4c, 0x8d, 0xe6,
        0xf3, 0x04, 0x85, 0x89, 0xe6, 0xb0, 0x32, 0xa1, 0x54, 0xc8, 0xe0, 0x48,
        0xfb, 0x57, 0xce, 0xc5, 0xd5, 0xe8, 0xde, 0xc7, 0xfb, 0x1e, 0x21, 0x2d,
        0x87, 0x24, 0x7a, 0xeb, 0x8c, 0x7c, 0x57, 0xb2, 0xcb, 0x37, 0x0e, 0x2e,
        0x06, 0x9a, 0x31, 0x8f, 0x5a, 0x5b, 0x9e, 0xc8, 0x4a, 0xf2, 0x77, 0x58,
        0x42, 0xc5, 0x29, 0x89, 0x11, 0x59, 0x1b, 0xf2, 0xd0, 0xb8, 0x31, 0xee,
        0x01, 0x44, 0x7a, 0x90, 0x76, 0x0f, 0x6d, 0x85, 0xb0, 0xa7, 0x9a, 0x00,
        0x4b, 0xdd, 0x14, 0x22, 0x95, 0x7b, 0x05, 0x19, 0x11, 0xe1, 0xe0, 0xfe,
        0x43, 0x67, 0xb4, 0xd7, 0xc8, 0x87, 0x47, 0x19, 0xfc, 0xd1, 0xe9, 0xc8,
        0xcf, 0xa8, 0x66, 0x0d, 0xd2, 0xd8, 0x64, 0xdc, 0x43, 0xec, 0x74, 0x86,
        0x4f, 0xa6, 0xd7, 0x42, 0x58, 0x35, 0xee, 0x2e, 0xea, 0xb1, 0xad, 0xd1,
        0xc1, 0xa3, 0x4d, 0x99, 0x3f, 0x15, 0x0d, 0x46, 0x78, 0x6a, 0xf9, 0xae,
        0x59, 0x1f, 0x54, 0x8e, 0x90, 0xe6, 0xc9, 0xb7, 0x18, 0x3c, 0x22, 0xa1,
        0x75, 0xa2, 0x11, 0xc0, 0xbe, 0x8d, 0xa4, 0x38, 0x63, 0x6e, 0x62, 0x60,
        0x6b, 0x0b, 0x61, 0x95, 0xe9, 0x30, 0xe5, 0x08, 0x37, 0x21, 0xc7, 0x31,
        0x63, 0x35, 0xd9, 0x7b, 0x87, 0xb8, 0x7d, 0x2c, 0xed, 0x4f, 0x8e, 0xac,
        0xa5, 0xdb, 0xa9, 0x83, 0x5f, 0xc7, 0x8b, 0x7b, 0xf7, 0x08, 0x9e, 0x82,
        0x4b, 0x37, 0x6a, 0x52, 0x6d, 0xc3, 0xbf, 0x4b, 0x81, 0x2d, 0xf9, 0x46,
        0xc4, 0xe6, 0x71, 0x73, 0xb9, 0x3e, 0x7b, 0x7e, 0xc7, 0x13, 0x20, 0xd6,
        0x78, 0xf8, 0xb9, 0x56, 0xa4, 0x06, 0x68, 0x2c, 0x50, 0xf1, 0x07, 0x40,
        0x72, 0x4e, 0xb2, 0x4d, 0xa2, 0x08, 0x31, 0xe2, 0x36, 0xe5, 0xb3, 0x63,
        0x28, 0xd4, 0x99, 0x0d, 0x06, 0x1e, 0x13, 0xba, 0x3f, 0xab, 0xff, 0xab,
        0x69, 0x1b, 0xbc, 0x68, 0xbb, 0xe1, 0xfb, 0x76, 0xf8, 0x97, 0x8a, 0x85,
        0xbe, 0x31, 0x45, 0x4f, 0xb2, 0x6e, 0x18, 0x6e, 0x4a, 0x98, 0x42, 0x7b,
        0x0a, 0x85, 0xc1, 0xba, 0x87, 0xd5, 0xa3, 0xb8, 0xd2, 0x3f, 0xd4, 0x3b,
        0x50, 0x47, 0x54, 0xe8, 0xfd, 0x8b, 0xf6, 0x97, 0x77, 0x0d, 0x6c, 0xe6,
        0x45, 0x71, 0x00, 0x90, 0x03, 0xce, 0xe2, 0x5f, 0xda, 0x27, 0xfb, 0xae,
        0xf9, 0xe8, 0x69, 0x15, 0x10, 0x28, 0x9b, 0x03, 0x4e, 0xf7, 0x67, 0xec,
        0xcc, 0x9d, 0xd9, 0x4b, 0x8d, 0x6f, 0x5b, 0x37, 0xb9, 0x07, 0xae, 0xce,
        0x5a, 0x79, 0xa4, 0xa7, 0xf5, 0x1a, 0x45, 0x83, 0xa2, 0x41, 0xd5, 0x50,
        0xb2, 0xd3, 0xc6, 0x26, 0xd7, 0x92, 0xea, 0xd1, 0x72, 0xb9, 0xc5, 0xd5,
        0x12, 0x27, 0xda, 0x1f, 0x51, 0xc1, 0xe4, 0x09, 0x2a, 0xeb, 0x58, 0x6a,
        0xb2, 0x6d, 0x67, 0xfa, 0x1d, 0x5c, 0x6a, 0x3a, 0xa8, 0x59, 0xae, 0x54,
        0x68, 0xca, 0x60, 0xbe, 0xf8, 0x04, 0x3f, 0xbe, 0x49, 0xc9, 0x8d, 0x10,
        0x20, 0x76, 0xfa, 0x6c, 0x6d, 0x02, 0x9a, 0x5d, 0xd5, 0xef, 0xa2, 0xd2,
        0xfd, 0xfd, 0x23, 0x0c, 0xa9, 0x02, 0x16, 0xdd, 0x1c, 0x08, 0x21, 0x77,
        0x8a, 0xbb, 0xe6, 0xa2, 0x6b, 0xbc, 0x3a, 0x42, 0x5e, 0xf9, 0xf6, 0xc0,
        0x18, 0x5b, 0x74, 0xd3, 0x83, 0x69, 0x04, 0xd5, 0x5f, 0xed, 0x3a, 0xab,
        0x7a, 0xb4, 0xbb, 0x9f, 0x1f, 0xde, 0x78, 0x83, 0xd8, 0x5a, 0xb2, 0xa1,
        0x3f, 0xb2, 0xa2, 0xa3, 0xe2, 0x1c, 0xbf, 0xc0, 0x99, 0x61, 0x98, 0xb7,
        0x0f, 0xd9, 0x04, 0xdc, 0x0b, 0xf9, 0x45, 0xde, 0x51, 0xbb, 0x08, 0xcb,
        0xee, 0x9c, 0xad, 0x07, 0xf3, 0x30, 0xb2, 0x8b, 0xff, 0x65, 0x75, 0xe5,
        0x5b, 0xf6, 0x3b, 0x43, 0xeb, 0x20, 0xb1, 0x2d, 0xe4, 0xe8, 0xf9, 0xd0,
        0x70, 0x7d, 0x84, 0x22, 0xa3, 0x8c, 0x95, 0x5e, 0x6e, 0x30, 0x69, 0x3e,
        0xa0, 0x73, 0xca, 0xe9, 0x7f, 0x7f, 0x6a, 0x55, 0xdd, 0x26, 0xb4, 0xb7,
        0xa7, 0x4c, 0x73, 0x9a, 0x45, 0x3b, 0xab, 0x19, 0xee, 0x1e, 0x59, 0x31,
        0x20, 0x50, 0x27, 0x5f, 0xed, 0x02, 0x9b, 0xd9, 0x82, 0x8f, 0x28, 0x9a,
        0x19, 0x95, 0x4b, 0x28, 0x0a, 0xa6, 0x0e, 0x2c, 0xa8, 0x84, 0x82, 0x26,
        0xbb, 0xc2, 0x89, 0xce, 0xf8, 0x5b, 0xac, 0x82, 0xf7, 0xa0, 0x30, 0x5c,
        0xd4, 0xde, 0x28, 0x74, 0xa9, 0xd9, 0xb3, 0xc6, 0x06, 0xe7, 0xdf, 0x8b,
        0x75, 0x87, 0x6b, 0xc3, 0xbb, 0xad, 0x37, 0x02, 0x60, 0xd4, 0x12, 0x13,
        0x0f, 0x77, 0xc1, 0xb1, 0x09, 0xc2, 0x22, 0x68, 0x45, 0x71, 0xcb, 0x70,
        0xcc, 0xe9, 0x1d, 0x31, 0x87, 0x03, 0x7a, 0xa2, 0x14, 0x33, 0x17, 0x7c,
        0x6c, 0x9b, 0xd6, 0x85, 0x82, 0x2d, 0x53, 0x0d, 0xee, 0x17, 0x33, 0x63,
        0xee, 0x71, 0x45, 0x7c, 0xed, 0x62, 0xba, 0x9d, 0xc6, 0xd8, 0xf9, 0x04,
        0x50, 0x1f, 0x12, 0xcd, 0xe9, 0xea, 0x76, 0x4d, 0xd6, 0x9e, 0x93, 0x1e,
        0xab, 0x15, 0x3f, 0xe5, 0x2a, 0x2c, 0xff, 0x0f, 0xb3, 0xcb, 0xdb, 0x0f,
        0xe0, 0x48, 0xba, 0x51, 0x8d, 0x80, 0x80, 0x54, 0x8d, 0x52, 0xd3, 0xc4,
        0xd5, 0x1a, 0xc8, 0x1b, 0x74, 0xc2, 0x4f, 0xb5, 0xf8, 0xaa, 0xc2, 0xd0,
        0x30, 0x49, 0x0d, 0x10, 0xb6, 0xc3, 0x41, 0x45, 0xcd, 0x52, 0x33, 0x9e,
        0x46, 0xc5, 0x64, 0x22, 0x22, 0x1f, 0x6e, 0xd2, 0x9f, 0x20, 0xf5, 0x4b,
        0xa5, 0x99, 0x89, 0x42, 0x60, 0xb3, 0xbf, 0x29, 0xe6, 0x2a, 0x3f, 0x1c,
        0xc1, 0x38, 0x76, 0x66, 0xe3, 0x52, 0x09, 0x90, 0x08, 0xd0, 0x7a, 0x73,
        0x7e, 0x57, 0x3a, 0xc3, 0x9a, 0x83, 0xa5, 0xe0, 0x4d, 0xb6, 0x5d, 0xb1,
        0x48, 0x34, 0xf7, 0x27, 0x9a, 0xf7, 0x4c, 0x17, 0xd1, 0xda, 0xed, 0x38,
        0x91, 0xf2, 0x53, 0xab, 0x1e, 0xef, 0x42, 0x3b, 0xb8, 0x7a, 0x10, 0x10,
        0x8a, 0xa6, 0x87, 0xd0, 0x26, 0x50, 0x7d, 0x25, 0xf4, 0x7b, 0x33, 0xdc,
        0x03, 0xd4, 0x16, 0x15, 0xfe, 0xb1, 0x26, 0xc9, 0x6e, 0x4f, 0x62, 0xa3,
        0x98, 0xde, 0xcd, 0xfd, 0xa8, 0xb2, 0x36, 0xa2, 0xcb, 0xed, 0x90, 0x59,
        0x58, 0x6b, 0xf6, 0xc3, 0x68, 0x17, 0x2b, 0x98, 0xb9, 0x30, 0xd1, 0x7e,
        0x66, 0x47, 0x95, 0x39, 0x6e, 0xd7, 0xa3, 0x29, 0x5e, 0x8a, 0x1a, 0x65,
        0xe9, 0x88, 0x8a, 0x20, 0x3b, 0x27, 0x80, 0x09, 0x40, 0x3b, 0x66, 0xa9,
        0x40, 0x03, 0xa3, 0x65, 0x67, 0x97, 0x22, 0xa0, 0x31, 0x4f, 0x2c, 0x44,
        0x07, 0x8a, 0x97, 0xf0, 0x8a, 0xd9, 0x63, 0xc2, 0xd5, 0x82, 0xca, 0xc3,
        0x84, 0xff, 0xec, 0xa7, 0x43, 0x9c, 0x51, 0x34, 0xf5, 0xca, 0x8c, 0xeb,
        0xb6, 0x47, 0xdf, 0x6d, 0x2f, 0xdf, 0x9e, 0xe8, 0xf7, 0x1b, 0x6f, 0x28,
        0xff, 0x11, 0x18, 0xb9, 0xb2, 0x96, 0x07, 0xab, 0x6a, 0x4b, 0x14, 0x99,
        0x47, 0xe5, 0x77, 0xd0, 0x76, 0xf9, 0x8e, 0x29, 0x24, 0x0d, 0xa3, 0x3a,
        0x02, 0xaf, 0xa9, 0x89, 0x0e, 0xed, 0xb8, 0xcb, 0xf4, 0xc5, 0xcd, 0x24,
        0x80, 0x32, 0x40, 0x6a, 0x72, 0x4b, 0x7f, 0xf4, 0xef, 0xbd, 0xc7, 0x22,
        0xc6, 0x4f, 0x34, 0xa1, 0x75, 0x95, 0xfd, 0x52, 0x71, 0xa5, 0x67, 0xee,
        0x85, 0x66, 0x6e, 0xb8, 0x25, 0x43, 0x6e, 0x09, 0xc3, 0x45, 0xa0, 0x3f,
        0x8d, 0x55, 0x0e, 0xdc, 0x75, 0xf9, 0x3a, 0xf9, 0x73, 0x6e, 0x76, 0xb1,
        0x66, 0x7c, 0xb6, 0x4a, 0x06, 0xb8, 0x6b, 0xe6, 0xd9, 0x2c, 0xd8, 0xd3,
        0x5e, 0x8b, 0xd7, 0x32, 0x37, 0x05, 0x89, 0xe4, 0x3a, 0xf3, 0x22, 0xa2,
        0x66, 0x15, 0xf7, 0x1b, 0xd3, 0x7d, 0x85, 0x27, 0x44, 0x2f, 0xbf, 0x0c,
        0xa8, 0x8a, 0x1b, 0x6a, 0xca, 0x59, 0xcd, 0x81, 0x02, 0x6c, 0x56, 0xda,
        0x28, 0xd8, 0xb4, 0xa3, 0xb3, 0x73, 0x41, 0x72, 0xa4, 0xa0, 0x0f, 0x88,
        0x5a, 0x31, 0x1b, 0xe9, 0x09, 0x04, 0x2e, 0x51, 0x38, 0x79, 0xdc, 0x2c,
        0x96, 0x71, 0xdf, 0x6f, 0xb1, 0x2d, 0xf8, 0x03, 0x24, 0xe1, 0x87, 0xd8,
        0xcd, 0xcc, 0x9a, 0x32, 0x10, 0x5b, 0xce, 0x98, 0x9d, 0x84, 0x1d, 0x9f,
        0xfd, 0xb6, 0xde, 0xed, 0x53, 0xe6, 0x95, 0xa5, 0xba, 0x4d, 0x1c, 0xbe,
        0x6a, 0x0b, 0x79, 0x04, 0xbb, 0x65, 0xc2, 0x1b, 0x27, 0xf8, 0xca, 0x8a,
        0xf2, 0x92, 0xda, 0xa0, 0x36, 0xc0, 0xcd, 0x47, 0x63, 0xa5, 0x9c, 0x1f,
        0xb0, 0x7d, 0x02, 0x7a, 0x4e, 0x3b, 0x12, 0x93, 0x82, 0xa2, 0xba, 0xde,
        0x0f, 0x05, 0xe2, 0x7e, 0x51, 0x0b, 0x93, 0xae, 0xa0, 0x38, 0xfa, 0x57,
        0x9f, 0xb7, 0xe5, 0x5b, 0xe7, 0x70, 0x35, 0x73, 0xfd, 0x69, 0xbb, 0x02,
        0x36, 0xdc, 0xe6, 0x88, 0xdf, 0xc4, 0x14, 0x53, 0xdb, 0xd5, 0x29, 0x75,
        0xee, 0x7a, 0x43, 0x02, 0xb8, 0x9e, 0xd2, 0xeb, 0x9c, 0x30, 0x17, 0x11,
        0x2c, 0x17, 0x85, 0x29, 0xf0, 0x14, 0x83, 0x40, 0x67, 0x3a, 0xaa, 0x81,
        0xab, 0x51, 0xd4, 0x93, 0xca, 0x71, 0xb6, 0x91, 0x71, 0xfa, 0xd2, 0x85,
        0x0b, 0x37, 0x03, 0x7d, 0x3a, 0xa8, 0xdc, 0xdd, 0x86, 0xf5, 0xaf, 0x68,
        0x83, 0x62, 0x99, 0xd3, 0x08, 0x66, 0x31, 0xc2, 0xb3, 0x9b, 0x5b, 0x16,
        0x79, 0x02, 0x73, 0x08, 0xc2, 0x5e, 0xb2, 0x51, 0x62, 0xde, 0xf2, 0x80,
        0x3f, 0xf9, 0x38, 0x89, 0xd8, 0x54, 0x8f, 0x12, 0x57, 0x6f, 0x63, 0x82,
        0xe8, 0x85, 0x50, 0x76, 0x47, 0xe8, 0xb4, 0x72, 0x30, 0x82, 0x01, 0x66,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0,
        0x82, 0x01, 0x57, 0x04, 0x82, 0x01, 0x53, 0x30, 0x82, 0x01, 0x4f, 0x30,
        0x82, 0x01, 0x4b, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x0c, 0x0a, 0x01, 0x02, 0xa0, 0x81, 0xef, 0x30, 0x81, 0xec, 0x30, 0x57,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, 0x30,
        0x4a, 0x30, 0x29, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x05, 0x0c, 0x30, 0x1c, 0x04, 0x08, 0x02, 0x22, 0x32, 0x6d, 0xb7, 0xe6,
        0x22, 0x27, 0x02, 0x02, 0x08, 0x00, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00, 0x30, 0x1d, 0x06, 0x09,
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a, 0x04, 0x10, 0x67,
        0x70, 0x30, 0x70, 0x64, 0x61, 0xc0, 0x8d, 0xe0, 0x4b, 0x29, 0x5c, 0x05,
        0x42, 0x51, 0x55, 0x04, 0x81, 0x90, 0xd9, 0xf6, 0x74, 0x29, 0xd6, 0xb5,
        0xf8, 0x75, 0x65, 0x08, 0x7b, 0x96, 0x19, 0x3d, 0xf3, 0xaf, 0xc9, 0xeb,
        0x5f, 0x5b, 0xdf, 0x7d, 0xc6, 0xe9, 0x8d, 0xdb, 0x0a, 0xe8, 0xda, 0x51,
        0x2c, 0x52, 0xca, 0x8e, 0x2b, 0xb3, 0x81, 0x92, 0x61, 0xaa, 0x11, 0x68,
        0x4d, 0x9b, 0xce, 0xff, 0xdc, 0x7f, 0x0f, 0x43, 0x2b, 0xd7, 0x11, 0x02,
        0xad, 0xd3, 0x2a, 0x4b, 0x56, 0x5e, 0x7e, 0xde, 0x70, 0xa2, 0x42, 0x5d,
        0xa5, 0x07, 0x3f, 0x6a, 0xb9, 0x6a, 0x8f, 0x22, 0xc2, 0x10, 0x16, 0xa5,
        0x97, 0x5b, 0x1c, 0x4d, 0xf3, 0x42, 0xfa, 0x14, 0xd1, 0x5f, 0xd1, 0x22,
        0xcd, 0xfe, 0x2c, 0x2c, 0xf6, 0xc2, 0x23, 0xeb, 0x98, 0x3c, 0xc5, 0xd3,
        0xec, 0xcc, 0x61, 0x32, 0xc0, 0x56, 0xb7, 0xe8, 0x01, 0x7a, 0xd5, 0xdc,
        0x8d, 0x6d, 0x3e, 0xe4, 0x48, 0x45, 0xd3, 0xf0, 0xbe, 0xe6, 0x48, 0x4f,
        0x4b, 0xba, 0x9e, 0xe3, 0xb9, 0x7d, 0xb1, 0xb1, 0x2e, 0x71, 0x91, 0x53,
        0xc9, 0x47, 0x73, 0x58, 0x39, 0xa7, 0x31, 0x4a, 0x30, 0x23, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14, 0x31, 0x16, 0x1e,
        0x14, 0x00, 0x77, 0x00, 0x6f, 0x00, 0x6c, 0x00, 0x66, 0x00, 0x53, 0x00,
        0x53, 0x00, 0x4c, 0x00, 0x20, 0x00, 0xe9, 0x20, 0xac, 0x30, 0x23, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15, 0x31, 0x16,
        0x04, 0x14, 0xfe, 0x60, 0x42, 0x8a, 0xbb, 0x29, 0xf4, 0xe4, 0x4d, 0x0f,
        0x8e, 0xba, 0x04, 0xb0, 0xca, 0xf3, 0x48, 0xe0, 0xb3, 0x07, 0x30, 0x41,
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20, 0x1b, 0x58, 0x6c, 0xa5, 0x9c,
        0xf4, 0xb8, 0xbd, 0x48, 0x80, 0xb2, 0xd0, 0x6b, 0x5b, 0xfc, 0x54, 0x16,
        0x61, 0x57, 0x10, 0xc0, 0x3d, 0xf3, 0x21, 0x03, 0x5b, 0x2a, 0x3a, 0xf9,
        0x7f, 0x00, 0xc6, 0x04, 0x08, 0xa5, 0x25, 0xff, 0x5c, 0x11, 0xaa, 0xb6,
        0xa6, 0x02, 0x02, 0x08, 0x00,
    };
    /* As p12Der with friendlyName "wolfSSL". */
    static const unsigned char p12AsciiDer[] = {
        0x30, 0x82, 0x08, 0x5b, 0x02, 0x01, 0x03, 0x30, 0x82, 0x08, 0x11, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82,
        0x08, 0x02, 0x04, 0x82, 0x07, 0xfe, 0x30, 0x82, 0x07, 0xfa, 0x30, 0x82,
        0x06, 0x92, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
        0x06, 0xa0, 0x82, 0x06, 0x83, 0x30, 0x82, 0x06, 0x7f, 0x02, 0x01, 0x00,
        0x30, 0x82, 0x06, 0x78, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x01, 0x30, 0x57, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x05, 0x0d, 0x30, 0x4a, 0x30, 0x29, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x1c, 0x04, 0x08, 0x1f,
        0xcf, 0xc4, 0xe9, 0xd6, 0xc7, 0x81, 0x1a, 0x02, 0x02, 0x08, 0x00, 0x30,
        0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05,
        0x00, 0x30, 0x1d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x01, 0x2a, 0x04, 0x10, 0xd3, 0xd7, 0x8e, 0xb1, 0x03, 0xed, 0xcc, 0x84,
        0xd7, 0x16, 0xb8, 0xd9, 0xfd, 0xcd, 0x91, 0xa2, 0x80, 0x82, 0x06, 0x10,
        0x4c, 0x8b, 0x28, 0xa6, 0xd3, 0x62, 0xd4, 0xd1, 0xb1, 0xcf, 0x8d, 0x63,
        0x98, 0x5f, 0x7e, 0xec, 0xce, 0x77, 0x8f, 0x77, 0x4e, 0xab, 0x14, 0x54,
        0x0b, 0x9a, 0x23, 0x2a, 0xb9, 0x77, 0x3b, 0xd5, 0x20, 0x29, 0x3e, 0xe8,
        0xa5, 0x8b, 0xc1, 0xe1, 0x3c, 0x8c, 0xd7, 0xd0, 0xd2, 0xf7, 0x19, 0x11,
        0xd7, 0x03, 0xfd, 0xba, 0x9a, 0x10, 0xa8, 0x6a, 0x16, 0x60, 0xd1, 0x27,
        0x46, 0xc2, 0x9a, 0xa1, 0xda, 0xc3, 0x32, 0xba, 0x8e, 0x70, 0x89, 0x0f,
        0x38, 0x28, 0x92, 0x8e, 0x18, 0x1a, 0x0e, 0xa1, 0x3c, 0x5e, 0x50, 0x6a,
        0x1b, 0x3a, 0x50, 0x74, 0x6a, 0xaf, 0xf6, 0x40, 0x83, 0xd2, 0xe9, 0xd0,
        0xc9, 0x0e, 0x35, 0xd1, 0x07, 0x9f, 0xe0, 0xd1, 0x91, 0x62, 0xce, 0x99,
        0x9e, 0xd4, 0x17, 0x6f, 0x8d, 0x10, 0x19, 0x15, 0x86, 0x01, 0x28, 0x13,
        0xe9, 0x13, 0x0c, 0x3f, 0xa9, 0x1a, 0x62, 0x15, 0x08, 0x93, 0x6a, 0x4f,
        0xc4, 0x64, 0x91, 0xd8, 0xb8, 0xe9, 0xe0, 0x53, 0xaf, 0x36, 0x70, 0xcb,
        0xc8, 0xe3, 0x1e, 0x17, 0xfb, 0xa4, 0x39, 0xba, 0xd4, 0x57, 0xa9, 0xea,
        0x64, 0x98, 0x4b, 0x99, 0xb9, 0x16, 0x29, 0x5b, 0xc4, 0xff, 0x7d, 0xc1,
        0x26, 0xd0, 0x49, 0xdc, 0xcc, 0x6d, 0xa5, 0xf9, 0xb6, 0xa3, 0x8a, 0x29,
        0x49, 0x98, 0x58, 0x4e, 0xe8, 0x20, 0x46, 0xd8, 0xc8, 0x7e, 0xe1, 0x89,
        0x3b, 0xa3, 0xb9, 0x91, 0xfc, 0x30, 0x2e, 0x8c, 0xc4, 0x3e, 0x1a, 0x9b,
        0xac, 0x5e, 0x8c, 0x48, 0x59, 0xc7, 0x0d, 0x63, 0x89, 0x81, 0x7f, 0xf0,
        0x9e, 0xc0, 0xb3, 0xb5, 0x6b, 0x6d, 0x35, 0xf6, 0xe7, 0x9b, 0xef, 0x16,
        0x71, 0xd6, 0x8c, 0x68, 0xdc, 0xf5, 0x52, 0xad, 0x8e, 0x14, 0x00, 0x80,
        0x73, 0x67, 0x1d, 0x5a, 0x3d, 0xd3, 0xfa, 0x1f, 0x5e, 0x02, 0x5d, 0x79,
        0x77, 0xfe, 0x74, 0x21, 0x24, 0x7f, 0x27, 0xe7, 0xaf, 0x18, 0xa3, 0x62,
        0xb3, 0x75, 0xf4, 0x8b, 0xa0, 0x9f, 0x55, 0x80, 0xe1, 0x2e, 0x59, 0xd7,
        0xb9, 0x14, 0x2b, 0x9d, 0xfd, 0xfe, 0xf5, 0x04, 0x9b, 0x09, 0xc9, 0x72,
        0xad, 0x53, 0xae, 0x47, 0x4a, 0x20, 0xeb, 0xcd, 0x71, 0xf4, 0x5e, 0xff,
        0x83, 0xab, 0x77, 0x42, 0xbb, 0x03, 0x0d, 0xb9, 0x8c, 0x37, 0x8e, 0xa1,
        0xa1, 0xd4, 0x77, 0xf5, 0xf1, 0x62, 0xa4, 0xae, 0x1a, 0x2c, 0xd9, 0x6d,
        0x89, 0x49, 0xf7, 0x5f, 0x76, 0xda, 0xb4, 0x44, 0xe6, 0x14, 0xe9, 0xfa,
        0x8e, 0xb8, 0x96, 0xe2, 0x8d, 0xb0, 0x2d, 0x4c, 0x63, 0xd8, 0xd6, 0x92,
        0x50, 0xf6, 0x1c, 0x4a, 0xba, 0x4d, 0x40, 0xdf, 0xc1, 0xef, 0xa0, 0xa3,
        0xa4, 0x7f, 0xb8, 0x9f, 0x01, 0x54, 0xf1, 0x45, 0xf9, 0xf1, 0xcc, 0x90,
        0xfa, 0xd2, 0x91, 0x14, 0x43, 0x1e, 0xd6, 0x73, 0x01, 0x76, 0xc1, 0x6f,
        0xd1, 0x50, 0x6f, 0xba, 0xd4, 0xd7, 0x6a, 0xff, 0xfb, 0x67, 0xe8, 0x57,
        0x45, 0x4c, 0xf2, 0x2c, 0x60, 0x43, 0xb4, 0x49, 0xec, 0x39, 0x63, 0xe1,
        0xcf, 0x98, 0x01, 0x78, 0x30, 0xf3, 0x4d, 0x9d, 0xd8, 0x90, 0x68, 0x4c,
        0x7c, 0x2e, 0xf5, 0x38, 0x19, 0x87, 0x6e, 0x9c, 0xbd, 0xb9, 0x51, 0x01,
        0x90, 0x7f, 0x26, 0x7d, 0x4f, 0x50, 0x40, 0x2c, 0xf2, 0xc3, 0x7c, 0x28,
        0x55, 0xd0, 0x79, 0x11, 0x5c, 0x0f, 0xdc, 0xe5, 0xba, 0x35, 0xd8, 0xb3,
        0xf8, 0xdf, 0x66, 0xa8, 0x49, 0xac, 0xeb, 0xf6, 0xa8, 0x5a, 0x93, 0xc6,
        0x03, 0xa1, 0x93, 0x20, 0xb4, 0xcb, 0xf3, 0xbb, 0x99, 0xd0, 0x4a, 0x7c,
        0x58, 0x86, 0x07, 0xe5, 0x63, 0xbc, 0x78, 0xb8, 0xeb, 0xb2, 0x3f, 0xb1,
        0xac, 0xcb, 0xfa, 0x09, 0x81, 0x9f, 0xc3, 0xcb, 0x6f, 0xae, 0x69, 0x8e,
        0xf2, 0x46, 0xa6, 0x2e, 0x54, 0xa7, 0xf1, 0xf8, 0x03, 0x29, 0x97, 0xf2,
        0x51, 0x16, 0x02, 0x91, 0xc5, 0xd5, 0xef, 0x45, 0x79, 0x2a, 0xb4, 0x62,
        0x30, 0xdc, 0x16, 0xea, 0xcd, 0xb8, 0xda, 0xe6, 0x69, 0x53, 0xf3, 0x56,
        0x7a, 0x7c, 0x7f, 0x1a, 0x3e, 0x04, 0x00, 0x46, 0x54, 0xe5, 0x9d, 0xc7,
        0x68, 0x80, 0xb3, 0x7b, 0x97, 0x40, 0xb1, 0x5c, 0x42, 0x90, 0x00, 0xa4,
        0x89, 0x59, 0x1e, 0x19, 0xb1, 0xfd, 0x71, 0xc7, 0x15, 0x36, 0x89, 0xbd,
        0x82, 0xc3, 0xcc, 0x2b, 0xdf, 0x0f, 0x96, 0x73, 0xde, 0x17, 0x01, 0x61,
        0xbc, 0x52, 0x9d, 0x0f, 0x23, 0xee, 0x2a, 0xc4, 0x22, 0x69, 0x6c, 0x80,
        0x2e, 0x54, 0x8c, 0x09, 0xdb, 0x24, 0xa9, 0x29, 0x26, 0x36, 0x2a, 0xf9,
        0xdc, 0x79, 0xcb, 0x51, 0x56, 0x60, 0xaf, 0xc2, 0x77, 0x3c, 0x4e, 0x77,
        0x5b, 0x7d, 0x7c, 0xe1, 0x01, 0xd8, 0x72, 0x2b, 0x9b, 0xe0, 0xa2, 0x5a,
        0x57, 0x6e, 0xf4, 0x00, 0x5c, 0x08, 0x58, 0x35, 0x91, 0x58, 0x4c, 0xbe,
        0x31, 0x78, 0x78, 0xe4, 0xf8, 0x47, 0x73, 0xc6, 0xbe, 0x9c, 0x62, 0x62,
        0xb2, 0x03, 0xc3, 0xa5, 0xbd, 0xf5, 0x97, 0x11, 0x61, 0xb0, 0xf1, 0x2b,
        0x76, 0x38, 0x17, 0x5a, 0x2a, 0xc8, 0xe7, 0x02, 0x7c, 0x34, 0xea, 0x93,
        0x01, 0x12, 0x70, 0xff, 0xc7, 0xa5, 0x7b, 0x66, 0x75, 0x55, 0x43, 0x72,
        0xd6, 0x68, 0x84, 0xfe, 0xba, 0x7e, 0xf0, 0x3f, 0x52, 0x74, 0x59, 0x17,
        0xdd, 0x9a, 0xd3, 0x50, 0xd2, 0x38, 0x7a, 0x22, 0xb8, 0xf8, 0x3b, 0x3f,
        0x3d, 0x01, 0xae, 0x6a, 0x16, 0x1d, 0xb6, 0xa9, 0x64, 0xeb, 0x52, 0x91,
        0x9c, 0x32, 0x54, 0x3e, 0xa1, 0xc6, 0x74, 0x6a, 0x77, 0x7e, 0x43, 0x84,
        0xed, 0x09, 0xcd, 0xa0, 0x51, 0x0d, 0x5c, 0x4c, 0xbc, 0x2b, 0x0a, 0x5a,
        0xa4, 0x6e, 0x96, 0xc6, 0xa0, 0xfd, 0x3b, 0x36, 0x71, 0x43, 0xda, 0x37,
        0xf2, 0xa2, 0x65, 0x5a, 0x74, 0x10, 0x6f, 0xda, 0xb4, 0x09, 0x64, 0x2d,
        0x0f, 0x26, 0x81, 0xc3, 0xb4, 0x67, 0x8d, 0x0d, 0xfe, 0xf2, 0x87, 0xcf,
        0x04, 0x53, 0xfd, 0x1a, 0xa7, 0x92, 0x85, 0x45, 0x60, 0x07, 0x55, 0x22,
        0x7c, 0x01, 0xe4, 0x77, 0xde, 0x43, 0x4b, 0xb5, 0x6e, 0xb5, 0x27, 0xff,
        0x06, 0x97, 0x5c, 0x66, 0x33, 0x54, 0x17, 0xe9, 0xee, 0xdc, 0x0a, 0x3d,
        0xf3, 0xe7, 0x31, 0x23, 0xb2, 0xa7, 0x29, 0x9b, 0x22, 0xc7, 0xb7, 0x6c,
        0xbd, 0x60, 0xbe, 0xc7, 0x6f, 0x4d, 0xa7, 0x80, 0x1c, 0x80, 0xfe, 0xbd,
        0xfe, 0xa1, 0xd5, 0x89, 0xcd, 0x3e, 0xe0, 0xd1, 0x18, 0x03, 0x2d, 0xb2,
        0x60, 0xdd, 0xd0, 0x0d, 0xc3, 0x9e, 0xb0, 0x3b, 0x06, 0x83, 0x8b, 0x24,
        0x05, 0xbc, 0x8f, 0x4f, 0x6d, 0x09, 0x10, 0x04, 0x6b, 0x11, 0x65, 0xfc,
        0x4b, 0x87, 0x91, 0x63, 0x29, 0x0d, 0xcb, 0xae, 0x34, 0x35, 0xf1, 0xee,
        0xaa, 0xc4, 0x5e, 0x81, 0xbd, 0xe7, 0xcc, 0x7c, 0xd9, 0x2e, 0x6c, 0x25,
        0x55, 0x0c, 0x92, 0x2a, 0xc3, 0x62, 0xaa, 0xc9, 0x91, 0x1c, 0x4c, 0xe4,
        0x56, 0xc3, 0xe8, 0x19, 0xe7, 0xb2, 0x0f, 0x78, 0xd4, 0x0b, 0x20, 0x55,
        0xd2, 0x40, 0xb3, 0x76, 0x3f, 0x4a, 0xc9, 0xde, 0x4b, 0xde, 0x36, 0x5b,
        0x81, 0x23, 0x3b, 0x80, 0x83, 0x44, 0x17, 0x03, 0x4c, 0x09, 0xee, 0x76,
        0xd0, 0x07, 0x21, 0x8b, 0xf7, 0x49, 0x16, 0xc7, 0x6e, 0x76, 0xbc, 0xa4,
        0x11, 0xb4, 0x9f, 0x15, 0x43, 0xae, 0xe6, 0xf2, 0xf4, 0x48, 0x7e, 0x0e,
        0x73, 0x8f, 0xfa, 0x2b, 0x5d, 0xa7, 0x02, 0x12, 0xf4, 0x29, 0x25, 0xec,
        0xe5, 0x43, 0x60, 0x4a, 0x8a, 0x89, 0x38, 0xe2, 0xd7, 0x7f, 0x3e, 0x5f,
        0x14, 0x2d, 0x70, 0xd8, 0x34, 0xfd, 0xc5, 0x89, 0x59, 0xd0, 0x27, 0xb0,
        0x0b, 0xa7, 0x23, 0x71, 0xa8, 0x8a, 0xd1, 0xcc, 0x51, 0xe4, 0x1d, 0xd3,
        0x93, 0x77, 0x42, 0x7d, 0x36, 0xdb, 0x53, 0xda, 0x83, 0x42, 0xfa, 0x26,
        0xb5, 0xa6, 0xd8, 0xcd, 0x64, 0xb9, 0x78, 0xdd, 0x14, 0x9d, 0x3d, 0xb4,
        0xd3, 0x88, 0x1f, 0x67, 0x7c, 0xd4, 0xe7, 0xdb, 0xc1, 0xe6, 0x25, 0x24,
        0x93, 0xea, 0xb1, 0x26, 0x0d, 0x33, 0xf2, 0xa0, 0x6e, 0x23, 0x4b, 0xf8,
        0x9a, 0x2d, 0x22, 0x47, 0x09, 0x16, 0xb0, 0x46, 0xb2, 0xdb, 0xe0, 0x43,
        0x49, 0x0f, 0xc6, 0xb4, 0x9c, 0x11, 0x25, 0x9d, 0x53, 0x5e, 0x9a, 0xb0,
        0xd8, 0x5e, 0x94, 0x10, 0x36, 0x3a, 0xb1, 0x10, 0x59, 0x91, 0x6d, 0x70,
        0xd2, 0xa4, 0x9d, 0x36, 0x29, 0x37, 0xf7, 0xc2, 0x1a, 0x66, 0xb5, 0x6f,
        0x96, 0x57, 0x81, 0x50, 0x27, 0x7a, 0x36, 0x4a, 0x61, 0xa1, 0x33, 0x7a,
        0x03, 0x23, 0x0a, 0xb0, 0x1a, 0x1f, 0xd0, 0xaa, 0x1d, 0xc3, 0x82, 0xa3,
        0xe0, 0x08, 0x37, 0x0a, 0xb4, 0x57, 0xc5, 0xc4, 0xd5, 0xce, 0xe3, 0xd6,
        0xd1, 0x90, 0x8b, 0xfb, 0xdc, 0xf0, 0xfe, 0xeb, 0x67, 0x2f, 0x17, 0x89,
        0xe2, 0x25, 0x92, 0x43, 0xd1, 0x22, 0x8a, 0x2d, 0x04, 0xde, 0x3c, 0x04,
        0x48, 0xa1, 0xd3, 0xa6, 0x6f, 0x67, 0x49, 0xb7, 0x20, 0x14, 0xe0, 0xb9,
        0x27, 0xcb, 0xbb, 0xb2, 0xb9, 0xfb, 0xb7, 0x46, 0x6c, 0x41, 0xce, 0x5b,
        0xbf, 0xa2, 0x51, 0x9a, 0x65, 0x1f, 0x0a, 0x6f, 0x08, 0x60, 0x19, 0xdd,
        0x6f, 0x2a, 0xeb, 0xec, 0x5a, 0x23, 0x40, 0x60, 0xce, 0x8b, 0x5c, 0x8c,
        0x7d, 0xd2, 0xca, 0x58, 0x90, 0x5c, 0x6e, 0x80, 0x44, 0x06, 0x55, 0x66,
        0xf6, 0x64, 0x8d, 0x38, 0xff, 0x1a, 0x97, 0xe6, 0x96, 0xd6, 0x57, 0xc2,
        0xbb, 0xeb, 0x91, 0x5c, 0xf0, 0xd1, 0x33, 0x90, 0x08, 0x65, 0x69, 0xdf,
        0xb6, 0x73, 0x09, 0x68, 0x11, 0x11, 0xb4, 0x83, 0xbb, 0xdf, 0x1d, 0x36,
        0x94, 0x30, 0x87, 0xa0, 0x31, 0xca, 0xc0, 0x0f, 0x57, 0x83, 0xaa, 0xd4,
        0x88, 0xf6, 0xcc, 0x91, 0xd1, 0x7f, 0xcc, 0xd7, 0xf4, 0x30, 0x93, 0x16,
        0x70, 0x16, 0x28, 0xb5, 0xe1, 0x23, 0xdb, 0xb7, 0xed, 0x61, 0xc3, 0x2f,
        0xdf, 0xeb, 0x9b, 0x2a, 0x53, 0x81, 0x1b, 0xac, 0xc3, 0x51, 0x6a, 0x69,
        0x18, 0xf4, 0x8f, 0x2c, 0x5e, 0xc7, 0x7a, 0x63, 0xd0, 0x86, 0xe9, 0x8f,
        0x33, 0xbd, 0x1c, 0x33, 0xc2, 0x19, 0x2e, 0x14, 0xd2, 0xb8, 0xbb, 0xf8,
        0xd0, 0xbe, 0xe6, 0x75, 0x0d, 0xea, 0x30, 0x1e, 0xc1, 0x69, 0x6d, 0x8e,
        0x48, 0xf6, 0x10, 0xbc, 0xba, 0x35, 0x6a, 0x2c, 0x4c, 0x87, 0x3d, 0xdb,
        0x5e, 0x2e, 0x11, 0xcd, 0x62, 0x93, 0xe2, 0x0e, 0x20, 0xe8, 0x3c, 0x3e,
        0x9c, 0xea, 0x46, 0xd7, 0x4d, 0xc6, 0x9f, 0xf0, 0x1e, 0xaf, 0xd3, 0xa4,
        0x5f, 0x8f, 0x4b, 0x8d, 0x2a, 0xfa, 0x35, 0xc9, 0xe5, 0x2f, 0x74, 0x91,
        0x78, 0x0a, 0xf6, 0x42, 0x33, 0x49, 0xb2, 0xbf, 0x74, 0xa3, 0x50, 0x63,
        0x9c, 0x19, 0xcd, 0x59, 0xbe, 0x5a, 0x6f, 0xdd, 0xea, 0x1e, 0xcc, 0x69,
        0xaf, 0xfe, 0x02, 0x47, 0xd8, 0xd4, 0xb1, 0x16, 0xab, 0x2b, 0x5b, 0x0e,
        0x72, 0x81, 0x92, 0x96, 0x37, 0x20, 0x4a, 0x43, 0x5b, 0xcb, 0x32, 0x16,
        0x06, 0x99, 0xea, 0x6d, 0x26, 0x85, 0x88, 0x25, 0xa7, 0x0d, 0x67, 0xcd,
        0x57, 0x47, 0x2c, 0x1a, 0x19, 0x22, 0xc9, 0x07, 0xfa, 0x15, 0x8a, 0x11,
        0x89, 0x46, 0xdd, 0xc0, 0x42, 0x88, 0x44, 0xcd, 0xba, 0xd0, 0x73, 0x23,
        0x16, 0x4b, 0x8f, 0xdb, 0xd8, 0xbf, 0x35, 0xe3, 0x00, 0xc3, 0xdc, 0xda,
        0x98, 0x66, 0xe9, 0xb9, 0x08, 0xb4, 0xaa, 0xa2, 0x34, 0xaa, 0x5c, 0xba,
        0xc7, 0x57, 0x44, 0x3f, 0xd4, 0x81, 0xc1, 0x49, 0x84, 0xea, 0xa9, 0x06,
        0x65, 0x88, 0x25, 0xa8, 0xfb, 0x3c, 0xc5, 0x29, 0x31, 0x33, 0x24, 0x45,
        0x6e, 0x65, 0x4c, 0x87, 0x30, 0x82, 0x01, 0x60, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x01, 0x51, 0x04,
        0x82, 0x01, 0x4d, 0x30, 0x82, 0x01, 0x49, 0x30, 0x82, 0x01, 0x45, 0x06,
        0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
        0xa0, 0x81, 0xef, 0x30, 0x81, 0xec, 0x30, 0x57, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, 0x30, 0x4a, 0x30, 0x29, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x1c,
        0x04, 0x08, 0xa1, 0x54, 0x7b, 0xb4, 0x4f, 0x30, 0x2f, 0x11, 0x02, 0x02,
        0x08, 0x00, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x02, 0x09, 0x05, 0x00, 0x30, 0x1d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x01, 0x2a, 0x04, 0x10, 0x14, 0x04, 0xc0, 0x75, 0xef,
        0x62, 0x9a, 0x86, 0x86, 0xb8, 0x73, 0x6f, 0x9f, 0x96, 0x89, 0x27, 0x04,
        0x81, 0x90, 0xdf, 0xbf, 0xab, 0xf2, 0x4c, 0x49, 0xcc, 0x98, 0x81, 0xa7,
        0xba, 0x2f, 0x18, 0x42, 0x01, 0x3b, 0xf2, 0xf6, 0x0b, 0xb4, 0xf0, 0x3d,
        0xda, 0x13, 0xe6, 0x92, 0x33, 0xa7, 0x63, 0x50, 0xcc, 0x66, 0xa5, 0xa6,
        0x7d, 0xe6, 0x70, 0x62, 0x4c, 0xf5, 0x09, 0x4f, 0x38, 0x0e, 0x0a, 0xab,
        0x34, 0x26, 0xbf, 0xf1, 0xb3, 0x6f, 0x87, 0x9c, 0x0b, 0x1b, 0xcc, 0x70,
        0x1b, 0xc0, 0x3e, 0x47, 0x38, 0x4e, 0x79, 0x34, 0x3f, 0x76, 0xa4, 0x88,
        0x80, 0x95, 0x2d, 0xd1, 0x3b, 0xfe, 0xca, 0x58, 0x15, 0x35, 0x23, 0x6d,
        0x6e, 0xf8, 0x54, 0x4a, 0x4d, 0x25, 0xbc, 0x62, 0x78, 0x31, 0x82, 0x12,
        0x06, 0x1a, 0x33, 0xd9, 0xf1, 0x48, 0x66, 0xa3, 0xb9, 0x2c, 0x36, 0x0e,
        0x42, 0x0c, 0x07, 0x35, 0x8b, 0xd6, 0x90, 0x3b, 0x24, 0x34, 0x7e, 0x64,
        0x23, 0x8a, 0xb8, 0xbb, 0x91, 0xac, 0x75, 0xb6, 0x11, 0x58, 0x89, 0xb7,
        0x4a, 0x5b, 0x30, 0xb3, 0x24, 0x25, 0x7a, 0x16, 0x96, 0x3c, 0x97, 0x14,
        0x81, 0x9a, 0x31, 0x44, 0x30, 0x1d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x09, 0x14, 0x31, 0x10, 0x1e, 0x0e, 0x00, 0x77, 0x00,
        0x6f, 0x00, 0x6c, 0x00, 0x66, 0x00, 0x53, 0x00, 0x53, 0x00, 0x4c, 0x30,
        0x23, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15,
        0x31, 0x16, 0x04, 0x14, 0xfe, 0x60, 0x42, 0x8a, 0xbb, 0x29, 0xf4, 0xe4,
        0x4d, 0x0f, 0x8e, 0xba, 0x04, 0xb0, 0xca, 0xf3, 0x48, 0xe0, 0xb3, 0x07,
        0x30, 0x41, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20, 0x45, 0xf3, 0x81,
        0xac, 0x56, 0xb3, 0xd8, 0xbb, 0x3d, 0x5e, 0x5b, 0xdc, 0xe6, 0xf5, 0x61,
        0x8a, 0xe0, 0x3b, 0xbc, 0xd7, 0xb1, 0x4b, 0xff, 0xe9, 0x39, 0xd0, 0xa6,
        0x0d, 0x9e, 0x23, 0xda, 0x10, 0x04, 0x08, 0xac, 0xec, 0x08, 0xf8, 0x75,
        0x35, 0xd4, 0xf7, 0x02, 0x02, 0x08, 0x00,
    };
    static const unsigned char keyid[] = {
        0xfe, 0x60, 0x42, 0x8a, 0xbb, 0x29, 0xf4, 0xe4, 0x4d, 0x0f,
        0x8e, 0xba, 0x04, 0xb0, 0xca, 0xf3, 0x48, 0xe0, 0xb3, 0x07
    };
    WOLFSSL_BIO* bio = NULL;
    WC_PKCS12* pkcs12 = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_X509* cert = NULL;
    WOLFSSL_X509* dup = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* caCerts = NULL;
    unsigned char* p = NULL;
    int len = 0;

    ExpectNull(X509_alias_get0(NULL, &len));
    ExpectNull(X509_keyid_get0(NULL, &len));

    ExpectNotNull(bio = BIO_new_mem_buf(p12AsciiDer,
        (int)sizeof(p12AsciiDer)));
    ExpectNotNull(pkcs12 = d2i_PKCS12_bio(bio, NULL));
    /* The key cert has its own attributes, not those of the CA bag. */
    ExpectIntEQ(PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert,
        &caCerts), 1);
    ExpectIntEQ(sk_X509_num(caCerts), 1);
    ExpectNotNull(p = X509_alias_get0(cert, &len));
    ExpectIntEQ(len, 7);
    ExpectBufEQ(p, "wolfSSL", 7);
    ExpectIntEQ(p[len], 0);
    ExpectNotNull(X509_alias_get0(cert, NULL));
    ExpectNotNull(p = X509_keyid_get0(cert, &len));
    ExpectIntEQ(len, (int)sizeof(keyid));
    ExpectBufEQ(p, keyid, sizeof(keyid));
    ExpectIntEQ(p[len], 0);

    /* As in OpenSSL, a copy does not have them. */
    ExpectNotNull(dup = X509_dup(cert));
    ExpectNull(X509_alias_get0(dup, &len));
    ExpectNull(X509_keyid_get0(dup, &len));

    X509_free(dup);
    sk_X509_pop_free(caCerts, X509_free);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    PKCS12_free(pkcs12);
    BIO_free(bio);

    /* A friendlyName that is not ASCII is left out. */
    caCerts = NULL;
    cert = NULL;
    pkey = NULL;
    pkcs12 = NULL;
    bio = NULL;
    ExpectNotNull(bio = BIO_new_mem_buf(p12Der, (int)sizeof(p12Der)));
    ExpectNotNull(pkcs12 = d2i_PKCS12_bio(bio, NULL));
    ExpectIntEQ(PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert,
        &caCerts), 1);
    ExpectNull(X509_alias_get0(cert, &len));
    ExpectNotNull(p = X509_keyid_get0(cert, &len));
    ExpectIntEQ(len, (int)sizeof(keyid));
    ExpectBufEQ(p, keyid, sizeof(keyid));
    sk_X509_pop_free(caCerts, X509_free);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    PKCS12_free(pkcs12);
    BIO_free(bio);
#if !defined(NO_DES3) && !defined(NO_RSA) && !defined(NO_SHA) && \
    !defined(NO_FILESYSTEM)
    {
        /* localKeyId only: the SHA-1 of the cert, as OpenSSL makes it. */
        unsigned char srvKeyid[WC_SHA_DIGEST_SIZE];
        unsigned int srvKeyidSz = 0;
        WOLF_STACK_OF(WOLFSSL_X509)* ca = NULL;

        cert = NULL;
        pkey = NULL;
        pkcs12 = NULL;
        bio = NULL;
        ExpectNotNull(bio = BIO_new_file("./certs/test-servercert.p12",
            "rb"));
        ExpectNotNull(pkcs12 = d2i_PKCS12_bio(bio, NULL));
        ExpectIntEQ(PKCS12_parse(pkcs12, "wolfSSL test", &pkey, &cert, &ca),
            1);
        ExpectNull(X509_alias_get0(cert, &len));
        ExpectIntEQ(X509_digest(cert, EVP_sha1(), srvKeyid, &srvKeyidSz), 1);
        ExpectNotNull(p = X509_keyid_get0(cert, &len));
        ExpectIntEQ(len, (int)srvKeyidSz);
        ExpectBufEQ(p, srvKeyid, srvKeyidSz);
        sk_X509_pop_free(ca, X509_free);
        X509_free(cert);
        EVP_PKEY_free(pkey);
        PKCS12_free(pkcs12);
        BIO_free(bio);
    }
#endif
#endif
    return EXPECT_RESULT();
}
