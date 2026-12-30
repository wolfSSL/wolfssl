/* test_ossl_x509_crypto.c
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

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/pem.h>
#endif
#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_x509_crypto.h>

int test_wolfSSL_X509_check_private_key(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA) && \
        defined(USE_CERT_BUFFERS_2048) && !defined(NO_CHECK_PRIVATE_KEY) && \
        !defined(NO_FILESYSTEM)
    X509*  x509 = NULL;
    EVP_PKEY* pkey = NULL;
    const byte* key;

    /* Check with correct key */
    ExpectNotNull((x509 = X509_load_certificate_file(cliCertFile,
        SSL_FILETYPE_PEM)));
    key = client_key_der_2048;
    ExpectNotNull(d2i_PrivateKey(EVP_PKEY_RSA, &pkey, &key,
        (long)sizeof_client_key_der_2048));
    ExpectIntEQ(X509_check_private_key(x509, pkey), 1);
    EVP_PKEY_free(pkey);
    pkey = NULL;

    /* Check with wrong key */
    key = server_key_der_2048;
    ExpectNotNull(d2i_PrivateKey(EVP_PKEY_RSA, &pkey, &key,
        (long)sizeof_server_key_der_2048));
    ExpectIntEQ(X509_check_private_key(x509, pkey), 0);

    /* test for incorrect parameter */
    ExpectIntEQ(X509_check_private_key(NULL, pkey), 0);
    ExpectIntEQ(X509_check_private_key(x509, NULL), 0);
    ExpectIntEQ(X509_check_private_key(NULL, NULL), 0);

    EVP_PKEY_free(pkey);
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

/* EVP_PKCS82PKEY() must populate pkey.ptr/pkey_sz for ML-DSA so
 * X509_check_private_key() (wc_CheckPrivateKey) can redecode the DER, and
 * d2i_PKCS8_PKEY() must keep the full PKCS#8 wrapper for ML-DSA level recovery
 * from the AlgorithmIdentifier. */
int test_wolfSSL_X509_check_private_key_mldsa(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO) && !defined(NO_CHECK_PRIVATE_KEY) && \
    defined(HAVE_DILITHIUM) && !defined(WOLFSSL_DILITHIUM_NO_SIGN) && \
    !defined(WOLFSSL_DILITHIUM_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_WPAS_SMALL)) && \
    (!defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_65) || \
     !defined(WOLFSSL_NO_ML_DSA_87))
    static const struct {
        const char* keyPath;
        const char* certPath;
        const char* mismatchCertPath;  /* NULL if no other level available */
    } cases[] = {
    #if !defined(WOLFSSL_NO_ML_DSA_44)
        { "./certs/mldsa/mldsa44-key.pem",
          "./certs/mldsa/mldsa44-cert.der",
        #if !defined(WOLFSSL_NO_ML_DSA_65)
          "./certs/mldsa/mldsa65-cert.der"
        #elif !defined(WOLFSSL_NO_ML_DSA_87)
          "./certs/mldsa/mldsa87-cert.der"
        #else
          NULL
        #endif
        },
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_65)
        { "./certs/mldsa/mldsa65-key.pem",
          "./certs/mldsa/mldsa65-cert.der",
        #if !defined(WOLFSSL_NO_ML_DSA_87)
          "./certs/mldsa/mldsa87-cert.der"
        #elif !defined(WOLFSSL_NO_ML_DSA_44)
          "./certs/mldsa/mldsa44-cert.der"
        #else
          NULL
        #endif
        },
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_87)
        { "./certs/mldsa/mldsa87-key.pem",
          "./certs/mldsa/mldsa87-cert.der",
        #if !defined(WOLFSSL_NO_ML_DSA_44)
          "./certs/mldsa/mldsa44-cert.der"
        #elif !defined(WOLFSSL_NO_ML_DSA_65)
          "./certs/mldsa/mldsa65-cert.der"
        #else
          NULL
        #endif
        },
    #endif
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PKCS8_PRIV_KEY_INFO* pt = NULL;
        EVP_PKEY* pkey = NULL;
        X509* x509 = NULL;
        X509* mismatchX509 = NULL;
        BIO* bio = NULL;
        byte* buf = NULL;
        size_t sz = 0;

        ExpectIntEQ(load_file(cases[i].keyPath, &buf, &sz), 0);

        ExpectNotNull(bio = BIO_new_mem_buf((void*)buf, (int)sz));
        ExpectNotNull(pt = d2i_PKCS8_PRIV_KEY_INFO_bio(bio, NULL));

        ExpectNotNull(pkey = EVP_PKCS82PKEY(pt));
        if (pkey != NULL) {
            ExpectIntEQ(EVP_PKEY_id(pkey), EVP_PKEY_DILITHIUM);
            /* pkey.ptr must hold the DER so that X509_check_private_key() to
             * wc_CheckPrivateKey() can re-decode it. */
            ExpectNotNull(pkey->pkey.ptr);
            ExpectIntGT(pkey->pkey_sz, 0);
        }

        ExpectNotNull(x509 = X509_load_certificate_file(
            cases[i].certPath, SSL_FILETYPE_ASN1));
    #ifdef WOLFSSL_MLDSA_CHECK_KEY
        ExpectIntEQ(X509_check_private_key(x509, pkey), 1);
    #else
        /* Without the key pair check the match cannot be confirmed, so
         * wc_CheckPrivateKey() reports NOT_COMPILED_IN and the pair is
         * rejected. */
        ExpectIntEQ(X509_check_private_key(x509, pkey), 0);
    #endif

        if (cases[i].mismatchCertPath != NULL) {
            ExpectNotNull(mismatchX509 = X509_load_certificate_file(
                cases[i].mismatchCertPath, SSL_FILETYPE_ASN1));
            ExpectIntEQ(X509_check_private_key(mismatchX509, pkey), 0);
        }

        /* Negative check, corrupt the outer SEQ tag so the key DER fails */
        if (EXPECT_SUCCESS() && (pkey != NULL) && (pkey->pkey.ptr != NULL)) {
            pkey->pkey.ptr[0] ^= 0xFF;
            ExpectIntEQ(X509_check_private_key(x509, pkey), 0);
        }

        X509_free(mismatchX509);
        X509_free(x509);
        EVP_PKEY_free(pkey);
        PKCS8_PRIV_KEY_INFO_free(pt);
        BIO_free(bio);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_verify(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    defined(OPENSSL_EXTRA)
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* serv = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    unsigned char buf[2048];
    const unsigned char* pt = NULL;
    int bufSz = 0;

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));

    ExpectIntNE(wolfSSL_X509_get_pubkey_buffer(NULL, buf, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_X509_get_pubkey_buffer(NULL, buf, &bufSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_pubkey_buffer(ca, NULL, &bufSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(bufSz, 294);

    bufSz--;
    ExpectIntNE(wolfSSL_X509_get_pubkey_buffer(ca, buf, &bufSz),
        WOLFSSL_SUCCESS);
    bufSz = 2048;
    ExpectIntEQ(wolfSSL_X509_get_pubkey_buffer(ca, buf, &bufSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_pubkey_type(NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_get_pubkey_type(ca), RSAk);


    ExpectNotNull(serv = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));

    /* success case */
    pt = buf;
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &pt, bufSz));

    ExpectIntEQ(i2d_PUBKEY(pkey, NULL), bufSz);

    ExpectIntEQ(wolfSSL_X509_verify(serv, pkey), WOLFSSL_SUCCESS);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    /* fail case */
    bufSz = 2048;
    ExpectIntEQ(wolfSSL_X509_get_pubkey_buffer(serv, buf, &bufSz),
        WOLFSSL_SUCCESS);
    pt = buf;
    ExpectNotNull(pkey = wolfSSL_d2i_PUBKEY(NULL, &pt, bufSz));
    ExpectIntEQ(wolfSSL_X509_verify(serv, pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectIntEQ(wolfSSL_X509_verify(NULL, pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_X509_verify(serv, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));

#ifndef NO_WOLFSSL_STUB
    ExpectNull(wolfSSL_X509_get0_pubkey_bitstr(NULL));
    ExpectNull(wolfSSL_X509_get0_pubkey_bitstr(serv));
#endif

    wolfSSL_EVP_PKEY_free(pkey);

    wolfSSL_FreeX509(ca);
    wolfSSL_FreeX509(serv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_verify_RsaPssKeyParams(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && defined(WC_RSA_PSS) && \
    !defined(NO_FILESYSTEM) && defined(OPENSSL_EXTRA) && !defined(NO_SHA256)
    WOLFSSL_X509* root = NULL;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;

    /* root-rsapss meets its own key's parameters; ca-rsapss is checked with
     * the root's key and not its own. */
    ExpectNotNull(root = wolfSSL_X509_load_certificate_file(
        "./certs/rsapss/root-rsapss.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(pkey = wolfSSL_X509_get_pubkey(root));
    ExpectIntEQ(wolfSSL_X509_verify(root, pkey), WOLFSSL_SUCCESS);
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/rsapss/ca-rsapss.pem", WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_verify(x509, pkey), WOLFSSL_SUCCESS);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

#if defined(RSA_MAX_SIZE) && (RSA_MAX_SIZE >= 3072)
    /* A key of another size is not the root's own and fails as usual. */
    wolfSSL_X509_free(x509);
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/rsapss/ca-3072-rsapss.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(pkey = wolfSSL_X509_get_pubkey(x509));
    ExpectIntEQ(wolfSSL_X509_verify(root, pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;
#endif

    /* A self-signature with a shorter salt than its own key allows fails. */
    wolfSSL_X509_free(x509);
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/rsapss/root-rsapss-self-salt20.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(pkey = wolfSSL_X509_get_pubkey(x509));
    ExpectIntEQ(wolfSSL_X509_verify(x509, pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    /* A PKCS#1 v1.5 self-signature under its own RSA-PSS key fails. */
    wolfSSL_X509_free(x509);
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/rsapss/root-rsapss-self-pkcs1.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(pkey = wolfSSL_X509_get_pubkey(x509));
    ExpectIntEQ(wolfSSL_X509_verify(x509, pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(root);
#endif
    return EXPECT_RESULT();
}

/* Verify must use the verifying key's own ML-DSA level, not the leaf's. */
int test_wolfSSL_X509_verify_mldsa_cross_level(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
    defined(HAVE_DILITHIUM) && !defined(WOLFSSL_DILITHIUM_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_NO_ML_DSA_65) && \
    !defined(WOLFSSL_NO_ML_DSA_87)
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* leaf = NULL;
    WOLFSSL_X509* wrongLevelCert = NULL;
    WOLFSSL_EVP_PKEY* caPubKey = NULL;
    WOLFSSL_EVP_PKEY* d2iPubKey = NULL;
    WOLFSSL_EVP_PKEY* wrongLevelPubKey = NULL;
    unsigned char buf[4096];
    const unsigned char* pt = NULL;
    int bufSz;

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(
        "./certs/mldsa/mldsa87-ca-cert.der", WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(
        "./certs/mldsa/mldsa65-leaf87ca-cert.der", WOLFSSL_FILETYPE_ASN1));

    ExpectNotNull(caPubKey = wolfSSL_X509_get_pubkey(ca));
    ExpectIntEQ(wolfSSL_X509_verify(leaf, caPubKey), WOLFSSL_SUCCESS);

    /* Same key via d2i_PUBKEY (raw SPKI, no cert). */
    bufSz = (int)sizeof(buf);
    ExpectIntEQ(wolfSSL_X509_get_pubkey_buffer(ca, buf, &bufSz),
        WOLFSSL_SUCCESS);
    pt = buf;
    ExpectNotNull(d2iPubKey = wolfSSL_d2i_PUBKEY(NULL, &pt, bufSz));
    ExpectIntEQ(wolfSSL_X509_verify(leaf, d2iPubKey), WOLFSSL_SUCCESS);

    /* Wrong-level key must fail. */
    ExpectNotNull(wrongLevelCert = wolfSSL_X509_load_certificate_file(
        "./certs/mldsa/mldsa44-cert.der", WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull(wrongLevelPubKey = wolfSSL_X509_get_pubkey(wrongLevelCert));
    ExpectIntEQ(wolfSSL_X509_verify(leaf, wrongLevelPubKey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    wolfSSL_EVP_PKEY_free(caPubKey);
    wolfSSL_EVP_PKEY_free(d2iPubKey);
    wolfSSL_EVP_PKEY_free(wrongLevelPubKey);
    wolfSSL_FreeX509(ca);
    wolfSSL_FreeX509(leaf);
    wolfSSL_FreeX509(wrongLevelCert);
#endif
    return EXPECT_RESULT();
}

/* EVP_PKCS82PKEY() decodes the DER itself (via d2iTryMlDsaKey()), which
 * already knows the OID from that decode and stashes it on the pkey, so
 * wolfSSL_X509_verify() has what it needs even though this pkey was never
 * loaded from a cert. */
int test_wolfSSL_X509_verify_mldsa_privkey_pkey(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_BIO) && \
    defined(HAVE_DILITHIUM) && !defined(WOLFSSL_DILITHIUM_NO_SIGN) && \
    !defined(WOLFSSL_DILITHIUM_NO_VERIFY) && \
    defined(WOLFSSL_MLDSA_PRIVATE_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_WPAS_SMALL)) && \
    !defined(WOLFSSL_NO_ML_DSA_44)
    PKCS8_PRIV_KEY_INFO* pt = NULL;
    EVP_PKEY* pkey = NULL;
    X509* x509 = NULL;
    BIO* bio = NULL;
    byte* buf = NULL;
    size_t sz = 0;

    ExpectIntEQ(load_file("./certs/mldsa/mldsa44-key.pem", &buf, &sz), 0);
    ExpectNotNull(bio = BIO_new_mem_buf((void*)buf, (int)sz));
    ExpectNotNull(pt = d2i_PKCS8_PRIV_KEY_INFO_bio(bio, NULL));
    ExpectNotNull(pkey = EVP_PKCS82PKEY(pt));
    if (pkey != NULL) {
        /* Not loaded from a cert, but d2iTryMlDsaKey() already decoded the
         * DER once to build this pkey, so it stashes the OID it already
         * knows instead of leaving it to be rediscovered later. */
        ExpectIntEQ(WOLFSSL_ATOMIC_LOAD(pkey->mldsaOID), ML_DSA_44k);
        ExpectNotNull(pkey->pkey.ptr);
        ExpectIntGT(pkey->pkey_sz, 0);
    }

    ExpectNotNull(x509 = X509_load_certificate_file(
        "./certs/mldsa/mldsa44-cert.der", SSL_FILETYPE_ASN1));

    /* Fails the actual signature check (this is a private key, not the
     * cert's public key), but must not hit the "missing key OID"
     * FATAL_ERROR path. */
    ExpectIntEQ(wolfSSL_X509_verify(x509, pkey),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    X509_free(x509);
    EVP_PKEY_free(pkey);
    PKCS8_PRIV_KEY_INFO_free(pt);
    BIO_free(bio);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
static int test_X509_CRL_verify_file(const char* crlFile, const char* caFile,
    int expected)
{
    EXPECT_DECLS;
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    XFILE fp = XBADFILE;

    ExpectTrue((fp = XFOPEN(crlFile, "rb")) != XBADFILE);
    ExpectNotNull(crl = PEM_read_X509_CRL(fp, NULL, NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(pkey = X509_get_pubkey(ca));
    ExpectIntEQ(X509_CRL_verify(crl, pkey), expected);

    EVP_PKEY_free(pkey);
    X509_free(ca);
    X509_CRL_free(crl);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_X509_CRL_verify(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    byte der[4096];
    int derSz = 0;
    XFILE fp = XBADFILE;

    ExpectIntEQ(test_X509_CRL_verify_file("./certs/crl/crl.pem", caCertFile,
        1), TEST_SUCCESS);
    ExpectIntEQ(test_X509_CRL_verify_file("./certs/crl/crl.pem", svrCertFile,
        0), TEST_SUCCESS);
#ifdef HAVE_ECC
    ExpectIntEQ(test_X509_CRL_verify_file("./certs/crl/caEccCrl.pem",
        caEccCertFile, 1), TEST_SUCCESS);
    /* Key type does not match the signature. */
    ExpectIntEQ(test_X509_CRL_verify_file("./certs/crl/caEccCrl.pem",
        caCertFile, -1), TEST_SUCCESS);
#endif

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(pkey = X509_get_pubkey(ca));
    ExpectIntEQ(X509_CRL_verify(NULL, pkey), -1);

    /* Changed signature. */
    ExpectTrue((fp = XFOPEN("./certs/crl/crl.der", "rb")) != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
    if (derSz > 0)
        der[derSz - 1] ^= 0x01;
    ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, der, derSz));
    ExpectIntEQ(X509_CRL_verify(crl, NULL), -1);
    ExpectIntEQ(X509_CRL_verify(crl, pkey), 0);
    X509_CRL_free(crl);
    crl = NULL;

    /* Nothing signed yet. */
    ExpectNotNull(crl = X509_CRL_new());
    ExpectIntEQ(X509_CRL_verify(crl, pkey), -1);
    X509_CRL_free(crl);

    EVP_PKEY_free(pkey);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_BIO) && \
    !defined(NO_CERTS)
static WOLFSSL_EVP_PKEY* test_x509_verify_privkey_load(const char* file)
{
    WOLFSSL_BIO* bio = wolfSSL_BIO_new_file(file, "rb");
    WOLFSSL_EVP_PKEY* pkey = NULL;

    if (bio != NULL) {
        pkey = wolfSSL_PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        wolfSSL_BIO_free(bio);
    }
    return pkey;
}

/* X509_verify() of certFile and, with crlFile, X509_CRL_verify() with the
 * private key in keyFile. */
static int test_x509_verify_privkey_file(const char* certFile,
    const char* crlFile, const char* keyFile, int expected)
{
    EXPECT_DECLS;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
#ifdef HAVE_CRL
    WOLFSSL_X509_CRL* crl = NULL;
    XFILE fp = XBADFILE;
#endif

    ExpectNotNull(pkey = test_x509_verify_privkey_load(keyFile));
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(certFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_verify(x509, pkey), expected);
#ifdef HAVE_CRL
    if (crlFile != NULL) {
        ExpectTrue((fp = XFOPEN(crlFile, "rb")) != XBADFILE);
        ExpectNotNull(crl = wolfSSL_PEM_read_X509_CRL(fp, NULL, NULL, NULL));
        if (fp != XBADFILE)
            XFCLOSE(fp);
        ExpectIntEQ(wolfSSL_X509_CRL_verify(crl, pkey), expected);
        wolfSSL_X509_CRL_free(crl);
    }
#else
    (void)crlFile;
#endif

    wolfSSL_X509_free(x509);
    wolfSSL_EVP_PKEY_free(pkey);
    return EXPECT_RESULT();
}
#endif

/* As OpenSSL, a private key verifies with its public part. */
int test_wolfSSL_X509_verify_privkey(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_BIO) && \
    !defined(NO_CERTS)
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_EXPORT) && \
    defined(HAVE_ED448_KEY_IMPORT)
    WOLFSSL_X509* root = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_EVP_PKEY* pub = NULL;
    unsigned char buf[256];
    const unsigned char* p = NULL;
    int bufSz = (int)sizeof(buf);
#endif

#ifndef NO_RSA
    ExpectIntEQ(test_x509_verify_privkey_file(caCertFile,
        "./certs/crl/crl.pem", "./certs/ca-key.pem", WOLFSSL_SUCCESS),
        TEST_SUCCESS);
    ExpectIntEQ(test_x509_verify_privkey_file(caCertFile,
        "./certs/crl/crl.pem", "./certs/server-key.pem", WOLFSSL_FAILURE),
        TEST_SUCCESS);
#endif
#ifdef HAVE_ECC
    ExpectIntEQ(test_x509_verify_privkey_file(caEccCertFile,
        "./certs/crl/caEccCrl.pem", "./certs/ca-ecc-key.pem",
        WOLFSSL_SUCCESS), TEST_SUCCESS);
    ExpectIntEQ(test_x509_verify_privkey_file(caEccCertFile,
        "./certs/crl/caEccCrl.pem", "./certs/ecc-key.pem", WOLFSSL_FAILURE),
        TEST_SUCCESS);
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_EXPORT) && \
    defined(HAVE_ED448_KEY_IMPORT)
    ExpectIntEQ(test_x509_verify_privkey_file("./certs/ed448/ca-ed448.pem",
        NULL, "./certs/ed448/root-ed448-priv.pem", WOLFSSL_SUCCESS),
        TEST_SUCCESS);
    ExpectIntEQ(test_x509_verify_privkey_file("./certs/ed448/ca-ed448.pem",
        NULL, "./certs/ed448/ca-ed448-priv.pem", WOLFSSL_FAILURE),
        TEST_SUCCESS);
    /* And with the public key */
    ExpectNotNull(root = wolfSSL_X509_load_certificate_file(
        "./certs/ed448/root-ed448.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(
        "./certs/ed448/ca-ed448.pem", WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_get_pubkey_buffer(root, buf, &bufSz),
        WOLFSSL_SUCCESS);
    p = buf;
    ExpectNotNull(pub = wolfSSL_d2i_PUBKEY(NULL, &p, bufSz));
    ExpectIntEQ(wolfSSL_X509_verify(ca, pub), WOLFSSL_SUCCESS);
    wolfSSL_EVP_PKEY_free(pub);
    wolfSSL_X509_free(ca);
    wolfSSL_X509_free(root);
#endif
#if !defined(NO_DSA) && !defined(NO_RSA) && \
    (defined(WOLFSSL_QT) || defined(OPENSSL_ALL))
    /* The public part of a DSA key cannot be encoded: not checked. A DSA PEM
     * private key is read with WOLFSSL_QT or OPENSSL_ALL. */
    ExpectIntEQ(test_x509_verify_privkey_file(caCertFile, NULL,
        "./certs/dsa2048.pem", WOLFSSL_FATAL_ERROR), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && defined(WOLFSSL_CERT_GEN)
/* First entry of revs not revoking serial. The order of the entries depends on
 * the build: CRL_STATIC_REVOKED_LIST sorts them. */
static WOLFSSL_X509_REVOKED* test_crl_other_revoked(
    WOLF_STACK_OF(WOLFSSL_X509_REVOKED)* revs, long serial)
{
    int i;

    for (i = 0; i < sk_X509_REVOKED_num(revs); i++) {
        WOLFSSL_X509_REVOKED* rev = sk_X509_REVOKED_value(revs, i);
        if (rev != NULL && ASN1_INTEGER_get(
                X509_REVOKED_get0_serialNumber(rev)) != serial) {
            return rev;
        }
    }
    return NULL;
}
#endif

int test_wolfSSL_X509_CRL_get_REVOKED_serial(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL)
    /* CRL that revokes serial 0x020105. These bytes also read as the DER
     * encoding of 5. */
    static const unsigned char crlDer[] = {
        0x30, 0x81, 0xba, 0x30, 0x63, 0x02, 0x01, 0x01, 0x30, 0x0a, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1a, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x43, 0x52, 0x4c,
        0x20, 0x73, 0x65, 0x72, 0x69, 0x61, 0x6c, 0x20, 0x74, 0x65, 0x73, 0x74,
        0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x35, 0x31, 0x32, 0x30,
        0x38, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x16, 0x30, 0x14,
        0x02, 0x03, 0x02, 0x01, 0x05, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30,
        0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x0a, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30,
        0x44, 0x02, 0x20, 0x7a, 0xfe, 0xd1, 0xa0, 0x33, 0x2a, 0xff, 0xad, 0x51,
        0x36, 0x78, 0x60, 0x63, 0x46, 0x52, 0x8e, 0x74, 0x2e, 0xf1, 0xe5, 0x72,
        0x5f, 0x0e, 0x81, 0xd9, 0x5c, 0xca, 0x2b, 0xbb, 0x32, 0xb6, 0x80, 0x02,
        0x20, 0x2e, 0xa2, 0x8b, 0x7a, 0x2c, 0x44, 0x3f, 0x2b, 0xee, 0xe4, 0x64,
        0x73, 0x04, 0xea, 0x83, 0x49, 0x62, 0x0c, 0x44, 0xa3, 0x63, 0xc2, 0xfd,
        0xbe, 0x01, 0x7c, 0x5f, 0x31, 0x72, 0x9a, 0xd7, 0x76,
    };
#ifdef WOLFSSL_CERT_GEN
    /* Content of a serial built by hand, and its DER */
    static unsigned char highSerial[] = { 0x8a, 0x01 };
    static const unsigned char highDer[] = { 0x02, 0x03, 0x00, 0x8a, 0x01 };
    WOLFSSL_ASN1_INTEGER high;
    WOLFSSL_X509_REVOKED highRev;
    unsigned char* highOut = NULL;
#endif
    WOLFSSL_X509_CRL* crl = NULL;
    WOLF_STACK_OF(WOLFSSL_X509_REVOKED)* revs = NULL;
    WOLFSSL_X509_REVOKED* rev = NULL;
    const WOLFSSL_ASN1_INTEGER* serial = NULL;
    WOLFSSL_ASN1_INTEGER* ai = NULL;
    WOLFSSL_BIGNUM* bn = NULL;
#ifdef WOLFSSL_CERT_GEN
    static const unsigned char p128[] = { 0x02, 0x02, 0x00, 0x80 };
    WOLFSSL_X509_REVOKED add;
    unsigned char* der = NULL;
#endif

    ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, crlDer,
        (int)sizeof(crlDer)));
    ExpectNotNull(revs = X509_CRL_get_REVOKED(crl));
    ExpectIntEQ(sk_X509_REVOKED_num(revs), 1);
    ExpectNotNull(rev = sk_X509_REVOKED_value(revs, 0));
    ExpectNotNull(serial = X509_REVOKED_get0_serialNumber(rev));
    ExpectIntEQ(ASN1_INTEGER_get(serial), 0x020105);
    ExpectNotNull(bn = ASN1_INTEGER_to_BN(serial, NULL));
    ExpectIntEQ(BN_get_word(bn), 0x020105);
    ExpectNotNull(ai = ASN1_INTEGER_new());
    ExpectIntEQ(ASN1_INTEGER_set(ai, 0x020105), 1);
    ExpectIntEQ(ASN1_INTEGER_cmp(serial, ai), 0);
    ExpectIntEQ(ASN1_INTEGER_set(ai, 5), 1);
    ExpectIntNE(ASN1_INTEGER_cmp(serial, ai), 0);
#ifdef WOLFSSL_CERT_GEN
    /* An entry added back keeps its serial. */
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, rev), WOLFSSL_SUCCESS);
    ExpectNotNull(revs = X509_CRL_get_REVOKED(crl));
    ExpectIntEQ(sk_X509_REVOKED_num(revs), 2);
    ExpectNotNull(rev = sk_X509_REVOKED_value(revs, 1));
    ExpectIntEQ(ASN1_INTEGER_get(X509_REVOKED_get0_serialNumber(rev)),
        0x020105);
    /* A serial with the top bit set is encoded with a zero octet. */
    XMEMSET(&add, 0, sizeof(add));
    ExpectIntEQ(ASN1_INTEGER_set(ai, 0x80), 1);
    add.serialNumber = ai;
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &add), WOLFSSL_SUCCESS);
    ExpectNotNull(revs = X509_CRL_get_REVOKED(crl));
    ExpectIntEQ(sk_X509_REVOKED_num(revs), 3);
    ExpectNotNull(rev = test_crl_other_revoked(revs, 0x020105));
    ExpectIntEQ(i2d_ASN1_INTEGER(X509_REVOKED_get0_serialNumber(rev), &der),
        (int)sizeof(p128));
    ExpectBufEQ(der, p128, sizeof(p128));
    XFREE(der, NULL, DYNAMIC_TYPE_ASN1);
#endif

    BN_free(bn);
    ASN1_INTEGER_free(ai);
    X509_CRL_free(crl);
#ifdef WOLFSSL_CERT_GEN
    /* An entry serial with the top bit set is encoded with a zero octet. */
    crl = NULL;
    XMEMSET(&high, 0, sizeof(high));
    high.data = highSerial;
    high.length = (int)sizeof(highSerial);
    XMEMSET(&highRev, 0, sizeof(highRev));
    highRev.serialNumber = &high;
    ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, crlDer,
        (int)sizeof(crlDer)));
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &highRev), WOLFSSL_SUCCESS);
    ExpectNotNull(revs = X509_CRL_get_REVOKED(crl));
    ExpectIntEQ(sk_X509_REVOKED_num(revs), 2);
    ExpectNotNull(rev = test_crl_other_revoked(revs, 0x020105));
    ExpectIntEQ(i2d_ASN1_INTEGER(X509_REVOKED_get0_serialNumber(rev),
        &highOut), (int)sizeof(highDer));
    ExpectBufEQ(highOut, highDer, sizeof(highDer));
    XFREE(highOut, NULL, DYNAMIC_TYPE_ASN1);
    X509_CRL_free(crl);
#endif
#endif
    return EXPECT_RESULT();
}

/* A cert whose serial has the top bit set is revoked by the entry that
 * X509_CRL_add_revoked makes from X509_get_serialNumber. */
int test_wolfSSL_X509_CRL_add_revoked_serial(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO) && !defined(NO_CERTS) && !defined(NO_RSA)
    /* 0x8a0102030405060708 */
    static const unsigned char serialDer[] = {
        0x02, 0x0a, 0x00, 0x8a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };
    const unsigned char* p = serialDer;
    unsigned char* der = NULL;
    int derSz = 0;
    WOLFSSL_ASN1_INTEGER* ai = NULL;
    WOLFSSL_EVP_PKEY* key = NULL;
    WOLFSSL_X509* tmp = NULL;
    WOLFSSL_X509* leaf = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509_REVOKED rev;
    XFILE fp = XBADFILE;

    /* Issue the server cert again with the serial. */
    ExpectNotNull(ai = d2i_ASN1_INTEGER(NULL, &p, (long)sizeof(serialDer)));
    ExpectNotNull(tmp = X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_set_serialNumber(tmp, ai), WOLFSSL_SUCCESS);
    ExpectNotNull(key = test_x509_verify_privkey_load("./certs/ca-key.pem"));
    ExpectIntGT(X509_sign(tmp, key, EVP_sha256()), 0);
    ExpectIntGT(derSz = i2d_X509(tmp, &der), 0);
    p = der;
    ExpectNotNull(leaf = d2i_X509(NULL, &p, derSz));
    ExpectIntEQ(ASN1_INTEGER_cmp(X509_get_serialNumber(leaf), ai), 0);

    ExpectTrue((fp = XFOPEN("./certs/crl/crl.pem", "rb")) != XBADFILE);
    ExpectNotNull(crl = PEM_read_X509_CRL(fp, NULL, NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    XMEMSET(&rev, 0, sizeof(rev));
    rev.serialNumber = X509_get_serialNumber(leaf);
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &rev), WOLFSSL_SUCCESS);

    ExpectNotNull(ca = X509_load_certificate_file(caCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_crl(store, crl), WOLFSSL_SUCCESS);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(ca);
    X509_CRL_free(crl);
    X509_free(leaf);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    X509_free(tmp);
    EVP_PKEY_free(key);
    ASN1_INTEGER_free(ai);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_sign(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_REQ) && !defined(NO_RSA)
    int ret = 0;
    char *cn = NULL;
    word32 cnSz = 0;
    X509_NAME *name = NULL;
    X509_NAME *emptyName = NULL;
    X509 *x509 = NULL;
    X509 *ca = NULL;
    DecodedCert dCert;
    EVP_PKEY *pub = NULL;
    EVP_PKEY *priv = NULL;
    EVP_MD_CTX *mctx = NULL;
#if defined(USE_CERT_BUFFERS_1024)
    const unsigned char* rsaPriv = client_key_der_1024;
    const unsigned char* rsaPub = client_keypub_der_1024;
    const unsigned char* certIssuer = client_cert_der_1024;
    long clientKeySz = (long)sizeof_client_key_der_1024;
    long clientPubKeySz = (long)sizeof_client_keypub_der_1024;
    long certIssuerSz = (long)sizeof_client_cert_der_1024;
#elif defined(USE_CERT_BUFFERS_2048)
    const unsigned char* rsaPriv = client_key_der_2048;
    const unsigned char* rsaPub = client_keypub_der_2048;
    const unsigned char* certIssuer = client_cert_der_2048;
    long clientKeySz = (long)sizeof_client_key_der_2048;
    long clientPubKeySz = (long)sizeof_client_keypub_der_2048;
    long certIssuerSz = (long)sizeof_client_cert_der_2048;
#endif
    byte sn[16];
    int snSz = sizeof(sn);
    int sigSz = 0;
#ifndef NO_WOLFSSL_STUB
    const WOLFSSL_ASN1_BIT_STRING* sig = NULL;
    const WOLFSSL_X509_ALGOR* alg = NULL;
#endif

    /* Set X509_NAME fields */
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                     (byte*)"support@wolfssl.com", 19, -1, 0), SSL_SUCCESS);

    /* Get private and public keys */
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &rsaPriv,
                                                                  clientKeySz));
    ExpectNotNull(pub = wolfSSL_d2i_PUBKEY(NULL, &rsaPub, clientPubKeySz));
    ExpectNotNull(x509 = X509_new());
    ExpectIntEQ(X509_sign(x509, priv, EVP_sha256()), 0);
    /* Set version 3 */
    ExpectIntNE(X509_set_version(x509, 2L), 0);
    /* Set subject name, add pubkey, and sign certificate */
    ExpectIntEQ(X509_set_subject_name(x509, name), SSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(X509_set_pubkey(x509, pub), SSL_SUCCESS);
#ifdef WOLFSSL_ALT_NAMES
    ExpectNull(wolfSSL_X509_get_next_altname(NULL));
    ExpectNull(wolfSSL_X509_get_next_altname(x509));

    /* Add some subject alt names */
    ExpectIntNE(wolfSSL_X509_add_altname(NULL,
                "ipsum", ASN_DNS_TYPE), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(x509,
                NULL, ASN_DNS_TYPE), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(x509,
                "sphygmomanometer",
                ASN_DNS_TYPE), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(x509,
                "supercalifragilisticexpialidocious",
                ASN_DNS_TYPE), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(x509,
                "Llanfairpwllgwyngyllgogerychwyrndrobwllllantysiliogogogoch",
                ASN_DNS_TYPE), SSL_SUCCESS);
#ifdef WOLFSSL_IP_ALT_NAME
    {
        unsigned char ip4_type[] = {127,128,0,255};
        unsigned char ip6_type[] = {0xdd, 0xcc, 0xba, 0xab,
                                    0xff, 0xee, 0x99, 0x88,
                                    0x77, 0x66, 0x55, 0x44,
                                    0x00, 0x33, 0x22, 0x11};
        ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (char*)ip4_type,
                sizeof(ip4_type), ASN_IP_TYPE), SSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (char*)ip6_type,
                sizeof(ip6_type), ASN_IP_TYPE), SSL_SUCCESS);
    }
#endif

    {
        int i;

        if (x509 != NULL) {
            x509->altNamesNext = x509->altNames;
        }
#ifdef WOLFSSL_IP_ALT_NAME
        /* No names in IP address. */
        ExpectNull(wolfSSL_X509_get_next_altname(x509));
        ExpectNull(wolfSSL_X509_get_next_altname(x509));
#endif
        for (i = 0; i < 3; i++) {
            ExpectNotNull(wolfSSL_X509_get_next_altname(x509));
        }
        ExpectNull(wolfSSL_X509_get_next_altname(x509));
#ifdef WOLFSSL_MULTICIRCULATE_ALTNAMELIST
        ExpectNotNull(wolfSSL_X509_get_next_altname(x509));
#endif
    }
#endif /* WOLFSSL_ALT_NAMES */

    {
        ASN1_UTCTIME* infinite_past = NULL;
        ExpectNotNull(infinite_past = ASN1_UTCTIME_set(NULL, 0));
        ExpectIntEQ(X509_set1_notBefore(x509, infinite_past), 1);
        ASN1_UTCTIME_free(infinite_past);
    }

    /* test valid sign case */
    ExpectIntGT(ret = X509_sign(x509, priv, EVP_sha256()), 0);
    /* test getting signature */
#ifndef NO_WOLFSSL_STUB
    wolfSSL_X509_get0_signature(&sig, &alg, x509);
#endif
    ExpectIntEQ(wolfSSL_X509_get_signature(x509, NULL, &sigSz),
        WOLFSSL_SUCCESS);
    ExpectIntGT(sigSz, 0);
    ExpectIntEQ(wolfSSL_X509_get_signature(NULL, NULL, NULL),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_X509_get_signature(x509, NULL, NULL),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_X509_get_signature(NULL, NULL, &sigSz),
        WOLFSSL_FATAL_ERROR);
    sigSz = 0;
    ExpectIntEQ(wolfSSL_X509_get_signature(x509, sn, &sigSz),
        WOLFSSL_FATAL_ERROR);

    /* test valid X509_sign_ctx case */
    ExpectNotNull(mctx = EVP_MD_CTX_new());
    ExpectIntEQ(EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, priv), 1);
    ExpectIntGT(X509_sign_ctx(x509, mctx), 0);

#if defined(OPENSSL_ALL) && defined(WOLFSSL_ALT_NAMES)
    ExpectIntEQ(X509_get_ext_count(x509), 1);
#endif
#if defined(WOLFSSL_ALT_NAMES) && defined(WOLFSSL_IP_ALT_NAME)
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509, "127.128.0.255", 0), 1);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509,
        "DDCC:BAAB:FFEE:9988:7766:5544:0033:2211", 0), 1);
#endif

    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, sn, &snSz),
                WOLFSSL_SUCCESS);
    DEBUG_WRITE_CERT_X509(x509, "signed.pem");

    /* Variation in size depends on ASN.1 encoding when MSB is set.
     * WOLFSSL_ASN_TEMPLATE code does not generate a serial number
     * with the MSB set. See GenerateInteger in asn.c */
#ifndef USE_CERT_BUFFERS_1024
#ifndef WOLFSSL_ALT_NAMES
    /* Valid case - size should be 777-782 with 16 byte serial number */
    ExpectTrue((777 + snSz <= ret) && (ret <= 777 + 5 + snSz));
#elif defined(WOLFSSL_IP_ALT_NAME)
    /* Valid case - size should be 951-956 with 16 byte serial number */
    ExpectTrue((935 + snSz <= ret) && (ret <= 935 + 5 + snSz));
#else
    /* Valid case - size should be 922-927 with 16 byte serial number */
    ExpectTrue((906 + snSz <= ret) && (ret <= 906 + 5 + snSz));
#endif
#else
#ifndef WOLFSSL_ALT_NAMES
    /* Valid case - size should be 533-538 with 16 byte serial number */
    ExpectTrue((517 + snSz <= ret) && (ret <= 517 + 5 + snSz));
#elif defined(OPENSSL_ALL) || defined(WOLFSSL_IP_ALT_NAME)
    /* Valid case - size should be 691-696 with 16 byte serial number */
    ExpectTrue((675 + snSz <= ret) && (ret <= 675 + 5 + snSz));
#else
    /* Valid case - size should be 662-667 with 16 byte serial number */
    ExpectTrue((646 + snSz <= ret) && (ret <= 646 + 5 + snSz));
#endif
#endif
    /* check that issuer name is as expected after signature */
    InitDecodedCert(&dCert, certIssuer, (word32)certIssuerSz, 0);
    ExpectIntEQ(ParseCert(&dCert, CERT_TYPE, NO_VERIFY, NULL), 0);

    ExpectNotNull(emptyName = X509_NAME_new());
    ExpectNotNull(ca = d2i_X509(NULL, &certIssuer, (int)certIssuerSz));
    ExpectIntEQ(wolfSSL_X509_get_isCA(NULL), 0);
    ExpectIntEQ(wolfSSL_X509_get_isCA(ca), 1);
    ExpectNotNull(name = X509_get_subject_name(ca));
    ExpectIntEQ(X509_NAME_get_sz(NULL), WOLFSSL_FATAL_ERROR);
    ExpectIntGT(cnSz = X509_NAME_get_sz(name), 0);
    ExpectNotNull(cn = (char*)XMALLOC(cnSz, HEAP_HINT, DYNAMIC_TYPE_OPENSSL));
    ExpectNull(X509_NAME_oneline(NULL, cn, (int)cnSz));
    ExpectTrue(cn == NULL || cn[0] == '\0');
    ExpectPtrEq(X509_NAME_oneline(name, cn, 0), cn);
    if (cn != NULL)
        cn[0] = 'x';
    ExpectPtrEq(X509_NAME_oneline(emptyName, cn, (int)cnSz), cn);
    ExpectTrue(cn == NULL || cn[0] == '\0');
    ExpectNull(X509_NAME_oneline(emptyName, NULL, 0));
    ExpectPtrEq(X509_NAME_oneline(name, cn, (int)cnSz), cn);
    ExpectIntEQ(0, XSTRNCMP(cn, dCert.subject, XSTRLEN(cn)));
    XFREE(cn, HEAP_HINT, DYNAMIC_TYPE_OPENSSL);
    cn = NULL;

#if defined(XSNPRINTF)
    ExpectNull(wolfSSL_X509_get_name_oneline(NULL, NULL, 0));
    ExpectNotNull(cn = wolfSSL_X509_get_name_oneline(name, NULL, 0));
    ExpectIntGT((int)(cnSz = (word32)XSTRLEN(cn) + 1), 0);
    ExpectPtrEq(wolfSSL_X509_get_name_oneline(name, cn, (int)cnSz), cn);
    ExpectNull(wolfSSL_X509_get_name_oneline(NULL, cn, (int)cnSz));
    ExpectNull(wolfSSL_X509_get_name_oneline(name, cn, cnSz - 1));
    ExpectPtrEq(wolfSSL_X509_get_name_oneline(name, cn, (int)cnSz), cn);
    ExpectPtrEq(wolfSSL_X509_get_name_oneline(emptyName, cn, (int)cnSz), cn);
    XFREE(cn, HEAP_HINT, DYNAMIC_TYPE_OPENSSL);
    cn = NULL;
#endif
    X509_NAME_free(emptyName);

#ifdef WOLFSSL_MULTI_ATTRIB
    /* test adding multiple OU's to the signer */
    ExpectNotNull(name = X509_get_subject_name(ca));
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "OU", MBSTRING_UTF8,
                                       (byte*)"OU1", 3, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "OU", MBSTRING_UTF8,
                                       (byte*)"OU2", 3, -1, 0), SSL_SUCCESS);
    ExpectIntGT(X509_sign(ca, priv, EVP_sha256()), 0);
#endif

    ExpectNotNull(name = X509_get_subject_name(ca));
    ExpectIntEQ(X509_set_issuer_name(x509, name), SSL_SUCCESS);

    ExpectIntGT(X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull(name = X509_get_issuer_name(x509));
    cnSz = X509_NAME_get_sz(name);
    ExpectNotNull(cn = (char*)XMALLOC(cnSz, HEAP_HINT, DYNAMIC_TYPE_OPENSSL));
    ExpectNotNull(cn = X509_NAME_oneline(name, cn, (int)cnSz));
    /* compare and don't include the multi-attrib "/OU=OU1/OU=OU2" above */
    ExpectIntEQ(0, XSTRNCMP(cn, dCert.issuer, XSTRLEN(dCert.issuer)));
    XFREE(cn, HEAP_HINT, DYNAMIC_TYPE_OPENSSL);
    cn = NULL;

    FreeDecodedCert(&dCert);

    /* Test invalid parameters */
    ExpectIntEQ(X509_sign(NULL, priv, EVP_sha256()), 0);
    ExpectIntEQ(X509_sign(x509, NULL, EVP_sha256()), 0);
    ExpectIntEQ(X509_sign(x509, priv, NULL), 0);

    ExpectIntEQ(X509_sign_ctx(NULL, mctx), 0);
    EVP_MD_CTX_free(mctx);
    mctx = NULL;
    ExpectNotNull(mctx = EVP_MD_CTX_new());
    ExpectIntEQ(X509_sign_ctx(x509, mctx), 0);
    ExpectIntEQ(X509_sign_ctx(x509, NULL), 0);

    /* test invalid version number */
#if defined(OPENSSL_ALL)
    ExpectIntNE(X509_set_version(x509, 6L), 0);
    ExpectIntGT(X509_sign(x509, priv, EVP_sha256()), 0);

    /* uses ParseCert which fails on bad version number */
    ExpectIntEQ(X509_get_ext_count(x509), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(pub);
    X509_free(x509);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_sign2(void)
{
    EXPECT_DECLS;
    /* test requires WOLFSSL_AKID_NAME to match expected output */
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_ALT_NAMES) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_AKID_NAME) && \
    (defined(WOLFSSL_QT) || defined(OPENSSL_ALL) || \
    defined(WOLFSSL_IP_ALT_NAME))
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;
    const unsigned char *der = NULL;
    const unsigned char *pt = NULL;
    WOLFSSL_EVP_PKEY  *priv = NULL;
    WOLFSSL_X509_NAME *name = NULL;
    int derSz;
#ifndef NO_ASN_TIME
    WOLFSSL_ASN1_TIME *notBefore = NULL;
    WOLFSSL_ASN1_TIME *notAfter = NULL;

    const int year = 365*24*60*60;
    const int day  = 24*60*60;
    const int hour = 60*60;
    const int mini = 60;
    time_t t;
#endif

    const unsigned char expected[] = {
        0x30, 0x82, 0x05, 0x16, 0x30, 0x82, 0x03, 0xFE, 0xA0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x14, 0x7B, 0x28, 0x58, 0xA5, 0xE3, 0xDE, 0xA2, 0x9A, 0x75,
        0xD2, 0x07, 0xB1, 0xD7, 0x60, 0x0B, 0x78, 0x5E, 0x9D, 0x76, 0x05, 0x30,
        0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
        0x05, 0x00, 0x30, 0x81, 0x95, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55,
        0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03,
        0x55, 0x04, 0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E, 0x74, 0x61, 0x6E, 0x61,
        0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42,
        0x6F, 0x7A, 0x65, 0x6D, 0x61, 0x6E, 0x31, 0x11, 0x30, 0x0F, 0x06, 0x03,
        0x55, 0x04, 0x0A, 0x0C, 0x08, 0x53, 0x61, 0x77, 0x74, 0x6F, 0x6F, 0x74,
        0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x0A,
        0x43, 0x6F, 0x6E, 0x73, 0x75, 0x6C, 0x74, 0x69, 0x6E, 0x67, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77,
        0x2E, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D,
        0x31, 0x20, 0x30, 0x1E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x09, 0x01, 0x16, 0x11, 0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77,
        0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x30, 0x1E,
        0x17, 0x0D, 0x30, 0x30, 0x30, 0x32, 0x31, 0x35, 0x32, 0x30, 0x33, 0x30,
        0x30, 0x30, 0x5A, 0x17, 0x0D, 0x30, 0x31, 0x30, 0x32, 0x31, 0x34, 0x32,
        0x30, 0x33, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x81, 0x9F, 0x31, 0x0B, 0x30,
        0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E,
        0x74, 0x61, 0x6E, 0x61, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04,
        0x07, 0x0C, 0x07, 0x42, 0x6F, 0x7A, 0x65, 0x6D, 0x61, 0x6E, 0x31, 0x15,
        0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0C, 0x77, 0x6F, 0x6C,
        0x66, 0x53, 0x53, 0x4C, 0x5F, 0x32, 0x30, 0x34, 0x38, 0x31, 0x19, 0x30,
        0x17, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x10, 0x50, 0x72, 0x6F, 0x67,
        0x72, 0x61, 0x6D, 0x6D, 0x69, 0x6E, 0x67, 0x2D, 0x32, 0x30, 0x34, 0x38,
        0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77,
        0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63,
        0x6F, 0x6D, 0x31, 0x20, 0x30, 0x1E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x11, 0x66, 0x61, 0x63, 0x74, 0x73,
        0x40, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D,
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00,
        0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00, 0xC3, 0x03, 0xD1,
        0x2B, 0xFE, 0x39, 0xA4, 0x32, 0x45, 0x3B, 0x53, 0xC8, 0x84, 0x2B, 0x2A,
        0x7C, 0x74, 0x9A, 0xBD, 0xAA, 0x2A, 0x52, 0x07, 0x47, 0xD6, 0xA6, 0x36,
        0xB2, 0x07, 0x32, 0x8E, 0xD0, 0xBA, 0x69, 0x7B, 0xC6, 0xC3, 0x44, 0x9E,
        0xD4, 0x81, 0x48, 0xFD, 0x2D, 0x68, 0xA2, 0x8B, 0x67, 0xBB, 0xA1, 0x75,
        0xC8, 0x36, 0x2C, 0x4A, 0xD2, 0x1B, 0xF7, 0x8B, 0xBA, 0xCF, 0x0D, 0xF9,
        0xEF, 0xEC, 0xF1, 0x81, 0x1E, 0x7B, 0x9B, 0x03, 0x47, 0x9A, 0xBF, 0x65,
        0xCC, 0x7F, 0x65, 0x24, 0x69, 0xA6, 0xE8, 0x14, 0x89, 0x5B, 0xE4, 0x34,
        0xF7, 0xC5, 0xB0, 0x14, 0x93, 0xF5, 0x67, 0x7B, 0x3A, 0x7A, 0x78, 0xE1,
        0x01, 0x56, 0x56, 0x91, 0xA6, 0x13, 0x42, 0x8D, 0xD2, 0x3C, 0x40, 0x9C,
        0x4C, 0xEF, 0xD1, 0x86, 0xDF, 0x37, 0x51, 0x1B, 0x0C, 0xA1, 0x3B, 0xF5,
        0xF1, 0xA3, 0x4A, 0x35, 0xE4, 0xE1, 0xCE, 0x96, 0xDF, 0x1B, 0x7E, 0xBF,
        0x4E, 0x97, 0xD0, 0x10, 0xE8, 0xA8, 0x08, 0x30, 0x81, 0xAF, 0x20, 0x0B,
        0x43, 0x14, 0xC5, 0x74, 0x67, 0xB4, 0x32, 0x82, 0x6F, 0x8D, 0x86, 0xC2,
        0x88, 0x40, 0x99, 0x36, 0x83, 0xBA, 0x1E, 0x40, 0x72, 0x22, 0x17, 0xD7,
        0x52, 0x65, 0x24, 0x73, 0xB0, 0xCE, 0xEF, 0x19, 0xCD, 0xAE, 0xFF, 0x78,
        0x6C, 0x7B, 0xC0, 0x12, 0x03, 0xD4, 0x4E, 0x72, 0x0D, 0x50, 0x6D, 0x3B,
        0xA3, 0x3B, 0xA3, 0x99, 0x5E, 0x9D, 0xC8, 0xD9, 0x0C, 0x85, 0xB3, 0xD9,
        0x8A, 0xD9, 0x54, 0x26, 0xDB, 0x6D, 0xFA, 0xAC, 0xBB, 0xFF, 0x25, 0x4C,
        0xC4, 0xD1, 0x79, 0xF4, 0x71, 0xD3, 0x86, 0x40, 0x18, 0x13, 0xB0, 0x63,
        0xB5, 0x72, 0x4E, 0x30, 0xC4, 0x97, 0x84, 0x86, 0x2D, 0x56, 0x2F, 0xD7,
        0x15, 0xF7, 0x7F, 0xC0, 0xAE, 0xF5, 0xFC, 0x5B, 0xE5, 0xFB, 0xA1, 0xBA,
        0xD3, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x82, 0x01, 0x50, 0x30, 0x82,
        0x01, 0x4C, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x04, 0x05, 0x30,
        0x03, 0x01, 0x01, 0xFF, 0x30, 0x1C, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04,
        0x15, 0x30, 0x13, 0x82, 0x0B, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65,
        0x2E, 0x63, 0x6F, 0x6D, 0x87, 0x04, 0x7F, 0x00, 0x00, 0x01, 0x30, 0x1D,
        0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x33, 0xD8, 0x45,
        0x66, 0xD7, 0x68, 0x87, 0x18, 0x7E, 0x54, 0x0D, 0x70, 0x27, 0x91, 0xC7,
        0x26, 0xD7, 0x85, 0x65, 0xC0, 0x30, 0x81, 0xDF, 0x06, 0x03, 0x55, 0x1D,
        0x23, 0x04, 0x81, 0xD7, 0x30, 0x81, 0xD4, 0x80, 0x14, 0x33, 0xD8, 0x45,
        0x66, 0xD7, 0x68, 0x87, 0x18, 0x7E, 0x54, 0x0D, 0x70, 0x27, 0x91, 0xC7,
        0x26, 0xD7, 0x85, 0x65, 0xC0, 0xA1, 0x81, 0xA5, 0xA4, 0x81, 0xA2, 0x30,
        0x81, 0x9F, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x08,
        0x0C, 0x07, 0x4D, 0x6F, 0x6E, 0x74, 0x61, 0x6E, 0x61, 0x31, 0x10, 0x30,
        0x0E, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42, 0x6F, 0x7A, 0x65,
        0x6D, 0x61, 0x6E, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0A,
        0x0C, 0x0C, 0x77, 0x6F, 0x6C, 0x66, 0x53, 0x53, 0x4C, 0x5F, 0x32, 0x30,
        0x34, 0x38, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C,
        0x10, 0x50, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x6D, 0x69, 0x6E, 0x67,
        0x2D, 0x32, 0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C, 0x66,
        0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x31, 0x20, 0x30, 0x1E, 0x06,
        0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x11,
        0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73,
        0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x82, 0x14, 0x7B, 0x28, 0x58, 0xA5, 0xE3,
        0xDE, 0xA2, 0x9A, 0x75, 0xD2, 0x07, 0xB1, 0xD7, 0x60, 0x0B, 0x78, 0x5E,
        0x9D, 0x76, 0x05, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x16,
        0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02, 0x30, 0x0D,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05,
        0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x2F, 0x40, 0x7E, 0x3A, 0xE2, 0x54,
        0xCA, 0x61, 0x2D, 0xA5, 0x09, 0xCF, 0x2B, 0xE6, 0xB5, 0x83, 0xCE, 0xEB,
        0xA0, 0xE1, 0x0B, 0x90, 0x4C, 0x76, 0xF5, 0x45, 0xBC, 0x59, 0x49, 0x23,
        0xDE, 0x6E, 0xC2, 0x82, 0x93, 0xFB, 0x57, 0x9D, 0x2F, 0xFA, 0x12, 0x2D,
        0xE2, 0x92, 0xA0, 0xDC, 0xA9, 0x0A, 0xB7, 0xEF, 0x17, 0xE8, 0x68, 0x49,
        0x5E, 0x9F, 0x76, 0xE5, 0x04, 0x51, 0x38, 0xE8, 0x68, 0x75, 0x02, 0x37,
        0x58, 0xC2, 0xE4, 0x26, 0x04, 0x23, 0x5B, 0xE5, 0x9A, 0xE6, 0xD8, 0xFC,
        0x46, 0xE5, 0x83, 0x66, 0xD3, 0xE4, 0x98, 0xF1, 0x3E, 0x1C, 0x30, 0xD7,
        0x46, 0x0C, 0x58, 0x78, 0x4E, 0xBC, 0x57, 0x55, 0xBA, 0xDA, 0xB3, 0xCB,
        0x64, 0x4D, 0xAC, 0xFB, 0x0A, 0x35, 0x88, 0x58, 0x43, 0xDF, 0x57, 0x94,
        0xFC, 0xE1, 0x2A, 0xEF, 0x12, 0xBD, 0x57, 0x26, 0x72, 0x2D, 0x95, 0x2A,
        0x6F, 0x2C, 0x05, 0x13, 0x36, 0xB0, 0x76, 0x68, 0x14, 0xD4, 0xAD, 0x26,
        0x8A, 0x9E, 0xF6, 0x7E, 0x56, 0xB5, 0x5C, 0xFD, 0xC0, 0x9F, 0x3F, 0x34,
        0x32, 0x55, 0x2B, 0xFA, 0x44, 0xC3, 0xE2, 0x5A, 0xEB, 0xF6, 0xCE, 0x0E,
        0x15, 0x34, 0x7F, 0xE4, 0x5C, 0x6A, 0xB3, 0xD8, 0x67, 0xA0, 0xD7, 0xE6,
        0x6C, 0x7E, 0xF1, 0x9A, 0xFB, 0xE1, 0x48, 0x04, 0x24, 0xD9, 0x02, 0x9D,
        0x1B, 0xB3, 0xBF, 0x23, 0xAF, 0xC8, 0x9C, 0x42, 0x43, 0x79, 0x7C, 0xC6,
        0x57, 0x39, 0x02, 0x45, 0xF5, 0xFC, 0xF5, 0x04, 0xA5, 0x22, 0x63, 0x01,
        0x77, 0x05, 0x6B, 0x6C, 0x84, 0xCB, 0xCC, 0x2D, 0x93, 0xB7, 0x75, 0xA1,
        0x02, 0xFE, 0x8F, 0xDB, 0x6E, 0xE6, 0x09, 0x76, 0x80, 0xC6, 0x37, 0x53,
        0x05, 0x1C, 0xA7, 0x4B, 0xE3, 0x0B, 0x57, 0x22, 0x5E, 0xB1, 0x71, 0xE3,
        0x06, 0x06, 0x2C, 0xA9, 0x8C, 0x75, 0x2A, 0x3B, 0x4B, 0xFF
    };

    pt = ca_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pt,
        sizeof_ca_key_der_2048));

    pt = client_cert_der_2048;
    ExpectNotNull(x509 = wolfSSL_d2i_X509(NULL, &pt,
        sizeof_client_cert_der_2048));

    pt = ca_cert_der_2048;
    ExpectNotNull(ca = wolfSSL_d2i_X509(NULL, &pt, sizeof_ca_cert_der_2048));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);

#ifndef NO_ASN_TIME
    t = (time_t)30 * year + 45 * day + 20 * hour + 30 * mini + 7 * day;
    ExpectNotNull(notBefore = wolfSSL_ASN1_TIME_adj(NULL, t, 0, 0));
    ExpectNotNull(notAfter = wolfSSL_ASN1_TIME_adj(NULL, t, 365, 0));
    ExpectIntEQ(notAfter->length, 13);

    ExpectTrue(wolfSSL_X509_set_notBefore(x509, notBefore));
    ExpectTrue(wolfSSL_X509_set1_notBefore(x509, notBefore));
    ExpectTrue(wolfSSL_X509_set_notAfter(x509, notAfter));
    ExpectTrue(wolfSSL_X509_set1_notAfter(x509, notAfter));
#endif

    ExpectNull(wolfSSL_X509_notBefore(NULL));
    ExpectNotNull(wolfSSL_X509_notBefore(x509));
    ExpectNull(wolfSSL_X509_notAfter(NULL));
    ExpectNotNull(wolfSSL_X509_notAfter(x509));

    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));

    ExpectIntEQ(derSz, sizeof(expected));
#ifndef NO_ASN_TIME
    ExpectIntEQ(XMEMCMP(der, expected, derSz), 0);
#endif
    wolfSSL_X509_free(ca);
    wolfSSL_X509_free(x509);
    wolfSSL_EVP_PKEY_free(priv);
#ifndef NO_ASN_TIME
    wolfSSL_ASN1_TIME_free(notBefore);
    wolfSSL_ASN1_TIME_free(notAfter);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_make_cert(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(NO_ASN_TIME) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT)
    int      ret = 0;
    Cert     cert;
    CertName name;
    RsaKey   key;
    WC_RNG   rng;
    byte     der[FOURK_BUF];
    word32   idx = 0;
    const byte mySerial[8] = {1,2,3,4,5,6,7,8};

#ifdef OPENSSL_EXTRA
    const unsigned char* pt = NULL;
    int                  certSz = 0;
    X509*                x509 = NULL;
    X509_NAME*           x509name = NULL;
    X509_NAME_ENTRY*     entry = NULL;
    ASN1_STRING*         entryValue = NULL;
#endif

    XMEMSET(&name, 0, sizeof(CertName));

    /* set up cert name */
    XMEMCPY(name.country, "US", sizeof("US"));
    name.countryEnc = CTC_PRINTABLE;
    XMEMCPY(name.state, "Oregon", sizeof("Oregon"));
    name.stateEnc = CTC_UTF8;
    XMEMCPY(name.locality, "Portland", sizeof("Portland"));
    name.localityEnc = CTC_UTF8;
    XMEMCPY(name.sur, "Test", sizeof("Test"));
    name.surEnc = CTC_UTF8;
    XMEMCPY(name.org, "wolfSSL", sizeof("wolfSSL"));
    name.orgEnc = CTC_UTF8;
    XMEMCPY(name.unit, "Development", sizeof("Development"));
    name.unitEnc = CTC_UTF8;
    XMEMCPY(name.commonName, "www.wolfssl.com", sizeof("www.wolfssl.com"));
    name.commonNameEnc = CTC_UTF8;
    XMEMCPY(name.serialDev, "wolfSSL12345", sizeof("wolfSSL12345"));
    name.serialDevEnc = CTC_PRINTABLE;
    XMEMCPY(name.userId, "TestUserID", sizeof("TestUserID"));
    name.userIdEnc = CTC_PRINTABLE;
#ifdef WOLFSSL_MULTI_ATTRIB
    #if CTC_MAX_ATTRIB > 2
    {
        NameAttrib* n;
        n = &name.name[0];
        n->id   = ASN_DOMAIN_COMPONENT;
        n->type = CTC_UTF8;
        n->sz   = sizeof("com");
        XMEMCPY(n->value, "com", sizeof("com"));

        n = &name.name[1];
        n->id   = ASN_DOMAIN_COMPONENT;
        n->type = CTC_UTF8;
        n->sz   = sizeof("wolfssl");
        XMEMCPY(n->value, "wolfssl", sizeof("wolfssl"));
    }
    #endif
#endif /* WOLFSSL_MULTI_ATTRIB */

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
#ifndef HAVE_FIPS
    ExpectIntEQ(wc_InitRng_ex(&rng, HEAP_HINT, testDevId), 0);
#else
    ExpectIntEQ(wc_InitRng(&rng), 0);
#endif

    /* load test RSA key */
    idx = 0;
#if defined(USE_CERT_BUFFERS_1024)
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_1024, &idx, &key,
                sizeof_server_key_der_1024), 0);
#elif defined(USE_CERT_BUFFERS_2048)
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &key,
                sizeof_server_key_der_2048), 0);
#else
    /* error case, no RSA key loaded, happens later */
    (void)idx;
#endif

    XMEMSET(&cert, 0 , sizeof(Cert));
    ExpectIntEQ(wc_InitCert(&cert), 0);

    XMEMCPY(&cert.subject, &name, sizeof(CertName));
    XMEMCPY(cert.serial, mySerial, sizeof(mySerial));
    cert.serialSz = (int)sizeof(mySerial);
    cert.isCA     = 1;
#ifndef NO_SHA256
    cert.sigType = CTC_SHA256wRSA;
#elif defined(WOLFSSL_SHA384)
    cert.sigType = CTC_SHA384wRSA;
#elif defined(WOLFSSL_SHA512)
    cert.sigType = CTC_SHA512wRSA;
#elif defined(WOLFSSL_SHA224)
    cert.sigType = CTC_SHA224wRSA;
#elif !defined(NO_SHA)
    cert.sigType = CTC_SHAwRSA;
#else
    #error "No signature type available"
#endif

    /* add SKID from the Public Key */
    ExpectIntEQ(wc_SetSubjectKeyIdFromPublicKey(&cert, &key, NULL), 0);

    /* add AKID from the Public Key */
    ExpectIntEQ(wc_SetAuthKeyIdFromPublicKey(&cert, &key, NULL), 0);

    ret = 0;
    do {
#if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_CALL_AGAIN);
#endif
        if (ret >= 0) {
            ret = wc_MakeSelfCert(&cert, der, FOURK_BUF, &key, &rng);
        }
    } while (ret == WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntGT(ret, 0);

#ifdef OPENSSL_EXTRA
    /* der holds a certificate with DC's now check X509 parsing of it */
    certSz = ret;
    pt = der;
    ExpectNotNull(x509 = d2i_X509(NULL, &pt, certSz));
    ExpectNotNull(x509name = X509_get_subject_name(x509));
#ifdef WOLFSSL_MULTI_ATTRIB
    ExpectIntEQ((idx = X509_NAME_get_index_by_NID(x509name, NID_domainComponent,
                    -1)), 5);
    ExpectIntEQ((idx = X509_NAME_get_index_by_NID(x509name, NID_domainComponent,
                    (int)idx)), 6);
    ExpectIntEQ((idx = X509_NAME_get_index_by_NID(x509name, NID_domainComponent,
                    (int)idx)), -1);
#endif /* WOLFSSL_MULTI_ATTRIB */

    /* compare DN at index 0 */
    ExpectNotNull(entry = X509_NAME_get_entry(x509name, 0));
    ExpectNotNull(entryValue = X509_NAME_ENTRY_get_data(entry));
    ExpectIntEQ(ASN1_STRING_length(entryValue), 2);
    ExpectStrEQ((const char*)ASN1_STRING_data(entryValue), "US");

#ifndef WOLFSSL_MULTI_ATTRIB
    /* compare Serial Number */
    ExpectIntEQ((idx = X509_NAME_get_index_by_NID(x509name, NID_serialNumber,
                    -1)), 7);
    ExpectNotNull(entry = X509_NAME_get_entry(x509name, idx));
    ExpectNotNull(entryValue = X509_NAME_ENTRY_get_data(entry));
    ExpectIntEQ(ASN1_STRING_length(entryValue), XSTRLEN("wolfSSL12345"));
    ExpectStrEQ((const char*)ASN1_STRING_data(entryValue), "wolfSSL12345");
#endif

#ifdef WOLFSSL_MULTI_ATTRIB
    /* get first and second DC and compare result */
    ExpectIntEQ((idx = X509_NAME_get_index_by_NID(x509name, NID_domainComponent,
                    -1)), 5);
    ExpectNotNull(entry = X509_NAME_get_entry(x509name, (int)idx));
    ExpectNotNull(entryValue = X509_NAME_ENTRY_get_data(entry));
    ExpectStrEQ((const char *)ASN1_STRING_data(entryValue), "com");

    ExpectIntEQ((idx = X509_NAME_get_index_by_NID(x509name, NID_domainComponent,
                   (int)idx)), 6);
    ExpectNotNull(entry = X509_NAME_get_entry(x509name, (int)idx));
    ExpectNotNull(entryValue = X509_NAME_ENTRY_get_data(entry));
    ExpectStrEQ((const char *)ASN1_STRING_data(entryValue), "wolfssl");
#endif /* WOLFSSL_MULTI_ATTRIB */

    ExpectNull(X509_NAME_get_entry(NULL, 0));
    /* try invalid index locations for regression test and sanity check */
    ExpectNull(X509_NAME_get_entry(x509name, 11));
    ExpectNull(X509_NAME_get_entry(x509name, 20));

    X509_free(x509);
#endif /* OPENSSL_EXTRA */

    wc_FreeRsaKey(&key);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}


