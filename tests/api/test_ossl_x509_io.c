/* test_ossl_x509_io.c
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
#include <tests/api/api.h>
#include <tests/api/test_ossl_x509_io.h>

int test_wolfSSL_i2d_X509(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    const unsigned char* cert_buf = server_cert_der_2048;
    unsigned char* out = NULL;
    unsigned char* tmp = NULL;
    const unsigned char* nullPtr = NULL;
    const unsigned char notCert[2] = { 0x30, 0x00 };
    const unsigned char* notCertPtr = notCert;
    X509* cert = NULL;

    ExpectNull(d2i_X509(NULL, NULL, sizeof_server_cert_der_2048));
    ExpectNull(d2i_X509(NULL, &nullPtr, sizeof_server_cert_der_2048));
    ExpectNull(d2i_X509(NULL, &cert_buf, 0));
    ExpectNull(d2i_X509(NULL, &notCertPtr, sizeof(notCert)));
    ExpectNotNull(d2i_X509(&cert, &cert_buf, sizeof_server_cert_der_2048));
    /* Pointer should be advanced */
    ExpectPtrGT(cert_buf, server_cert_der_2048);
    ExpectIntGT(i2d_X509(cert, &out), 0);
    ExpectNotNull(out);
    tmp = out;
    ExpectIntGT(i2d_X509(cert, &tmp), 0);
    ExpectPtrGT(tmp, out);
#if defined(WOLFSSL_CERT_GEN) && !defined(NO_BIO) && !defined(NO_FILESYSTEM)
    ExpectIntEQ(wolfSSL_PEM_write_X509(XBADFILE, NULL), 0);
    ExpectIntEQ(wolfSSL_PEM_write_X509(XBADFILE, cert), 0);
    ExpectIntEQ(wolfSSL_PEM_write_X509(stderr, cert), 1);
#endif

    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    X509_free(cert);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_d2i_X509_concatenated(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    const word32 srvSz = (word32)sizeof_server_cert_der_2048;
    const word32 caSz = (word32)sizeof_ca_cert_der_2048;
    const word32 junkSz = 8;
    byte* buf = NULL;
    const unsigned char* p = NULL;
    const byte* der = NULL;
    int derSz = 0;
    X509* cert = NULL;

    ExpectNotNull(buf = (byte*)XMALLOC(srvSz + caSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (buf != NULL) {
        XMEMCPY(buf, server_cert_der_2048, srvSz);
        XMEMCPY(buf + srvSz, ca_cert_der_2048, caSz);
    }

    /* Each call decodes one certificate and advances past it only. */
    p = buf;
    ExpectNotNull(cert = d2i_X509(NULL, &p, (long)(srvSz + caSz)));
    ExpectPtrEq(p, buf + srvSz);
    ExpectNotNull(der = wolfSSL_X509_get_der(cert, &derSz));
    ExpectIntEQ(derSz, (int)srvSz);
    ExpectBufEQ(der, server_cert_der_2048, srvSz);
    X509_free(cert);
    cert = NULL;
    ExpectNotNull(cert = d2i_X509(NULL, &p, (long)caSz));
    ExpectPtrEq(p, buf + srvSz + caSz);
    ExpectNotNull(der = wolfSSL_X509_get_der(cert, &derSz));
    ExpectIntEQ(derSz, (int)caSz);
    ExpectBufEQ(der, ca_cert_der_2048, caSz);
    X509_free(cert);
    cert = NULL;

    /* A truncated certificate is rejected and the pointer is untouched. */
    p = buf;
    ExpectNull(d2i_X509(NULL, &p, (long)(srvSz - 1)));
    ExpectPtrEq(p, buf);

    /* Trailing junk is left for the caller and fails to decode on its own. */
    if (buf != NULL) {
        XMEMSET(buf + srvSz, 0xA5, junkSz);
    }
    p = buf;
    ExpectNotNull(cert = d2i_X509(NULL, &p, (long)(srvSz + junkSz)));
    ExpectPtrEq(p, buf + srvSz);
    X509_free(cert);
    cert = NULL;
    ExpectNull(d2i_X509(NULL, &p, (long)junkSz));
    ExpectPtrEq(p, buf + srvSz);

    /* wolfSSL_X509_d2i() takes an exact length and still rejects junk. */
#ifndef WOLFSSL_NO_ASN_STRICT
    ExpectNull(wolfSSL_X509_d2i(NULL, buf, (int)(srvSz + junkSz)));
#endif

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_d2i_X509_fp_bio_concatenated(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    /* server-cert.der followed by ca-cert.der */
    const char* fname = "./certs/server-cert-chain.der";
    const int srvSz = (int)sizeof_server_cert_der_2048;
    const int caSz = (int)sizeof_ca_cert_der_2048;
    XFILE f = XBADFILE;
    X509* cert = NULL;
    const byte* der = NULL;
    int derSz = 0;
#ifndef NO_BIO
    BIO* bio = NULL;
#endif

    /* Each call decodes one certificate and leaves the file after it. */
    ExpectTrue((f = XFOPEN(fname, "rb")) != XBADFILE);
    ExpectNotNull(cert = d2i_X509_fp(f, NULL));
    ExpectIntEQ((int)XFTELL(f), srvSz);
    ExpectNotNull(der = wolfSSL_X509_get_der(cert, &derSz));
    ExpectIntEQ(derSz, srvSz);
    ExpectBufEQ(der, server_cert_der_2048, srvSz);
    X509_free(cert);
    cert = NULL;
    ExpectNotNull(cert = d2i_X509_fp(f, NULL));
    ExpectIntEQ((int)XFTELL(f), srvSz + caSz);
    ExpectNotNull(der = wolfSSL_X509_get_der(cert, &derSz));
    ExpectIntEQ(derSz, caSz);
    ExpectBufEQ(der, ca_cert_der_2048, caSz);
    X509_free(cert);
    cert = NULL;
    ExpectNull(d2i_X509_fp(f, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

#ifndef NO_BIO
    ExpectNotNull(bio = BIO_new_file(fname, "rb"));
    ExpectNotNull(cert = d2i_X509_bio(bio, NULL));
    ExpectNotNull(der = wolfSSL_X509_get_der(cert, &derSz));
    ExpectIntEQ(derSz, srvSz);
    ExpectBufEQ(der, server_cert_der_2048, srvSz);
    X509_free(cert);
    cert = NULL;
    ExpectNotNull(cert = d2i_X509_bio(bio, NULL));
    ExpectNotNull(der = wolfSSL_X509_get_der(cert, &derSz));
    ExpectIntEQ(derSz, caSz);
    ExpectBufEQ(der, ca_cert_der_2048, caSz);
    X509_free(cert);
    cert = NULL;
    ExpectNull(d2i_X509_bio(bio, NULL));
    BIO_free(bio);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
static long test_file_sz(const char* fname)
{
    long sz = -1;
    XFILE f = XFOPEN(fname, "rb");

    if (f != XBADFILE) {
        if (XFSEEK(f, 0, XSEEK_END) == 0)
            sz = (long)XFTELL(f);
        XFCLOSE(f);
    }
    return sz;
}
#endif

int test_wolfSSL_d2i_fp_concatenated(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    XFILE f = XBADFILE;
    long sz1 = 0;
    long sz2 = 0;

    {
        /* Bad headers are rejected without moving the file position. */
        ExpectIntGT(sz1 = test_file_sz("./certs/server-cert.der"), 0);
        ExpectTrue((f = XFOPEN("./certs/server-cert.der", "rb")) != XBADFILE);
        ExpectIntEQ(XFSEEK(f, 1, XSEEK_SET), 0);
        ExpectNull(d2i_X509_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), 1);
        ExpectIntEQ(XFSEEK(f, sz1 - 1, XSEEK_SET), 0);
        ExpectNull(d2i_X509_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1 - 1);
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
        ExpectTrue((f = XFOPEN("./certs/ecc-rsa-server-ber.p12", "rb")) !=
            XBADFILE);
        ExpectNull(d2i_X509_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), 0);
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
    }
#ifdef HAVE_CRL
    {
        X509_CRL* crl = NULL;

        /* crl-chain.der is crl.der followed by crl2.der */
        ExpectIntGT(sz1 = test_file_sz("./certs/crl/crl.der"), 0);
        ExpectIntGT(sz2 = test_file_sz("./certs/crl/crl2.der"), 0);
        ExpectTrue((f = XFOPEN("./certs/crl/crl-chain.der", "rb")) !=
            XBADFILE);
        ExpectNotNull(crl = d2i_X509_CRL_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1);
        X509_CRL_free(crl);
        crl = NULL;
        ExpectNotNull(crl = d2i_X509_CRL_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1 + sz2);
        X509_CRL_free(crl);
        crl = NULL;
        ExpectNull(d2i_X509_CRL_fp(f, NULL));
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
    }
#endif
#ifdef WOLFSSL_CERT_REQ
    {
        X509_REQ* req = NULL;

        /* csr-chain.der is csr.signed.der followed by csr.ext.der */
        ExpectIntGT(sz1 = test_file_sz("./certs/csr.signed.der"), 0);
        ExpectIntGT(sz2 = test_file_sz("./certs/csr.ext.der"), 0);
        ExpectTrue((f = XFOPEN("./certs/csr-chain.der", "rb")) != XBADFILE);
        ExpectNotNull(req = d2i_X509_REQ_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1);
        X509_REQ_free(req);
        req = NULL;
        ExpectNotNull(req = d2i_X509_REQ_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1 + sz2);
        X509_REQ_free(req);
        req = NULL;
        ExpectNull(d2i_X509_REQ_fp(f, NULL));
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
    }
#endif
#if !defined(NO_ASN) && !defined(NO_PWDBASED) && defined(HAVE_PKCS12)
    {
        WOLFSSL_X509_PKCS12* p12 = NULL;

        ExpectIntGT(sz1 = test_file_sz("./certs/ecc-rsa-server.p12"), 0);
        ExpectTrue((f = XFOPEN("./certs/ecc-rsa-server.p12", "rb")) !=
            XBADFILE);
        ExpectNotNull(p12 = wolfSSL_d2i_PKCS12_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1);
        wc_PKCS12_free(p12);
        p12 = NULL;
        ExpectNull(wolfSSL_d2i_PKCS12_fp(f, NULL));
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }

        /* Indefinite length: the rest of the file is read. */
        ExpectIntGT(sz1 = test_file_sz("./certs/ecc-rsa-server-ber.p12"), 0);
        ExpectTrue((f = XFOPEN("./certs/ecc-rsa-server-ber.p12", "rb")) !=
            XBADFILE);
        ExpectNotNull(p12 = wolfSSL_d2i_PKCS12_fp(f, NULL));
        ExpectIntEQ((long)XFTELL(f), sz1);
        wc_PKCS12_free(p12);
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
    }
#endif
    (void)sz1;
    (void)sz2;
    (void)f;
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_der_length_guards(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    const unsigned char* cert_buf = server_cert_der_2048;
    X509* cert = NULL;
    int derSz = 0;
    word32 origLen = 0;

    ExpectNotNull(d2i_X509(&cert, &cert_buf, sizeof_server_cert_der_2048));
    ExpectNotNull(cert);
    ExpectNotNull(cert->derCert);

    if (EXPECT_SUCCESS()) {
        origLen = cert->derCert->length;
        cert->derCert->length = ((word32)INT_MAX) + 1U;
        ExpectNull(wolfSSL_X509_get_der(cert, &derSz));
        cert->derCert->length = origLen;
    }

    X509_free(cert);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_i2d_X509_der_length_guards(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    const unsigned char* cert_buf = server_cert_der_2048;
    unsigned char buf[4] = { 0x11, 0x22, 0x33, 0x44 };
    const unsigned char origBuf[4] = { 0x11, 0x22, 0x33, 0x44 };
    unsigned char* callerOut = buf;
    X509* cert = NULL;
    word32 origLen = 0;

    ExpectNotNull(d2i_X509(&cert, &cert_buf, sizeof_server_cert_der_2048));
    ExpectNotNull(cert);
    ExpectNotNull(cert->derCert);

    if (EXPECT_SUCCESS()) {
        origLen = cert->derCert->length;

        cert->derCert->length = ((word32)INT_MAX) + 1U;
        ExpectIntEQ(i2d_X509(cert, &callerOut), MEMORY_E);
        ExpectPtrEq(callerOut, buf);
        ExpectIntEQ(XMEMCMP(buf, origBuf, sizeof(buf)), 0);

        cert->derCert->length = 0;
        ExpectIntEQ(i2d_X509(cert, &callerOut), MEMORY_E);
        ExpectPtrEq(callerOut, buf);
        ExpectIntEQ(XMEMCMP(buf, origBuf, sizeof(buf)), 0);

        cert->derCert->length = origLen;
    }

    X509_free(cert);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PEM_read_X509(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
    X509 *x509 = NULL;
    XFILE fp = XBADFILE;

    ExpectTrue((fp = XFOPEN(svrCertFile, "rb")) != XBADFILE);
    ExpectNotNull(x509 = (X509 *)PEM_read_X509(fp, (X509 **)NULL, NULL, NULL));
    X509_free(x509);
    if (fp != XBADFILE)
        XFCLOSE(fp);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_PEM_write_bio_X509(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(OPENSSL_ALL) && \
    defined(WOLFSSL_AKID_NAME) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_BIO) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    /* This test contains the hard coded expected
     * lengths. Update if necessary */
    XFILE fp = XBADFILE;
    WOLFSSL_EVP_PKEY *priv = NULL;

    BIO* input = NULL;
    BIO* output = NULL;
    X509* x509a = NULL;
    X509* x509b = NULL;
    X509* empty = NULL;

    ASN1_TIME* notBeforeA = NULL;
    ASN1_TIME* notAfterA  = NULL;
#ifndef NO_ASN_TIME
    ASN1_TIME* notBeforeB = NULL;
    ASN1_TIME* notAfterB  = NULL;
#endif
    int expectedLen;

    ExpectTrue((fp = XFOPEN("certs/server-key.pem", "rb")) != XBADFILE);
    ExpectNotNull(priv = wolfSSL_PEM_read_PrivateKey(fp, NULL, NULL, NULL));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectNotNull(input = BIO_new_file("certs/test/cert-ext-multiple.pem",
        "rb"));
    ExpectIntEQ(wolfSSL_BIO_get_len(input), 2000);

    /* read PEM into X509 struct, get notBefore / notAfter to verify against */
    ExpectNotNull(PEM_read_bio_X509(input, &x509a, NULL, NULL));
    ExpectNotNull(notBeforeA = X509_get_notBefore(x509a));
    ExpectNotNull(notAfterA = X509_get_notAfter(x509a));

    /* write X509 back to PEM BIO; no need to sign as nothing changed. */
    ExpectNotNull(output = BIO_new(wolfSSL_BIO_s_mem()));
    ExpectNotNull(empty = wolfSSL_X509_new());
    ExpectIntEQ(PEM_write_bio_X509(NULL, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509(output, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509(NULL, x509a), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509(output, empty), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509(output, x509a), WOLFSSL_SUCCESS);
    /* compare length against expected */
    expectedLen = 2000;
    ExpectIntEQ(wolfSSL_BIO_get_len(output), expectedLen);
    wolfSSL_X509_free(empty);

#ifndef NO_ASN_TIME
    /* read exported X509 PEM back into struct, sanity check on export,
     * make sure notBefore/notAfter are the same and certs are identical. */
    ExpectNotNull(PEM_read_bio_X509(output, &x509b, NULL, NULL));
    ExpectNotNull(notBeforeB = X509_get_notBefore(x509b));
    ExpectNotNull(notAfterB = X509_get_notAfter(x509b));
    ExpectIntEQ(ASN1_TIME_compare(notBeforeA, notBeforeB), 0);
    ExpectIntEQ(ASN1_TIME_compare(notAfterA, notAfterB), 0);
    ExpectIntEQ(0, wolfSSL_X509_cmp(x509a, x509b));
    X509_free(x509b);
    x509b = NULL;
#endif

    /* Reset output buffer */
    BIO_free(output);
    output = NULL;
    ExpectNotNull(output = BIO_new(wolfSSL_BIO_s_mem()));

    /* Test forcing the AKID to be generated just from KeyIdentifier */
    if (EXPECT_SUCCESS() && x509a->authKeyIdSrc != NULL) {
        XMEMMOVE(x509a->authKeyIdSrc, x509a->authKeyId, x509a->authKeyIdSz);
        x509a->authKeyId = x509a->authKeyIdSrc;
        x509a->authKeyIdSrc = NULL;
        x509a->authKeyIdSrcSz = 0;
    }

    /* Resign to re-generate the der */
    ExpectIntGT(wolfSSL_X509_sign(x509a, priv, EVP_sha256()), 0);

    ExpectIntEQ(PEM_write_bio_X509(output, x509a), WOLFSSL_SUCCESS);

    /* Check that we generate a smaller output since the AKID will
     * only contain the KeyIdentifier without any additional
     * information */

    /* Here we copy the validity struct from the original */
    expectedLen = 1688;
    ExpectIntEQ(wolfSSL_BIO_get_len(output), expectedLen);

    /* Reset buffers and x509 */
    BIO_free(input);
    input = NULL;
    BIO_free(output);
    output = NULL;
    X509_free(x509a);
    x509a = NULL;

    /* test CA and basicConstSet values are encoded when
     * the cert is a CA */
    ExpectNotNull(input = BIO_new_file("certs/server-cert.pem", "rb"));

    /* read PEM into X509 struct */
    ExpectNotNull(PEM_read_bio_X509(input, &x509a, NULL, NULL));

    /* write X509 back to PEM BIO; no need to sign as nothing changed */
    ExpectNotNull(output = BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntEQ(PEM_write_bio_X509(output, x509a), WOLFSSL_SUCCESS);

    /* read exported X509 PEM back into struct, ensure isCa and basicConstSet
     * values are maintained and certs are identical.*/
    ExpectNotNull(PEM_read_bio_X509(output, &x509b, NULL, NULL));
    ExpectIntEQ(x509b->isCa, 1);
    ExpectIntEQ(x509b->basicConstSet, 1);
    ExpectIntEQ(0, wolfSSL_X509_cmp(x509a, x509b));

    X509_free(x509a);
    x509a = NULL;
    X509_free(x509b);
    x509b = NULL;
    BIO_free(input);
    input = NULL;
    BIO_free(output);
    output = NULL;

    /* test CA and basicConstSet values are encoded when
     * the cert is not CA */
    ExpectNotNull(input = BIO_new_file("certs/client-uri-cert.pem", "rb"));

    /* read PEM into X509 struct */
    ExpectNotNull(PEM_read_bio_X509(input, &x509a, NULL, NULL));

    /* write X509 back to PEM BIO; no need to sign as nothing changed */
    ExpectNotNull(output = BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntEQ(PEM_write_bio_X509(output, x509a), WOLFSSL_SUCCESS);

    /* read exported X509 PEM back into struct, ensure isCa and
     * basicConstSet values are maintained and certs are identical */
    ExpectNotNull(PEM_read_bio_X509(output, &x509b, NULL, NULL));
    ExpectIntEQ(x509b->isCa, 0);
    ExpectIntEQ(x509b->basicConstSet, 1);
    ExpectIntEQ(0, wolfSSL_X509_cmp(x509a, x509b));

    wolfSSL_EVP_PKEY_free(priv);
    X509_free(x509a);
    X509_free(x509b);
    BIO_free(input);
    BIO_free(output);
#endif
    return EXPECT_RESULT();
}

/*
 * PEM_read_bio_X509() must stop at the end of each certificate, so several can
 * be read from one BIO. Text around the blocks and both line endings move
 * where the footer falls.
 */
int test_wolfSSL_PEM_read_bio_X509_multiple(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_BIO) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && defined(WOLFSSL_PEM_TO_DER)
    byte*  pem = NULL;
    size_t pemSz = 0;
    char*  joined = NULL;
    int    variant;

    /* One certificate in PEM form to build the inputs from. */
    ExpectIntEQ(load_file(cliCertFile, &pem, &pemSz), 0);
    ExpectNotNull(pem);
    ExpectIntGT(pemSz, 0);

    /* 0: adjacent. 1: text between. 2: and before. 3: with CRs. */
    for (variant = 0; (pem != NULL) && (variant < 4); variant++) {
        WOLFSSL_BIO* bio = NULL;
        int found = 0;
        size_t len = 0;
        const char* gap = (variant >= 3) ? "filler text\r\n" : "filler text\n";
        size_t gapLen = XSTRLEN(gap);
        size_t total = (pemSz * 2) + (gapLen * 2) + 1;

        joined = (char*)XMALLOC(total, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ExpectNotNull(joined);
        if (joined == NULL) {
            break;
        }

        if (variant >= 2) {
            XMEMCPY(joined + len, gap, gapLen);
            len += gapLen;
        }
        XMEMCPY(joined + len, pem, pemSz);
        len += pemSz;
        if (variant >= 1) {
            XMEMCPY(joined + len, gap, gapLen);
            len += gapLen;
        }
        XMEMCPY(joined + len, pem, pemSz);
        len += pemSz;

        ExpectNotNull(bio = wolfSSL_BIO_new_mem_buf(joined, (int)len));
        /* Both certificates have to come back, and the same one twice. */
        for (;;) {
            WOLFSSL_X509* x = wolfSSL_PEM_read_bio_X509(bio, NULL, NULL, NULL);
            byte* der = NULL;
            int derSz;

            if (x == NULL) {
                break;
            }
            found++;
            ExpectIntGT(derSz = wolfSSL_i2d_X509(x, &der), 0);
            XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
            wolfSSL_X509_free(x);
            if (found > 4) {
                break;    /* runaway: more than was put in */
            }
        }
        ExpectIntEQ(found, 2);
        wolfSSL_BIO_free(bio);
        XFREE(joined, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        joined = NULL;
    }

    /* A single block must leave the BIO empty, not one byte short or over. */
    if (pem != NULL) {
        WOLFSSL_BIO* bio = NULL;
        WOLFSSL_X509* x = NULL;

        ExpectNotNull(bio = wolfSSL_BIO_new_mem_buf(pem, (int)pemSz));
        ExpectNotNull(x = wolfSSL_PEM_read_bio_X509(bio, NULL, NULL, NULL));
        /* Nothing is left behind. */
        ExpectIntEQ(wolfSSL_BIO_pending(bio), 0);
        /* And nothing further to find. */
        ExpectNull(wolfSSL_PEM_read_bio_X509(bio, NULL, NULL, NULL));
        wolfSSL_X509_free(x);
        wolfSSL_BIO_free(bio);
    }

    /* Truncated input must not yield a certificate. */
    if (pem != NULL) {
        WOLFSSL_BIO* bio = NULL;

        ExpectNotNull(bio = wolfSSL_BIO_new_mem_buf(pem, (int)(pemSz / 2)));
        ExpectNull(wolfSSL_PEM_read_bio_X509(bio, NULL, NULL, NULL));
        wolfSSL_BIO_free(bio);
    }

    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}
