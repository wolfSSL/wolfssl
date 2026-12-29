/* test_ossl_x509_name.c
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
#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_x509_name.h>

int test_wolfSSL_X509_NAME_get_entry(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
#if defined(OPENSSL_ALL) || \
        (defined(OPENSSL_EXTRA) && \
            (defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)))
    /* use openssl like name to test mapping */
    X509_NAME_ENTRY* ne = NULL;
    X509_NAME* name = NULL;
    X509* x509 = NULL;
    ASN1_STRING* asn = NULL;
    char* subCN = NULL;
    int idx = 0;
    ASN1_OBJECT *object = NULL;
#if defined(WOLFSSL_APACHE_HTTPD) || defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX)
#ifndef NO_BIO
    BIO* bio = NULL;
#endif
#endif

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_get_subject_name(x509));
    ExpectIntGE(idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1), 0);
    ExpectNotNull(ne = X509_NAME_get_entry(name, idx));
    ExpectNull(X509_NAME_ENTRY_get_data(NULL));
    ExpectNotNull(asn = X509_NAME_ENTRY_get_data(ne));
    ExpectNotNull(subCN = (char*)ASN1_STRING_data(asn));
    wolfSSL_FreeX509(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_get_subject_name(x509));
    ExpectIntGE(idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1), 0);

#if defined(WOLFSSL_APACHE_HTTPD) || defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX)
#ifndef NO_BIO
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(X509_NAME_print_ex(bio, name, 4,
                    (XN_FLAG_RFC2253 & ~XN_FLAG_DN_REV)), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_NAME_print_ex_fp(XBADFILE, name, 4,
                    (XN_FLAG_RFC2253 & ~XN_FLAG_DN_REV)), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_print_ex_fp(stderr, name, 4,
                    (XN_FLAG_RFC2253 & ~XN_FLAG_DN_REV)), WOLFSSL_SUCCESS);
    BIO_free(bio);
#endif
#endif

    ExpectNotNull(ne = X509_NAME_get_entry(name, idx));
    ExpectNotNull(object = X509_NAME_ENTRY_get_object(ne));
    wolfSSL_FreeX509(x509);
#endif /* OPENSSL_ALL || (OPENSSL_EXTRA && (KEEP_PEER_CERT || SESSION_CERTS) */
#endif /* !NO_CERTS && !NO_RSA && !NO_FILESYSTEM */

    return EXPECT_RESULT();
}

int test_wolfSSL_X509_NAME(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && defined(WOLFSSL_CERT_GEN) && \
    (defined(WOLFSSL_CERT_REQ) || defined(WOLFSSL_CERT_EXT) || \
     defined(OPENSSL_EXTRA))
    X509* x509 = NULL;
#ifndef OPENSSL_EXTRA
    const unsigned char* c = NULL;
    int bytes = 0;
#endif
    unsigned char buf[4096];
    XFILE f = XBADFILE;
    const X509_NAME* a = NULL;
    const X509_NAME* b = NULL;
    X509_NAME* d2i_name = NULL;
    int sz = 0;
    unsigned char* tmp = NULL;
    char file[] = "./certs/ca-cert.der";
#ifndef OPENSSL_EXTRA_X509_SMALL
    byte empty[] = { /* CN=empty emailAddress= */
        0x30, 0x21, 0x31, 0x0E, 0x30, 0x0C, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0C, 0x05, 0x65, 0x6D, 0x70,
        0x74, 0x79, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x09,
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09,
        0x01, 0x16, 0x00
    };
#endif
#ifdef OPENSSL_EXTRA
    byte   digest[64]; /* max digest size */
    word32 digestSz;
#endif

#ifndef OPENSSL_EXTRA_X509_SMALL
    /* test compile of deprecated function, returns 0 */
    ExpectIntEQ(CRYPTO_thread_id(), 0);
#endif

    ExpectNotNull(a = X509_NAME_new());
    ExpectNotNull(b = X509_NAME_new());
#ifndef OPENSSL_EXTRA_X509_SMALL
    ExpectIntEQ(X509_NAME_cmp(a, b), 0);
#endif
    X509_NAME_free((X509_NAME*)b);
    X509_NAME_free((X509_NAME*)a);
    a = NULL;

    ExpectTrue((f = XFOPEN(file, "rb")) != XBADFILE);
#ifndef OPENSSL_EXTRA
    ExpectIntGT(bytes = (int)XFREAD(buf, 1, sizeof(buf), f), 0);
    if (f != XBADFILE)
        XFCLOSE(f);

    c = buf;
    ExpectNotNull(x509 = wolfSSL_X509_d2i_ex(NULL, c, bytes, HEAP_HINT));
#else
    ExpectNull(wolfSSL_X509_d2i_fp(NULL, XBADFILE));
    ExpectNotNull(wolfSSL_X509_d2i_fp(&x509, f));
    if (f != XBADFILE)
        XFCLOSE(f);
#endif

    /* test cmp function */
    ExpectNull(X509_get_issuer_name(NULL));
    ExpectNotNull(a = X509_get_issuer_name(x509));
    ExpectNull(X509_get_subject_name(NULL));
    ExpectNotNull(b = X509_get_subject_name(x509));
#ifdef KEEP_PEER_CERT
    ExpectNull(wolfSSL_X509_get_subjectCN(NULL));
    ExpectNotNull(wolfSSL_X509_get_subjectCN(x509));
#endif

#if defined(OPENSSL_EXTRA)
    ExpectIntEQ(X509_check_issued(NULL, NULL),
        WOLFSSL_X509_V_ERR_SUBJECT_ISSUER_MISMATCH);
    ExpectIntEQ(X509_check_issued(x509, NULL),
        WOLFSSL_X509_V_ERR_SUBJECT_ISSUER_MISMATCH);
    ExpectIntEQ(X509_check_issued(NULL, x509),
        WOLFSSL_X509_V_ERR_SUBJECT_ISSUER_MISMATCH);
    ExpectIntEQ(X509_check_issued(x509, x509), WOLFSSL_X509_V_OK);
    ExpectIntEQ(X509_NAME_cmp(NULL, NULL), -2);
    ExpectIntEQ(X509_NAME_cmp(NULL, b), -2);
    ExpectIntEQ(X509_NAME_cmp(a, NULL), -2);
    ExpectIntEQ(X509_NAME_cmp(a, b), 0); /* self signed should be 0 */

    ExpectIntEQ(wolfSSL_X509_NAME_digest(NULL, NULL, NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_digest(a, NULL, NULL, NULL), 0);
#ifndef NO_SHA256
    ExpectIntEQ(wolfSSL_X509_NAME_digest(NULL, wolfSSL_EVP_sha256(), NULL,
        NULL), 0);
#endif
    ExpectIntEQ(wolfSSL_X509_NAME_digest(NULL, NULL, digest, NULL), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_digest(NULL, NULL, NULL, &digestSz), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_digest(a, NULL, digest,
        &digestSz), 0);
#ifndef NO_SHA256
    ExpectIntEQ(wolfSSL_X509_NAME_digest(NULL, wolfSSL_EVP_sha256(), digest,
        &digestSz), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_digest(a, wolfSSL_EVP_sha256(), NULL,
        &digestSz), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_digest(a, wolfSSL_EVP_sha256(), digest,
        NULL), 1);
    ExpectIntEQ(wolfSSL_X509_NAME_digest(a, wolfSSL_EVP_sha256(), digest,
        &digestSz), 1);
    ExpectTrue(digestSz == 32);
#endif
#endif /* OPENSSL_EXTRA */

    tmp = buf;
    ExpectIntGT((sz = i2d_X509_NAME((X509_NAME*)a, &tmp)), 0);
    if (sz > 0 && tmp == buf) {
        fprintf(stderr, "\nERROR - %s line %d failed with:", __FILE__,
            __LINE__);
        fprintf(stderr, " Expected pointer to be incremented\n");
        abort();
    }

#ifndef OPENSSL_EXTRA_X509_SMALL
    tmp = buf;
    ExpectNotNull(d2i_name = d2i_X509_NAME(NULL, &tmp, sz));
#endif

    /* if output parameter is NULL, should still return required size. */
    ExpectIntGT((sz = i2d_X509_NAME((X509_NAME*)b, NULL)), 0);
    /* retry but with the function creating a buffer */
    tmp = NULL;
    ExpectIntGT((sz = i2d_X509_NAME((X509_NAME*)b, &tmp)), 0);
    XFREE(tmp, NULL, DYNAMIC_TYPE_OPENSSL);
    tmp = NULL;

#ifdef WOLFSSL_CERT_NAME_ALL
    /* test for givenName and name */
    {
        WOLFSSL_X509_NAME_ENTRY* entry = NULL;
        WOLFSSL_X509_NAME_ENTRY empty;
        const byte gName[] = "test-given-name";
        const byte name[] = "test-name";

        XMEMSET(&empty, 0, sizeof(empty));

        ExpectNull(wolfSSL_X509_NAME_ENTRY_create_by_NID(NULL,
            NID_givenName, ASN_UTF8STRING, NULL, sizeof(gName)));
        ExpectNotNull(entry = wolfSSL_X509_NAME_ENTRY_create_by_NID(NULL,
            NID_givenName, ASN_UTF8STRING, gName, sizeof(gName)));
        ExpectNotNull(wolfSSL_X509_NAME_ENTRY_create_by_NID(&entry,
            NID_givenName, ASN_UTF8STRING, gName, sizeof(gName)));
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry(NULL         , NULL  , -1, 0),
            0);
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry((X509_NAME*)b, NULL  , -1, 0),
            0);
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry(NULL         , entry , -1, 0),
            0);
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry((X509_NAME*)b, &empty, -1, 0),
            0);
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry((X509_NAME*)b, entry , 99, 0),
            0);
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry((X509_NAME*)b, entry , -1, 0),
            1);
        wolfSSL_X509_NAME_ENTRY_free(entry);
        entry = NULL;

        ExpectNotNull(wolfSSL_X509_NAME_ENTRY_create_by_NID(&entry,
            NID_name, ASN_UTF8STRING, name, sizeof(name)));
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry((X509_NAME*)b, entry, -1, 0),
            1);
        wolfSSL_X509_NAME_ENTRY_free(entry);

        tmp = NULL;
        ExpectIntGT((sz = i2d_X509_NAME((X509_NAME*)b, &tmp)), 0);
        XFREE(tmp, NULL, DYNAMIC_TYPE_OPENSSL);
    }
#endif

    b = NULL;
    ExpectNull(X509_NAME_dup(NULL));
    ExpectNotNull(b = X509_NAME_dup((X509_NAME*)a));
#ifndef OPENSSL_EXTRA_X509_SMALL
    ExpectIntEQ(X509_NAME_cmp(a, b), 0);
#endif
    ExpectIntEQ(X509_NAME_entry_count(NULL), 0);
    ExpectIntEQ(X509_NAME_entry_count((X509_NAME*)b), 7);
    X509_NAME_free((X509_NAME*)b);
    ExpectNotNull(b = wolfSSL_X509_NAME_new());
    ExpectIntEQ(X509_NAME_entry_count((X509_NAME*)b), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_copy(NULL, NULL), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_X509_NAME_copy((X509_NAME*)a, NULL), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_X509_NAME_copy(NULL, (X509_NAME*)b), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_X509_NAME_copy((X509_NAME*)a, (X509_NAME*)b), 1);
    ExpectIntEQ(X509_NAME_entry_count((X509_NAME*)b), 7);
    X509_NAME_free((X509_NAME*)b);
    X509_NAME_free(d2i_name);
    d2i_name = NULL;
    X509_free(x509);

#ifndef OPENSSL_EXTRA_X509_SMALL
    /* test with an empty domain component */
    tmp = empty;
    sz  = sizeof(empty);
    ExpectNotNull(d2i_name = d2i_X509_NAME(NULL, &tmp, sz));
    ExpectIntEQ(X509_NAME_entry_count(d2i_name), 2);

    /* size of empty emailAddress will be 0 */
    tmp = buf;
    ExpectIntEQ(X509_NAME_get_text_by_NID(d2i_name, NID_emailAddress,
                (char*)tmp, sizeof(buf)), 0);

    /* should contain no organization name */
    tmp = buf;
    ExpectIntEQ(X509_NAME_get_text_by_NID(d2i_name, NID_organizationName,
                (char*)tmp, sizeof(buf)), -1);
    X509_NAME_free(d2i_name);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_NAME_hash(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && !defined(NO_SHA) && !defined(NO_BIO)
    BIO* bio = NULL;
    X509* x509 = NULL;
    X509_NAME* name = NULL;

    ExpectIntEQ(X509_NAME_hash(NULL), 0);
    ExpectNotNull(name = wolfSSL_X509_NAME_new_ex(NULL));
    ExpectIntEQ(X509_NAME_hash(name), 0);
    X509_NAME_free(name);

    ExpectNotNull(bio = BIO_new(BIO_s_file()));
    ExpectIntGT(BIO_read_filename(bio, svrCertFile), 0);
    ExpectNotNull(PEM_read_bio_X509(bio, &x509, NULL, NULL));
    ExpectIntEQ(X509_NAME_hash(X509_get_subject_name(x509)), 0x6903FF67);
    ExpectIntEQ(X509_NAME_hash(X509_get_issuer_name(x509)), 0xB59C2F94);
    X509_free(x509);
    BIO_free(bio);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_NAME_print_ex(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && \
     (defined(HAVE_STUNNEL) || defined(WOLFSSL_NGINX) || \
     defined(HAVE_LIGHTY) || defined(WOLFSSL_HAPROXY) || \
     defined(WOLFSSL_OPENSSH) || defined(HAVE_SBLIM_SFCB)))) && \
    !defined(NO_BIO) && !defined(NO_RSA)
    int memSz = 0;
    byte* mem = NULL;
    BIO* bio = NULL;
    BIO* membio = NULL;
    X509* x509 = NULL;
    X509_NAME* name = NULL;
    X509_NAME* empty = NULL;

    const char* expNormal  = "C=US, CN=wolfssl.com";
    const char* expEqSpace = "C = US, CN = wolfssl.com";
    const char* expReverse = "CN=wolfssl.com, C=US";
    const char* expRFC2253 = "CN=wolfssl.com,C=US";
    const char* expMultiline =
        "countryName               = US\n"
        "commonName                = wolfssl.com";
    const char* expMultilineInd =
        "  countryName               = US\n"
        "  commonName                = wolfssl.com";
    const char* expSemi = "C=US; CN=wolfssl.com";
    const char* expNoName = "US, wolfssl.com";
    const char* expLongName = "countryName=US, commonName=wolfssl.com";
    const char* expAligned = "C         =US, CN        =wolfssl.com";
    const char* expIndent = "   C=US, CN=wolfssl.com";

    const char* expNotEscaped = "C= US,+\"\\ , CN=#wolfssl.com<>;";
    const char* expNotEscapedRev = "CN=#wolfssl.com<>;, C= US,+\"\\ ";
    const char* expRFC2253Esc =
        "CN=\\#wolfssl.com\\<\\>\\;,C=\\ US\\,\\+\\\"\\\\\\ ";
    const char* expEscaped =
        "C=\\ US\\,\\+\\\"\\\\\\ , CN=\\#wolfssl.com\\<\\>\\;";
    const char* expEscapedComma =
        "C=\\ US\\,\\+\\\"\\\\\\ ,CN=\\#wolfssl.com\\<\\>\\;";
    const unsigned char valNul[] = "with\0null";
    const unsigned char expNul[] = "CN=with\0null";
    const char* expNulCtrl = "CN=with\\00null";
    const unsigned char valBs[] = "a\\b";
    const char* expBsCtrl = "CN=a\\\\b";
    const unsigned char valMsb[] = "\xC3\xA9";
    const char* expMsb = "CN=\\C3\\A9";
    const char* expSpace = "CN=\\ ";

    /* Test with real cert (svrCertFile) first */
    ExpectNotNull(bio = BIO_new(BIO_s_file()));
    ExpectIntGT(BIO_read_filename(bio, svrCertFile), 0);
    ExpectNotNull(PEM_read_bio_X509(bio, &x509, NULL, NULL));
    ExpectNotNull(name = X509_get_subject_name(x509));

    /* Test without flags */
    ExpectNotNull(membio = BIO_new(BIO_s_mem()));
    ExpectNotNull(empty = wolfSSL_X509_NAME_new());
    ExpectIntEQ(X509_NAME_print_ex(NULL, NULL, 0, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_print_ex(membio, NULL, 0, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_print_ex(NULL, name, 0, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_print_ex(membio, empty, 0, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, 0), WOLFSSL_SUCCESS);
    wolfSSL_X509_NAME_free(empty);
    BIO_free(membio);
    membio = NULL;

    /* Test flag: XN_FLAG_RFC2253 */
    ExpectNotNull(membio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                XN_FLAG_RFC2253), WOLFSSL_SUCCESS);
    BIO_free(membio);
    membio = NULL;

    /* Test flag: XN_FLAG_RFC2253 | XN_FLAG_DN_REV */
    ExpectNotNull(membio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                XN_FLAG_RFC2253 | XN_FLAG_DN_REV), WOLFSSL_SUCCESS);
    BIO_free(membio);
    membio = NULL;

    X509_free(x509);
    BIO_free(bio);
    name = NULL;

    /* Test with empty issuer cert empty-issuer-cert.pem.
     * See notes in certs/test/gen-testcerts.sh for how it was generated. */
    ExpectNotNull(bio = BIO_new(BIO_s_file()));
    ExpectIntGT(BIO_read_filename(bio, noIssuerCertFile), 0);
    ExpectNotNull(PEM_read_bio_X509(bio, &x509, NULL, NULL));
    ExpectNotNull(name = X509_get_subject_name(x509));

    ExpectNotNull(membio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, 0), WOLFSSL_SUCCESS);
    /* Should be empty string "" */
    ExpectIntEQ((memSz = BIO_get_mem_data(membio, &mem)), 0);

    BIO_free(membio);
    membio = NULL;
    X509_free(x509);
    BIO_free(bio);
    name = NULL;

    /* Test normal case without escaped characters */
    {
        /* Create name: "/C=US/CN=wolfssl.com" */
        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName",
                    MBSTRING_UTF8, (byte*)"US", 2, -1, 0),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, (byte*)"wolfssl.com", 11, -1, 0),
                    WOLFSSL_SUCCESS);

        /* Test without flags */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, 0), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expNormal));
        ExpectIntEQ(XSTRNCMP((char*)mem, expNormal, XSTRLEN(expNormal)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test with XN_FLAG_ONELINE which should enable XN_FLAG_SPC_EQ for
           spaces around '=' */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, XN_FLAG_ONELINE),
            WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expEqSpace));
        ExpectIntEQ(XSTRNCMP((char*)mem, expEqSpace, XSTRLEN(expEqSpace)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_RFC2253 - reversed, comma separated */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_RFC2253), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expRFC2253));
        ExpectIntEQ(XSTRNCMP((char*)mem, expRFC2253, XSTRLEN(expRFC2253)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_MULTILINE - one entry per line, long names
         * aligned, spaces around '=' */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, XN_FLAG_MULTILINE),
            WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expMultiline));
        ExpectIntEQ(XSTRNCMP((char*)mem, expMultiline, XSTRLEN(expMultiline)),
            0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_MULTILINE with indent - every line indented */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 2, XN_FLAG_MULTILINE),
            WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expMultilineInd));
        ExpectIntEQ(XSTRNCMP((char*)mem, expMultilineInd,
            XSTRLEN(expMultilineInd)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_SEP_SPLUS_SPC */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_SPLUS_SPC | ASN1_STRFLGS_ESC_2253 |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expSemi));
        ExpectIntEQ(XSTRNCMP((char*)mem, expSemi, XSTRLEN(expSemi)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_FN_NONE */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_NONE |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expNoName));
        ExpectIntEQ(XSTRNCMP((char*)mem, expNoName, XSTRLEN(expNoName)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_FN_LN */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_LN |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expLongName));
        ExpectIntEQ(XSTRNCMP((char*)mem, expLongName, XSTRLEN(expLongName)),
            0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_FN_SN | XN_FLAG_FN_ALIGN */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN | XN_FLAG_FN_ALIGN |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expAligned));
        ExpectIntEQ(XSTRNCMP((char*)mem, expAligned, XSTRLEN(expAligned)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test indent without XN_FLAG_SEP_MULTILINE - only the first line */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 3,
                    XN_FLAG_SEP_CPLUS_SPC | ASN1_STRFLGS_UTF8_CONVERT),
                    WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expIndent));
        ExpectIntEQ(XSTRNCMP((char*)mem, expIndent, XSTRLEN(expIndent)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_DN_REV - reversed */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_DN_REV), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expReverse));
        ExpectIntEQ(XSTRNCMP((char*)mem, expReverse, XSTRLEN(expReverse)), 0);
        BIO_free(membio);
        membio = NULL;

        X509_NAME_free(name);
        name = NULL;
    }

    /* Test RFC2253 characters are escaped with backslashes */
    {
        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName",
                    /* space at beginning and end, and: ,+"\ */
                    MBSTRING_UTF8, (byte*)" US,+\"\\ ", 8, -1, 0),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    /* # at beginning, and: <>;*/
                    MBSTRING_UTF8, (byte*)"#wolfssl.com<>;", 15, -1, 0),
                    WOLFSSL_SUCCESS);
        /* Test without flags */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, 0), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expNotEscaped));
        ExpectIntEQ(XSTRNCMP((char*)mem, expNotEscaped,
                    XSTRLEN(expNotEscaped)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_RFC2253 - reversed, escaped, comma separated */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_RFC2253), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expRFC2253Esc));
        ExpectIntEQ(XSTRNCMP((char*)mem, expRFC2253Esc,
            XSTRLEN(expRFC2253Esc)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_DN_REV - reversed but not escaped */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_DN_REV), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expNotEscapedRev));
        ExpectIntEQ(XSTRNCMP((char*)mem, expNotEscapedRev,
                    XSTRLEN(expNotEscapedRev)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: ASN1_STRFLGS_ESC_2253 - escaped but not reversed.
         * Flags as used by OpenVPN. */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN |
                    ASN1_STRFLGS_ESC_2253 | ASN1_STRFLGS_UTF8_CONVERT),
                    WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expEscaped));
        ExpectIntEQ(XSTRNCMP((char*)mem, expEscaped, XSTRLEN(expEscaped)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_RFC2253 without XN_FLAG_DN_REV - escaped but
         * not reversed */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_RFC2253 & ~XN_FLAG_DN_REV), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expEscapedComma));
        ExpectIntEQ(XSTRNCMP((char*)mem, expEscapedComma,
            XSTRLEN(expEscapedComma)), 0);
        BIO_free(membio);
        membio = NULL;

        X509_NAME_free(name);
        name = NULL;
    }

    /* Test NUL, control and non-ASCII bytes in values */
    {
        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, valNul, sizeof(valNul) - 1, -1, 0),
                    WOLFSSL_SUCCESS);

        /* Test without flags - NUL byte is written as is. OpenSSL falls
         * back to X509_NAME_print() here and escapes it. */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, 0), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, sizeof(expNul) - 1);
        ExpectIntEQ(XMEMCMP(mem, expNul, sizeof(expNul) - 1), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: ASN1_STRFLGS_ESC_2253 - NUL byte is written as is */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN |
                    ASN1_STRFLGS_ESC_2253 | ASN1_STRFLGS_UTF8_CONVERT),
                    WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, sizeof(expNul) - 1);
        ExpectIntEQ(XMEMCMP(mem, expNul, sizeof(expNul) - 1), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: ASN1_STRFLGS_ESC_CTRL - NUL byte is escaped */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | ASN1_STRFLGS_ESC_CTRL |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expNulCtrl));
        ExpectIntEQ(XSTRNCMP((char*)mem, expNulCtrl, XSTRLEN(expNulCtrl)), 0);
        BIO_free(membio);
        membio = NULL;

        X509_NAME_free(name);
        name = NULL;

        /* Backslash is escaped whenever any escaping is done */
        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, valBs, sizeof(valBs) - 1, -1, 0),
                    WOLFSSL_SUCCESS);
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | ASN1_STRFLGS_ESC_CTRL |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expBsCtrl));
        ExpectIntEQ(XSTRNCMP((char*)mem, expBsCtrl, XSTRLEN(expBsCtrl)), 0);
        BIO_free(membio);
        membio = NULL;
        X509_NAME_free(name);
        name = NULL;

        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, valMsb, sizeof(valMsb) - 1, -1, 0),
                    WOLFSSL_SUCCESS);

        /* Test without flags - non-ASCII bytes are written as is */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0, 0), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, 3 + sizeof(valMsb) - 1);
        ExpectIntEQ(XMEMCMP(mem + 3, valMsb, sizeof(valMsb) - 1), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: ASN1_STRFLGS_ESC_MSB - non-ASCII bytes are escaped */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | ASN1_STRFLGS_ESC_MSB |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expMsb));
        ExpectIntEQ(XSTRNCMP((char*)mem, expMsb, XSTRLEN(expMsb)), 0);
        BIO_free(membio);
        membio = NULL;

        /* Test flags: XN_FLAG_RFC2253 - includes ASN1_STRFLGS_ESC_MSB */
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_RFC2253), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expMsb));
        ExpectIntEQ(XSTRNCMP((char*)mem, expMsb, XSTRLEN(expMsb)), 0);
        BIO_free(membio);
        membio = NULL;
        X509_NAME_free(name);
        name = NULL;

        /* A lone space is both a leading and a trailing space */
        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, (const byte*)" ", 1, -1, 0),
                    WOLFSSL_SUCCESS);
        ExpectNotNull(membio = BIO_new(BIO_s_mem()));
        ExpectIntEQ(X509_NAME_print_ex(membio, name, 0,
                    XN_FLAG_SEP_CPLUS_SPC | ASN1_STRFLGS_ESC_2253 |
                    ASN1_STRFLGS_UTF8_CONVERT), WOLFSSL_SUCCESS);
        ExpectIntGE((memSz = BIO_get_mem_data(membio, &mem)), 0);
        ExpectIntEQ(memSz, XSTRLEN(expSpace));
        ExpectIntEQ(XSTRNCMP((char*)mem, expSpace, XSTRLEN(expSpace)), 0);
        BIO_free(membio);

        X509_NAME_free(name);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_NAME_ENTRY(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && defined(WOLFSSL_CERT_GEN)
    X509*      x509 = NULL;
#ifndef NO_BIO
    X509*      empty = NULL;
    BIO*       bio = NULL;
#endif
    X509_NAME* nm = NULL;
    X509_NAME_ENTRY* entry = NULL;
    WOLF_STACK_OF(WOLFSSL_X509_NAME_ENTRY)* entries = NULL;
    unsigned char cn[] = "another name to add";
#ifdef OPENSSL_ALL
    int i;
    int names_len = 0;
#endif

    ExpectNotNull(x509 =
            wolfSSL_X509_load_certificate_file(cliCertFile, SSL_FILETYPE_PEM));
#ifndef NO_BIO
    ExpectNotNull(empty = wolfSSL_X509_new());
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(PEM_write_bio_X509_AUX(NULL, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509_AUX(bio, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509_AUX(NULL, x509), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509_AUX(bio, empty), WOLFSSL_FAILURE);
    ExpectIntEQ(PEM_write_bio_X509_AUX(bio, x509), SSL_SUCCESS);
    {
        /* X509_AUX PEM uses the TRUSTED CERTIFICATE armor and round-trips */
        static const char trustedHdr[] =
            "-----BEGIN TRUSTED CERTIFICATE-----";
        char* pemData = NULL;
        long  pemSz = 0;
        X509* rt = NULL;

        ExpectIntGT(pemSz = BIO_get_mem_data(bio, &pemData), 0);
        ExpectNotNull(pemData);
        ExpectIntGT(pemSz, (long)XSTR_SIZEOF(trustedHdr));
        ExpectIntEQ(XMEMCMP(pemData, trustedHdr, XSTR_SIZEOF(trustedHdr)), 0);
        ExpectNotNull(rt = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL));
        X509_free(rt);
    }
    wolfSSL_X509_free(empty);
#endif

#ifdef WOLFSSL_CERT_REQ
    {
        X509_REQ* req = NULL;
#ifndef NO_BIO
        X509_REQ* emptyReq = NULL;
        BIO*      bReq = NULL;
#endif

        ExpectNotNull(req =
            wolfSSL_X509_load_certificate_file(cliCertFile, SSL_FILETYPE_PEM));
#ifndef NO_BIO
        ExpectNotNull(emptyReq = wolfSSL_X509_REQ_new());
        ExpectNotNull(bReq = BIO_new(BIO_s_mem()));
        ExpectIntEQ(PEM_write_bio_X509_REQ(NULL, NULL), WOLFSSL_FAILURE);
        ExpectIntEQ(PEM_write_bio_X509_REQ(bReq, NULL), WOLFSSL_FAILURE);
        ExpectIntEQ(PEM_write_bio_X509_REQ(NULL, req), WOLFSSL_FAILURE);
        ExpectIntEQ(PEM_write_bio_X509_REQ(bReq, emptyReq), WOLFSSL_FAILURE);
        ExpectIntEQ(PEM_write_bio_X509_REQ(bReq, req), SSL_SUCCESS);

        BIO_free(bReq);
        X509_REQ_free(emptyReq);
#endif
        X509_free(req);
    }
#endif

    ExpectNotNull(nm = X509_get_subject_name(x509));

    /* Test add entry */
    ExpectNotNull(entry = X509_NAME_ENTRY_create_by_NID(NULL, NID_commonName,
                0x0c, cn, (int)sizeof(cn)));
    ExpectIntEQ(X509_NAME_add_entry(nm, entry, -1, 0), SSL_SUCCESS);

    /* @TODO the internal name entry set value needs investigated for matching
     * behavior with OpenSSL. At the moment the getter function for the set
     * value is being tested only in that it succeeds in getting the internal
     * value. */
    ExpectIntGT(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 1)), 0);

#ifdef WOLFSSL_CERT_EXT
    ExpectIntEQ(X509_NAME_add_entry_by_txt(NULL, NULL, MBSTRING_UTF8,
        (byte*)"support@wolfssl.com", 19, -1, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(nm, NULL, MBSTRING_UTF8,
        (byte*)"support@wolfssl.com", 19, -1, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(NULL, "emailAddress", MBSTRING_UTF8,
        (byte*)"support@wolfssl.com", 19, -1, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(nm, "emailAddress", MBSTRING_UTF8,
        (byte*)"support@wolfssl.com", 19, -1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(nm, "commonName", MBSTRING_UTF8,
        (byte*)"wolfssl.com", 11, 0, 1), WOLFSSL_SUCCESS);
    ExpectNull(wolfSSL_X509_NAME_delete_entry(NULL, -1));
    ExpectNull(wolfSSL_X509_NAME_delete_entry(nm, -1));
    ExpectNotNull(wolfSSL_X509_NAME_delete_entry(nm, 0));
#endif
    X509_NAME_ENTRY_free(entry);
    entry = NULL;

#ifdef WOLFSSL_CERT_REQ
    {
        unsigned char srv_pkcs9p[] = "Server";
        unsigned char rfc822Mlbx[] = "support@wolfssl.com";
        unsigned char fvrtDrnk[] = "tequila";
        unsigned char* der = NULL;
        char* subject = NULL;

        ExpectIntEQ(X509_NAME_add_entry_by_NID(nm, NID_pkcs9_contentType,
            MBSTRING_ASC, srv_pkcs9p, -1, -1, 0), SSL_SUCCESS);

        ExpectIntEQ(X509_NAME_add_entry_by_NID(nm, NID_rfc822Mailbox,
            MBSTRING_ASC, rfc822Mlbx, -1, -1, 0), SSL_SUCCESS);

        ExpectIntEQ(X509_NAME_add_entry_by_NID(nm, NID_favouriteDrink,
            MBSTRING_ASC, fvrtDrnk, -1, -1, 0), SSL_SUCCESS);

        ExpectIntEQ(wolfSSL_i2d_X509_NAME(NULL, &der), BAD_FUNC_ARG);
        ExpectIntGT(wolfSSL_i2d_X509_NAME(nm, &der), 0);
        ExpectNotNull(der);

        ExpectNotNull(subject = X509_NAME_oneline(nm, NULL, 0));
        ExpectNotNull(XSTRSTR(subject, "rfc822Mailbox=support@wolfssl.com"));
        ExpectNotNull(XSTRSTR(subject, "favouriteDrink=tequila"));
        ExpectNotNull(XSTRSTR(subject, "contentType=Server"));
    #ifdef DEBUG_WOLFSSL
        if (subject != NULL) {
            fprintf(stderr, "\n\t%s\n", subject);
        }
    #endif
        XFREE(subject, 0, DYNAMIC_TYPE_OPENSSL);
        XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    }
#endif

    ExpectNull(entry = X509_NAME_ENTRY_create_by_txt(NULL, NULL, 0x0c, cn,
        (int)sizeof(cn)));
    /* Test add entry by text */
    ExpectNotNull(entry = X509_NAME_ENTRY_create_by_txt(NULL, "commonName",
                0x0c, cn, (int)sizeof(cn)));
    ExpectPtrEq(X509_NAME_ENTRY_create_by_txt(&entry, "commonName",
                0x0c, cn, (int)sizeof(cn)), entry);
    #if defined(OPENSSL_ALL) || defined(WOLFSSL_ASIO) \
    || defined(WOLFSSL_HAPROXY) || defined(WOLFSSL_NGINX)
    ExpectNull(X509_NAME_ENTRY_create_by_txt(&entry, "unknown",
                V_ASN1_UTF8STRING, cn, (int)sizeof(cn)));
    #endif
    ExpectIntEQ(X509_NAME_add_entry(nm, entry, -1, 0), SSL_SUCCESS);
    X509_NAME_ENTRY_free(entry);
    entry = NULL;

    /* Test add entry by NID */
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nm, NID_commonName, MBSTRING_UTF8,
                                       cn, -1, -1, 0), SSL_SUCCESS);

#ifdef OPENSSL_ALL
    /* stack of name entry */
    ExpectIntGT((names_len = sk_X509_NAME_ENTRY_num(nm->entries)), 0);
    for (i = 0; i < names_len; i++) {
        ExpectNotNull(entry = sk_X509_NAME_ENTRY_value(nm->entries, i));
    }
#endif

    ExpectNotNull(entries = wolfSSL_sk_X509_NAME_ENTRY_new(NULL));
    ExpectIntEQ(sk_X509_NAME_ENTRY_num(NULL), BAD_FUNC_ARG);
    ExpectIntEQ(sk_X509_NAME_ENTRY_num(entries), 0);
    ExpectNull(sk_X509_NAME_ENTRY_value(NULL, 0));
    ExpectNull(sk_X509_NAME_ENTRY_value(entries, 0));
    wolfSSL_sk_X509_NAME_ENTRY_free(entries);
#ifndef NO_BIO
    BIO_free(bio);
#endif
    X509_free(x509); /* free's nm */
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_NAME_ENTRY_get_object(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509 *x509 = NULL;
    X509_NAME* name = NULL;
    int idx = 0;
    X509_NAME_ENTRY *ne = NULL;
    ASN1_OBJECT *object = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_get_subject_name(x509));
    ExpectIntGE(X509_NAME_get_index_by_NID(NULL, NID_commonName, -1),
        BAD_FUNC_ARG);
    ExpectIntGE(idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1), 0);
    ExpectIntGE(idx = X509_NAME_get_index_by_NID(name, NID_commonName, -2), 0);

    ExpectNotNull(ne = X509_NAME_get_entry(name, idx));
    ExpectNull(X509_NAME_ENTRY_get_object(NULL));
    ExpectNotNull(object = X509_NAME_ENTRY_get_object(ne));

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

/* Test the name entries of the common attributes share read-only objects that
 * are the same as the objects made for their NIDs.
 */
int test_wolfSSL_X509_NAME_ENTRY_shared_object(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    !defined(NO_CERTS) && !defined(NO_ASN)
    static const int nids[] = {
        WC_NID_commonName, WC_NID_organizationName,
        WC_NID_organizationalUnitName, WC_NID_countryName,
        WC_NID_stateOrProvinceName, WC_NID_localityName, WC_NID_emailAddress,
        WC_NID_serialNumber, WC_NID_domainComponent
    };
    static const byte val[] = "wolfSSL";
    int valSz = (int)sizeof(val) - 1;
    WOLFSSL_X509_NAME* name = NULL;
    WOLFSSL_X509_NAME* name2 = NULL;
    WOLFSSL_X509_NAME_ENTRY* ne = NULL;
    WOLFSSL_ASN1_OBJECT* shared = NULL;
    WOLFSSL_ASN1_OBJECT* cn = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    char txt[2][64];
    size_t i;

    ExpectNotNull(name = wolfSSL_X509_NAME_new());
    ExpectNotNull(name2 = wolfSSL_X509_NAME_new());
    for (i = 0; EXPECT_SUCCESS() && (i < XELEM_CNT(nids)); i++) {
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_NID(name, nids[i],
            WOLFSSL_MBSTRING_UTF8, val, valSz, -1, 0), 1);
        ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_NID(name2, nids[i],
            WOLFSSL_MBSTRING_UTF8, val, valSz, -1, 0), 1);
        ExpectNotNull(shared = wolfSSL_X509_NAME_ENTRY_get_object(
            wolfSSL_X509_NAME_get_entry(name, (int)i)));
        /* The entries of all names share the attribute's object. */
        ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_get_object(
            wolfSSL_X509_NAME_get_entry(name2, (int)i)), shared);
        /* It is not freed with an entry. */
        ExpectIntEQ(shared->dynamic, 0);

        /* It is the same as the object made for the NID. */
        ExpectNotNull(obj = wolfSSL_OBJ_nid2obj(nids[i]));
        ExpectIntEQ(shared->nid, obj->nid);
        ExpectIntEQ(shared->type, obj->type);
        ExpectIntEQ(shared->grp, obj->grp);
        ExpectStrEQ(shared->sName, obj->sName);
        ExpectIntEQ(shared->objSz, obj->objSz);
        ExpectBufEQ(shared->obj, obj->obj, obj->objSz);
        /* The fields before d are set by position: one out of place shows
         * here. */
        ExpectPtrEq(shared->heap, obj->heap);
    #ifdef OPENSSL_EXTRA
        ExpectIntEQ(shared->ca, obj->ca);
        ExpectPtrEq(shared->pathlen, obj->pathlen);
    #endif
    #ifdef WOLFSSL_APACHE_HTTPD
        ExpectPtrEq(shared->gn, obj->gn);
    #endif
    #ifdef OPENSSL_EXTRA
        ExpectIntEQ(wolfSSL_OBJ_cmp(shared, obj), 0);
    #endif
        ExpectIntEQ(wolfSSL_OBJ_obj2txt(txt[0], sizeof(txt[0]), shared, 0),
            wolfSSL_OBJ_obj2txt(txt[1], sizeof(txt[1]), obj, 0));
        ExpectStrEQ(txt[0], txt[1]);
        wolfSSL_ASN1_OBJECT_free(obj);
        obj = NULL;
    }
    ExpectNotNull(cn = wolfSSL_X509_NAME_ENTRY_get_object(
        wolfSSL_X509_NAME_get_entry(name2, 0)));

    /* Freeing a shared object leaves it as it is. */
    wolfSSL_ASN1_OBJECT_free(shared);
    ExpectIntEQ(shared->nid, WC_NID_domainComponent);
    /* A copy of it is dynamic. */
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_dup(cn));
    ExpectIntNE(obj->dynamic & WOLFSSL_ASN1_DYNAMIC, 0);
    ExpectIntEQ(obj->nid, WC_NID_commonName);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(wolfSSL_OBJ_cmp(obj, cn), 0);
#endif
    wolfSSL_ASN1_OBJECT_free(obj);
    obj = NULL;

    /* Setting an entry to an attribute with no shared object gives the entry
     * an object of its own, rather than writing to the shared one. */
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_NID(name, WC_NID_title,
        WOLFSSL_MBSTRING_UTF8, val, valSz, 0, 0), 1);
    ExpectNotNull(obj = wolfSSL_X509_NAME_ENTRY_get_object(
        wolfSSL_X509_NAME_get_entry(name, 0)));
    ExpectIntEQ(obj->nid, WC_NID_title);
    ExpectIntNE(obj->dynamic & WOLFSSL_ASN1_DYNAMIC, 0);
    ExpectIntEQ(cn->nid, WC_NID_commonName);
    ExpectStrEQ(cn->sName, "CN");
    /* And back to the shared one, freeing the entry's own. */
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_NID(name, WC_NID_commonName,
        WOLFSSL_MBSTRING_UTF8, val, valSz, 0, 0), 1);
    ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_get_object(
        wolfSSL_X509_NAME_get_entry(name, 0)), cn);
    obj = NULL;

    /* The same when reusing an entry that is not in a name. */
    ExpectNotNull(ne = wolfSSL_X509_NAME_ENTRY_create_by_NID(NULL,
        WC_NID_commonName, WOLFSSL_MBSTRING_UTF8, val, valSz));
    ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_get_object(ne), cn);
    ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_create_by_NID(&ne, WC_NID_title,
        WOLFSSL_MBSTRING_UTF8, val, valSz), ne);
    ExpectNotNull(obj = wolfSSL_X509_NAME_ENTRY_get_object(ne));
    ExpectIntEQ(obj->nid, WC_NID_title);
    ExpectIntEQ(cn->nid, WC_NID_commonName);
    ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_create_by_NID(&ne, WC_NID_countryName,
        WOLFSSL_MBSTRING_UTF8, (const byte*)"US", 2), ne);
    ExpectIntEQ(wolfSSL_X509_NAME_ENTRY_get_object(ne)->nid,
        WC_NID_countryName);
    wolfSSL_X509_NAME_ENTRY_free(ne);
    ne = NULL;
    obj = NULL;

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    {
        WOLFSSL_X509* x509 = NULL;
        WOLFSSL_X509_NAME* subject = NULL;
        WOLFSSL_X509_NAME* dup = NULL;
        int idx = -1;

        /* A certificate's names use the shared objects too. The CA is
         * self-signed so its issuer and subject have the same attributes. */
        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(caCertFile,
            WOLFSSL_FILETYPE_PEM));
        ExpectNotNull(subject = wolfSSL_X509_get_subject_name(x509));
        ExpectIntGE(idx = wolfSSL_X509_NAME_get_index_by_NID(subject,
            WC_NID_commonName, -1), 0);
        ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_get_object(
            wolfSSL_X509_NAME_get_entry(subject, idx)), cn);
        ExpectIntEQ(wolfSSL_X509_NAME_get_index_by_OBJ(subject, cn, -1), idx);
        ExpectIntGE(idx = wolfSSL_X509_NAME_get_index_by_NID(
            wolfSSL_X509_get_issuer_name(x509), WC_NID_commonName, -1), 0);
        ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_get_object(
            wolfSSL_X509_NAME_get_entry(wolfSSL_X509_get_issuer_name(x509),
            idx)), cn);
        ExpectNotNull(dup = wolfSSL_X509_NAME_dup(subject));
        ExpectIntGE(idx = wolfSSL_X509_NAME_get_index_by_NID(dup,
            WC_NID_commonName, -1), 0);
        ExpectPtrEq(wolfSSL_X509_NAME_ENTRY_get_object(
            wolfSSL_X509_NAME_get_entry(dup, idx)), cn);
        wolfSSL_X509_NAME_free(dup);
        wolfSSL_X509_free(x509);
    }
#endif

    wolfSSL_X509_NAME_free(name2);
    wolfSSL_X509_NAME_free(name);
#endif
    return EXPECT_RESULT();
}

/* X509_NAME_oneline() must escape the '/' RDN separator and the '+'
 * multi-valued RDN separator when they appear inside an attribute value,
 * similar to OpenSSL 3 (wolfSSL also escapes '\' itself).
 *
 * Otherwise a single attribute whose value contains them (CN="foo/O=bar")
 * renders byte-identical to a name made of several attributes (CN=foo, O=bar)
 * and the two are indistinguishable to callers that compare the one-line form
 * (wolfSSL/wolfssl#11392).
 */
int test_wolfSSL_X509_NAME_oneline_escape(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_STATIC_MEMORY)
    X509_NAME* nameA = NULL;    /* one RDN:  CN="foo/O=bar"           */
    X509_NAME* nameB = NULL;    /* two RDNs: CN=foo, O=bar            */
    X509_NAME* namePlus = NULL; /* one RDN:  CN="a+b"                 */
    X509_NAME* nameBackslash = NULL; /* one RDN:  CN="a\+b"           */
    X509_NAME* nameTrail = NULL; /* two RDNs: CN="foo\", O=bar        */
    X509_NAME* nameLong = NULL; /* one RDN:  CN=<399 +'s>             */
    static byte longName[400];
    char* onelineA = NULL;
    char* onelineB = NULL;
    char* onelinePlus = NULL;
    char* onelineBackslash = NULL;
    char* onelineTrail = NULL;
    char* onelineLong = NULL;
    const char* expA = "/CN=foo\\/O=bar";
    const char* expB = "/CN=foo/O=bar";
    const char* expPlus = "/CN=a\\+b";
    const char* expBackslash = "/CN=a\\\\\\+b";
    const char* expTrail = "/CN=foo\\\\/O=bar";

    /* load characters into long name */
    XMEMSET((char*)longName, '+', sizeof(longName) - 1);

    ExpectNotNull(nameA = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameA, NID_commonName,
        MBSTRING_UTF8, (const byte*)"foo/O=bar", 9, -1, 0), WOLFSSL_SUCCESS);

    ExpectNotNull(nameB = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameB, NID_commonName,
        MBSTRING_UTF8, (const byte*)"foo", 3, -1, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameB, NID_organizationName,
        MBSTRING_UTF8, (const byte*)"bar", 3, -1, 0), WOLFSSL_SUCCESS);

    ExpectNotNull(namePlus = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(namePlus, NID_commonName,
        MBSTRING_UTF8, (const byte*)"a+b", 3, -1, 0), WOLFSSL_SUCCESS);

    ExpectNotNull(nameBackslash = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameBackslash,
                NID_commonName, MBSTRING_UTF8,
                (const byte*)"a\\+b", 4, -1, 0), WOLFSSL_SUCCESS);

    ExpectNotNull(nameTrail = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameTrail, NID_commonName,
        MBSTRING_UTF8, (const byte*)"foo\\", 4, -1, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameTrail, NID_organizationName,
        MBSTRING_UTF8, (const byte*)"bar", 3, -1, 0), WOLFSSL_SUCCESS);

    ExpectNotNull(nameLong = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(nameLong, NID_commonName,
                MBSTRING_UTF8, longName, sizeof(longName) - 1, -1, 0),
                WOLFSSL_SUCCESS);

    /* Names built from entries. Sanity check first: a name without special
     * characters in its values is rendered as before. */
    ExpectNotNull(onelineB = X509_NAME_oneline(nameB, NULL, 0));
    ExpectStrEQ(onelineB, expB);

    /* A '/' inside a value is escaped and the two names differ. */
    ExpectNotNull(onelineA = X509_NAME_oneline(nameA, NULL, 0));
    ExpectStrEQ(onelineA, expA);
    ExpectIntNE(X509_NAME_cmp(nameA, nameB), 0);

    /* A '+' inside a value is escaped. */
    ExpectNotNull(onelinePlus = X509_NAME_oneline(namePlus, NULL, 0));
    ExpectStrEQ(onelinePlus, expPlus);

    /* A backslash in a value is data, not an escape: CN="a\+b" must not
     * render or compare the same as CN="a+b". */
    ExpectNotNull(onelineBackslash =
            X509_NAME_oneline(nameBackslash, NULL, 0));
    ExpectStrEQ(onelineBackslash, expBackslash);
    ExpectIntNE(X509_NAME_cmp(namePlus, nameBackslash), 0);

    /* A trailing backslash must not escape the following separator. */
    ExpectNotNull(onelineTrail = X509_NAME_oneline(nameTrail, NULL, 0));
    ExpectStrEQ(onelineTrail, expTrail);
    ExpectIntNE(X509_NAME_cmp(nameA, nameTrail), 0);

    /* Every character of the long value is escaped. */
    ExpectNotNull(onelineLong = X509_NAME_oneline(nameLong, NULL, 0));
    if (EXPECT_SUCCESS()) {
        int i;
        int len;
        const char* val = onelineLong + XSTRLEN("/CN=");

        ExpectIntEQ(XSTRNCMP(onelineLong, "/CN=", XSTRLEN("/CN=")), 0);
        len = (int)XSTRLEN(val);
        ExpectIntEQ(len, (int)(sizeof(longName) - 1) * 2);
        for (i = 0; EXPECT_SUCCESS() && (i + 1 < len); i += 2) {
            ExpectIntEQ(val[i], '\\');
            ExpectIntEQ(val[i + 1], '+');
        }
    }

    /* A duplicated name has its one-line form rebuilt from the raw entry
     * values, so it must come out identical and not be escaped twice. */
    {
        X509_NAME* orig[] = {
            nameA,
            nameB,
            namePlus,
            nameBackslash,
            nameTrail,
            nameLong,
        };
        int origSz = (int)(sizeof(orig) / sizeof(orig[0]));
        int i;

        for (i = 0; i < origSz; i++) {
            X509_NAME* dup = NULL;
            X509_NAME* dupDup = NULL;
            char* origLine = NULL;
            char* dupLine = NULL;

            ExpectNotNull(dup = X509_NAME_dup(orig[i]));
            ExpectNotNull(dupDup = X509_NAME_dup(dup));
            ExpectNotNull(origLine = X509_NAME_oneline(orig[i], NULL, 0));
            ExpectNotNull(dupLine = X509_NAME_oneline(dupDup, NULL, 0));
            ExpectStrEQ(dupLine, origLine);
            ExpectIntEQ(X509_NAME_cmp(orig[i], dup), 0);
            ExpectIntEQ(X509_NAME_cmp(orig[i], dupDup), 0);

            XFREE(dupLine, NULL, DYNAMIC_TYPE_OPENSSL);
            XFREE(origLine, NULL, DYNAMIC_TYPE_OPENSSL);
            X509_NAME_free(dupDup);
            X509_NAME_free(dup);
        }
    }
#if defined(WOLFSSL_CERT_GEN) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(NO_ASN_TIME) && defined(USE_CERT_BUFFERS_2048)
    /* Names parsed from a certificate, as in the report: the flat string is
     * produced by the certificate parser, not by the entry functions. */
    {
        X509_NAME* names[4];
        const char* exp[4];
        char* certOneline[4] = { NULL, NULL, NULL, NULL };
        EVP_PKEY* priv = NULL;
        EVP_PKEY* pub = NULL;
        const unsigned char* keyPt = client_key_der_2048;
        const unsigned char* pubPt = client_keypub_der_2048;
        int i;

        names[0] = nameA;
        names[1] = nameB;
        names[2] = nameBackslash;
        names[3] = nameTrail;
        exp[0] = expA;
        exp[1] = expB;
        exp[2] = expBackslash;
        exp[3] = expTrail;

        ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &keyPt,
            (long)sizeof_client_key_der_2048));
        ExpectNotNull(pub = wolfSSL_d2i_PUBKEY(NULL, &pubPt,
            (long)sizeof_client_keypub_der_2048));

        for (i = 0; i < 4; i++) {
            X509* x509 = NULL;
            X509* parsed = NULL;
            const unsigned char* der = NULL;
            int derSz = 0;
            DecodedCert dCert;

            ExpectNotNull(x509 = X509_new());
            ExpectIntNE(X509_set_version(x509, 2L), 0);
            ExpectIntEQ(X509_set_subject_name(x509, names[i]),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(X509_set_issuer_name(x509, names[i]),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(X509_set_pubkey(x509, pub), WOLFSSL_SUCCESS);
            ExpectIntGT(X509_sign(x509, priv, EVP_sha256()), 0);

            ExpectNotNull(der = wolfSSL_X509_get_der(x509, &derSz));

            /* The parser's own flat subject string. This is what a build
             * without OPENSSL_EXTRA hands to X509_NAME_oneline(); with
             * OPENSSL_EXTRA the X509's copy is rebuilt from the entries. */
            if ((der != NULL) && (derSz > 0)) {
                wc_InitDecodedCert(&dCert, der, (word32)derSz, NULL);
                ExpectIntEQ(wc_ParseCert(&dCert, CERT_TYPE, NO_VERIFY, NULL),
                    0);
                ExpectStrEQ(dCert.subject, exp[i]);
                ExpectStrEQ(dCert.issuer, exp[i]);
                wc_FreeDecodedCert(&dCert);
            }

            /* Re-parse the signed encoding so the subject comes from the
             * certificate parser rather than from the entries set above. */
            ExpectNotNull(parsed = d2i_X509(NULL, &der, derSz));
            ExpectNotNull(certOneline[i] = X509_NAME_oneline(
                X509_get_subject_name(parsed), NULL, 0));
            ExpectStrEQ(certOneline[i], exp[i]);

            X509_free(parsed);
            X509_free(x509);
        }

        /* The structurally different subjects must not collide with the
         * single RDN CN="foo/O=bar". */
        if (certOneline[0] != NULL && certOneline[1] != NULL) {
            ExpectIntNE(XSTRCMP(certOneline[0], certOneline[1]), 0);
        }
        if (certOneline[0] != NULL && certOneline[3] != NULL) {
            ExpectIntNE(XSTRCMP(certOneline[0], certOneline[3]), 0);
        }

        for (i = 0; i < 4; i++) {
            XFREE(certOneline[i], NULL, DYNAMIC_TYPE_OPENSSL);
        }
        EVP_PKEY_free(pub);
        EVP_PKEY_free(priv);
    }
#endif

    XFREE(onelinePlus, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(onelineBackslash, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(onelineTrail, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(onelineA, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(onelineB, NULL, DYNAMIC_TYPE_OPENSSL);
    XFREE(onelineLong, NULL, DYNAMIC_TYPE_OPENSSL);
    X509_NAME_free(namePlus);
    X509_NAME_free(nameBackslash);
    X509_NAME_free(nameTrail);
    X509_NAME_free(nameLong);
    X509_NAME_free(nameA);
    X509_NAME_free(nameB);
#endif
    return EXPECT_RESULT();
}

/* Embedded NUL in a name entry value is escaped by X509_NAME_oneline(). */
int test_wolfSSL_X509_NAME_oneline_embedded_nul(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    static const unsigned char nulCn[] = {
        'a', 'd', 'm', 'i', 'n', 0x00, '.', 'e', 'v', 'i', 'l', '.', 'c', 'o',
        'm'
    };
    static const unsigned char plainCn[] = "admin";
    /* Literal "\x00", not a NUL. */
    static const unsigned char litCn[] = "admin\\x00.evil.com";
    static const unsigned char country[] = "US";
    static const unsigned char org[] = "Corp";
    X509_NAME* legit = NULL;
    X509_NAME* spoof = NULL;
    X509_NAME* escaped = NULL;
    /* oneline() does not allocate under WOLFSSL_STATIC_MEMORY. */
    char legitBuf[64];
    char spoofBuf[64];
    char escapedBuf[64];
    char* legitLine = NULL;
    char* spoofLine = NULL;
    char* escapedLine = NULL;

    ExpectNotNull(legit = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(legit, NID_countryName,
        V_ASN1_PRINTABLESTRING, country, 2, -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(legit, NID_commonName,
        V_ASN1_UTF8STRING, plainCn, 5, -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(legit, NID_organizationName,
        V_ASN1_UTF8STRING, org, 4, -1, 0), 1);

    ExpectNotNull(spoof = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(spoof, NID_countryName,
        V_ASN1_PRINTABLESTRING, country, 2, -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(spoof, NID_commonName,
        V_ASN1_UTF8STRING, nulCn, (int)sizeof(nulCn), -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(spoof, NID_organizationName,
        V_ASN1_UTF8STRING, org, 4, -1, 0), 1);

    ExpectNotNull(legitLine = X509_NAME_oneline(legit, legitBuf,
        (int)sizeof(legitBuf)));
    ExpectNotNull(spoofLine = X509_NAME_oneline(spoof, spoofBuf,
        (int)sizeof(spoofBuf)));
    ExpectStrEQ(legitLine, "/C=US/CN=admin/O=Corp");
    ExpectStrNE(spoofLine, legitLine);
    ExpectStrEQ(spoofLine, "/C=US/CN=admin\\x00.evil.com/O=Corp");
    ExpectNotNull(XSTRSTR(spoofLine, ".evil.com"));
    ExpectIntNE(X509_NAME_cmp(legit, spoof), 0);

    /* Backslash is escaped, so a literal "\x00" differs from a NUL. */
    ExpectNotNull(escaped = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(escaped, NID_countryName,
        V_ASN1_PRINTABLESTRING, country, 2, -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(escaped, NID_commonName,
        V_ASN1_UTF8STRING, litCn, (int)sizeof(litCn) - 1, -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(escaped, NID_organizationName,
        V_ASN1_UTF8STRING, org, 4, -1, 0), 1);

    ExpectNotNull(escapedLine = X509_NAME_oneline(escaped, escapedBuf,
        (int)sizeof(escapedBuf)));
    ExpectStrNE(escapedLine, spoofLine);
    ExpectStrEQ(escapedLine, "/C=US/CN=admin\\\\x00.evil.com/O=Corp");
    ExpectIntNE(X509_NAME_cmp(escaped, spoof), 0);

#if !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048)
    /* The certificate parser's flat subject escapes the NUL too. The subject
     * CN "www.wolfssl.com" is overwritten in place with a value of the same
     * length; the signature is not checked. */
    {
        static const byte cnHdr[] = {
            0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f
        };
        byte der[sizeof_server_cert_der_2048];
        DecodedCert dCert;
        word32 i;
        int seen = 0;

        XMEMCPY(der, server_cert_der_2048, sizeof(der));
        /* Issuer CN first, subject CN second. */
        for (i = 0; i + sizeof(cnHdr) + sizeof(nulCn) <= sizeof(der); i++) {
            if ((XMEMCMP(der + i, cnHdr, sizeof(cnHdr)) == 0) &&
                    (++seen == 2)) {
                XMEMCPY(der + i + sizeof(cnHdr), nulCn, sizeof(nulCn));
                break;
            }
        }
        ExpectIntEQ(seen, 2);

        wc_InitDecodedCert(&dCert, der, (word32)sizeof(der), NULL);
        ExpectIntEQ(wc_ParseCert(&dCert, CERT_TYPE, NO_VERIFY, NULL), 0);
        ExpectNotNull(XSTRSTR(dCert.subject, "/CN=admin\\x00.evil.com/"));
        wc_FreeDecodedCert(&dCert);
    }
#endif

    X509_NAME_free(legit);
    X509_NAME_free(spoof);
    X509_NAME_free(escaped);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && !defined(NO_CERTS)
/* Return the string tag following the attribute OID 2.5.4.<attr>. */
static int test_x509_name_attr_tag(const byte* der, int sz, byte attr)
{
    int i;

    for (i = 0; i + 5 < sz; i++) {
        if ((der[i] == ASN_OBJECT_ID) && (der[i + 1] == 3) &&
                (der[i + 2] == 0x55) && (der[i + 3] == 0x04) &&
                (der[i + 4] == attr)) {
            return der[i + 5];
        }
    }
    return -1;
}

static int test_x509_name_der(const char* serial, byte* der, int derSz)
{
    X509_NAME* name;
    unsigned char* p = der;
    int sz = -1;

    name = X509_NAME_new();
    if ((name != NULL) &&
        (X509_NAME_add_entry_by_NID(name, NID_countryName, MBSTRING_UTF8,
            (const unsigned char*)"US", -1, -1, 0) == 1) &&
        (X509_NAME_add_entry_by_NID(name, NID_organizationName,
            MBSTRING_UTF8, (const unsigned char*)"Example", -1, -1, 0) == 1) &&
        (X509_NAME_add_entry_by_NID(name, NID_serialNumber, MBSTRING_UTF8,
            (const unsigned char*)serial, -1, -1, 0) == 1) &&
    #ifdef WOLFSSL_CERT_NAME_ALL
        (X509_NAME_add_entry_by_NID(name, NID_dnQualifier, MBSTRING_UTF8,
            (const unsigned char*)"dq-1", -1, -1, 0) == 1) &&
    #endif
        (i2d_X509_NAME(name, NULL) <= derSz)) {
        sz = i2d_X509_NAME(name, &p);
    }
    X509_NAME_free(name);
    return sz;
}
#endif

int test_wolfSSL_X509_NAME_printable_attrs(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && !defined(NO_CERTS)
    static const byte utf8Name[] = {
        0x30, 0x1E, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
        0x0C, 0x02, 'U', 'S', 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55,
        0x04, 0x05, 0x0C, 0x06, 'S', 'N', '-', '0', '0', '1'
    };
    byte der[256];
    byte in[sizeof(utf8Name)];
    unsigned char* p = in;
    unsigned char* out = der;
    X509_NAME* name = NULL;
    X509_NAME* copy = NULL;
    int sz = 0;

    /* MBSTRING_UTF8 still gives PrintableString where RFC 5280 requires it. */
    ExpectIntGT(sz = test_x509_name_der("SN-0001", der, (int)sizeof(der)), 0);
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_COUNTRY_NAME),
        ASN_PRINTABLE_STRING);
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_SERIAL_NUMBER),
        ASN_PRINTABLE_STRING);
#ifdef WOLFSSL_CERT_NAME_ALL
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_DNQUALIFIER),
        ASN_PRINTABLE_STRING);
#endif
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_ORG_NAME),
        ASN_UTF8STRING);

    /* '_' is outside the PrintableString set, so the value stays UTF8. */
    ExpectIntGT(sz = test_x509_name_der("SN_0001", der, (int)sizeof(der)), 0);
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_SERIAL_NUMBER),
        ASN_UTF8STRING);

    /* add_entry_by_txt, then a UTF8 CN reusing the deleted C slot. */
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "C", MBSTRING_UTF8,
        (const unsigned char*)"DE", -1, -1, 0), 1);
    ExpectIntGT(sz = i2d_X509_NAME(name, &out), 0);
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_COUNTRY_NAME),
        ASN_PRINTABLE_STRING);
    ExpectNotNull(X509_NAME_delete_entry(name, 0));
    ExpectIntEQ(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_UTF8,
        (const unsigned char*)"M\xC3\xBCller", -1, -1, 0), 1);
    out = der;
    ExpectIntGT(sz = i2d_X509_NAME(name, &out), 0);
    ExpectIntEQ(test_x509_name_attr_tag(der, sz, ASN_COMMON_NAME),
        ASN_UTF8STRING);
    X509_NAME_free(name);
    name = NULL;

    /* A decoded or copied name keeps its UTF8String C and serialNumber. */
    XMEMCPY(in, utf8Name, sizeof(utf8Name));
    ExpectNotNull(name = d2i_X509_NAME(NULL, &p, sizeof(utf8Name)));
    out = der;
    ExpectIntEQ(i2d_X509_NAME(name, &out), (int)sizeof(utf8Name));
    ExpectBufEQ(der, utf8Name, sizeof(utf8Name));
    ExpectNotNull(copy = X509_NAME_dup(name));
    out = der;
    ExpectIntEQ(i2d_X509_NAME(copy, &out), (int)sizeof(utf8Name));
    ExpectBufEQ(der, utf8Name, sizeof(utf8Name));
    X509_NAME_free(copy);
    X509_NAME_free(name);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_HAVE_OOM) && defined(OPENSSL_EXTRA) && \
    !defined(NO_CERTS) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_SMALL_STACK)
#define TEST_I2D_X509_NAME_OOM
static int i2d_x509_name_oom_op(int failAt)
{
    X509_NAME* name = X509_NAME_new();
    unsigned char* der = NULL;
    int ret = 0;

    if (name != NULL && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
            (const unsigned char*)"wolfSSL", 7, -1, 0) == 1) {
        test_oom_arm(failAt);
        ret = i2d_X509_NAME(name, &der);
        test_oom_arm(0);
    }
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    X509_NAME_free(name);
    return ret > 0;
}
#endif

/* Every failed allocation while encoding a name is reported and leaks
 * nothing. */
int test_i2d_X509_NAME_oom(void)
{
    EXPECT_DECLS;
#ifdef TEST_I2D_X509_NAME_OOM
    ExpectIntGT(test_oom_sweep(i2d_x509_name_oom_op, 16), 0);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
/* organizationIdentifier, 2.5.4.97: not an attribute the parser knows. */
static const byte test_x509_name_oid_orgid[] = { 0x55, 0x04, 0x61 };

/* Append an RDN of one attribute to the contents of a name. */
static int test_x509_name_add_rdn(byte* der, int idx, const byte* oid,
    int oidSz, byte tag, const char* val, int valSz)
{
    der[idx++] = ASN_SET | ASN_CONSTRUCTED;
    der[idx++] = (byte)(oidSz + valSz + 6);
    der[idx++] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    der[idx++] = (byte)(oidSz + valSz + 4);
    der[idx++] = ASN_OBJECT_ID;
    der[idx++] = (byte)oidSz;
    XMEMCPY(der + idx, oid, (size_t)oidSz);
    idx += oidSz;
    der[idx++] = tag;
    der[idx++] = (byte)valSz;
    XMEMCPY(der + idx, val, (size_t)valSz);
    return idx + valSz;
}

/* Decode CN=svc followed by an attribute, unless oid is NULL. The encoding is
 * put in der, which must hold 128 bytes, and its length in derSz. */
static X509_NAME* test_x509_name_with_attr(const byte* oid, int oidSz, byte tag,
    const char* val, int valSz, byte* der, int* derSz)
{
    static const byte cnOid[] = { 0x55, 0x04, 0x03 };
    unsigned char* p = der;
    int idx = 2;

    idx = test_x509_name_add_rdn(der, idx, cnOid, (int)sizeof(cnOid),
        ASN_UTF8STRING, "svc", 3);
    if (oid != NULL) {
        idx = test_x509_name_add_rdn(der, idx, oid, oidSz, tag, val, valSz);
    }
    der[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    der[1] = (byte)(idx - 2);
    *derSz = idx;

    return d2i_X509_NAME(NULL, &p, idx);
}
#endif

/* Title and description are encoded with their OIDs when added by NID. Values
 * are encoded with their length: they may have a NUL in them. */
int test_wolfSSL_X509_NAME_title_description(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    static const struct {
        byte oid[3];
        int nid;
    } attr[] = {
        { { 0x55, 0x04, 0x03 }, NID_commonName },
        { { 0x55, 0x04, 0x0C }, NID_title },
        { { 0x55, 0x04, 0x0D }, NID_description }
    };
    static const struct {
        const char* val;
        int sz;
    } value[] = {
        { "Dr", 2 }, { "A", 1 }, { "A\0B", 3 }, { "\0B", 2 }
    };
    X509_NAME* decoded = NULL;
    X509_NAME* built = NULL;
    byte der[128];
    int derSz = 0;
    int i;
    int j;
#ifdef WOLFSSL_CERT_GEN
    byte out[128];
    unsigned char* p;
#endif
#ifndef NO_SHA
    unsigned long hash[XELEM_CNT(attr) * XELEM_CNT(value)];
    int k;

    XMEMSET(hash, 0, sizeof(hash));
#endif

    for (i = 0; i < (int)(XELEM_CNT(attr) * XELEM_CNT(value)); i++) {
        const char* val = value[i % (int)XELEM_CNT(value)].val;
        int valSz = value[i % (int)XELEM_CNT(value)].sz;

        j = i / (int)XELEM_CNT(value);
        ExpectNotNull(decoded = test_x509_name_with_attr(attr[j].oid, 3,
            ASN_UTF8STRING, val, valSz, der, &derSz));
        ExpectNotNull(built = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_NID(built, NID_commonName,
            MBSTRING_UTF8, (const unsigned char*)"svc", 3, -1, 0), 1);
        ExpectIntEQ(X509_NAME_add_entry_by_NID(built, attr[j].nid,
            MBSTRING_UTF8, (const unsigned char*)val, valSz, -1, 0), 1);
        ExpectIntEQ(X509_NAME_cmp(decoded, built), 0);
    #ifndef NO_SHA
        ExpectTrue((hash[i] = X509_NAME_hash(built)) != 0);
        ExpectTrue(X509_NAME_hash(decoded) == hash[i]);
        for (k = 0; k < i; k++) {
            ExpectTrue(hash[k] != hash[i]);
        }
    #endif
    #ifdef WOLFSSL_CERT_GEN
        p = out;
        ExpectIntEQ(i2d_X509_NAME(built, &p), derSz);
        ExpectBufEQ(out, der, derSz);
        p = out;
        ExpectIntEQ(i2d_X509_NAME(decoded, &p), derSz);
        ExpectBufEQ(out, der, derSz);
    #endif
        X509_NAME_free(built);
        built = NULL;
        X509_NAME_free(decoded);
        decoded = NULL;
    }
#endif
    return EXPECT_RESULT();
}

/* The count of unused bits isn't part of a BIT STRING value. */
int test_wolfSSL_X509_NAME_bit_string(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    static const byte uniqueIdOid[] = { 0x55, 0x04, 0x2D };
    /* organizationalUnitName, organizationIdentifier, emailAddress and
     * domainComponent. */
    static const struct {
        byte oid[10];
        int sz;
    } other[] = {
        { { 0x55, 0x04, 0x0B }, 3 },
        { { 0x55, 0x04, 0x61 }, 3 },
        { { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01 }, 9 },
        { { 0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19 }, 10 }
    };
    static const byte val[] = { 0x00, 0x01, 0xA5 };
    X509_NAME* name = NULL;
    X509_NAME_ENTRY* entry = NULL;
    ASN1_STRING* str = NULL;
    byte der[128];
    int derSz = 0;
    int i;

    ExpectNotNull(name = test_x509_name_with_attr(uniqueIdOid,
        (int)sizeof(uniqueIdOid), ASN_BIT_STRING, (const char*)val,
        (int)sizeof(val), der, &derSz));
    ExpectIntEQ(X509_NAME_entry_count(name), 2);
    ExpectIntEQ(X509_NAME_get_index_by_NID(name, NID_x500UniqueIdentifier, -1),
        1);
    ExpectNotNull(entry = X509_NAME_get_entry(name, 1));
    ExpectNotNull(str = X509_NAME_ENTRY_get_data(entry));
    ExpectIntEQ(ASN1_STRING_type(str), V_ASN1_BIT_STRING);
    ExpectIntEQ(ASN1_STRING_length(str), (int)sizeof(val) - 1);
    ExpectBufEQ(ASN1_STRING_get0_data(str), val + 1, (int)sizeof(val) - 1);
    X509_NAME_free(name);
    name = NULL;

    /* Not byte aligned, empty and for other attributes. */
    ExpectNull(name = test_x509_name_with_attr(uniqueIdOid,
        (int)sizeof(uniqueIdOid), ASN_BIT_STRING, "\x04\xA0", 2, der, &derSz));
    X509_NAME_free(name);
    name = NULL;
#ifndef WOLFSSL_NO_ASN_STRICT
    ExpectNull(name = test_x509_name_with_attr(uniqueIdOid,
        (int)sizeof(uniqueIdOid), ASN_BIT_STRING, "\0", 1, der, &derSz));
    X509_NAME_free(name);
    name = NULL;
#endif
    for (i = 0; i < (int)XELEM_CNT(other); i++) {
        ExpectNull(name = test_x509_name_with_attr(other[i].oid, other[i].sz,
            ASN_BIT_STRING, (const char*)val, (int)sizeof(val), der, &derSz));
        X509_NAME_free(name);
        name = NULL;
    }
#endif
    return EXPECT_RESULT();
}

/* An attribute the parser doesn't know is part of the name. */
int test_wolfSSL_X509_NAME_unknown_attr(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    static const byte titleOid[] = { 0x55, 0x04, 0x0C };
    static const byte descOid[] = { 0x55, 0x04, 0x0D };
    /* Not in the arc of the attribute types and ending as title does. */
    static const byte notTitleOid[] = { 0x55, 0x1D, 0x0C };
    static const byte otherOid[] = { 0x55, 0x04, 0x62 };
    static const byte shortOid[] = { 0x55, 0x04 };
    /* CN=svc and 2.5.4.97=AAA in one SET. */
    byte multiDer[] = {
        0x30, 0x1A, 0x31, 0x18,
        0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x03, 0x73, 0x76, 0x63,
        0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x61, 0x0C, 0x03, 0x41, 0x41, 0x41
    };
    unsigned char* pMulti = multiDer;
    /* Only known to the parser with WOLFSSL_CERT_NAME_ALL. */
    static const struct {
        byte oid[3];
        int nid;
        const char* text;
    } nameAll[] = {
        { { 0x55, 0x04, 0x29 }, NID_name, "/CN=svc/2.5.4.41=Jo" },
        { { 0x55, 0x04, 0x2A }, NID_givenName, "/CN=svc/2.5.4.42=Jo" },
        { { 0x55, 0x04, 0x2B }, NID_initials, "/CN=svc/2.5.4.43=Jo" },
        { { 0x55, 0x04, 0x2E }, NID_dnQualifier, "/CN=svc/2.5.4.46=Jo" }
    };
    int i;
    /* 1.3.6.1.4.1.99999.1.<8 arcs of 4294983>.1 and .2: 85 characters. */
    byte longOid[] = {
        0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01,
        0x82, 0x86, 0x92, 0x47, 0x82, 0x86, 0x92, 0x47,
        0x82, 0x86, 0x92, 0x47, 0x82, 0x86, 0x92, 0x47,
        0x82, 0x86, 0x92, 0x47, 0x82, 0x86, 0x92, 0x47,
        0x82, 0x86, 0x92, 0x47, 0x82, 0x86, 0x92, 0x47, 0x01
    };
    /* 2.25.<arc of more than 32 bits>. */
    byte uuidOid[] = { 0x69, 0x90, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    X509_NAME* a = NULL;
    X509_NAME* b = NULL;
    X509_NAME* none = NULL;
    X509_NAME* copy = NULL;
    X509_NAME_ENTRY* entry = NULL;
    X509_NAME_ENTRY* noObj = NULL;
    ASN1_OBJECT* obj = NULL;
    byte der[128];
    byte noneDer[128];
    char buf[160];
    int derSz = 0;
    int noneSz = 0;
#ifdef WOLFSSL_CERT_GEN
    byte out[128];
    unsigned char* p;
#endif
#ifndef NO_BIO
    BIO* bio = NULL;
    int len;
#endif

    ExpectNotNull(none = test_x509_name_with_attr(NULL, 0, 0, NULL, 0, noneDer,
        &noneSz));
    ExpectNotNull(b = test_x509_name_with_attr(test_x509_name_oid_orgid, 3,
        ASN_UTF8STRING, "BBB", 3, der, &derSz));
    ExpectNotNull(a = test_x509_name_with_attr(test_x509_name_oid_orgid, 3,
        ASN_UTF8STRING, "AAA", 3, der, &derSz));

    /* Names differing only in the attribute are different names. */
    ExpectIntNE(X509_NAME_cmp(a, b), 0);
    ExpectIntNE(X509_NAME_cmp(a, none), 0);
    ExpectIntEQ(X509_NAME_entry_count(a), 2);
    ExpectIntEQ(X509_NAME_entry_count(none), 1);
#ifndef NO_SHA
    /* Values from OpenSSL. */
    ExpectTrue(X509_NAME_hash(a) == 0x258cc2ceUL);
    ExpectTrue(X509_NAME_hash(b) == 0xa185924dUL);
    ExpectTrue(X509_NAME_hash(none) == 0x1f16b1b4UL);
#endif

    /* Printed with the OID as the type. */
    ExpectNotNull(X509_NAME_oneline(a, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "/CN=svc/2.5.4.97=AAA");
#ifdef XSNPRINTF
    ExpectNotNull(wolfSSL_X509_get_name_oneline(a, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "CN=svc, 2.5.4.97=AAA");
    ExpectNotNull(wolfSSL_X509_get_name_oneline(a, buf, 21));
    ExpectNull(wolfSSL_X509_get_name_oneline(a, buf, 20));
#endif
#ifndef NO_BIO
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
    ExpectIntEQ(X509_NAME_print_ex(bio, a, 0, XN_FLAG_FN_SN), 1);
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntGT(len = BIO_read(bio, buf, (int)sizeof(buf) - 1), 0);
    ExpectStrEQ(buf, "CN=svc, 2.5.4.97=AAA");
    ExpectIntEQ(X509_NAME_print_ex(bio, a, 0, XN_FLAG_FN_LN), 1);
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntGT(len = BIO_read(bio, buf, (int)sizeof(buf) - 1), 0);
    ExpectStrEQ(buf, "commonName=svc, 2.5.4.97=AAA");
    (void)len;
#endif

    /* The entry has the OID but no NID. */
    ExpectNotNull(entry = X509_NAME_get_entry(a, 1));
    ExpectNotNull(obj = X509_NAME_ENTRY_get_object(entry));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 8);
    ExpectStrEQ(buf, "2.5.4.97");
    ExpectIntEQ(OBJ_obj2nid(obj), NID_undef);
    ExpectIntEQ(X509_NAME_get_index_by_OBJ(a, obj, -1), 1);
    ExpectIntLT(X509_NAME_get_index_by_OBJ(a, obj, 1), 0);
    ExpectIntLT(X509_NAME_get_index_by_OBJ(none, obj, -1), 0);
    /* Same length but different, and different length. */
    ExpectNotNull(copy = test_x509_name_with_attr(otherOid, 3, ASN_UTF8STRING,
        "AAA", 3, noneDer, &noneSz));
    ExpectIntLT(X509_NAME_get_index_by_OBJ(copy, obj, -1), 0);
    X509_NAME_free(copy);
    copy = NULL;
    ExpectNotNull(copy = test_x509_name_with_attr(longOid, (int)sizeof(longOid),
        ASN_UTF8STRING, "AAA", 3, noneDer, &noneSz));
    ExpectIntLT(X509_NAME_get_index_by_OBJ(copy, obj, -1), 0);
    X509_NAME_free(copy);
    copy = NULL;
    ExpectIntLT(X509_NAME_get_index_by_NID(a, NID_undef, -1), 0);
    ExpectIntLT(X509_NAME_get_text_by_NID(a, NID_undef, buf, (int)sizeof(buf)),
        0);
    obj = NULL;

    /* Copies keep it. */
    ExpectNotNull(copy = X509_NAME_dup(a));
    ExpectIntEQ(X509_NAME_cmp(a, copy), 0);
    ExpectIntEQ(X509_NAME_entry_count(copy), 2);
    ExpectNotNull(X509_NAME_ENTRY_get_object(X509_NAME_get_entry(copy, 1)));
#ifdef WOLFSSL_CERT_GEN
    p = out;
    ExpectIntEQ(i2d_X509_NAME(a, &p), derSz);
    ExpectBufEQ(out, der, derSz);
    p = out;
    ExpectIntEQ(i2d_X509_NAME(copy, &p), derSz);
    ExpectBufEQ(out, der, derSz);
#endif
    X509_NAME_free(copy);
    copy = NULL;

    /* An entry without a NID or an OID isn't added and changes nothing. */
    ExpectIntEQ(X509_NAME_add_entry(none, entry, -1, 0), 1);
    ExpectIntEQ(X509_NAME_cmp(a, none), 0);
    ExpectNotNull(noObj = X509_NAME_ENTRY_new());
    ExpectNotNull(X509_NAME_ENTRY_create_by_NID(&noObj, NID_undef,
        MBSTRING_UTF8, (const unsigned char*)"x", 1));
    ExpectIntEQ(X509_NAME_add_entry(none, noObj, -1, 0), 0);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(none, NID_undef, MBSTRING_UTF8,
        (const unsigned char*)"x", 1, -1, 0), 0);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(none, NID_commonName, MBSTRING_UTF8,
        NULL, 0, -1, 0), 0);
    ExpectIntEQ(X509_NAME_entry_count(none), 2);
    ExpectIntEQ(X509_NAME_cmp(a, none), 0);
    X509_NAME_ENTRY_free(noObj);
    X509_NAME_free(b);
    b = NULL;
    X509_NAME_free(a);
    a = NULL;

    /* Kept when not the first attribute of a relative name. */
    ExpectNotNull(a = d2i_X509_NAME(NULL, &pMulti,
        (long)sizeof(multiDer)));
    ExpectIntEQ(X509_NAME_entry_count(a), 2);
    ExpectNotNull(X509_NAME_oneline(a, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "/CN=svc/2.5.4.97=AAA");
    X509_NAME_free(a);
    a = NULL;

    /* A value with a NUL is kept whole, as is a PrintableString. */
    ExpectNotNull(a = test_x509_name_with_attr(test_x509_name_oid_orgid, 3,
        ASN_UTF8STRING, "A\0B", 3, der, &derSz));
    ExpectNotNull(b = test_x509_name_with_attr(test_x509_name_oid_orgid, 3,
        CTC_PRINTABLE, "A\0C", 3, der, &derSz));
    ExpectIntNE(X509_NAME_cmp(a, b), 0);
#ifdef XSNPRINTF
    ExpectNotNull(wolfSSL_X509_get_name_oneline(a, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "CN=svc, 2.5.4.97=A");
#endif
#ifdef WOLFSSL_CERT_GEN
    p = out;
    ExpectIntEQ(i2d_X509_NAME(b, &p), derSz);
    ExpectBufEQ(out, der, derSz);
#endif
    X509_NAME_free(b);
    b = NULL;
    X509_NAME_free(a);
    a = NULL;

    /* OIDs too long for an object's short name, different at the end. */
    ExpectNotNull(a = test_x509_name_with_attr(longOid, (int)sizeof(longOid),
        ASN_UTF8STRING, "AAA", 3, der, &derSz));
    longOid[sizeof(longOid) - 1] = 2;
    ExpectNotNull(b = test_x509_name_with_attr(longOid, (int)sizeof(longOid),
        ASN_UTF8STRING, "AAA", 3, der, &derSz));
    ExpectIntNE(X509_NAME_cmp(a, b), 0);
    X509_NAME_free(b);
    b = NULL;
#ifdef WOLFSSL_CERT_GEN
    /* The string type is kept with an OID outside of the attribute types. */
    ExpectNotNull(b = test_x509_name_with_attr(longOid, (int)sizeof(longOid),
        CTC_PRINTABLE, "AAA", 3, der, &derSz));
    p = out;
    ExpectIntEQ(i2d_X509_NAME(b, &p), derSz);
    ExpectBufEQ(out, der, derSz);
    X509_NAME_free(b);
    b = NULL;
#endif
    X509_NAME_free(a);
    a = NULL;

    /* OIDs that can't be put in dotted form. */
    ExpectNotNull(a = test_x509_name_with_attr(uuidOid, (int)sizeof(uuidOid),
        ASN_UTF8STRING, "AAA", 3, der, &derSz));
    ExpectNotNull(X509_NAME_oneline(a, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "/CN=svc/#6990808080808001=AAA");
    uuidOid[sizeof(uuidOid) - 1] = 2;
    ExpectNotNull(b = test_x509_name_with_attr(uuidOid, (int)sizeof(uuidOid),
        ASN_UTF8STRING, "AAA", 3, der, &derSz));
    ExpectIntNE(X509_NAME_cmp(a, b), 0);
    X509_NAME_free(b);
    b = NULL;
    X509_NAME_free(a);
    a = NULL;

    ExpectNull(a = test_x509_name_with_attr(shortOid, (int)sizeof(shortOid),
        ASN_UTF8STRING, "AAA", 3, der, &derSz));
    X509_NAME_free(a);
    a = NULL;
    ExpectNotNull(a = test_x509_name_with_attr(notTitleOid,
        (int)sizeof(notTitleOid), ASN_UTF8STRING, "Dr", 2, der, &derSz));
    ExpectIntLT(X509_NAME_get_index_by_NID(a, NID_title, -1), 0);
    X509_NAME_free(a);
    a = NULL;

    /* Only have a NID and aren't stored by the parser. */
    ExpectNotNull(a = test_x509_name_with_attr(titleOid, (int)sizeof(titleOid),
        ASN_UTF8STRING, "Dr", 2, der, &derSz));
    ExpectIntEQ(X509_NAME_get_index_by_NID(a, NID_title, -1), 1);
    ExpectNotNull(X509_NAME_oneline(a, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "/CN=svc/title=Dr");
#ifdef WOLFSSL_CERT_GEN
    p = out;
    ExpectIntEQ(i2d_X509_NAME(a, &p), derSz);
    ExpectBufEQ(out, der, derSz);
#endif
    ExpectNotNull(b = test_x509_name_with_attr(descOid, (int)sizeof(descOid),
        ASN_UTF8STRING, "Dr", 2, der, &derSz));
    ExpectIntNE(X509_NAME_cmp(a, b), 0);
#ifndef NO_BIO
    ExpectIntEQ(X509_NAME_print_ex(bio, b, 0, XN_FLAG_FN_SN), 1);
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntGT(len = BIO_read(bio, buf, (int)sizeof(buf) - 1), 0);
    ExpectStrEQ(buf, "CN=svc, description=Dr");
    BIO_free(bio);
#endif
    X509_NAME_free(b);
    X509_NAME_free(a);
    X509_NAME_free(none);

    for (i = 0; i < (int)(sizeof(nameAll) / sizeof(nameAll[0])); i++) {
        a = NULL;
        ExpectNotNull(a = test_x509_name_with_attr(nameAll[i].oid, 3,
            ASN_UTF8STRING, "Jo", 2, der, &derSz));
    #ifdef WOLFSSL_CERT_NAME_ALL
        ExpectIntEQ(X509_NAME_get_index_by_NID(a, nameAll[i].nid, -1), 1);
    #else
        ExpectIntLT(X509_NAME_get_index_by_NID(a, nameAll[i].nid, -1), 0);
        ExpectNotNull(X509_NAME_oneline(a, buf, (int)sizeof(buf)));
        ExpectStrEQ(buf, nameAll[i].text);
    #endif
    #ifdef WOLFSSL_CERT_GEN
        p = out;
        ExpectIntEQ(i2d_X509_NAME(a, &p), derSz);
        ExpectBufEQ(out, der, derSz);
    #endif
        X509_NAME_free(a);
    }
#endif
    return EXPECT_RESULT();
}

/* The NID, encoding and value of decoded attributes are their own. */
int test_wolfSSL_X509_NAME_attr_encoding(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    /* 1.3.6.1.4.1.99999.1.18404.133: has the same OID sum as commonName. */
    static const byte sumOid[] = {
        0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01, 0x81, 0x8F, 0x64,
        0x81, 0x05
    };
    /* jurisdictionCountryName: has a NID but no wolfSSL id. */
    static const byte joiOid[] = {
        0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3C, 0x02, 0x01, 0x03
    };
    X509_NAME* name = NULL;
    X509_NAME* copy = NULL;
    ASN1_OBJECT* obj = NULL;
    byte der[160];
    char buf[80];
    int derSz = 0;
#ifdef WOLFSSL_CERT_GEN
    byte out[160];
    unsigned char* p;
#endif
#if WC_CTC_NAME_SIZE == 64
    char val[118];
    unsigned char* in;
    int i;
#endif

    ExpectNotNull(name = test_x509_name_with_attr(sumOid, (int)sizeof(sumOid),
        ASN_UTF8STRING, "admin", 5, der, &derSz));
    ExpectNotNull(obj = X509_NAME_ENTRY_get_object(X509_NAME_get_entry(name,
        1)));
    ExpectIntEQ(OBJ_obj2nid(obj), NID_undef);
    ExpectIntGT(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 0), 0);
    ExpectStrEQ(buf, "1.3.6.1.4.1.99999.1.18404.133");
    X509_NAME_free(name);
    name = NULL;

    ExpectNotNull(name = test_x509_name_with_attr(joiOid, (int)sizeof(joiOid),
        CTC_PRINTABLE, "US", 2, der, &derSz));
#if defined(WOLFSSL_ASN_TEMPLATE) || defined(WOLFSSL_CERT_EXT)
    ExpectIntEQ(X509_NAME_get_index_by_NID(name,
        WC_NID_jurisdictionCountryName, -1), 1);
#endif
    ExpectNotNull(copy = X509_NAME_dup(name));
    ExpectIntEQ(X509_NAME_cmp(name, copy), 0);
#ifdef WOLFSSL_CERT_GEN
    p = out;
    ExpectIntEQ(i2d_X509_NAME(name, &p), derSz);
    ExpectBufEQ(out, der, derSz);
    p = out;
    ExpectIntEQ(i2d_X509_NAME(copy, &p), derSz);
    ExpectBufEQ(out, der, derSz);
#endif
    X509_NAME_free(copy);
    X509_NAME_free(name);
    name = NULL;

#ifdef XSNPRINTF
    /* Each entry of a repeated attribute is printed with its own value. */
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(name, NID_organizationalUnitName,
        MBSTRING_UTF8, (const unsigned char*)"A", 1, -1, 0), 1);
    ExpectIntEQ(X509_NAME_add_entry_by_NID(name, NID_organizationalUnitName,
        MBSTRING_UTF8, (const unsigned char*)"B", 1, -1, 0), 1);
    ExpectNotNull(wolfSSL_X509_get_name_oneline(name, buf, (int)sizeof(buf)));
    ExpectStrEQ(buf, "OU=A, OU=B");
    X509_NAME_free(name);
    name = NULL;
#endif

#if WC_CTC_NAME_SIZE == 64
    /* RDNs of 128 bytes, the most that can be encoded, and 129 bytes. */
    XMEMSET(val, 'v', sizeof(val));
    for (i = 117; i <= 118; i++) {
        derSz = test_x509_name_add_rdn(der, 3, test_x509_name_oid_orgid, 3,
            ASN_UTF8STRING, val, i);
        der[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
        der[1] = 0x81;
        der[2] = (byte)(derSz - 3);
        in = der;
        ExpectNotNull(name = d2i_X509_NAME(NULL, &in, derSz));
    #ifndef NO_SHA
        ExpectIntEQ(X509_NAME_hash(name) != 0, i == 117);
    #endif
    #ifdef WOLFSSL_CERT_GEN
        p = out;
        if (i == 117) {
            ExpectIntEQ(i2d_X509_NAME(name, &p), derSz);
            ExpectBufEQ(out, der, derSz);
        }
        else {
            ExpectIntLT(i2d_X509_NAME(name, &p), 0);
        }
    #endif
        X509_NAME_free(name);
        name = NULL;
    }
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_HAVE_OOM) && defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
static int test_x509_name_attr_oom(const byte* oid, int failAt)
{
    X509_NAME* name;
    X509_NAME* copy = NULL;
    byte der[128];
    int derSz = 0;

    test_oom_arm(failAt);
    name = test_x509_name_with_attr(oid, 3, ASN_UTF8STRING, "AAA", 3, der,
        &derSz);
    if (name != NULL) {
        copy = X509_NAME_dup(name);
    }
    test_oom_arm(0);
    X509_NAME_free(name);
    X509_NAME_free(copy);
    return copy != NULL;
}

static int test_x509_name_unknown_attr_oom_op(int failAt)
{
    return test_x509_name_attr_oom(test_x509_name_oid_orgid, failAt);
}

/* Not known to the parser but has a NID. */
static int test_x509_name_title_oom_op(int failAt)
{
    static const byte titleOid[] = { 0x55, 0x04, 0x0C };

    return test_x509_name_attr_oom(titleOid, failAt);
}
#endif

/* Every failed allocation while decoding and copying is reported. */
int test_wolfSSL_X509_NAME_unknown_attr_oom(void)
{
    EXPECT_DECLS;
#if defined(TEST_HAVE_OOM) && defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    ExpectIntGT(test_oom_sweep(test_x509_name_unknown_attr_oom_op, 100), 0);
    ExpectIntGT(test_oom_sweep(test_x509_name_title_oom_op, 100), 0);
#endif
    return EXPECT_RESULT();
}

/* The number of entries and the length of the text. */
int test_wolfSSL_X509_NAME_unknown_attr_limits(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    /* RDNs of 38 bytes in a SEQUENCE with a two byte length. */
    byte der[4 + (WC_MAX_NAME_ENTRIES + 1) * 38];
    char val[27];
    unsigned char* p;
    X509_NAME* name = NULL;
    char* str = NULL;
    int idx = 4;
    int fullSz = 0;
    int i;

    XMEMSET(val, 'v', sizeof(val));
    for (i = 0; i < WC_MAX_NAME_ENTRIES + 1; i++) {
        fullSz = idx - 4;
        idx = test_x509_name_add_rdn(der, idx, test_x509_name_oid_orgid, 3,
            ASN_UTF8STRING, val, (int)sizeof(val));
    }
    ExpectIntEQ(idx, (int)sizeof(der));
    der[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    der[1] = 0x82;

    der[2] = (byte)(fullSz >> 8);
    der[3] = (byte)fullSz;
    p = der;
    ExpectNotNull(name = d2i_X509_NAME(NULL, &p, fullSz + 4));
    ExpectIntEQ(X509_NAME_entry_count(name), WC_MAX_NAME_ENTRIES);
#if defined(XSNPRINTF) && !defined(WOLFSSL_STATIC_MEMORY)
    /* "2.5.4.97=" and the value of each, with ", " between. */
    ExpectNotNull(str = wolfSSL_X509_get_name_oneline(name, NULL, 0));
    ExpectIntEQ(XSTRLEN(str), WC_MAX_NAME_ENTRIES * (9 + 27 + 2) - 2);
    XFREE(str, NULL, DYNAMIC_TYPE_OPENSSL);
#endif
    (void)str;
    X509_NAME_free(name);
    name = NULL;

    /* One more than fits is an error rather than left out of the name. */
    der[2] = (byte)((fullSz + 38) >> 8);
    der[3] = (byte)(fullSz + 38);
    p = der;
    ExpectNull(name = d2i_X509_NAME(NULL, &p, fullSz + 38 + 4));
    X509_NAME_free(name);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && !defined(NO_CERTS) && \
    defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256) && \
    !defined(NO_SHA256) && !defined(NO_ASN_TIME) && !defined(USER_TIME) && \
    !defined(TIME_OVERRIDES)
static X509* test_x509_name_sign_cert(X509_NAME* subject, X509_NAME* issuer,
    EVP_PKEY* key)
{
    X509* x509 = X509_new();

    if ((x509 == NULL) || (X509_set_subject_name(x509, subject) != 1) ||
            (X509_set_issuer_name(x509, issuer) != 1) ||
            (X509_set_pubkey(x509, key) != 1) ||
            (X509_gmtime_adj(X509_getm_notBefore(x509), 0) == NULL) ||
            (X509_gmtime_adj(X509_getm_notAfter(x509), 86400) == NULL) ||
            (X509_sign(x509, key, EVP_sha256()) <= 0)) {
        X509_free(x509);
        x509 = NULL;
    }
    return x509;
}
#endif

/* An issuer whose name differs only in the attribute isn't the issuer. */
int test_wolfSSL_X509_NAME_unknown_attr_issuer(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && !defined(NO_CERTS) && \
    defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256) && \
    !defined(NO_SHA256) && !defined(NO_ASN_TIME) && !defined(USER_TIME) && \
    !defined(TIME_OVERRIDES)
    const unsigned char* pKey = ecc_clikey_der_256;
    EVP_PKEY* key = NULL;
    X509_NAME* a = NULL;
    X509_NAME* b = NULL;
    X509_NAME* leafName = NULL;
    X509* caA = NULL;
    X509* caB = NULL;
    X509* leaf = NULL;
    byte der[128];
    int derSz = 0;

    ExpectNotNull(a = test_x509_name_with_attr(test_x509_name_oid_orgid, 3,
        ASN_UTF8STRING, "AAA", 3, der, &derSz));
    ExpectNotNull(b = test_x509_name_with_attr(test_x509_name_oid_orgid, 3,
        ASN_UTF8STRING, "BBB", 3, der, &derSz));
    ExpectNotNull(leafName = test_x509_name_with_attr(NULL, 0, 0, NULL, 0, der,
        &derSz));
    ExpectNotNull(key = d2i_PrivateKey(EVP_PKEY_EC, NULL, &pKey,
        sizeof_ecc_clikey_der_256));
    ExpectNotNull(caA = test_x509_name_sign_cert(a, a, key));
    ExpectNotNull(caB = test_x509_name_sign_cert(b, b, key));
    ExpectNotNull(leaf = test_x509_name_sign_cert(leafName, a, key));

    /* The generated certificate has the attribute. */
    ExpectIntEQ(X509_NAME_cmp(X509_get_subject_name(caA), a), 0);
    ExpectIntEQ(X509_NAME_cmp(X509_get_issuer_name(leaf), a), 0);

    ExpectIntEQ(X509_check_issued(caA, leaf), X509_V_OK);
    ExpectIntEQ(X509_check_issued(caB, leaf),
        X509_V_ERR_SUBJECT_ISSUER_MISMATCH);
    ExpectIntEQ(X509_check_issued(leaf, leaf),
        X509_V_ERR_SUBJECT_ISSUER_MISMATCH);

    X509_free(leaf);
    X509_free(caB);
    X509_free(caA);
    EVP_PKEY_free(key);
    X509_NAME_free(leafName);
    X509_NAME_free(b);
    X509_NAME_free(a);
#endif
    return EXPECT_RESULT();
}

/* The names of a certificate, with only the small X509 API needed. */
int test_wolfSSL_X509_NAME_unknown_attr_cert(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    !defined(NO_CERTS) && defined(HAVE_ECC) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_STATIC_MEMORY)
    /* Self-signed, CN=svc and 2.5.4.97=AAA. */
    static const byte cert[] = {
        0x30, 0x82, 0x01, 0x20, 0x30, 0x81, 0xc6, 0x02, 0x01, 0x01, 0x30, 0x0a,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1c,
        0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x03, 0x73,
        0x76, 0x63, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x61, 0x0c,
        0x03, 0x41, 0x41, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32,
        0x32, 0x34, 0x31, 0x39, 0x31, 0x30, 0x33, 0x34, 0x5a, 0x17, 0x0d, 0x33,
        0x36, 0x31, 0x32, 0x32, 0x31, 0x31, 0x39, 0x31, 0x30, 0x33, 0x34, 0x5a,
        0x30, 0x1c, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
        0x03, 0x73, 0x76, 0x63, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04,
        0x61, 0x0c, 0x03, 0x41, 0x41, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xda, 0x03, 0xc8,
        0xc9, 0xf8, 0x0c, 0xbb, 0xb5, 0x33, 0x4b, 0x80, 0x9a, 0xcc, 0xd5, 0x95,
        0x1d, 0x0d, 0x6f, 0x4d, 0xce, 0x3a, 0xd4, 0xed, 0x63, 0xe6, 0xcb, 0x84,
        0xb2, 0x02, 0x74, 0x06, 0xa1, 0xea, 0x45, 0x02, 0xd8, 0xc7, 0xff, 0xe2,
        0x0a, 0xc2, 0xbc, 0x02, 0x02, 0x03, 0x4c, 0x1e, 0xd9, 0x36, 0xb3, 0x2e,
        0xa8, 0x96, 0xf1, 0x20, 0x6e, 0x95, 0x07, 0x9b, 0xb5, 0xd8, 0xdc, 0x23,
        0x4c, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
        0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xaa, 0x55, 0x2a,
        0x45, 0x2e, 0x16, 0xf2, 0x1d, 0x19, 0x4c, 0x77, 0x66, 0x3b, 0x7e, 0x5e,
        0x5e, 0xad, 0xac, 0x4e, 0xae, 0xb1, 0x4d, 0xa0, 0xf4, 0x73, 0x07, 0x89,
        0x74, 0xcb, 0x1c, 0x3f, 0xb5, 0x02, 0x21, 0x00, 0x84, 0xe0, 0xaa, 0xe8,
        0x6f, 0x44, 0xdb, 0xe4, 0x41, 0x78, 0x31, 0x95, 0x2f, 0xfc, 0xc4, 0x65,
        0x7a, 0xed, 0xc0, 0x67, 0x0c, 0x8b, 0x1c, 0xc7, 0xd4, 0xd9, 0xf9, 0x86,
        0xa4, 0xf5, 0x1f, 0x99
    };
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    char* str = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_d2i(NULL, cert, (int)sizeof(cert)));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(x509));
    ExpectNotNull(str = wolfSSL_X509_NAME_oneline(name, NULL, 0));
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(wolfSSL_X509_NAME_entry_count(name), 2);
    ExpectStrEQ(str, "/CN=svc/2.5.4.97=AAA");
#else
    /* Only OPENSSL_EXTRA keeps an attribute without a NID. */
    ExpectIntEQ(wolfSSL_X509_NAME_entry_count(name), 1);
    ExpectStrEQ(str, "/CN=svc");
#endif
    XFREE(str, NULL, DYNAMIC_TYPE_OPENSSL);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}
