/* test_ossl_x509.c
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
#include <wolfssl/openssl/x509v3.h>
#include <wolfssl/openssl/pem.h>
#include <wolfssl/internal.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_x509.h>

/* RFC 9525 sec. 6.3 rejects a wildcard that is not the complete left-most
 * label; RFC 6125 sec. 6.4.3 rule 3 matched one. */
#ifdef WOLFSSL_ALLOW_PARTIAL_WILDCARDS
    #define PARTIAL_WILDCARD_OK 1
#else
    #define PARTIAL_WILDCARD_OK 0
#endif

int test_x509_get_key_id(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509 *x509 = NULL;
    const ASN1_STRING* str = NULL;
    byte* keyId = NULL;
    byte keyIdData[32];
    int len;

    ExpectNotNull(x509 = wolfSSL_X509_new());
    len = (int)sizeof(keyIdData);
    ExpectNull(wolfSSL_X509_get_subjectKeyID(x509, NULL, NULL));
    ExpectNull(wolfSSL_X509_get_subjectKeyID(x509, keyIdData, &len));
    ExpectNull(wolfSSL_X509_get_authorityKeyID(x509, NULL, NULL));
    ExpectNull(wolfSSL_X509_get_authorityKeyID(x509, keyIdData, &len));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = X509_load_certificate_file(cliCertFile,
        WOLFSSL_FILETYPE_PEM));

    ExpectNotNull(str = X509_get0_subject_key_id(x509));
    ExpectNull(wolfSSL_X509_get_subjectKeyID(NULL, NULL, NULL));
    ExpectNotNull(keyId = wolfSSL_X509_get_subjectKeyID(x509, NULL, NULL));
    ExpectBufEQ(keyId, ASN1_STRING_data((ASN1_STRING*)str),
            ASN1_STRING_length(str));
    ExpectNotNull(keyId = wolfSSL_X509_get_subjectKeyID(x509, keyIdData, NULL));
    ExpectBufEQ(keyId, ASN1_STRING_data((ASN1_STRING*)str),
            ASN1_STRING_length(str));
    len = (int)sizeof(keyIdData);
    ExpectNotNull(keyId = wolfSSL_X509_get_subjectKeyID(x509, NULL, &len));
    ExpectBufEQ(keyId, ASN1_STRING_data((ASN1_STRING*)str),
            ASN1_STRING_length(str));
    ExpectNotNull(wolfSSL_X509_get_subjectKeyID(x509, keyIdData, &len));
    ExpectIntEQ(len, ASN1_STRING_length(str));
    ExpectBufEQ(keyIdData, ASN1_STRING_data((ASN1_STRING*)str),
            ASN1_STRING_length(str));
    ExpectBufEQ(keyId, ASN1_STRING_data((ASN1_STRING*)str),
            ASN1_STRING_length(str));

    ExpectNull(wolfSSL_X509_get_authorityKeyID(NULL, NULL, NULL));
    ExpectNotNull(wolfSSL_X509_get_authorityKeyID(x509, NULL, NULL));
    ExpectNotNull(wolfSSL_X509_get_authorityKeyID(x509, keyIdData, NULL));
    len = (int)sizeof(keyIdData);
    ExpectNotNull(wolfSSL_X509_get_authorityKeyID(x509, NULL, &len));
    ExpectNotNull(wolfSSL_X509_get_authorityKeyID(x509, keyIdData, &len));
    ExpectIntEQ(len, 20);

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_version(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_X509 *x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ((int)wolfSSL_X509_get_version(x509), 2);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_cmp_time(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME) \
&& !defined(USER_TIME) && !defined(TIME_OVERRIDES)
    WOLFSSL_ASN1_TIME asn_time;
    time_t t;

    ExpectIntEQ(0, wolfSSL_X509_cmp_time(NULL, &t));
    XMEMSET(&asn_time, 0, sizeof(WOLFSSL_ASN1_TIME));
    ExpectIntEQ(0, wolfSSL_X509_cmp_time(&asn_time, &t));

    ExpectIntEQ(ASN1_TIME_set_string(&asn_time, "000222211515Z"), 1);
    ExpectIntEQ(-1, wolfSSL_X509_cmp_time(&asn_time, NULL));
    ExpectIntEQ(-1, wolfSSL_X509_cmp_current_time(&asn_time));
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_time_adj(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME) && \
    !defined(USER_TIME) && !defined(TIME_OVERRIDES) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA) && \
    !defined(NO_ASN_TIME)
    X509*  x509 = NULL;
    time_t t;
    time_t not_before;
    time_t not_after;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_buffer(
        client_cert_der_2048, sizeof_client_cert_der_2048,
        WOLFSSL_FILETYPE_ASN1));

    t = 0;
    not_before = wc_Time(0);
    not_after = wc_Time(0) + (60 * 24 * 30); /* 30 days after */
    ExpectNotNull(X509_time_adj(X509_get_notBefore(x509), not_before, &t));
    ExpectNotNull(X509_time_adj(X509_get_notAfter(x509), not_after, &t));
    /* Check X509_gmtime_adj, too. */
    ExpectNotNull(X509_gmtime_adj(X509_get_notAfter(x509), not_after));

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_NID(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    !defined(NO_RSA) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_ASN)
    int   sigType;
    int   nameSz = 0;

    X509*  cert = NULL;
    EVP_PKEY*  pubKeyTmp = NULL;
    X509_NAME* name = NULL;

    char commonName[80];
    char countryName[80];
    char localityName[80];
    char stateName[80];
    char orgName[80];
    char orgUnit[80];

    /* ------ PARSE ORIGINAL SELF-SIGNED CERTIFICATE ------ */

    /* convert cert from DER to internal WOLFSSL_X509 struct */
    ExpectNotNull(cert = wolfSSL_X509_d2i_ex(&cert, client_cert_der_2048,
            sizeof_client_cert_der_2048, HEAP_HINT));

    /* ------ EXTRACT CERTIFICATE ELEMENTS ------ */

    /* extract PUBLIC KEY from cert */
    ExpectNotNull(pubKeyTmp = X509_get_pubkey(cert));

    /* extract signatureType */
    ExpectIntEQ(wolfSSL_X509_get_signature_type(NULL), 0);
    ExpectIntNE((sigType = wolfSSL_X509_get_signature_type(cert)), 0);

    /* extract subjectName info */
    ExpectNotNull(name = X509_get_subject_name(cert));
    ExpectIntEQ(X509_NAME_get_text_by_NID(name, -1, NULL, 0), -1);
    ExpectIntEQ(X509_NAME_get_text_by_NID(NULL, NID_commonName, NULL, 0), -1);
    ExpectIntEQ(X509_NAME_get_text_by_NID(name, NID_commonName,
        commonName, -2), 0);
    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name, NID_commonName,
        NULL, 0)), 0);
    ExpectIntEQ(nameSz, 15);
    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name, NID_commonName,
        commonName, sizeof(commonName))), 0);
    ExpectIntEQ(nameSz, 15);
    ExpectIntEQ(XMEMCMP(commonName, "www.wolfssl.com", nameSz), 0);
    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name, NID_commonName,
        commonName, 9)), 0);
    ExpectIntEQ(nameSz, 8);
    ExpectIntEQ(XMEMCMP(commonName, "www.wolf", nameSz), 0);

    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name, NID_countryName,
        countryName, sizeof(countryName))), 0);
    ExpectIntEQ(XMEMCMP(countryName, "US", nameSz), 0);

    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name, NID_localityName,
        localityName, sizeof(localityName))), 0);
    ExpectIntEQ(XMEMCMP(localityName, "Bozeman", nameSz), 0);

    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name,
        NID_stateOrProvinceName, stateName, sizeof(stateName))), 0);
    ExpectIntEQ(XMEMCMP(stateName, "Montana", nameSz), 0);

    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name, NID_organizationName,
        orgName, sizeof(orgName))), 0);
    ExpectIntEQ(XMEMCMP(orgName, "wolfSSL_2048", nameSz), 0);

    ExpectIntGT((nameSz = X509_NAME_get_text_by_NID(name,
        NID_organizationalUnitName, orgUnit, sizeof(orgUnit))), 0);
    ExpectIntEQ(XMEMCMP(orgUnit, "Programming-2048", nameSz), 0);

    EVP_PKEY_free(pubKeyTmp);
    X509_free(cert);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_i2d_X509_NAME_canon(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA) && \
     defined(WOLFSSL_CERT_GEN) && \
    (defined(WOLFSSL_CERT_REQ) || defined(WOLFSSL_CERT_EXT)) && !defined(NO_RSA)
    const long ex_hash1 = 0xb59c2f94;
    const long ex_hash2 = 0xd9a48713;
    X509_NAME *name = NULL;
    X509 *x509 = NULL;
    XFILE file = XBADFILE;
    unsigned long hash = 0;
    byte digest[WC_MAX_DIGEST_SIZE] = {0};
    byte  *pbuf = NULL;
    word32 len = 0;
    (void) ex_hash2;

    ExpectTrue((file = XFOPEN(caCertFile, "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(file, NULL, NULL, NULL));
    ExpectNotNull(name = X509_get_issuer_name(x509));

    /* When output buffer is NULL, should return necessary output buffer
     * length.*/
    ExpectIntEQ(wolfSSL_i2d_X509_NAME_canon(NULL, NULL), BAD_FUNC_ARG);
    ExpectIntGT(wolfSSL_i2d_X509_NAME_canon(name, NULL), 0);
    ExpectIntGT((len = (word32)wolfSSL_i2d_X509_NAME_canon(name, &pbuf)), 0);
    ExpectIntEQ(wc_ShaHash((const byte*)pbuf, (word32)len, digest), 0);

    hash = (((unsigned long)digest[3] << 24) |
            ((unsigned long)digest[2] << 16) |
            ((unsigned long)digest[1] <<  8) |
            ((unsigned long)digest[0]));
    ExpectIntEQ(hash, ex_hash1);

    if (file != XBADFILE) {
        XFCLOSE(file);
        file = XBADFILE;
    }
    X509_free(x509);
    x509 = NULL;
    XFREE(pbuf, NULL, DYNAMIC_TYPE_OPENSSL);
    pbuf = NULL;

    ExpectTrue((file = XFOPEN(cliCertFile, "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(file, NULL, NULL, NULL));
    ExpectNotNull(name = X509_get_issuer_name(x509));

    ExpectIntGT((len = (word32)wolfSSL_i2d_X509_NAME_canon(name, &pbuf)), 0);
    ExpectIntEQ(wc_ShaHash((const byte*)pbuf, (word32)len, digest), 0);

    hash = (((unsigned long)digest[3] << 24) |
            ((unsigned long)digest[2] << 16) |
            ((unsigned long)digest[1] <<  8) |
            ((unsigned long)digest[0]));

    ExpectIntEQ(hash, ex_hash2);

    if (file != XBADFILE)
        XFCLOSE(file);
    X509_free(x509);
    XFREE(pbuf, NULL, DYNAMIC_TYPE_OPENSSL);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_X509_subject_name_hash(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && (!defined(NO_SHA) || !defined(NO_SHA256))
    X509* x509 = NULL;
    X509_NAME* subjectName = NULL;
    unsigned long ret1 = 0;
    unsigned long ret2 = 0;

    ExpectNotNull(x509 = X509_new());
    ExpectIntEQ(X509_subject_name_hash(NULL), 0);
    ExpectIntEQ(X509_subject_name_hash(x509), 0);
    X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
                SSL_FILETYPE_PEM));
    ExpectNotNull(subjectName = wolfSSL_X509_get_subject_name(x509));

    /* These two
     *   - X509_subject_name_hash(x509)
     *   - X509_NAME_hash(X509_get_subject_name(x509))
     *  should give the same hash, if !defined(NO_SHA) is true. */

    ret1 = X509_subject_name_hash(x509);
    ExpectIntNE(ret1, 0);

#if !defined(NO_SHA)
    ret2 = X509_NAME_hash(X509_get_subject_name(x509));
    ExpectIntNE(ret2, 0);

    ExpectIntEQ(ret1, ret2);
#else
    (void) ret2;
#endif

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_issuer_name_hash(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) \
    && !defined(NO_RSA) && (!defined(NO_SHA) || !defined(NO_SHA256))
    X509* x509 = NULL;
    X509_NAME* issuertName = NULL;
    unsigned long ret1 = 0;
    unsigned long ret2 = 0;

    ExpectNotNull(x509 = X509_new());
    ExpectIntEQ(X509_issuer_name_hash(NULL), 0);
    ExpectIntEQ(X509_issuer_name_hash(x509), 0);
    X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
                SSL_FILETYPE_PEM));
    ExpectNotNull(issuertName = wolfSSL_X509_get_issuer_name(x509));

    /* These two
     *   - X509_issuer_name_hash(x509)
     *   - X509_NAME_hash(X509_get_issuer_name(x509))
     *  should give the same hash, if !defined(NO_SHA) is true. */

    ret1 = X509_issuer_name_hash(x509);
    ExpectIntNE(ret1, 0);

#if !defined(NO_SHA)
    ret2 = X509_NAME_hash(X509_get_issuer_name(x509));
    ExpectIntNE(ret2, 0);

    ExpectIntEQ(ret1, ret2);
#else
    (void) ret2;
#endif

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_host(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) \
    && !defined(NO_SHA) && !defined(NO_RSA)
    X509* x509 = NULL;
    const char altName[] = "example.com";
    const char badAltName[] = "a.example.com";

    ExpectIntEQ(X509_check_host(NULL, NULL, XSTRLEN(altName), 0, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* cliCertFile has subjectAltName set to 'example.com', '127.0.0.1' */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
                SSL_FILETYPE_PEM));

    ExpectIntEQ(X509_check_host(x509, altName, XSTRLEN(altName), 0, NULL),
            WOLFSSL_SUCCESS);

    ExpectIntEQ(X509_check_host(x509, badAltName, XSTRLEN(badAltName), 0, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectIntEQ(X509_check_host(x509, NULL, 0, 0, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Check WOLFSSL_LEFT_MOST_WILDCARD_ONLY flag set */
    ExpectIntEQ(X509_check_host(x509, altName, XSTRLEN(altName),
            WOLFSSL_LEFT_MOST_WILDCARD_ONLY, NULL), WOLFSSL_SUCCESS);

    ExpectIntEQ(X509_check_host(x509, NULL, 0,
            WOLFSSL_LEFT_MOST_WILDCARD_ONLY, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectIntEQ(X509_check_host(x509, badAltName, XSTRLEN(badAltName),
            WOLFSSL_LEFT_MOST_WILDCARD_ONLY, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* A SAN with no wildcard is unaffected by either wildcard restriction. */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, altName, XSTRLEN(altName),
        WOLFSSL_NO_WILDCARDS, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, altName, XSTRLEN(altName),
        WOLFSSL_NO_PARTIAL_WILDCARDS, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, badAltName, XSTRLEN(badAltName),
        WOLFSSL_NO_WILDCARDS, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_check_host(x509, altName, XSTRLEN(altName),
        WOLFSSL_MULTI_LABEL_WILDCARDS, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* chk of exactly chklen bytes with no terminator - every consumer must
     * stay within the caller's declared length. */
    {
        char* bounded = (char*)XMALLOC(XSTRLEN(altName), NULL,
                                       DYNAMIC_TYPE_TMP_BUFFER);
        ExpectNotNull(bounded);
        if (bounded != NULL) {
            XMEMCPY(bounded, altName, XSTRLEN(altName));
            ExpectIntEQ(X509_check_host(x509, bounded, XSTRLEN(altName), 0,
                    NULL), WOLFSSL_SUCCESS);
            XFREE(bounded, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }

    X509_free(x509);

    ExpectIntEQ(X509_check_host(NULL, altName, XSTRLEN(altName), 0, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Check again with WOLFSSL_LEFT_MOST_WILDCARD_ONLY flag set */
    ExpectIntEQ(X509_check_host(NULL, altName, XSTRLEN(altName),
            WOLFSSL_LEFT_MOST_WILDCARD_ONLY, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_host_len(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) \
    && !defined(NO_SHA) && !defined(NO_RSA) && defined(WOLFSSL_IP_ALT_NAME)
    /* chk is length delimited and need not be NUL terminated, so nothing
     * past chk[chklen - 1] may be read. */
    X509* x509 = NULL;
    const char sliced[] = "127.0.0.1extra";
    const size_t ipLen = 9; /* length of "127.0.0.1" */
    char* exact = NULL;

    /* cliCertFile has subjectAltName set to 'example.com', '127.0.0.1' */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
                SSL_FILETYPE_PEM));

    /* An interior slice of a longer buffer must match the iPAddress SAN. */
    ExpectIntEQ(X509_check_host(x509, sliced, ipLen, 0, NULL),
            WOLFSSL_SUCCESS);

    /* Same name in a buffer sized exactly to it, with no terminator. */
    ExpectNotNull(exact = (char*)XMALLOC(ipLen, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (exact != NULL) {
        XMEMCPY(exact, "127.0.0.1", ipLen);
        ExpectIntEQ(X509_check_host(x509, exact, ipLen, 0, NULL),
                WOLFSSL_SUCCESS);
    }
    XFREE(exact, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

#if defined(IGNORE_NAME_CONSTRAINTS) || \
    (defined(WOLFSSL_X509_TINY) && !defined(WOLFSSL_X509_TINY_SAN_EMAIL))
/* rfc822Name SANs are not decoded in this build, so
 * wolfSSL_X509_check_email() fails for any certificate with a SAN extension
 * rather than trusting the subject emailAddress. */
#define EMAIL_SAN_RES(r) WC_NO_ERR_TRACE(WOLFSSL_FAILURE)
#else
#define EMAIL_SAN_RES(r) (r)
#endif

int test_wolfSSL_X509_check_email(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && !defined(NO_RSA)
    X509* x509 = NULL;
    X509* empty = NULL;
    const char goodEmail[] = "facts@wolfssl.com";
    const char badEmail[] = "disfacts@wolfssl.com";

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
                SSL_FILETYPE_PEM));
    ExpectNotNull(empty = wolfSSL_X509_new());

    ExpectIntEQ(wolfSSL_X509_check_email(NULL, NULL, 0, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_email(x509, NULL, 0, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_email(NULL, goodEmail, XSTRLEN(goodEmail),
        0), 0);
    ExpectIntEQ(wolfSSL_X509_check_email(empty, goodEmail, XSTRLEN(goodEmail),
        0), 0);

    /* Should fail on non-matching email address */
    ExpectIntEQ(wolfSSL_X509_check_email(x509, badEmail, XSTRLEN(badEmail), 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    /* Should succeed on matching email address (the certificate has only
     * dNSName and iPAddress SANs) */
    ExpectIntEQ(wolfSSL_X509_check_email(x509, goodEmail, XSTRLEN(goodEmail),
        0), EMAIL_SAN_RES(WOLFSSL_SUCCESS));
    /* Should compute length internally when not provided */
    ExpectIntEQ(wolfSSL_X509_check_email(x509, goodEmail, 0, 0),
        EMAIL_SAN_RES(WOLFSSL_SUCCESS));
    /* Should fail when email address is NULL */
    ExpectIntEQ(wolfSSL_X509_check_email(x509, NULL, 0, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    X509_free(empty);
    X509_free(x509);

    /* Should fail when x509 is NULL */
    ExpectIntEQ(wolfSSL_X509_check_email(NULL, goodEmail, 0, 0),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif /* OPENSSL_EXTRA && WOLFSSL_CERT_GEN */
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_ALT_NAMES) && defined(HAVE_ECC) && \
    !defined(NO_ASN_TIME) && !defined(USER_TIME) && \
    defined(HAVE_ECC_SIGN) && !defined(WC_NO_RNG) && !defined(NO_SHA256)
/* Make a self-signed certificate whose subject emailAddress is subjEmail
 * (omitted when NULL) and whose SubjectAltName holds the GeneralNames in
 * sans: each entry is a tag byte ('@' for rfc822Name, 'd' for dNSName)
 * followed by the name, and the list ends with NULL. */
static X509* make_email_cert(ecc_key* key, WC_RNG* rng, const char* subjEmail,
    const char* const* sans)
{
    Cert cert;
    byte der[FOURK_BUF];
    const byte* p = der;
    word32 sanSz = 2;
    int derSz;
    size_t len;
    int i;

    if (wc_InitCert(&cert) != 0)
        return NULL;
    cert.sigType = CTC_SHA256wECDSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, "check_email", CTC_NAME_SIZE - 1);
    if (subjEmail != NULL)
        XSTRNCPY(cert.subject.email, subjEmail, CTC_NAME_SIZE - 1);
    for (i = 0; sans != NULL && sans[i] != NULL; i++) {
        len = XSTRLEN(sans[i] + 1);
        if (sanSz + 2 + len > 0x7f + 2)
            return NULL;
        cert.altNames[sanSz++] = (sans[i][0] == '@') ?
            (ASN_CONTEXT_SPECIFIC | ASN_RFC822_TYPE) :
            (ASN_CONTEXT_SPECIFIC | ASN_DNS_TYPE);
        cert.altNames[sanSz++] = (byte)len;
        XMEMCPY(cert.altNames + sanSz, sans[i] + 1, len);
        sanSz += (word32)len;
    }
    if (sanSz > 2) {
        cert.altNames[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
        cert.altNames[1] = (byte)(sanSz - 2);
        cert.altNamesSz = (int)sanSz;
    }
    if (wc_MakeCert(&cert, der, sizeof(der), NULL, key, rng) < 0)
        return NULL;
    derSz = wc_SignCert(cert.bodySz, cert.sigType, der, sizeof(der), NULL, key,
        rng);
    if (derSz < 0)
        return NULL;
    return d2i_X509(NULL, &p, derSz);
}
#endif

/* Regression: wolfSSL_X509_check_email() must check rfc822Name SANs and only
 * fall back to the subject emailAddress when the certificate has no
 * rfc822Name SAN (RFC 6125 6.4.4, as OpenSSL's X509_check_email() does). */
int test_wolfSSL_X509_check_email_san(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_ALT_NAMES) && defined(HAVE_ECC) && \
    !defined(NO_ASN_TIME) && !defined(USER_TIME) && \
    defined(HAVE_ECC_SIGN) && !defined(WC_NO_RNG) && !defined(NO_SHA256)
    static const char target[] = "a@target.example";
    static const char nulTarget[] = "a@target.example\0junk";
    static const char upperDomain[] = "a@TARGET.Example";
    static const char upperLocal[] = "A@target.example";
    static const char* const sanTarget[] = { "@a@target.example", NULL };
    static const char* const sanAttacker[] = { "@a@attacker.example", NULL };
    static const char* const sanOther[] = { "@b@other.example", NULL };
    static const char* const sanSecond[] = { "@b@other.example",
        "@a@target.example", NULL };
    static const char* const sanDnsOnly[] = { "dtarget.example", NULL };
    static const struct {
        const char* subjEmail;
        const char* const* sans;
        int expect;
    } cases[] = {
        /* Subject and SAN both match. */
        { target,            sanTarget,   EMAIL_SAN_RES(WOLFSSL_SUCCESS) },
        /* Subject matches but the rfc822Name SAN names another mailbox. */
        { target,            sanAttacker, WC_NO_ERR_TRACE(WOLFSSL_FAILURE) },
        /* SAN matches, subject does not. */
        { "b@other.example", sanTarget,   EMAIL_SAN_RES(WOLFSSL_SUCCESS) },
        /* SAN matches, no subject emailAddress. */
        { NULL,              sanTarget,   EMAIL_SAN_RES(WOLFSSL_SUCCESS) },
        /* Neither matches. */
        { "b@other.example", sanOther,    WC_NO_ERR_TRACE(WOLFSSL_FAILURE) },
        /* Second of two rfc822Name SANs matches. */
        { NULL,              sanSecond,   EMAIL_SAN_RES(WOLFSSL_SUCCESS) },
        /* No SAN: subject fallback. */
        { target,            NULL,        WOLFSSL_SUCCESS },
        /* Only a dNSName SAN: subject fallback still applies. */
        { target,            sanDnsOnly,  EMAIL_SAN_RES(WOLFSSL_SUCCESS) },
    };
    WC_RNG rng;
    ecc_key key;
    int rngI = 0, keyI = 0;
    X509* x509 = NULL;
    size_t i;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngI = 1;
    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (EXPECT_SUCCESS()) keyI = 1;
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key), 0);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ExpectNotNull(x509 = make_email_cert(&key, &rng, cases[i].subjEmail,
            cases[i].sans));
        ExpectIntEQ(wolfSSL_X509_check_email(x509, target, 0, 0),
            cases[i].expect);
        X509_free(x509);
        x509 = NULL;
    }

    /* chkLen handling matches OpenSSL: one trailing NUL is dropped and an
     * embedded NUL never matches. The domain is compared case-insensitively
     * and the local-part exactly (RFC 5280 7.5). Checked against both the SAN
     * and the subject paths. */
    ExpectNotNull(x509 = make_email_cert(&key, &rng, NULL, sanTarget));
    ExpectIntEQ(wolfSSL_X509_check_email(x509, target, sizeof(target), 0),
        EMAIL_SAN_RES(WOLFSSL_SUCCESS));
    ExpectIntEQ(wolfSSL_X509_check_email(x509, nulTarget,
        sizeof(nulTarget) - 1, 0), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_check_email(x509, upperDomain, 0, 0),
        EMAIL_SAN_RES(WOLFSSL_SUCCESS));
    ExpectIntEQ(wolfSSL_X509_check_email(x509, upperLocal, 0, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    X509_free(x509);
    x509 = NULL;
    ExpectNotNull(x509 = make_email_cert(&key, &rng, target, NULL));
    ExpectIntEQ(wolfSSL_X509_check_email(x509, target, sizeof(target), 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_email(x509, nulTarget,
        sizeof(nulTarget) - 1, 0), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_check_email(x509, upperDomain, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_email(x509, upperLocal, 0, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    X509_free(x509);
    x509 = NULL;

    if (keyI) wc_ecc_free(&key);
    if (rngI) wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
    X509* x509 = NULL;
#ifndef NO_BIO
    BIO*  bio = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* store = NULL;
#endif
    char der[] = "certs/ca-cert.der";
    XFILE fp = XBADFILE;
    int derSz = 0;

#ifndef NO_BIO
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));
#endif

    ExpectNotNull(x509 = X509_new());
    ExpectNull(wolfSSL_X509_get_der(x509, &derSz));
#if !defined(NO_BIO) && defined(WOLFSSL_CERT_GEN)
    ExpectIntEQ(i2d_X509_bio(bio, x509), WOLFSSL_FAILURE);
#endif
    ExpectNull(wolfSSL_X509_dup(x509));
    X509_free(x509);
    x509 = NULL;

#ifndef NO_BIO
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
        SSL_FILETYPE_PEM));

#ifdef WOLFSSL_CERT_GEN
    ExpectIntEQ(i2d_X509_bio(NULL, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(i2d_X509_bio(bio, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(i2d_X509_bio(NULL, x509), WOLFSSL_FAILURE);
    ExpectIntEQ(i2d_X509_bio(bio, x509), SSL_SUCCESS);
#endif

    ExpectNotNull(ctx = X509_STORE_CTX_new());

    ExpectIntEQ(X509_verify_cert(ctx), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectNotNull(wolfSSL_X509_verify_cert_error_string(CRL_MISSING));

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, x509), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, x509, NULL), SSL_SUCCESS);
    ExpectIntEQ(X509_verify_cert(ctx), SSL_SUCCESS);

    /* The environment variable names wolfSSL_CTX_load_system_CA_certs()
     * reads, which are the same names OpenSSL reports. */
    ExpectStrEQ(X509_get_default_cert_file_env(), "SSL_CERT_FILE");
    ExpectStrEQ(X509_get_default_cert_dir_env(), "SSL_CERT_DIR");
#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(_WIN32) && !defined(USE_WINDOWS_API) && !defined(__APPLE__)
    /* First of the system CA directories wolfSSL would search. */
    ExpectNotNull(X509_get_default_cert_dir());
    ExpectIntGT(XSTRLEN(X509_get_default_cert_dir()), 0);
#else
    ExpectStrEQ(X509_get_default_cert_dir(), "");
#endif
#ifndef NO_WOLFSSL_STUB
    /* wolfSSL has no single compiled-in CA bundle path. */
    ExpectStrEQ(X509_get_default_cert_file(), "");
#endif

    ExpectNull(wolfSSL_X509_get_der(NULL, NULL));
    ExpectNull(wolfSSL_X509_get_der(x509, NULL));
    ExpectNull(wolfSSL_X509_get_der(NULL, &derSz));

    ExpectIntEQ(wolfSSL_X509_version(NULL), 0);
    ExpectIntEQ(wolfSSL_X509_version(x509), 3);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(x509);
    x509 = NULL;
    BIO_free(bio);
    bio = NULL;
#endif

    /** d2i_X509_fp test **/
    ExpectTrue((fp = XFOPEN(der, "rb")) != XBADFILE);
    ExpectNotNull(x509 = (X509 *)d2i_X509_fp(fp, (X509 **)NULL));
    ExpectNotNull(x509);

#ifdef HAVE_EX_DATA_CRYPTO
    ExpectIntEQ(wolfSSL_X509_get_ex_new_index(1, NULL, NULL, NULL, NULL), 0);
#endif
    ExpectNull(wolfSSL_X509_get_ex_data(NULL, 1));
    ExpectNull(wolfSSL_X509_get_ex_data(x509, 1));
#ifdef HAVE_EX_DATA
    ExpectIntEQ(wolfSSL_X509_set_ex_data(NULL, 1, der), 0);
    ExpectIntEQ(wolfSSL_X509_set_ex_data(x509, 1, der), 1);
    ExpectPtrEq(wolfSSL_X509_get_ex_data(x509, 1), der);
#else
    ExpectIntEQ(wolfSSL_X509_set_ex_data(NULL, 1, der), 0);
    ExpectIntEQ(wolfSSL_X509_set_ex_data(x509, 1, der), 0);
    ExpectNull(wolfSSL_X509_get_ex_data(x509, 1));
#endif

    X509_free(x509);
    x509 = NULL;
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectTrue((fp = XFOPEN(der, "rb")) != XBADFILE);
    ExpectNull((X509 *)d2i_X509_fp(XBADFILE, (X509 **)&x509));
    ExpectNotNull((X509 *)d2i_X509_fp(fp, (X509 **)&x509));
    ExpectNotNull(x509);
    X509_free(x509);
    x509 = NULL;
    if (fp != XBADFILE)
        XFCLOSE(fp);

#ifndef NO_BIO
    ExpectNotNull(bio = BIO_new_file(der, "rb"));
    ExpectNull(d2i_X509_bio(NULL, &x509));
    ExpectNotNull(x509 = d2i_X509_bio(bio, NULL));
    ExpectNotNull(x509);
    X509_free(x509);
    BIO_free(bio);
    bio = NULL;

    /* d2i_X509_bio reads one certificate per call and leaves the rest. */
    {
        byte  chain[4096];
        int   svrSz = 0;
        int   caSz = 0;
        X509* x509b = NULL;

        ExpectTrue((fp = XFOPEN("certs/server-cert.der", "rb")) != XBADFILE);
        if (fp != XBADFILE) {
            svrSz = (int)XFREAD(chain, 1, sizeof(chain), fp);
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectIntGT(svrSz, 0);
        ExpectTrue((fp = XFOPEN(der, "rb")) != XBADFILE);
        if (fp != XBADFILE && svrSz > 0) {
            caSz = (int)XFREAD(chain + svrSz, 1, sizeof(chain) - svrSz, fp);
        }
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectIntGT(caSz, 0);

        ExpectNotNull(bio = BIO_new_mem_buf(chain, svrSz + caSz));
        ExpectNotNull(x509 = d2i_X509_bio(bio, NULL));
        ExpectIntEQ(BIO_pending(bio), caSz);
        ExpectNotNull(x509b = d2i_X509_bio(bio, NULL));
        ExpectIntEQ(BIO_pending(bio), 0);
        ExpectNull(d2i_X509_bio(bio, NULL));
        ExpectIntNE(X509_cmp(x509, x509b), 0);
        X509_free(x509);
        x509 = NULL;
        X509_free(x509b);
        BIO_free(bio);
        bio = NULL;

        /* Truncated DER is rejected. */
        ExpectNotNull(bio = BIO_new_mem_buf(chain, svrSz - 1));
        ExpectNull(d2i_X509_bio(bio, NULL));
        BIO_free(bio);
        bio = NULL;
    }
#endif

    /* X509_up_ref test */
    ExpectIntEQ(X509_up_ref(NULL), 0);
    ExpectNotNull(x509 = X509_new());   /* refCount = 1 */
    ExpectIntEQ(X509_up_ref(x509), 1);  /* refCount = 2 */
    ExpectIntEQ(X509_up_ref(x509), 1);  /* refCount = 3 */
    X509_free(x509); /* refCount = 2 */
    X509_free(x509); /* refCount = 1 */
    X509_free(x509); /* refCount = 0, free */

#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get0_tbs_sigalg(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_APACHE_HTTPD))
    X509* x509 = NULL;
    const X509_ALGOR* alg;

    ExpectNotNull(x509 = X509_new());

    ExpectNull(alg = X509_get0_tbs_sigalg(NULL));
    ExpectNotNull(alg = X509_get0_tbs_sigalg(x509));

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_set_name(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_REQ)
    X509* x509 = NULL;
    X509_NAME* name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                                           (byte*)"wolfssl.com", 11, 0, 1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                                           (byte*)"support@wolfssl.com", 19, -1,
                                           1), WOLFSSL_SUCCESS);
    ExpectNotNull(x509 = X509_new());

    ExpectIntEQ(X509_set_subject_name(NULL, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_set_subject_name(x509, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_set_subject_name(NULL, name),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);

    ExpectIntEQ(X509_set_issuer_name(NULL, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_set_issuer_name(x509, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_set_issuer_name(NULL, name),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);

    X509_free(x509);
    X509_NAME_free(name);
#endif /* OPENSSL_ALL && !NO_CERTS */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_set_notAfterBefore(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_APACHE_HTTPD)) \
    && !defined(NO_ASN_TIME) && !defined(USER_TIME) && \
    !defined(TIME_OVERRIDES) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_REQ) && !defined(NO_BIO)
    X509* x = NULL;
    BIO*  bio = NULL;
    ASN1_TIME* asn_time = NULL;
    ASN1_TIME* time_check = NULL;
    WOLFSSL_ASN1_TIME crafted_time;
    WOLFSSL_ASN1_TIME* retrieved = NULL;
    const byte* raw = NULL;
    const int year = 365 * 24 * 60 * 60;
    const int day  = 24 * 60 * 60;
    const int hour = 60 * 60;
    const int mini = 60;
    unsigned char buf[25];
    const unsigned char valid_utc[] = "250101120000Z";
    const int valid_utc_len = 13;
    int i;

    ExpectNotNull(x = X509_new());
    ExpectNotNull(bio = BIO_new(BIO_s_mem()));

    /* --- notBefore: set, get, validate, print --- */
    {
        time_t t = (time_t)49 * year + 125 * day + 20 * hour +
                   30 * mini + 7 * day;
        asn_time = wolfSSL_ASN1_TIME_adj(NULL, t, 7, 0);
    }
    ExpectNotNull(asn_time);
    ExpectIntEQ(ASN1_TIME_check(asn_time), WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_X509_set_notBefore(x, asn_time));
    ExpectNotNull(time_check = X509_get_notBefore(x));
    ExpectIntEQ(ASN1_TIME_check(time_check), WOLFSSL_SUCCESS);
    ExpectIntEQ(ASN1_TIME_print(bio, time_check), 1);
    ExpectIntEQ(BIO_read(bio, buf, sizeof(buf)), 24);
    ExpectIntEQ(XMEMCMP(buf, "May  8 20:30:00 2019 GMT", sizeof(buf) - 1), 0);

    /* wolfSSL_X509_notBefore returns [type][length][data...] */
    ExpectNotNull(raw = wolfSSL_X509_notBefore(x));
    ExpectIntEQ(raw[0], time_check->type);
    ExpectIntEQ(raw[1], time_check->length);
    ExpectIntEQ(XMEMCMP(&raw[2], time_check->data, time_check->length), 0);

    XFREE(asn_time, NULL, DYNAMIC_TYPE_OPENSSL);
    asn_time = NULL;

    /* --- notAfter: set, get, validate, print (needs 64-bit time_t) --- */
#if !defined(TIME_T_NOT_64BIT) && !defined(NO_64BIT)
    {
        time_t t = (time_t)107 * year + 31 * day + 34 * hour +
                   30 * mini + 7 * day;
        asn_time = wolfSSL_ASN1_TIME_adj(NULL, t, 7, 0);
    }
    ExpectNotNull(asn_time);
    ExpectTrue(wolfSSL_X509_set_notAfter(x, asn_time));
    ExpectNotNull(time_check = X509_get_notAfter(x));
    ExpectIntEQ(ASN1_TIME_check(time_check), WOLFSSL_SUCCESS);
    ExpectIntEQ(ASN1_TIME_print(bio, time_check), 1);
    ExpectIntEQ(BIO_read(bio, buf, sizeof(buf)), 24);
    ExpectIntEQ(XMEMCMP(buf, "Jan 20 10:30:00 2077 GMT", sizeof(buf) - 1), 0);

    /* wolfSSL_X509_notAfter returns [type][length][data...] */
    ExpectNotNull(raw = wolfSSL_X509_notAfter(x));
    ExpectIntEQ(raw[0], time_check->type);
    ExpectIntEQ(raw[1], time_check->length);
    ExpectIntEQ(XMEMCMP(&raw[2], time_check->data, time_check->length), 0);

    XFREE(asn_time, NULL, DYNAMIC_TYPE_OPENSSL);
    asn_time = NULL;
#endif

    /* --- NULL parameter tests --- */
    XMEMSET(&crafted_time, 0, sizeof(crafted_time));
    crafted_time.type = ASN_UTC_TIME;
    crafted_time.length = valid_utc_len;
    XMEMCPY(crafted_time.data, valid_utc, valid_utc_len);

    ExpectFalse(wolfSSL_X509_set_notAfter(NULL, NULL));
    ExpectFalse(wolfSSL_X509_set_notAfter(x, NULL));
    ExpectFalse(wolfSSL_X509_set_notAfter(NULL, &crafted_time));
    ExpectFalse(wolfSSL_X509_set_notBefore(NULL, NULL));
    ExpectFalse(wolfSSL_X509_set_notBefore(x, NULL));
    ExpectFalse(wolfSSL_X509_set_notBefore(NULL, &crafted_time));
    ExpectNull(X509_get_notBefore(NULL));
    ExpectNull(X509_get_notAfter(NULL));
    ExpectNull(wolfSSL_X509_notBefore(NULL));
    ExpectNull(wolfSSL_X509_notAfter(NULL));

    /* --- Malicious length > CTC_DATE_SIZE via set_notAfter ---
     * The function blindly propagates t->length into the x509 struct.
     * A fixed implementation would reject this or clamp to CTC_DATE_SIZE. */
    /* --- Length > CTC_DATE_SIZE is rejected by the bounds check --- */
    XMEMSET(&crafted_time, 0, sizeof(crafted_time));
    crafted_time.type = ASN_UTC_TIME;
    crafted_time.length = 255;
    XMEMCPY(crafted_time.data, valid_utc, valid_utc_len);
    ExpectIntEQ(wolfSSL_X509_set_notAfter(x, &crafted_time),
                WOLFSSL_FAILURE);

    crafted_time.length = 128;
    ExpectIntEQ(wolfSSL_X509_set_notBefore(x, &crafted_time),
                WOLFSSL_FAILURE);

    /* --- Negative length is rejected --- */
    crafted_time.length = -1;
    ExpectIntEQ(wolfSSL_X509_set_notAfter(x, &crafted_time),
                WOLFSSL_FAILURE);

    /* --- Fixed-size copy leaks sentinel bytes beyond valid length ---
     * Even when t->length is correct (13 for UTCTime), XMEMCPY copies
     * a full CTC_DATE_SIZE (32) bytes from the source. */
    XMEMSET(&crafted_time, 0, sizeof(crafted_time));
    crafted_time.type = ASN_UTC_TIME;
    crafted_time.length = valid_utc_len;
    XMEMCPY(crafted_time.data, valid_utc, valid_utc_len);
    for (i = valid_utc_len; i < CTC_DATE_SIZE; i++) {
        crafted_time.data[i] = 0xDE;
    }

    ExpectIntEQ(wolfSSL_X509_set_notAfter(x, &crafted_time), WOLFSSL_SUCCESS);
    ExpectNotNull(retrieved = X509_get_notAfter(x));
    ExpectBufEQ(retrieved->data, valid_utc, valid_utc_len);
    for (i = valid_utc_len; i < CTC_DATE_SIZE; i++) {
        ExpectIntEQ(retrieved->data[i], 0xDE);
    }

    /* --- Boundary: length CTC_DATE_SIZE - 2 (accepted) --- */
    XMEMSET(&crafted_time, 0, sizeof(crafted_time));
    crafted_time.type = ASN_GENERALIZED_TIME;
    crafted_time.length = CTC_DATE_SIZE - 2;
    XMEMSET(crafted_time.data, 'A', CTC_DATE_SIZE - 2);

    ExpectIntEQ(wolfSSL_X509_set_notAfter(x, &crafted_time),
                WOLFSSL_SUCCESS);
    ExpectNotNull(retrieved = X509_get_notAfter(x));
    ExpectIntEQ(retrieved->length, CTC_DATE_SIZE - 2);

    /* wolfSSL_X509_notAfter must also succeed at this boundary */
    ExpectNotNull(raw = wolfSSL_X509_notAfter(x));

    /* --- Boundary: length CTC_DATE_SIZE - 1 (rejected) --- */
    crafted_time.length = CTC_DATE_SIZE - 1;
    ExpectIntEQ(wolfSSL_X509_set_notAfter(x, &crafted_time),
                WOLFSSL_FAILURE);

    /* --- Boundary: length CTC_DATE_SIZE (rejected) --- */
    crafted_time.length = CTC_DATE_SIZE;
    ExpectIntEQ(wolfSSL_X509_set_notAfter(x, &crafted_time),
                WOLFSSL_FAILURE);

    X509_free(x);
    BIO_free(bio);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_set_version(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_APACHE_HTTPD)) && \
    !defined(NO_CERTS) && defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_REQ)
    X509* x509 = NULL;
    long v = 2L;
    long maxInt = INT_MAX;

    ExpectNotNull(x509 = X509_new());
    /* These should pass. */
    ExpectTrue(wolfSSL_X509_set_version(x509, v));
    ExpectIntEQ(0, wolfSSL_X509_get_version(NULL));
    ExpectIntEQ(v, wolfSSL_X509_get_version(x509));
    /* Fail Case: When v(long) is greater than x509->version(int). */
    v = maxInt+1;
    ExpectFalse(wolfSSL_X509_set_version(x509, v));

    ExpectIntEQ(wolfSSL_X509_set_version(NULL, -1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_set_version(NULL, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_set_version(x509, -1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_set_version(NULL, maxInt+1), WOLFSSL_FAILURE);

    /* Cleanup */
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_serialNumber(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    ASN1_INTEGER* a = NULL;
    BIGNUM* bn = NULL;
    X509*   x509 = NULL;
    X509*   empty = NULL;
    char *serialHex = NULL;
    byte serial[3];
    int  serialSz;

    ExpectNotNull(empty = wolfSSL_X509_new());
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectNull(X509_get_serialNumber(NULL));
    ExpectNotNull(X509_get_serialNumber(empty));
    ExpectNotNull(a = X509_get_serialNumber(x509));

    /* check on value of ASN1 Integer */
    ExpectNotNull(bn = ASN1_INTEGER_to_BN(a, NULL));
    a = NULL;

    /* test setting serial number and then retrieving it */
    ExpectNotNull(a = ASN1_INTEGER_new());
    ExpectIntEQ(ASN1_INTEGER_set(a, 3), 1);
    ExpectIntEQ(X509_set_serialNumber(NULL, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_set_serialNumber(x509, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_set_serialNumber(NULL, a), WOLFSSL_FAILURE);
    ExpectIntEQ(X509_set_serialNumber(x509, a), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_serial_number(NULL, serial, NULL),
        BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_X509_get_serial_number(NULL, serial, &serialSz),
        BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, serial, NULL),
        BAD_FUNC_ARG);
    serialSz = 0;
    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, serial, &serialSz),
        BUFFER_E);
    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, NULL, &serialSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(serialSz, 1);
    serialSz = sizeof(serial);
    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, serial, &serialSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(serialSz, 1);
    ExpectIntEQ(serial[0], 3);
    ASN1_INTEGER_free(a);
    a = NULL;

    /* test setting serial number with 0's in it */
    serial[0] = 0x01;
    serial[1] = 0x00;
    serial[2] = 0x02;

    ExpectNotNull(a = wolfSSL_ASN1_INTEGER_new());
    if (a != NULL) {
        /* data holds only the value bytes, as in OpenSSL. */
        XMEMCPY(a->data, serial, sizeof(serial));
        a->length = sizeof(serial);
    }
    ExpectIntEQ(X509_set_serialNumber(x509, a), WOLFSSL_SUCCESS);

    XMEMSET(serial, 0, sizeof(serial));
    serialSz = sizeof(serial);
    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, serial, &serialSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(serialSz, 3);
    ExpectIntEQ(serial[0], 0x01);
    ExpectIntEQ(serial[1], 0x00);
    ExpectIntEQ(serial[2], 0x02);
    ASN1_INTEGER_free(a);
    a = NULL;

    X509_free(x509); /* free's a */
    X509_free(empty);

    ExpectNotNull(serialHex = BN_bn2hex(bn));
#ifndef WC_DISABLE_RADIX_ZERO_PAD
    ExpectStrEQ(serialHex, "01");
#else
    ExpectStrEQ(serialHex, "1");
#endif
    OPENSSL_free(serialHex);
    ExpectIntEQ(BN_get_word(bn), 1);
    BN_free(bn);
    /* hard test free'ing with dynamic buffer to make sure there is no leaks */
    ExpectNotNull(a = ASN1_INTEGER_new());
    if (a != NULL) {
        ExpectNotNull(a->data = (unsigned char*)XMALLOC(100, NULL,
            DYNAMIC_TYPE_OPENSSL));
        a->isDynamic = 1;
        ASN1_INTEGER_free(a);
    }
#endif
    return EXPECT_RESULT();
}

/* The serial number is stored as in OpenSSL: data holds only the value, with
 * no tag, length or 0x00 pad byte. Applications such as HAProxy and Qt copy
 * data/length directly. */
int test_wolfSSL_X509_get_serialNumber_layout(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    X509* x509 = NULL;
    X509* copy = NULL;
    ASN1_INTEGER* a = NULL;
    ASN1_INTEGER* b = NULL;
    unsigned char* der = NULL;
    byte serial[EXTERNAL_SERIAL_SIZE];
    int serialSz = (int)sizeof(serial);
    /* openssl x509 -serial: F4D0EFDA0892FE9A - top bit set. */
    static const byte hbSerial[] = {
        0xf4, 0xd0, 0xef, 0xda, 0x08, 0x92, 0xfe, 0x9a
    };
    static const byte hbDer[] = {
        0x02, 0x09, 0x00, 0xf4, 0xd0, 0xef, 0xda, 0x08, 0x92, 0xfe, 0x9a
    };

    /* openssl x509 -serial: 01 */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(a = X509_get_serialNumber(x509));
    if (a != NULL) {
        ExpectIntEQ(a->type, V_ASN1_INTEGER);
        ExpectIntEQ(a->length, 1);
        ExpectIntEQ(a->data[0], 0x01);
    }
    X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/untrusted_anchor/int-ca-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(a = X509_get_serialNumber(x509));
    if (a != NULL) {
        ExpectIntEQ(a->type, V_ASN1_INTEGER);
        ExpectIntEQ(a->length, (int)sizeof(hbSerial));
        ExpectBufEQ(a->data, hbSerial, (int)sizeof(hbSerial));
    }
    ExpectIntEQ(wolfSSL_X509_get_serial_number(x509, serial, &serialSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(serialSz, (int)sizeof(hbSerial));
    ExpectBufEQ(serial, hbSerial, (int)sizeof(hbSerial));
    /* The DER encoding has the pad byte. */
    ExpectIntEQ(i2d_ASN1_INTEGER(a, &der), (int)sizeof(hbDer));
    ExpectBufEQ(der, hbDer, (int)sizeof(hbDer));
    XFREE(der, NULL, DYNAMIC_TYPE_ASN1);

    /* Setting the serial on another certificate gives the same bytes. */
    ExpectNotNull(copy = X509_new());
    ExpectIntEQ(X509_set_serialNumber(copy, a), WOLFSSL_SUCCESS);
    ExpectNotNull(b = X509_get_serialNumber(copy));
    if (b != NULL) {
        ExpectIntEQ(b->type, V_ASN1_INTEGER);
        ExpectIntEQ(b->length, (int)sizeof(hbSerial));
        ExpectBufEQ(b->data, hbSerial, (int)sizeof(hbSerial));
    }
    ExpectIntEQ(ASN1_INTEGER_cmp(a, b), 0);
    X509_free(copy);
    X509_free(x509);

    /* No serial number set gives an empty integer. */
    ExpectNotNull(x509 = X509_new());
    ExpectNotNull(a = X509_get_serialNumber(x509));
    if (a != NULL) {
        ExpectIntEQ(a->length, 0);
    }
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_tbs(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) \
    && defined(OPENSSL_EXTRA)
    WOLFSSL_X509* x509 = NULL;
    const unsigned char* tbs;
    int tbsSz;

    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectNull(tbs = wolfSSL_X509_get_tbs(x509, &tbsSz));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));

    ExpectNull(tbs = wolfSSL_X509_get_tbs(NULL, &tbsSz));
    ExpectNull(tbs = wolfSSL_X509_get_tbs(x509, NULL));
    ExpectNotNull(tbs = wolfSSL_X509_get_tbs(x509, &tbsSz));
    ExpectIntEQ(tbsSz, 1006);

    wolfSSL_FreeX509(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_ext_get_critical_by_NID(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    WOLFSSL_X509* x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(NULL,
        WC_NID_basic_constraints), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_basic_constraints), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_subject_alt_name), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_authority_key_identifier), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_subject_key_identifier), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_key_usage), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_crl_distribution_points), 0);
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_ext_key_usage), 0);
#ifdef WOLFSSL_SEP
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_certificate_policies), 0);
#endif
    ExpectIntEQ(wolfSSL_X509_ext_get_critical_by_NID(x509,
        WC_NID_info_access), 0);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_CRL_distribution_points(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    WOLFSSL_X509* x509 = NULL;
    const char* file = "./certs/client-crl-dist.pem";

    ExpectIntEQ(wolfSSL_X509_ext_isSet_by_NID(NULL,
        WC_NID_crl_distribution_points), 0);

    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectIntEQ(wolfSSL_X509_ext_isSet_by_NID(x509,
        WC_NID_crl_distribution_points), 0);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(file,
         WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_ext_isSet_by_NID(x509,
        WC_NID_crl_distribution_points), 1);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_ip_asc(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *empty = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(empty = wolfSSL_X509_new());

    ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509, "0.0.0.0", 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509, NULL, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(NULL, NULL, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(NULL, "0.0.0.0", 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(empty, "127.128.0.255", 0), 0);

    /* Regression test: a certificate with CN=<ip> and no SAN extension
     * must NOT be accepted for IP verification. RFC 6125 requires that IP
     * identities appear in an iPAddress SAN; the Subject CN must never be
     * matched against an IP address. Likewise a CN of "*.0.0.1" must not
     * wildcard-match "127.0.0.1" -- RFC 6125 Section 7.2 prohibits wildcard
     * matching for IP addresses. */
    {
        WOLFSSL_X509 *cn_lit = NULL;
        WOLFSSL_X509 *cn_wild = NULL;

        ExpectNotNull(cn_lit = wolfSSL_X509_load_certificate_buffer(
            cn_ip_literal_der, (int)sizeof(cn_ip_literal_der),
            WOLFSSL_FILETYPE_ASN1));
        ExpectNotNull(cn_wild = wolfSSL_X509_load_certificate_buffer(
            cn_ip_wildcard_der, (int)sizeof(cn_ip_wildcard_der),
            WOLFSSL_FILETYPE_ASN1));

        /* CN=127.0.0.1 with no SAN must NOT match the IP "127.0.0.1". */
        ExpectIntEQ(wolfSSL_X509_check_ip_asc(cn_lit, "127.0.0.1", 0), 0);
        /* CN=*.0.0.1 with no SAN must NOT wildcard-match "127.0.0.1". */
        ExpectIntEQ(wolfSSL_X509_check_ip_asc(cn_wild, "127.0.0.1", 0), 0);

        /* CN-based hostname matching must still work for hostname checks
         * (sanity check that the fix didn't over-correct). */
        ExpectIntEQ(wolfSSL_X509_check_host(cn_wild, "1.0.0.1",
            XSTRLEN("1.0.0.1"), 0, NULL), 1);

        /* However, when WOLFSSL_LEFT_MOST_WILDCARD_ONLY, CN-based hostname
         * matching must not apply wildcards when the supplied hostname isn't a
         * well-formed FQDN.
         */
        ExpectIntEQ(wolfSSL_X509_check_host(cn_wild, "1.0.0.1",
            XSTRLEN("1.0.0.1"), WOLFSSL_LEFT_MOST_WILDCARD_ONLY, NULL), 0);

        wolfSSL_X509_free(cn_wild);
        wolfSSL_X509_free(cn_lit);
    }

    wolfSSL_X509_free(empty);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_ip(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_ASN)
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *empty = NULL;
    WOLFSSL_X509 *cnIp = NULL;
    /* cliCertFile has the iPAddress 127.0.0.1 and no IPv6 address. */
    static const unsigned char ip4[] = { 127, 0, 0, 1 };
    static const unsigned char ip4Other[] = { 127, 0, 0, 2 };
    /* 2001:db8::1 */
    static const unsigned char ip6[] = {
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    };
    /* 127.0.0.1 followed by zeros, long enough for every length below. */
    static const unsigned char ip4Padded[17] = { 127, 0, 0, 1 };

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(empty = wolfSSL_X509_new());

#ifdef WOLFSSL_IP_ALT_NAME
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4, sizeof(ip4), 0), 1);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509, "127.0.0.1", 0), 1);
#endif
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Other, sizeof(ip4Other), 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509, "127.0.0.2", 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip6, sizeof(ip6), 0), 0);

    /* CN=127.0.0.1 and no SAN: the subject is never checked for an IP, not
     * even with WOLFSSL_ALWAYS_CHECK_SUBJECT. */
    ExpectNotNull(cnIp = wolfSSL_X509_load_certificate_buffer(
        cn_ip_literal_der, (int)sizeof(cn_ip_literal_der),
        WOLFSSL_FILETYPE_ASN1));
    ExpectIntEQ(wolfSSL_X509_check_ip(cnIp, ip4, sizeof(ip4), 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(cnIp, ip4, sizeof(ip4),
        WOLFSSL_ALWAYS_CHECK_SUBJECT), 0);

    /* Only 4 and 16 byte addresses exist. A matching prefix is not a match. */
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 0, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 1, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 3, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 5, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 15, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 16, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 17, 0), 0);

    ExpectIntEQ(wolfSSL_X509_check_ip(NULL, ip4, sizeof(ip4), 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, NULL, sizeof(ip4), 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(x509, NULL, 0, 0), 0);
    ExpectIntEQ(wolfSSL_X509_check_ip(NULL, NULL, 0, 0), 0);
    /* No certificate data to check against. */
    ExpectIntEQ(wolfSSL_X509_check_ip(empty, ip4, sizeof(ip4), 0), 0);

#if defined(WOLFSSL_IP_ALT_NAME) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_ALT_NAMES) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
    {
        /* 2001:db8::2 */
        static const unsigned char ip6Other[] = {
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
        };
        WOLFSSL_EVP_PKEY* priv = NULL;
        const unsigned char* keyPt = client_key_der_2048;

        /* Add an IPv6 iPAddress and re-sign so it is in the DER. */
        ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
            &keyPt, sizeof_client_key_der_2048));
        ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)ip6,
            sizeof(ip6), ASN_IP_TYPE), WOLFSSL_SUCCESS);
        ExpectIntGT(wolfSSL_X509_sign(x509, priv, wolfSSL_EVP_sha256()), 0);

        ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip6, sizeof(ip6), 0), 1);
        ExpectIntEQ(wolfSSL_X509_check_ip_asc(x509,
            "2001:0DB8:0000:0000:0000:0000:0000:0001", 0), 1);
        ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip6Other, sizeof(ip6Other),
            0), 0);
        ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4, sizeof(ip4), 0), 1);
        /* The IPv4 address as the first bytes of an IPv6 address. */
        ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip4Padded, 16, 0), 0);
        /* The IPv6 address cut to IPv4 length. */
        ExpectIntEQ(wolfSSL_X509_check_ip(x509, ip6, 4, 0), 0);

        wolfSSL_EVP_PKEY_free(priv);
    }
#endif

    wolfSSL_X509_free(cnIp);
    wolfSSL_X509_free(empty);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_bad_altname(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA)
    const unsigned char malformed_alt_name_cert[] = {
        0x30, 0x82, 0x02, 0xf9, 0x30, 0x82, 0x01, 0xe1, 0xa0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x02, 0x10, 0x21, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x0f, 0x31, 0x0d,
        0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x61, 0x61, 0x31,
        0x31, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x36, 0x30, 0x32, 0x30, 0x37, 0x31,
        0x37, 0x32, 0x34, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x33, 0x34, 0x30, 0x32,
        0x31, 0x34, 0x30, 0x36, 0x32, 0x36, 0x35, 0x33, 0x5a, 0x30, 0x0f, 0x31,
        0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x61, 0x61,
        0x61, 0x61, 0x30, 0x82, 0x01, 0x20, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01,
        0x0d, 0x00, 0x30, 0x82, 0x01, 0x08, 0x02, 0x82, 0x01, 0x01, 0x00, 0xa8,
        0x8a, 0x5e, 0x26, 0x23, 0x1b, 0x31, 0xd3, 0x37, 0x1a, 0x70, 0xb2, 0xec,
        0x3f, 0x74, 0xd4, 0xb4, 0x44, 0xe3, 0x7a, 0xa5, 0xc0, 0xf5, 0xaa, 0x97,
        0x26, 0x9a, 0x04, 0xff, 0xda, 0xbe, 0xe5, 0x09, 0x03, 0x98, 0x3d, 0xb5,
        0xbf, 0x01, 0x2c, 0x9a, 0x0a, 0x3a, 0xfb, 0xbc, 0x3c, 0xe7, 0xbe, 0x83,
        0x5c, 0xb3, 0x70, 0xe8, 0x5c, 0xe3, 0xd1, 0x83, 0xc3, 0x94, 0x08, 0xcd,
        0x1a, 0x87, 0xe5, 0xe0, 0x5b, 0x9c, 0x5c, 0x6e, 0xb0, 0x7d, 0xe2, 0x58,
        0x6c, 0xc3, 0xb5, 0xc8, 0x9d, 0x11, 0xf1, 0x5d, 0x96, 0x0d, 0x66, 0x1e,
        0x56, 0x7f, 0x8f, 0x59, 0xa7, 0xa5, 0xe1, 0xc5, 0xe7, 0x81, 0x4c, 0x09,
        0x9d, 0x5e, 0x96, 0xf0, 0x9a, 0xc2, 0x8b, 0x70, 0xd5, 0xab, 0x79, 0x58,
        0x5d, 0xb7, 0x58, 0xaa, 0xfd, 0x75, 0x52, 0xaa, 0x4b, 0xa7, 0x25, 0x68,
        0x76, 0x59, 0x00, 0xee, 0x78, 0x2b, 0x91, 0xc6, 0x59, 0x91, 0x99, 0x38,
        0x3e, 0xa1, 0x76, 0xc3, 0xf5, 0x23, 0x6b, 0xe6, 0x07, 0xea, 0x63, 0x1c,
        0x97, 0x49, 0xef, 0xa0, 0xfe, 0xfd, 0x13, 0xc9, 0xa9, 0x9f, 0xc2, 0x0b,
        0xe6, 0x87, 0x92, 0x5b, 0xcc, 0xf5, 0x42, 0x95, 0x4a, 0xa4, 0x6d, 0x64,
        0xba, 0x7d, 0xce, 0xcb, 0x04, 0xd0, 0xf8, 0xe7, 0xe3, 0xda, 0x75, 0x60,
        0xd3, 0x8b, 0x6a, 0x64, 0xfc, 0x78, 0x56, 0x21, 0x69, 0x5a, 0xe8, 0xa7,
        0x8f, 0xfb, 0x8f, 0x82, 0xe3, 0xae, 0x36, 0xa2, 0x93, 0x66, 0x92, 0xcb,
        0x82, 0xa3, 0xbe, 0x84, 0x00, 0x86, 0xdc, 0x7e, 0x6d, 0x53, 0x77, 0x84,
        0x17, 0xb9, 0x55, 0x43, 0x0d, 0xf1, 0x16, 0x1f, 0xd5, 0x43, 0x75, 0x99,
        0x66, 0x19, 0x52, 0xd0, 0xac, 0x5f, 0x74, 0xad, 0xb2, 0x90, 0x15, 0x50,
        0x04, 0x74, 0x43, 0xdf, 0x6c, 0x35, 0xd0, 0xfd, 0x32, 0x37, 0xb3, 0x8d,
        0xf5, 0xe5, 0x09, 0x02, 0x01, 0x03, 0xa3, 0x61, 0x30, 0x5f, 0x30, 0x0c,
        0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x82,
        0x04, 0x61, 0x2a, 0x62, 0x2a, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
        0x04, 0x16, 0x04, 0x14, 0x92, 0x6a, 0x1e, 0x52, 0x3a, 0x1a, 0x57, 0x9f,
        0xc9, 0x82, 0x9a, 0xce, 0xc8, 0xc0, 0xa9, 0x51, 0x9d, 0x2f, 0xc7, 0x72,
        0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
        0x14, 0x6b, 0xf9, 0xa4, 0x2d, 0xa5, 0xe9, 0x39, 0x89, 0xa8, 0x24, 0x58,
        0x79, 0x87, 0x11, 0xfc, 0x6f, 0x07, 0x91, 0xef, 0xa6, 0x30, 0x0d, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        0x03, 0x82, 0x01, 0x01, 0x00, 0x3f, 0xd5, 0x37, 0x2f, 0xc7, 0xf8, 0x8b,
        0x39, 0x1c, 0xe3, 0xdf, 0x77, 0xee, 0xc6, 0x4b, 0x5f, 0x84, 0xcf, 0xfa,
        0x33, 0x2c, 0xb2, 0xb5, 0x4b, 0x09, 0xee, 0x56, 0xc0, 0xf2, 0xf0, 0xeb,
        0xad, 0x1c, 0x02, 0xef, 0xae, 0x09, 0x53, 0xc0, 0x06, 0xad, 0x4e, 0xfd,
        0x3e, 0x8c, 0x13, 0xb3, 0xbf, 0x80, 0x05, 0x36, 0xb5, 0x3f, 0x2b, 0xc7,
        0x60, 0x53, 0x14, 0xbf, 0x33, 0x63, 0x47, 0xc3, 0xc6, 0x28, 0xda, 0x10,
        0x12, 0xe2, 0xc4, 0xeb, 0xc5, 0x64, 0x66, 0xc0, 0xcc, 0x6b, 0x84, 0xda,
        0x0c, 0xe9, 0xf6, 0xe3, 0xf8, 0x8e, 0x3d, 0x95, 0x5f, 0xba, 0x9f, 0xe1,
        0xc7, 0xed, 0x6e, 0x97, 0xcc, 0xbd, 0x7d, 0xe5, 0x4e, 0xab, 0xbc, 0x1b,
        0xf1, 0x3a, 0x09, 0x33, 0x09, 0xe1, 0xcc, 0xec, 0x21, 0x16, 0x8e, 0xb1,
        0x74, 0x9e, 0xc8, 0x13, 0x7c, 0xdf, 0x07, 0xaa, 0xeb, 0x70, 0xd7, 0x91,
        0x5c, 0xc4, 0xef, 0x83, 0x88, 0xc3, 0xe4, 0x97, 0xfa, 0xe4, 0xdf, 0xd7,
        0x0d, 0xff, 0xba, 0x78, 0x22, 0xfc, 0x3f, 0xdc, 0xd8, 0x02, 0x8d, 0x93,
        0x57, 0xf9, 0x9e, 0x39, 0x3a, 0x77, 0x00, 0xd9, 0x19, 0xaa, 0x68, 0xa1,
        0xe6, 0x9e, 0x13, 0xeb, 0x37, 0x16, 0xf5, 0x77, 0xa4, 0x0b, 0x40, 0x04,
        0xd3, 0xa5, 0x49, 0x78, 0x35, 0xfa, 0x3b, 0xf6, 0x02, 0xab, 0x85, 0xee,
        0xcb, 0x9b, 0x62, 0xda, 0x05, 0x00, 0x22, 0x2f, 0xf8, 0xbd, 0x0b, 0xe5,
        0x2c, 0xb2, 0x53, 0x78, 0x0a, 0xcb, 0x69, 0xc0, 0xb6, 0x9f, 0x96, 0xff,
        0x58, 0x22, 0x70, 0x9c, 0x01, 0x2e, 0x56, 0x60, 0x5d, 0x37, 0xe3, 0x40,
        0x25, 0xc9, 0x90, 0xc8, 0x0f, 0x41, 0x68, 0xb4, 0xfd, 0x10, 0xe2, 0x09,
        0x99, 0x08, 0x5d, 0x7b, 0xc9, 0xe3, 0x29, 0xd4, 0x5a, 0xcf, 0xc9, 0x34,
        0x55, 0xa1, 0x40, 0x44, 0xd6, 0x88, 0x16, 0xbb, 0xdd
    };

    X509* x509 = NULL;
    int certSize = (int)sizeof(malformed_alt_name_cert) / sizeof(unsigned char);
    const char *name = "aaaaa";
    int nameLen = (int)XSTRLEN(name);
    const char badName[] = { 'a', 'a', '\0', 'a', 'a', 'a' };

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_buffer(
        malformed_alt_name_cert, certSize, SSL_FILETYPE_ASN1));

    /* SAN "a*b*" must not match "aaaaa" under any wildcard flag. */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name, nameLen,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), 1);

    /* Also make sure WOLFSSL_LEFT_MOST_WILDCARD_ONLY fails too */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name, nameLen,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), 1);
    /* Len handling must not rescue a malformed SAN. */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name, 0,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), 1);
    ExpectIntNE(wolfSSL_X509_check_host(x509, name, nameLen + 1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), 1);
    /* Embedded NUL in the compared host name must also be rejected. */
    ExpectIntNE(wolfSSL_X509_check_host(x509, badName, 6,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), 1);

    X509_free(x509);

#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_name_match1(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA)
    /* A certificate with the subject alternative name a* */
    const unsigned char cert_der[] = {
        0x30, 0x82, 0x03, 0xac, 0x30, 0x82, 0x02, 0x94, 0xa0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x14, 0x0f, 0xa5, 0x10, 0x85, 0xef, 0x58, 0x10, 0x59, 0xfc,
        0x0f, 0x20, 0x1f, 0x53, 0xf5, 0x30, 0x39, 0x34, 0x49, 0x54, 0x05, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x30, 0x77, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
        0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55,
        0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f,
        0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
        0x04, 0x0a, 0x0c, 0x0b, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20,
        0x49, 0x6e, 0x63, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x0b, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e,
        0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f,
        0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e,
        0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x34, 0x30, 0x35, 0x33,
        0x30, 0x32, 0x30, 0x31, 0x35, 0x35, 0x38, 0x5a, 0x17, 0x0d, 0x33, 0x34,
        0x30, 0x35, 0x32, 0x38, 0x32, 0x30, 0x31, 0x35, 0x35, 0x38, 0x5a, 0x30,
        0x77, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c,
        0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d,
        0x61, 0x6e, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x0b, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x49, 0x6e, 0x63,
        0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c, 0x0b, 0x45,
        0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e, 0x67, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77, 0x77,
        0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d,
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
        0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xf4, 0xca, 0x3d,
        0xd4, 0xbc, 0x9b, 0xea, 0x74, 0xfe, 0x73, 0xf4, 0x16, 0x23, 0x0b, 0x4a,
        0x09, 0x54, 0xf6, 0x7b, 0x10, 0x99, 0x11, 0x93, 0xb2, 0xdb, 0x4d, 0x7d,
        0x23, 0xab, 0xf9, 0xcd, 0xf6, 0x54, 0xd4, 0xf6, 0x39, 0x57, 0xee, 0x97,
        0xb2, 0xb9, 0xfc, 0x7e, 0x9c, 0xb3, 0xfb, 0x56, 0xb6, 0x84, 0xd6, 0x2d,
        0x59, 0x1c, 0xed, 0xda, 0x9b, 0x19, 0xf5, 0x8a, 0xa7, 0x8a, 0x89, 0xd6,
        0xa1, 0xc0, 0xe6, 0x16, 0xad, 0x04, 0xcf, 0x5a, 0x1f, 0xdf, 0x62, 0x6c,
        0x68, 0x45, 0xe9, 0x55, 0x2e, 0x42, 0xa3, 0x1b, 0x3b, 0x86, 0x23, 0x22,
        0xa1, 0x20, 0x48, 0xd1, 0x52, 0xc0, 0x8b, 0xab, 0xe2, 0x8a, 0x15, 0x68,
        0xbd, 0x89, 0x6f, 0x9f, 0x45, 0x75, 0xb4, 0x27, 0xc1, 0x72, 0x41, 0xfd,
        0x79, 0x89, 0xb0, 0x74, 0xa2, 0xe9, 0x61, 0x48, 0x4c, 0x54, 0xad, 0x6b,
        0x61, 0xbf, 0x0e, 0x27, 0x58, 0xb4, 0xf6, 0x9c, 0x2c, 0x9f, 0xc2, 0x3e,
        0x3b, 0xb3, 0x90, 0x41, 0xbc, 0x61, 0xcd, 0x01, 0x57, 0x90, 0x82, 0xec,
        0x46, 0xba, 0x4f, 0x89, 0x8e, 0x7f, 0x49, 0x4f, 0x46, 0x69, 0x37, 0x8b,
        0xa0, 0xba, 0x85, 0xe8, 0x42, 0xff, 0x9a, 0xa1, 0x53, 0x81, 0x5c, 0xf3,
        0x8e, 0x85, 0x1c, 0xd4, 0x90, 0x60, 0xa0, 0x37, 0x59, 0x04, 0x65, 0xa6,
        0xb5, 0x12, 0x00, 0xc3, 0x04, 0x51, 0xa7, 0x83, 0x96, 0x62, 0x3d, 0x49,
        0x97, 0xe8, 0x6b, 0x9a, 0x5d, 0x51, 0x24, 0xee, 0xad, 0x45, 0x18, 0x0f,
        0x3f, 0x97, 0xec, 0xdf, 0xcf, 0x42, 0x8a, 0x96, 0xc7, 0xd8, 0x82, 0x87,
        0x7f, 0x57, 0x70, 0x22, 0xfb, 0x29, 0x3e, 0x3c, 0xa3, 0xc1, 0xd5, 0x71,
        0xb3, 0x84, 0x06, 0x53, 0xa3, 0x86, 0x20, 0x35, 0xe3, 0x41, 0xb9, 0xd8,
        0x00, 0x22, 0x4f, 0x6d, 0xe6, 0xfd, 0xf0, 0xf4, 0xa2, 0x39, 0x0a, 0x1a,
        0x23, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x30, 0x30, 0x2e, 0x30, 0x0d,
        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x06, 0x30, 0x04, 0x82, 0x02, 0x61,
        0x2a, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14,
        0x45, 0x05, 0xf3, 0x4d, 0x3e, 0x7e, 0x9c, 0xf5, 0x08, 0xee, 0x2c, 0x13,
        0x32, 0xe3, 0xf2, 0x14, 0xe8, 0x0e, 0x71, 0x21, 0x30, 0x0d, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x01, 0x00, 0xa8, 0x28, 0xe5, 0x22, 0x65, 0xcf, 0x47, 0xfe,
        0x82, 0x17, 0x99, 0x20, 0xdb, 0xb1, 0x57, 0xd4, 0x91, 0x1a, 0x83, 0xde,
        0xc1, 0xaf, 0xc4, 0x1f, 0xfb, 0xa4, 0x6a, 0xad, 0xdc, 0x58, 0x72, 0xd9,
        0x9b, 0xab, 0xa5, 0xbb, 0xf4, 0x98, 0xd4, 0xdf, 0x36, 0xcb, 0xb5, 0x78,
        0xce, 0x4b, 0x25, 0x5b, 0x24, 0x92, 0xfe, 0xe8, 0xd4, 0xe4, 0xbd, 0x6f,
        0x71, 0x1a, 0x81, 0x2a, 0x6f, 0x35, 0x93, 0xf7, 0xcc, 0xed, 0xe5, 0x06,
        0xd2, 0x96, 0x41, 0xb5, 0xa9, 0x8a, 0xc0, 0xc9, 0x17, 0xe3, 0x13, 0x5e,
        0x94, 0x5e, 0xfa, 0xfc, 0xf0, 0x00, 0x2e, 0xe1, 0xd8, 0x1b, 0x23, 0x3f,
        0x7c, 0x4d, 0x9f, 0xfb, 0xb7, 0x95, 0xc1, 0x94, 0x7f, 0x7f, 0xb5, 0x4f,
        0x93, 0x6d, 0xc3, 0x2b, 0xb2, 0x28, 0x36, 0xd2, 0x7c, 0x01, 0x3c, 0xae,
        0x35, 0xdb, 0xc8, 0x95, 0x1b, 0x5f, 0x6c, 0x0f, 0x57, 0xb3, 0xcc, 0x97,
        0x98, 0x80, 0x06, 0xaa, 0xe4, 0x93, 0x1f, 0xb7, 0xa0, 0x54, 0xf1, 0x4f,
        0x6f, 0x11, 0xdf, 0xab, 0xd3, 0xbf, 0xf0, 0x3a, 0x81, 0x60, 0xaf, 0x7a,
        0xf7, 0x09, 0xd5, 0xae, 0x0c, 0x7d, 0xae, 0x8d, 0x47, 0x06, 0xbe, 0x11,
        0x6e, 0xf8, 0x7e, 0x49, 0xf8, 0xac, 0x24, 0x0a, 0x4b, 0xc2, 0xf6, 0xe8,
        0x2c, 0xec, 0x35, 0xef, 0xa9, 0x13, 0xb8, 0xd2, 0x9c, 0x92, 0x61, 0x91,
        0xec, 0x7b, 0x0c, 0xea, 0x9a, 0x71, 0x36, 0x15, 0x34, 0x2b, 0x7a, 0x25,
        0xac, 0xfe, 0xc7, 0x26, 0x89, 0x70, 0x3e, 0x64, 0x68, 0x97, 0x4b, 0xaa,
        0xc1, 0x24, 0x14, 0xbd, 0x45, 0x2f, 0xe0, 0xfe, 0xf4, 0x2b, 0x8e, 0x08,
        0x3e, 0xe4, 0xb5, 0x3d, 0x5d, 0xf4, 0xc3, 0xd6, 0x9c, 0xb5, 0x33, 0x1b,
        0x3b, 0xda, 0x6e, 0x99, 0x7b, 0x09, 0xd1, 0x30, 0x97, 0x23, 0x52, 0x6d,
        0x1b, 0x71, 0x3a, 0xf4, 0x54, 0xf0, 0xe5, 0x9e
        };

    WOLFSSL_X509* x509 = NULL;
    int certSize = (int)(sizeof(cert_der) / sizeof(unsigned char));
    const char *name1 = "aaaaa";
    int nameLen1 = (int)(XSTRLEN(name1));
    const char *name2 = "a";
    int nameLen2 = (int)(XSTRLEN(name2));
    const char *name3 = "abbbb";
    int nameLen3 = (int)(XSTRLEN(name3));
    const char *name4 = "bbb";
    int nameLen4 = (int)(XSTRLEN(name4));
    const char *name5 = "aaaaa";
    int nameLen5 = 6;
    const char badName[] = { 'a', 'a', '\0', 'a', 'a', 'a' };
    /* The cert's "a*" alt name is a partial-label wildcard. */
    const int partialExp = PARTIAL_WILDCARD_OK ? WOLFSSL_SUCCESS
                                               : WOLFSSL_FAILURE;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_buffer(
        cert_der, certSize, WOLFSSL_FILETYPE_ASN1));

    /* "a*" matches "aaaaa" only when RFC 6125 matching is restored */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, nameLen1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* "a*" matches "a" only when RFC 6125 matching is restored */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name2, nameLen2,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* "a*" matches "abbbb" only when RFC 6125 matching is restored */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name3, nameLen3,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* Ensure that "a*" does not match "bbb" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name4, nameLen4,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), 1);
    /* OpenSSL-compatible len handling should still accept the positive case. */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name5, 0,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name5, nameLen5,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* Embedded NUL in the compared host name must be rejected. */
    ExpectIntNE(wolfSSL_X509_check_host(x509, badName, 6,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);

    /* WOLFSSL_LEFT_MOST_WILDCARD_ONLY flag should fail on all cases, since
     * 'a*' alt name does not have wildcard left-most */

    /* Ensure that "a*" does not match "aaaaa" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name1, nameLen1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);
    /* Ensure that "a*" does not match "a" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name2, nameLen2,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);
    /* Ensure that "a*" does not match "abbbb" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name3, nameLen3,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);
    /* Ensure that "a*" does not match "bbb" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name4, nameLen4,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);

    wolfSSL_X509_free(x509);

#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_name_match2(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA)
    /* A certificate with the subject alternative name a*b* */
    const unsigned char cert_der[] = {
        0x30, 0x82, 0x03, 0xae, 0x30, 0x82, 0x02, 0x96, 0xa0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x14, 0x41, 0x8c, 0x8b, 0xaa, 0x0e, 0xd8, 0x5a, 0xc0, 0x52,
        0x46, 0x0e, 0xe5, 0xd8, 0xb9, 0x48, 0x93, 0x7e, 0x8a, 0x7c, 0x65, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x30, 0x77, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
        0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55,
        0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f,
        0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
        0x04, 0x0a, 0x0c, 0x0b, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20,
        0x49, 0x6e, 0x63, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x0b, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e,
        0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f,
        0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e,
        0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x34, 0x30, 0x35, 0x33,
        0x30, 0x32, 0x30, 0x34, 0x33, 0x34, 0x30, 0x5a, 0x17, 0x0d, 0x33, 0x34,
        0x30, 0x35, 0x32, 0x38, 0x32, 0x30, 0x34, 0x33, 0x34, 0x30, 0x5a, 0x30,
        0x77, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c,
        0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d,
        0x61, 0x6e, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x0b, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x49, 0x6e, 0x63,
        0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c, 0x0b, 0x45,
        0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e, 0x67, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77, 0x77,
        0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d,
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
        0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xa5, 0x60, 0x80,
        0xf3, 0xee, 0x19, 0xd2, 0xe4, 0x15, 0x94, 0x54, 0x12, 0x88, 0xee, 0xda,
        0x11, 0x11, 0x87, 0x99, 0x88, 0xb3, 0x71, 0xc7, 0x97, 0x78, 0x1b, 0x57,
        0x37, 0x1d, 0x0b, 0x1f, 0x2f, 0x2c, 0x35, 0x13, 0x75, 0xd3, 0x31, 0x3e,
        0x6f, 0x80, 0x21, 0xa5, 0xa3, 0xad, 0x10, 0x81, 0xb6, 0x37, 0xd4, 0x55,
        0x2e, 0xc1, 0xb8, 0x37, 0xa3, 0x3c, 0xe8, 0x81, 0x03, 0x3c, 0xda, 0x5f,
        0x6f, 0x45, 0x32, 0x2b, 0x0e, 0x99, 0x27, 0xfd, 0xe5, 0x6c, 0x07, 0xd9,
        0x4e, 0x0a, 0x8b, 0x23, 0x74, 0x96, 0x25, 0x97, 0xae, 0x6d, 0x19, 0xba,
        0xbf, 0x0f, 0xc8, 0xa1, 0xe5, 0xea, 0xa8, 0x00, 0x09, 0xc3, 0x9a, 0xef,
        0x09, 0x33, 0xc1, 0x33, 0x2e, 0x7b, 0x6d, 0xa7, 0x66, 0x87, 0xb6, 0x3a,
        0xb9, 0xdb, 0x4c, 0x5e, 0xb5, 0x55, 0x69, 0x37, 0x17, 0x92, 0x1f, 0xe3,
        0x53, 0x1a, 0x2d, 0x25, 0xd0, 0xcf, 0x72, 0x37, 0xc2, 0x89, 0x83, 0x78,
        0xcf, 0xac, 0x2e, 0x46, 0x92, 0x5c, 0x4a, 0xba, 0x7d, 0xa0, 0x22, 0x34,
        0xb1, 0x22, 0x26, 0x99, 0xda, 0xe8, 0x97, 0xe2, 0x0c, 0xd3, 0xbc, 0x97,
        0x7e, 0xa8, 0xb9, 0xe3, 0xe2, 0x7f, 0x56, 0xef, 0x22, 0xee, 0x15, 0x95,
        0xa6, 0xd1, 0xf4, 0xa7, 0xac, 0x4a, 0xab, 0xc1, 0x1a, 0xda, 0xc5, 0x5f,
        0xa5, 0x5e, 0x2f, 0x15, 0x9c, 0x36, 0xbe, 0xd3, 0x47, 0xb6, 0x86, 0xb9,
        0xc6, 0x59, 0x39, 0x36, 0xad, 0x84, 0x53, 0x95, 0x72, 0x91, 0x89, 0x51,
        0x32, 0x77, 0xf1, 0xa5, 0x93, 0xfe, 0xf0, 0x41, 0x7c, 0x64, 0xf1, 0xb0,
        0x8b, 0x81, 0x8d, 0x3a, 0x2c, 0x9e, 0xbe, 0x2e, 0x8b, 0xf7, 0x80, 0x63,
        0x35, 0x32, 0xfa, 0x26, 0xe0, 0x63, 0xbf, 0x5e, 0xaf, 0xf0, 0x08, 0xe0,
        0x80, 0x65, 0x38, 0xfa, 0x21, 0xaa, 0x91, 0x34, 0x48, 0x3d, 0x32, 0x5c,
        0xbf, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x32, 0x30, 0x30, 0x30, 0x0f,
        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x82, 0x04, 0x61,
        0x2a, 0x62, 0x2a, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16,
        0x04, 0x14, 0x3d, 0x55, 0x74, 0xf8, 0x3a, 0x26, 0x03, 0x8c, 0x6a, 0x2e,
        0x91, 0x0e, 0x18, 0x70, 0xb4, 0xa4, 0xcc, 0x04, 0x00, 0xd3, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
        0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x8f, 0x3b, 0xff, 0x46, 0x0c, 0xb5,
        0x21, 0xdc, 0xcf, 0x61, 0x9a, 0x25, 0x93, 0x99, 0x68, 0x2f, 0x16, 0x71,
        0x15, 0x00, 0x5f, 0xb0, 0x9b, 0x43, 0x5c, 0x47, 0xe2, 0x8e, 0xc8, 0xea,
        0xb3, 0x30, 0x4d, 0x87, 0x90, 0xcf, 0x24, 0x37, 0x5c, 0xfd, 0xc8, 0xc6,
        0x09, 0x36, 0xb2, 0xfb, 0xfd, 0xc1, 0x82, 0x92, 0x77, 0x5b, 0x9d, 0xeb,
        0xac, 0x47, 0xbc, 0xda, 0x7c, 0x89, 0x19, 0x03, 0x9e, 0xcd, 0x96, 0x2a,
        0x90, 0x55, 0x23, 0x19, 0xac, 0x9d, 0x49, 0xfb, 0xa0, 0x31, 0x7d, 0x6b,
        0x1a, 0x16, 0x13, 0xb1, 0xa9, 0xc9, 0xc4, 0xaf, 0xf1, 0xb4, 0xa7, 0x9b,
        0x08, 0x64, 0x6a, 0x09, 0xcd, 0x4a, 0x03, 0x4c, 0x93, 0xb6, 0xcf, 0x29,
        0xdb, 0x56, 0x88, 0x8e, 0xed, 0x08, 0x6d, 0x8d, 0x76, 0xa3, 0xd7, 0xc6,
        0x69, 0xa1, 0xf5, 0xd2, 0xd0, 0x0a, 0x4b, 0xfa, 0x88, 0x66, 0x6c, 0xe5,
        0x4a, 0xee, 0x13, 0xad, 0xad, 0x22, 0x25, 0x73, 0x39, 0x56, 0x74, 0x0e,
        0xda, 0xcd, 0x35, 0x67, 0xe3, 0x81, 0x5c, 0xc5, 0xae, 0x3c, 0x4f, 0x47,
        0x3e, 0x97, 0xde, 0xac, 0xf6, 0xe1, 0x26, 0xe2, 0xe0, 0x66, 0x48, 0x20,
        0x7c, 0x02, 0x81, 0x3e, 0x7d, 0x34, 0xb7, 0x73, 0x3e, 0x2e, 0xd6, 0x20,
        0x1c, 0xdf, 0xf1, 0xae, 0x86, 0x8b, 0xb2, 0xc2, 0x9b, 0x68, 0x9c, 0xf6,
        0x1a, 0x5e, 0x30, 0x06, 0x39, 0x0a, 0x1f, 0x7b, 0xd7, 0x18, 0x4b, 0x06,
        0x9d, 0xff, 0x84, 0x57, 0xcc, 0x92, 0xad, 0x81, 0x0a, 0x19, 0x11, 0xc4,
        0xac, 0x59, 0x00, 0xe8, 0x5a, 0x70, 0x78, 0xd6, 0x9f, 0xe0, 0x82, 0x2a,
        0x1f, 0x09, 0x36, 0x1c, 0x52, 0x98, 0xf7, 0x95, 0x8f, 0xf9, 0x48, 0x4f,
        0x30, 0x52, 0xb5, 0xf3, 0x8d, 0x13, 0x93, 0x27, 0xbe, 0xb4, 0x75, 0x39,
        0x65, 0xc6, 0x48, 0x4e, 0x32, 0xd7, 0xf4, 0xc3, 0x26, 0x8d
        };

    WOLFSSL_X509* x509 = NULL;
    int certSize = (int)(sizeof(cert_der) / sizeof(unsigned char));
    const char *name1 = "ab";
    int nameLen1 = (int)(XSTRLEN(name1));
    const char *name2 = "acccbccc";
    int nameLen2 = (int)(XSTRLEN(name2));
    const char *name3 = "accb";
    int nameLen3 = (int)(XSTRLEN(name3));
    const char *name4 = "accda";
    int nameLen4 = (int)(XSTRLEN(name4));
    const char *name5 = "acc\0bcc";
    int nameLen5 = 7;
    /* The cert's "a*b*" alt name is a partial-label wildcard. */
    const int partialExp = PARTIAL_WILDCARD_OK ? WOLFSSL_SUCCESS
                                               : WOLFSSL_FAILURE;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_buffer(
        cert_der, certSize, WOLFSSL_FILETYPE_ASN1));

    /* "a*b*" matches "ab" only when RFC 6125 matching is restored */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, nameLen1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* "a*b*" matches "acccbccc" only when RFC 6125 matching is restored */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name2, nameLen2,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* "a*b*" matches "accb" only when RFC 6125 matching is restored */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name3, nameLen3,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* Ensure that "a*b*" does not match "accda" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name4, nameLen4,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);

    /* WOLFSSL_LEFT_MOST_WILDCARD_ONLY flag should fail on all cases, since
     * 'a*b*' alt name does not have wildcard left-most */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, nameLen1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name2, nameLen2,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name3, nameLen3,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name4, nameLen4,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_FAILURE);

    /* openssl behavior replication on check len input handling: 0 for len is
     * OK as it should then use strlen(name1). The verdict must not depend on
     * how the length was supplied. */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, 0,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* Openssl also allows for len to include NULL terminator */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, nameLen1 + 1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), partialExp);
    /* Ensure that check string with NULL terminator in middle is
     * rejected */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name5, nameLen5,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);

    wolfSSL_X509_free(x509);

#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_name_match3(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA)
    /* A certificate with the subject alternative name *.example.com */
    const unsigned char cert_der[] = {
        0x30, 0x82, 0x03, 0xb7, 0x30, 0x82, 0x02, 0x9f, 0xa0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x14, 0x59, 0xbb, 0xf6, 0xde, 0xb8, 0x3d, 0x0e, 0x8c, 0xe4,
        0xbd, 0x98, 0xa3, 0xbe, 0x3e, 0x8f, 0xdc, 0xbd, 0x7f, 0xcc, 0xae, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x30, 0x77, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
        0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55,
        0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f,
        0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
        0x04, 0x0a, 0x0c, 0x0b, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20,
        0x49, 0x6e, 0x63, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x0b, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e,
        0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f,
        0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e,
        0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x34, 0x30, 0x35, 0x33,
        0x31, 0x30, 0x30, 0x33, 0x37, 0x34, 0x39, 0x5a, 0x17, 0x0d, 0x33, 0x34,
        0x30, 0x35, 0x32, 0x39, 0x30, 0x30, 0x33, 0x37, 0x34, 0x39, 0x5a, 0x30,
        0x77, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c,
        0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d,
        0x61, 0x6e, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x0b, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x49, 0x6e, 0x63,
        0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c, 0x0b, 0x45,
        0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e, 0x67, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77, 0x77,
        0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d,
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
        0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xda, 0x78, 0x16,
        0x05, 0x65, 0xf2, 0x85, 0xf2, 0x61, 0x7f, 0xb1, 0x4d, 0x73, 0xe2, 0x82,
        0xb5, 0x3d, 0xf7, 0x9d, 0x05, 0x65, 0xed, 0x9d, 0xc3, 0x29, 0x7a, 0x92,
        0x2c, 0x06, 0x5f, 0xc8, 0x13, 0x55, 0x42, 0x4e, 0xbd, 0xe2, 0x56, 0x2a,
        0x4b, 0xac, 0xe6, 0x1b, 0x10, 0xc9, 0xdb, 0x9a, 0x45, 0x36, 0xed, 0xf3,
        0x26, 0x8c, 0x22, 0x88, 0x1e, 0x6d, 0x2b, 0x41, 0xfa, 0x0d, 0x43, 0x88,
        0x88, 0xde, 0x8d, 0x2e, 0xca, 0x6e, 0x7c, 0x62, 0x66, 0x3e, 0xfa, 0x4e,
        0x71, 0xea, 0x7d, 0x3b, 0x32, 0x33, 0x5c, 0x7a, 0x7e, 0xea, 0x74, 0xbd,
        0xb6, 0x8f, 0x4c, 0x1c, 0x7a, 0x79, 0x94, 0xf1, 0xe8, 0x02, 0x67, 0x98,
        0x25, 0xb4, 0x31, 0x80, 0xc1, 0xae, 0xbf, 0xef, 0xf2, 0x6c, 0x78, 0x42,
        0xef, 0xb5, 0xc6, 0x01, 0x47, 0x79, 0x8d, 0x92, 0xce, 0xc1, 0xb5, 0x98,
        0x76, 0xf0, 0x84, 0xa2, 0x53, 0x90, 0xe5, 0x39, 0xc7, 0xbd, 0xf2, 0xbb,
        0xe3, 0x3f, 0x00, 0xf6, 0xf0, 0x46, 0x86, 0xee, 0x55, 0xbd, 0x2c, 0x1f,
        0x97, 0x24, 0x7c, 0xbc, 0xda, 0x2f, 0x1b, 0x53, 0xef, 0x26, 0x56, 0xcc,
        0xb7, 0xd8, 0xca, 0x17, 0x20, 0x4e, 0x62, 0x03, 0x66, 0x32, 0xb3, 0xd1,
        0x71, 0x26, 0x6c, 0xff, 0xd1, 0x9e, 0x44, 0x86, 0x2a, 0xae, 0xba, 0x43,
        0x00, 0x13, 0x7e, 0x50, 0xdd, 0x3e, 0x27, 0x39, 0x70, 0x1c, 0x0c, 0x0b,
        0xe8, 0xa2, 0xae, 0x03, 0x09, 0x2e, 0xd8, 0x71, 0xee, 0x7b, 0x1a, 0x09,
        0x2d, 0xe1, 0xd5, 0xde, 0xf5, 0xa3, 0x36, 0x77, 0x90, 0x97, 0x99, 0xd7,
        0x6c, 0xb7, 0x5c, 0x9d, 0xf7, 0x7e, 0x41, 0x89, 0xfe, 0xe4, 0x08, 0xc6,
        0x0b, 0xe4, 0x9b, 0x5f, 0x51, 0xa6, 0x08, 0xb8, 0x99, 0x81, 0xe9, 0xce,
        0xb4, 0x2d, 0xb2, 0x92, 0x9f, 0xe5, 0x1a, 0x98, 0x76, 0x20, 0x70, 0x54,
        0x93, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x3b, 0x30, 0x39, 0x30, 0x18,
        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x11, 0x30, 0x0f, 0x82, 0x0d, 0x2a,
        0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x60,
        0xd4, 0x26, 0xbb, 0xcc, 0x7c, 0x29, 0xa2, 0x88, 0x3c, 0x76, 0x7d, 0xb4,
        0x86, 0x8b, 0x47, 0x64, 0x5b, 0x87, 0xe0, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82,
        0x01, 0x01, 0x00, 0xc3, 0x0d, 0x03, 0x67, 0xbb, 0x47, 0x8b, 0xf3, 0x20,
        0xdc, 0x7d, 0x2e, 0xe1, 0xd9, 0xf0, 0x01, 0xc4, 0x66, 0xc2, 0xe1, 0xcd,
        0xc3, 0x4a, 0x72, 0xf0, 0x6e, 0x38, 0xcf, 0x63, 0x01, 0x96, 0x9e, 0x84,
        0xb9, 0xce, 0x1d, 0xba, 0x4b, 0xe0, 0x70, 0x86, 0x2b, 0x5a, 0xab, 0xec,
        0xbf, 0xc2, 0xaa, 0x64, 0xa2, 0x6c, 0xd2, 0x42, 0x52, 0xd4, 0xbe, 0x8a,
        0xca, 0x9c, 0x03, 0xf3, 0xd6, 0x5f, 0xcd, 0x23, 0x9f, 0xf5, 0xa9, 0x04,
        0x40, 0x5b, 0x66, 0x78, 0xc0, 0xac, 0xa1, 0xdb, 0x5d, 0xd1, 0x94, 0xfc,
        0x47, 0x94, 0xf5, 0x45, 0xe3, 0x70, 0x13, 0x3f, 0x66, 0x6d, 0xdd, 0x73,
        0x68, 0x68, 0xe2, 0xd2, 0x89, 0xcb, 0x7f, 0xc6, 0xca, 0xd6, 0x96, 0x0b,
        0xcc, 0xdd, 0xa1, 0x74, 0xda, 0x33, 0xe8, 0x9e, 0xda, 0xb7, 0xd9, 0x12,
        0xab, 0x85, 0x9d, 0x0c, 0xde, 0xa0, 0x7d, 0x7e, 0xa1, 0x91, 0xed, 0xe5,
        0x32, 0x7c, 0xc5, 0xea, 0x1d, 0x4a, 0xb5, 0x38, 0x63, 0x17, 0xf3, 0x4f,
        0x2c, 0x4a, 0x58, 0x86, 0x09, 0x33, 0x86, 0xc4, 0xe7, 0x56, 0x6f, 0x32,
        0x71, 0xb7, 0xd0, 0x83, 0x12, 0x9e, 0x26, 0x0a, 0x3a, 0x45, 0xcb, 0xd7,
        0x4e, 0xab, 0xa4, 0xc3, 0xee, 0x4c, 0xc0, 0x38, 0xa1, 0xfa, 0xba, 0xfa,
        0xb7, 0x80, 0x69, 0x67, 0xa3, 0xef, 0x89, 0xba, 0xce, 0x89, 0x91, 0x3d,
        0x6a, 0x76, 0xe9, 0x3b, 0x32, 0x86, 0x76, 0x85, 0x6b, 0x4f, 0x7f, 0xbc,
        0x7a, 0x5b, 0x31, 0x92, 0x79, 0x35, 0xf8, 0xb9, 0xb1, 0xd7, 0xdb, 0xa9,
        0x6a, 0x8a, 0x91, 0x60, 0x65, 0xd4, 0x76, 0x54, 0x55, 0x57, 0xb9, 0x35,
        0xe0, 0xf5, 0xbb, 0x8f, 0xd4, 0x40, 0x75, 0xbb, 0x47, 0xa8, 0xf9, 0x0f,
        0xea, 0xc9, 0x6e, 0x84, 0xd5, 0xf5, 0x58, 0x2d, 0xe5, 0x76, 0x7b, 0xdf,
        0x97, 0x05, 0x5e, 0xaf, 0x50, 0xf5, 0x48
        };

    WOLFSSL_X509* x509 = NULL;
    int certSize = (int)(sizeof(cert_der) / sizeof(unsigned char));
    const char *name1 = "foo.example.com";
    int nameLen1 = (int)(XSTRLEN(name1));
    const char *name2 = "x.y.example.com";
    int nameLen2 = (int)(XSTRLEN(name2));
    const char *name3 = "example.com";
    int nameLen3 = (int)(XSTRLEN(name3));
    const char *name4 = "foo.example.com";
    int nameLen4 = (int)(XSTRLEN(name4)) + 1;
    const char badName[] = { 'f', 'o', 'o', '.', 'e', 'x', '\0', 'a', 'm',
        'p', 'l', 'e', '.', 'c', 'o', 'm' };

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_buffer(
        cert_der, certSize, WOLFSSL_FILETYPE_ASN1));

    /* Ensure that "*.example.com" matches "foo.example.com" */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, nameLen1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);
    /* strlen()-driven and NUL-inclusive lengths should both preserve match. */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, 0,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name4, nameLen4,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);
    /* Ensure that "*.example.com" does NOT match "x.y.example.com" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name2, nameLen2,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);
    /* Ensure that "*.example.com" does NOT match "example.com" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name3, nameLen3,
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);
    /* Embedded NUL must remain rejected. */
    ExpectIntNE(wolfSSL_X509_check_host(x509, badName, (int)sizeof(badName),
        WOLFSSL_ALWAYS_CHECK_SUBJECT, NULL), WOLFSSL_SUCCESS);

    /* WOLFSSL_LEFT_MOST_WILDCARD_ONLY, should match "foo.example.com" */
    ExpectIntEQ(wolfSSL_X509_check_host(x509, name1, nameLen1,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);
    /* WOLFSSL_LEFT_MOST_WILDCARD_ONLY, should NOT  match "x.y.example.com" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name2, nameLen2,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);
    /* WOLFSSL_LEFT_MOST_WILDCARD_ONLY, should NOT match "example.com" */
    ExpectIntNE(wolfSSL_X509_check_host(x509, name3, nameLen3,
        WOLFSSL_ALWAYS_CHECK_SUBJECT | WOLFSSL_LEFT_MOST_WILDCARD_ONLY,
        NULL), WOLFSSL_SUCCESS);

    wolfSSL_X509_free(x509);

#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_ALLOW_SINGLE_LABEL_HOSTNAME
    #define SINGLE_LABEL_OK 1
#else
    #define SINGLE_LABEL_OK 0
#endif

int test_wolfssl_local_IsValidFQDN(void) {
    EXPECT_DECLS;
#if !defined(NO_ASN) && !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS)
    static const struct { const char *str; int is_FQDN; } test_cases[] = {
        {"example.com",                  1},
        {"example.com.",                 1},   /* trailing dot (absolute form) */
        {"sub.example.com",              1},
        {"a.b",                          1},   /* minimal two-label */
        {"xn--nxasmq5b.com",             1},   /* punycode / IDN (ACE form) */
        {"test_underscore.example.com",  1},   /* underscore in non-TLD label */
        {"_leading.example.com",         1}, /* underscore at start of label */
        {"trailing_.example.com",        1},/* underscore at end of non-TLD label */
        {"123.numericlabel.example.com", 1},   /* numeric labels are fine */
        {"example.12a3",                 1},   /* TLD with letters + digits */
        {"ex--ample.com",                1},   /* double hyphen inside label (allowed) */
        {"A.B.C",                        1},   /* uppercase OK (case-insensitive rules) */

        {"example",                      SINGLE_LABEL_OK}, /* single label (not fully qualified) */
        {"example.",                     SINGLE_LABEL_OK}, /* becomes single label after dot strip */
        {"12345",                        0},   /* all-numeric single label */
        {"host_1",                       0},   /* underscore in single label */
        {".example.com",                 0},   /* leading dot -- empty first label */
        {"example..com",                 0},   /* empty label (consecutive dots) */
        {"-example.com",                 0},   /* label starts with '-' */
        {"example-.com",                 0},   /* label ends with '-' */
        {"example.com-",                 0},   /* final label ends with '-' */
        {"example.com_",                 0},   /* underscore in TLD (forbidden) */
        {"example._com",                 0},   /* underscore in TLD (forbidden) */
        {"ex@mple.com",                  0},   /* illegal character '@' */
        {"example com.com",              0},   /* illegal character ' ' */
        {"",                             0},   /* empty string */
        {NULL,                           0},   /* NULL pointer */
        {"com",                          SINGLE_LABEL_OK}, /* single label */
        {"123.456",                      0},   /* all-numeric final label (no alpha) */
        {"example.123",                  0},   /* all-numeric TLD (no alpha) */
        {"a",                            SINGLE_LABEL_OK}, /* single label, one character */
        {"example.123a",                 1},   /* TLD with at least one letter -- valid */
    };

    int i;
    for (i = 0; i < (int)(sizeof(test_cases) / sizeof(test_cases[0])); i++) {
        ExpectIntEQ(wolfssl_local_IsValidFQDN(
                        test_cases[i].str,
                        test_cases[i].str ? (word32)strlen(test_cases[i].str) : 0),
                        test_cases[i].is_FQDN);
        if (! EXPECT_SUCCESS()) {
            fprintf(stderr, "wolfssl_local_IsValidFQDN() wrong result for "
                    "case %d \"%s\"\n", i,
                    test_cases[i].str ? test_cases[i].str : "(null)");
            break;
        }
    }

    /* Additional corner cases (length & label-size boundaries) */
    {
        char buf[300];

        /* 253 chars (max allowed), with 63 byte labels (max allowed) - valid */
        memset(buf, 'a', 251);
        for (i=63; i < 251; i+=64)
            buf[i] = '.';
        buf[251] = '.';
        buf[252] = 'b';
        buf[253] = '\0';
        ExpectIntEQ(wolfssl_local_IsValidFQDN(buf, (word32)strlen(buf)), 1);

        /* 254 chars (one too long) - invalid */
        memset(buf, 'a', 252);
        for (i=63; i < 251; i+=64)
            buf[i] = '.';
        buf[252] = '.';
        buf[253] = 'b';
        buf[254] = '\0';
        ExpectIntEQ(wolfssl_local_IsValidFQDN(buf, (word32)strlen(buf)), 0);

        /* 64-char label (one too long) */
        memset(buf, 'a', 64);
        buf[64] = '.';
        buf[65] = 'c';
        buf[66] = 'o';
        buf[67] = 'm';
        buf[68] = '\0';
        ExpectIntEQ(wolfssl_local_IsValidFQDN(buf, (word32)strlen(buf)), 0);

        /* Explicit nameSz == 0 (even with non-NULL pointer) */
        ExpectIntEQ(wolfssl_local_IsValidFQDN("example.com", 0), 0);
    }

#endif /* !NO_ASN && !WOLFCRYPT_ONLY && !NO_CERTS */
    return EXPECT_RESULT();
}

/* Verify that MatchDomainName() refuses to expand wildcards across IDNA
 * A-labels (xn-- prefix) per RFC 6125 sec. 6.4.3 / RFC 9525 sec. 6.3.
 *
 * MatchDomainName() is exposed for testing via the visibility mechanism
 * declared in wolfssl/internal.h. */
int test_wolfSSL_MatchDomainName_idn(void)
{
    EXPECT_DECLS;
#if !defined(NO_ASN) && !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS)
    static const struct {
        const char* pattern;
        const char* host;
        unsigned int flags;
        int expected; /* 1 = match, 0 = no match */
        const char* note;
    } cases[] = {
        /* Partial wildcard whose literal prefix overlaps "xn--" must NOT
         * match an A-label hostname. */
        { "x*.example.com",      "xn--rger-koa.example.com", 0, 0,
          "partial wildcard vs A-label" },
        /* Wildcard embedded inside an A-label pattern must NOT match. */
        { "xn--*.example.com",   "xn--rger-koa.example.com", 0, 0,
          "wildcard inside A-label pattern" },
        /* Full left-most wildcard MUST NOT match an A-label hostname
         * (RFC 9525 sec. 6.3 strengthens RFC 6125 SHOULD NOT to MUST NOT). */
        { "*.example.com",       "xn--rger-koa.example.com", 0, 0,
          "full wildcard vs A-label hostname" },
        /* A-label appearing in an inner label still disables wildcard
         * matching against the entire reference identifier. */
        { "*.example.com",       "foo.xn--bar.example.com",  0, 0,
          "wildcard with A-label in inner label" },
        /* Case-insensitive A-label detection: "XN--" is also an A-label. */
        { "x*.example.com",      "XN--rger-koa.example.com", 0, 0,
          "uppercase A-label prefix" },
        /* Control: full wildcard SHOULD continue to match plain ASCII. */
        { "*.example.com",       "foo.example.com",          0, 1,
          "wildcard matches non-IDN" },
        /* Control: exact A-label match (no wildcard in pattern) must work. */
        { "xn--rger-koa.example.com", "xn--rger-koa.example.com", 0, 1,
          "exact A-label match" },
        /* Control: a label that merely begins with 'x' (not 'xn--') is not
         * an A-label and must still wildcard-match. */
        { "*.example.com",       "xyz.example.com",          0, 1,
          "non-A-label x-prefix" },
        /* Control: the A-label gate is not what rejects this one. */
        { "x*.example.com",      "xyz.example.com",          0,
          PARTIAL_WILDCARD_OK, "partial wildcard non-IDN" },

        /* Trailing-dot normalization: absolute-form FQDN ("example.com.")
         * must match the same FQDN with or without the trailing dot, on
         * either side of the comparison. RFC 1035 / RFC 6125. */
        { "example.com",         "example.com.",             0, 1,
          "trailing dot on host" },
        { "example.com.",        "example.com",              0, 1,
          "trailing dot on pattern" },
        { "example.com.",        "example.com.",             0, 1,
          "trailing dot on both" },
        { "*.example.com",       "foo.example.com.",         0, 1,
          "trailing dot on host with wildcard pattern" },
        /* Trailing dot must not cause an A-label gate to misfire. */
        { "*.example.com",       "xn--rger-koa.example.com.", 0, 0,
          "trailing dot on A-label host" },
        /* Same trailing-dot normalization under WOLFSSL_LEFT_MOST_WILDCARD_ONLY. */
        { "*.example.com",       "foo.example.com.",
          WOLFSSL_LEFT_MOST_WILDCARD_ONLY, 1,
          "trailing dot, leftWildcardOnly" },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int got = MatchDomainName(
                    cases[i].pattern, (int)XSTRLEN(cases[i].pattern),
                    cases[i].host,    (word32)XSTRLEN(cases[i].host),
                    cases[i].flags);
        ExpectIntEQ(got, cases[i].expected);
        if (! EXPECT_SUCCESS()) {
            fprintf(stderr,
                "MatchDomainName(\"%s\", \"%s\", flags=0x%x) = %d, "
                "expected %d (%s)\n",
                cases[i].pattern, cases[i].host, cases[i].flags,
                got, cases[i].expected, cases[i].note);
            break;
        }
    }
#endif /* !NO_ASN && !WOLFCRYPT_ONLY && !NO_CERTS */
    return EXPECT_RESULT();
}

/* Regression test mirroring curl test 311 ("HTTPS wrong subjectAltName but
 * right CN"). The leaf Subject CN is the wanted host ("localhost") while its
 * only dNSName SAN carries an embedded NUL ("localhost\0h"). Such a SAN is an
 * invalid presented identifier (RFC 6125 Sec. 6.3 / RFC 9525 Sec. 6.3), not a
 * malformed certificate, so the certificate must parse. Verification must then
 * report DOMAIN_NAME_MISMATCH: the SAN presence suppresses Subject CN fallback
 * and the NUL name can never match the NUL-free reference host, so the
 * otherwise-correct CN must not rescue it. Before the parser stored rather than
 * rejected the entry, verification aborted earlier with ASN_PARSE_E. */
int test_wolfSSL_X509_check_host_embedded_nul_san(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(NO_ASN)
    WOLFSSL_EVP_PKEY* priv = NULL;
    WOLFSSL_X509* leaf = NULL;
    const char* server_cert = "./certs/test/server-goodcn.pem";
    const char host[] = "localhost";
    /* dNSName "localhost" + embedded NUL + 'h', length 11. */
    static const byte nulSan[] = {
        'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', '\0', 'h'
    };
    byte* keyPt = NULL;
    const byte* der = NULL;
    int derSz = 0;
    DecodedCert dCert;
    int parseRet = -1;

    keyPt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
        (const unsigned char**)&keyPt, sizeof_server_key_der_2048));

    /* server-goodcn.pem has CN=localhost and no SAN; add one dNSName SAN that
     * carries an embedded NUL, then re-sign so the SAN is serialized. */
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(server_cert,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(leaf, (const char*)nulSan,
        sizeof(nulSan), ASN_DNS_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leaf, priv, EVP_sha256()), 0);

    /* Regression pin: the signed certificate must parse despite the embedded
     * NUL (it aborted with ASN_PARSE_E before the parser stored the entry). */
    ExpectNotNull(der = wolfSSL_X509_get_der(leaf, &derSz));
    ExpectIntGT(derSz, 0);
    if ((der != NULL) && (derSz > 0)) {
        wc_InitDecodedCert(&dCert, der, (word32)derSz, NULL);
        parseRet = wc_ParseCert(&dCert, CERT_TYPE, NO_VERIFY, NULL);
        ExpectIntEQ(parseRet, 0);
        wc_FreeDecodedCert(&dCert);
    }

    /* Security pin: the host must still be rejected. With parsing now
     * succeeding, the only remaining failure path in check_host for a
     * non-IP host is the hostname comparison, so a failure here means
     * DOMAIN_NAME_MISMATCH: the SAN presence suppressed CN fallback and the
     * NUL name did not match. The correct CN must not rescue the wrong SAN. */
    ExpectIntEQ(wolfSSL_X509_check_host(leaf, host, XSTRLEN(host), 0, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    wolfSSL_X509_free(leaf);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

/* Verify that MatchDomainName() enforces RFC 6125 sec. 6.4.3 / RFC 9525
 * sec. 6.3 and CA/Browser Forum BR sec. 3.2.2.6 wildcard placement rules:
 * a wildcard is confined to the left-most label, and a bare wildcard label
 * ("*") requires at least two further labels.  Regression test for the
 * x509-limbo findings that "*", "*.com" and "foo.*.example.com" were matched.
 *
 * MatchDomainName() is exposed for testing via the visibility mechanism
 * declared in wolfssl/internal.h. */
int test_wolfSSL_MatchDomainName_wildcard(void)
{
    EXPECT_DECLS;
#if !defined(NO_ASN) && !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS)
    static const struct {
        const char* pattern;
        const char* host;
        unsigned int flags;
        int expected; /* 1 = match, 0 = no match */
        const char* note;
    } cases[] = {
        /* --- The reported forbidden patterns must NOT match. --- */
        /* Bare wildcard: matches any single-label name. */
        { "*",                   "com",                 0, 0, "bare wildcard" },
        { "*",                   "anything",            0, 0,
          "bare wildcard 2" },
        /* Wildcard not in the left-most label. */
        { "foo.*.example.com",   "foo.bar.example.com", 0, 0,
          "wildcard in middle label" },
        { "foo.*.example.com",   "foo.x.example.com",   0, 0,
          "wildcard in middle label 2" },
        /* Bare wildcard immediately left of a public/registry suffix. */
        { "*.com",               "example.com",         0, 0,
          "public-suffix wildcard" },
        { "*.com",               "evil.com",            0, 0,
          "public-suffix wildcard 2" },
        /* Two label-spanning wildcards: the second is not left-most. */
        { "*.*.example.com",     "a.b.example.com",     0, 0,
          "second wildcard not left-most" },

        /* --- Legitimate wildcards must still match. --- */
        { "*.example.com",       "foo.example.com",     0, 1,
          "single left-most wildcard" },
        { "*.example.com",       "bar.example.com",     0, 1,
          "single left-most wildcard 2" },
        /* Two labels after the wildcard is sufficient; no public-suffix list
         * is consulted (matching OpenSSL). */
        { "*.co.uk",             "foo.co.uk",           0, 1,
          "two labels after wildcard" },
        /* Partial left-most wildcards are rejected per RFC 9525 sec. 6.3
         * unless WOLFSSL_ALLOW_PARTIAL_WILDCARDS restores RFC 6125 rule 3. */
        { "a*.example.com",      "abc.example.com",     0,
          PARTIAL_WILDCARD_OK, "partial left-most wildcard" },
        /* A wildcard never spans a label separator. */
        { "*.example.com",       "foo.bar.example.com", 0, 0,
          "wildcard does not cross a dot" },

        { "HOST",                "host",
          WOLFSSL_LEFT_MOST_WILDCARD_ONLY, SINGLE_LABEL_OK,
          "single-label host, case folded" },
        { "h*",                  "host",
          WOLFSSL_LEFT_MOST_WILDCARD_ONLY, 0,
          "single-label host, partial wildcard" },

        /* --- WOLFSSL_NO_PARTIAL_WILDCARDS: the wildcard must be the whole
         * left-most label (RFC 9525 sec. 6.3). --- */
        { "*.example.com",       "foo.example.com",
          WOLFSSL_NO_PARTIAL_WILDCARDS, 1, "whole-label wildcard kept" },
        { "foobar.example.com",  "foobar.example.com",
          WOLFSSL_NO_PARTIAL_WILDCARDS, 1, "exact name kept" },
        { "foo*.example.com",    "foobar.example.com",
          WOLFSSL_NO_PARTIAL_WILDCARDS, 0, "partial wildcard refused" },
        { "foo*.example.com",    "foo.example.com",
          WOLFSSL_NO_PARTIAL_WILDCARDS, 0,
          "partial wildcard, empty span refused" },
        { "*foo.example.com",    "barfoo.example.com",
          WOLFSSL_NO_PARTIAL_WILDCARDS, 0,
          "trailing partial wildcard refused" },
        { "a*",                  "aaaaa",
          WOLFSSL_NO_PARTIAL_WILDCARDS, 0,
          "single-label partial wildcard refused" },

        /* --- WOLFSSL_NO_WILDCARDS: no wildcard interpretation at all. --- */
        { "foobar.example.com",  "foobar.example.com",
          WOLFSSL_NO_WILDCARDS, 1, "exact name kept" },
        { "FOOBAR.example.com",  "foobar.example.com",
          WOLFSSL_NO_WILDCARDS, 1, "exact name case folded" },
        { "*.example.com",       "foo.example.com",
          WOLFSSL_NO_WILDCARDS, 0, "whole-label wildcard refused" },
        { "foo*.example.com",    "foobar.example.com",
          WOLFSSL_NO_WILDCARDS, 0, "partial wildcard refused" },
        { "a*",                  "aaaaa",
          WOLFSSL_NO_WILDCARDS, 0, "single-label wildcard refused" },
        { "foobar.example.com",  "other.example.com",
          WOLFSSL_NO_WILDCARDS, 0, "non-matching exact name" },

        /* --- Default flags reject every partial-label form; defining
         * WOLFSSL_ALLOW_PARTIAL_WILDCARDS brings RFC 6125 rule 3 back. --- */
        { "foo*.example.com",    "foobar.example.com", 0,
          PARTIAL_WILDCARD_OK, "partial wildcard" },
        { "foo*.example.com",    "foo.example.com",    0,
          PARTIAL_WILDCARD_OK, "partial wildcard, empty span" },
        { "a*",                  "aaaaa",              0,
          PARTIAL_WILDCARD_OK, "zero-dot partial wildcard" },
        { "*localhost",          "localhost",          0,
          PARTIAL_WILDCARD_OK, "zero-dot partial wildcard 2" },
        { "f*o.example.com",     "fXo.example.com",    0,
          PARTIAL_WILDCARD_OK, "wildcard inside the left-most label" },

        /* The whole-label form is unaffected by the macro. */
        { "*.example.com",       "foo.example.com",    0, 1,
          "whole-label wildcard" },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int got = MatchDomainName(
                    cases[i].pattern, (int)XSTRLEN(cases[i].pattern),
                    cases[i].host,    (word32)XSTRLEN(cases[i].host),
                    cases[i].flags);
        ExpectIntEQ(got, cases[i].expected);
        if (! EXPECT_SUCCESS()) {
            fprintf(stderr,
                "MatchDomainName(\"%s\", \"%s\", flags=0x%x) = %d, "
                "expected %d (%s)\n",
                cases[i].pattern, cases[i].host, cases[i].flags,
                got, cases[i].expected, cases[i].note);
            break;
        }
    }
#endif /* !NO_ASN && !WOLFCRYPT_ONLY && !NO_CERTS */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_max_altnames(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(NO_RSA)

    /* Only test if max alt names has not been modified */
#if WOLFSSL_MAX_ALT_NAMES <= 1024

    WOLFSSL_CTX* ctx = NULL;
    /* File contains a certificate encoded with 130 subject alternative names */
    const char* over_max_altnames_cert = \
        "./certs/test/cert-over-max-altnames.pem";

#ifndef NO_WOLFSSL_SERVER
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#endif

    ExpectIntNE(wolfSSL_CTX_load_verify_locations_ex(ctx,
            over_max_altnames_cert, NULL, WOLFSSL_LOAD_FLAG_NONE),
            WOLFSSL_SUCCESS);
    wolfSSL_CTX_free(ctx);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_max_name_constraints(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)

    /* Only test if max name constraints has not been modified */
#if WOLFSSL_MAX_NAME_CONSTRAINTS == 128

    WOLFSSL_CTX* ctx = NULL;
    /* File contains a certificate with 130 name constraints */
    const char* over_max_nc = "./certs/test/cert-over-max-nc.pem";

#ifndef NO_WOLFSSL_SERVER
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#endif

    ExpectIntNE(wolfSSL_CTX_load_verify_locations_ex(ctx, over_max_nc,
            NULL, WOLFSSL_LOAD_FLAG_NONE), WOLFSSL_SUCCESS);
    wolfSSL_CTX_free(ctx);
#endif

#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_max_name_entries(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_TLS) && !defined(NO_RSA)

    /* Only test if max name entries has not been modified */
#if WC_MAX_NAME_ENTRIES == 16

    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    /* Self-signed CAs with 16 and 17 attributes in the subject and issuer */
    const char* max_entries = "./certs/test/cert-max-name-entries.pem";
    const char* over_max_entries = "./certs/test/cert-over-max-name-entries.pem";

    /* The X509_NAME entries are added straight to the X509. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(max_entries,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_NAME_entry_count(
        wolfSSL_X509_get_subject_name(x509)), WC_MAX_NAME_ENTRIES);
    ExpectIntEQ(wolfSSL_X509_NAME_entry_count(
        wolfSSL_X509_get_issuer_name(x509)), WC_MAX_NAME_ENTRIES);
    wolfSSL_X509_free(x509);
    x509 = NULL;
    ExpectNull(x509 = wolfSSL_X509_load_certificate_file(over_max_entries,
        WOLFSSL_FILETYPE_PEM));
    wolfSSL_X509_free(x509);

    /* Loading a CA doesn't build the X509_NAMEs, but still rejects names
     * that they can't hold. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, max_entries, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerLoadCA(cm, over_max_entries, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
#endif

#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_ca(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL_X509 *x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_check_ca(NULL), 0);
    ExpectIntEQ(wolfSSL_X509_check_ca(x509), 1);
    wolfSSL_X509_free(x509);

    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectIntEQ(wolfSSL_X509_check_ca(x509), 0);
    if (x509 != NULL) {
        x509->extKeyUsageCrit = 1;
    }
    ExpectIntEQ(wolfSSL_X509_check_ca(x509), 4);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_X509_get_signature_nid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509*   x509 = NULL;

    ExpectIntEQ(X509_get_signature_nid(NULL), 0);
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_get_signature_nid(x509), NID_sha256WithRSAEncryption);
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_cmp(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_RSA)
    XFILE file1 = XBADFILE;
    XFILE file2 = XBADFILE;
    WOLFSSL_X509* cert1 = NULL;
    WOLFSSL_X509* cert2 = NULL;
    WOLFSSL_X509* empty = NULL;

    ExpectTrue((file1 = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectTrue((file2 = XFOPEN("./certs/3072/client-cert.pem", "rb")) !=
        XBADFILE);

    ExpectNotNull(cert1 = wolfSSL_PEM_read_X509(file1, NULL, NULL, NULL));
    ExpectNotNull(cert2 = wolfSSL_PEM_read_X509(file2, NULL, NULL, NULL));
    if (file1 != XBADFILE)
        fclose(file1);
    if (file2 != XBADFILE)
        fclose(file2);

    ExpectNotNull(empty = wolfSSL_X509_new());

    /* wolfSSL_X509_cmp() testing matching certs */
    ExpectIntEQ(0, wolfSSL_X509_cmp(cert1, cert1));

    /* wolfSSL_X509_cmp() testing mismatched certs */
    ExpectIntEQ(-1, wolfSSL_X509_cmp(cert1, cert2));

    /* wolfSSL_X509_cmp() testing NULL, valid args */
    ExpectIntEQ(WC_NO_ERR_TRACE(BAD_FUNC_ARG), wolfSSL_X509_cmp(NULL, cert2));

    /* wolfSSL_X509_cmp() testing valid, NULL args */
    ExpectIntEQ(WC_NO_ERR_TRACE(BAD_FUNC_ARG), wolfSSL_X509_cmp(cert1, NULL));

    /* wolfSSL_X509_cmp() testing NULL, NULL args */
    ExpectIntEQ(WC_NO_ERR_TRACE(BAD_FUNC_ARG), wolfSSL_X509_cmp(NULL, NULL));

    /* wolfSSL_X509_cmp() testing empty cert */
    ExpectIntEQ(WOLFSSL_FATAL_ERROR, wolfSSL_X509_cmp(empty, cert2));
    ExpectIntEQ(WOLFSSL_FATAL_ERROR, wolfSSL_X509_cmp(cert1, empty));

    wolfSSL_X509_free(empty);
    wolfSSL_X509_free(cert2);
    wolfSSL_X509_free(cert1);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_purpose(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL_X509* serverOnly = NULL;
    WOLFSSL_X509* both = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* inter = NULL;
    WOLFSSL_X509* anyEku = NULL;
    WOLFSSL_X509* nsType = NULL;
    WOLFSSL_X509* nsCaOnly = NULL;
    WOLFSSL_X509* nsZeroMask = NULL;
    WOLFSSL_X509* codeSign = NULL;
    WOLFSSL_X509* tsa = NULL;
    WOLFSSL_X509* tsaBadKu = NULL;
    WOLFSSL_X509* tsaExtraEku = NULL;
    WOLFSSL_X509* emptyEku = NULL;
    WOLFSSL_X509* v1Root = NULL;
#ifndef IGNORE_NETSCAPE_CERT_TYPE
    WOLFSSL_X509* nsSetZero = NULL;
#endif
#ifdef OPENSSL_ALL
    WOLFSSL_X509* built = NULL;
    WOLFSSL_X509_EXTENSION* ekuExt = NULL;
    WOLFSSL_ASN1_OBJECT* ekuObj = NULL;
    WOLFSSL_ASN1_STRING* ekuStr = NULL;
#endif
#ifdef HAVE_ECC
    WOLFSSL_X509* v1SelfIssued = NULL;
#endif

    /* leaf-cert.pem: extendedKeyUsage of serverAuth only, keyUsage of
     * digitalSignature + keyEncipherment. */
    ExpectNotNull(serverOnly = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/untrusted_anchor/leaf-cert.pem",
        WOLFSSL_FILETYPE_PEM));
    /* server-cert.pem: serverAuth + clientAuth. */
    ExpectNotNull(both = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    /* ca-int-cert.pem: keyUsage but no extendedKeyUsage. */
    ExpectNotNull(inter = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/ca-int-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* any-eku-cert.pem: extendedKeyUsage of anyExtendedKeyUsage. */
    ExpectNotNull(anyEku = wolfSSL_X509_load_certificate_file(
        "./certs/any-eku-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* ns-cert-type-cert.pem: netscape-cert-type of SSL client, with an
     * extendedKeyUsage that allows both TLS roles. */
    ExpectNotNull(nsType = wolfSSL_X509_load_certificate_file(
        "./certs/ns-cert-type-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* ns-ca-only-cert.pem: a netscape-cert-type of SSL CA and nothing else -
     * no basicConstraints and no keyUsage - so the netscape type is the only
     * thing that can say whether it is a CA. */
    ExpectNotNull(nsCaOnly = wolfSSL_X509_load_certificate_file(
        "./certs/ns-ca-only-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* ns-zero-mask-cert.pem: a netscape-cert-type that is present but encodes
     * no bits at all, so it permits nothing.  Its keyUsage would otherwise
     * allow the TLS and S/MIME leaf roles. */
    ExpectNotNull(nsZeroMask = wolfSSL_X509_load_certificate_file(
        "./certs/ns-zero-mask-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* code-sign-cert.pem: the one shape that satisfies the code signing rule -
     * a critical keyUsage of digitalSignature alone, and an extendedKeyUsage
     * of codeSigning alone. */
    ExpectNotNull(codeSign = wolfSSL_X509_load_certificate_file(
        "./certs/code-sign-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* tsa-cert.pem: the RFC 3161 2.3 shape for a timestamping leaf - a
     * critical extendedKeyUsage of timeStamping alone, and a critical
     * keyUsage of digitalSignature. */
    ExpectNotNull(tsa = wolfSSL_X509_load_certificate_file(
        "./certs/tsa-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* tsa-bad-ku-cert.pem: that same extendedKeyUsage, but a keyUsage of
     * keyEncipherment, which is not a signing use. */
    ExpectNotNull(tsaBadKu = wolfSSL_X509_load_certificate_file(
        "./certs/tsa-bad-ku-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* tsa-extra-eku-cert.pem: timeStamping plus a second, unrecognized OID,
     * so the extension names more than the one purpose. */
    ExpectNotNull(tsaExtraEku = wolfSSL_X509_load_certificate_file(
        "./certs/tsa-extra-eku-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* empty-eku-cert.pem: an extendedKeyUsage that is present but holds no
     * KeyPurposeId, so it permits nothing.  Its critical keyUsage of
     * digitalSignature would otherwise allow the signing leaf roles. */
    ExpectNotNull(emptyEku = wolfSSL_X509_load_certificate_file(
        "./certs/empty-eku-cert.pem", WOLFSSL_FILETYPE_PEM));
    /* v1-root-cert.pem: a version 1 certificate, so no extensions at all, that
     * is self-signed - its RSA signature matches its own RSA key. */
    ExpectNotNull(v1Root = wolfSSL_X509_load_certificate_file(
        "./certs/v1-root-cert.pem", WOLFSSL_FILETYPE_PEM));
#ifdef HAVE_ECC
    /* v1-self-issued-cert.pem: the same shape, but only self-issued - it
     * carries an RSA key under an ECDSA signature, so it cannot have signed
     * itself.  Parsing it needs ECDSA to be built in, since that is the
     * algorithm its signature names. */
    ExpectNotNull(v1SelfIssued = wolfSSL_X509_load_certificate_file(
        "./certs/v1-self-issued-cert.pem", WOLFSSL_FILETYPE_PEM));
#endif

    /* This is how OpenVPN's --ns-cert-type check reads the answer; with the
     * old constant-0 macro both of these were always 0, so the check could
     * never pass. */
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_SSL_SERVER, 0), 1);
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(both, X509_PURPOSE_SSL_SERVER, 0), 1);
    ExpectIntEQ(X509_check_purpose(both, X509_PURPOSE_SSL_CLIENT, 0), 1);

    /* An absent extension constrains nothing: ca-cert.pem carries no
     * keyUsage, so even CRL signing is allowed. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_CRL_SIGN, 0), 1);
    /* leaf-cert.pem does carry keyUsage, and it has no cRLSign bit. */
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_CRL_SIGN, 0), 0);
    /* Nor emailProtection in its extendedKeyUsage. */
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_SMIME_SIGN, 0), 0);

    /* Roles that constrain nothing. */
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_OCSP_HELPER, 0),
        1);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_ANY, 0), 1);

    /* The two extensions are checked independently, so a certificate can
     * satisfy one requirement and fail the other.
     *
     * leaf-cert.pem: extendedKeyUsage serverAuth, keyUsage
     *                digitalSignature + keyEncipherment
     * ca-int-cert.pem: no extendedKeyUsage at all, keyUsage
     *                  digitalSignature + keyCertSign + cRLSign
     * ca-cert.pem: extendedKeyUsage serverAuth + clientAuth, no keyUsage */

    /* Netscape's server role wants encipherment, which the leaf has. */
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_NS_SSL_SERVER, 0),
        1);
    /* The intermediate has no encipherment bit, so it fails that, even
     * though its absent extendedKeyUsage constrains nothing. */
    ExpectIntEQ(X509_check_purpose(inter, X509_PURPOSE_NS_SSL_SERVER, 0), 0);
    /* But its keyUsage does allow CRL signing, unlike the leaf's. */
    ExpectIntEQ(X509_check_purpose(inter, X509_PURPOSE_CRL_SIGN, 0), 1);
    /* And with no extendedKeyUsage to object, the TLS roles come down to
     * keyUsage alone, which digitalSignature satisfies. */
    ExpectIntEQ(X509_check_purpose(inter, X509_PURPOSE_SSL_SERVER, 0), 1);
    ExpectIntEQ(X509_check_purpose(inter, X509_PURPOSE_SSL_CLIENT, 0), 1);
    /* S/MIME needs an emailProtection it does not forbid but does not name;
     * with no extendedKeyUsage the check falls to keyUsage, which allows
     * signing but not encipherment. */
    ExpectIntEQ(X509_check_purpose(inter, X509_PURPOSE_SMIME_SIGN, 0), 1);
    ExpectIntEQ(X509_check_purpose(inter, X509_PURPOSE_SMIME_ENCRYPT, 0), 0);
    /* ca-cert.pem has no keyUsage, so only its extendedKeyUsage decides:
     * both TLS roles pass, S/MIME does not. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SSL_CLIENT, 0), 1);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SMIME_ENCRYPT, 0), 0);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_NS_SSL_SERVER, 0), 1);

    /* -1 asks only that the extensions be readable, which is how hostap and
     * sssd call it; OpenSSL answers 1. */
    ExpectIntEQ(X509_check_purpose(serverOnly, -1, 0), 1);
    ExpectIntEQ(X509_check_purpose(ca, -1, -1), 1);

    /* Checked as a CA. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SSL_SERVER, 1), 1);
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_SSL_SERVER, 1), 0);

    /* anyExtendedKeyUsage does NOT stand in for a specific role.  OpenSSL's
     * xku_reject() treats it as its own bit, so a certificate naming only
     * anyExtendedKeyUsage is refused for every specific purpose; verified
     * against OpenSSL 3.5 on this certificate. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_NS_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_SMIME_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_SMIME_ENCRYPT, 0), 0);
    /* The roles that constrain no extendedKeyUsage are still allowed. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_OCSP_HELPER, 0), 1);
    /* CRL signing consults only keyUsage, and there is no cRLSign bit. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_CRL_SIGN, 0), 0);
    /* And it is not a CA. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_SSL_SERVER, 1), 0);
    /* The OCSP helper role constrains nothing on a leaf, but a CA still has
     * to be a valid one - verified against OpenSSL 3.5. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_OCSP_HELPER, 1), 0);

    /* With ca set, the extendedKeyUsage is checked before the CA rules, so a
     * CA whose extendedKeyUsage excludes the role is refused for it even
     * though it is a valid CA.  ca-cert names only the TLS roles. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SSL_SERVER, 1), 1);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SSL_CLIENT, 1), 1);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SMIME_SIGN, 1), 0);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_SMIME_ENCRYPT, 1), 0);
    /* Roles with no extendedKeyUsage of their own just need a valid CA. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_CRL_SIGN, 1), 1);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_OCSP_HELPER, 1), 1);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_TIMESTAMP_SIGN, 1), 1);
    /* Any Purpose constrains nothing, for a CA as much as a leaf. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_ANY, 1), 1);

    /* Code signing.  Every value here was taken from OpenSSL 3.5.
     *
     * The leaf rule follows the CA/Browser Forum baseline the way OpenSSL
     * applies it: keyUsage present and critical, allowing digital signatures
     * and neither certificate nor CRL signing, and an extendedKeyUsage that
     * allows code signing but neither any use nor server authentication.
     * None of the certificates here name code signing, so each is refused as
     * a leaf; a CA for the role is just a CA. */
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_CODE_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(ca, X509_PURPOSE_CODE_SIGN, 1), 1);
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_CODE_SIGN, 0), 0);
    /* anyExtendedKeyUsage is explicitly disqualifying for this role. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_CODE_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_CODE_SIGN, 1), 0);

    /* A certificate that does satisfy the code signing rule.  Every value
     * here was taken from OpenSSL 3.5. */
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_CODE_SIGN, 0), 1);
    /* It is not a CA, so it cannot be one for the role either. */
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_CODE_SIGN, 1), 0);
    /* Its extendedKeyUsage names code signing and nothing else, so the other
     * roles that constrain one are refused. */
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_SMIME_SIGN, 0), 0);
    /* Its keyUsage has no cRLSign bit. */
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_CRL_SIGN, 0), 0);
    /* The roles that constrain nothing on a leaf still allow it. */
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(codeSign, X509_PURPOSE_OCSP_HELPER, 0), 1);

    /* Timestamp signing.  RFC 3161 2.3 asks for a critical extendedKeyUsage
     * holding id-kp-timeStamping alone, and a keyUsage - when there is one -
     * that allows only signing uses.  These are the checks
     * Tsp_CheckSignerCert() already makes on a TSP signer.  Every value here
     * was taken from OpenSSL 3.5 except the one noted below. */
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_TIMESTAMP_SIGN, 0), 1);
    /* Its extendedKeyUsage names timeStamping and nothing else, so every
     * other role that constrains one is refused. */
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_SMIME_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_CODE_SIGN, 0), 0);
    /* A keyUsage of digitalSignature alone has no cRLSign bit. */
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_CRL_SIGN, 0), 0);
    /* The roles that constrain nothing on a leaf still allow it. */
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_OCSP_HELPER, 0), 1);
    /* It is CA:FALSE, so it cannot be a CA for the role either. */
    ExpectIntEQ(X509_check_purpose(tsa, X509_PURPOSE_TIMESTAMP_SIGN, 1), 0);

    /* keyUsage of keyEncipherment is not a signing use, so the right
     * extendedKeyUsage is not enough on its own. */
    ExpectIntEQ(X509_check_purpose(tsaBadKu, X509_PURPOSE_TIMESTAMP_SIGN, 0),
        0);

    /* timeStamping plus a second, unrecognized OID is more than the single
     * purpose RFC 3161 allows, so the role is refused.  This is the one value
     * in this test that OpenSSL 3.5 answers differently: it reports 1,
     * because it compares only the extendedKeyUsage bits it recognizes and
     * the extra OID sets none of them.  What refuses it here is the count of
     * KeyPurposeIds rather than the bits, which is how
     * Tsp_CheckSignerCert() refuses the same certificate as a TSP signer. */
    ExpectIntEQ(X509_check_purpose(tsaExtraEku, X509_PURPOSE_TIMESTAMP_SIGN,
        0), 0);
    ExpectIntEQ(X509_check_purpose(tsaExtraEku, X509_PURPOSE_ANY, 0), 1);

    /* An extendedKeyUsage of anyExtendedKeyUsage is neither critical nor
     * timeStamping only, so it cannot satisfy the role. */
    ExpectIntEQ(X509_check_purpose(anyEku, X509_PURPOSE_TIMESTAMP_SIGN, 0), 0);

    /* An extendedKeyUsage that is present but holds no KeyPurposeId permits
     * nothing, and has to be told apart from an absent one, which constrains
     * nothing.  RFC 5280 4.2.1.12 gives the extension a SIZE (1..MAX), so the
     * encoding is illegal, but reading it as absent would accept the signing
     * roles below on the strength of keyUsage alone.  Every value here was
     * taken from OpenSSL 3.5. */
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_SMIME_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_NS_SSL_SERVER, 0),
        0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_SMIME_ENCRYPT, 0),
        0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_CODE_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_TIMESTAMP_SIGN, 0),
        0);
    /* CRL signing consults only keyUsage, and digitalSignature alone has no
     * cRLSign bit. */
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_CRL_SIGN, 0), 0);
    /* The roles that never consult an extendedKeyUsage still say yes. */
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_OCSP_HELPER, 0), 1);
    /* It is CA:FALSE, so it is not a CA for any role. */
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_SSL_SERVER, 1), 0);
    ExpectIntEQ(X509_check_purpose(emptyEku, X509_PURPOSE_ANY, 1), 1);

    /* A certificate whose only CA evidence is a netscape type.  OpenSSL
     * reports how it decided rather than a plain 1, and refuses the roles the
     * type did not name.  Every value here was taken from OpenSSL 3.5. */
#ifndef IGNORE_NETSCAPE_CERT_TYPE
    /* The type named the SSL CA role, so the TLS roles accept it. */
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_SSL_CLIENT, 1), 1);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_SSL_SERVER, 1), 1);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_NS_SSL_SERVER, 1),
        1);
    /* It did not name the S/MIME CA role, so those are refused. */
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_SMIME_SIGN, 1), 0);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_SMIME_ENCRYPT, 1),
        0);
    /* The roles that just need a CA get the value that says a netscape type
     * was the only evidence. */
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_CRL_SIGN, 1), 5);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_OCSP_HELPER, 1), 5);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_TIMESTAMP_SIGN, 1),
        5);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_ANY, 1), 1);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_CODE_SIGN, 1), 5);

    /* A present netscape type naming nothing refuses every purpose that
     * consults it, which is what OpenSSL's ns_reject() does; an absent
     * extension would have allowed these.  Only the any-purpose rule, which
     * never looks at the type, still says yes. */
    ExpectIntEQ(X509_check_purpose(nsZeroMask, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsZeroMask, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsZeroMask, X509_PURPOSE_NS_SSL_SERVER, 0),
        0);
    ExpectIntEQ(X509_check_purpose(nsZeroMask, X509_PURPOSE_SMIME_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsZeroMask, X509_PURPOSE_SMIME_ENCRYPT, 0),
        0);
    ExpectIntEQ(X509_check_purpose(nsZeroMask, X509_PURPOSE_ANY, 0), 1);
    /* As a leaf the netscape type decides, and it names no leaf role. */
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsCaOnly, X509_PURPOSE_CRL_SIGN, 0), 1);
#endif

    /* The netscape-cert-type extension is consulted after the key usages.
     * This certificate's extendedKeyUsage allows both TLS roles and its
     * keyUsage allows both, so the netscape type is the only thing that can
     * separate them: it names the client role and not the server one. */
#ifndef IGNORE_NETSCAPE_CERT_TYPE
    ExpectIntEQ(X509_check_purpose(nsType, X509_PURPOSE_SSL_CLIENT, 0), 1);
    ExpectIntEQ(X509_check_purpose(nsType, X509_PURPOSE_SSL_SERVER, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsType, X509_PURPOSE_NS_SSL_SERVER, 0), 0);
    /* OpenSSL accepts an SSL client type for S/MIME as a workaround for
     * certificates that set only that bit. */
    ExpectIntEQ(X509_check_purpose(nsType, X509_PURPOSE_SMIME_SIGN, 0), 0);
    /* CRL signing consults no netscape type, so only keyUsage decides, and
     * this certificate has no cRLSign bit. */
    ExpectIntEQ(X509_check_purpose(nsType, X509_PURPOSE_CRL_SIGN, 0), 0);
    /* A role that constrains nothing is unaffected. */
    ExpectIntEQ(X509_check_purpose(nsType, X509_PURPOSE_ANY, 0), 1);
#endif

    /* Version 1 certificates.  OpenSSL takes a version 1 certificate for a CA
     * root when it has no basicConstraints and looks self-signed, and reports
     * that it decided so this way rather than a plain 1.  Every value here was
     * taken from OpenSSL 3.5.
     *
     * Looking self-signed is more than sharing the issuer and subject names:
     * OpenSSL also requires the signature algorithm to match the certificate's
     * own public key algorithm.  Neither certificate's signature is verified
     * to reach this answer, by OpenSSL or here.
     *
     * The two differ in nothing else, so as leaves they are indistinguishable
     * - with no keyUsage and no extendedKeyUsage to constrain them, every role
     * that does not demand one accepts them both. */
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_SSL_CLIENT, 0), 1);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_CRL_SIGN, 0), 1);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_TIMESTAMP_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_CODE_SIGN, 0), 0);
#ifdef HAVE_ECC
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_SSL_CLIENT, 0),
        1);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_CRL_SIGN, 0), 1);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_ANY, 0), 1);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued,
        X509_PURPOSE_TIMESTAMP_SIGN, 0), 0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_CODE_SIGN, 0),
        0);
#endif

    /* As a CA the self-signed one is a version 1 root.  The roles that only
     * need a CA get the value that says so; the TLS roles report a plain 1
     * because no extendedKeyUsage limits them. */
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_SSL_CLIENT, 1), 1);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_SSL_SERVER, 1), 1);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_NS_SSL_SERVER, 1), 1);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_SMIME_SIGN, 1), 3);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_SMIME_ENCRYPT, 1), 3);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_CRL_SIGN, 1), 3);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_OCSP_HELPER, 1), 3);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_TIMESTAMP_SIGN, 1), 3);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_CODE_SIGN, 1), 3);
    ExpectIntEQ(X509_check_purpose(v1Root, X509_PURPOSE_ANY, 1), 1);

#ifdef HAVE_ECC
    /* The self-issued one is not, because its ECDSA signature could not have
     * come from its own RSA key.  Sharing the issuer and subject names is not
     * enough, and nothing else here says it is a CA. */
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_SSL_CLIENT, 1),
        0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_SSL_SERVER, 1),
        0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued,
        X509_PURPOSE_NS_SSL_SERVER, 1), 0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_SMIME_SIGN, 1),
        0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued,
        X509_PURPOSE_SMIME_ENCRYPT, 1), 0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_CRL_SIGN, 1), 0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_OCSP_HELPER, 1),
        0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued,
        X509_PURPOSE_TIMESTAMP_SIGN, 1), 0);
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_CODE_SIGN, 1),
        0);
    /* Any Purpose constrains nothing, so it accepts it as it accepts
     * anything. */
    ExpectIntEQ(X509_check_purpose(v1SelfIssued, X509_PURPOSE_ANY, 1), 1);
#endif

    /* A NULL certificate is an error.  A purpose this build does not know is
     * not an error but a refusal, which is what OpenSSL answers and what a
     * caller testing the result for truth needs. */
    ExpectIntEQ(X509_check_purpose(NULL, X509_PURPOSE_SSL_SERVER, 0), -1);
    /* An extendedKeyUsage of serverAuth does not name timeStamping. */
    ExpectIntEQ(X509_check_purpose(serverOnly, X509_PURPOSE_TIMESTAMP_SIGN,
        0), 0);
    ExpectIntEQ(X509_check_purpose(serverOnly, 999, 0), 0);

#ifndef IGNORE_NETSCAPE_CERT_TYPE
    /* A zero Netscape certificate type mask is an absent extension, not one
     * that permits nothing: the encoder writes no extension at all for a zero
     * value, so a certificate signed from this X509 would carry none. */
    ExpectNotNull(nsSetZero = wolfSSL_X509_new());
    ExpectIntEQ(wolfSSL_X509_set_ns_cert_type(nsSetZero, 0), 1);
    ExpectIntEQ(X509_check_purpose(nsSetZero, X509_PURPOSE_SSL_CLIENT, 0), 1);
    /* A mask that does name roles still refuses the ones it leaves out. */
    ExpectIntEQ(wolfSSL_X509_set_ns_cert_type(nsSetZero, WC_NS_SSL_SERVER), 1);
    ExpectIntEQ(X509_check_purpose(nsSetZero, X509_PURPOSE_SSL_CLIENT, 0), 0);
    ExpectIntEQ(X509_check_purpose(nsSetZero, X509_PURPOSE_SSL_SERVER, 0), 1);
#endif /* !IGNORE_NETSCAPE_CERT_TYPE */

#ifdef OPENSSL_ALL
    /* An extendedKeyUsage set through X509_add_ext() arrives as a bitmask with
     * no encoded KeyPurposeId list behind it, so the count that rules out a
     * second purpose has to be derived from the bits.  Left at zero, a
     * certificate built this way could never be a timestamp signer. */
    {
        /* id-ce-extKeyUsage, then an OCTET STRING holding the one byte mask. */
        const byte ekuObjData[] = { 0x06, 0x03, 0x55, 0x1d, 0x25 };
        const byte tsEkuData[] = { 0x04, 0x01, EXTKEYUSE_TIMESTAMP };
        const byte* p;

        ExpectNotNull(built = wolfSSL_X509_new());
        p = ekuObjData;
        ExpectNotNull(ekuObj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p,
            (long)sizeof(ekuObjData)));
        if (ekuObj != NULL) {
            ekuObj->type = WC_NID_ext_key_usage;
        }
        p = tsEkuData;
        ExpectNotNull(ekuStr = wolfSSL_d2i_ASN1_OCTET_STRING(NULL, &p,
            (long)sizeof(tsEkuData)));
        ExpectNotNull(ekuExt = wolfSSL_X509_EXTENSION_new());
        ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ekuExt, ekuObj), 1);
        ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ekuExt, ekuStr), 1);
        ExpectIntEQ(wolfSSL_X509_EXTENSION_set_critical(ekuExt, 1), 1);
        ExpectIntEQ(wolfSSL_X509_add_ext(built, ekuExt, -1), 1);

        /* The extension reads as present even though it arrived as a bitmask
         * with no KeyPurposeId list behind it, which is the only thing the
         * presence readers used to look at. */
        ExpectIntEQ(wolfSSL_X509_ext_isSet_by_NID(built,
            WC_NID_ext_key_usage), 1);
        ExpectIntEQ((int)(X509_get_extension_flags(built) & EXFLAG_XKUSAGE),
            EXFLAG_XKUSAGE);

        /* RFC 3161 2.3 is satisfied: critical, timeStamping, and nothing
         * else. */
        ExpectIntEQ(X509_check_purpose(built, X509_PURPOSE_TIMESTAMP_SIGN, 0),
            1);
        /* The same extension names no other purpose. */
        ExpectIntEQ(X509_check_purpose(built, X509_PURPOSE_SSL_SERVER, 0), 0);
        ExpectIntEQ(X509_check_purpose(built, X509_PURPOSE_SSL_CLIENT, 0), 0);
    }
#endif

    wolfSSL_X509_free(serverOnly);
    wolfSSL_X509_free(both);
    wolfSSL_X509_free(ca);
    wolfSSL_X509_free(inter);
    wolfSSL_X509_free(anyEku);
    wolfSSL_X509_free(nsType);
    wolfSSL_X509_free(nsCaOnly);
    wolfSSL_X509_free(nsZeroMask);
    wolfSSL_X509_free(codeSign);
    wolfSSL_X509_free(tsa);
    wolfSSL_X509_free(tsaBadKu);
    wolfSSL_X509_free(tsaExtraEku);
    wolfSSL_X509_free(emptyEku);
    wolfSSL_X509_free(v1Root);
#ifndef IGNORE_NETSCAPE_CERT_TYPE
    wolfSSL_X509_free(nsSetZero);
#endif
#ifdef OPENSSL_ALL
    wolfSSL_X509_free(built);
    wolfSSL_X509_EXTENSION_free(ekuExt);
    wolfSSL_ASN1_OBJECT_free(ekuObj);
    wolfSSL_ASN1_STRING_free(ekuStr);
#endif
#ifdef HAVE_ECC
    wolfSSL_X509_free(v1SelfIssued);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CTX_set0_tmp_dh_pkey(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || \
     defined(WOLFSSL_OPENSSH)) && \
    !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_BIO) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_BIO* bio = NULL;
    WOLFSSL_DH* dh = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));

    ExpectNotNull(bio = wolfSSL_BIO_new_file(dhParamFile, "rb"));
    ExpectNotNull(dh = wolfSSL_PEM_read_bio_DHparams(bio, NULL, NULL, NULL));
    wolfSSL_BIO_free(bio);
    bio = NULL;

    ExpectNotNull(pkey = wolfSSL_EVP_PKEY_new());
    ExpectIntEQ(wolfSSL_EVP_PKEY_assign(pkey, WC_EVP_PKEY_DH, dh), 1);
    if (EXPECT_SUCCESS()) {
        /* the key owns dh now */
        dh = NULL;
    }

    /* The context takes ownership of the key on success, so the test must
     * not free it afterwards. */
    ExpectIntEQ(wolfSSL_CTX_set0_tmp_dh_pkey(ctx, pkey), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        pkey = NULL;
    }

    /* Bad arguments leave ownership with the caller. */
    ExpectIntEQ(wolfSSL_CTX_set0_tmp_dh_pkey(NULL, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_set0_tmp_dh_pkey(ctx, NULL), WOLFSSL_FAILURE);

    /* A key that holds no DH parameters is refused, and stays the
     * caller's. */
    {
        WOLFSSL_EVP_PKEY* empty = NULL;
        ExpectNotNull(empty = wolfSSL_EVP_PKEY_new());
        ExpectIntEQ(wolfSSL_CTX_set0_tmp_dh_pkey(ctx, empty),
            WOLFSSL_FAILURE);
        wolfSSL_EVP_PKEY_free(empty);
    }

    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_DH_free(dh);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
static int get1PeerCertClientCb(WOLFSSL* ssl)
{
    /* Called after the handshake, so the peer certificate is available. */
    X509* first = NULL;
    X509* second = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    int ok = TEST_FAIL;

    first = SSL_get1_peer_certificate(ssl);
    if (first == NULL) {
        return TEST_FAIL;
    }

    /* It is a get1: each call hands the caller its own reference, which it
     * must release. Whether that is a fresh object or another reference to
     * the same one is an implementation detail - wolfSSL_X509_dup() here,
     * wolfSSL_X509_up_ref() under WOLFSSL_DYNAMIC_PEER_CERT (which every
     * WOLFSSL_SMALL_STACK build enables) - so the pointers are compared for
     * neither equality nor inequality, only the contents. */
    second = SSL_get1_peer_certificate(ssl);
    if (second != NULL) {
        name = wolfSSL_X509_get_subject_name(first);
        if (name != NULL &&
                wolfSSL_X509_NAME_cmp(name,
                    wolfSSL_X509_get_subject_name(second)) == 0) {
            ok = TEST_SUCCESS;
        }
    }

    /* Both have to be released; a leak here shows up under the memory
     * tracking builds. */
    X509_free(first);
    X509_free(second);

    return ok;
}
#endif

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
/* The server side asks for the client's certificate, which only arrives when
 * client authentication was requested. */
static int get1PeerCertServerCtxCb(WOLFSSL_CTX* ctx)
{
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    return TEST_SUCCESS;
}

static int get1PeerCertServerCb(WOLFSSL* ssl)
{
    X509* cert = SSL_get1_peer_certificate(ssl);

    if (cert == NULL) {
        return TEST_FAIL;
    }
    /* Owned by the caller here too. */
    X509_free(cert);

    return TEST_SUCCESS;
}
#endif

/* SSL_get1_peer_certificate is the OpenSSL 3.0 spelling of
 * SSL_get_peer_certificate; both hand the caller a certificate to free. */
int test_wolfSSL_SSL_get1_peer_certificate(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    test_ssl_cbf client_cb;
    test_ssl_cbf server_cb;

    XMEMSET(&client_cb, 0, sizeof(client_cb));
    XMEMSET(&server_cb, 0, sizeof(server_cb));
    client_cb.on_result = get1PeerCertClientCb;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cb,
        &server_cb, NULL), TEST_SUCCESS);

    /* The other direction: a server reading the client's certificate. */
    XMEMSET(&client_cb, 0, sizeof(client_cb));
    XMEMSET(&server_cb, 0, sizeof(server_cb));
    server_cb.ctx_ready = get1PeerCertServerCtxCb;
    server_cb.on_result = get1PeerCertServerCb;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cb,
        &server_cb, NULL), TEST_SUCCESS);

    /* Before a handshake there is no peer certificate to hand back. */
    {
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;

        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        ExpectNull(SSL_get1_peer_certificate(ssl));
        ExpectNull(SSL_get1_peer_certificate(NULL));
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

#if (defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || \
     defined(WOLFSSL_OPENSSH)) && \
    !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_RSA) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
/* Hand the server its DH parameters through an EVP_PKEY, then insist on a
 * DHE suite so the handshake can only succeed if those parameters were
 * actually installed. */
static int set0DhPkeyServerCb(WOLFSSL_CTX* ctx)
{
    WOLFSSL_BIO* bio = NULL;
    WOLFSSL_DH* dh = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    int ret = TEST_FAIL;

    bio = wolfSSL_BIO_new_file(dhParamFile, "rb");
    if (bio == NULL) {
        return TEST_FAIL;
    }
    dh = wolfSSL_PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
    wolfSSL_BIO_free(bio);
    if (dh == NULL) {
        return TEST_FAIL;
    }

    pkey = wolfSSL_EVP_PKEY_new();
    if (pkey == NULL) {
        wolfSSL_DH_free(dh);
        return TEST_FAIL;
    }
    if (wolfSSL_EVP_PKEY_assign(pkey, WC_EVP_PKEY_DH, dh) != 1) {
        wolfSSL_DH_free(dh);
        wolfSSL_EVP_PKEY_free(pkey);
        return TEST_FAIL;
    }
    /* the key owns dh now */

    if (wolfSSL_CTX_set0_tmp_dh_pkey(ctx, pkey) == WOLFSSL_SUCCESS) {
        /* the ctx owns pkey now */
        ret = TEST_SUCCESS;
    }
    else {
        wolfSSL_EVP_PKEY_free(pkey);
    }

    if (ret == TEST_SUCCESS) {
        if (wolfSSL_CTX_set_cipher_list(ctx, "DHE-RSA-AES128-SHA") !=
                WOLFSSL_SUCCESS) {
            ret = TEST_FAIL;
        }
    }

    return ret;
}

static int set0DhPkeyClientCb(WOLFSSL_CTX* ctx)
{
    if (wolfSSL_CTX_set_cipher_list(ctx, "DHE-RSA-AES128-SHA") !=
            WOLFSSL_SUCCESS) {
        return TEST_FAIL;
    }
    return TEST_SUCCESS;
}
#endif

/* The parameters handed over by SSL_CTX_set0_tmp_dh_pkey are the ones the
 * server actually uses, not merely stored. */
int test_wolfSSL_CTX_set0_tmp_dh_pkey_handshake(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || \
     defined(WOLFSSL_OPENSSH)) && \
    !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_BIO) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_RSA) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
    test_ssl_cbf client_cb;
    test_ssl_cbf server_cb;

    XMEMSET(&client_cb, 0, sizeof(client_cb));
    XMEMSET(&server_cb, 0, sizeof(server_cb));
    client_cb.method = wolfTLSv1_2_client_method;
    server_cb.method = wolfTLSv1_2_server_method;
    client_cb.ctx_ready = set0DhPkeyClientCb;
    server_cb.ctx_ready = set0DhPkeyServerCb;

    /* Only a DHE suite is offered, so a handshake proves the server had
     * usable DH parameters. */
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cb,
        &server_cb, NULL), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}
