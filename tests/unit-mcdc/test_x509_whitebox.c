/* test_x509_whitebox.c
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

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_BIO) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && !defined(NO_SKID) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    defined(WOLFSSL_SP_MATH_ALL)
#include <wolfssl/wolfcrypt/wolfmath.h>
#ifdef XSNPRINTF
    #define WB_CRL_MP
    static int wb_fail_init;
    static int wb_crl_mp_init(mp_int* num)
    {
        if (wb_fail_init)
            return WC_NO_ERR_TRACE(MP_VAL);
        return mp_init(num);
    }
    #undef mp_init
    #define mp_init(n) wb_crl_mp_init(n)
#endif
#endif

#if defined(OPENSSL_EXTRA) && !defined(NO_BIO) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_CERTS) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(NO_FILESYSTEM) && defined(XFTELL)
    #define WB_X509_TELL
    static int wb_fail_tell;
    static long wb_x509_tell(XFILE file)
    {
        if (wb_fail_tell)
            return -1L;
        return XFTELL(file);
    }
    #undef XFTELL
    #define XFTELL(file) wb_x509_tell(file)
#endif

#include <src/ssl.c>

#include <stdio.h>

/* ssl.c includes x509.c and ssl_api_cert.c. Public entry points supply
 * non-NULL output slots and validate their arguments before these helpers. */
#if defined(OPENSSL_EXTRA) && !defined(NO_BIO) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_CERTS) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define WB_X509

#define CHECK(test) do { \
    if (!(test)) { \
        printf("X509 check failed at %d: %s\n", __LINE__, #test); \
        failed = 1; \
    } \
} while (0)

#ifndef IGNORE_NAME_CONSTRAINTS
static int wb_name_constraints(void)
{
    byte subnet[] = { 10, 0, 0, 0, 0xff, 0, 0, 0 };
    char host[] = "example.com";
    WOLFSSL_ASN1_STRING value;
    WOLFSSL_GENERAL_NAME gn;
    WOLFSSL_GENERAL_SUBTREE subtree;
    WOLFSSL_STACK stack;
    WOLFSSL_NAME_CONSTRAINTS nc;
    int failed = 0;

    XMEMSET(&value, 0, sizeof(value));
    XMEMSET(&gn, 0, sizeof(gn));
    gn.type = WOLFSSL_GEN_IPADD;
    CHECK(!MatchIpName("10.0.0.1", 8, NULL));
    CHECK(!MatchIpName("10.0.0.1", 8, &gn));
    gn.d.iPAddress = &value;
    value.length = sizeof(subnet);
    CHECK(!MatchIpName("10.0.0.1", 8, &gn));
    value.data = (char*)subnet;
    value.length = 0;
    CHECK(!MatchIpName("10.0.0.1", 8, &gn));
    value.length = sizeof(subnet);
    CHECK(!MatchIpName(NULL, 8, &gn));
    CHECK(!MatchIpName("10.0.0.1", 0, &gn));
    CHECK(MatchIpName("10.0.0.1", 8, &gn));
    CHECK(!MatchIpName("11.0.0.1", 8, &gn));

    /* An empty DNS base covers all DNS names. An empty URI base does
     * not have that special meaning. */
    CHECK(!MatchNameConstraint(WOLFSSL_GEN_DNS, host, 11, NULL, 1));
    CHECK(!MatchNameConstraint(WOLFSSL_GEN_DNS, host, 11, &gn, 1));
    value.length = 0;
    value.data = host;
    gn.type = WOLFSSL_GEN_DNS;
    CHECK(MatchNameConstraint(WOLFSSL_GEN_DNS, host, 11, &gn, 1));
    gn.type = WOLFSSL_GEN_URI;
    CHECK(!MatchNameConstraint(WOLFSSL_GEN_URI, "https://example.com", 19,
        &gn, 1));
    value.length = 11;
    value.data = NULL;
    CHECK(!MatchNameConstraint(WOLFSSL_GEN_URI, "https://example.com", 19,
        &gn, 1));
    value.data = host;
    CHECK(MatchNameConstraint(WOLFSSL_GEN_URI, "https://example.com", 19,
        &gn, 1));

    /* The decoder normally supplies both the subtree and its base. */
    XMEMSET(&nc, 0, sizeof(nc));
    XMEMSET(&stack, 0, sizeof(stack));
    stack.num = 1;
    stack.type = STACK_TYPE_GENERAL_SUBTREE;
    nc.permittedSubtrees = &stack;
    nc.excludedSubtrees = &stack;
    CHECK(wolfSSL_NAME_CONSTRAINTS_check_name(&nc, WOLFSSL_GEN_URI,
        "urn:test", 8));
    stack.data.subtree = &subtree;
    subtree.base = NULL;
    CHECK(wolfSSL_NAME_CONSTRAINTS_check_name(&nc, WOLFSSL_GEN_URI,
        "urn:test", 8));
    subtree.base = &gn;
    CHECK(NameConstraintsHasType(&stack, WOLFSSL_GEN_URI));
    CHECK(!NameConstraintsHasType(&stack, WOLFSSL_GEN_DNS));
    CHECK(!wolfSSL_NAME_CONSTRAINTS_check_name(&nc, WOLFSSL_GEN_URI,
        "https://example.com", 19));
    return failed;
}
#endif

static int wb_extension_inputs(WOLFSSL_X509* cert)
{
    const byte empty[] = { 0x30, 0x00 };
    WOLFSSL_X509_NAME* name = wolfSSL_X509_get_subject_name(cert);
    char host[] = "example.org";
    DNS_entry dns;
    WOLFSSL_STACK* sk;
    int failed = 0;

    /* A presence flag alone cannot supply an extension value. */
    cert->subjAltNameSet = 1;
    CHECK(wolfSSL_X509_get_ext_d2i(cert, ALT_NAMES_OID, NULL, NULL) == NULL);
    XMEMSET(&dns, 0, sizeof(dns));
    dns.name = host;
    dns.len = sizeof(host) - 1;
    dns.type = WOLFSSL_GEN_DNS;
    cert->altNames = &dns;
    sk = (WOLFSSL_STACK*)wolfSSL_X509_get_ext_d2i(cert, ALT_NAMES_OID,
        NULL, NULL);
    CHECK(sk != NULL && wolfSSL_sk_num(sk) == 1);
    wolfSSL_sk_GENERAL_NAME_pop_free(sk, wolfSSL_GENERAL_NAME_free);
    cert->altNames = NULL;
    cert->subjAltNameSet = 0;
    cert->authInfoSet = 1;
    CHECK(wolfSSL_X509_get_ext_d2i(cert, AUTH_INFO_OID, NULL, NULL) == NULL);
    cert->authInfo = (byte*)host;
    cert->authInfoSz = sizeof(host) - 1;
    sk = (WOLFSSL_STACK*)wolfSSL_X509_get_ext_d2i(cert, AUTH_INFO_OID,
        NULL, NULL);
    CHECK(sk != NULL && wolfSSL_sk_num(sk) == 1);
    wolfSSL_sk_ASN1_OBJECT_pop_free(sk, wolfSSL_ASN1_OBJECT_free);
    cert->authInfo = NULL;
    cert->authInfoSz = 0;
    cert->authInfoSet = 0;

#if defined(WOLFSSL_SEP) && defined(WOLFSSL_CERT_EXT)
    /* SEP supplies a further object after the certificate policy stack. */
    cert->certPoliciesNb = 1;
    cert->certPolicySet = 1;
    sk = (WOLFSSL_STACK*)wolfSSL_X509_get_ext_d2i(cert, CERT_POLICY_OID,
        NULL, NULL);
    CHECK(sk != NULL && wolfSSL_sk_num(sk) == 2);
    wolfSSL_sk_ASN1_OBJECT_pop_free(sk, wolfSSL_ASN1_OBJECT_free);
    cert->certPoliciesNb = 0;
    cert->certPolicySet = 0;
#endif
#ifdef WB_X509_TELL
    {
        WOLFSSL_X509* loaded;
        wb_fail_tell = 1;
        loaded = wolfSSL_X509_load_certificate_file("certs/ca-cert.der",
            WOLFSSL_FILETYPE_ASN1);
        wb_fail_tell = 0;
        CHECK(loaded == NULL);
        wolfSSL_X509_free(loaded);
    }
#endif

    /* The public decoders pass only their own object selector. */
    CHECK(d2i_X509orX509REQ(NULL, empty, sizeof(empty), 0, 0, NULL,
        NULL) == NULL);
    CHECK(d2i_X509orX509REQ(NULL, empty, sizeof(empty), 1, 0, NULL,
        NULL) == NULL);
    CHECK(d2i_X509orX509REQ(NULL, empty, sizeof(empty), 2, 0, NULL,
        NULL) == NULL);

    /* A stale count must not allow the lookup to walk past the array. */
    if (name == NULL)
        return 1;
    name->entrySz = MAX_NAME_ENTRIES + 1;
    CHECK(wolfSSL_X509_NAME_get_index_by_NID(name, WC_NID_commonName,
        MAX_NAME_ENTRIES - 1) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    CHECK(wolfSSL_X509_NAME_get_index_by_NID(name, WC_NID_commonName,
        MAX_NAME_ENTRIES - 2) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    name->entrySz = 0;
    return failed;
}

static int wb_aia(WOLFSSL_X509* cert)
{
    static const byte url[] = "http://ocsp.example";
    static const byte fallback[] = "http://fallback.example";
    WOLFSSL_STACK* list;
    const char* first;
    int failed = 0;

    /* Only the legacy single-entry form has a URI. Ignore incomplete
     * list entries, but prefer a complete one over the fallback. */
    cert->authInfoListSz = 1;
    cert->authInfoList[0].method = AIA_OCSP_OID;
    cert->authInfoList[0].uriSz = sizeof(url) - 1;
    CHECK(wolfSSL_X509_get1_ocsp(cert) == NULL);
    cert->authInfoList[0].uri = url;
    cert->authInfoList[0].uriSz = 0;
    CHECK(x509_get1_aia_by_method(cert, AIA_OCSP_OID, fallback, 0) == NULL);
    list = x509_get1_aia_by_method(cert, AIA_OCSP_OID, fallback,
        sizeof(fallback) - 1);
    CHECK(wolfSSL_sk_num(list) == 1);
    first = wolfSSL_sk_WOLFSSL_STRING_value(list, 0);
    CHECK(first != NULL && XSTRCMP(first, (const char*)fallback) == 0);
    wolfSSL_X509_email_free(list);
    cert->authInfoList[0].uriSz = sizeof(url) - 1;
    list = x509_get1_aia_by_method(cert, AIA_OCSP_OID, fallback,
        sizeof(fallback) - 1);
    CHECK(wolfSSL_sk_num(list) == 1);
    first = wolfSSL_sk_WOLFSSL_STRING_value(list, 0);
    CHECK(first != NULL && XSTRCMP(first, (const char*)url) == 0);
    wolfSSL_X509_email_free(list);
    cert->authInfoListSz = 0;
    XMEMSET(&cert->authInfoList[0], 0, sizeof(cert->authInfoList[0]));
    return failed;
}

#if defined(HAVE_CRL) && defined(XSNPRINTF) && !defined(NO_SKID)
static int wb_crl_extensions(void)
{
    WOLFSSL_X509_CRL crl;
    CRL_Entry entry;
    WOLFSSL_BIO* bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
    byte tbs[] = { 0, 0xAB, 0xCD };
    char* text = NULL;
    int len;
    int failed = 0;

    if (bio == NULL)
        return 1;
    XMEMSET(&crl, 0, sizeof(crl));
    XMEMSET(&entry, 0, sizeof(entry));
    crl.crlList = &entry;
    entry.extAuthKeyIdSet = 1;
    CHECK(X509CRLPrintExtensions(bio, &crl, 0) == WOLFSSL_SUCCESS);
    len = (int)wolfSSL_BIO_get_mem_data(bio, &text);
    CHECK(len > 0 && XSTRNSTR(text, "keyid", len) == NULL);
    /* Print the encoded bytes, including the last octet of the TBS. */
    entry.toBeSigned = tbs;
    entry.tbsSz = sizeof(tbs);
    entry.extAuthKeyIdRawSz = 2;
    entry.extAuthKeyIdRawIdx = 1;
    CHECK(X509CRLPrintExtensions(bio, &crl, 0) == WOLFSSL_SUCCESS);
    len = (int)wolfSSL_BIO_get_mem_data(bio, &text);
    CHECK(len > 0 && XSTRNSTR(text, "keyid:AB:CD", len) != NULL);
#ifdef WB_CRL_MP
    /* A failed CRL number conversion must propagate the initialization
     * error. A subsequent print must still show the decimal value. */
    entry.crlNumberSet = 1;
    XMEMCPY(entry.crlNumber, "2A", 3);
    wb_fail_init = 1;
    CHECK(X509CRLPrintExtensions(bio, &crl, 0) == WC_NO_ERR_TRACE(MP_INIT_E));
    wb_fail_init = 0;
    CHECK(X509CRLPrintExtensions(bio, &crl, 0) == WOLFSSL_SUCCESS);
    len = (int)wolfSSL_BIO_get_mem_data(bio, &text);
    CHECK(len > 0 && XSTRNSTR(text, " 42\n", len) != NULL);
#endif
    wolfSSL_BIO_free(bio);
    return failed;
}
#endif

#if defined(HAVE_CRL) && defined(WOLFSSL_PEM_TO_DER) && !defined(NO_ASN_TIME)
static int wb_pem_outputs(WOLFSSL_X509* cert)
{
    WOLFSSL_BIO* bio = wolfSSL_BIO_new_mem_buf("short", 5);
    WOLFSSL_X509_CRL* existing = wolfSSL_X509_CRL_new();
    WOLFSSL_X509_PKEY key;
    WOLFSSL_X509_PKEY* occupied = &key;
    WOLFSSL_X509_PKEY* emptyKey = NULL;
    WOLFSSL_X509_CRL* emptyCrl = NULL;
    WOLFSSL_X509* emptyCert = NULL;
    int failed = 0;

    XMEMSET(&key, 0, sizeof(key));
    CHECK(bio != NULL && existing != NULL);
    if (!failed) {
        /* The short input is the all-empty baseline. None of the rejected
         * calls may consume input or take ownership of an occupied slot. */
#define REJECT_PEM(b, x, c, k) \
        CHECK(wolfSSL_PEM_X509_X509_CRL_X509_PKEY_read_bio((b), NULL, \
            (x), (c), (k)) == WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        REJECT_PEM(bio, &emptyCert, &emptyCrl, &emptyKey);
        REJECT_PEM(NULL, &emptyCert, &emptyCrl, &emptyKey);
        REJECT_PEM(bio, NULL, &emptyCrl, &emptyKey);
        REJECT_PEM(bio, &cert, &emptyCrl, &emptyKey);
        REJECT_PEM(bio, &emptyCert, NULL, &emptyKey);
        REJECT_PEM(bio, &emptyCert, &existing, &emptyKey);
        REJECT_PEM(bio, &emptyCert, &emptyCrl, NULL);
        REJECT_PEM(bio, &emptyCert, &emptyCrl, &occupied);
#undef REJECT_PEM
        CHECK(emptyCert == NULL && emptyCrl == NULL && emptyKey == NULL);
        CHECK(cert != NULL && existing != NULL && occupied == &key);
        CHECK(loadX509orX509REQFromPemBio(bio, NULL, NULL, NULL,
            CRL_TYPE) == NULL);
        CHECK(wolfSSL_BIO_ctrl_pending(bio) == 5);
    }
    wolfSSL_X509_CRL_free(existing);
    wolfSSL_BIO_free(bio);
    return failed;
}
#endif

#ifdef XSNPRINTF
static int wb_x509_print(WOLFSSL_X509* cert)
{
    static const char name[] = {
        0x55, 4, ASN_COUNTRY_NAME, ASN_PRINTABLE_STRING, 2, 'I', 'T',
        0x55, 4, ASN_COMMON_NAME, ASN_UTF8STRING, 1, 'A'
    };
    static const char ia5[] = { 0x55, 4, ASN_COMMON_NAME, ASN_IA5_STRING,
        1, 'B' };
    static const char binary[] = { 0x55, 4, ASN_COMMON_NAME, ASN_OCTET_STRING,
        1, 0 };
    DNS_entry entry;
    WOLFSSL_BIO* bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
    int failed = 0;
    int bad = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    char* text = NULL;
    byte sig = 1;

    if (bio == NULL)
        return 1;
    XMEMSET(&entry, 0, sizeof(entry));
    entry.type = ASN_DIR_TYPE;
    entry.name = name;
    entry.len = (int)sizeof(name);
    CHECK(X509_print_name_entry(NULL, &entry, 0) == bad);
    CHECK(X509_print_name_entry(bio, NULL, 0) == bad);
    CHECK(X509_print_name_entry(bio, &entry, 2) == WOLFSSL_SUCCESS);
    entry.name = ia5;
    entry.len = (int)sizeof(ia5);
    CHECK(X509PrintDirType(bio, &entry) == WOLFSSL_SUCCESS);
    entry.name = binary;
    entry.len = (int)sizeof(binary);
    CHECK(X509PrintDirType(bio, &entry) == WOLFSSL_SUCCESS);
    CHECK(X509PrintSubjAltName(bio, NULL, 0) == bad);
    CHECK(X509PrintSubjAltName(bio, cert, 2) == bad);
    cert->altNames = &entry;
    CHECK(X509PrintSubjAltName(bio, cert, 2) == bad);
    cert->subjAltNameSet = 1;
    CHECK(X509PrintSubjAltName(bio, cert, 2) == WOLFSSL_SUCCESS);
    cert->altNames = NULL;
    cert->subjAltNameSet = 0;

    CHECK(X509PrintPubKey(NULL, cert, 0) == WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    CHECK(X509PrintPubKey(bio, NULL, 0) == WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    CHECK(X509PrintPubKey(bio, cert, 2) == bad);
    CHECK(X509PrintSigHex(bio, &sig, 1, 100) == bad);
    CHECK(X509PrintSigHex(bio, &sig, 1, 97) == bad);
    CHECK(X509PrintSigHex(bio, &sig, 0, 0) == WOLFSSL_SUCCESS);
    CHECK(X509PrintSigHex(bio, &sig, 1, 0) == WOLFSSL_SUCCESS);

    /* Missing usage, a present but empty bit string, and a populated one. */
    CHECK(X509PrintKeyUsage(NULL, cert, 0) == bad);
    CHECK(X509PrintKeyUsage(bio, NULL, 0) == bad);
    CHECK(X509PrintKeyUsage(bio, cert, 2) == WOLFSSL_SUCCESS);
    cert->keyUsageSet = 1;
    CHECK(X509PrintKeyUsage(bio, cert, 2) == WOLFSSL_SUCCESS);
    cert->keyUsage = KEYUSE_DIGITAL_SIG | KEYUSE_KEY_AGREE;
    CHECK(X509PrintKeyUsage(bio, cert, 2) == WOLFSSL_SUCCESS);
    CHECK(X509PrintExtendedKeyUsage(NULL, cert, 0) == bad);
    CHECK(X509PrintExtendedKeyUsage(bio, NULL, 0) == bad);
    CHECK(X509PrintExtendedKeyUsage(bio, cert, 2) == WOLFSSL_SUCCESS);
    cert->extKeyUsageCount = 1;
    CHECK(X509PrintExtendedKeyUsage(bio, cert, 2) == WOLFSSL_SUCCESS);
    cert->extKeyUsage = EXTKEYUSE_SERVER_AUTH;
    CHECK(X509PrintExtendedKeyUsage(bio, cert, 2) == WOLFSSL_SUCCESS);

#if !defined(NO_SKID) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER)
    {
        WOLFSSL_X509* leaf = wolfSSL_X509_load_certificate_file(
            "./certs/server-cert.pem", WOLFSSL_FILETYPE_PEM);
        CHECK(leaf != NULL);
        if (leaf != NULL) {
            /* The DER advertises both identifiers. Vary one field of
             * their decoded representation at a time and restore ownership
             * before freeing the certificate. */
            byte* subject = leaf->subjKeyId;
            byte* authority = leaf->authKeyId;
            word32 subjectSz = leaf->subjKeyIdSz;
            word32 authoritySz = leaf->authKeyIdSz;

            CHECK(X509PrintExtensions(bio, leaf, 0) == WOLFSSL_SUCCESS);
            leaf->subjKeyIdSet = 0;
            CHECK(X509PrintExtensions(bio, leaf, 0) == bad);
            leaf->subjKeyIdSet = 1;
            leaf->subjKeyId = NULL;
            CHECK(X509PrintExtensions(bio, leaf, 0) == bad);
            leaf->subjKeyId = subject;
            leaf->subjKeyIdSz = 0;
            CHECK(X509PrintExtensions(bio, leaf, 0) == bad);
            leaf->subjKeyIdSz = subjectSz;
            leaf->authKeyIdSet = 0;
            CHECK(X509PrintExtensions(bio, leaf, 0) == bad);
            leaf->authKeyIdSet = 1;
            leaf->authKeyId = NULL;
            CHECK(X509PrintExtensions(bio, leaf, 0) == bad);
            leaf->authKeyId = authority;
            leaf->authKeyIdSz = 0;
            CHECK(X509PrintExtensions(bio, leaf, 0) == bad);
            leaf->authKeyIdSz = authoritySz;
            wolfSSL_X509_free(leaf);
        }
    }
#endif

    CHECK(wolfSSL_BIO_write(bio, "", 1) == 1);
    CHECK(wolfSSL_BIO_get_mem_data(bio, &text) > 0);
    if (!failed) {
        CHECK(XSTRSTR(text, "C=IT, CN=A") != NULL);
        CHECK(XSTRSTR(text, "CN=B") != NULL);
        CHECK(XSTRSTR(text, "DirName:<unprintable>") != NULL);
        CHECK(XSTRSTR(text, "Digital Signature, Key Agreement") != NULL);
        CHECK(XSTRSTR(text, "TLS Web Server Authentication") != NULL);
    }
    wolfSSL_BIO_free(bio);
    return failed;
}
#endif

#if defined(SESSION_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
static int wb_peer_chain(WOLFSSL_X509* cert)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    static const byte emptySeq[] = { 0x30, 0 };
    int failed = 0;
    int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    CHECK(DecodeToX509(NULL, emptySeq, sizeof(emptySeq), NULL) == bad);
    CHECK(DecodeToX509(cert, NULL, sizeof(emptySeq), NULL) == bad);
    CHECK(DecodeToX509(cert, emptySeq, 0, NULL) == bad);
    CHECK(DecodeToX509(cert, emptySeq, sizeof(emptySeq), NULL) < 0);
    CHECK(CreatePeerCertChain(NULL) == NULL);
    CHECK(ssl != NULL && ssl->session != NULL);
    if (!failed) {
        CHECK(CreatePeerCertChain(ssl) == NULL);
        CHECK(wolfSSL_get_peer_cert_chain(ssl) == NULL);
        ssl->options.resuming = 1;
        CHECK(wolfSSL_get_peer_cert_chain(ssl) == NULL);
        ssl->options.resuming = 0;
        ssl->msgsReceived.got_certificate = 1;
        CHECK(wolfSSL_get_peer_cert_chain(ssl) == NULL);
        ssl->msgsReceived.got_certificate = 0;
        ssl->session->chain.count = 1;
        CHECK(CreatePeerCertChain(ssl) == NULL);
        ssl->session->chain.count = 0;
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif
#endif /* WB_X509 */

int main(void)
{
    int failed = 0;
#ifdef WB_X509
    WOLFSSL_X509* cert;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    cert = wolfSSL_X509_new();
    if (cert == NULL)
        failed = 1;
    else {
#if defined(HAVE_CRL) && defined(XSNPRINTF) && !defined(NO_SKID)
        failed |= wb_crl_extensions();
#endif
#if defined(HAVE_CRL) && defined(WOLFSSL_PEM_TO_DER) && !defined(NO_ASN_TIME)
        failed |= wb_pem_outputs(cert);
#endif
#ifndef IGNORE_NAME_CONSTRAINTS
        failed |= wb_name_constraints();
#endif
        failed |= wb_extension_inputs(cert);
        failed |= wb_aia(cert);
#ifdef XSNPRINTF
        failed |= wb_x509_print(cert);
#endif
#if defined(SESSION_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
        failed |= wb_peer_chain(cert);
#endif
        wolfSSL_X509_free(cert);
    }
    wolfSSL_Cleanup();
#else
    puts("X509 white-box skipped in this configuration");
#endif
    return failed;
}
