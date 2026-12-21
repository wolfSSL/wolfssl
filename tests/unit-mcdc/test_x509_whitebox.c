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

#if defined(HAVE_CRL) && defined(WOLFSSL_PEM_TO_DER)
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
#if defined(HAVE_CRL) && defined(WOLFSSL_PEM_TO_DER)
        failed |= wb_pem_outputs(cert);
#endif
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
