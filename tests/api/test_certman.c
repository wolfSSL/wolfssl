/* test_certman.c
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
#include <wolfssl/ocsp.h>
#if defined(TEST_CRL_DATE_H) || defined(HAVE_CRL)
    #include <wolfssl/crl.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_certman.h>
#include <tests/utils.h>
#include <testsuite/utils.h>

#if defined(WOLFSSL_SYS_CA_CERTS) && defined(__APPLE__) && \
    defined(HAVE_SECURITY_SECTRUSTSETTINGS_H) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    #include <Security/SecTrustSettings.h>
    #include <Security/SecPolicy.h>
    #include <AvailabilityMacros.h>
    /* The use of a policy can be read from OS X 10.7. */
    #if MAC_OS_X_VERSION_MIN_REQUIRED >= 1070
        #define TEST_MAC_TRUST_SETTINGS
    #endif
#endif
#if defined(WOLFSSL_SYS_CA_CERTS) && defined(USE_WINDOWS_API)
    #include <windows.h>
    #include <wincrypt.h>
#endif

int test_wolfSSL_CertManagerAPI(void)
{
    EXPECT_DECLS;
#ifndef NO_CERTS
    WOLFSSL_CERT_MANAGER* cm = NULL;
    unsigned char c = 0;

    ExpectNotNull(cm = wolfSSL_CertManagerNew_ex(NULL));

    wolfSSL_CertManagerFree(NULL);
    ExpectIntEQ(wolfSSL_CertManager_up_ref(NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_TRUST_PEER_CERT
    ExpectIntEQ(wolfSSL_CertManagerUnload_trust_peers(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer_ex(NULL, &c, 1,
        WOLFSSL_FILETYPE_ASN1, 0, 0), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));

#if !defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(NULL, NULL, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, NULL, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(NULL, &c, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(NULL, NULL, 1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(NULL, &c, 1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, NULL, 1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, &c, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, &c, 1, -1),
        WC_NO_ERR_TRACE(WOLFSSL_BAD_FILETYPE));
#endif

#if !defined(NO_FILESYSTEM)
    {
    #ifdef WOLFSSL_PEM_TO_DER
        const char* ca_cert = "./certs/ca-cert.pem";
    #if !defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)
        const char* ca_cert_der = "./certs/ca-cert.der";
    #endif
    #else
        const char* ca_cert = "./certs/ca-cert.der";
    #endif
        const char* ca_path = "./certs";

    #if !defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)
        ExpectIntEQ(wolfSSL_CertManagerVerify(NULL, NULL, -1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, NULL, WOLFSSL_FILETYPE_ASN1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_CertManagerVerify(NULL, ca_cert,
            WOLFSSL_FILETYPE_PEM), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, ca_cert, -1),
            WC_NO_ERR_TRACE(WOLFSSL_BAD_FILETYPE));
#ifdef WOLFSSL_PEM_TO_DER
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, ca_cert_der,
            WOLFSSL_FILETYPE_PEM), WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER));
#endif
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, "no-file",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE));
    #endif

        ExpectIntEQ(wolfSSL_CertManagerLoadCA(NULL, NULL, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(NULL, ca_cert, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(NULL, NULL, ca_path),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(NULL, ca_cert, ca_path),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    }
#endif

#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, 0), 1);
#elif !defined(HAVE_CRL)
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, 0),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif

    ExpectIntEQ(wolfSSL_CertManagerDisableCRL(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerDisableCRL(cm), 1);
#ifdef HAVE_CRL
    /* Test APIs when CRL is disabled. */
#ifdef HAVE_CRL_IO
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_IOCb(cm, NULL), 1);
#endif
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), 1);
    ExpectIntEQ(wolfSSL_CertManagerFreeCRL(cm), 1);
#endif

    /* OCSP */
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSP(NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSP(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPStapling(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSPStapling(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPMustStaple(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSPMustStaple(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    !defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSPStapling(cm),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPMustStaple(cm),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSPMustStaple(cm),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif

#ifdef HAVE_OCSP
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(NULL, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(NULL, &c, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(NULL, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(NULL, &c, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, &c, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_CertManagerCheckOCSPResponse(NULL, NULL, 0,
        NULL, NULL, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSPResponse(cm, NULL, 1,
        NULL, NULL, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSPResponse(NULL, &c, 1,
        NULL, NULL, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_CertManagerSetOCSPOverrideURL(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerSetOCSPOverrideURL(NULL, ""),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerSetOCSPOverrideURL(cm, NULL), 1);

    ExpectIntEQ(wolfSSL_CertManagerSetOCSP_Cb(NULL, NULL, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerSetOCSP_Cb(cm, NULL, NULL, NULL), 1);

    ExpectIntEQ(wolfSSL_CertManagerDisableOCSP(cm), 1);
    /* Test APIs when OCSP is disabled. */
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSPResponse(cm, &c, 1,
        NULL, NULL, NULL, NULL), 1);
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, &c, 1), 1);

#endif

    ExpectIntEQ(wolfSSL_CertManager_up_ref(cm), 1);
    if (EXPECT_SUCCESS()) {
        wolfSSL_CertManagerFree(cm);
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew_ex(NULL));

#ifdef HAVE_OCSP
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSP(cm, WOLFSSL_OCSP_URL_OVERRIDE |
         WOLFSSL_OCSP_CHECKALL), 1);
#if defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPStapling(cm), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPStapling(cm), 1);
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSPStapling(cm), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPStapling(cm), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSPMustStaple(cm), 1);
    ExpectIntEQ(wolfSSL_CertManagerDisableOCSPMustStaple(cm), 1);
#endif

    ExpectIntEQ(wolfSSL_CertManagerSetOCSPOverrideURL(cm, ""), 1);
    ExpectIntEQ(wolfSSL_CertManagerSetOCSPOverrideURL(cm, ""), 1);
#endif

#ifdef WOLFSSL_TRUST_PEER_CERT
    ExpectIntEQ(wolfSSL_CertManagerUnload_trust_peers(cm), 1);
#endif
    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS)
static int test_cm_load_ca_buffer(const byte* cert_buf, size_t cert_sz,
    int file_type)
{
    int ret;
    WOLFSSL_CERT_MANAGER* cm;

    cm = wolfSSL_CertManagerNew();
    if (cm == NULL) {
        fprintf(stderr, "test_cm_load_ca failed\n");
        return -1;
    }

    ret = wolfSSL_CertManagerLoadCABuffer(cm, cert_buf, (sword32)cert_sz,
                                          file_type);

    wolfSSL_CertManagerFree(cm);

    return ret;
}

static int test_cm_load_ca_file(const char* ca_cert_file)
{
    int ret = 0;
    byte* cert_buf = NULL;
    size_t cert_sz = 0;
#if defined(WOLFSSL_PEM_TO_DER)
    DerBuffer* pDer = NULL;
#endif

    ret = load_file(ca_cert_file, &cert_buf, &cert_sz);
    if (ret == 0) {
        /* normal test */
        ret = test_cm_load_ca_buffer(cert_buf, cert_sz, CERT_FILETYPE);

        if (ret == WOLFSSL_SUCCESS) {
            /* test including null terminator in length */
            byte* tmp = (byte*)XREALLOC(cert_buf, cert_sz+1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (tmp == NULL) {
                ret = MEMORY_E;
            }
            else {
                cert_buf = tmp;
                cert_buf[cert_sz] = '\0';
                ret = test_cm_load_ca_buffer(cert_buf, cert_sz+1,
                        CERT_FILETYPE);
            }

        }

    #if defined(WOLFSSL_PEM_TO_DER)
        if (ret == WOLFSSL_SUCCESS) {
            /* test loading DER */
            ret = wc_PemToDer(cert_buf, (sword32)cert_sz, CA_TYPE, &pDer,
                    NULL, NULL, NULL);
            if (ret == 0 && pDer != NULL) {
                ret = test_cm_load_ca_buffer(pDer->buffer, pDer->length,
                    WOLFSSL_FILETYPE_ASN1);

                wc_FreeDer(&pDer);
            }
        }
    #endif

    }
    XFREE(cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

static int test_cm_load_ca_buffer_ex(const byte* cert_buf, size_t cert_sz,
                                     int file_type, word32 flags)
{
    int ret;
    WOLFSSL_CERT_MANAGER* cm;

    cm = wolfSSL_CertManagerNew();
    if (cm == NULL) {
        fprintf(stderr, "test_cm_load_ca failed\n");
        return -1;
    }

    ret = wolfSSL_CertManagerLoadCABuffer_ex(cm, cert_buf, (sword32)cert_sz,
                                             file_type, 0, flags);

    wolfSSL_CertManagerFree(cm);

    return ret;
}

static int test_cm_load_ca_file_ex(const char* ca_cert_file, word32 flags)
{
    int ret = 0;
    byte* cert_buf = NULL;
    size_t cert_sz = 0;
#if defined(WOLFSSL_PEM_TO_DER)
    DerBuffer* pDer = NULL;
#endif

    ret = load_file(ca_cert_file, &cert_buf, &cert_sz);
    if (ret == 0) {
        /* normal test */
        ret = test_cm_load_ca_buffer_ex(cert_buf, cert_sz,
                                        CERT_FILETYPE, flags);

        if (ret == WOLFSSL_SUCCESS) {
            /* test including null terminator in length */
            byte* tmp = (byte*)XREALLOC(cert_buf, cert_sz+1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (tmp == NULL) {
                ret = MEMORY_E;
            }
            else {
                cert_buf = tmp;
                cert_buf[cert_sz] = '\0';
                ret = test_cm_load_ca_buffer_ex(cert_buf, cert_sz+1,
                        CERT_FILETYPE, flags);
            }

        }

    #if defined(WOLFSSL_PEM_TO_DER)
        if (ret == WOLFSSL_SUCCESS) {
            /* test loading DER */
            ret = wc_PemToDer(cert_buf, (sword32)cert_sz, CA_TYPE, &pDer,
                              NULL, NULL, NULL);
            if (ret == 0 && pDer != NULL) {
                ret = test_cm_load_ca_buffer_ex(pDer->buffer, pDer->length,
                    WOLFSSL_FILETYPE_ASN1, flags);

                wc_FreeDer(&pDer);
            }
        }
    #endif

    }
    XFREE(cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

#endif /* !NO_FILESYSTEM && !NO_CERTS */

int test_wolfSSL_CertManager_CA_min_key_size(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    (!defined(NO_RSA) || defined(HAVE_ECC)) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_SYS_CRYPTO_POLICY) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
    static const struct {
        const char* path;
        int (*setMin)(WOLFSSL_CTX*, short);
        short tooLarge;
        short accepted;
        int error;
    } cases[] = {
#ifndef NO_RSA
        { "./certs/ca-cert.der", wolfSSL_CTX_SetMinRsaKey_Sz, 4096, 2048,
            WC_NO_ERR_TRACE(RSA_KEY_SIZE_E) },
#endif
#ifdef HAVE_ECC
        { "./certs/ca-ecc-cert.der", wolfSSL_CTX_SetMinEccKey_Sz, 1024, 256,
            WC_NO_ERR_TRACE(ECC_KEY_SIZE_E) },
#ifdef HAVE_ED25519
        { "./certs/ed25519/ca-ed25519.der", wolfSSL_CTX_SetMinEccKey_Sz, 264,
            256, WC_NO_ERR_TRACE(ECC_KEY_SIZE_E) },
#endif
#ifdef HAVE_ED448
        { "./certs/ed448/root-ed448.der", wolfSSL_CTX_SetMinEccKey_Sz, 464,
            456, WC_NO_ERR_TRACE(ECC_KEY_SIZE_E) },
#endif
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL_CTX* ctx = NULL;
        byte* cert = NULL;
        size_t length = 0;

        ExpectIntEQ(load_file(cases[i].path, &cert, &length), 0);
        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
        ExpectIntEQ(cases[i].setMin(ctx, cases[i].tooLarge), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx, cert, (long)length,
            WOLFSSL_FILETYPE_ASN1), cases[i].error);
        ExpectIntEQ(cases[i].setMin(ctx, cases[i].accepted), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx, cert, (long)length,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

        wolfSSL_CTX_free(ctx);
        XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerLoadCABuffer(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS)
#if defined(WOLFSSL_PEM_TO_DER)
    const char* ca_cert = "./certs/ca-cert.pem";
    const char* ca_expired_cert = "./certs/test/expired/expired-ca.pem";
#else
    const char* ca_cert = "./certs/ca-cert.der";
    const char* ca_expired_cert = "./certs/test/expired/expired-ca.der";
#endif
    int ret;

    ExpectIntLE(ret = test_cm_load_ca_file(ca_cert), 1);
#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
#elif defined(NO_RSA)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E));
#else
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
#endif

    ExpectIntLE(ret = test_cm_load_ca_file(ca_expired_cert), 1);
#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
#elif defined(NO_RSA)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E));
#elif !(WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS && \
        WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY) && !defined(NO_ASN_TIME)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
#else
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerLoadCABuffer_ex(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS)
#if defined(WOLFSSL_PEM_TO_DER)
    const char* ca_cert = "./certs/ca-cert.pem";
    const char* ca_expired_cert = "./certs/test/expired/expired-ca.pem";
#else
    const char* ca_cert = "./certs/ca-cert.der";
    const char* ca_expired_cert = "./certs/test/expired/expired-ca.der";
#endif
    int ret;

    ExpectIntLE(ret = test_cm_load_ca_file_ex(ca_cert, WOLFSSL_LOAD_FLAG_NONE),
        1);
#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
#elif defined(NO_RSA)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E));
#else
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
#endif

    ExpectIntLE(ret = test_cm_load_ca_file_ex(ca_expired_cert,
        WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY), 1);
#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
#elif defined(NO_RSA)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E));
#else
    /* The flag applies to the trusted-peer copy loaded for OpenSSL
     * compatibility too: no date re-check. */
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
#endif

#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerLoadCABufferType(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
#if defined(WOLFSSL_PEM_TO_DER)
    const char* ca_cert = "./certs/ca-cert.pem";
    const char* int1_cert = "./certs/intermediate/ca-int-cert.pem";
    const char* int2_cert = "./certs/intermediate/ca-int2-cert.pem";
    const char* client_cert = "./certs/intermediate/client-int-cert.pem";
#else
    const char* ca_cert = "./certs/ca-cert.der";
    const char* int1_cert = "./certs/intermediate/ca-int-cert.der";
    const char* int2_cert = "./certs/intermediate/ca-int2-cert.der";
    const char* client_cert = "./certs/intermediate/client-int-cert.der";
#endif
    byte* ca_cert_buf = NULL;
    byte* int1_cert_buf = NULL;
    byte* int2_cert_buf = NULL;
    byte* client_cert_buf = NULL;
    size_t ca_cert_sz = 0;
    size_t int1_cert_sz = 0;
    size_t int2_cert_sz = 0;
    size_t client_cert_sz = 0;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(load_file(ca_cert, &ca_cert_buf, &ca_cert_sz), 0);
    ExpectIntEQ(load_file(int1_cert, &int1_cert_buf, &int1_cert_sz), 0);
    ExpectIntEQ(load_file(int2_cert, &int2_cert_buf, &int2_cert_sz), 0);
    ExpectIntEQ(load_file(client_cert, &client_cert_buf, &client_cert_sz), 0);

    ExpectIntNE(wolfSSL_CertManagerLoadCABufferType(cm, ca_cert_buf,
        (sword32)ca_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, 0), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerLoadCABufferType(cm, ca_cert_buf,
        (sword32)ca_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, 5), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, ca_cert_buf,
        (sword32)ca_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_USER_CA),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int1_cert_buf,
        int1_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, int1_cert_buf,
        (sword32)int1_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_USER_INTER),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, int2_cert_buf,
        (sword32)int2_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_USER_INTER),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, client_cert_buf,
        (sword32)client_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_USER_INTER),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_USER_INTER),
        WOLFSSL_SUCCESS);

    /* Intermediate certs have been unloaded, but CA cert is still
       loaded.  Expect first level intermediate to verify, rest to fail. */
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int1_cert_buf,
        int1_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif

    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, int1_cert_buf,
        (sword32)int1_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_TEMP_CA),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, int2_cert_buf,
        (sword32)int2_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, client_cert_buf,
        (sword32)client_cert_sz, CERT_FILETYPE, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_USER_INTER),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_USER_INTER),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int1_cert_buf,
        int1_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif

    ExpectIntEQ(wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_CHAIN_CA),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int1_cert_buf,
        int1_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif

    ExpectIntEQ(wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_TEMP_CA),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, int1_cert_buf,
        int1_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif

    ExpectIntEQ(wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_USER_CA),
        WOLFSSL_SUCCESS);
#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, int1_cert_buf,
        int1_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, int2_cert_buf,
        int2_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, client_cert_buf,
        client_cert_sz, CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif

    if (cm)
        wolfSSL_CertManagerFree(cm);
    if (ca_cert_buf)
        XFREE(ca_cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (int1_cert_buf)
        XFREE(int1_cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (int2_cert_buf)
        XFREE(int2_cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (client_cert_buf)
        XFREE(client_cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerGetCerts(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
     defined(WOLFSSL_SIGNER_DER_CERT)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_STACK* sk = NULL;
    X509* x509 = NULL;
    X509* cert1 = NULL;
    FILE* file1 = NULL;
#ifdef DEBUG_WOLFSSL_VERBOSE
    WOLFSSL_BIO* bio = NULL;
#endif
    int i = 0;
    int ret = 0;
    const byte* der = NULL;
    int derSz = 0;

    ExpectNotNull(file1 = fopen("./certs/ca-cert.pem", "rb"));

    ExpectNotNull(cert1 = wolfSSL_PEM_read_X509(file1, NULL, NULL, NULL));
    if (file1 != NULL) {
        fclose(file1);
    }

    ExpectNull(sk = wolfSSL_CertManagerGetCerts(NULL));
    ExpectNotNull(cm = wolfSSL_CertManagerNew_ex(NULL));
    ExpectNull(sk = wolfSSL_CertManagerGetCerts(cm));

    ExpectNotNull(der = wolfSSL_X509_get_der(cert1, &derSz));
#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
    /* Check that ASN_SELF_SIGNED_E is returned for a self-signed cert for QT
     * and full OpenSSL compatibility */
    ExpectIntEQ(ret = wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E));
#else
    ExpectIntEQ(ret = wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E));
#endif

    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_CertManagerLoadCA(cm,
                "./certs/ca-cert.pem", NULL));

    ExpectNotNull(sk = wolfSSL_CertManagerGetCerts(cm));

    for (i = 0; EXPECT_SUCCESS() && i < sk_X509_num(sk); i++) {
        ExpectNotNull(x509 = sk_X509_value(sk, i));
        ExpectIntEQ(0, wolfSSL_X509_cmp(x509, cert1));

#ifdef DEBUG_WOLFSSL_VERBOSE
        bio = BIO_new(wolfSSL_BIO_s_file());
        if (bio != NULL) {
            BIO_set_fp(bio, stderr, BIO_NOCLOSE);
            X509_print(bio, x509);
            BIO_free(bio);
        }
#endif /* DEBUG_WOLFSSL_VERBOSE */
    }
    wolfSSL_X509_free(cert1);
    sk_X509_pop_free(sk, NULL);
    wolfSSL_CertManagerFree(cm);
#endif /* defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
          !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
          defined(WOLFSSL_SIGNER_DER_CERT) */

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerSetVerify(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    int tmp = myVerifyAction;
#ifdef WOLFSSL_PEM_TO_DER
    const char* ca_cert = "./certs/ca-cert.pem";
    const char* expiredCert = "./certs/test/expired/expired-cert.pem";
#else
    const char* ca_cert = "./certs/ca-cert.der";
    const char* expiredCert = "./certs/test/expired/expired-cert.der";
#endif

    wolfSSL_CertManagerSetVerify(NULL, NULL);
    wolfSSL_CertManagerSetVerify(NULL, myVerify);

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL), -1);
#else
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL),
                WOLFSSL_SUCCESS);
    /* Exercise the baseline verification path before the callback overrides
     * the result, so the expired-cert failure remains visible to MC/DC. */
    ExpectIntNE(wolfSSL_CertManagerVerify(cm, expiredCert,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif

    wolfSSL_CertManagerSetVerify(cm, myVerify);
    /* Use the test CB that always accepts certs */
    myVerifyAction = VERIFY_OVERRIDE_ERROR;

    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, expiredCert,
        CERT_FILETYPE), WOLFSSL_SUCCESS);

    wolfSSL_CertManagerSetVerify(cm, NULL);
    ExpectIntNE(wolfSSL_CertManagerVerify(cm, expiredCert,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerSetVerify(cm, myVerify);

#ifdef WOLFSSL_ALWAYS_VERIFY_CB
    {
        const char* verifyCert = "./certs/server-cert.der";
        /* Use the test CB that always fails certs */
        myVerifyAction = VERIFY_FORCE_FAIL;

        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, verifyCert,
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(VERIFY_CERT_ERROR));
    }
#endif

    wolfSSL_CertManagerFree(cm);
    myVerifyAction = tmp;
#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-nc.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";
    int i = 0;
    static const byte extNameConsOid[] = {85, 29, 30};

    RsaKey  key;
    WC_RNG  rng;
    byte    *der = NULL;
    int     derSz = 0;
    word32  idx = 0;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    wc_InitRng(&rng);

    /* load in CA private key for signing */
    ExpectIntEQ(wc_InitRsaKey_ex(&key, HEAP_HINT, testDevId), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &key,
                sizeof_server_key_der_2048), 0);

    /* get ca certificate then alter it */
    ExpectNotNull(der =
            (byte*)XMALLOC(FOURK_BUF, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull(pt = (byte*)wolfSSL_X509_get_tbs(x509, &derSz));
    if (EXPECT_SUCCESS() && (der != NULL)) {
        XMEMCPY(der, pt, (size_t)derSz);

        /* find the name constraint extension and alter it */
        pt = der;
        for (i = 0; i < derSz - 3; i++) {
            if (XMEMCMP(pt, extNameConsOid, 3) == 0) {
                pt += 3;
                break;
            }
            pt++;
        }
        ExpectIntNE(i, derSz - 3); /* did not find OID if this case is hit */

        /* go to the length value and set it to 0 */
        while (i < derSz && *pt != 0x81) {
            pt++;
            i++;
        }
        ExpectIntNE(i, derSz); /* did not place to alter */
        pt++;
        *pt = 0x00;
    }

    /* resign the altered certificate */
    ExpectIntGT((derSz = wc_SignCert(derSz, CTC_SHA256wRSA, der,
                             FOURK_BUF, &key, NULL, &rng)), 0);

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_PARSE_E));
    wolfSSL_CertManagerFree(cm);

    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_X509_free(x509);
    wc_FreeRsaKey(&key);
    wc_FreeRng(&rng);

    /* add email alt name to satisfy constraint */
    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    DEBUG_WRITE_DER(der, derSz, "ca.der");

    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Good cert test with proper alt email name */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                    (byte*)"support@info.wolfssl.com", 24, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "wolfssl@info.wolfssl.com", ASN_RFC822_TYPE);

    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;


    /* Cert with bad alt name list */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                    (byte*)"support@info.wolfssl.com", 24, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);

    wolfSSL_X509_add_altname(x509, "wolfssl@info.com", ASN_RFC822_TYPE);
    wolfSSL_X509_add_altname(x509, "wolfssl@info.wolfssl.com", ASN_RFC822_TYPE);

    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint2(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES)
    const char* ca_cert  = "./certs/test/cert-ext-ndir.der";
    const char* ca_cert2 = "./certs/test/cert-ext-ndir-exc.der";
    const char* server_cert = "./certs/server-cert.pem";
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    const unsigned char *der = NULL;
    const unsigned char *pt;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    int   derSz = 0;

    /* C=US*/
    char altName[] = {
        0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53
    };

    /* C=ID */
    char altNameFail[] = {
        0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x49, 0x44
    };

    /* C=<invalid UTF-8>: the value is a UTF8String whose content octets are
     * not a well formed encoding, so it cannot be compared against the
     * C=US subtree of either CA. */
    char altNameBadUtf8[] = {
        0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x0C, 0x02, (char)0xC3, 0x28
    };

    /* C=US ST=California*/
    char altNameExc[] = {
        0x30, 0x22,
        0x31, 0x0B,
        0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
        0x31, 0x13,
        0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0C, 0x0A,
        0x43, 0x61, 0x6c, 0x69, 0x66, 0x6f, 0x72, 0x6e, 0x69, 0x61
    };
    /* load in CA private key for signing */
    pt = ca_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pt,
                                                sizeof_ca_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = wolfSSL_X509_get_der(ca, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Test no name case. */
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, NULL, 0, ASN_DIR_TYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(x509, "", ASN_DIR_TYPE),
        WOLFSSL_SUCCESS);
    /* IP not supported unless WOLFSSL_IP_ALT_NAME is enabled. */
#ifdef WOLFSSL_IP_ALT_NAME
    ExpectIntEQ(wolfSSL_X509_add_altname(x509, "127.0.0.1", ASN_IP_TYPE),
        WOLFSSL_SUCCESS);
#else
    ExpectIntEQ(wolfSSL_X509_add_altname(x509, "127.0.0.1", ASN_IP_TYPE),
        WOLFSSL_FAILURE);
#endif

    /* add in matching DIR alt name and resign */
    wolfSSL_X509_add_altname_ex(x509, altName, sizeof(altName), ASN_DIR_TYPE);
#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif

    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check verify fail */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);

    /* add in miss matching DIR alt name and resign */
    wolfSSL_X509_add_altname_ex(x509, altNameFail, sizeof(altNameFail),
            ASN_DIR_TYPE);

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    /* check that it still fails if one bad altname and one good altname is in
     * the certificate */
    wolfSSL_X509_free(x509);
    x509 = NULL;
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    wolfSSL_X509_add_altname_ex(x509, altName, sizeof(altName), ASN_DIR_TYPE);
    wolfSSL_X509_add_altname_ex(x509, altNameFail, sizeof(altNameFail),
            ASN_DIR_TYPE);

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    /* check it fails with switching position of bad altname */
    wolfSSL_X509_free(x509);
    x509 = NULL;
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    wolfSSL_X509_add_altname_ex(x509, altNameFail, sizeof(altNameFail),
            ASN_DIR_TYPE);
    wolfSSL_X509_add_altname_ex(x509, altName, sizeof(altName), ASN_DIR_TYPE);

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    /* check that a directoryName that cannot be compared against the
     * permitted subtree fails the check rather than being taken as either
     * inside or outside it */
    wolfSSL_X509_free(x509);
    x509 = NULL;
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    wolfSSL_X509_add_altname_ex(x509, altNameBadUtf8, sizeof(altNameBadUtf8),
            ASN_DIR_TYPE);

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_CertManagerFree(cm);

    wolfSSL_X509_free(x509);
    x509 = NULL;
    wolfSSL_X509_free(ca);
    ca = NULL;

    /* now test with excluded name constraint */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert2,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = wolfSSL_X509_get_der(ca, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    wolfSSL_X509_add_altname_ex(x509, altNameExc, sizeof(altNameExc),
            ASN_DIR_TYPE);
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    /* a directoryName that cannot be compared against the excluded subtree
     * has not been shown to be outside it, so it fails the check too */
    wolfSSL_X509_free(x509);
    x509 = NULL;
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    wolfSSL_X509_add_altname_ex(x509, altNameBadUtf8, sizeof(altNameBadUtf8),
            ASN_DIR_TYPE);
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);

#if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
    wolfSSL_X509_sign(x509, priv, EVP_sha3_256());
#else
    wolfSSL_X509_sign(x509, priv, EVP_sha256());
#endif
    ExpectNotNull((der = wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint3(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-mnc.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";

    byte    *der = NULL;
    int     derSz = 0;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    DEBUG_WRITE_DER(der, derSz, "ca.der");

    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* check satisfying .wolfssl.com constraint passes */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                    (byte*)"support@info.wolfssl.com", 24, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "wolfssl@info.wolfssl.com", ASN_RFC822_TYPE);

    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-1st-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check satisfying .random.com constraint passes */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                    (byte*)"support@info.example.com", 24, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "wolfssl@info.example.com", ASN_RFC822_TYPE);

    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-2nd-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check fail case when neither constraint is matched */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                     (byte*)"support@info.com", 16, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);

    wolfSSL_X509_add_altname(x509, "wolfssl@info.com", ASN_RFC822_TYPE);

    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint4(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-ncdns.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";

    byte    *der = NULL;
    int     derSz;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    DEBUG_WRITE_DER(der, derSz, "ca.der");

    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* check satisfying wolfssl.com constraint passes */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "www.wolfssl.com", ASN_DNS_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-1st-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check satisfying example.com constraint passes */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"example.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "www.example.com", ASN_DNS_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-2nd-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check satisfying wolfssl.com constraint passes with list of DNS's */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "www.wolfssl.com", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "www.info.wolfssl.com", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "extra.wolfssl.com", ASN_DNS_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-multiple-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check fail when one DNS in the list is bad */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "www.wolfssl.com", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "www.nomatch.com", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "www.info.wolfssl.com", ASN_DNS_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-multiple-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* check fail case when neither constraint is matched */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"common", 6, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);

    wolfSSL_X509_add_altname(x509, "www.random.com", ASN_DNS_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif

    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint5(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-ncmixed.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";

    byte    *der = NULL;
    int     derSz;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    DEBUG_WRITE_DER(der, derSz, "ca.der");

    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* check satisfying wolfssl.com constraint passes */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"example", 7, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "good.example", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "facts@into.wolfssl.com", ASN_RFC822_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* fail with DNS check because of common name */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "example", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "facts@wolfssl.com", ASN_RFC822_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-cn-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* fail on permitted DNS name constraint */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "www.example", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "www.wolfssl", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "facts@wolfssl.com", ASN_RFC822_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-1st-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* fail on permitted email name constraint */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    wolfSSL_X509_add_altname(x509, "example", ASN_DNS_TYPE);
    wolfSSL_X509_add_altname(x509, "facts@wolfssl.com", ASN_RFC822_TYPE);
    wolfSSL_X509_add_altname(x509, "info@example.com", ASN_RFC822_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "bad-2nd-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* success with empty email name */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);

    wolfSSL_X509_add_altname(x509, "example", ASN_DNS_TYPE);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    DEBUG_WRITE_CERT_X509(x509, "good-missing-constraint-cert.pem");

    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint_DNS_CN(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(IGNORE_NAME_CONSTRAINTS)
    /* CA (cert-ext-ncdns.der) permits DNS:wolfssl.com and DNS:example.com. The
     * Subject CN is checked against these dNSName constraints as a fallback
     * only when the leaf has no dNSName SAN (RFC 6125 6.4.4); a non-dNSName
     * SAN must not suppress that check. */
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-ncdns.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";
    /* non-dNSName SAN values. The CA declares no registeredID or iPAddress
     * constraint, so these names are themselves unconstrained. */
    static const byte rid_dummy[] = { 0x2A, 0x03, 0x04 };  /* OID 1.2.3.4 */
    static const byte ip_dummy[]  = { 203, 0, 113, 7 };
    /* CNs that hostname verification can match although they hold no '.'
     * or are IP literals; each is outside the permitted dNSName subtrees. */
    static const char* const hostCns[] = {
        "localhost", "intranet", "2001:db8::1", "*"
    };

    byte    *der = NULL;
    int     derSz;
    int     i;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Negative case: leaf with an out-of-scope dNSName SAN. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"evil.attacker.com", 17, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    ExpectIntEQ(wolfSSL_X509_add_altname(x509, "evil.attacker.com",
                                         ASN_DNS_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Positive case: leaf with an out-of-scope CN but an in-scope dNSName
     * SAN; the dNSName SAN suppresses the CN fallback, so it is accepted. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"evil.attacker.com", 17, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname(x509, "wolfssl.com",
                                         ASN_DNS_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Negative case: leaf with an out-of-scope CN and no SAN; the CN is
     * checked against the DNS constraint as a fallback. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"evil.attacker.com", 17, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    /* No SAN added; CN=evil.attacker.com violates the DNS constraint. */
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Negative cases: leaf with no SAN and a single-label, IPv6 or lone
     * wildcard CN. Each stays subject to the DNS constraints. */
    for (i = 0; i < (int)(sizeof(hostCns) / sizeof(hostCns[0])); i++) {
        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                    WOLFSSL_FILETYPE_PEM));
        ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
        ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name),
                    WOLFSSL_SUCCESS);
        name = NULL;

        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName",
                    MBSTRING_UTF8, (byte*)"US", 2, -1, 0), SSL_SUCCESS);
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, (const byte*)hostCns[i],
                    (int)XSTRLEN(hostCns[i]), -1, 0), SSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name),
                    WOLFSSL_SUCCESS);
        X509_NAME_free(name);
        name = NULL;

        ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
        ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                    WOLFSSL_FILETYPE_ASN1),
                    WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
        wolfSSL_X509_free(x509);
        x509 = NULL;
    }

    /* Positive case: leaf with an in-scope CN and no SAN. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;

    /* No SAN added; CN=wolfssl.com matches the permitted DNS constraint. */
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Negative case: leaf with an out-of-scope CN and a registeredID SAN;
     * a non-dNSName SAN must not suppress the CN check. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"evil.attacker.com", 17, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)rid_dummy,
                sizeof(rid_dummy), ASN_RID_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Negative case: leaf with an out-of-scope CN and an iPAddress SAN. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"evil.attacker.com", 17, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)ip_dummy,
                sizeof(ip_dummy), ASN_IP_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Positive case: leaf with an in-scope CN and a registeredID SAN; the
     * check must not over-reject. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName", MBSTRING_UTF8,
                                       (byte*)"US", 2, -1, 0), SSL_SUCCESS);
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                             (byte*)"wolfssl.com", 11, -1, 0),
                SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)rid_dummy,
                sizeof(rid_dummy), ASN_RID_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint_EmptyDNS(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(IGNORE_NAME_CONSTRAINTS)
    /* CA (cert-ext-nc-empty-dns.der) has excluded;DNS: with a zero-length
     * base, which covers every DNS name (RFC 5280 4.2.1.10). */
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-nc-empty-dns.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";
    /* Leaf subject CN, SAN to add (NULL for none), SAN type and result. */
    static const struct {
        const char* cn;
        const char* san;
        int         sanType;
        int         expect;
    } cases[] = {
        { "John Doe",        "user@wolfssl.com", ASN_RFC822_TYPE,
          WOLFSSL_SUCCESS },
        { "John Doe",        NULL,               0,
          WOLFSSL_SUCCESS },
        { "John Doe",        "www.wolfssl.com",  ASN_DNS_TYPE,
          WC_NO_ERR_TRACE(ASN_NAME_INVALID_E) },
        { "www.wolfssl.com", NULL,               0,
          WC_NO_ERR_TRACE(ASN_NAME_INVALID_E) },
        { "localhost",       NULL,               0,
          WC_NO_ERR_TRACE(ASN_NAME_INVALID_E) },
        { "2001:db8::1",     NULL,               0,
          WC_NO_ERR_TRACE(ASN_NAME_INVALID_E) }
    };
    byte    *der = NULL;
    int     derSz;
    int     i;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    /* The CA itself must load in both ASN decoders. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                    WOLFSSL_FILETYPE_PEM));
        ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
        ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name),
                    WOLFSSL_SUCCESS);
        name = NULL;

        ExpectNotNull(name = X509_NAME_new());
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "countryName",
                    MBSTRING_UTF8, (byte*)"US", 2, -1, 0), SSL_SUCCESS);
        ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName",
                    MBSTRING_UTF8, (const byte*)cases[i].cn,
                    (int)XSTRLEN(cases[i].cn), -1, 0), SSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, name),
                    WOLFSSL_SUCCESS);
        X509_NAME_free(name);
        name = NULL;

        if (cases[i].san != NULL) {
            ExpectIntEQ(wolfSSL_X509_add_altname(x509, cases[i].san,
                        cases[i].sanType), WOLFSSL_SUCCESS);
        }
        ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
        ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                    WOLFSSL_FILETYPE_ASN1), cases[i].expect);
        wolfSSL_X509_free(x509);
        x509 = NULL;
    }

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint_IP_SAN(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(IGNORE_NAME_CONSTRAINTS)
    /* Regression test for iPAddress name-constraint enforcement.
     *
     * The CA at cert-ext-ncip.der declares a permittedSubtrees iPAddress
     * constraint of 192.168.1.0/255.255.255.0. A leaf with an iPAddress
     * SAN outside that subnet must be rejected. Prior to the fix, default
     * builds (without WOLFSSL_IP_ALT_NAME) silently skipped iPAddress SANs
     * during parsing, so the constraint loop saw no IP entries and the
     * leaf was accepted.
     *
     * The bypass only existed when WOLFSSL_IP_ALT_NAME was undefined (the
     * default). To exercise the regression target, this test must run in a
     * configuration without --enable-ip-alt-name and without
     * --enable-opensslall (which implies WOLFSSL_IP_ALT_NAME via
     * settings.h). With WOLFSSL_IP_ALT_NAME defined the same assertions
     * still hold, but the negative case there is enforcement of an
     * already-working path rather than the regression itself.
     *
     * Scope: this test exercises the permittedSubtrees code path. The
     * excludedSubtrees path uses the same parsing plumbing
     * (DecodeGeneralName -> SetDNSEntry into cert->altNames) and the same
     * ConfirmNameConstraints walk; the TALOS bug was strictly about
     * iPAddress entries being absent from cert->altNames, so once that is
     * fixed both directions are restored. The pre-existing
     * test_wolfSSL_NAME_CONSTRAINTS_excluded test exercises the excluded
     * direction more broadly. */
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-ncip.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";
    /* Raw IPv4 bytes for SAN values (not dotted-quad strings). */
    static const byte ip_inside[]  = { 192, 168, 1, 10 };  /* permitted */
    static const byte ip_outside[] = {  10,   0, 0,  1 };  /* violates */

    byte    *der = NULL;
    int     derSz;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Negative case: leaf with IP SAN outside permitted subnet. Must be
     * rejected with ASN_NAME_INVALID_E. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    /* Use add_altname_ex with raw IP bytes so the test runs in default
     * builds where add_altname (string form) requires WOLFSSL_IP_ALT_NAME. */
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)ip_outside,
                sizeof(ip_outside), ASN_IP_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Positive case: leaf with IP SAN inside the permitted subnet must be
     * accepted. Confirms the fix does not over-reject. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)ip_inside,
                sizeof(ip_inside), ASN_IP_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerNameConstraint_RID_SAN(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(IGNORE_NAME_CONSTRAINTS)
    /* Regression test for registeredID name-constraint enforcement.
     *
     * The CA at cert-ext-ncrid.der declares a permittedSubtrees
     * registeredID constraint of OID 1.2.3.4.5. A leaf with a
     * registeredID SAN outside that permitted set must be rejected.
     *
     * Pre-fix, three independent failures hid the registeredID type from
     * enforcement in all build configurations:
     *   1. ConfirmNameConstraints' nameTypes[] array did not include
     *      ASN_RID_TYPE, so the constraint loop never considered
     *      registeredID entries.
     *   2. DecodeSubtree's accepted-tag set excluded
     *      ASN_CONTEXT_SPECIFIC|ASN_RID_TYPE, so registeredID subtrees
     *      in the CA's nameConstraints were dropped during parsing and
     *      never reached signer->permittedNames/excludedNames.
     *   3. DecodeGeneralName gated registeredID SAN parsing on
     *      WOLFSSL_RID_ALT_NAME; without that define cert->altNames had
     *      no ASN_RID_TYPE entries.
     * The bug was unconditional - WOLFSSL_RID_ALT_NAME alone did not
     * fix it because layers 1 and 2 still discarded the data. */
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* ca_cert = "./certs/test/cert-ext-ncrid.der";
    const char* server_cert = "./certs/test/server-goodcn.pem";
    /* DER-encoded OID body bytes (no tag/length, since registeredID is
     * IMPLICIT [8] OBJECT IDENTIFIER inside a SAN). The first arc encodes
     * 40*X + Y in one byte for X<=2,Y<=39, then each subsequent arc is
     * base-128 with continuation bits. For values <128 the encoding is a
     * single byte. */
    static const byte rid_inside[]  = { 0x2A, 0x03, 0x04, 0x05 }; /* 1.2.3.4.5 - permitted */
    static const byte rid_outside[] = { 0x2A, 0x03, 0x04, 0x63 }; /* 1.2.3.4.99 - violates */

    byte    *der = NULL;
    int     derSz;
    byte    *pt;
    WOLFSSL_X509 *x509 = NULL;
    WOLFSSL_X509 *ca = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(ca_cert,
                WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(ca, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Negative case: leaf with a registeredID SAN outside the permitted
     * OID set. Must be rejected with ASN_NAME_INVALID_E. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)rid_outside,
                sizeof(rid_outside), ASN_RID_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Positive case: leaf with a registeredID SAN matching the permitted
     * OID exactly must be accepted. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ca));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509, name), WOLFSSL_SUCCESS);
    name = NULL;

    ExpectIntEQ(wolfSSL_X509_add_altname_ex(x509, (const char*)rid_inside,
                sizeof(rid_inside), ASN_RID_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(x509, &derSz)));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(x509);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(IGNORE_NAME_CONSTRAINTS)
/* Sign a leaf under ca with the subject name, with a subjectAltName email san
 * unless it is NULL, and verify it with cm. When isEmail is not NULL, it is
 * set when the parsed leaf reports an emailAddress in its subject. */
static int test_nc_leaf_verify(WOLFSSL_CERT_MANAGER* cm, WOLFSSL_X509* ca,
    WOLFSSL_EVP_PKEY* priv, WOLFSSL_X509_NAME* name, const char* san,
    int* isEmail)
{
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509* leaf = NULL;
    const unsigned char* der = NULL;
    int derSz = 0;
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

    x509 = wolfSSL_X509_load_certificate_file("./certs/test/server-goodcn.pem",
        WOLFSSL_FILETYPE_PEM);
    if (x509 != NULL && name != NULL &&
            wolfSSL_X509_set_issuer_name(x509,
                wolfSSL_X509_get_subject_name(ca)) == WOLFSSL_SUCCESS &&
            wolfSSL_X509_set_subject_name(x509, name) == WOLFSSL_SUCCESS &&
            (san == NULL || wolfSSL_X509_add_altname(x509, san,
                ASN_RFC822_TYPE) == WOLFSSL_SUCCESS) &&
            wolfSSL_X509_sign(x509, priv, EVP_sha256()) > 0) {
        der = wolfSSL_X509_get_der(x509, &derSz);
    }
    if (der != NULL) {
        ret = wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
            WOLFSSL_FILETYPE_ASN1);
    }
    if (isEmail != NULL) {
        *isEmail = 0;
        if (der != NULL) {
            leaf = wolfSSL_X509_d2i(NULL, der, derSz);
        }
        if (leaf == NULL) {
            ret = WOLFSSL_FATAL_ERROR;
        }
        else if (wolfSSL_X509_NAME_get_index_by_NID(
                wolfSSL_X509_get_subject_name(leaf), NID_emailAddress,
                -1) >= 0) {
            *isEmail = 1;
        }
    }

    wolfSSL_X509_free(leaf);
    wolfSSL_X509_free(x509);
    return ret;
}

/* Sign a leaf under ca whose subject carries the two emailAddress attributes
 * in order, with a subjectAltName email san unless it is NULL, and verify it
 * with cm. */
static int test_nc_subject_emails_verify(WOLFSSL_CERT_MANAGER* cm,
    WOLFSSL_X509* ca, WOLFSSL_EVP_PKEY* priv, const char* first,
    const char* second, const char* san)
{
    WOLFSSL_X509_NAME* name = NULL;
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

    name = X509_NAME_new();
    if (name != NULL &&
            X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                (const byte*)"www.example.com", 15, -1, 0) ==
                WOLFSSL_SUCCESS &&
            X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                (const byte*)first, (int)XSTRLEN(first), -1, 0) ==
                WOLFSSL_SUCCESS &&
            X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_UTF8,
                (const byte*)second, (int)XSTRLEN(second), -1, 0) ==
                WOLFSSL_SUCCESS) {
        ret = test_nc_leaf_verify(cm, ca, priv, name, san, NULL);
    }

    X509_NAME_free(name);
    return ret;
}
#endif

/* An rfc822Name constraint applies to every emailAddress attribute of the
 * subject, not only to the last one, whether or not there is a
 * subjectAltName. */
int test_wolfSSL_CertManagerNameConstraint_SubjectEmails(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256) && !defined(IGNORE_NAME_CONSTRAINTS)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_CERT_MANAGER* cmEx = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* caEx = NULL;
    WOLFSSL_EVP_PKEY* priv = NULL;
    const unsigned char* der = NULL;
    const unsigned char* pt = server_key_der_2048;
    int derSz = 0;
#ifdef WOLFSSL_CERT_REQ
    WOLFSSL_X509_NAME* name = NULL;
    int isEmail = 0;
    int ret;
#endif

    /* The CA permits email:.wolfssl.com only. */
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pt,
        sizeof_server_key_der_2048));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(
        "./certs/test/cert-ext-nc.der", WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull(der = wolfSSL_X509_get_der(ca, &derSz));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, derSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_nc_subject_emails_verify(cm, ca, priv,
        "support@info.wolfssl.com", "admin@info.wolfssl.com", NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_nc_subject_emails_verify(cm, ca, priv,
        "support@info.wolfssl.com", "ceo@victim.test", NULL),
        WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    ExpectIntEQ(test_nc_subject_emails_verify(cm, ca, priv,
        "ceo@victim.test", "support@info.wolfssl.com", NULL),
        WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    ExpectIntEQ(test_nc_subject_emails_verify(cm, ca, priv,
        "support@info.wolfssl.com", "admin@info.wolfssl.com",
        "admin@info.wolfssl.com"), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_nc_subject_emails_verify(cm, ca, priv,
        "ceo@victim.test", "support@info.wolfssl.com",
        "support@info.wolfssl.com"), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

#ifdef WOLFSSL_CERT_REQ
    /* An attribute the parser reports as an emailAddress is constrained. */
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_NID(name, NID_pkcs9_contentType,
        MBSTRING_UTF8, (const byte*)"ceo@victim.test", 15, -1, 0),
        WOLFSSL_SUCCESS);
    ret = test_nc_leaf_verify(cm, ca, priv, name, NULL, &isEmail);
    ExpectIntEQ(ret, (isEmail ? (int)WC_NO_ERR_TRACE(ASN_NAME_INVALID_E) :
        (int)WOLFSSL_SUCCESS));
    X509_NAME_free(name);
#endif

    /* This CA permits .example.com and excludes .blocked.example.com. */
    ExpectNotNull(cmEx = wolfSSL_CertManagerNew());
    ExpectNotNull(caEx = wolfSSL_X509_load_certificate_file(
        "./certs/test/cert-ext-ncmulti.der", WOLFSSL_FILETYPE_ASN1));
    ExpectNotNull(der = wolfSSL_X509_get_der(caEx, &derSz));
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cmEx, der, derSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_nc_subject_emails_verify(cmEx, caEx, priv,
        "support@www.example.com", "admin@mail.example.com", NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_nc_subject_emails_verify(cmEx, caEx, priv,
        "ceo@mail.blocked.example.com", "support@www.example.com", NULL),
        WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
    ExpectIntEQ(test_nc_subject_emails_verify(cmEx, caEx, priv,
        "ceo@mail.blocked.example.com", "support@www.example.com",
        "support@www.example.com"), WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cmEx);
    wolfSSL_X509_free(caEx);
    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(ca);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_ext_d2i_RID_SAN(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    /* Regression test: a cert with a registeredID SAN must be exposable
     * through the OPENSSL_EXTRA SAN APIs even when WOLFSSL_RID_ALT_NAME
     * is undefined.
     *
     * The registeredID name-constraint fix adds registeredID entries to
     * altNames unconditionally so name constraints can be enforced. The
     * OPENSSL_EXTRA helpers DNS_to_GENERAL_NAME (used by
     * wolfSSL_X509_get_ext) and the ALT_NAMES_OID arm of
     * wolfSSL_X509_get_ext_d2i previously gated registeredID handling on
     * WOLFSSL_RID_ALT_NAME, which is NOT auto-enabled by
     * --enable-opensslextra. Without the fix, any cert with a
     * registeredID SAN would cause those getters to return NULL or
     * produce a malformed GENERAL_NAME (type==GEN_RID but
     * d.dNSName-as-IA5STRING in the union). */
    WOLFSSL_EVP_PKEY *priv = NULL;
    const char* server_cert = "./certs/test/server-goodcn.pem";
    static const byte rid_oid[] = { 0x2A, 0x03, 0x04, 0x05 };
    byte    *pt;
    byte    *der = NULL;
    int      derSz;
    WOLFSSL_X509 *leaf = NULL;
    WOLFSSL_X509 *parsed = NULL;
    WOLFSSL_STACK *altNames = NULL;
    WOLFSSL_X509_EXTENSION *ext = NULL;
    WOLFSSL_GENERAL_NAME *gn = NULL;
    int found = 0;
    int i;
    int loc;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    /* Build and sign a leaf with a registeredID SAN. */
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(leaf, (const char*)rid_oid,
                sizeof(rid_oid), ASN_RID_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leaf, priv, EVP_sha256()), 0);
    ExpectNotNull((der = (byte*)wolfSSL_X509_get_der(leaf, &derSz)));

    /* Re-parse the signed leaf so altNames are populated through
     * DecodeGeneralName (the path the fix touches). */
    ExpectNotNull(parsed = wolfSSL_X509_load_certificate_buffer(der, derSz,
                WOLFSSL_FILETYPE_ASN1));

    /* wolfSSL_X509_get_ext_d2i for SAN must return a non-NULL stack
     * containing a registeredID GENERAL_NAME with the union populated
     * via d.registeredID (not d.dNSName). */
    ExpectNotNull(altNames = (WOLFSSL_STACK*)wolfSSL_X509_get_ext_d2i(parsed,
                NID_subject_alt_name, NULL, NULL));
    if (altNames != NULL) {
        for (i = 0; i < wolfSSL_sk_num(altNames); i++) {
            gn = (WOLFSSL_GENERAL_NAME*)wolfSSL_sk_value(altNames, i);
            if (gn != NULL && gn->type == ASN_RID_TYPE) {
                /* The union must hold a real ASN1_OBJECT, not the
                 * default IA5 string the bypass path would produce.
                 * Verify the encoded OID bytes match what we put on
                 * the leaf so a future mis-encoding (wrong tag, off-by
                 * -one length, swapped fields) is caught. */
                ExpectNotNull(gn->d.registeredID);
                if (gn->d.registeredID != NULL) {
                    /* DER-wrapped: ASN_OBJECT_ID + length-byte + body */
                    word32 expectedSz = 1 + 1 + sizeof(rid_oid);
                    ExpectIntEQ(gn->d.registeredID->objSz, expectedSz);
                    ExpectNotNull(gn->d.registeredID->obj);
                    if (gn->d.registeredID->obj != NULL &&
                        gn->d.registeredID->objSz == expectedSz) {
                        ExpectIntEQ(gn->d.registeredID->obj[0], ASN_OBJECT_ID);
                        ExpectIntEQ(gn->d.registeredID->obj[1],
                                    (byte)sizeof(rid_oid));
                        ExpectIntEQ(XMEMCMP(gn->d.registeredID->obj + 2,
                                    rid_oid, sizeof(rid_oid)), 0);
                    }
                }
                found = 1;
                break;
            }
        }
    }
    ExpectIntEQ(found, 1);

    if (altNames != NULL) {
        wolfSSL_sk_pop_free(altNames,
                (void (*)(void*))wolfSSL_GENERAL_NAME_free);
    }

    /* Also exercise wolfSSL_X509_get_ext, which routes through
     * DNS_to_GENERAL_NAME. Pre-fix that helper would return WOLFSSL_FAILURE
     * for any RID entry in default builds, causing X509_get_ext to return
     * NULL even though the SAN extension is present. */
    loc = wolfSSL_X509_get_ext_by_NID(parsed, NID_subject_alt_name, -1);
    ExpectIntGE(loc, 0);
    if (loc >= 0) {
        ExpectNotNull(ext = wolfSSL_X509_get_ext(parsed, loc));
    }

    wolfSSL_X509_free(parsed);
    wolfSSL_X509_free(leaf);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_host_IP_only_SAN_CN_fallback(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    /* Companion regression test for the CheckForAltNames CN-fallback
     * preservation introduced alongside the iPAddress name-constraint
     * enforcement fix.
     *
     * Once iPAddress SAN entries are unconditionally added to altNames
     * (so name constraints can be enforced), a leaf that presents only
     * iPAddress SANs would suppress CN fallback in CheckForAltNames in
     * default builds, where the iPAddress matching path is compiled out.
     * That would silently break TLS hostname verification for callers
     * that previously relied on the CN fallback. The fix in
     * src/internal.c treats iPAddress entries as absent for the
     * *checkCN decision when WOLFSSL_IP_ALT_NAME is undefined.
     *
     * This test pins both directions:
     *   - default build (no WOLFSSL_IP_ALT_NAME): IP-only-SAN cert with a
     *     matching CN must succeed via CN fallback.
     *   - WOLFSSL_IP_ALT_NAME defined: the same cert must fail because
     *     the SAN presence suppresses CN fallback (RFC 6125 compliant).
     * Independently, a cert with a non-matching DNS SAN must always fail
     * regardless of build flags, since DNS SAN presence unambiguously
     * suppresses CN fallback. */
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* server_cert = "./certs/test/server-goodcn.pem";
    const char hostName[] = "cnhost.local";
    static const byte ip_san[] = { 10, 0, 0, 1 };
    byte    *pt;
    WOLFSSL_X509 *leafIp = NULL;
    WOLFSSL_X509 *leafDns = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    /* Leaf with CN matching hostName and only an iPAddress SAN. */
    ExpectNotNull(leafIp = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                (byte*)hostName, (int)XSTRLEN(hostName), -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(leafIp, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(leafIp, (const char*)ip_san,
                sizeof(ip_san), ASN_IP_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafIp, priv, EVP_sha256()), 0);

#ifndef WOLFSSL_IP_ALT_NAME
    /* Default build: iPAddress entries are present in altNames for
     * constraint enforcement but treated as absent for *checkCN, so the
     * lookup falls back to the Subject CN, which matches. */
    ExpectIntEQ(wolfSSL_X509_check_host(leafIp, hostName, XSTRLEN(hostName),
                0, NULL), WOLFSSL_SUCCESS);
#else
    /* IP_ALT_NAME build: SAN presence suppresses CN fallback per RFC 6125.
     * The hostName ("cnhost.local") cannot match the iPAddress entry, so
     * the check must fail. */
    ExpectIntEQ(wolfSSL_X509_check_host(leafIp, hostName, XSTRLEN(hostName),
                0, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
#endif

    /* Leaf with CN matching hostName but a non-matching DNS SAN. CN
     * fallback must be suppressed in every build (DNS SAN unambiguously
     * counts toward *checkCN), so the check must fail. This pins the
     * other side of the boundary so a future change that broadly skips
     * altNames in *checkCN does not silently regress. */
    ExpectNotNull(leafDns = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                (byte*)hostName, (int)XSTRLEN(hostName), -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(leafDns, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname(leafDns, "other.example",
                ASN_DNS_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafDns, priv, EVP_sha256()), 0);
    ExpectIntEQ(wolfSSL_X509_check_host(leafDns, hostName, XSTRLEN(hostName),
                0, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    wolfSSL_X509_free(leafIp);
    wolfSSL_X509_free(leafDns);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_host_URI_SAN_not_DNS_match(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    /* RFC 6125 Sec. 6.4 / RFC 9525 Sec. 6.3: DNS-ID reference identifiers
     * must be matched only against dNSName SANs, not uniformResourceIdentifier.
     * wolfSSL_X509_add_altname() is used to attach a bare-hostname URI SAN
     * (the misissue shape that can reach altNames when certificate parsing is
     * built without strict URI checks). URI SAN presence still suppresses CN
     * fallback per RFC 6125 Sec. 6.4.4. */
    WOLFSSL_EVP_PKEY *priv = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    const char* server_cert = "./certs/test/server-goodcn.pem";
    const char hostName[] = "cnhost.local";
    const char uriSan[] = "http://cnhost.local";
    byte    *pt;
    WOLFSSL_X509 *leafUri = NULL;
    WOLFSSL_X509 *leafUriDns = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    ExpectNotNull(leafUri = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                (byte*)hostName, (int)XSTRLEN(hostName), -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(leafUri, name), WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname(leafUri, uriSan, ASN_URI_TYPE),
            WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafUri, priv, EVP_sha256()), 0);
    ExpectIntEQ(wolfSSL_X509_check_host(leafUri, hostName, XSTRLEN(hostName),
                0, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectNotNull(leafUriDns = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = X509_NAME_new());
    ExpectIntEQ(X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
                (byte*)hostName, (int)XSTRLEN(hostName), -1, 0), SSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(leafUriDns, name),
            WOLFSSL_SUCCESS);
    X509_NAME_free(name);
    name = NULL;
    ExpectIntEQ(wolfSSL_X509_add_altname(leafUriDns, uriSan, ASN_URI_TYPE),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(leafUriDns, hostName, ASN_DNS_TYPE),
            WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafUriDns, priv, EVP_sha256()), 0);
    ExpectIntEQ(wolfSSL_X509_check_host(leafUriDns, hostName,
                XSTRLEN(hostName), 0, NULL), WOLFSSL_SUCCESS);

    wolfSSL_X509_free(leafUri);
    wolfSSL_X509_free(leafUriDns);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_check_host_otherName_SAN_not_DNS_match(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_SHA256)
    /* RFC 9525 Sec. 6.3: a DNS-ID reference identifier is matched only
     * against dNSName SANs. An otherName is a different presented
     * identifier, and a dNSName name constraint on the issuing CA does not
     * restrict it (RFC 5280 Sec. 4.2.1.10), so matching one as a hostname
     * would let a constrained CA vouch for any host. Builds that keep the
     * decoded User Principal Name in altNames (WOLFSSL_FPKI, WOLFSSL_SEP,
     * the original ASN.1 parser) must not compare it. The Subject CN never
     * matches here, so the result does not depend on whether the otherName
     * suppresses CN fallback. */
    WOLFSSL_EVP_PKEY *priv = NULL;
    const char* server_cert = "./certs/test/server-goodcn.pem";
    const char upnHost[] = "upnhost.local";
    const char wildHost[] = "www.upnwild.local";
    const char dnsHost[] = "dnshost.local";
    /* OtherName contents: type-id 1.3.6.1.4.1.311.20.2.3 (UPN), then
     * [0] EXPLICIT UTF8String "upnhost.local". */
    static const byte upnSan[] = {
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        0xA0, 0x0F, 0x0C, 0x0D,
        'u', 'p', 'n', 'h', 'o', 's', 't', '.', 'l', 'o', 'c', 'a', 'l'
    };
    /* The same with UTF8String "*.upnwild.local". */
    static const byte upnWildSan[] = {
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        0xA0, 0x11, 0x0C, 0x0F,
        '*', '.', 'u', 'p', 'n', 'w', 'i', 'l', 'd', '.', 'l', 'o', 'c', 'a',
        'l'
    };
    byte    *pt;
    WOLFSSL_X509 *leafUpn = NULL;
    WOLFSSL_X509 *leafUpnWild = NULL;
    WOLFSSL_X509 *leafUpnDns = NULL;

    pt = (byte*)server_key_der_2048;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL,
                (const unsigned char**)&pt, sizeof_server_key_der_2048));

    /* The UPN is the only SAN entry. */
    ExpectNotNull(leafUpn = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(leafUpn, (const char*)upnSan,
                sizeof(upnSan), ASN_OTHER_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafUpn, priv, EVP_sha256()), 0);
    ExpectIntEQ(wolfSSL_X509_check_host(leafUpn, upnHost, XSTRLEN(upnHost),
                0, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* A wildcard in the UPN matches nothing either. */
    ExpectNotNull(leafUpnWild = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(leafUpnWild,
                (const char*)upnWildSan, sizeof(upnWildSan), ASN_OTHER_TYPE),
            WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafUpnWild, priv, EVP_sha256()), 0);
    ExpectIntEQ(wolfSSL_X509_check_host(leafUpnWild, wildHost,
                XSTRLEN(wildHost), 0, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Next to a dNSName only the dNSName is matched. */
    ExpectNotNull(leafUpnDns = wolfSSL_X509_load_certificate_file(server_cert,
                WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_add_altname_ex(leafUpnDns, (const char*)upnSan,
                sizeof(upnSan), ASN_OTHER_TYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(leafUpnDns, dnsHost, ASN_DNS_TYPE),
            WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leafUpnDns, priv, EVP_sha256()), 0);
    ExpectIntEQ(wolfSSL_X509_check_host(leafUpnDns, dnsHost, XSTRLEN(dnsHost),
                0, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_host(leafUpnDns, upnHost, XSTRLEN(upnHost),
                0, NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    wolfSSL_X509_free(leafUpn);
    wolfSSL_X509_free(leafUpnWild);
    wolfSSL_X509_free(leafUpnDns);
    wolfSSL_EVP_PKEY_free(priv);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerCRL(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA)
    const char* ca_cert = "./certs/ca-cert.pem";
    const char* crl1     = "./certs/crl/crl.pem";
    const char* crl2     = "./certs/crl/crl2.pem";
#ifdef WC_RSA_PSS
    const char* crl_rsapss = "./certs/crl/crl_rsapss.pem";
    const char* ca_rsapss  = "./certs/rsapss/ca-rsapss.pem";
#endif
    /* ./certs/crl/crl.der */
    const unsigned char crl_buff[] = {
        0x30, 0x82, 0x02, 0x05, 0x30, 0x81, 0xEE, 0x02,
        0x01, 0x01, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
        0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05,
        0x00, 0x30, 0x81, 0x95, 0x31, 0x0B, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55,
        0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55,
        0x04, 0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E, 0x74,
        0x61, 0x6E, 0x61, 0x31, 0x10, 0x30, 0x0E, 0x06,
        0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42, 0x6F,
        0x7A, 0x65, 0x6D, 0x61, 0x6E, 0x31, 0x11, 0x30,
        0x0F, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x08,
        0x53, 0x61, 0x77, 0x74, 0x6F, 0x6F, 0x74, 0x68,
        0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04,
        0x0B, 0x0C, 0x0A, 0x43, 0x6F, 0x6E, 0x73, 0x75,
        0x6C, 0x74, 0x69, 0x6E, 0x67, 0x31, 0x18, 0x30,
        0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F,
        0x77, 0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C, 0x66,
        0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x31,
        0x20, 0x30, 0x1E, 0x06, 0x09, 0x2A, 0x86, 0x48,
        0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x11,
        0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6F,
        0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F,
        0x6D, 0x17, 0x0D, 0x32, 0x36, 0x30, 0x36, 0x31,
        0x31, 0x32, 0x31, 0x34, 0x34, 0x34, 0x30, 0x5A,
        0x17, 0x0D, 0x32, 0x39, 0x30, 0x33, 0x30, 0x37,
        0x32, 0x31, 0x34, 0x34, 0x34, 0x30, 0x5A, 0x30,
        0x14, 0x30, 0x12, 0x02, 0x01, 0x02, 0x17, 0x0D,
        0x32, 0x36, 0x30, 0x36, 0x31, 0x31, 0x32, 0x31,
        0x34, 0x34, 0x34, 0x30, 0x5A, 0xA0, 0x0E, 0x30,
        0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x14,
        0x04, 0x03, 0x02, 0x01, 0x02, 0x30, 0x0D, 0x06,
        0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01,
        0x00, 0x53, 0xDC, 0x68, 0x3D, 0x93, 0x47, 0x65,
        0x03, 0xCA, 0xA5, 0x07, 0xE8, 0x13, 0x26, 0x72,
        0x94, 0x02, 0x3E, 0x6F, 0xC2, 0x8D, 0x27, 0xFC,
        0xF6, 0x64, 0xC6, 0x06, 0x77, 0xBC, 0x1F, 0x26,
        0xE4, 0x6E, 0x87, 0x95, 0xF8, 0xFE, 0x18, 0xEE,
        0xD7, 0x24, 0xF9, 0xB8, 0xAD, 0x74, 0x85, 0x76,
        0xEC, 0x55, 0x92, 0x6C, 0x58, 0x4F, 0x59, 0x66,
        0x68, 0xF1, 0x17, 0x78, 0xDC, 0x39, 0x6C, 0x4C,
        0x2B, 0x38, 0x1E, 0xD4, 0x07, 0xAC, 0xB8, 0x2C,
        0xF5, 0xD4, 0x2B, 0xC1, 0x96, 0x09, 0x79, 0x8A,
        0xA2, 0xE2, 0xD1, 0xE5, 0x1E, 0x32, 0x92, 0x1F,
        0x12, 0x81, 0xA6, 0xAD, 0x4D, 0xCE, 0x9D, 0x9A,
        0x08, 0x6F, 0x56, 0xE4, 0xFE, 0x58, 0x8D, 0xDA,
        0xB2, 0x88, 0x54, 0x6A, 0x5A, 0x19, 0x07, 0x9C,
        0x1B, 0xDE, 0x4F, 0x7A, 0x62, 0xDD, 0x35, 0x75,
        0x25, 0x29, 0xA2, 0x9A, 0xBA, 0x19, 0xA9, 0x32,
        0xFE, 0x61, 0xAD, 0xBB, 0x70, 0x06, 0x0F, 0x37,
        0x62, 0x7C, 0x02, 0x61, 0x3E, 0x43, 0x22, 0xE9,
        0x62, 0x12, 0xF2, 0xF7, 0x0B, 0x18, 0x3A, 0xA2,
        0xFB, 0x0A, 0xE9, 0x2D, 0x0B, 0x68, 0xFC, 0xE1,
        0x41, 0x51, 0x64, 0x7C, 0xC8, 0x8C, 0x4C, 0xD6,
        0xFC, 0x90, 0x0B, 0x24, 0xE7, 0xE3, 0x52, 0xA5,
        0xE9, 0x09, 0xF8, 0x85, 0xE9, 0x73, 0xCA, 0xB2,
        0x00, 0x19, 0x05, 0xD6, 0x5F, 0x99, 0xAF, 0xBB,
        0x9A, 0x41, 0x0F, 0x48, 0xA7, 0xB4, 0x25, 0x78,
        0xD0, 0xB6, 0xCE, 0x3B, 0x3C, 0xC2, 0x2D, 0xFA,
        0x65, 0x2E, 0x65, 0x5E, 0x67, 0x01, 0x01, 0xAA,
        0xF7, 0x4D, 0xAD, 0x5A, 0x8F, 0xB4, 0x30, 0xD4,
        0x9C, 0x0C, 0xE9, 0xB6, 0xC5, 0xB6, 0x4A, 0xB6,
        0xEB, 0x3A, 0x01, 0xD1, 0x92, 0xB4, 0x94, 0xE8,
        0x62, 0xE3, 0xD3, 0x37, 0xFF, 0xAA, 0x38, 0x8D,
        0x9F, 0xE3, 0xDE, 0x9C, 0xB1, 0x70, 0xC5, 0x11,
        0x64
    };

    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm,
        WOLFSSL_CRL_CHECK | WOLFSSL_CRL_CHECKALL), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, 16), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL), 1);

    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(NULL, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(NULL, server_cert_der_2048, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(NULL, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(NULL, server_cert_der_2048, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    ExpectIntEQ(wolfSSL_CertManagerSetCRL_Cb(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_Cb(cm, NULL), 1);
#ifdef HAVE_CRL_IO
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_IOCb(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_IOCb(cm, NULL), 1);
#endif

#ifndef NO_FILESYSTEM
    ExpectIntEQ(wolfSSL_CertManagerLoadCRL(NULL, NULL, WOLFSSL_FILETYPE_ASN1,
        0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRL(cm, NULL, WOLFSSL_FILETYPE_ASN1,
        0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* -1 seen as !WOLFSSL_FILETYPE_PEM */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRL(cm, "./certs/crl", -1, 0), 1);

    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(NULL, NULL,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, NULL, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* -1 seen as !WOLFSSL_FILETYPE_PEM */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.pem", -1),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif

    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(NULL, NULL, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, NULL, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(NULL, crl_buff, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(NULL, NULL, 1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(NULL, crl_buff, 1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, NULL, 1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_buff, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_buff, 0,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_buff,
        sizeof(crl_buff) - 1, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerFreeCRL(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    DoExpectIntEQ(wolfSSL_CertManagerFreeCRL(cm), 1);

    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL));
    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCRL(cm, crl1, WOLFSSL_FILETYPE_PEM, 0));
    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCRL(cm, crl2, WOLFSSL_FILETYPE_PEM, 0));
    wolfSSL_CertManagerFreeCRL(cm);

    /* These files have the same issuer and CRL numbers 1 and 2. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl_reason.pem",
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl1, WOLFSSL_FILETYPE_PEM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl1, WOLFSSL_FILETYPE_PEM),
        WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl_reason.pem",
        WOLFSSL_FILETYPE_PEM), WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    wolfSSL_CertManagerFreeCRL(cm);

#if !defined(NO_WOLFSSL_DIR) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    {
        char dir[16] = { 0 };
        char crlPath[64] = { 0 };
        XFILE file = XBADFILE;

        ExpectNotNull(create_tmp_dir(dir, sizeof(dir) - 1));
        ExpectIntGT(XSNPRINTF(crlPath, sizeof(crlPath), "%s/issuer.crl", dir),
            0);
        ExpectTrue((file = XFOPEN(crlPath, "wb")) != XBADFILE);
        ExpectIntEQ((int)XFWRITE(crl_buff, 1, sizeof(crl_buff), file),
            (int)sizeof(crl_buff));
        if (file != XBADFILE)
            XFCLOSE(file);

        ExpectIntEQ(wolfSSL_CertManagerLoadCRL(cm, dir, WOLFSSL_FILETYPE_ASN1,
            0), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_buff,
            sizeof(crl_buff), WOLFSSL_FILETYPE_ASN1),
            WC_NO_ERR_TRACE(DUPE_ENTRY_E));

        if (crlPath[0] != '\0')
            (void)rem_file(crlPath);
        if (dir[0] != '\0')
            (void)rem_dir(dir);
        wolfSSL_CertManagerFreeCRL(cm);
    }
#endif

#ifndef WOLFSSL_CRL_ALLOW_MISSING_CDP
    /* CRL checking is still enabled with no CRL object. */
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_MISSING));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(CRL_MISSING));

    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCRL(cm, crl1, WOLFSSL_FILETYPE_PEM, 0));
    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL));
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_MISSING));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(CRL_MISSING));
#endif /* !WOLFSSL_CRL_ALLOW_MISSING_CDP */

    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_buff, sizeof(crl_buff),
        WOLFSSL_FILETYPE_ASN1), 1);

#if !defined(NO_FILESYSTEM) && defined(WC_RSA_PSS)
    /* loading should fail without the CA set */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl_rsapss,
        WOLFSSL_FILETYPE_PEM), WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));

    /* now successfully load the RSA-PSS crl once loading in it's CA */
    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCA(cm, ca_rsapss, NULL));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl_rsapss,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#endif

    wolfSSL_CertManagerFree(cm);
#endif

    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(HAVE_CRL) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
#ifdef WOLFSSL_PEM_TO_DER
    #define TEST_FREE_CRL_FILE "./certs/crl/crl.pem"
#else
    #define TEST_FREE_CRL_FILE "./certs/crl/crl.der"
#endif

static int test_free_crl_missing_calls;
static int test_free_crl_err_calls;
static int test_free_crl_err_non_null;

static void test_free_crl_missing_cb(const char* url)
{
    (void)url;
    test_free_crl_missing_calls++;
}

static int test_free_crl_err_cb(int ret, WOLFSSL_CRL* crl,
    WOLFSSL_CERT_MANAGER* cm, void* ctx)
{
    (void)cm;
    (void)ctx;
    test_free_crl_err_calls++;
    if (crl != NULL)
        test_free_crl_err_non_null++;
    return ret == WC_NO_ERR_TRACE(CRL_MISSING);
}
#endif

int test_wolfSSL_CertManagerFreeCRL_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(HAVE_CRL) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    struct test_ssl_memio_ctx test_ctx;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    /* After FreeCRL the missing-CRL callback runs and the handshake fails. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_cb.crlPemFile = TEST_FREE_CRL_FILE;

    ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
    wolfSSL_set_verify(test_ctx.c_ssl, WOLFSSL_VERIFY_PEER, NULL);
    ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(test_ctx.c_ctx));
    ExpectIntEQ(wolfSSL_CertManagerFreeCRL(cm), WOLFSSL_SUCCESS);
    test_free_crl_missing_calls = 0;
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_Cb(cm, test_free_crl_missing_cb),
        WOLFSSL_SUCCESS);
    ExpectIntNE(test_ssl_memio_do_handshake(&test_ctx, 10, NULL),
        TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(test_ctx.c_ssl, 0),
        WC_NO_ERR_TRACE(CRL_MISSING));
    ExpectIntGT(test_free_crl_missing_calls, 0);

    test_ssl_memio_cleanup(&test_ctx);

    /* After FreeCRL the CRL error callback can accept the missing CRL. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_cb.crlPemFile = TEST_FREE_CRL_FILE;
    cm = NULL;

    ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
    wolfSSL_set_verify(test_ctx.c_ssl, WOLFSSL_VERIFY_PEER, NULL);
    ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(test_ctx.c_ctx));
    ExpectIntEQ(wolfSSL_CertManagerFreeCRL(cm), WOLFSSL_SUCCESS);
    test_free_crl_err_calls = 0;
    test_free_crl_err_non_null = 0;
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, test_free_crl_err_cb,
        NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ssl_memio_do_handshake(&test_ctx, 10, NULL),
        TEST_SUCCESS);
    ExpectIntGT(test_free_crl_err_calls, 0);
#if !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_FILESYSTEM)
    test_free_crl_err_calls = 0;
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, svrCertFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntGT(test_free_crl_err_calls, 0);
#endif
    ExpectIntEQ(test_free_crl_err_non_null, 0);

    test_ssl_memio_cleanup(&test_ctx);
#endif

    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
/* 2021-01-01, before the test certs are valid, before the CRL expires. */
#define TEST_CM_CRL_BEFORE_NOTBEFORE 1609459200L

/* 2037-12-31, after the test certs and the CRL expire, and before a 32-bit
 * time_t runs out. */
#define TEST_CM_CRL_AFTER_NEXTUPDATE 2145830400L

static time_t test_cm_crl_out_of_date_now;

static time_t test_cm_crl_out_of_date_time_cb(time_t* t)
{
    if (t != NULL)
        *t = test_cm_crl_out_of_date_now;
    return test_cm_crl_out_of_date_now;
}

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
static int test_cm_crl_error_queued(int err)
{
    unsigned long e;
    int found = 0;

    while ((e = wolfSSL_ERR_get_error()) != 0) {
        if (e == (unsigned long)-err)
            found = 1;
    }
    return found;
}
#endif
#endif

int test_wolfSSL_CertManagerCheckCRL_out_of_date(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* ca_cert = "./certs/ca-cert.pem";
    const char* crl_revoked = "./certs/crl/crl.revoked";

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK), 1);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl_revoked,
        WOLFSSL_FILETYPE_PEM), 1);

    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_CERT_REVOKED));

    /* Backwards, so the cert is not yet valid but the CRL is still current. */
    test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_BEFORE_NOTBEFORE;
    ExpectIntEQ(wc_SetTimeCb(test_cm_crl_out_of_date_time_cb), 0);
    /* A revocation question must not be answered with a date error. */
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_CERT_REVOKED));

    /* Forwards, so the CRL has expired too and must not hide behind the
     * waivable date error. */
    test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_AFTER_NEXTUPDATE;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
    wolfSSL_ERR_clear_error();
#endif
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
    ExpectIntEQ(test_cm_crl_error_queued(WC_NO_ERR_TRACE(ASN_AFTER_DATE_E)),
        1);
#endif
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
    wc_SetTimeCb(NULL);

    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* With no CRL loaded the date error stays, as CRL_MISSING may be waived
     * as well. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK), 1);
    test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_BEFORE_NOTBEFORE;
    ExpectIntEQ(wc_SetTimeCb(test_cm_crl_out_of_date_time_cb), 0);
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
    wolfSSL_ERR_clear_error();
#endif
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E));
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
    ExpectIntEQ(test_cm_crl_error_queued(WC_NO_ERR_TRACE(CRL_MISSING)), 1);
#endif
    wc_SetTimeCb(NULL);

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    defined(HAVE_CRL_IO) && defined(WOLFSSL_NONBLOCK_OCSP) && \
    !defined(NO_RSA) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
static int test_cm_crl_would_block_err_calls;

static int test_cm_crl_would_block_io_cb(WOLFSSL_CRL* crl, const char* url,
    int urlSz)
{
    (void)crl;
    (void)url;
    (void)urlSz;
    return WOLFSSL_CBIO_ERR_WANT_READ;
}

static int test_cm_crl_would_block_err_cb(int ret, WOLFSSL_CRL* crl,
    WOLFSSL_CERT_MANAGER* cm, void* ctx)
{
    (void)crl;
    (void)cm;
    (void)ctx;
    test_cm_crl_would_block_err_calls++;
    return ret == WC_NO_ERR_TRACE(CRL_MISSING);
}
#endif

/* A synchronous check cannot retry a fetch that would block, so it treats the
 * CRL as missing, which the CRL error callback may waive. */
int test_wolfSSL_CertManagerCheckCRL_would_block(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    defined(HAVE_CRL_IO) && defined(WOLFSSL_NONBLOCK_OCSP) && \
    !defined(NO_RSA) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL), 1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK), 1);
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_IOCb(cm,
        test_cm_crl_would_block_io_cb), 1);
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_MISSING));

    test_cm_crl_would_block_err_calls = 0;
    ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm,
        test_cm_crl_would_block_err_cb, NULL), 1);
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), 1);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1), 1);
    ExpectIntEQ(test_cm_crl_would_block_err_calls, 2);

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
static int test_cm_crl_date_cb_waive;
static int test_cm_crl_date_cb_seen[2];
static int test_cm_crl_date_cb_calls;

static int test_cm_crl_date_verify_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    if (preverify)
        return preverify;
    if (test_cm_crl_date_cb_calls < 2)
        test_cm_crl_date_cb_seen[test_cm_crl_date_cb_calls] = store->error;
    test_cm_crl_date_cb_calls++;
    return test_cm_crl_date_cb_calls <= test_cm_crl_date_cb_waive;
}
#endif

int test_wolfSSL_CertManagerVerify_crl_date_callback(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
        1);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK), 1);
    wolfSSL_CertManagerSetVerify(cm, test_cm_crl_date_verify_cb);
    test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_BEFORE_NOTBEFORE;
    ExpectIntEQ(wc_SetTimeCb(test_cm_crl_out_of_date_time_cb), 0);

    /* Waiving the date error leaves the missing CRL for the callback. */
    test_cm_crl_date_cb_waive = 1;
    test_cm_crl_date_cb_calls = 0;
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(CRL_MISSING));
    ExpectIntEQ(test_cm_crl_date_cb_calls, 2);
#ifndef OPENSSL_COMPATIBLE_DEFAULTS
    ExpectIntEQ(test_cm_crl_date_cb_seen[0],
        WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E));
    ExpectIntEQ(test_cm_crl_date_cb_seen[1], WC_NO_ERR_TRACE(CRL_MISSING));
#endif

    test_cm_crl_date_cb_waive = 2;
    test_cm_crl_date_cb_calls = 0;
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_cm_crl_date_cb_calls, 2);

    /* Rejecting the date error returns the revocation, as without a
     * callback. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.revoked",
        WOLFSSL_FILETYPE_PEM), 1);
    test_cm_crl_date_cb_waive = 0;
    test_cm_crl_date_cb_calls = 0;
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
    ExpectIntEQ(test_cm_crl_date_cb_calls, 1);
    wolfSSL_CertManagerSetVerify(cm, NULL);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(CRL_CERT_REVOKED));

    wc_SetTimeCb(NULL);
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

#if !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    defined(WOLFSSL_PEM_TO_DER)
    {
        WOLFSSL_CTX* ctx = NULL;

        /* A certificate whose load error the callback waives is not
         * checked against a CRL, like any other certificate load. */
        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx,
            "./certs/ca-cert.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_EnableCRL(ctx, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_SetMinRsaKey_Sz(ctx, 4096), WOLFSSL_SUCCESS);
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
        if (ctx != NULL) {
            wolfSSL_CertManagerSetVerify(wolfSSL_CTX_GetCertManager(ctx),
                test_cm_crl_date_verify_cb);
        }
        test_cm_crl_date_cb_waive = 1;
        test_cm_crl_date_cb_calls = 0;
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx,
            "./certs/server-cert.pem", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_cm_crl_date_cb_calls, 1);
        wolfSSL_CTX_free(ctx);
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CRL_reason_extensions_cleanup(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* crlReasonFile = "./certs/crl/crl_reason.pem";

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca_cert_der_2048,
                    sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
                    WOLFSSL_SUCCESS);
        /* Exercises ParseCRL/GetRevoked path that allocates entry extensions;
         * cleanup runs via FreeDecodedCRL in BufferLoadCRL. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlReasonFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        wolfSSL_CertManagerFree(cm);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CRL_static_revoked_list(void)
{
    EXPECT_DECLS;
#if defined(CRL_STATIC_REVOKED_LIST) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && !defined(NO_CERTS)
    /* CRL signed by certs/ca-cert.pem that revokes serials 05, 02, 01 in that
     * (unsorted) wire order. The unsorted order exposes a binary search bug in
     * FindRevokedSerial when CRL_STATIC_REVOKED_LIST is enabled: the revoked
     * cert array is never sorted after parsing, so binary search misses entries
     * that are out of order.
     *
     * Generated with Python cryptography library:
     *   builder.add_revoked_certificate(serial=5)
     *   builder.add_revoked_certificate(serial=2)
     *   builder.add_revoked_certificate(serial=1)
     *   crl = builder.sign(ca_key, hashes.SHA256())
     */
    static const unsigned char crl_multi_revoked[] = {
        0x30, 0x82, 0x02, 0x1E, 0x30, 0x82, 0x01, 0x06,
        0x02, 0x01, 0x01, 0x30, 0x0D, 0x06, 0x09, 0x2A,
        0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
        0x05, 0x00, 0x30, 0x81, 0x95, 0x31, 0x0B, 0x30,
        0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03,
        0x55, 0x04, 0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E,
        0x74, 0x61, 0x6E, 0x61, 0x31, 0x10, 0x30, 0x0E,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42,
        0x6F, 0x7A, 0x65, 0x6D, 0x61, 0x6E, 0x31, 0x11,
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C,
        0x08, 0x53, 0x61, 0x77, 0x74, 0x6F, 0x6F, 0x74,
        0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55,
        0x04, 0x0B, 0x0C, 0x0A, 0x43, 0x6F, 0x6E, 0x73,
        0x75, 0x6C, 0x74, 0x69, 0x6E, 0x67, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C,
        0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C,
        0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D,
        0x31, 0x20, 0x30, 0x1E, 0x06, 0x09, 0x2A, 0x86,
        0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16,
        0x11, 0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77,
        0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63,
        0x6F, 0x6D, 0x17, 0x0D, 0x32, 0x36, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x5A, 0x17, 0x0D, 0x33, 0x36, 0x30, 0x31, 0x30,
        0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A,
        0x30, 0x3C, 0x30, 0x12, 0x02, 0x01, 0x05, 0x17,
        0x0D, 0x32, 0x33, 0x30, 0x31, 0x30, 0x31, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x12,
        0x02, 0x01, 0x02, 0x17, 0x0D, 0x32, 0x33, 0x30,
        0x32, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x5A, 0x30, 0x12, 0x02, 0x01, 0x01, 0x17,
        0x0D, 0x32, 0x33, 0x30, 0x33, 0x30, 0x31, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x0D,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01,
        0x01, 0x00, 0x11, 0xC6, 0x97, 0x9D, 0x6B, 0xD0,
        0x51, 0xBC, 0xA4, 0xD3, 0xED, 0xA7, 0x0E, 0x81,
        0xDE, 0xAA, 0x5C, 0x21, 0x90, 0xA0, 0x5C, 0xBA,
        0x8D, 0xA7, 0xA1, 0x66, 0xC8, 0x44, 0xA3, 0x00,
        0x6D, 0x27, 0x81, 0xC6, 0xA9, 0x1E, 0x38, 0xBD,
        0x20, 0x18, 0xA5, 0x61, 0x6B, 0xDC, 0xE5, 0x24,
        0xE5, 0x0D, 0xAB, 0x1D, 0x56, 0x92, 0x4D, 0x80,
        0x96, 0x3C, 0xAA, 0x30, 0xA4, 0x40, 0xB8, 0xA1,
        0xD5, 0xBE, 0x9D, 0x0E, 0x74, 0x4A, 0xD8, 0x30,
        0x46, 0xA7, 0xB3, 0xC6, 0x7A, 0xD7, 0x90, 0x26,
        0xDA, 0x31, 0xB6, 0x9B, 0xBE, 0x06, 0x4B, 0xFF,
        0xBE, 0x08, 0xDB, 0xFF, 0x7F, 0xE8, 0x45, 0xAA,
        0xA9, 0xCF, 0x6C, 0x71, 0x48, 0x8F, 0xB1, 0x99,
        0x14, 0x9B, 0x78, 0xCB, 0xAB, 0x07, 0xF8, 0xBC,
        0x6C, 0xBE, 0xC8, 0x8B, 0x5D, 0x86, 0x8D, 0xE5,
        0x42, 0x41, 0x74, 0xCA, 0xE4, 0x84, 0x5D, 0x7C,
        0x7E, 0xCB, 0xBD, 0x31, 0xFE, 0xA6, 0x54, 0xC9,
        0x5B, 0x03, 0xF3, 0x2D, 0x14, 0xF3, 0xB8, 0xAB,
        0x7E, 0xA7, 0x8F, 0x35, 0x04, 0x97, 0xA4, 0xB4,
        0x7F, 0xC5, 0x06, 0xF1, 0x57, 0xB9, 0x59, 0x25,
        0x59, 0xCD, 0xBB, 0xD5, 0xA0, 0xDC, 0x9A, 0xCC,
        0xDE, 0x24, 0x20, 0x2E, 0x00, 0x09, 0x0A, 0x54,
        0x7A, 0xAB, 0xD8, 0x49, 0xD3, 0x4E, 0x5A, 0x88,
        0x58, 0xFE, 0xFD, 0x9E, 0x30, 0x54, 0x53, 0x69,
        0x36, 0xFE, 0x55, 0xBD, 0xFB, 0x88, 0xAB, 0xFE,
        0x96, 0x22, 0x1F, 0xEC, 0x0F, 0x82, 0x04, 0x22,
        0xB3, 0xE7, 0x02, 0xDB, 0xFE, 0xC5, 0x92, 0xC4,
        0x40, 0xE0, 0xD2, 0x38, 0xFD, 0xE8, 0x3B, 0x8F,
        0x45, 0xE6, 0x5C, 0x56, 0x9D, 0x1A, 0x67, 0xB0,
        0x1F, 0x13, 0xC1, 0x7E, 0x4F, 0x51, 0xC9, 0x7E,
        0x0C, 0x75, 0xAF, 0x67, 0x53, 0xA8, 0xB4, 0x08,
        0x51, 0x04, 0xBE, 0x88, 0x15, 0x9E, 0xF5, 0x99,
        0x46, 0xE5
    };
    WOLFSSL_CERT_MANAGER* cm = NULL;

    /* Set up CertManager with the CA and CRL checking enabled */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
        WOLFSSL_SUCCESS);

    /* Load the CRL that revokes serials {05, 02, 01} in unsorted wire order */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_multi_revoked,
        sizeof(crl_multi_revoked), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* server-cert.pem has serial 01, which is in the CRL but at the last
     * position in the unsorted array. Binary search on unsorted data misses
     * it, so this assertion fails before the bug fix. */
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_CERT_REVOKED));

    wolfSSL_CertManagerFree(cm);

#if defined(OPENSSL_EXTRA) && !defined(NO_BIO) && defined(XSNPRINTF) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
    {
        /* The compatibility layer reaches the revoked entries through next,
         * so every entry of the static array has to be chained, not just the
         * first. Walking only one entry still passes every other test here,
         * because they go through FindRevokedSerial rather than the list. */
        WOLFSSL_X509_CRL* crl = NULL;
        WOLFSSL_BIO* bio = NULL;
        char* out = NULL;

        ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, crl_multi_revoked,
            (int)sizeof(crl_multi_revoked)));
        ExpectIntEQ(wolfSSL_sk_X509_REVOKED_num(
            wolfSSL_X509_CRL_get_REVOKED(crl)), 3);

        ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntEQ(wolfSSL_X509_CRL_print(bio, crl), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_BIO_write(bio, "", 1), 1);
        ExpectIntGT(wolfSSL_BIO_get_mem_data(bio, &out), 0);
        ExpectNotNull(out ? XSTRSTR(out, "Serial Number: 1 (0x1)") : NULL);
        ExpectNotNull(out ? XSTRSTR(out, "Serial Number: 2 (0x2)") : NULL);
        ExpectNotNull(out ? XSTRSTR(out, "Serial Number: 5 (0x5)") : NULL);

        wolfSSL_BIO_free(bio);
        wolfSSL_X509_CRL_free(crl);
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CRL_static_revoked_list_dup(void)
{
    EXPECT_DECLS;
#if defined(CRL_STATIC_REVOKED_LIST) && defined(HAVE_CRL) && \
    defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM)
    /* certs/crl/crl_reason.pem revokes serial 01 and carries a
     * crlEntryExtensions (CRL Reason Code) for that entry.
     * Under OPENSSL_EXTRA GetRevoked() heap-allocates
     * RevokedCert.extensions to hold the raw DER of those extensions. */
    const char* crlReasonFile = "./certs/crl/crl_reason.pem";
    XFILE fp = XBADFILE;
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509_CRL* dupl = NULL;

    ExpectTrue((fp = XFOPEN(crlReasonFile, "rb")) != XBADFILE);
    ExpectNotNull(crl = wolfSSL_PEM_read_X509_CRL(fp, NULL, NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);

    ExpectNotNull(crl != NULL ? crl->crlList : NULL);
    ExpectIntGT((crl != NULL && crl->crlList != NULL) ?
        crl->crlList->totalCerts : 0, 0);
    ExpectNotNull((crl != NULL && crl->crlList != NULL) ?
        crl->crlList->certs[0].extensions : NULL);

    ExpectNotNull(dupl = wolfSSL_X509_CRL_dup(crl));

    /* Every duplicated revoked cert must own its own copy of the extensions.
     * A shallow copy shares the pointer, a dropped copy leaves it NULL. */
    if (crl != NULL && dupl != NULL && crl->crlList != NULL &&
            dupl->crlList != NULL) {
        int i;
        for (i = 0; i < crl->crlList->totalCerts; i++) {
            const RevokedCert* o = &crl->crlList->certs[i];
            const RevokedCert* d = &dupl->crlList->certs[i];

            if (o->extensions != NULL) {
                ExpectNotNull(d->extensions);
                ExpectPtrNE(d->extensions, o->extensions);
                ExpectIntEQ(d->extensionsSz, o->extensionsSz);
                ExpectBufEQ(d->extensions, o->extensions, o->extensionsSz);
            }
        }
    }

    wolfSSL_X509_CRL_free(dupl);
    wolfSSL_X509_CRL_free(crl);
#endif
    return EXPECT_RESULT();
}

#if defined(CRL_STATIC_REVOKED_LIST) && defined(HAVE_CRL) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_BIO)
/* Length of the revoked cert chain, or -1 if it leaves the used part of the
 * CRL's own array or visits it out of order. */
static int crl_static_chain_len(const WOLFSSL_X509_CRL* crl)
{
    const CRL_Entry* entry;
    const RevokedCert* rc;
    int n = 0;

    if (crl == NULL || crl->crlList == NULL) {
        return -1;
    }
    entry = crl->crlList;

    for (rc = (entry->totalCerts > 0) ? entry->certs : NULL; rc != NULL;
            rc = rc->next) {
        if (n >= entry->totalCerts || rc != &entry->certs[n]) {
            return -1;
        }
        n++;
    }

    return n;
}
#endif

int test_wolfSSL_CRL_static_revoked_list_add(void)
{
    EXPECT_DECLS;
#if defined(CRL_STATIC_REVOKED_LIST) && defined(HAVE_CRL) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_BIO)
    XFILE fp = XBADFILE;
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509_CRL* decoded = NULL;
    WOLFSSL_X509_CRL* empty = NULL;
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_BIO* bio = NULL;
    WOLFSSL_X509_CRL* copy = NULL;
    WOLF_STACK_OF(WOLFSSL_X509_REVOKED)* sk = NULL;
    WOLFSSL_X509_REVOKED rev;
    WOLFSSL_ASN1_INTEGER sn;
    unsigned char* der = NULL;
    byte serial[1];
    int derSz = 0;
    int base = 0;
    int i;

    XMEMSET(&rev, 0, sizeof(rev));
    XMEMSET(&sn, 0, sizeof(sn));
    sn.data = serial;
    sn.dataMax = sizeof(serial);
    sn.length = sizeof(serial);
    rev.serialNumber = &sn;

    ExpectTrue((fp = XFOPEN("./certs/ca-key.pem", "rb")) != XBADFILE);
    if (fp != XBADFILE) {
        ExpectNotNull(pkey = wolfSSL_PEM_read_PrivateKey(fp, NULL, NULL, NULL));
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    /* Start from a parsed CRL since only those carry the issuer hash that
     * the revocation lookup below matches on. */
    ExpectTrue((fp = XFOPEN("./certs/crl/crl.pem", "rb")) != XBADFILE);
    if (fp != XBADFILE) {
        ExpectNotNull(crl = wolfSSL_PEM_read_X509_CRL(fp, NULL, NULL, NULL));
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectNotNull(crl != NULL ? crl->crlList : NULL);
    if (crl != NULL && crl->crlList != NULL) {
        base = crl->crlList->totalCerts;
    }
    ExpectIntLE(base + 2, CRL_MAX_REVOKED_CERTS);
    ExpectIntEQ(crl_static_chain_len(crl), base);

    /* Add out of order. server-cert.pem has serial 01, which binary search
     * misses when it is left after 05 in an unsorted array. */
    serial[0] = 0x05;
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &rev), WOLFSSL_SUCCESS);
    serial[0] = 0x01;
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &rev), WOLFSSL_SUCCESS);
    ExpectIntEQ(crl_static_chain_len(crl), base + 2);

    /* A copy has to be chained through its own array. */
    ExpectNotNull(copy = wolfSSL_X509_CRL_dup(crl));
    ExpectIntEQ(crl_static_chain_len(copy), base + 2);
    wolfSSL_X509_CRL_free(copy);

    /* Every entry of the array is visible through the accessors. */
    ExpectNotNull(sk = wolfSSL_X509_CRL_get_REVOKED(crl));
    ExpectIntEQ(wolfSSL_sk_num(sk), base + 2);

    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntEQ(wolfSSL_X509_CRL_print(bio, crl), WOLFSSL_SUCCESS);
    wolfSSL_BIO_free(bio);

    /* Signing must encode every entry of the array, not just the first. */
    ExpectIntEQ(wolfSSL_X509_CRL_sign(crl, pkey, wolfSSL_EVP_sha256()),
        WOLFSSL_SUCCESS);
    ExpectIntGT(derSz = wolfSSL_i2d_X509_CRL(crl, &der), 0);
    ExpectNotNull(decoded = wolfSSL_d2i_X509_CRL(NULL, der, derSz));
    ExpectIntEQ((decoded != NULL && decoded->crlList != NULL) ?
        decoded->crlList->totalCerts : 0, base + 2);
    wolfSSL_X509_CRL_free(decoded);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    der = NULL;

    /* The store copies the entry as is, so this exercises the array built by
     * wolfSSL_X509_CRL_add_revoked rather than a re-parsed and sorted one. */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(store != NULL ? store->cm : NULL,
        "./certs/ca-cert.pem", NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_STORE_add_crl(store, crl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(store != NULL ? store->cm : NULL,
        server_cert_der_2048, sizeof_server_cert_der_2048),
        WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
    wolfSSL_X509_STORE_free(store);

    /* Fill the array, then one more must fail. Run under ASan or valgrind
     * to catch the entry being leaked on that path. */
    for (i = base + 2; i < CRL_MAX_REVOKED_CERTS; i++) {
        serial[0] = (byte)(0x10 + (i % 0xF0));
        ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &rev), WOLFSSL_SUCCESS);
    }
    serial[0] = 0x0F;
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &rev),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ((crl != NULL && crl->crlList != NULL) ?
        crl->crlList->totalCerts : 0, CRL_MAX_REVOKED_CERTS);

    /* An empty array must not be encoded as one zeroed entry. */
    ExpectNotNull(empty = wolfSSL_X509_CRL_new());
    /* Nor walked as one zeroed entry by the accessor. The stack is cached in
     * the CRL and released with it. */
    ExpectNotNull(sk = wolfSSL_X509_CRL_get_REVOKED(empty));
    ExpectIntEQ(wolfSSL_sk_num(sk), 0);
    ExpectIntEQ(wolfSSL_X509_CRL_set_issuer_name(empty,
        wolfSSL_X509_CRL_get_issuer_name(crl)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_CRL_sign(empty, pkey, wolfSSL_EVP_sha256()),
        WOLFSSL_SUCCESS);
    ExpectIntGT(derSz = wolfSSL_i2d_X509_CRL(empty, &der), 0);
    decoded = NULL;
    ExpectNotNull(decoded = wolfSSL_d2i_X509_CRL(NULL, der, derSz));
    ExpectIntEQ((decoded != NULL && decoded->crlList != NULL) ?
        decoded->crlList->totalCerts : -1, 0);
    wolfSSL_X509_CRL_free(decoded);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);

    wolfSSL_X509_CRL_free(empty);
    wolfSSL_X509_CRL_free(crl);
    wolfSSL_EVP_PKEY_free(pkey);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CRL_duplicate_extensions(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASN_TEMPLATE) && !defined(NO_CERTS) && \
    defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_ASN_STRICT) && \
    (defined(WC_ASN_RUNTIME_DATE_CHECK_CONTROL) || defined(NO_ASN_TIME_CHECK))
    const unsigned char crl_duplicate_akd[] =
        "-----BEGIN X509 CRL-----\n"
        "MIICCDCB8QIBATANBgkqhkiG9w0BAQsFADB5MQswCQYDVQQGEwJVUzETMBEGA1UE\n"
        "CAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNjbzETMBEGA1UECgwK\n"
        "TXkgQ29tcGFueTETMBEGA1UEAwwKTXkgUm9vdCBDQTETMBEGA1UECwwKTXkgUm9v\n"
        "dCBDQRcNMjQwOTAxMDAwMDAwWhcNMjUxMjAxMDAwMDAwWqBEMEIwHwYDVR0jBBgw\n"
        "FoAU72ng99Ud5pns3G3Q9+K5XGRxgzUwHwYDVR0jBBgwFoAU72ng99Ud5pns3G3Q\n"
        "9+K5XGRxgzUwDQYJKoZIhvcNAQELBQADggEBAIFVw4jrS4taSXR/9gPzqGrqFeHr\n"
        "IXCnFtHJTLxqa8vUOAqSwqysvNpepVKioMVoGrLjFMjANjWQqTEiMROAnLfJ/+L8\n"
        "FHZkV/mZwOKAXMhIC9MrJzifxBICwmvD028qnwQm09EP8z4ICZptD6wPdRTDzduc\n"
        "KBuAX+zn8pNrJgyrheRKpPgno9KsbCzK4D/RIt1sTK2M3vVOtY+vpsN70QYUXvQ4\n"
        "r2RZac3omlT43x5lddPxIlcouQpwWcVvr/K+Va770MRrjn88PBrJmvsEw/QYVBXp\n"
        "Gxv2b78HFDacba80sMIm8ltRdqUCa5qIc6OATsz7izCQXEbkTEeESrcK1MA=\n"
        "-----END X509 CRL-----\n";

    WOLFSSL_CERT_MANAGER* cm = NULL;
    int ret;

    (void)wc_AsnSetSkipDateCheck(1);

    cm = wolfSSL_CertManagerNew();
    ExpectNotNull(cm);

    /* Test loading CRL with duplicate extensions */
    WOLFSSL_MSG("Testing CRL with duplicate Authority Key Identifier "
                "extensions");
    ret = wolfSSL_CertManagerLoadCRLBuffer(cm, crl_duplicate_akd,
                                           sizeof(crl_duplicate_akd),
                                           WOLFSSL_FILETYPE_PEM);
    ExpectIntEQ(ret, ASN_PARSE_E);

    wolfSSL_CertManagerFree(cm);

    (void)wc_AsnSetSkipDateCheck(0);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CRL_critical_idp(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA)

    /* CA cert (CN=claim-root), self-signed, 799 bytes DER */
    static const unsigned char ca_cert_idp[] = {
        0x30, 0x82, 0x03, 0x1b, 0x30, 0x82, 0x02, 0x03, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x14, 0x1e, 0x25, 0xc1, 0x5d, 0x6f, 0x02, 0x21,
        0xa0, 0xf0, 0x14, 0x15, 0x9c, 0x3b, 0x4d, 0x1d, 0x73, 0x16, 0x00,
        0xe4, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x15, 0x31, 0x13, 0x30,
        0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61,
        0x69, 0x6d, 0x2d, 0x72, 0x6f, 0x6f, 0x74, 0x30, 0x1e, 0x17, 0x0d,
        0x32, 0x36, 0x30, 0x34, 0x31, 0x36, 0x31, 0x31, 0x33, 0x38, 0x35,
        0x35, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30, 0x34, 0x31, 0x33, 0x31,
        0x31, 0x33, 0x38, 0x35, 0x35, 0x5a, 0x30, 0x15, 0x31, 0x13, 0x30,
        0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61,
        0x69, 0x6d, 0x2d, 0x72, 0x6f, 0x6f, 0x74, 0x30, 0x82, 0x01, 0x22,
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82,
        0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xba, 0x49, 0x8c, 0xb5,
        0x17, 0xc1, 0x01, 0x24, 0x6f, 0x56, 0x1a, 0xa9, 0x3b, 0x03, 0xe2,
        0x9f, 0x24, 0xb1, 0x25, 0x98, 0xfb, 0x38, 0x82, 0x78, 0x54, 0xa7,
        0x1f, 0x69, 0x87, 0xe4, 0x96, 0x1b, 0x81, 0x18, 0x10, 0xb0, 0xc0,
        0x5b, 0x4b, 0xbf, 0xb8, 0x1d, 0xf4, 0xee, 0x75, 0x0f, 0xb5, 0x45,
        0x72, 0x70, 0xce, 0x65, 0x84, 0x44, 0x3e, 0x30, 0x78, 0xc4, 0xf3,
        0xec, 0xba, 0x96, 0x78, 0xa4, 0x65, 0xfc, 0x62, 0x8d, 0xf5, 0x29,
        0xf9, 0x7c, 0x3d, 0x78, 0x6c, 0x1d, 0x4a, 0x4c, 0xc9, 0x15, 0x2d,
        0x22, 0x10, 0xea, 0x93, 0x26, 0xb8, 0xa6, 0x17, 0xd3, 0x0e, 0xbc,
        0x0c, 0xab, 0x83, 0x63, 0xf6, 0x1c, 0xcc, 0x83, 0x73, 0x29, 0x7e,
        0x7f, 0x83, 0x7f, 0xbd, 0x63, 0xaa, 0x8d, 0xfa, 0x78, 0x85, 0xd2,
        0x3e, 0x60, 0x95, 0x5a, 0x8d, 0xfa, 0x8f, 0xcd, 0x94, 0x3f, 0x13,
        0x28, 0xd9, 0xd0, 0x87, 0x28, 0x17, 0x78, 0xe2, 0x61, 0x8d, 0x79,
        0x97, 0x01, 0xa9, 0x7c, 0x84, 0xc0, 0x1c, 0xbe, 0x5f, 0x5d, 0xca,
        0x28, 0x6b, 0x5e, 0xdd, 0x83, 0xa5, 0x55, 0x34, 0x11, 0xba, 0xfa,
        0x8b, 0x92, 0xa3, 0xde, 0xb6, 0xf3, 0xba, 0xab, 0x7f, 0x1a, 0x67,
        0xfd, 0x6f, 0x20, 0x85, 0x4c, 0x77, 0xa7, 0x8e, 0xbe, 0xb8, 0xf8,
        0x8f, 0x70, 0xe3, 0x5a, 0xd3, 0x77, 0xc9, 0x9e, 0x10, 0x60, 0xb4,
        0xdb, 0x0c, 0xc5, 0x05, 0xe1, 0x1f, 0xbd, 0xe6, 0x79, 0xee, 0x82,
        0x3f, 0x51, 0x76, 0xe2, 0x7f, 0x5c, 0x11, 0x6d, 0xd3, 0x21, 0x69,
        0xec, 0x05, 0x11, 0x8b, 0xc8, 0x39, 0xb3, 0x2c, 0xa6, 0x83, 0xb4,
        0x6f, 0xac, 0x19, 0xd6, 0x6a, 0x65, 0x0d, 0x08, 0x94, 0x58, 0xde,
        0x3d, 0xc9, 0x0c, 0x54, 0x03, 0x73, 0x0c, 0x8d, 0x24, 0x09, 0xf3,
        0xb1, 0x5d, 0xd2, 0xe3, 0xeb, 0x56, 0xd6, 0x28, 0x66, 0x5b, 0x02,
        0x03, 0x01, 0x00, 0x01, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x0f, 0x06,
        0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03,
        0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
        0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06,
        0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x52, 0x97, 0x58,
        0x47, 0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e,
        0xea, 0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x1f, 0x06, 0x03, 0x55,
        0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x52, 0x97, 0x58,
        0x47, 0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e,
        0xea, 0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x01, 0x00, 0x7d, 0x30, 0xd4, 0x6a, 0x01, 0x89, 0x3b,
        0x62, 0xed, 0x16, 0x46, 0x59, 0x0f, 0xf2, 0x3b, 0xb5, 0xde, 0x89,
        0x08, 0x17, 0x68, 0xcb, 0x46, 0xdc, 0x39, 0xa6, 0xcb, 0x56, 0xb0,
        0x91, 0xeb, 0x03, 0xb2, 0x15, 0xc4, 0x3b, 0x4d, 0x63, 0x55, 0x22,
        0x0a, 0x26, 0xe6, 0x64, 0x46, 0xe8, 0x0f, 0xa8, 0xf3, 0xde, 0xe1,
        0x43, 0x54, 0xe6, 0xd7, 0x8a, 0xf4, 0x4f, 0xab, 0x56, 0x93, 0x12,
        0x71, 0x4b, 0x25, 0x71, 0x0a, 0x31, 0x18, 0x79, 0xee, 0x45, 0xa4,
        0xf5, 0x72, 0x67, 0xfa, 0x41, 0xd9, 0x87, 0x97, 0x09, 0xef, 0x55,
        0xad, 0x6f, 0x47, 0x1d, 0x5a, 0xb2, 0xe9, 0xf7, 0x22, 0x05, 0x2d,
        0x5a, 0x81, 0xa8, 0xe8, 0x53, 0xb0, 0x94, 0xf6, 0x63, 0xff, 0x3f,
        0x51, 0x7a, 0x08, 0xac, 0x27, 0x9a, 0x57, 0x11, 0x22, 0xa4, 0x00,
        0x84, 0x70, 0x86, 0x76, 0x39, 0x0f, 0x4f, 0x57, 0xcf, 0x8e, 0x94,
        0xd2, 0x8e, 0x43, 0xc0, 0xd5, 0x34, 0x7d, 0xf5, 0xa1, 0x45, 0x1e,
        0xb7, 0xc8, 0x7e, 0x7c, 0xfe, 0x5d, 0x4d, 0x53, 0x43, 0x25, 0x15,
        0x9e, 0x08, 0x01, 0x56, 0xa4, 0xff, 0x79, 0x59, 0x25, 0xc9, 0x23,
        0x98, 0xaf, 0x05, 0xaf, 0xc1, 0x0b, 0x29, 0xf1, 0xe2, 0xc4, 0x36,
        0x31, 0x91, 0xfa, 0xf2, 0xbb, 0x12, 0xe8, 0x67, 0xf9, 0xc7, 0xa1,
        0x5e, 0x8c, 0xed, 0x92, 0x12, 0xa3, 0x2b, 0xe1, 0xc2, 0xe1, 0xa0,
        0xb0, 0x0e, 0x12, 0xa7, 0xd0, 0xa2, 0xae, 0xd6, 0xfa, 0x30, 0x21,
        0x0f, 0x73, 0xfe, 0x24, 0x21, 0x5f, 0x03, 0x86, 0x69, 0xcd, 0xec,
        0x76, 0x18, 0xe1, 0xfd, 0xb6, 0x64, 0x90, 0xa6, 0x06, 0x2e, 0x19,
        0x40, 0x93, 0x50, 0x37, 0xe4, 0x90, 0xe3, 0x1f, 0x07, 0xae, 0xfb,
        0x89, 0xc3, 0xf6, 0xc4, 0x90, 0xab, 0x40, 0x67, 0x4c, 0x43, 0x2c,
        0xa2, 0xb0, 0x3e, 0x61, 0x16, 0x69, 0x8f
    };

    /* CRL with critical IDP onlyuser=TRUE, revokes serial 0x1000, 480 bytes */
    static const unsigned char crl_user_idp[] = {
        0x30, 0x82, 0x01, 0xdc, 0x30, 0x81, 0xc5, 0x02, 0x01, 0x01, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x0b, 0x05, 0x00, 0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61, 0x69, 0x6d, 0x2d,
        0x72, 0x6f, 0x6f, 0x74, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x34, 0x31,
        0x36, 0x31, 0x31, 0x33, 0x38, 0x35, 0x35, 0x5a, 0x17, 0x0d, 0x33,
        0x36, 0x30, 0x34, 0x31, 0x33, 0x31, 0x31, 0x33, 0x38, 0x35, 0x35,
        0x5a, 0x30, 0x15, 0x30, 0x13, 0x02, 0x02, 0x10, 0x00, 0x17, 0x0d,
        0x32, 0x36, 0x30, 0x34, 0x31, 0x36, 0x31, 0x31, 0x33, 0x38, 0x35,
        0x35, 0x5a, 0xa0, 0x65, 0x30, 0x63, 0x30, 0x1f, 0x06, 0x03, 0x55,
        0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x52, 0x97, 0x58,
        0x47, 0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e,
        0xea, 0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x33, 0x06, 0x03, 0x55,
        0x1d, 0x1c, 0x01, 0x01, 0xff, 0x04, 0x29, 0x30, 0x27, 0xa0, 0x22,
        0xa0, 0x20, 0x86, 0x1e, 0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f,
        0x63, 0x6c, 0x61, 0x69, 0x6d, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x2f,
        0x63, 0x72, 0x6c, 0x2d, 0x75, 0x73, 0x65, 0x72, 0x2e, 0x70, 0x65,
        0x6d, 0x81, 0x01, 0xff, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x14,
        0x04, 0x04, 0x02, 0x02, 0x20, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x01, 0x00, 0x9b, 0x1a, 0x70, 0xba, 0xf8, 0x38, 0xff,
        0xc6, 0x36, 0x59, 0x6e, 0xab, 0x87, 0x74, 0x04, 0xe3, 0x17, 0xb3,
        0xdd, 0x62, 0x03, 0x25, 0x9e, 0xff, 0x53, 0xf7, 0xde, 0x48, 0xb0,
        0x56, 0x0c, 0x19, 0xea, 0x86, 0x30, 0x21, 0x01, 0x63, 0xd6, 0xd2,
        0xef, 0xd1, 0x0e, 0x1d, 0xde, 0xc1, 0x18, 0x33, 0xd2, 0x1b, 0x79,
        0x2e, 0xa1, 0xd5, 0x51, 0xcc, 0x31, 0x35, 0x28, 0xa6, 0x6f, 0xc0,
        0xcf, 0x78, 0xbf, 0x5d, 0xdd, 0x66, 0x81, 0x71, 0xa3, 0x52, 0xb5,
        0x48, 0x81, 0x1a, 0x34, 0xf1, 0x03, 0x37, 0x3a, 0x97, 0x02, 0xd6,
        0x56, 0x4a, 0x24, 0xeb, 0x93, 0x47, 0xb6, 0xc3, 0x69, 0xc6, 0x2b,
        0xd8, 0xfc, 0xf9, 0x9f, 0x85, 0xab, 0xe2, 0x81, 0x66, 0x8f, 0xcf,
        0x7a, 0x81, 0xd7, 0x46, 0xb4, 0x8d, 0x44, 0x05, 0x40, 0xd2, 0x3b,
        0x1c, 0xb8, 0x4a, 0x88, 0xb8, 0x65, 0x69, 0x5e, 0x7f, 0x6c, 0x43,
        0x1c, 0x4f, 0xbf, 0x48, 0x55, 0x6b, 0xb0, 0xb3, 0x70, 0x49, 0x1a,
        0xfa, 0xd1, 0x55, 0xe7, 0xb9, 0x5d, 0x4f, 0x2d, 0x7e, 0xc1, 0xa5,
        0x5f, 0x5e, 0x38, 0xef, 0x74, 0xe8, 0x72, 0x89, 0x9c, 0x86, 0x24,
        0x65, 0x2d, 0x38, 0x88, 0x53, 0x81, 0x48, 0x8a, 0x7d, 0xc3, 0x0d,
        0x87, 0xaf, 0xd3, 0xf7, 0x39, 0xeb, 0xac, 0x36, 0xc2, 0xc9, 0x1f,
        0x78, 0xa9, 0x53, 0x1c, 0x4a, 0xa6, 0xba, 0x63, 0xd1, 0xc2, 0x62,
        0x81, 0x00, 0x39, 0xb1, 0x1c, 0x1c, 0xad, 0x96, 0x83, 0xf7, 0x99,
        0x34, 0xc6, 0x9c, 0x93, 0xbb, 0x6a, 0x7c, 0xf5, 0x18, 0xed, 0xbd,
        0x29, 0xe4, 0x29, 0x50, 0x3c, 0xcb, 0x94, 0x72, 0x8f, 0xad, 0x15,
        0x91, 0x38, 0x4a, 0xb4, 0xde, 0x98, 0x3e, 0xd6, 0xb2, 0xd1, 0x2a,
        0x8c, 0xa2, 0xc9, 0x0f, 0x2f, 0x7c, 0x4a, 0xd6, 0x56, 0x02, 0x9f,
        0x6c, 0xda, 0xa9, 0x4c, 0x04, 0x64, 0x7c
    };

    /* CRL with critical IDP onlyCA=TRUE, empty revocation list, 459 bytes */
    static const unsigned char crl_caonly_idp[] = {
        0x30, 0x82, 0x01, 0xc7, 0x30, 0x81, 0xb0, 0x02, 0x01, 0x01, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x0b, 0x05, 0x00, 0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61, 0x69, 0x6d, 0x2d,
        0x72, 0x6f, 0x6f, 0x74, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x34, 0x31,
        0x36, 0x31, 0x31, 0x33, 0x38, 0x35, 0x35, 0x5a, 0x17, 0x0d, 0x33,
        0x36, 0x30, 0x34, 0x31, 0x33, 0x31, 0x31, 0x33, 0x38, 0x35, 0x35,
        0x5a, 0xa0, 0x67, 0x30, 0x65, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d,
        0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x52, 0x97, 0x58, 0x47,
        0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e, 0xea,
        0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x35, 0x06, 0x03, 0x55, 0x1d,
        0x1c, 0x01, 0x01, 0xff, 0x04, 0x2b, 0x30, 0x29, 0xa0, 0x24, 0xa0,
        0x22, 0x86, 0x20, 0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x63,
        0x6c, 0x61, 0x69, 0x6d, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x2f, 0x63,
        0x72, 0x6c, 0x2d, 0x63, 0x61, 0x6f, 0x6e, 0x6c, 0x79, 0x2e, 0x70,
        0x65, 0x6d, 0x82, 0x01, 0xff, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d,
        0x14, 0x04, 0x04, 0x02, 0x02, 0x20, 0x01, 0x30, 0x0d, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        0x03, 0x82, 0x01, 0x01, 0x00, 0x9d, 0x6e, 0x0d, 0x93, 0x89, 0xab,
        0x6e, 0x74, 0x52, 0x2c, 0xe6, 0x89, 0xcb, 0x72, 0x49, 0x90, 0x0d,
        0x91, 0x80, 0xb5, 0xca, 0x7b, 0x95, 0x0d, 0xa8, 0x05, 0x31, 0x04,
        0x50, 0xb8, 0xf3, 0xce, 0x9c, 0xbb, 0x05, 0x38, 0x0a, 0x64, 0x1a,
        0x61, 0x68, 0xa7, 0xa8, 0xa0, 0x69, 0x2a, 0x79, 0x01, 0x42, 0x67,
        0xf5, 0x72, 0xdf, 0x37, 0x5b, 0x42, 0x6d, 0x3c, 0x59, 0x95, 0x09,
        0x34, 0xb3, 0xb6, 0x8b, 0x2b, 0xd8, 0xab, 0xb6, 0x8b, 0xff, 0x8e,
        0xae, 0xd0, 0xc6, 0x9a, 0xbe, 0x7e, 0x29, 0xbc, 0x4d, 0xfb, 0xe1,
        0xac, 0xd8, 0x23, 0x1a, 0xec, 0x0d, 0xa1, 0xa0, 0xf6, 0x52, 0x8e,
        0x64, 0xc4, 0x11, 0x0f, 0x7c, 0x5b, 0x9f, 0x65, 0x4f, 0x5a, 0xd6,
        0x64, 0xe0, 0x64, 0xf6, 0xac, 0x9d, 0xdc, 0x21, 0x3f, 0xa8, 0x5c,
        0xd2, 0xf5, 0x87, 0xec, 0x49, 0x19, 0xff, 0x01, 0x9e, 0x8d, 0x83,
        0x08, 0xd2, 0xdc, 0x83, 0xf6, 0x03, 0xc4, 0x6f, 0xf6, 0xa2, 0x13,
        0x41, 0xfe, 0x66, 0xcd, 0xeb, 0xe8, 0x0f, 0x28, 0x7d, 0xd2, 0xcd,
        0xfa, 0x7a, 0xd7, 0xae, 0x08, 0xa1, 0x31, 0x17, 0x60, 0x59, 0x39,
        0x98, 0x85, 0xe1, 0xa4, 0xd2, 0x35, 0x70, 0xb7, 0xff, 0xf3, 0x2f,
        0xee, 0x45, 0x9c, 0xbe, 0xcc, 0x18, 0x49, 0x94, 0xe9, 0xf6, 0xd0,
        0x45, 0x54, 0x6f, 0xe4, 0xe8, 0x3a, 0x0d, 0x5b, 0x05, 0xe8, 0x02,
        0x51, 0x5b, 0x63, 0xb5, 0xf2, 0x47, 0x86, 0x9b, 0xf3, 0x07, 0xc2,
        0x49, 0x26, 0xa0, 0x77, 0x94, 0xe7, 0x4f, 0xbc, 0x5f, 0x9f, 0xf9,
        0x06, 0x0e, 0xcb, 0x45, 0x9c, 0x02, 0x11, 0xfc, 0xcb, 0x12, 0x7f,
        0xba, 0x7d, 0x93, 0x5b, 0x57, 0x6a, 0x15, 0x5e, 0xd2, 0xc1, 0x97,
        0xb2, 0xbb, 0x00, 0x2c, 0xdd, 0x41, 0x97, 0x2a, 0xe4, 0x53, 0x40,
        0xf8, 0xb5, 0x56, 0xf2, 0x9a, 0x04, 0xe6, 0x89
    };

    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca_cert_idp,
        sizeof(ca_cert_idp), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
        WOLFSSL_SUCCESS);

    /* User-scope CRL has a critical IDP extension, must be rejected */
    ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_user_idp,
        sizeof(crl_user_idp), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* CA-only CRL also has a critical IDP extension, must be rejected */
    ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_caonly_idp,
        sizeof(crl_caonly_idp), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_CRL) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(OPENSSL_EXTRA) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    #ifndef NO_SKID
        #define TEST_CRL_CROSS_CA_AKID
    #endif
    #if defined(WOLFSSL_PEM_TO_DER) && !defined(NO_FILESYSTEM) && \
        !defined(NO_WOLFSSL_DIR)
        #define TEST_CRL_UNVERIFIED_NO_EVICT
    #endif
#endif

#if defined(TEST_CRL_CROSS_CA_AKID) || defined(TEST_CRL_UNVERIFIED_NO_EVICT)
/* Trusted CA "crl-test-ca-a", self-signed, keyCertSign + cRLSign. */
static const unsigned char crl_test_ca_a[] = {
        0x30, 0x82, 0x03, 0x21, 0x30, 0x82, 0x02, 0x09, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x14, 0x7e, 0xad, 0x8c, 0x50, 0xec, 0xd2, 0x0e,
        0xe3, 0xcf, 0x15, 0x6f, 0x48, 0x89, 0x19, 0xba, 0xe5, 0x46, 0x13,
        0xec, 0xc6, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30,
        0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d, 0x63, 0x72, 0x6c,
        0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x2d, 0x61, 0x30,
        0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x18,
        0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d,
        0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61,
        0x2d, 0x61, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01,
        0x01, 0x00, 0xc0, 0x6b, 0x66, 0x66, 0x08, 0x4a, 0x0a, 0xec, 0x0c,
        0x04, 0xcb, 0x7b, 0x7b, 0x81, 0xef, 0xdb, 0x0c, 0xab, 0x23, 0x24,
        0xa6, 0xdb, 0x72, 0xb2, 0xad, 0xa9, 0x59, 0x0e, 0x40, 0x87, 0x6e,
        0x9a, 0x0f, 0xa3, 0xf6, 0x3d, 0x56, 0x7a, 0x30, 0x3a, 0x01, 0xe3,
        0x95, 0x3f, 0x36, 0x83, 0x0d, 0xb7, 0x35, 0xde, 0xcf, 0xcb, 0x34,
        0x5b, 0x3d, 0x69, 0xbc, 0xde, 0x56, 0x0c, 0x2e, 0x76, 0x18, 0xc0,
        0xee, 0xfb, 0x74, 0x2d, 0x4b, 0xd7, 0x7d, 0x6b, 0xd7, 0x14, 0x02,
        0xda, 0xe6, 0x73, 0x65, 0x6f, 0xfb, 0x4a, 0x3a, 0xa1, 0x76, 0xb5,
        0x22, 0xcf, 0x44, 0x4c, 0x51, 0x70, 0x9e, 0x3c, 0x43, 0xcb, 0xaf,
        0xb5, 0x7a, 0x0f, 0xa2, 0x29, 0x5f, 0xaf, 0x56, 0x9c, 0x5b, 0xa3,
        0x80, 0x27, 0x7d, 0x31, 0x68, 0x13, 0x5b, 0x80, 0x4a, 0x67, 0x87,
        0xd6, 0xa3, 0x3f, 0x3d, 0x58, 0x58, 0x1c, 0x90, 0xa2, 0xa3, 0x8b,
        0x80, 0xf9, 0xdc, 0x63, 0x98, 0x69, 0x1f, 0x5b, 0xb3, 0xb5, 0x05,
        0x69, 0xe0, 0x0e, 0x7d, 0xbc, 0xb4, 0x40, 0x57, 0xb2, 0x4f, 0x5f,
        0x1d, 0x2d, 0x46, 0xc1, 0x95, 0xd7, 0x5d, 0x21, 0xd9, 0x35, 0xa7,
        0xed, 0xa7, 0x07, 0x54, 0x7d, 0xf7, 0x8f, 0x56, 0x0d, 0x59, 0x09,
        0xc1, 0x25, 0x43, 0xa8, 0x49, 0x49, 0xa8, 0x54, 0x71, 0xe6, 0xb0,
        0x46, 0x9e, 0x20, 0x77, 0x37, 0x8d, 0x2d, 0x5d, 0x0a, 0x9d, 0x39,
        0x82, 0x47, 0x68, 0x17, 0x7a, 0x87, 0xd9, 0x57, 0xb4, 0xa1, 0x2b,
        0xbd, 0xb7, 0x3b, 0xa8, 0x32, 0x73, 0xa1, 0x6b, 0xc4, 0xbe, 0x6e,
        0xee, 0xc3, 0xc0, 0xde, 0x2c, 0x09, 0xd0, 0x40, 0xff, 0x0b, 0x87,
        0xd8, 0x9e, 0x9d, 0x72, 0xc9, 0x3a, 0x91, 0x1d, 0x3c, 0xcc, 0x31,
        0x8b, 0x50, 0x5c, 0x10, 0xbf, 0xa1, 0x97, 0xc0, 0x65, 0x9c, 0xae,
        0xd0, 0xd9, 0x20, 0x2b, 0xc3, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3,
        0x63, 0x30, 0x61, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
        0x18, 0x30, 0x16, 0x80, 0x14, 0x16, 0x20, 0x5d, 0x43, 0x64, 0x9c,
        0xed, 0xc6, 0x95, 0x92, 0xa4, 0xc6, 0x28, 0xdc, 0x1a, 0x06, 0x7f,
        0x01, 0x84, 0x0e, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03,
        0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
        0x16, 0x04, 0x14, 0x16, 0x20, 0x5d, 0x43, 0x64, 0x9c, 0xed, 0xc6,
        0x95, 0x92, 0xa4, 0xc6, 0x28, 0xdc, 0x1a, 0x06, 0x7f, 0x01, 0x84,
        0x0e, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0xb9,
        0xed, 0xac, 0x74, 0x75, 0x54, 0xf8, 0x51, 0xca, 0xdb, 0x48, 0xfd,
        0x68, 0xff, 0x97, 0x6e, 0x49, 0x6e, 0x4c, 0xd0, 0x7a, 0xaa, 0x7a,
        0xb2, 0x6c, 0x5a, 0x5c, 0xf9, 0x2b, 0x41, 0xfc, 0xcf, 0x30, 0xe5,
        0xc5, 0x81, 0x6e, 0x27, 0xd7, 0x37, 0x59, 0xc1, 0x89, 0x10, 0x12,
        0x4f, 0x48, 0x8f, 0x2b, 0xf6, 0xf6, 0x39, 0x00, 0x7e, 0x9e, 0x8e,
        0x10, 0xcf, 0xff, 0x79, 0x63, 0x4d, 0x94, 0x81, 0x25, 0xff, 0x88,
        0x42, 0x30, 0x3b, 0xfd, 0x9d, 0x98, 0x7e, 0x06, 0x75, 0xb3, 0x28,
        0x36, 0xc2, 0xda, 0x4e, 0xbc, 0xb6, 0x63, 0xf4, 0x69, 0x12, 0x80,
        0x75, 0xc3, 0x36, 0xfe, 0xcd, 0xa1, 0x4b, 0xfb, 0x37, 0xa5, 0xf8,
        0xdb, 0x4f, 0x53, 0xdd, 0xeb, 0x31, 0x08, 0xaf, 0xc5, 0x3b, 0x4f,
        0x11, 0x9e, 0x0c, 0xd4, 0xe9, 0xd6, 0xb9, 0x9b, 0xac, 0x29, 0x0e,
        0xa9, 0x9e, 0xd4, 0x2d, 0xfe, 0x5b, 0x68, 0x7a, 0x23, 0x5e, 0x83,
        0x72, 0x7f, 0xdc, 0x5e, 0xc5, 0x08, 0x2d, 0x61, 0x07, 0xf5, 0xa8,
        0x08, 0x1d, 0x92, 0x15, 0x6f, 0x15, 0xb7, 0xce, 0xf2, 0x57, 0x68,
        0xcd, 0x04, 0x35, 0x30, 0x69, 0x85, 0x48, 0x84, 0x48, 0x44, 0x6e,
        0xb8, 0x3e, 0x3c, 0xd3, 0xa5, 0x05, 0x0d, 0x45, 0x1a, 0xd7, 0xac,
        0xcc, 0xb1, 0x02, 0x21, 0xe3, 0x00, 0x1f, 0x7f, 0xc8, 0x1f, 0x60,
        0xee, 0x95, 0xb3, 0xd8, 0x7e, 0x3c, 0x82, 0x98, 0xa5, 0xae, 0x86,
        0x49, 0x55, 0x09, 0xbd, 0xa1, 0xc3, 0x98, 0xd1, 0xb2, 0x8b, 0xc1,
        0xb3, 0xba, 0xcb, 0x41, 0x4d, 0xb1, 0xe7, 0x94, 0x0e, 0xbc, 0x22,
        0xe3, 0x36, 0x21, 0x6b, 0xe3, 0x08, 0xdc, 0x82, 0x62, 0x4d, 0x4c,
        0xd5, 0xbc, 0xfe, 0x95, 0x37, 0xd2, 0x97, 0x5d, 0xe6, 0xc4, 0x6f,
        0xc6, 0xd3, 0x39, 0x8d, 0xec, 0xb1, 0xf1, 0x7d, 0x96, 0xed, 0x7c,
        0x8d, 0xea
};

/* Leaf issued by CA A, serial 0x2a. */
static const unsigned char crl_test_leaf_a[] = {
        0x30, 0x82, 0x03, 0x0b, 0x30, 0x82, 0x01, 0xf3, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x01, 0x2a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x18,
        0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d,
        0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61,
        0x2d, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30,
        0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34,
        0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x5a, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x0d, 0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x6c, 0x65, 0x61, 0x66, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a,
        0x02, 0x82, 0x01, 0x01, 0x00, 0xd5, 0xb1, 0x3f, 0x7e, 0xe3, 0xc9,
        0x6a, 0xe5, 0xed, 0xc2, 0x24, 0xdd, 0x3f, 0x31, 0x19, 0xd4, 0xc7,
        0xea, 0xad, 0x58, 0x5f, 0xd6, 0x51, 0xec, 0x27, 0x28, 0x8a, 0xee,
        0x54, 0x03, 0x2c, 0x58, 0x36, 0x2e, 0xc7, 0x06, 0x17, 0x66, 0xf2,
        0x80, 0x3a, 0x6c, 0x9e, 0x1b, 0xf8, 0x40, 0x9d, 0x21, 0x61, 0xf4,
        0x44, 0x16, 0x29, 0xc5, 0x5d, 0x0e, 0xf8, 0x67, 0x41, 0x12, 0x29,
        0x8c, 0x9f, 0x7f, 0x85, 0x24, 0x51, 0x90, 0x7e, 0x9a, 0xc7, 0x4c,
        0x45, 0x6c, 0x8c, 0x0c, 0xbe, 0x3f, 0xdb, 0x3d, 0xd6, 0x4d, 0x24,
        0x74, 0xd4, 0x90, 0xb5, 0xfe, 0xcf, 0x24, 0xdf, 0xfa, 0xf5, 0x2e,
        0x1e, 0xbe, 0x48, 0xe3, 0xe6, 0xc2, 0x22, 0x59, 0xe9, 0x18, 0x72,
        0xd1, 0xe5, 0x0a, 0xce, 0xcb, 0xa7, 0x3c, 0xde, 0x1a, 0xc7, 0xdd,
        0x95, 0xcf, 0x97, 0xf6, 0xe0, 0x37, 0xbc, 0x24, 0xf0, 0xdf, 0x1b,
        0x3f, 0x21, 0x49, 0xc6, 0x7c, 0x1a, 0x68, 0x58, 0x82, 0x5c, 0xe2,
        0xc6, 0x2d, 0x9e, 0x3c, 0x44, 0x19, 0x24, 0x90, 0x96, 0xa5, 0x01,
        0x7e, 0xc3, 0xac, 0x70, 0x8b, 0x8f, 0x71, 0xe2, 0x73, 0x1c, 0x46,
        0xa6, 0x50, 0x93, 0x4a, 0xa2, 0x6d, 0x41, 0xab, 0x83, 0xb0, 0x91,
        0x7a, 0x38, 0x78, 0x8d, 0x51, 0x8c, 0xd0, 0x3e, 0xb6, 0xa6, 0xaf,
        0x02, 0x10, 0xfb, 0x1f, 0x6e, 0x50, 0x60, 0x75, 0xef, 0x84, 0xc8,
        0x6d, 0x69, 0xa2, 0x38, 0x61, 0xc8, 0xb6, 0x2f, 0xc6, 0x55, 0x1b,
        0x19, 0x86, 0xd3, 0x44, 0xbb, 0x55, 0x76, 0xfb, 0xac, 0x5f, 0x34,
        0x2b, 0x2d, 0x84, 0x22, 0x6c, 0x6d, 0x5f, 0x57, 0xcc, 0x4f, 0x67,
        0x12, 0x09, 0x44, 0xaf, 0xe4, 0x26, 0x5d, 0xb1, 0x14, 0xdb, 0xbc,
        0xa9, 0xbb, 0x4b, 0xcf, 0x65, 0xe4, 0xc0, 0x1f, 0x1d, 0xc4, 0xfe,
        0xe8, 0xe0, 0xa3, 0x4a, 0x3e, 0xd0, 0xe2, 0xe7, 0x02, 0x03, 0x01,
        0x00, 0x01, 0xa3, 0x60, 0x30, 0x5e, 0x30, 0x0c, 0x06, 0x03, 0x55,
        0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03,
        0x02, 0x07, 0x80, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
        0x16, 0x04, 0x14, 0x85, 0x8d, 0x21, 0x83, 0xd0, 0xf2, 0x31, 0x12,
        0x35, 0x96, 0x85, 0xcf, 0x0e, 0xa3, 0xf8, 0x25, 0xfa, 0x52, 0x35,
        0xa1, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30,
        0x16, 0x80, 0x14, 0x16, 0x20, 0x5d, 0x43, 0x64, 0x9c, 0xed, 0xc6,
        0x95, 0x92, 0xa4, 0xc6, 0x28, 0xdc, 0x1a, 0x06, 0x7f, 0x01, 0x84,
        0x0e, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x29,
        0xbf, 0x18, 0xcd, 0xc7, 0xef, 0x17, 0x13, 0xf0, 0x87, 0x9c, 0x50,
        0xbc, 0x60, 0x54, 0x2e, 0xdb, 0x42, 0xd3, 0xc5, 0x2c, 0x3a, 0xb1,
        0x4f, 0xd9, 0xc0, 0x23, 0x69, 0xab, 0x06, 0xda, 0x2b, 0x0c, 0x55,
        0xc7, 0x78, 0x0c, 0xae, 0x34, 0xb9, 0x82, 0x17, 0x0c, 0x13, 0x8a,
        0x87, 0xde, 0x82, 0x7e, 0x3a, 0x6a, 0x60, 0x38, 0xd7, 0xc4, 0x2c,
        0x96, 0x2c, 0x64, 0xfe, 0x72, 0x9c, 0x91, 0x85, 0x1d, 0x7f, 0xd5,
        0xb5, 0xa8, 0x53, 0xc1, 0x75, 0x99, 0x2d, 0xae, 0x7c, 0xa7, 0xb6,
        0x1a, 0x7e, 0x74, 0x46, 0xff, 0x77, 0xcc, 0xec, 0x12, 0x3d, 0x9a,
        0x6f, 0x7d, 0x6e, 0x6d, 0x9b, 0x0f, 0x27, 0x96, 0x25, 0x31, 0x9d,
        0xc4, 0x92, 0x03, 0x13, 0x04, 0xd7, 0x4f, 0xb1, 0x24, 0x31, 0x13,
        0x42, 0x58, 0x95, 0xef, 0x01, 0x65, 0x7c, 0x57, 0x90, 0x71, 0xf6,
        0xc8, 0x7b, 0x74, 0xdd, 0x4d, 0x42, 0x0d, 0x99, 0x5c, 0x09, 0x55,
        0x2a, 0xbf, 0x24, 0xbe, 0x9b, 0x74, 0xd8, 0x7c, 0x37, 0xc1, 0xd0,
        0x0f, 0xc0, 0x2a, 0x4d, 0x93, 0x5b, 0x3d, 0x1e, 0x9d, 0xd9, 0x2f,
        0x2d, 0x6a, 0xeb, 0x43, 0x2c, 0x75, 0xc7, 0xbd, 0xd0, 0xf7, 0xe4,
        0x0d, 0xc1, 0xe0, 0xea, 0x93, 0x81, 0x54, 0xf2, 0xe1, 0xd6, 0x70,
        0x0c, 0x16, 0xf1, 0x75, 0x92, 0xdf, 0xd5, 0x63, 0x0f, 0x0f, 0x04,
        0x07, 0x14, 0xbb, 0x3e, 0xbb, 0x21, 0xa5, 0xbb, 0xb1, 0xe5, 0x8d,
        0xe2, 0xcc, 0x66, 0xd1, 0x52, 0xb0, 0xbc, 0x77, 0x04, 0x21, 0x9e,
        0x19, 0xda, 0xb9, 0x94, 0x27, 0x35, 0x88, 0xb5, 0x0d, 0x52, 0x46,
        0x0b, 0x17, 0xf1, 0x06, 0x3c, 0xb3, 0xd3, 0xd9, 0x28, 0x97, 0x04,
        0x14, 0xba, 0x12, 0x28, 0xd4, 0x66, 0x36, 0x76, 0x9e, 0x77, 0x90,
        0x19, 0xc0, 0x8b, 0x57, 0x83, 0x00, 0xf5, 0xb7, 0xb6, 0xc5, 0x2d,
        0x83, 0x59
};
#endif

/* A CRL names its issuer, and the AKID only says which of that issuer's keys
 * signed it. Any other trusted CA that happens to match the AKID must not be
 * accepted as the signer, or one CA could revoke another CA's certificates. */
int test_wolfSSL_CRL_cross_ca_akid(void)
{
    EXPECT_DECLS;
#ifdef TEST_CRL_CROSS_CA_AKID
    /* A second, unrelated trusted CA "crl-test-ca-b". Stands in
     * for any other CA in the store whose key an attacker holds.
     */
    static const unsigned char caCertB[] = {
        0x30, 0x82, 0x03, 0x21, 0x30, 0x82, 0x02, 0x09, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x14, 0x48, 0x74, 0xf5, 0x40, 0x37, 0x08, 0xa7,
        0xda, 0xf2, 0xb5, 0xc1, 0x8e, 0x0b, 0xac, 0x8c, 0xec, 0x5b, 0x75,
        0x95, 0xd5, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30,
        0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d, 0x63, 0x72, 0x6c,
        0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x2d, 0x62, 0x30,
        0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x18,
        0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d,
        0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61,
        0x2d, 0x62, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01,
        0x01, 0x00, 0xca, 0xb2, 0xb9, 0xea, 0x1a, 0xc3, 0x46, 0x20, 0x89,
        0x69, 0xdf, 0x77, 0x65, 0xe6, 0x8d, 0x25, 0x14, 0x35, 0x82, 0x48,
        0x5a, 0xce, 0xdc, 0xbc, 0x61, 0x6f, 0xa2, 0x78, 0xce, 0x0c, 0xee,
        0x2f, 0x56, 0x05, 0x7a, 0x04, 0xfd, 0x99, 0x91, 0xe9, 0x84, 0x50,
        0x42, 0x8f, 0x9b, 0x4f, 0x91, 0x77, 0xd4, 0x54, 0xbb, 0x70, 0xca,
        0x5a, 0x46, 0x9d, 0x03, 0x55, 0xcd, 0xcb, 0x0e, 0x3e, 0xee, 0x37,
        0x66, 0x98, 0xad, 0x54, 0x39, 0x5d, 0xf6, 0x9d, 0x7a, 0x2d, 0xed,
        0x1c, 0x5f, 0xc5, 0x76, 0x2c, 0x87, 0xd9, 0xf5, 0xcf, 0x50, 0xea,
        0xc7, 0xec, 0xad, 0x45, 0xf3, 0x99, 0x3d, 0xa6, 0xab, 0xd9, 0xe2,
        0xbf, 0x5a, 0x00, 0x1f, 0xf4, 0x70, 0x94, 0x8a, 0x2b, 0x4a, 0xff,
        0xb5, 0x5c, 0x6b, 0xe0, 0xbc, 0x4c, 0x34, 0x00, 0xfe, 0xbb, 0xba,
        0x15, 0x12, 0xa5, 0x21, 0x6d, 0xc1, 0xe9, 0x8d, 0x48, 0x78, 0xd6,
        0x7f, 0xac, 0x1e, 0xf5, 0x61, 0x88, 0x49, 0xe1, 0xee, 0xe4, 0x39,
        0xa9, 0x07, 0xd5, 0x11, 0x93, 0xbd, 0xba, 0x25, 0x3b, 0xe7, 0x8c,
        0x9a, 0x23, 0x02, 0x32, 0x29, 0x00, 0xf4, 0xe3, 0x55, 0xea, 0x96,
        0x8c, 0x56, 0x61, 0x1d, 0x39, 0x98, 0x36, 0xa9, 0xbd, 0x8b, 0x62,
        0x6e, 0x35, 0x60, 0x8f, 0x97, 0xc0, 0x57, 0x08, 0x88, 0x6e, 0x7f,
        0x86, 0x2f, 0xe9, 0xf7, 0xb8, 0xfc, 0x87, 0xed, 0x1c, 0x09, 0x17,
        0x28, 0xd4, 0xdb, 0x21, 0x1e, 0xe6, 0x8e, 0xd9, 0xf8, 0x2c, 0x80,
        0x45, 0x7d, 0x5f, 0x7d, 0x58, 0xa6, 0x8f, 0x40, 0x44, 0x3d, 0x79,
        0x0a, 0x38, 0x3d, 0x12, 0xcd, 0x51, 0xa1, 0xd0, 0x38, 0x62, 0x1f,
        0xb8, 0x75, 0x55, 0xd1, 0x87, 0x10, 0x50, 0x82, 0x56, 0xb4, 0x51,
        0x3c, 0xe7, 0xc5, 0x03, 0xd0, 0x4b, 0x21, 0xfa, 0x60, 0x7c, 0x55,
        0x42, 0xc4, 0x09, 0x98, 0x35, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3,
        0x63, 0x30, 0x61, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
        0x18, 0x30, 0x16, 0x80, 0x14, 0x3c, 0x46, 0x2a, 0x19, 0xfe, 0x92,
        0x81, 0x75, 0x77, 0x3b, 0xee, 0xb9, 0xa4, 0xbb, 0xcf, 0x98, 0x54,
        0x40, 0xc9, 0x88, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03,
        0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
        0x16, 0x04, 0x14, 0x3c, 0x46, 0x2a, 0x19, 0xfe, 0x92, 0x81, 0x75,
        0x77, 0x3b, 0xee, 0xb9, 0xa4, 0xbb, 0xcf, 0x98, 0x54, 0x40, 0xc9,
        0x88, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x16,
        0x85, 0x0f, 0x8d, 0xe0, 0x3a, 0x77, 0x9a, 0x1f, 0xa0, 0xe6, 0xcd,
        0x2a, 0x2c, 0x9f, 0x11, 0x42, 0xde, 0xee, 0x15, 0x6e, 0x04, 0x6a,
        0x97, 0x8c, 0xb9, 0x99, 0xd7, 0xc6, 0x03, 0x95, 0xa3, 0x43, 0xc1,
        0x4c, 0xe5, 0x1f, 0x29, 0x79, 0xa1, 0xe3, 0xb6, 0x75, 0x78, 0x9b,
        0xd0, 0xd2, 0xe0, 0xaa, 0x21, 0x8e, 0xb2, 0x23, 0xc2, 0xe5, 0x96,
        0xe1, 0xf2, 0x1d, 0x12, 0xbe, 0xa7, 0xda, 0x88, 0x8c, 0x69, 0x1a,
        0xcb, 0xa6, 0x3d, 0x06, 0x8d, 0x35, 0x69, 0xc5, 0xca, 0x1d, 0xb0,
        0x5d, 0x5d, 0xf3, 0xaa, 0x6b, 0x01, 0xb4, 0x85, 0x9c, 0x00, 0xa9,
        0x54, 0x4e, 0x1c, 0xc5, 0xfd, 0xce, 0x87, 0x02, 0xb0, 0xec, 0x33,
        0xc5, 0xfe, 0x03, 0x10, 0x55, 0x53, 0x96, 0x69, 0x87, 0x28, 0xe3,
        0xe4, 0xdb, 0x57, 0x0d, 0x84, 0x4d, 0xf8, 0x41, 0xf9, 0x21, 0xb0,
        0x12, 0x69, 0xc1, 0x62, 0x65, 0x57, 0xfc, 0x8d, 0x53, 0x35, 0xb0,
        0xfe, 0x55, 0xde, 0x84, 0xa9, 0x95, 0x01, 0x6c, 0x3f, 0x34, 0x03,
        0x85, 0x5f, 0xab, 0x10, 0x08, 0xad, 0x9f, 0xd5, 0x68, 0x65, 0xb5,
        0xa6, 0x74, 0xa4, 0x35, 0x19, 0xfd, 0x02, 0x36, 0x2a, 0xa4, 0xbd,
        0xbc, 0x00, 0xbf, 0xf9, 0x5b, 0xfe, 0x29, 0x7e, 0x6f, 0x1d, 0xbf,
        0xc8, 0xaa, 0x88, 0x04, 0x33, 0xd9, 0x62, 0xb2, 0x43, 0xdb, 0xa2,
        0x73, 0x6b, 0xbb, 0x72, 0xe4, 0x55, 0x60, 0xe4, 0x2f, 0x24, 0xbe,
        0x00, 0xc2, 0x08, 0x6c, 0x54, 0x55, 0xea, 0x03, 0x55, 0x83, 0x6a,
        0x4c, 0x9f, 0xc7, 0xc9, 0xaa, 0x92, 0xfa, 0x28, 0xc9, 0x85, 0x6a,
        0xbb, 0xdf, 0x77, 0x24, 0x88, 0x1d, 0x8c, 0xdc, 0x2e, 0x74, 0x43,
        0x3a, 0xd8, 0x52, 0xcc, 0x62, 0xdd, 0x5b, 0x1f, 0x29, 0x18, 0xae,
        0x3e, 0x81, 0x74, 0xbf, 0x67, 0xef, 0xe7, 0x72, 0xa1, 0x1d, 0x65,
        0x2c, 0x4f
    };

    /* CRL naming CA A as its issuer and revoking serial 0x2a, but
     * carrying CA B's key id in its AKID and signed by CA B. */
    static const unsigned char crlForged[] = {
        0x30, 0x82, 0x01, 0xa8, 0x30, 0x81, 0x91, 0x02, 0x01, 0x01, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x0b, 0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0d, 0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65,
        0x73, 0x74, 0x2d, 0x63, 0x61, 0x2d, 0x61, 0x17, 0x0d, 0x32, 0x36,
        0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
        0x17, 0x0d, 0x34, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x30, 0x12, 0x02, 0x01, 0x2a,
        0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x5a, 0xa0, 0x2f, 0x30, 0x2d, 0x30, 0x1f, 0x06,
        0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x3c,
        0x46, 0x2a, 0x19, 0xfe, 0x92, 0x81, 0x75, 0x77, 0x3b, 0xee, 0xb9,
        0xa4, 0xbb, 0xcf, 0x98, 0x54, 0x40, 0xc9, 0x88, 0x30, 0x0a, 0x06,
        0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x02, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x16, 0x3a, 0xf8, 0x7c,
        0x2c, 0x9c, 0xdd, 0x50, 0x91, 0x28, 0x5e, 0xbd, 0x4e, 0xb9, 0x47,
        0x05, 0x84, 0x47, 0xab, 0x13, 0x9c, 0x94, 0xaf, 0x02, 0x06, 0x3f,
        0x64, 0xda, 0x9e, 0x18, 0x25, 0x90, 0x68, 0x82, 0x72, 0x28, 0x0e,
        0xb6, 0x77, 0x5e, 0x3d, 0x04, 0xfd, 0xec, 0x00, 0x5a, 0x24, 0x1b,
        0x43, 0xa9, 0xcc, 0x90, 0xef, 0xa3, 0x9e, 0x79, 0xc0, 0xc3, 0x8d,
        0x23, 0x96, 0xcc, 0x0d, 0xe8, 0xba, 0x26, 0x66, 0x43, 0x5a, 0x24,
        0x56, 0x78, 0xe5, 0x9c, 0xbb, 0x27, 0x0f, 0x46, 0x83, 0x98, 0x63,
        0x50, 0xab, 0x9e, 0x4d, 0x4b, 0x6d, 0x87, 0x5d, 0x81, 0x84, 0xc0,
        0x2f, 0xb9, 0x70, 0x84, 0x6d, 0xe9, 0xec, 0xde, 0x53, 0xd6, 0x47,
        0x27, 0x2e, 0xdf, 0xcc, 0x2c, 0xea, 0x1d, 0x43, 0xd6, 0xda, 0x55,
        0x5b, 0x00, 0xe2, 0x77, 0x0b, 0xac, 0xfe, 0xc9, 0x01, 0x6f, 0x56,
        0x2e, 0x42, 0xc1, 0x1e, 0x81, 0xc6, 0x18, 0x07, 0xf5, 0x09, 0x90,
        0x75, 0x83, 0xfb, 0x83, 0xab, 0xa6, 0xf5, 0x28, 0x6d, 0x40, 0xb6,
        0x5c, 0x99, 0x48, 0xc2, 0x05, 0x95, 0x9b, 0x56, 0x42, 0xee, 0x81,
        0x01, 0xa7, 0xbd, 0x79, 0xd3, 0x9b, 0x87, 0x89, 0x7d, 0x74, 0xb2,
        0x32, 0x80, 0xcc, 0x7e, 0x24, 0x88, 0x3c, 0xa0, 0xf8, 0x75, 0x70,
        0x64, 0x97, 0x42, 0xef, 0x31, 0x51, 0x15, 0x92, 0x15, 0xad, 0x5e,
        0xb8, 0x2b, 0xa6, 0x10, 0xac, 0x35, 0xa2, 0x5b, 0x5d, 0x21, 0x9d,
        0x1c, 0xa4, 0x18, 0xe8, 0xde, 0x5a, 0x84, 0xa1, 0x20, 0x05, 0x90,
        0xba, 0x94, 0xd1, 0xdf, 0x48, 0xf1, 0x17, 0x60, 0x3b, 0x20, 0x23,
        0x0c, 0xd3, 0x47, 0x98, 0x0a, 0x52, 0xb1, 0xfd, 0xa0, 0xfc, 0x10,
        0x51, 0x1a, 0xdd, 0x42, 0x84, 0x4b, 0x01, 0xb5, 0x0e, 0xf2, 0xed,
        0x77, 0xa9, 0x55, 0x1e, 0xa1, 0x01, 0x64, 0x9c, 0x32, 0xc6
    };

    /* The same CRL as CA A really issues it: AKID and signature
     * both CA A. */
    static const unsigned char crlLegit[] = {
        0x30, 0x82, 0x01, 0xa8, 0x30, 0x81, 0x91, 0x02, 0x01, 0x01, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x0b, 0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0d, 0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65,
        0x73, 0x74, 0x2d, 0x63, 0x61, 0x2d, 0x61, 0x17, 0x0d, 0x32, 0x36,
        0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
        0x17, 0x0d, 0x34, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x30, 0x12, 0x02, 0x01, 0x2a,
        0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x5a, 0xa0, 0x2f, 0x30, 0x2d, 0x30, 0x1f, 0x06,
        0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x16,
        0x20, 0x5d, 0x43, 0x64, 0x9c, 0xed, 0xc6, 0x95, 0x92, 0xa4, 0xc6,
        0x28, 0xdc, 0x1a, 0x06, 0x7f, 0x01, 0x84, 0x0e, 0x30, 0x0a, 0x06,
        0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x01, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x90, 0x8e, 0x52, 0x57,
        0x62, 0xdd, 0x0d, 0xfb, 0x3c, 0x1b, 0xe2, 0x08, 0x43, 0x7a, 0x31,
        0xad, 0x9d, 0x99, 0x9d, 0x9f, 0x72, 0xdc, 0x42, 0xf2, 0xdd, 0x5b,
        0x52, 0x41, 0x3c, 0x6c, 0xaf, 0x07, 0xb2, 0x2c, 0x2f, 0xc2, 0x84,
        0x19, 0xea, 0xda, 0x2f, 0x17, 0x34, 0x35, 0x28, 0x24, 0x54, 0x4c,
        0xb8, 0xa3, 0x20, 0x77, 0x09, 0x8c, 0x37, 0x0e, 0xf5, 0xe5, 0xca,
        0xca, 0x64, 0xb8, 0x3a, 0x04, 0xca, 0x20, 0xbf, 0xc0, 0x23, 0x14,
        0xb7, 0x4e, 0x51, 0x81, 0xb8, 0x18, 0xe3, 0x8e, 0x8f, 0xee, 0xc0,
        0xdb, 0x76, 0x2d, 0xee, 0x5e, 0xfa, 0xf7, 0x12, 0x2a, 0xa8, 0xf1,
        0xa2, 0xcb, 0xab, 0xce, 0x11, 0x62, 0x67, 0x6f, 0x3f, 0x15, 0x06,
        0xde, 0xf9, 0x1c, 0x8e, 0xde, 0x48, 0xe6, 0xfe, 0xa5, 0x56, 0x18,
        0xca, 0x23, 0xfa, 0x3b, 0xad, 0xd4, 0x80, 0x19, 0x38, 0x80, 0x80,
        0xb4, 0xdb, 0x2c, 0x6c, 0x20, 0x41, 0xe3, 0x6f, 0x99, 0x8a, 0x81,
        0x68, 0xa8, 0xc6, 0x6a, 0x53, 0xbf, 0xba, 0xde, 0x90, 0xd9, 0x32,
        0xe5, 0xdc, 0x3b, 0x7c, 0x63, 0x59, 0xfd, 0x6a, 0xfc, 0x0e, 0x99,
        0x21, 0x8e, 0x5a, 0xc9, 0x17, 0xfc, 0xe7, 0x73, 0x61, 0xf2, 0x6a,
        0xc9, 0x48, 0x19, 0x26, 0x62, 0x29, 0xa9, 0xec, 0xbc, 0x8a, 0x27,
        0x91, 0xb3, 0x62, 0xa4, 0x5a, 0xf9, 0x23, 0x61, 0x97, 0x0d, 0xe5,
        0x48, 0x3c, 0xfb, 0xfe, 0x2d, 0x85, 0xef, 0x80, 0xf1, 0x1d, 0x95,
        0xe6, 0xd1, 0xcf, 0xdf, 0x8f, 0xc9, 0x01, 0x22, 0xc0, 0xe6, 0x7a,
        0xfd, 0x83, 0xb5, 0x8d, 0x96, 0x57, 0xf5, 0x91, 0x00, 0x3a, 0x4b,
        0xa4, 0x73, 0x1c, 0x27, 0x47, 0x79, 0xc6, 0x92, 0x74, 0x47, 0xb9,
        0x51, 0x5a, 0xe5, 0x25, 0xd1, 0xba, 0x39, 0x1c, 0x0e, 0xf1, 0x82,
        0x64, 0x6c, 0x98, 0x49, 0xff, 0x5e, 0xed, 0x5f, 0x93, 0x8a
    };
    const unsigned char* const crlDer[2] = { crlForged, crlLegit };
    const int crlSz[2] = { (int)sizeof(crlForged), (int)sizeof(crlLegit) };
    /* The forged CRL must leave the check with no usable CRL for CA A. The
     * real one revokes the leaf. */
    const int expect[2] = { WC_NO_ERR_TRACE(CRL_MISSING),
                            WC_NO_ERR_TRACE(CRL_CERT_REVOKED) };
    int i;

    for (i = 0; i < 2; i++) {
        WOLFSSL_CERT_MANAGER* cm = NULL;
        WOLFSSL_X509_STORE* store = NULL;
        WOLFSSL_X509_CRL* crl = NULL;

        ExpectNotNull(store = wolfSSL_X509_STORE_new());
        if (store != NULL)
            cm = store->cm;
        /* Both CAs are trusted. Only CA A issued the leaf. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_test_ca_a,
            sizeof(crl_test_ca_a), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, caCertB,
            sizeof(caCertB), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);

        /* d2i has no certificate manager to check the signature against, so
         * the entry lands on the list unverified and is checked on use. */
        ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, crlDer[i], crlSz[i]));
        ExpectIntEQ(wolfSSL_X509_STORE_add_crl(store, crl), WOLFSSL_SUCCESS);
        wolfSSL_X509_CRL_free(crl);

        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, crl_test_leaf_a,
            (int)sizeof(crl_test_leaf_a)), expect[i]);

        wolfSSL_X509_STORE_free(store);
    }
#endif
    return EXPECT_RESULT();
}

/* A CRL read from a distribution point, or from anywhere else that does not
 * check its signature, is stored unverified. Such an entry must not be able
 * to push out the CRL whose signature the certificate manager has already
 * checked. */
int test_wolfSSL_CRL_unverified_no_evict(void)
{
    EXPECT_DECLS;
#if defined(TEST_CRL_UNVERIFIED_NO_EVICT) && !defined(NO_FILESYSTEM)
    /* CRL number 1 from CA A, revoking nothing, correctly signed. */
    static const unsigned char crlGood[] = {
        0x30, 0x82, 0x01, 0x91, 0x30, 0x7b, 0x02, 0x01, 0x01, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0c, 0x0d, 0x63, 0x72, 0x6c, 0x2d, 0x74, 0x65, 0x73,
        0x74, 0x2d, 0x63, 0x61, 0x2d, 0x61, 0x17, 0x0d, 0x32, 0x36, 0x30,
        0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17,
        0x0d, 0x34, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x30, 0x5a, 0xa0, 0x2f, 0x30, 0x2d, 0x30, 0x1f, 0x06, 0x03,
        0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x16, 0x20,
        0x5d, 0x43, 0x64, 0x9c, 0xed, 0xc6, 0x95, 0x92, 0xa4, 0xc6, 0x28,
        0xdc, 0x1a, 0x06, 0x7f, 0x01, 0x84, 0x0e, 0x30, 0x0a, 0x06, 0x03,
        0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x01, 0x30, 0x0d, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
        0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x92, 0x93, 0x4b, 0x3a, 0x31,
        0x0b, 0x72, 0x28, 0x6c, 0x25, 0xb3, 0x36, 0xc4, 0x69, 0xcb, 0x9f,
        0xee, 0x3c, 0x2a, 0x31, 0xd0, 0xed, 0x1f, 0xed, 0xb8, 0x77, 0x0e,
        0x57, 0x78, 0xde, 0x75, 0xb9, 0xb8, 0x87, 0x7e, 0x8e, 0x75, 0xd6,
        0xd7, 0xe2, 0x7a, 0xc2, 0x5b, 0x5f, 0x69, 0x1d, 0x74, 0x42, 0xcd,
        0x35, 0x72, 0x08, 0xef, 0xd8, 0x25, 0x1d, 0x11, 0x70, 0x41, 0xa8,
        0xfe, 0xaf, 0xcc, 0xbf, 0x98, 0xfe, 0x4c, 0xed, 0xf8, 0xe1, 0x6e,
        0x70, 0x50, 0x48, 0x15, 0x82, 0x04, 0xda, 0x14, 0x63, 0xd4, 0x16,
        0x83, 0x1b, 0xb0, 0xb7, 0x62, 0x53, 0x3c, 0xca, 0xda, 0xab, 0x73,
        0x03, 0x0c, 0x7e, 0xd2, 0x34, 0xd3, 0x1e, 0x0e, 0x7a, 0xc8, 0xa9,
        0x40, 0xa2, 0xd3, 0x1d, 0x1a, 0x6e, 0x8a, 0x65, 0xe8, 0x16, 0x14,
        0x72, 0x4e, 0xfc, 0xd3, 0x31, 0xa4, 0xe9, 0x0c, 0x4d, 0x27, 0x7e,
        0xb1, 0xde, 0x31, 0xcb, 0x87, 0xf3, 0xd8, 0xa0, 0x78, 0x50, 0x5f,
        0x91, 0xac, 0x09, 0x35, 0x6b, 0xe0, 0xf7, 0x22, 0xde, 0xba, 0x52,
        0x84, 0x16, 0xc4, 0xbe, 0x2d, 0xb4, 0x09, 0x94, 0x86, 0x55, 0x8c,
        0x36, 0xf4, 0xbe, 0xc9, 0x99, 0x0a, 0x5e, 0x34, 0xae, 0xd3, 0x78,
        0x1c, 0x2a, 0xc9, 0xcb, 0xd5, 0x8e, 0x79, 0x88, 0x7c, 0xc0, 0xfe,
        0xd4, 0x95, 0xb9, 0xcc, 0xe2, 0x4a, 0x63, 0x8f, 0x21, 0x09, 0xa6,
        0xd5, 0xa2, 0xcd, 0xe9, 0x7f, 0x1e, 0xa9, 0xa4, 0xeb, 0xfd, 0x33,
        0x95, 0x36, 0x24, 0x51, 0x4d, 0xc2, 0x31, 0x11, 0x8e, 0x15, 0x6a,
        0x27, 0x8c, 0xf9, 0x8a, 0x61, 0xfb, 0xf9, 0x95, 0xaf, 0x1e, 0x8f,
        0xa2, 0x2d, 0xa9, 0xae, 0x7b, 0x6c, 0xc0, 0xe1, 0x90, 0xd7, 0xdf,
        0x9f, 0x39, 0xd7, 0x07, 0x33, 0xa0, 0xd4, 0x7a, 0xc0, 0xa5, 0x8f,
        0x8f, 0x6d, 0x9e, 0x72, 0xc4, 0xea, 0x4d, 0xba, 0x3f
    };

    /* CRL number 2, also naming CA A as issuer, with an AKID no CA
     * in the store matches and a corrupted signature. */
    static const char crlBogusPem[] =
        "-----BEGIN X509 CRL-----\n"
        "MIIBqDCBkQIBATANBgkqhkiG9w0BAQsFADAYMRYwFAYDVQQDDA1jcmwtdGVzdC1j\n"
        "YS1hFw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMBQwEgIBKhcNMjYwMTAx\n"
        "MDAwMDAwWqAvMC0wHwYDVR0jBBgwFoAUq6urq6urq6urq6urq6urq6urq6swCgYD\n"
        "VR0UBAMCAQIwDQYJKoZIhvcNAQELBQADggEBAJtS0Cryy1LKrfHLgv3Cpf4r7kh1\n"
        "Oj+1TGmrDq+C//nzuzbJqXFdkqZ1dH/+s5I57rsMMFdy8t2+1nMvT8RFn6cu3rP7\n"
        "9EehFJugBURpAevcwnrEl4Ts1XhFoLVSe6Cbx8BXzuSixEx1CPgLNg5Ab6E68+so\n"
        "GfSKQuTWCTHjLZiUj3VUMRBv4OruqBFZ2bC1CZ2MAgsQPEXA4teGHvsrangAdoA1\n"
        "a7ghS2jBOgihsn+XyzYgK1b9ITYlSh7Ys0SDkGn3MJDhYB91wFsgr3yF5MgR3s88\n"
        "0LuVjJtXPDC2px+otou+4DlmT+SibAjz5TbHgxba/bZZD/2N4Rtfnv1Np3s=\n"
        "-----END X509 CRL-----\n";
    const int bogusSz = (int)sizeof(crlBogusPem) - 1;
    char tmpDir[16];
    char bogusFile[64];
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_X509_STORE* store = NULL;
    XFILE f = XBADFILE;

    XMEMSET(tmpDir, 0, sizeof(tmpDir));
    XMEMSET(bogusFile, 0, sizeof(bogusFile));

    /* Own directory per run, so unit.test runs sharing a working directory
     * do not write over each other's fixture. */
    ExpectNotNull(create_tmp_dir(tmpDir, (int)sizeof(tmpDir) - 1));
    ExpectIntGT(XSNPRINTF(bogusFile, sizeof(bogusFile), "%s/crl.pem", tmpDir),
        0);

    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    if (store != NULL)
        cm = store->cm;
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_test_ca_a,
        sizeof(crl_test_ca_a), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* The CA is in place, so this entry is verified as it is loaded. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crlGood, sizeof(crlGood),
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, crl_test_leaf_a,
        (int)sizeof(crl_test_leaf_a)), WOLFSSL_SUCCESS);

    ExpectTrue((f = XFOPEN(bogusFile, "wb")) != XBADFILE);
    ExpectIntEQ((int)XFWRITE(crlBogusPem, 1, (size_t)bogusSz, f), bogusSz);
    if (f != XBADFILE)
        XFCLOSE(f);

    /* Reading a store location does not check signatures, so the newer CRL
     * number alone must not be enough to take the entry's place. */
    ExpectIntNE(wolfSSL_X509_STORE_load_locations(store, bogusFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, crl_test_leaf_a,
        (int)sizeof(crl_test_leaf_a)), WOLFSSL_SUCCESS);

    /* A newer CRL whose signer is loaded is verified as it is read, so the
     * same path still replaces a verified entry. crl_reason.pem is CRL
     * number 1 and revokes serial 01, crl.pem is number 2 and does not. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca_cert_der_2048,
        sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
        "./certs/crl/crl_reason.pem", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_STORE_load_locations(store,
        "./certs/crl/crl.pem", NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
        sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);

    if (bogusFile[0] != '\0')
        (void)rem_file(bogusFile);
    if (tmpDir[0] != '\0')
        (void)rem_dir(tmpDir);
    wolfSSL_X509_STORE_free(store);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) && \
    defined(HAVE_CRL_UPDATE_CB)
static int crlNoNumberUpdates = 0;

/* Returns 1 when info has no CRL number and crlNumber is all zero. */
static int crlInfoNumberCleared(const CrlInfo* info)
{
    size_t i;
    int cleared = (info->crlNumberSet == 0);

    for (i = 0; i < sizeof(info->crlNumber); i++) {
        if (info->crlNumber[i] != 0)
            cleared = 0;
    }
    return cleared;
}

static void crlNoNumberUpdateCb(CrlInfo* old, CrlInfo* cnew)
{
    if ((old != NULL) && (cnew != NULL) && crlInfoNumberCleared(old) &&
            crlInfoNumberCleared(cnew)) {
        crlNoNumberUpdates++;
    }
}
#endif

int test_wolfSSL_CRL_no_number_update(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && defined(HAVE_CRL) && \
    !defined(NO_RSA) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    /* crl_nonum_* are v1 CRLs from ca-cert.pem with no CRL number, dated
     * 1999, 2040 (new) and 2050 (gt). new and gt revoke server-cert.pem;
     * crl.pem (number 2) and crl_reason.pem (1) do not. */
    const char* caCert = "./certs/ca-cert.pem";
    const char* leaf = "./certs/server-cert.pem";
    const char* crl1999 = "./certs/crl/extra-crls/crl_nonum_1999.pem";
    const char* crlNew = "./certs/crl/extra-crls/crl_nonum_new.pem";
    const char* crlGt = "./certs/crl/extra-crls/crl_nonum_gt.pem";
    const char* crlNum2 = "./certs/crl/crl.pem";
    const char* crlNum1 = "./certs/crl/crl_reason.pem";
    const int pem = WOLFSSL_FILETYPE_PEM;
    WOLFSSL_CERT_MANAGER* cm = NULL;
#ifdef HAVE_CRL_UPDATE_CB
    CrlInfo info;
    byte* crlBuf = NULL;
    size_t crlBufSz = 0;
#endif

    /* Neither CRL has a number: the later thisUpdate wins. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, caCert, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
        WOLFSSL_SUCCESS);
#ifdef HAVE_CRL_UPDATE_CB
    crlNoNumberUpdates = 0;
    ExpectIntEQ(wolfSSL_CertManagerSetCRLUpdate_Cb(cm, crlNoNumberUpdateCb),
        WOLFSSL_SUCCESS);
    /* GetCRLInfo clears crlNumber when the CRL has none. */
    XMEMSET(&info, 0xA5, sizeof(info));
    ExpectIntEQ(load_file(crl1999, &crlBuf, &crlBufSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerGetCRLInfo(cm, &info, crlBuf,
        (long)crlBufSz, pem), WOLFSSL_SUCCESS);
    ExpectIntEQ(crlInfoNumberCleared(&info), 1);
    XFREE(crlBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    /* UTCTime year 99 is 1999, so new (40) is the later one. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl1999, pem),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, leaf, pem), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNew, pem),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, leaf, pem),
        WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNew, pem),
        WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crl1999, pem),
        WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    /* GeneralizedTime 2050 is after UTCTime 2040. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlGt, pem),
        WOLFSSL_SUCCESS);
#ifdef HAVE_CRL_UPDATE_CB
    ExpectIntEQ(crlNoNumberUpdates, 2);
#endif
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* One CRL has a number and the other does not: the numbered CRL wins
     * whatever the dates. crl.pem is earlier than new. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, caCert, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNew, pem),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, leaf, pem),
        WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNum2, pem),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, leaf, pem), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNew, pem),
        WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* Both CRLs have a number: the CRL number still decides. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, caCert, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNum2, pem),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, crlNum1, pem),
        WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, leaf, pem), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_cert_critical_policy_constraints(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(WOLFSSL_NO_ASN_STRICT)
    /* Critical policyConstraints is parsed but never enforced, so RFC 5280 Sec 4.2 requires rejecting the cert rather than silently accepting it. */
    static const unsigned char cert_crit_policy[] = {
        0x30, 0x82, 0x03, 0x38, 0x30, 0x82, 0x02, 0x20, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x14, 0x39, 0xd1, 0x63, 0xf8, 0xb6, 0x8f, 0x51,
        0xc0, 0x2c, 0xef, 0x38, 0x87, 0x6d, 0x40, 0x1c, 0x2c, 0xc0, 0xcd,
        0xa1, 0x9a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x23, 0x31, 0x21, 0x30,
        0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x50, 0x6f, 0x6c,
        0x69, 0x63, 0x79, 0x43, 0x6f, 0x6e, 0x73, 0x74, 0x72, 0x61, 0x69,
        0x6e, 0x74, 0x43, 0x72, 0x69, 0x74, 0x54, 0x65, 0x73, 0x74, 0x30,
        0x1e, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x30, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x23,
        0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x18,
        0x50, 0x6f, 0x6c, 0x69, 0x63, 0x79, 0x43, 0x6f, 0x6e, 0x73, 0x74,
        0x72, 0x61, 0x69, 0x6e, 0x74, 0x43, 0x72, 0x69, 0x74, 0x54, 0x65,
        0x73, 0x74, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01,
        0x01, 0x00, 0xa5, 0x09, 0xd5, 0xa6, 0xb1, 0x07, 0xb6, 0x7e, 0xa0,
        0x51, 0x74, 0x5d, 0x1b, 0x3f, 0x92, 0x3d, 0xb2, 0xf4, 0x2d, 0xfc,
        0xd9, 0xa1, 0xa7, 0xc4, 0x2d, 0x28, 0x3e, 0xa5, 0x2e, 0xc0, 0xba,
        0xcc, 0x82, 0x3f, 0xf7, 0x80, 0x86, 0x4f, 0xb5, 0x3b, 0xeb, 0x67,
        0x3f, 0x57, 0x43, 0x72, 0xd0, 0x1e, 0xdb, 0xd9, 0x4f, 0xb5, 0x14,
        0x12, 0xec, 0xa4, 0x7a, 0x2a, 0xb8, 0xd7, 0x12, 0x64, 0x30, 0x32,
        0xe9, 0xfc, 0x3a, 0x91, 0xe3, 0xa6, 0x59, 0x08, 0x11, 0xde, 0xd0,
        0xb0, 0xfa, 0xcf, 0x31, 0x37, 0x3d, 0xa8, 0xd6, 0xa1, 0xb0, 0x84,
        0x25, 0x2d, 0x05, 0x8a, 0x33, 0x32, 0x24, 0x94, 0xa5, 0xef, 0x65,
        0xb6, 0x58, 0xfa, 0x94, 0xbd, 0x3a, 0xef, 0xfd, 0xcd, 0xeb, 0x56,
        0xc4, 0x87, 0x65, 0x45, 0x5f, 0xe1, 0x14, 0xa9, 0x3c, 0x6e, 0x94,
        0xa1, 0xc4, 0xfc, 0x67, 0xcd, 0xff, 0xb4, 0xdb, 0xbd, 0x0e, 0x56,
        0x26, 0x94, 0xa8, 0xdc, 0xc2, 0x9d, 0xef, 0xb3, 0x95, 0x27, 0xc4,
        0x97, 0x00, 0xae, 0x9a, 0x42, 0x48, 0x51, 0xe2, 0xbd, 0xb6, 0x12,
        0xf4, 0xe0, 0xaf, 0x21, 0xd2, 0x92, 0xc3, 0xc1, 0x7d, 0xb1, 0xad,
        0x11, 0xc9, 0x4e, 0xed, 0xb6, 0x80, 0x81, 0x2a, 0x86, 0xb2, 0xf2,
        0x6e, 0x8c, 0x6d, 0xe0, 0x55, 0x7a, 0x00, 0x76, 0x81, 0x73, 0x27,
        0x26, 0x3a, 0xd7, 0xe9, 0x86, 0xfb, 0x26, 0x14, 0x10, 0x1f, 0x0f,
        0xf8, 0xfd, 0x41, 0x67, 0x37, 0xdc, 0x51, 0xcf, 0xd7, 0x44, 0x2f,
        0x77, 0x85, 0xb2, 0xbb, 0xd4, 0xe9, 0xf4, 0xbb, 0xfc, 0xb0, 0x08,
        0xaf, 0xba, 0x8a, 0x73, 0x4c, 0x62, 0x97, 0x7b, 0xd2, 0x5d, 0x01,
        0x32, 0x5c, 0x84, 0x2d, 0xc7, 0x06, 0x53, 0x13, 0x25, 0xa7, 0xf2,
        0x85, 0xce, 0x18, 0x7c, 0x80, 0x7d, 0x46, 0xcf, 0x59, 0x4a, 0x6a,
        0x79, 0xad, 0xfd, 0x10, 0xf3, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3,
        0x64, 0x30, 0x62, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
        0x16, 0x04, 0x14, 0x57, 0x3b, 0x53, 0xa1, 0xea, 0xb0, 0x48, 0x46,
        0x26, 0x1c, 0x05, 0xa4, 0xb4, 0xca, 0x4c, 0xe7, 0x2d, 0x6c, 0x69,
        0xc2, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30,
        0x16, 0x80, 0x14, 0x57, 0x3b, 0x53, 0xa1, 0xea, 0xb0, 0x48, 0x46,
        0x26, 0x1c, 0x05, 0xa4, 0xb4, 0xca, 0x4c, 0xe7, 0x2d, 0x6c, 0x69,
        0xc2, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x24, 0x01, 0x01, 0xff,
        0x04, 0x05, 0x30, 0x03, 0x80, 0x01, 0x00, 0x30, 0x0f, 0x06, 0x03,
        0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01,
        0x01, 0xff, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00,
        0x25, 0xb6, 0xa5, 0xb5, 0xbd, 0xa3, 0x8e, 0xcf, 0x06, 0x09, 0x67,
        0x28, 0x03, 0xf4, 0x6e, 0x6d, 0xa9, 0x4a, 0xe4, 0xac, 0x2e, 0xda,
        0xdb, 0x98, 0x38, 0x50, 0x5b, 0xdf, 0xc6, 0x17, 0xc7, 0x1c, 0xea,
        0x05, 0xd8, 0xea, 0xf4, 0x84, 0x41, 0x21, 0xc1, 0x3c, 0x59, 0x4e,
        0xa3, 0x6e, 0x82, 0xa8, 0xda, 0x28, 0x81, 0x29, 0x02, 0x74, 0x75,
        0x56, 0xf2, 0xd3, 0x70, 0x3f, 0x24, 0x21, 0x08, 0x73, 0xe9, 0xb2,
        0x15, 0xc8, 0x30, 0x8c, 0x3b, 0xbe, 0x2a, 0x1c, 0x64, 0xfc, 0xb8,
        0x9d, 0x9d, 0xa4, 0xf7, 0xda, 0x05, 0x93, 0x6c, 0x1c, 0xaf, 0xa8,
        0xd3, 0xef, 0x0f, 0x9a, 0x52, 0x84, 0xce, 0x03, 0xbb, 0x06, 0x64,
        0x8e, 0xa2, 0x70, 0x5e, 0x03, 0xb8, 0xa0, 0xe4, 0x58, 0x84, 0x1b,
        0xf9, 0xa9, 0xfd, 0x9c, 0xc8, 0xf1, 0x8c, 0x98, 0x0d, 0x22, 0x3d,
        0x54, 0x80, 0xb2, 0x12, 0xf9, 0xba, 0xa7, 0xfa, 0xcc, 0x77, 0x48,
        0xe3, 0xe9, 0x46, 0x54, 0x49, 0xd4, 0x9c, 0x60, 0x53, 0x02, 0x4c,
        0x6b, 0x0a, 0x73, 0xe5, 0x16, 0x0f, 0xea, 0xa2, 0xed, 0xbb, 0xab,
        0xce, 0xbe, 0x29, 0x45, 0xff, 0xc1, 0xcf, 0x4e, 0x4a, 0x25, 0x8b,
        0xc8, 0x32, 0x50, 0x62, 0x6a, 0x4a, 0x4c, 0x1a, 0xbc, 0xc4, 0xf4,
        0x66, 0xf2, 0x19, 0x57, 0x4f, 0x5c, 0x7a, 0xab, 0xe0, 0x79, 0x19,
        0xeb, 0x9d, 0xc3, 0x56, 0xfa, 0x99, 0xf5, 0xb0, 0x5c, 0xe3, 0x92,
        0xa4, 0x8a, 0x7c, 0x42, 0xcf, 0xd8, 0x25, 0x80, 0x47, 0x8d, 0x83,
        0x3e, 0xd7, 0xef, 0x60, 0x1c, 0xfd, 0xe0, 0xd1, 0x2d, 0x04, 0xbf,
        0xe7, 0x3d, 0x1d, 0xb2, 0xda, 0xfd, 0x4c, 0x7f, 0x20, 0x73, 0xa7,
        0x7a, 0xd1, 0xf2, 0x43, 0x64, 0x22, 0x9d, 0x7e, 0x2b, 0x7a, 0xeb,
        0xe6, 0xcd, 0xea, 0x57, 0xea, 0xe1, 0x86, 0x78, 0xcf, 0x09, 0x4d,
        0x90, 0xb9, 0x62
    };
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntNE(wolfSSL_CertManagerLoadCABuffer(cm, cert_crit_policy,
        sizeof(cert_crit_policy), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA)
/* claim-root CA, DER.  Shared by the unknown-critical-CRL-extension tests
 * below. */
static const unsigned char crl_unk_ca_der[] = {
        0x30, 0x82, 0x03, 0x1b, 0x30, 0x82, 0x02, 0x03, 0xa0, 0x03, 0x02,
        0x01, 0x02, 0x02, 0x14, 0x1e, 0x25, 0xc1, 0x5d, 0x6f, 0x02, 0x21,
        0xa0, 0xf0, 0x14, 0x15, 0x9c, 0x3b, 0x4d, 0x1d, 0x73, 0x16, 0x00,
        0xe4, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x15, 0x31, 0x13, 0x30,
        0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61,
        0x69, 0x6d, 0x2d, 0x72, 0x6f, 0x6f, 0x74, 0x30, 0x1e, 0x17, 0x0d,
        0x32, 0x36, 0x30, 0x34, 0x31, 0x36, 0x31, 0x31, 0x33, 0x38, 0x35,
        0x35, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30, 0x34, 0x31, 0x33, 0x31,
        0x31, 0x33, 0x38, 0x35, 0x35, 0x5a, 0x30, 0x15, 0x31, 0x13, 0x30,
        0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61,
        0x69, 0x6d, 0x2d, 0x72, 0x6f, 0x6f, 0x74, 0x30, 0x82, 0x01, 0x22,
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82,
        0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xba, 0x49, 0x8c, 0xb5,
        0x17, 0xc1, 0x01, 0x24, 0x6f, 0x56, 0x1a, 0xa9, 0x3b, 0x03, 0xe2,
        0x9f, 0x24, 0xb1, 0x25, 0x98, 0xfb, 0x38, 0x82, 0x78, 0x54, 0xa7,
        0x1f, 0x69, 0x87, 0xe4, 0x96, 0x1b, 0x81, 0x18, 0x10, 0xb0, 0xc0,
        0x5b, 0x4b, 0xbf, 0xb8, 0x1d, 0xf4, 0xee, 0x75, 0x0f, 0xb5, 0x45,
        0x72, 0x70, 0xce, 0x65, 0x84, 0x44, 0x3e, 0x30, 0x78, 0xc4, 0xf3,
        0xec, 0xba, 0x96, 0x78, 0xa4, 0x65, 0xfc, 0x62, 0x8d, 0xf5, 0x29,
        0xf9, 0x7c, 0x3d, 0x78, 0x6c, 0x1d, 0x4a, 0x4c, 0xc9, 0x15, 0x2d,
        0x22, 0x10, 0xea, 0x93, 0x26, 0xb8, 0xa6, 0x17, 0xd3, 0x0e, 0xbc,
        0x0c, 0xab, 0x83, 0x63, 0xf6, 0x1c, 0xcc, 0x83, 0x73, 0x29, 0x7e,
        0x7f, 0x83, 0x7f, 0xbd, 0x63, 0xaa, 0x8d, 0xfa, 0x78, 0x85, 0xd2,
        0x3e, 0x60, 0x95, 0x5a, 0x8d, 0xfa, 0x8f, 0xcd, 0x94, 0x3f, 0x13,
        0x28, 0xd9, 0xd0, 0x87, 0x28, 0x17, 0x78, 0xe2, 0x61, 0x8d, 0x79,
        0x97, 0x01, 0xa9, 0x7c, 0x84, 0xc0, 0x1c, 0xbe, 0x5f, 0x5d, 0xca,
        0x28, 0x6b, 0x5e, 0xdd, 0x83, 0xa5, 0x55, 0x34, 0x11, 0xba, 0xfa,
        0x8b, 0x92, 0xa3, 0xde, 0xb6, 0xf3, 0xba, 0xab, 0x7f, 0x1a, 0x67,
        0xfd, 0x6f, 0x20, 0x85, 0x4c, 0x77, 0xa7, 0x8e, 0xbe, 0xb8, 0xf8,
        0x8f, 0x70, 0xe3, 0x5a, 0xd3, 0x77, 0xc9, 0x9e, 0x10, 0x60, 0xb4,
        0xdb, 0x0c, 0xc5, 0x05, 0xe1, 0x1f, 0xbd, 0xe6, 0x79, 0xee, 0x82,
        0x3f, 0x51, 0x76, 0xe2, 0x7f, 0x5c, 0x11, 0x6d, 0xd3, 0x21, 0x69,
        0xec, 0x05, 0x11, 0x8b, 0xc8, 0x39, 0xb3, 0x2c, 0xa6, 0x83, 0xb4,
        0x6f, 0xac, 0x19, 0xd6, 0x6a, 0x65, 0x0d, 0x08, 0x94, 0x58, 0xde,
        0x3d, 0xc9, 0x0c, 0x54, 0x03, 0x73, 0x0c, 0x8d, 0x24, 0x09, 0xf3,
        0xb1, 0x5d, 0xd2, 0xe3, 0xeb, 0x56, 0xd6, 0x28, 0x66, 0x5b, 0x02,
        0x03, 0x01, 0x00, 0x01, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x0f, 0x06,
        0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03,
        0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
        0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06,
        0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x52, 0x97, 0x58,
        0x47, 0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e,
        0xea, 0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x1f, 0x06, 0x03, 0x55,
        0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x52, 0x97, 0x58,
        0x47, 0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e,
        0xea, 0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03,
        0x82, 0x01, 0x01, 0x00, 0x7d, 0x30, 0xd4, 0x6a, 0x01, 0x89, 0x3b,
        0x62, 0xed, 0x16, 0x46, 0x59, 0x0f, 0xf2, 0x3b, 0xb5, 0xde, 0x89,
        0x08, 0x17, 0x68, 0xcb, 0x46, 0xdc, 0x39, 0xa6, 0xcb, 0x56, 0xb0,
        0x91, 0xeb, 0x03, 0xb2, 0x15, 0xc4, 0x3b, 0x4d, 0x63, 0x55, 0x22,
        0x0a, 0x26, 0xe6, 0x64, 0x46, 0xe8, 0x0f, 0xa8, 0xf3, 0xde, 0xe1,
        0x43, 0x54, 0xe6, 0xd7, 0x8a, 0xf4, 0x4f, 0xab, 0x56, 0x93, 0x12,
        0x71, 0x4b, 0x25, 0x71, 0x0a, 0x31, 0x18, 0x79, 0xee, 0x45, 0xa4,
        0xf5, 0x72, 0x67, 0xfa, 0x41, 0xd9, 0x87, 0x97, 0x09, 0xef, 0x55,
        0xad, 0x6f, 0x47, 0x1d, 0x5a, 0xb2, 0xe9, 0xf7, 0x22, 0x05, 0x2d,
        0x5a, 0x81, 0xa8, 0xe8, 0x53, 0xb0, 0x94, 0xf6, 0x63, 0xff, 0x3f,
        0x51, 0x7a, 0x08, 0xac, 0x27, 0x9a, 0x57, 0x11, 0x22, 0xa4, 0x00,
        0x84, 0x70, 0x86, 0x76, 0x39, 0x0f, 0x4f, 0x57, 0xcf, 0x8e, 0x94,
        0xd2, 0x8e, 0x43, 0xc0, 0xd5, 0x34, 0x7d, 0xf5, 0xa1, 0x45, 0x1e,
        0xb7, 0xc8, 0x7e, 0x7c, 0xfe, 0x5d, 0x4d, 0x53, 0x43, 0x25, 0x15,
        0x9e, 0x08, 0x01, 0x56, 0xa4, 0xff, 0x79, 0x59, 0x25, 0xc9, 0x23,
        0x98, 0xaf, 0x05, 0xaf, 0xc1, 0x0b, 0x29, 0xf1, 0xe2, 0xc4, 0x36,
        0x31, 0x91, 0xfa, 0xf2, 0xbb, 0x12, 0xe8, 0x67, 0xf9, 0xc7, 0xa1,
        0x5e, 0x8c, 0xed, 0x92, 0x12, 0xa3, 0x2b, 0xe1, 0xc2, 0xe1, 0xa0,
        0xb0, 0x0e, 0x12, 0xa7, 0xd0, 0xa2, 0xae, 0xd6, 0xfa, 0x30, 0x21,
        0x0f, 0x73, 0xfe, 0x24, 0x21, 0x5f, 0x03, 0x86, 0x69, 0xcd, 0xec,
        0x76, 0x18, 0xe1, 0xfd, 0xb6, 0x64, 0x90, 0xa6, 0x06, 0x2e, 0x19,
        0x40, 0x93, 0x50, 0x37, 0xe4, 0x90, 0xe3, 0x1f, 0x07, 0xae, 0xfb,
        0x89, 0xc3, 0xf6, 0xc4, 0x90, 0xab, 0x40, 0x67, 0x4c, 0x43, 0x2c,
        0xa2, 0xb0, 0x3e, 0x61, 0x16, 0x69, 0x8f
    };

/* CRL with a critical obsolete CRL-level extension OID 2.5.29.1, 422 bytes
 * DER.  OID 2.5.29.1 is the old X.509v2 Authority Key Identifier, permanently
 * superseded by 2.5.29.35. No implementation will ever support it. */
static const unsigned char crl_obsolete_critical[] = {
        0x30, 0x82, 0x01, 0xa6, 0x30, 0x81, 0x8f, 0x02, 0x01, 0x01, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x0b, 0x05, 0x00, 0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0a, 0x63, 0x6c, 0x61, 0x69, 0x6d, 0x2d,
        0x72, 0x6f, 0x6f, 0x74, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x34, 0x31,
        0x36, 0x31, 0x35, 0x32, 0x31, 0x30, 0x37, 0x5a, 0x17, 0x0d, 0x33,
        0x36, 0x30, 0x34, 0x31, 0x33, 0x31, 0x35, 0x32, 0x31, 0x30, 0x37,
        0x5a, 0xa0, 0x46, 0x30, 0x44, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d,
        0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x52, 0x97, 0x58, 0x47,
        0x98, 0xca, 0xf8, 0x99, 0xa0, 0x7e, 0x8e, 0x1c, 0x38, 0x2e, 0xea,
        0xbb, 0xea, 0x9b, 0x74, 0x30, 0x30, 0x14, 0x06, 0x03, 0x55, 0x1d,
        0x01, 0x01, 0x01, 0xff, 0x04, 0x0a, 0x0c, 0x08, 0x6f, 0x62, 0x73,
        0x6f, 0x6c, 0x65, 0x74, 0x65, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d,
        0x14, 0x04, 0x04, 0x02, 0x02, 0x20, 0x02, 0x30, 0x0d, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        0x03, 0x82, 0x01, 0x01, 0x00, 0x05, 0xf3, 0x8f, 0xdb, 0x7f, 0x75,
        0x2c, 0x34, 0x4b, 0x7e, 0x70, 0x17, 0x5e, 0x34, 0xc6, 0xdb, 0xcb,
        0x54, 0x33, 0x06, 0x58, 0x6d, 0xae, 0x9c, 0xc8, 0xe3, 0xaf, 0x82,
        0xe5, 0xf6, 0x86, 0x42, 0xb3, 0x01, 0x72, 0x1a, 0xca, 0xf9, 0x10,
        0x5d, 0x14, 0xe6, 0x84, 0x34, 0x56, 0x55, 0x74, 0xb5, 0x06, 0x64,
        0x49, 0x1d, 0xb3, 0xb0, 0x13, 0xff, 0x1c, 0x05, 0x4f, 0x43, 0x29,
        0xbc, 0xfe, 0xb5, 0x92, 0x54, 0xf6, 0x9b, 0x81, 0x07, 0x5e, 0x2e,
        0x75, 0xd8, 0xfd, 0x9b, 0x5b, 0xc9, 0xd3, 0xc2, 0x15, 0xa7, 0x6e,
        0x2f, 0x4b, 0x3a, 0x27, 0x57, 0xef, 0x40, 0x61, 0x8c, 0x11, 0x9d,
        0x0a, 0xb1, 0x2b, 0x0e, 0xed, 0x5d, 0xf2, 0xf5, 0x1a, 0xce, 0xdc,
        0xd7, 0x75, 0xc6, 0x25, 0x22, 0xe4, 0x70, 0xad, 0x93, 0xff, 0x36,
        0xa1, 0xa2, 0xa0, 0xd9, 0x82, 0x23, 0x6e, 0xc8, 0x3a, 0x80, 0x82,
        0xbf, 0x12, 0xac, 0xa1, 0xf9, 0x03, 0x9c, 0xb9, 0x20, 0x91, 0x33,
        0x80, 0x7b, 0xb7, 0x6e, 0xa5, 0x32, 0x98, 0xd6, 0x2c, 0x5d, 0x9d,
        0x3b, 0x64, 0x3b, 0xb4, 0xea, 0x03, 0x2d, 0x65, 0xcf, 0x7f, 0x0f,
        0x97, 0xef, 0x5b, 0x17, 0x8c, 0xcf, 0x98, 0x69, 0xba, 0x2d, 0x62,
        0xe9, 0x40, 0xe2, 0x3d, 0xbd, 0xd2, 0x0f, 0x4a, 0xf8, 0xb0, 0xa7,
        0xdb, 0x80, 0xa3, 0x47, 0x56, 0xe5, 0xe6, 0x6f, 0x93, 0x5c, 0x6f,
        0xdd, 0x62, 0x43, 0x28, 0x5c, 0xe5, 0x8f, 0x0e, 0x11, 0xa6, 0x1f,
        0x61, 0xaf, 0x39, 0x15, 0x40, 0xf4, 0x6e, 0x79, 0x40, 0xf6, 0x28,
        0xf3, 0xd4, 0x30, 0x3b, 0x25, 0xb6, 0xf0, 0x4a, 0x51, 0xc3, 0x18,
        0xff, 0xad, 0x4d, 0x6e, 0x10, 0x73, 0x68, 0xfa, 0x54, 0x9e, 0xdc,
        0x34, 0x70, 0xe4, 0x5d, 0x9e, 0x7c, 0xfa, 0x59, 0x97, 0xde, 0x35,
        0x17, 0xbb, 0xaf, 0xa0, 0x28, 0x78, 0x13, 0xbf
};
#endif /* !NO_CERTS && HAVE_CRL && !NO_RSA */

int test_wolfSSL_CRL_unknown_critical_ext(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA)
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_unk_ca_der,
        sizeof(crl_unk_ca_der), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
        WOLFSSL_SUCCESS);

    ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_obsolete_critical,
        sizeof(crl_obsolete_critical), WOLFSSL_FILETYPE_ASN1),
        WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CRL_unknown_critical_entry_ext(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
        "./certs/crl/extra-crls/claim-root.pem", NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
        WOLFSSL_SUCCESS);

    /* CRL with a revoked entry that carries a critical unknown extension
     * (OID 2.5.29.1, old X.509v2 AKI, permanently superseded).
     * Per RFC 5280 Section 5.3, the CRL must not be used. */
    ExpectIntNE(wolfSSL_CertManagerLoadCRLFile(cm,
        "./certs/crl/extra-crls/crl_critical_entry.pem", WOLFSSL_FILETYPE_PEM),
        WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
/* Counter context plus the OID we observed on the unknown extension. */
typedef struct CRLUnkExtCtx {
    int   calls;
    int   sawCritical;
    int   oidMatched;
} CRLUnkExtCtx;

/* CRL Reason OID 2.5.29.21 (last component for the entry-ext test) and
 * obsolete X.509v2 AKI 2.5.29.1 (last component for the CRL-level test). */
static int crl_unk_ext_cb_accept(const word16* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    CRLUnkExtCtx* ctx = (CRLUnkExtCtx*)ctxIn;
    (void)der;
    (void)derSz;
    if (ctx != NULL) {
        ctx->calls++;
        if (crit)
            ctx->sawCritical = crit;
        /* Expect OID arc starts at {2, 5, 29, ...}. */
        if (oidSz >= 4 && oid[0] == 2 && oid[1] == 5 && oid[2] == 29)
            ctx->oidMatched = 1;
    }
    return 0; /* accept */
}

/* CRL Reason OID 2.5.29.21 (last component for the entry-ext test) and
 * obsolete X.509v2 AKI 2.5.29.1 (last component for the CRL-level test). */
static int crl_unk_ext_cb_accept32(const word32* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    CRLUnkExtCtx* ctx = (CRLUnkExtCtx*)ctxIn;
    (void)der;
    (void)derSz;
    if (ctx != NULL) {
        ctx->calls++;
        if (crit)
            ctx->sawCritical = crit;
        /* Expect OID arc starts at {2, 5, 29, ...}. */
        if (oidSz >= 4 && oid[0] == 2 && oid[1] == 5 && oid[2] == 29)
            ctx->oidMatched = 1;
    }
    return 0; /* accept */
}

static int crl_unk_ext_cb_reject(const word16* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    if (ctxIn != NULL)
        ((CRLUnkExtCtx*)ctxIn)->calls++;
    return ASN_PARSE_E;
}

static int crl_unk_ext_cb_reject32(const word32* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    if (ctxIn != NULL)
        ((CRLUnkExtCtx*)ctxIn)->calls++;
    return ASN_PARSE_E;
}

static int crl_unk_ext_cb_reject_positive(const word16* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    if (ctxIn != NULL)
        ((CRLUnkExtCtx*)ctxIn)->calls++;
    return 1;
}

static int crl_unk_ext_cb_reject_positive32(const word32* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    if (ctxIn != NULL)
        ((CRLUnkExtCtx*)ctxIn)->calls++;
    return 1;
}

/* The non-Ex wc_UnknownExtCallback carries no context pointer, so the
 * callbacks registered through wolfSSL_CertManagerSetCRLUnknownExtCallback()
 * report what they saw through these file-static counters.  The exercising
 * test resets them before each load. */
static int crl_unk_ext_noctx_calls;
static int crl_unk_ext_noctx_sawCritical;
static int crl_unk_ext_noctx_oidMatched;

static int crl_unk_ext_cb_noctx_accept(const word16* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz)
{
    (void)der;
    (void)derSz;
    crl_unk_ext_noctx_calls++;
    if (crit)
        crl_unk_ext_noctx_sawCritical = crit;
    /* Expect OID arc starts at {2, 5, 29, ...}. */
    if (oidSz >= 4 && oid[0] == 2 && oid[1] == 5 && oid[2] == 29)
        crl_unk_ext_noctx_oidMatched = 1;
    return 0; /* accept */
}

static int crl_unk_ext_cb_noctx_accept32(const word32* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz)
{
    (void)der;
    (void)derSz;
    crl_unk_ext_noctx_calls++;
    if (crit)
        crl_unk_ext_noctx_sawCritical = crit;
    /* Expect OID arc starts at {2, 5, 29, ...}. */
    if (oidSz >= 4 && oid[0] == 2 && oid[1] == 5 && oid[2] == 29)
        crl_unk_ext_noctx_oidMatched = 1;
    return 0; /* accept */
}

static int crl_unk_ext_cb_noctx_reject(const word16* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz)
{
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    crl_unk_ext_noctx_calls++;
    return ASN_PARSE_E;
}

static int crl_unk_ext_cb_noctx_reject32(const word32* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz)
{
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    crl_unk_ext_noctx_calls++;
    return ASN_PARSE_E;
}
#endif

/* Callback rescues a critical unknown CRL ENTRY extension that would
 * otherwise be rejected per RFC 5280 5.3.  The fixture
 * crl_critical_entry.pem carries OID 2.5.29.1 in a revoked entry. */
int test_wolfSSL_CRL_unknown_ext_cb_rescues_critical_entry_ext(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    enum {
        Bit16Callback,
        Bit32Callback,
        CallbackTypeEnd
    };
    int CallbackType = Bit16Callback;
    CRLUnkExtCtx ctx;

    for (CallbackType = Bit16Callback; CallbackType < CallbackTypeEnd;
            CallbackType++) {
        XMEMSET(&ctx, 0, sizeof(ctx));
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
            "./certs/crl/extra-crls/claim-root.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);

        /* Register a callback that accepts any unknown extension. */
        switch (CallbackType) {
            case Bit16Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(cm,
                    crl_unk_ext_cb_accept, &ctx), WOLFSSL_SUCCESS);
                break;

            case Bit32Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
                    crl_unk_ext_cb_accept32, &ctx), WOLFSSL_SUCCESS);
                break;

            default:
                /* Not reachable: the loop bound excludes CallbackTypeEnd. */
                ExpectFail();
                break;
        }

        /* Without the callback, this load fails (see
         * test_wolfSSL_CRL_unknown_critical_entry_ext above).  With an
         * accepting callback registered, the load must succeed. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/extra-crls/crl_critical_entry.pem",
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

        /* Callback must have fired at least once on the unknown critical
         * OID. */
        ExpectIntGT(ctx.calls, 0);
        ExpectIntEQ(ctx.sawCritical, 1);
        ExpectIntEQ(ctx.oidMatched, 1);

        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s unknown extension callback)\n",
                (CallbackType == Bit16Callback) ? "16-bit" : "32-bit");
            break;
        }
    }
#endif
    return EXPECT_RESULT();
}

/* Callback rescues a critical unknown CRL-LEVEL extension.  Drives the
 * dispatch in ParseCRL_Extensions (as opposed to the entry-extension test
 * above, which drives ParseCRL_EntryExtensions) using the same embedded
 * crl_obsolete_critical fixture that test_wolfSSL_CRL_unknown_critical_ext
 * proves is rejected without a callback. */
int test_wolfSSL_CRL_unknown_ext_cb_rescues_critical_crl_ext(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    enum {
        Bit16Callback,
        Bit32Callback,
        CallbackTypeEnd
    };
    int CallbackType = Bit16Callback;
    CRLUnkExtCtx ctx = { 0, 0, 0 };

    /* Accepting callback: the load must succeed and the callback must have
     * seen the critical unknown OID. */
    for (CallbackType = Bit16Callback; CallbackType < CallbackTypeEnd;
            CallbackType++) {
        XMEMSET(&ctx, 0, sizeof(ctx));
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_unk_ca_der,
            sizeof(crl_unk_ca_der), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        switch (CallbackType) {
            case Bit16Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(cm,
                    crl_unk_ext_cb_accept, &ctx), WOLFSSL_SUCCESS);
                break;

            case Bit32Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
                    crl_unk_ext_cb_accept32, &ctx), WOLFSSL_SUCCESS);
                break;

            default:
                /* Not reachable: the loop bound excludes CallbackTypeEnd. */
                ExpectFail();
                break;
        }

        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_obsolete_critical,
            sizeof(crl_obsolete_critical), WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntGT(ctx.calls, 0);
        ExpectIntEQ(ctx.sawCritical, 1);
        ExpectIntEQ(ctx.oidMatched, 1);
        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s unknown extension callback)\n",
                (CallbackType == Bit16Callback) ? "16-bit" : "32-bit");
            break;
        }
    }

    /* Rejecting callback: the same CRL must fail to load. */
    for (CallbackType = Bit16Callback; CallbackType < CallbackTypeEnd;
            CallbackType++) {
        XMEMSET(&ctx, 0, sizeof(ctx));
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_unk_ca_der,
            sizeof(crl_unk_ca_der), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        switch (CallbackType) {
            case Bit16Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(cm,
                    crl_unk_ext_cb_reject, &ctx), WOLFSSL_SUCCESS);
                break;

            case Bit32Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
                    crl_unk_ext_cb_reject32, &ctx), WOLFSSL_SUCCESS);
                break;

            default:
                /* Not reachable: the loop bound excludes CallbackTypeEnd. */
                ExpectFail();
                break;
        }
        ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_obsolete_critical,
            sizeof(crl_obsolete_critical), WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntGT(ctx.calls, 0);
        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s unknown extension callback)\n",
                (CallbackType == Bit16Callback) ? "16-bit" : "32-bit");
            break;
        }
    }
#endif
    return EXPECT_RESULT();
}

/* A callback that rejects with a positive value must not make the load
 * report success.  WOLFSSL_SUCCESS is 1, and BufferLoadCRL converts its
 * error code with "ret ? ret : WOLFSSL_SUCCESS", so a positive callback
 * return that propagates unsanitized out of ParseCRL is indistinguishable
 * from success while the CRL entry has been discarded. */
int test_wolfSSL_CRL_unknown_ext_cb_positive_return_fails_load(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    CRLUnkExtCtx ctx = { 0, 0, 0 };
    enum {
        Bit16Callback,
        Bit32Callback,
        CallbackTypeEnd
    };
    int CallbackType = Bit16Callback;
    int rc;

    for (CallbackType = Bit16Callback; CallbackType < CallbackTypeEnd;
            CallbackType++) {
        XMEMSET(&ctx, 0, sizeof(ctx));
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
            "./certs/crl/extra-crls/claim-root.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        switch (CallbackType) {
            case Bit16Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(cm,
                    crl_unk_ext_cb_reject_positive, &ctx), WOLFSSL_SUCCESS);
                break;

            case Bit32Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
                    crl_unk_ext_cb_reject_positive32, &ctx), WOLFSSL_SUCCESS);
                break;

            default:
                /* Not reachable: the loop bound excludes CallbackTypeEnd. */
                ExpectFail();
                break;
        }

        rc = wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/extra-crls/crl_critical_entry.pem",
            WOLFSSL_FILETYPE_PEM);
        ExpectIntNE(rc, WOLFSSL_SUCCESS);
        ExpectIntLT(rc, 0);
        ExpectIntGT(ctx.calls, 0);
        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s unknown extension callback)\n",
                (CallbackType == Bit16Callback) ? "16-bit" : "32-bit");
            break;
        }
    }
#endif
    return EXPECT_RESULT();
}

/* Exercises the context-free entry point
 * wolfSSL_CertManagerSetCRLUnknownExtCallback() (as opposed to the ...Ex()
 * variant covered by the tests above).  Confirms NULL-argument rejection,
 * that an accepting callback rescues a critical unknown CRL-level extension,
 * and that a rejecting callback fails the load. */
int test_wolfSSL_CRL_unknown_ext_cb_noctx(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    enum {
        Bit16Callback,
        Bit32Callback,
        CallbackTypeEnd
    };
    int CallbackType = Bit16Callback;

    /* A NULL cert manager is rejected by both registration entry points. */
    ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback(NULL,
        crl_unk_ext_cb_noctx_accept), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(NULL,
        crl_unk_ext_cb_accept, NULL), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32(NULL,
        crl_unk_ext_cb_noctx_accept32), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(NULL,
        crl_unk_ext_cb_accept32, NULL), BAD_FUNC_ARG);

    /* Accepting callback: the critical unknown CRL-level extension in the
     * crl_obsolete_critical fixture is rescued and the load succeeds.  The
     * callback must have seen the critical unknown OID. */
    for (CallbackType = Bit16Callback; CallbackType < CallbackTypeEnd;
            CallbackType++) {
        crl_unk_ext_noctx_calls = 0;
        crl_unk_ext_noctx_sawCritical = 0;
        crl_unk_ext_noctx_oidMatched = 0;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_unk_ca_der,
            sizeof(crl_unk_ca_der), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        switch(CallbackType) {
            case Bit16Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback(cm,
                    crl_unk_ext_cb_noctx_accept), WOLFSSL_SUCCESS);
                break;

            case Bit32Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32(cm,
                    crl_unk_ext_cb_noctx_accept32), WOLFSSL_SUCCESS);
                break;

            default:
                /* Not reachable: the loop bound excludes CallbackTypeEnd. */
                ExpectFail();
                break;
        }
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_obsolete_critical,
            sizeof(crl_obsolete_critical), WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntGT(crl_unk_ext_noctx_calls, 0);
        ExpectIntEQ(crl_unk_ext_noctx_sawCritical, 1);
        ExpectIntEQ(crl_unk_ext_noctx_oidMatched, 1);
        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s unknown extension callback)\n",
                (CallbackType == Bit16Callback) ? "16-bit" : "32-bit");
            break;
        }
    }

    /* Rejecting callback: the same CRL must fail to load. */
    for (CallbackType = Bit16Callback; CallbackType < CallbackTypeEnd;
            CallbackType++) {
        crl_unk_ext_noctx_calls = 0;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, crl_unk_ca_der,
            sizeof(crl_unk_ca_der), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        switch (CallbackType) {
            case Bit16Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback(cm,
                    crl_unk_ext_cb_noctx_reject), WOLFSSL_SUCCESS);
                break;

            case Bit32Callback:
                ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32(cm,
                    crl_unk_ext_cb_noctx_reject32), WOLFSSL_SUCCESS);
                break;

            default:
                /* Not reachable: the loop bound excludes CallbackTypeEnd. */
                ExpectFail();
                break;
        }
        ExpectIntNE(wolfSSL_CertManagerLoadCRLBuffer(cm, crl_obsolete_critical,
            sizeof(crl_obsolete_critical), WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntGT(crl_unk_ext_noctx_calls, 0);

        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s unknown extension callback)\n",
                (CallbackType == Bit16Callback) ? "16-bit" : "32-bit");
            break;
        }
    }
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
/* Which unknown-extension callback the parser last invoked:
 * -1 = neither, 0 = the word16 one, 1 = the word32 one. */
static int crl_unk_ext_last_cb = -1;

/* When both a word16 and a word32 unknown-extension callback are registered,
 * only the word32 one may run.  The word16 callback here rejects the CRL and
 * the word32 callback accepts it, so a successful load proves the word32
 * callback took precedence. */
static int crl_unk_ext_cb_16_reject(const word16* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    if (ctxIn == NULL) {
        return BAD_FUNC_ARG;
    }
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    ((CRLUnkExtCtx*)ctxIn)->calls++;
    crl_unk_ext_last_cb = 0;
    return 1;
}

static int crl_unk_ext_cb_32_accept(const word32* oid, word32 oidSz,
        int crit, const unsigned char* der, word32 derSz, void* ctxIn)
{
    if (ctxIn == NULL) {
        return BAD_FUNC_ARG;
    }
    (void)oid; (void)oidSz; (void)crit; (void)der; (void)derSz;
    ((CRLUnkExtCtx*)ctxIn)->calls++;
    crl_unk_ext_last_cb = 1;
    return 0;
}
#endif

int test_wolfSSL_CRL_unknown_ext_cb_32_preferred(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(WC_ASN_UNKNOWN_EXT_CB)
    int reg32First;

    /* Precedence must not depend on registration order, so run it both
     * ways. */
    for (reg32First = 0; reg32First < 2; reg32First++) {
        WOLFSSL_CERT_MANAGER* cm = NULL;
        /* Separate contexts: each Ex callback must receive its own. */
        CRLUnkExtCtx ctx = { 0, 0, 0 };
        CRLUnkExtCtx ctx16 = { 0, 0, 0 };

        crl_unk_ext_last_cb = -1;

        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
            "./certs/crl/extra-crls/claim-root.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        if (reg32First) {
            ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
                crl_unk_ext_cb_32_accept, &ctx), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(cm,
                crl_unk_ext_cb_16_reject, &ctx16), WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(cm,
                crl_unk_ext_cb_16_reject, &ctx16), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
                crl_unk_ext_cb_32_accept, &ctx), WOLFSSL_SUCCESS);
        }

        /* This CRL carries an unknown critical entry extension, so it only
         * loads when a callback accepts it (see
         * test_wolfSSL_CRL_unknown_critical_entry_ext above).  The word16
         * callback rejects, so success means the word32 callback ran. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/extra-crls/crl_critical_entry.pem",
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

        ExpectIntGT(ctx.calls, 0);
        ExpectIntEQ(ctx16.calls, 0);
        ExpectIntEQ(crl_unk_ext_last_cb, 1);

        wolfSSL_CertManagerFree(cm);
        cm = NULL;
        if (EXPECT_FAIL()) {
            printf("    (failed with the %s callback registered first; "
                "last callback invoked: %s)\n",
                reg32First ? "word32" : "word16",
                (crl_unk_ext_last_cb < 0) ? "none" :
                    (crl_unk_ext_last_cb == 0) ? "word16" : "word32");
            break;
        }
    }
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* Entry extensions run the context-free callback first. If it rejects,
     * the callback with context must not see the extension. */
    for (reg32First = 0; reg32First < 2; reg32First++) {
        WOLFSSL_CERT_MANAGER* cm = NULL;
        CRLUnkExtCtx ctx = { 0, 0, 0 };
        const int expected = reg32First ? (int)WC_NO_ERR_TRACE(ASN_PARSE_E) :
            (int)WOLFSSL_SUCCESS;

        crl_unk_ext_noctx_calls = 0;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
            "./certs/crl/extra-crls/claim-root.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32(cm,
            reg32First ? crl_unk_ext_cb_noctx_reject32 :
                         crl_unk_ext_cb_noctx_accept32), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(cm,
            crl_unk_ext_cb_accept32, &ctx), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/extra-crls/crl_critical_entry.pem", WOLFSSL_FILETYPE_PEM),
            expected);
        ExpectIntEQ(crl_unk_ext_noctx_calls, 1);
        ExpectIntEQ(ctx.calls, !reg32First);
        wolfSSL_CertManagerFree(cm);
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerCheckOCSPResponse(void)
{
    EXPECT_DECLS;
#if defined(HAVE_OCSP) && !defined(NO_RSA) && !defined(NO_SHA)
/* Need one of these for wolfSSL_OCSP_REQUEST_new. */
#if defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) || \
    defined(WOLFSSL_HAPROXY) || defined(WOLFSSL_APACHE_HTTPD) || \
    defined(HAVE_LIGHTY)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    /* Raw OCSP response bytes captured using the following setup:
     * - Run responder with
     *      openssl ocsp -port 9999 -ndays 9999
     *      -index certs/ocsp/index-intermediate1-ca-issued-certs.txt
     *      -rsigner certs/ocsp/intermediate1-ca-cert.pem
     *      -rkey certs/ocsp/intermediate1-ca-key.pem
     *      -CA certs/ocsp/intermediate1-ca-cert.pem
     * - Run client with
     *      openssl ocsp -host 127.0.0.1:9999 -respout resp.out
     *      -issuer certs/ocsp/intermediate1-ca-cert.pem
     *      -cert certs/ocsp/server1-cert.pem
     *      -CAfile certs/ocsp/root-ca-cert.pem -noverify
     * - Convert resp.out to a C array (e.g. xxd -i -c 12 resp.out) and paste
     *   the bytes below.
     */
    static const byte response[] = {
        0x30, 0x82, 0x07, 0x79, 0x0a, 0x01, 0x00, 0xa0, 0x82, 0x07, 0x72, 0x30,
        0x82, 0x07, 0x6e, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30,
        0x01, 0x01, 0x04, 0x82, 0x07, 0x5f, 0x30, 0x82, 0x07, 0x5b, 0x30, 0x82,
        0x01, 0x44, 0xa1, 0x81, 0xa5, 0x30, 0x81, 0xa2, 0x31, 0x0b, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30,
        0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x0a, 0x57, 0x61, 0x73, 0x68,
        0x69, 0x6e, 0x67, 0x74, 0x6f, 0x6e, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03,
        0x55, 0x04, 0x07, 0x0c, 0x07, 0x53, 0x65, 0x61, 0x74, 0x74, 0x6c, 0x65,
        0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x77,
        0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03,
        0x55, 0x04, 0x0b, 0x0c, 0x0b, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65,
        0x72, 0x69, 0x6e, 0x67, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x19, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x69,
        0x6e, 0x74, 0x65, 0x72, 0x6d, 0x65, 0x64, 0x69, 0x61, 0x74, 0x65, 0x20,
        0x43, 0x41, 0x20, 0x31, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x11, 0x66, 0x61, 0x63,
        0x74, 0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63,
        0x6f, 0x6d, 0x18, 0x0f, 0x32, 0x30, 0x32, 0x36, 0x30, 0x36, 0x32, 0x35,
        0x32, 0x32, 0x33, 0x38, 0x32, 0x33, 0x5a, 0x30, 0x64, 0x30, 0x62, 0x30,
        0x3a, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
        0x04, 0x14, 0x2a, 0x5a, 0xde, 0x28, 0x38, 0x97, 0xd7, 0xd5, 0x60, 0xa7,
        0x48, 0xec, 0x04, 0xb3, 0xcb, 0x1b, 0xfd, 0x72, 0x82, 0x5c, 0x04, 0x14,
        0x83, 0xc6, 0x3a, 0x89, 0x2c, 0x81, 0xf4, 0x02, 0xd7, 0x9d, 0x4c, 0xe2,
        0x2a, 0xc0, 0x71, 0x82, 0x64, 0x44, 0xda, 0x0e, 0x02, 0x01, 0x05, 0x80,
        0x00, 0x18, 0x0f, 0x32, 0x30, 0x32, 0x36, 0x30, 0x36, 0x32, 0x35, 0x32,
        0x32, 0x33, 0x38, 0x32, 0x33, 0x5a, 0xa0, 0x11, 0x18, 0x0f, 0x32, 0x30,
        0x35, 0x33, 0x31, 0x31, 0x30, 0x39, 0x32, 0x32, 0x33, 0x38, 0x32, 0x33,
        0x5a, 0xa1, 0x23, 0x30, 0x21, 0x30, 0x1f, 0x06, 0x09, 0x2b, 0x06, 0x01,
        0x05, 0x05, 0x07, 0x30, 0x01, 0x02, 0x04, 0x12, 0x04, 0x10, 0x77, 0x1a,
        0x2e, 0xfe, 0x77, 0x6c, 0x64, 0x8f, 0x1a, 0xb6, 0x7b, 0xb7, 0x33, 0xe8,
        0x5f, 0xaa, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0xb2, 0x32,
        0x61, 0x3a, 0xf4, 0x7b, 0xe6, 0xe7, 0x61, 0xd9, 0x1b, 0xc1, 0xdb, 0x49,
        0x2b, 0x15, 0x64, 0x58, 0xe8, 0xa5, 0x17, 0x3b, 0xa2, 0xd5, 0xc1, 0x2a,
        0x70, 0x37, 0x23, 0x8d, 0xb5, 0xe0, 0x61, 0x05, 0x28, 0x77, 0x24, 0x5a,
        0xac, 0xe2, 0x70, 0x2e, 0x16, 0x9d, 0x5e, 0xa7, 0x57, 0x98, 0x68, 0x52,
        0x25, 0x7a, 0x16, 0x96, 0x1f, 0x98, 0x22, 0x96, 0xbe, 0x3f, 0xe5, 0x3a,
        0xaa, 0xbc, 0xac, 0x3c, 0xc2, 0xd5, 0x1c, 0x40, 0x97, 0x49, 0x2b, 0x99,
        0x85, 0xf4, 0x7a, 0x66, 0x38, 0x0b, 0xb0, 0xb3, 0x4b, 0x78, 0x26, 0x07,
        0xa9, 0xb0, 0x2f, 0xfa, 0xb4, 0xc6, 0x5b, 0x43, 0x33, 0x56, 0x4a, 0xa1,
        0x81, 0x39, 0x4e, 0x1e, 0x7f, 0xf9, 0xa3, 0xa7, 0x89, 0x29, 0x8c, 0x0d,
        0x09, 0xc8, 0x32, 0xcb, 0xca, 0x43, 0x2b, 0xbd, 0xd2, 0x81, 0x67, 0xd6,
        0xe3, 0x83, 0xfa, 0x21, 0x67, 0x25, 0x5d, 0x9c, 0xcf, 0x8c, 0x88, 0xb9,
        0x6a, 0x78, 0x36, 0xe8, 0x56, 0x39, 0x29, 0x73, 0xe2, 0xd9, 0xe3, 0xe5,
        0xda, 0xc7, 0x47, 0x77, 0x3f, 0xfa, 0x1e, 0xdd, 0x55, 0x05, 0xf6, 0xaf,
        0x13, 0xf0, 0x86, 0x6b, 0xba, 0xe2, 0xda, 0x9e, 0xd3, 0xa4, 0xc4, 0x63,
        0xec, 0x92, 0x4d, 0x1d, 0x1b, 0xdf, 0x8f, 0xa4, 0x6b, 0xdd, 0x59, 0x81,
        0x7e, 0x30, 0xf8, 0xae, 0x4e, 0x8e, 0x76, 0x99, 0x3c, 0xae, 0x81, 0x12,
        0x0d, 0x7c, 0x34, 0x63, 0x2d, 0x1c, 0x7e, 0x72, 0xc5, 0xe4, 0x64, 0xf4,
        0x75, 0x20, 0x90, 0x08, 0x9c, 0x19, 0x22, 0x45, 0x39, 0xdc, 0x18, 0x0f,
        0xe0, 0x02, 0x16, 0x4e, 0x25, 0x2c, 0x34, 0xd4, 0x90, 0x6d, 0xb2, 0x5a,
        0xd8, 0xae, 0xa3, 0xd4, 0xba, 0xb3, 0x2f, 0xfa, 0xf2, 0x1a, 0xfe, 0x7d,
        0xd1, 0xb0, 0x72, 0x5e, 0xba, 0x76, 0xec, 0x28, 0xa8, 0xc2, 0x5c, 0x78,
        0x90, 0x59, 0xa0, 0x82, 0x04, 0xfb, 0x30, 0x82, 0x04, 0xf7, 0x30, 0x82,
        0x04, 0xf3, 0x30, 0x82, 0x03, 0xdb, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02,
        0x01, 0x01, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x81, 0x98, 0x31, 0x0b, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30,
        0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x0a, 0x57, 0x61, 0x73, 0x68,
        0x69, 0x6e, 0x67, 0x74, 0x6f, 0x6e, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03,
        0x55, 0x04, 0x07, 0x0c, 0x07, 0x53, 0x65, 0x61, 0x74, 0x74, 0x6c, 0x65,
        0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x77,
        0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03,
        0x55, 0x04, 0x0b, 0x0c, 0x0b, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65,
        0x72, 0x69, 0x6e, 0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x0f, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x72,
        0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x11, 0x66,
        0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c,
        0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36,
        0x31, 0x31, 0x32, 0x31, 0x34, 0x34, 0x33, 0x34, 0x5a, 0x17, 0x0d, 0x32,
        0x39, 0x30, 0x33, 0x30, 0x37, 0x32, 0x31, 0x34, 0x34, 0x33, 0x34, 0x5a,
        0x30, 0x81, 0xa2, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
        0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04,
        0x08, 0x0c, 0x0a, 0x57, 0x61, 0x73, 0x68, 0x69, 0x6e, 0x67, 0x74, 0x6f,
        0x6e, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07,
        0x53, 0x65, 0x61, 0x74, 0x74, 0x6c, 0x65, 0x31, 0x10, 0x30, 0x0e, 0x06,
        0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53,
        0x4c, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c, 0x0b,
        0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e, 0x67, 0x31,
        0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x77, 0x6f,
        0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x6d,
        0x65, 0x64, 0x69, 0x61, 0x74, 0x65, 0x20, 0x43, 0x41, 0x20, 0x31, 0x31,
        0x20, 0x30, 0x1e, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x09, 0x01, 0x16, 0x11, 0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6f,
        0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x82, 0x01,
        0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01,
        0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xde, 0xb4, 0xc8, 0x5c, 0x77, 0xe0,
        0x2d, 0xb1, 0xf5, 0xb9, 0xad, 0x16, 0x47, 0x35, 0xa0, 0x35, 0x65, 0x65,
        0xc6, 0xe1, 0x40, 0xab, 0x1e, 0xb4, 0xb9, 0x13, 0xb7, 0xcb, 0x8c, 0xbb,
        0x77, 0xa5, 0x76, 0xda, 0x6d, 0x87, 0x87, 0xf6, 0x4a, 0x4d, 0x13, 0xe4,
        0x26, 0x3e, 0x27, 0x87, 0xee, 0x5b, 0xc7, 0x6a, 0x3f, 0x45, 0x30, 0x61,
        0x55, 0x5c, 0xf6, 0x35, 0xd1, 0x65, 0xfa, 0x98, 0x11, 0xa3, 0xa7, 0x55,
        0xd5, 0xbe, 0x91, 0x82, 0x4b, 0xfc, 0xbe, 0x90, 0xd6, 0x50, 0x53, 0x63,
        0x9a, 0x2c, 0x22, 0xe1, 0x35, 0x11, 0xdc, 0x78, 0x02, 0x97, 0x8a, 0xe4,
        0x46, 0x92, 0x9c, 0x53, 0x08, 0x76, 0xde, 0x1f, 0x53, 0xb6, 0xb8, 0xca,
        0x77, 0x3e, 0x79, 0x6e, 0xbc, 0xd0, 0xe3, 0x0d, 0x30, 0x5b, 0x4c, 0xf6,
        0x94, 0x0d, 0x30, 0x29, 0x64, 0x9f, 0x04, 0xe5, 0xdb, 0xfb, 0x89, 0x60,
        0x67, 0xbb, 0xaf, 0x26, 0x83, 0x51, 0x77, 0x24, 0x2f, 0x2b, 0x0b, 0xa1,
        0x94, 0x81, 0x10, 0x98, 0xe8, 0xeb, 0x26, 0xa8, 0x1e, 0x7c, 0xe4, 0xc4,
        0x6c, 0x67, 0x06, 0x95, 0x55, 0x4a, 0xdd, 0x52, 0xf4, 0xf2, 0x60, 0x6d,
        0x01, 0x2b, 0x19, 0x91, 0x35, 0x6d, 0xa4, 0x08, 0x47, 0x06, 0x71, 0x24,
        0x00, 0xd9, 0xde, 0xc6, 0x56, 0xf3, 0x8b, 0x53, 0x2c, 0xe2, 0x9a, 0x96,
        0xa5, 0xf3, 0x62, 0xe5, 0xc4, 0xe3, 0x23, 0xf2, 0xd2, 0xfc, 0x21, 0xea,
        0x0f, 0x62, 0x76, 0x8d, 0xd5, 0x99, 0x48, 0xce, 0xdc, 0x58, 0xc4, 0xbb,
        0x7f, 0xda, 0x94, 0x2c, 0x80, 0x74, 0x83, 0xc5, 0xe0, 0xb0, 0x15, 0x7e,
        0x41, 0xfd, 0x0e, 0xf2, 0xf4, 0xf0, 0x78, 0x76, 0x7b, 0xad, 0x26, 0x0d,
        0xaa, 0x48, 0x96, 0x17, 0x2f, 0x21, 0xe3, 0x95, 0x2b, 0x26, 0x37, 0xf9,
        0xaa, 0x80, 0x2f, 0xfe, 0xde, 0xf6, 0x5e, 0xbc, 0x97, 0x7f, 0x02, 0x03,
        0x01, 0x00, 0x01, 0xa3, 0x82, 0x01, 0x3a, 0x30, 0x82, 0x01, 0x36, 0x30,
        0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01,
        0xff, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14,
        0x83, 0xc6, 0x3a, 0x89, 0x2c, 0x81, 0xf4, 0x02, 0xd7, 0x9d, 0x4c, 0xe2,
        0x2a, 0xc0, 0x71, 0x82, 0x64, 0x44, 0xda, 0x0e, 0x30, 0x81, 0xc5, 0x06,
        0x03, 0x55, 0x1d, 0x23, 0x04, 0x81, 0xbd, 0x30, 0x81, 0xba, 0x80, 0x14,
        0x73, 0xb0, 0x1c, 0xa4, 0x2f, 0x82, 0xcb, 0xcf, 0x47, 0xa5, 0x38, 0xd7,
        0xb0, 0x04, 0x82, 0x3a, 0x7e, 0x72, 0x15, 0x21, 0xa1, 0x81, 0x9e, 0xa4,
        0x81, 0x9b, 0x30, 0x81, 0x98, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55,
        0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03,
        0x55, 0x04, 0x08, 0x0c, 0x0a, 0x57, 0x61, 0x73, 0x68, 0x69, 0x6e, 0x67,
        0x74, 0x6f, 0x6e, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07,
        0x0c, 0x07, 0x53, 0x65, 0x61, 0x74, 0x74, 0x6c, 0x65, 0x31, 0x10, 0x30,
        0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x77, 0x6f, 0x6c, 0x66,
        0x53, 0x53, 0x4c, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x0b, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x65, 0x72, 0x69, 0x6e,
        0x67, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f,
        0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x20, 0x72, 0x6f, 0x6f, 0x74,
        0x20, 0x43, 0x41, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x11, 0x66, 0x61, 0x63, 0x74,
        0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f,
        0x6d, 0x82, 0x01, 0x63, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04,
        0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x32, 0x06, 0x08, 0x2b, 0x06, 0x01,
        0x05, 0x05, 0x07, 0x01, 0x01, 0x04, 0x26, 0x30, 0x24, 0x30, 0x22, 0x06,
        0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x86, 0x16, 0x68,
        0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e,
        0x30, 0x2e, 0x31, 0x3a, 0x32, 0x32, 0x32, 0x32, 0x30, 0x30, 0x0d, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        0x03, 0x82, 0x01, 0x01, 0x00, 0x1a, 0x4e, 0xf4, 0xe6, 0xeb, 0xdf, 0x9e,
        0xb0, 0x67, 0x30, 0xf2, 0xea, 0x20, 0xd6, 0xf8, 0x85, 0x8f, 0x5c, 0xe2,
        0x06, 0x5b, 0x16, 0x98, 0x9e, 0x44, 0xfe, 0xe7, 0xce, 0x5d, 0x19, 0x6d,
        0x7e, 0x56, 0x1a, 0x4a, 0x41, 0xe9, 0xd8, 0xb5, 0x3a, 0x1d, 0xa9, 0xfa,
        0x64, 0xe6, 0xe8, 0x00, 0x01, 0x49, 0x6a, 0x63, 0x59, 0xe5, 0x88, 0xdc,
        0x42, 0x8f, 0xc1, 0xd1, 0x5b, 0x20, 0x79, 0x5c, 0x16, 0xa0, 0xf1, 0x75,
        0x15, 0x9e, 0x6a, 0x86, 0xa1, 0x6d, 0x19, 0xd1, 0x76, 0xfa, 0x25, 0x92,
        0xa9, 0x42, 0x8a, 0xac, 0x91, 0x38, 0xef, 0xe0, 0x8c, 0x89, 0xa1, 0x94,
        0x14, 0x80, 0x46, 0x50, 0x9c, 0x84, 0x8b, 0x3a, 0xc7, 0x69, 0x23, 0x22,
        0x10, 0x42, 0xad, 0xa9, 0x70, 0x43, 0xda, 0x56, 0x27, 0xfd, 0x7b, 0x97,
        0x00, 0xcd, 0xa8, 0x6a, 0x87, 0xf4, 0xbb, 0x46, 0x3d, 0xa6, 0xae, 0x08,
        0x40, 0xee, 0xeb, 0x1c, 0xab, 0xf2, 0x44, 0x79, 0x13, 0x81, 0x68, 0xd2,
        0xfb, 0xde, 0x78, 0xb7, 0xee, 0xf3, 0xe4, 0x41, 0xf7, 0xaa, 0x39, 0xfc,
        0x48, 0xfd, 0xa6, 0x69, 0x4a, 0x4c, 0x02, 0xf9, 0xaa, 0xae, 0xa7, 0x5e,
        0x24, 0x0f, 0x94, 0x81, 0xa5, 0x64, 0xc8, 0x38, 0x1b, 0xdc, 0xe1, 0x78,
        0x0c, 0x00, 0x45, 0xdc, 0xa4, 0xdd, 0x94, 0xda, 0x8e, 0x6a, 0xd0, 0x2c,
        0x8a, 0xbf, 0x57, 0xbb, 0xea, 0x74, 0x1b, 0x66, 0xf0, 0xe1, 0x89, 0xf9,
        0x28, 0x27, 0xe8, 0xcc, 0x81, 0xfe, 0xb3, 0x11, 0xd4, 0x76, 0xb0, 0x32,
        0xa3, 0x00, 0x1c, 0x04, 0x62, 0x98, 0x14, 0xc7, 0x7d, 0x1e, 0x79, 0xfa,
        0xe2, 0x6e, 0xf9, 0x65, 0x13, 0xdc, 0x74, 0x4a, 0x38, 0x7b, 0xef, 0x4e,
        0x3b, 0xbd, 0xa9, 0xdb, 0x52, 0xe9, 0x40, 0xcc, 0xdd, 0x73, 0xb3, 0x95,
        0xe2, 0x20, 0xd6, 0xa5, 0x99, 0xad, 0x00, 0x82, 0x5b
    };
    OcspEntry entry[1];
    CertStatus status[1];
    OcspRequest* request = NULL;
#ifndef NO_FILESYSTEM
    const char* ca_cert = "./certs/ca-cert.pem";
#endif

    byte serial[] = {0x05};
    byte issuerHash[] = {
        0x2a, 0x5a, 0xde, 0x28, 0x38, 0x97, 0xd7, 0xd5,
        0x60, 0xa7, 0x48, 0xec, 0x04, 0xb3, 0xcb, 0x1b,
        0xfd, 0x72, 0x82, 0x5c
    };
    byte issuerKeyHash[] = {
        0x83, 0xc6, 0x3a, 0x89, 0x2c, 0x81, 0xf4, 0x02,
        0xd7, 0x9d, 0x4c, 0xe2, 0x2a, 0xc0, 0x71, 0x82,
        0x64, 0x44, 0xda, 0x0e
    };


    XMEMSET(entry, 0, sizeof(OcspEntry));
    XMEMSET(status, 0, sizeof(CertStatus));

    ExpectNotNull(request = wolfSSL_OCSP_REQUEST_new());
    ExpectNotNull(request->serial = (byte*)XMALLOC(sizeof(serial), NULL,
                                                   DYNAMIC_TYPE_OCSP_REQUEST));

    if ((request != NULL) && (request->serial != NULL)) {
        request->serialSz = sizeof(serial);
        XMEMCPY(request->serial, serial, sizeof(serial));
        XMEMCPY(request->issuerHash, issuerHash, sizeof(issuerHash));
        XMEMCPY(request->issuerKeyHash, issuerKeyHash, sizeof(issuerKeyHash));
    }

    ExpectNotNull(cm = wolfSSL_CertManagerNew_ex(NULL));
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSP(cm, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
        "./certs/ocsp/intermediate1-ca-cert.pem", NULL), WOLFSSL_SUCCESS);

    /* Response should be valid. */
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSPResponse(cm, (byte *)response,
        sizeof(response), NULL, status, entry, request), WOLFSSL_SUCCESS);

    /* Flip a byte in the request serial number, response should be invalid
     * now. */
    if ((request != NULL) && (request->serial != NULL))
        request->serial[0] ^= 0xFF;
    ExpectIntNE(wolfSSL_CertManagerCheckOCSPResponse(cm, (byte *)response,
        sizeof(response), NULL, status, entry, request), WOLFSSL_SUCCESS);

#ifndef NO_FILESYSTEM
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, server_cert_der_2048,
        sizeof(server_cert_der_2048)), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
    ExpectIntEQ(WOLFSSL_SUCCESS,
        wolfSSL_CertManagerLoadCA(cm, ca_cert, NULL));
    ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, server_cert_der_2048,
        sizeof(server_cert_der_2048)), 1);
#endif

    wolfSSL_OCSP_REQUEST_free(request);
    wolfSSL_CertManagerFree(cm);
#endif /* OPENSSL_ALL || WOLFSSL_NGINX ||  WOLFSSL_HAPROXY ||
        * WOLFSSL_APACHE_HTTPD || HAVE_LIGHTY */
#endif /* HAVE_OCSP */
    return EXPECT_RESULT();
}

#ifdef HAVE_CERT_CHAIN_VALIDATION
#ifndef WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION
#ifdef WOLFSSL_PEM_TO_DER
#ifndef NO_SHA256
static int load_ca_into_cm(WOLFSSL_CERT_MANAGER* cm, char* certA)
{
    int ret;

    if ((ret = wolfSSL_CertManagerLoadCA(cm, certA, 0)) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "loading cert %s failed\n", certA);
        fprintf(stderr, "Error: (%d): %s\n", ret,
            wolfSSL_ERR_reason_error_string((word32)ret));
        return -1;
    }

    return 0;
}

static int verify_cert_with_cm(WOLFSSL_CERT_MANAGER* cm, char* certA)
{
    int ret;
    if ((ret = wolfSSL_CertManagerVerify(cm, certA, CERT_FILETYPE))
                                                         != WOLFSSL_SUCCESS) {
        fprintf(stderr, "could not verify the cert: %s\n", certA);
        fprintf(stderr, "Error: (%d): %s\n", ret,
            wolfSSL_ERR_reason_error_string((word32)ret));
        return -1;
    }
    else {
        fprintf(stderr, "successfully verified: %s\n", certA);
    }

    return 0;
}
#define LOAD_ONE_CA(a, b, c, d)                         \
                    do {                                \
                        (a) = load_ca_into_cm(c, d);    \
                        if ((a) != 0)                   \
                            return (b);                 \
                        else                            \
                            (b)--;                      \
                    } while(0)

#define VERIFY_ONE_CERT(a, b, c, d)                     \
                    do {                                \
                        (a) = verify_cert_with_cm(c, d);\
                        if ((a) != 0)                   \
                            return (b);                 \
                        else                            \
                            (b)--;                      \
                    } while(0)

static int test_chainG(WOLFSSL_CERT_MANAGER* cm)
{
    int ret;
    int i = -1;
    /* Chain G is a valid chain per RFC 5280 section 4.2.1.9 */
    char chainGArr[9][50] = {"certs/ca-cert.pem",
                             "certs/test-pathlen/chainG-ICA7-pathlen100.pem",
                             "certs/test-pathlen/chainG-ICA6-pathlen10.pem",
                             "certs/test-pathlen/chainG-ICA5-pathlen20.pem",
                             "certs/test-pathlen/chainG-ICA4-pathlen5.pem",
                             "certs/test-pathlen/chainG-ICA3-pathlen99.pem",
                             "certs/test-pathlen/chainG-ICA2-pathlen1.pem",
                             "certs/test-pathlen/chainG-ICA1-pathlen0.pem",
                             "certs/test-pathlen/chainG-entity.pem"};

    LOAD_ONE_CA(ret, i, cm, chainGArr[0]); /* if failure, i = -1 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[1]); /* if failure, i = -2 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[2]); /* if failure, i = -3 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[3]); /* if failure, i = -4 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[4]); /* if failure, i = -5 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[5]); /* if failure, i = -6 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[6]); /* if failure, i = -7 here */
    LOAD_ONE_CA(ret, i, cm, chainGArr[7]); /* if failure, i = -8 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[1]); /* if failure, i = -9 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[2]); /* if failure, i = -10 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[3]); /* if failure, i = -11 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[4]); /* if failure, i = -12 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[5]); /* if failure, i = -13 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[6]); /* if failure, i = -14 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[7]); /* if failure, i = -15 here */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[8]); /* if failure, i = -16 here */

    /* test validating the entity twice, should have no effect on pathLen since
     * entity/leaf cert */
    VERIFY_ONE_CERT(ret, i, cm, chainGArr[8]); /* if failure, i = -17 here */

    return ret;
}

static int test_chainH(WOLFSSL_CERT_MANAGER* cm)
{
    int ret;
    int i = -1;
    /* Chain H is NOT a valid chain per RFC5280 section 4.2.1.9:
     * ICA4-pathlen of 2 signing ICA3-pathlen of 2 (reduce max path len to 2)
     * ICA3-pathlen of 2 signing ICA2-pathlen of 2 (reduce max path len to 1)
     * ICA2-pathlen of 2 signing ICA1-pathlen of 0 (reduce max path len to 0)
     * ICA1-pathlen of 0 signing entity (pathlen is already 0, ERROR)
     * Test should successfully verify ICA4, ICA3, ICA2 and then fail on ICA1
     */
    char chainHArr[6][50] = {"certs/ca-cert.pem",
                             "certs/test-pathlen/chainH-ICA4-pathlen2.pem",
                             "certs/test-pathlen/chainH-ICA3-pathlen2.pem",
                             "certs/test-pathlen/chainH-ICA2-pathlen2.pem",
                             "certs/test-pathlen/chainH-ICA1-pathlen0.pem",
                             "certs/test-pathlen/chainH-entity.pem"};

    LOAD_ONE_CA(ret, i, cm, chainHArr[0]); /* if failure, i = -1 here */
    LOAD_ONE_CA(ret, i, cm, chainHArr[1]); /* if failure, i = -2 here */
    LOAD_ONE_CA(ret, i, cm, chainHArr[2]); /* if failure, i = -3 here */
    LOAD_ONE_CA(ret, i, cm, chainHArr[3]); /* if failure, i = -4 here */
    LOAD_ONE_CA(ret, i, cm, chainHArr[4]); /* if failure, i = -5 here */
    VERIFY_ONE_CERT(ret, i, cm, chainHArr[1]); /* if failure, i = -6 here */
    VERIFY_ONE_CERT(ret, i, cm, chainHArr[2]); /* if failure, i = -7 here */
    VERIFY_ONE_CERT(ret, i, cm, chainHArr[3]); /* if failure, i = -8 here */
    VERIFY_ONE_CERT(ret, i, cm, chainHArr[4]); /* if failure, i = -9 here */
    VERIFY_ONE_CERT(ret, i, cm, chainHArr[5]); /* if failure, i = -10 here */

    return ret;
}

static int test_chainI(WOLFSSL_CERT_MANAGER* cm)
{
    int ret;
    int i = -1;
    /* Chain I is a valid chain per RFC5280 section 4.2.1.9:
     * ICA3-pathlen of 2 signing ICA2 without a pathlen (reduce maxPathLen to 2)
     * ICA2-no_pathlen signing ICA1-no_pathlen (reduce maxPathLen to 1)
     * ICA1-no_pathlen signing entity (reduce maxPathLen to 0)
     * Test should successfully verify ICA4, ICA3, ICA2 and then fail on ICA1
     */
    char chainIArr[5][50] = {"certs/ca-cert.pem",
                             "certs/test-pathlen/chainI-ICA3-pathlen2.pem",
                             "certs/test-pathlen/chainI-ICA2-no_pathlen.pem",
                             "certs/test-pathlen/chainI-ICA1-no_pathlen.pem",
                             "certs/test-pathlen/chainI-entity.pem"};

    LOAD_ONE_CA(ret, i, cm, chainIArr[0]); /* if failure, i = -1 here */
    LOAD_ONE_CA(ret, i, cm, chainIArr[1]); /* if failure, i = -2 here */
    LOAD_ONE_CA(ret, i, cm, chainIArr[2]); /* if failure, i = -3 here */
    LOAD_ONE_CA(ret, i, cm, chainIArr[3]); /* if failure, i = -4 here */
    VERIFY_ONE_CERT(ret, i, cm, chainIArr[1]); /* if failure, i = -5 here */
    VERIFY_ONE_CERT(ret, i, cm, chainIArr[2]); /* if failure, i = -6 here */
    VERIFY_ONE_CERT(ret, i, cm, chainIArr[3]); /* if failure, i = -7 here */
    VERIFY_ONE_CERT(ret, i, cm, chainIArr[4]); /* if failure, i = -8 here */

    return ret;
}

static int test_chainJ(WOLFSSL_CERT_MANAGER* cm)
{
    int ret;
    int i = -1;
    /* Chain J is NOT a valid chain per RFC5280 section 4.2.1.9:
     * ICA4-pathlen of 2 signing ICA3 without a pathlen (reduce maxPathLen to 2)
     * ICA3-pathlen of 2 signing ICA2 without a pathlen (reduce maxPathLen to 1)
     * ICA2-no_pathlen signing ICA1-no_pathlen (reduce maxPathLen to 0)
     * ICA1-no_pathlen signing entity (ERROR, pathlen zero and non-leaf cert)
     */
    char chainJArr[6][50] = {"certs/ca-cert.pem",
                             "certs/test-pathlen/chainJ-ICA4-pathlen2.pem",
                             "certs/test-pathlen/chainJ-ICA3-no_pathlen.pem",
                             "certs/test-pathlen/chainJ-ICA2-no_pathlen.pem",
                             "certs/test-pathlen/chainJ-ICA1-no_pathlen.pem",
                             "certs/test-pathlen/chainJ-entity.pem"};

    LOAD_ONE_CA(ret, i, cm, chainJArr[0]); /* if failure, i = -1 here */
    LOAD_ONE_CA(ret, i, cm, chainJArr[1]); /* if failure, i = -2 here */
    LOAD_ONE_CA(ret, i, cm, chainJArr[2]); /* if failure, i = -3 here */
    LOAD_ONE_CA(ret, i, cm, chainJArr[3]); /* if failure, i = -4 here */
    LOAD_ONE_CA(ret, i, cm, chainJArr[4]); /* if failure, i = -5 here */
    VERIFY_ONE_CERT(ret, i, cm, chainJArr[1]); /* if failure, i = -6 here */
    VERIFY_ONE_CERT(ret, i, cm, chainJArr[2]); /* if failure, i = -7 here */
    VERIFY_ONE_CERT(ret, i, cm, chainJArr[3]); /* if failure, i = -8 here */
    VERIFY_ONE_CERT(ret, i, cm, chainJArr[4]); /* if failure, i = -9 here */
    VERIFY_ONE_CERT(ret, i, cm, chainJArr[5]); /* if failure, i = -10 here */

    return ret;
}
#endif
#endif
#endif
#endif

int test_various_pathlen_chains(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PEM_TO_DER) && defined(HAVE_CERT_CHAIN_VALIDATION) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
#ifndef NO_SHA256
    WOLFSSL_CERT_MANAGER* cm = NULL;

    /* Test chain G (large chain with varying pathLens) */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(test_chainG(cm), -1);
#elif WOLFSSL_MAX_PATH_LEN < 100
    /* The first intermediate carries pathLenConstraint 100. */
    ExpectIntEQ(test_chainG(cm), -2);
#else
    ExpectIntEQ(test_chainG(cm), 0);
#endif /* NO_WOLFSSL_CLIENT && NO_WOLFSSL_SERVER */
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
    /* end test chain G */

    /* Test chain H (5 chain with same pathLens) */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntLT(test_chainH(cm), 0);
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
    /* end test chain H */

    /* Test chain I (only first ICA has pathLen set and it's set to 2,
     * followed by 2 ICA's, should pass) */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(test_chainI(cm), -1);
#else
    ExpectIntEQ(test_chainI(cm), 0);
#endif /* NO_WOLFSSL_CLIENT && NO_WOLFSSL_SERVER */
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* Test chain J (Again only first ICA has pathLen set and it's set to 2,
     * this time followed by 3 ICA's, should fail */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntLT(test_chainJ(cm), 0);
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
#endif
#endif
    return EXPECT_RESULT();
}

/* Verify that certificates signed with MD5 (md5WithRSAEncryption) are
 * rejected during chain verification. MD5 must not be acceptable as a
 * certificate signature hash, even when MD5 is compiled in (e.g. for TLS
 * 1.0 PRF or HMAC uses). Trust anchors are exempt from this check because
 * ParseCertRelative skips ConfirmSignature for CA_TYPE. */
int test_wolfSSL_CertManagerRejectMD5Cert(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_MD5) && \
    !defined(WOLFSSL_ALLOW_MD5_CERT_SIGS) && defined(WOLFSSL_CERT_GEN) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_ASN_CRYPT) && \
    !defined(USE_CERT_BUFFERS_1024) && !defined(NO_ASN_TIME)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    RsaKey  caKey;
    WC_RNG  rng;
    Cert    leaf;
    byte*   der = NULL;
    int     derSz = 0;
    word32  idx = 0;
    int     caKeyInit = 0;
    int     rngInit = 0;

    XMEMSET(&caKey, 0, sizeof(caKey));
    XMEMSET(&rng,   0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;

    ExpectIntEQ(wc_InitRsaKey_ex(&caKey, HEAP_HINT, testDevId), 0);
    if (EXPECT_SUCCESS()) caKeyInit = 1;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
                sizeof_ca_key_der_2048), 0);

    ExpectNotNull(der = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
                DYNAMIC_TYPE_TMP_BUFFER));
    if (der == NULL) {
        goto cleanup;
    }

    /* Build a leaf certificate whose issuer is the built-in 2048-bit
     * wolfSSL test CA and sign it with MD5+RSA using the matching CA
     * private key. */
    ExpectIntEQ(wc_InitCert(&leaf), 0);
    leaf.sigType = CTC_MD5wRSA;
    leaf.isCA    = 0;
    XSTRNCPY(leaf.subject.country,    "US",              CTC_NAME_SIZE);
    XSTRNCPY(leaf.subject.state,      "MT",              CTC_NAME_SIZE);
    XSTRNCPY(leaf.subject.locality,   "Bozeman",         CTC_NAME_SIZE);
    XSTRNCPY(leaf.subject.org,        "wolfSSL",         CTC_NAME_SIZE);
    XSTRNCPY(leaf.subject.unit,       "Test",            CTC_NAME_SIZE);
    XSTRNCPY(leaf.subject.commonName, "md5-leaf",        CTC_NAME_SIZE);
    XSTRNCPY(leaf.subject.email,      "facts@wolfssl.com", CTC_NAME_SIZE);

    ExpectIntEQ(wc_SetIssuerBuffer(&leaf, ca_cert_der_2048,
                sizeof_ca_cert_der_2048), 0);

    /* wc_MakeCert needs an RSA public key for the subject; reuse caKey
     * for simplicity (we only care about signature-side verification). */
    ExpectIntGT((derSz = wc_MakeCert(&leaf, der, FOURK_BUF, &caKey, NULL,
                &rng)), 0);
    ExpectIntGT((derSz = wc_SignCert(leaf.bodySz, leaf.sigType, der,
                FOURK_BUF, &caKey, NULL, &rng)), 0);

    /* Load the SHA-256 signed CA cert as a trust anchor and attempt
     * to verify the MD5-signed leaf: it must be rejected because
     * HashForSignature() now returns HASH_TYPE_E for MD5 in verify mode,
     * and wolfSSL_CertManagerVerifyBuffer() returns that error. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca_cert_der_2048,
                    sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
                    WOLFSSL_SUCCESS);

        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, derSz,
                    WOLFSSL_FILETYPE_ASN1),
                    WC_NO_ERR_TRACE(HASH_TYPE_E));
    }

cleanup:
    wolfSSL_CertManagerFree(cm);
    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (caKeyInit) wc_FreeRsaKey(&caKey);
    if (rngInit)   wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A PSS subject key under a non-PSS CA verifies; signatures outside the PSS
 * signer's key parameters fail. */
int test_wolfSSL_CertManager_RsaPssKeyParams(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_RSA) && defined(WC_RSA_PSS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(NO_ASN_TIME) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(NO_SHA256) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH) || \
     defined(OPENSSL_EXTRA))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    DecodedCert cert;
    byte*  pem = NULL;
    size_t pemSz = 0;
    byte   der[2048];
    int    derSz = 0;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
        WOLFSSL_SUCCESS);
    /* PSS key restricted to SHA-256, signed with sha256WithRSAEncryption. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
        "./certs/rsapss/client-rsapss-by-rsa.pem", WOLFSSL_FILETYPE_PEM),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
        "./certs/rsapss/root-rsapss.pem", NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
        "./certs/rsapss/ca-rsapss.pem", NULL), WOLFSSL_SUCCESS);
#if defined(HAVE_ECC) && defined(WOLFSSL_SHA384) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    /* Signed by ca-rsapss within its key's parameters, then with the hash,
     * the MGF hash and the salt length outside them. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
        "./certs/rsapss/ecc-leaf-rsapss.pem", WOLFSSL_FILETYPE_PEM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
        "./certs/rsapss/ecc-leaf-rsapss-sha384.pem", WOLFSSL_FILETYPE_PEM),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
        "./certs/rsapss/ecc-leaf-rsapss-mgf384.pem", WOLFSSL_FILETYPE_PEM),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
        "./certs/rsapss/ecc-leaf-rsapss-salt20.pem", WOLFSSL_FILETYPE_PEM),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_SMALL_CERT_VERIFY)
    /* wc_CheckCertSignature(), used by WOLFSSL_SMALL_CERT_VERIFY, rejects the
     * salt-20 leaf. */
    ExpectIntEQ(load_file("./certs/rsapss/ecc-leaf-rsapss-salt20.pem", &pem,
        &pemSz), 0);
    ExpectIntGT(derSz = wc_CertPemToDer(pem, (int)pemSz, der, (int)sizeof(der),
        CERT_TYPE), 0);
    ExpectIntEQ(wc_CheckCertSignature(der, (word32)derSz, NULL, cm),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    pem = NULL;
#endif
#endif /* HAVE_ECC && WOLFSSL_SHA384 && P-256 */
#ifdef HAVE_CRL
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
        "./certs/rsapss/crl-rsapss-salt20.pem", WOLFSSL_FILETYPE_PEM),
        WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
#endif
    wolfSSL_CertManagerFree(cm);

    /* A self-issued cert signed with a shorter salt than its own key allows
     * parses but is not self-signed; root-rsapss is. */
    ExpectIntEQ(load_file("./certs/rsapss/root-rsapss-self-salt20.pem", &pem,
        &pemSz), 0);
    ExpectIntGT(derSz = wc_CertPemToDer(pem, (int)pemSz, der, (int)sizeof(der),
        CERT_TYPE), 0);
    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    pem = NULL;
    wc_InitDecodedCert(&cert, der, (word32)derSz, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(cert.selfSigned, 0);
    wc_FreeDecodedCert(&cert);
    ExpectIntEQ(load_file("./certs/rsapss/root-rsapss.pem", &pem, &pemSz), 0);
    ExpectIntGT(derSz = wc_CertPemToDer(pem, (int)pemSz, der, (int)sizeof(der),
        CERT_TYPE), 0);
    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_InitDecodedCert(&cert, der, (word32)derSz, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(cert.selfSigned, 1);
    wc_FreeDecodedCert(&cert);
#endif
    return EXPECT_RESULT();
}

/* Regression: a Raw Public Key (RFC 7250), a bare SubjectPublicKeyInfo, has no
 * issuer and no signature, so it can never chain to a CA. With HAVE_RPK the
 * parser recognises it as a certificate form; it must not be reported as
 * verified by wolfSSL_CertManagerVerify(), whether or not a CA is loaded.
 * (RPK trust is established out of band in the TLS handshake only.) */
int test_wolfSSL_CertManagerRejectRPK(void)
{
    EXPECT_DECLS;
#if defined(HAVE_RPK) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_RSA)
    WOLFSSL_CERT_MANAGER* cm = NULL;
#ifdef WOLFSSL_PEM_TO_DER
    const char* caCert  = "./certs/ca-cert.pem";
#else
    const char* caCert  = "./certs/ca-cert.der";
#endif
    const char* rpkCert = "./certs/rpk/server-cert-rpk.der";
    const char* svrCert = "./certs/server-cert.der";

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    /* No trust anchor loaded. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, rpkCert, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    /* The CA that issued the X.509 form of the same key. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, caCert, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, svrCert, WOLFSSL_FILETYPE_ASN1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, rpkCert, WOLFSSL_FILETYPE_ASN1),
        WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_V_ERR_strings(void)
{
    EXPECT_DECLS;
#if !defined(NO_ERROR_STRINGS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(HAVE_WEBSERVER) || defined(HAVE_MEMCACHED))
    ExpectStrEQ(wolfSSL_ERR_reason_error_string(
        WOLFSSL_X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD),
        "format error in certificate's notBefore field");
    ExpectStrEQ(wolfSSL_ERR_reason_error_string(
        WOLFSSL_X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD),
        "format error in certificate's notAfter field");
#endif
    return EXPECT_RESULT();
}

/* Leaf must satisfy a grandparent CA's NCs even when its direct issuer
 * carries no constraints. */
int test_wolfSSL_CertManagerNameConstraint_valid_chain(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* root_cert =
        "./certs/test/nc-ancestor/00-root-cert.pem";
    const char* uri_permit_ca_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-cert.pem";
    const char* benign_sub_ca_cert =
        "./certs/test/nc-ancestor/02-benign-sub-ca-cert.pem";
    const char* valid_leaf_cert =
        "./certs/test/nc-ancestor/03-valid-leaf-cert.pem";
    const char* attacker_leaf_chain =
        "./certs/test/nc-ancestor/03-leaf-chain.pem";

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, root_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, uri_permit_ca_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, benign_sub_ca_cert, NULL),
                WOLFSSL_SUCCESS);

    /* Positive: leaf satisfies the grandparent permit. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, valid_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);

    /* Negative: leaf violates the grandparent permit. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, attacker_leaf_chain,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

/* Same-DN sibling without NCs is loaded alongside the strict CA. The
 * walk must use AKID->SKID, not a name-only lookup, to find the real
 * signer. */
int test_wolfSSL_CertManagerNameConstraint_skid_disambiguates(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* root_cert =
        "./certs/test/nc-ancestor/00-root-cert.pem";
    const char* permissive_cert =
        "./certs/test/nc-ancestor/00-uri-permit-ca-permissive-cert.pem";
    const char* strict_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-cert.pem";
    const char* benign_sub_ca_cert =
        "./certs/test/nc-ancestor/02-benign-sub-ca-cert.pem";
    const char* attacker_leaf_chain =
        "./certs/test/nc-ancestor/03-leaf-chain.pem";

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, root_cert, NULL),
                WOLFSSL_SUCCESS);
    /* Load permissive sibling first to favor a name-only lookup. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, permissive_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, strict_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, benign_sub_ca_cert, NULL),
                WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, attacker_leaf_chain,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

/* A self-issued CA delivered in the peer's chain is not a trust anchor, so
 * the walk continues to the constrained CA that signed it. */
int test_wolfSSL_CertManagerNameConstraint_selfissued_chain_ca(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* root_cert =
        "./certs/test/nc-ancestor/00-root-cert.pem";
    const char* strict_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-cert.pem";
    const char* selfissued_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-selfissued-cert.pem";
    const char* valid_leaf_cert =
        "./certs/test/nc-ancestor/03-selfissued-valid-leaf-cert.pem";
    const char* attacker_leaf_cert =
        "./certs/test/nc-ancestor/03-selfissued-leaf-cert.pem";
    byte* selfissued_buf = NULL;
    size_t selfissued_sz = 0;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, root_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, strict_cert, NULL),
                WOLFSSL_SUCCESS);

    /* Cached from a peer's chain rather than loaded by the application. */
    ExpectIntEQ(load_file(selfissued_cert, &selfissued_buf, &selfissued_sz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, selfissued_buf,
                (sword32)selfissued_sz, WOLFSSL_FILETYPE_PEM, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
                WOLFSSL_SUCCESS);

    /* Positive: leaf satisfies the constrained CA's permit. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, valid_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);

    /* Negative: leaf violates the constrained CA's permit. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, attacker_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    XFREE(selfissued_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA)) && \
    ((defined(WOLFSSL_AKID_NAME) && defined(WOLFSSL_ASN_TEMPLATE)) || \
     defined(WOLFSSL_ALLOW_AKID_SKID_MATCH))
/* Peer-chain CA issued by the strict CA; leaves must meet its constraints. */
static int test_nc_chain_ca_under_strict(const char* chain_ca_cert,
    const char* valid_leaf_cert, const char* attacker_leaf_cert)
{
    EXPECT_DECLS;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* chain_ca_buf = NULL;
    size_t chain_ca_sz = 0;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
                "./certs/test/nc-ancestor/00-root-cert.pem", NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
                "./certs/test/nc-ancestor/01-uri-permit-ca-cert.pem", NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(load_file(chain_ca_cert, &chain_ca_buf, &chain_ca_sz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, chain_ca_buf,
                (sword32)chain_ca_sz, WOLFSSL_FILETYPE_PEM, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
                WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, valid_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, attacker_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    XFREE(chain_ca_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

/* Chain CA whose AKID keyIdentifier matches no CA; its issuer is found only
 * by AKID issuer and serial. */
int test_wolfSSL_CertManagerNameConstraint_akid_name_chain_ca(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA)) && \
    defined(WOLFSSL_AKID_NAME) && defined(WOLFSSL_ASN_TEMPLATE)
    ExpectIntEQ(test_nc_chain_ca_under_strict(
                "./certs/test/nc-ancestor/02-akid-name-ca-cert.pem",
                "./certs/test/nc-ancestor/03-akid-name-valid-leaf-cert.pem",
                "./certs/test/nc-ancestor/03-akid-name-leaf-cert.pem"),
                TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* Chain CA whose AKID matches its issuer's SKID but whose issuer name does
 * not match the issuer's subject. */
int test_wolfSSL_CertManagerNameConstraint_akid_skid_chain_ca(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA)) && \
    defined(WOLFSSL_ALLOW_AKID_SKID_MATCH)
    ExpectIntEQ(test_nc_chain_ca_under_strict(
                "./certs/test/nc-ancestor/02-akid-skid-ca-cert.pem",
                "./certs/test/nc-ancestor/03-akid-skid-valid-leaf-cert.pem",
                "./certs/test/nc-ancestor/03-akid-skid-leaf-cert.pem"),
                TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A peer-supplied CA carrying the constrained CA's name, with no AKID key
 * identifier, resolves to itself by name. The walk must go on to the CA
 * that issued it. */
int test_wolfSSL_CertManagerNameConstraint_selfloop_chain_ca(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* root_cert =
        "./certs/test/nc-ancestor/00-root-cert.pem";
    const char* strict_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-cert.pem";
    const char* selfloop_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-selfloop-cert.pem";
    const char* valid_leaf_cert =
        "./certs/test/nc-ancestor/03-selfloop-valid-leaf-cert.pem";
    const char* attacker_leaf_cert =
        "./certs/test/nc-ancestor/03-selfloop-leaf-cert.pem";
    byte* selfloop_buf = NULL;
    size_t selfloop_sz = 0;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, root_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, strict_cert, NULL),
                WOLFSSL_SUCCESS);

    /* Shares the strict CA's name and table row, so a name lookup finds
     * it first. */
    ExpectIntEQ(load_file(selfloop_cert, &selfloop_buf, &selfloop_sz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, selfloop_buf,
                (sword32)selfloop_sz, WOLFSSL_FILETYPE_PEM, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
                WOLFSSL_SUCCESS);

    /* Positive: leaf within the strict CA's permit. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, valid_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);

    /* Negative: leaf violates the strict CA's permit. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, attacker_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));

    wolfSSL_CertManagerFree(cm);
    XFREE(selfloop_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Peer-chain CAs left cached after their root is unloaded. */
int test_wolfSSL_CertManagerNameConstraint_orphan_chain_ca(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(HAVE_ECC) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && !defined(NO_SHA256) && \
    !defined(NO_SKID) && defined(WOLFSSL_ALT_NAMES) && \
    (defined(WOLFSSL_PEM_TO_DER) || defined(OPENSSL_EXTRA))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* root_cert =
        "./certs/test/nc-ancestor/00-root-cert.pem";
    const char* strict_cert =
        "./certs/test/nc-ancestor/01-uri-permit-ca-cert.pem";
    const char* benign_sub_ca_cert =
        "./certs/test/nc-ancestor/02-benign-sub-ca-cert.pem";
    const char* valid_leaf_cert =
        "./certs/test/nc-ancestor/03-valid-leaf-cert.pem";
    byte* strict_buf = NULL;
    size_t strict_sz = 0;
    byte* sub_ca_buf = NULL;
    size_t sub_ca_sz = 0;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, root_cert, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(load_file(strict_cert, &strict_buf, &strict_sz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, strict_buf,
                (sword32)strict_sz, WOLFSSL_FILETYPE_PEM, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(load_file(benign_sub_ca_cert, &sub_ca_buf, &sub_ca_sz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, sub_ca_buf,
                (sword32)sub_ca_sz, WOLFSSL_FILETYPE_PEM, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
                WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, valid_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_USER_CA),
                WOLFSSL_SUCCESS);

    /* Issuer missing one level up, then two. */
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, benign_sub_ca_cert,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, valid_leaf_cert,
                WOLFSSL_FILETYPE_PEM),
                WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    wolfSSL_CertManagerFree(cm);
    XFREE(strict_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sub_ca_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_TRUST_PEER_CERT) && !defined(NO_ASN_TIME_CHECK) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
/* Before the validity period of certs/test/expired/expired-cert.pem */
static time_t test_trust_peer_early_time(time_t* t)
{
    time_t early = (time_t)1514764800; /* 2018-01-01 00:00:00 UTC */

    if (t != NULL)
        *t = early;

    return early;
}

static int test_trust_peer_date_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    if (store->error == WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED)
#else
    if (store->error == WC_NO_ERR_TRACE(ASN_AFTER_DATE_E))
#endif
        return 1;

    return preverify;
}
#endif

/* The validity period of a trusted peer cert is checked in the handshake */
int test_wolfSSL_trust_peer_cert_dates(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TRUST_PEER_CERT) && !defined(NO_ASN_TIME_CHECK) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    static const char* expiredCert = "certs/test/expired/expired-cert.pem";
    static const struct {
        int mode;
        VerifyCallback verifyCb;
        wc_time_cb timeCb;
        int err;
    } cases[] = {
        { WOLFSSL_VERIFY_PEER, NULL, NULL,
          WC_NO_ERR_TRACE(ASN_AFTER_DATE_E) },
        { WOLFSSL_VERIFY_PEER, NULL, test_trust_peer_early_time,
          WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E) },
        { WOLFSSL_VERIFY_NONE, NULL, NULL, 0 },
        { WOLFSSL_VERIFY_PEER, test_trust_peer_date_cb, NULL, 0 },
    };
    test_ssl_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    size_t i;
    int ret;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&h, 0, sizeof(h));
        ret = TEST_FAIL;

        /* the client loads no CA, only the pinned cert */
        test_ctx.c_cb.caPemFile = "";
        test_ctx.s_cb.certPemFile = expiredCert;
        test_ctx.s_cb.keyPemFile = "certs/server-key.pem";
        ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);

        /* VERIFY_NONE so the load does not reject the cert dates */
        wolfSSL_CTX_set_verify(test_ctx.c_ctx, WOLFSSL_VERIFY_NONE, NULL);
        ExpectIntEQ(wolfSSL_CTX_trust_peer_cert(test_ctx.c_ctx, expiredCert,
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        wolfSSL_set_verify(test_ctx.c_ssl, cases[i].mode, cases[i].verifyCb);

        if (EXPECT_SUCCESS()) {
            (void)wc_SetTimeCb(cases[i].timeCb);
            ret = test_ssl_memio_do_handshake(&test_ctx, 10, NULL);
            (void)wc_SetTimeCb(NULL);
        }

        if (cases[i].err == 0) {
            ExpectIntEQ(ret, TEST_SUCCESS);
        }
        else {
            ExpectIntNE(ret, TEST_SUCCESS);
            ExpectIntEQ(wolfSSL_get_error(test_ctx.c_ssl, 0), cases[i].err);
            ExpectIntEQ(wolfSSL_get_alert_history(test_ctx.s_ssl, &h),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(h.last_rx.code, certificate_expired);
        }

        test_ssl_memio_cleanup(&test_ctx);
    }
#endif
    return EXPECT_RESULT();
}

/* Decision-coverage drivers for the ssl_certman.c argument guards left
 * unpaired by the functional tests. The cert-manager helpers are
 * WOLFSSL_LOCAL, so this white-box test calls them directly. Each block
 * names the source line:condition it closes. */
int test_certman_decision_coverage(void)
{
    EXPECT_DECLS;
    /* Refs WOLFSSL_LOCAL certman fns, hidden from the .so - shared builds
     * compile this out; WOLFSSL_TEST_STATIC_BUILD is set for static-only
     * builds (configure) and by the MC/DC variant. */
#if defined(WOLFSSL_TEST_STATIC_BUILD) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && !defined(NO_CERTS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte hash[SIGNER_DIGEST_SIZE];
    Signer signer;
    Signer* hs = NULL;

    XMEMSET(hash, 0, sizeof(hash));
    XMEMSET(&signer, 0, sizeof(signer));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (EXPECT_SUCCESS())
        cm = ctx->cm;
    ExpectNotNull(cm);

    /* --- 2700:0/1 AlreadySigner: cm==NULL || hash==NULL ------------------ */
    (void)AlreadySigner(NULL, hash);
    (void)AlreadySigner(cm, NULL);
    (void)AlreadySigner(cm, hash);

    /* --- 2812:0/1 GetCA: cm==NULL || hash==NULL -------------------------- */
    (void)GetCA(NULL, hash);
    (void)GetCA(cm, NULL);
    (void)GetCA(cm, hash);

    /* --- 3037:0/1 AddSigner: cm==NULL || s==NULL ------------------------- */
    (void)AddSigner(NULL, &signer);
    (void)AddSigner(cm, NULL);
    /* The all-valid case inserts the Signer into the cm's CA table, which the
     * cm then owns and frees on ctx-free; use a heap Signer and remove it
     * before freeing so ownership stays clean. */
    if (EXPECT_SUCCESS())
        hs = (Signer*)XMALLOC(sizeof(Signer), cm->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (hs != NULL) {
        XMEMSET(hs, 0, sizeof(Signer));
        hs->type = WOLFSSL_USER_CA;
        (void)AddSigner(cm, hs);
        /* RemoveCA frees the signer it removes; no XFREE after it. */
        (void)RemoveCA(cm, hash, WOLFSSL_USER_CA);
    }

    /* --- 3352/3372:0/1 RemoveCA: cm==NULL || hash==NULL ------------------ */
    (void)RemoveCA(NULL, hash, WOLFSSL_USER_CA);
    (void)RemoveCA(cm, NULL, WOLFSSL_USER_CA);
    (void)RemoveCA(cm, hash, WOLFSSL_USER_CA);

    /* --- 3399:0/1/2 SetCAType: cm==NULL || hash==NULL || type range ------ */
    (void)SetCAType(NULL, hash, WOLFSSL_USER_CA);
    (void)SetCAType(cm, NULL, WOLFSSL_USER_CA);
    (void)SetCAType(cm, hash, WOLFSSL_USER_CA);
    (void)SetCAType(cm, hash, 0);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_MAC_TRUST_SETTINGS
/* Policy of a trust setting: none, for TLS server certificates, for TLS
 * client certificates, for another use, and a value that is not a policy. */
#define TEST_MAC_ANY        0
#define TEST_MAC_SRV        1
#define TEST_MAC_CLI        2
#define TEST_MAC_OTHER      3
#define TEST_MAC_BAD        4
#define TEST_MAC_SRV_ID     5
#define TEST_MAC_CLI_ID     6
/* Result of a trust setting, when not one of the system's values. */
#define TEST_MAC_NO_RESULT  (-1)
#define TEST_MAC_BAD_RESULT (-2)
#define TEST_MAC_ROOT       ((int)kSecTrustSettingsResultTrustRoot)
#define TEST_MAC_AS_ROOT    ((int)kSecTrustSettingsResultTrustAsRoot)
#define TEST_MAC_DENY       ((int)kSecTrustSettingsResultDeny)
#define TEST_MAC_UNSPEC     ((int)kSecTrustSettingsResultUnspecified)
/* Other usage constraints of a trust setting. */
#define TEST_MAC_HOST       0x01
#define TEST_MAC_APP        0x02
#define TEST_MAC_NO_SIGN    0x04
#define TEST_MAC_BAD_USE    0x08

typedef struct TestMacSetting {
    int policy;
    int result;
    int extra;
} TestMacSetting;

static void test_mac_setting_num(CFMutableDictionaryRef dict, CFStringRef key,
    SInt32 val)
{
    CFNumberRef num = CFNumberCreate(NULL, kCFNumberSInt32Type, &val);

    if (num != NULL) {
        CFDictionarySetValue(dict, key, num);
        CFRelease(num);
    }
}

/* Add the usage constraints dictionary of a trust setting to an array. */
static void test_mac_setting_add(CFMutableArrayRef settings,
    const TestMacSetting* setting)
{
    SecPolicyRef policy = NULL;
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    if (dict != NULL) {
        if (setting->policy == TEST_MAC_SRV) {
            policy = SecPolicyCreateSSL(true, NULL);
        }
        else if (setting->policy == TEST_MAC_CLI) {
            policy = SecPolicyCreateSSL(false, NULL);
        }
        else if (setting->policy == TEST_MAC_SRV_ID) {
            policy = SecPolicyCreateWithProperties(
                CFSTR("1.2.840.113635.100.1.3.1"), NULL);
            /* The identifier of a side is not known before macOS 15.4. */
            if (policy == NULL) {
                policy = SecPolicyCreateSSL(true, NULL);
            }
        }
        else if (setting->policy == TEST_MAC_CLI_ID) {
            policy = SecPolicyCreateWithProperties(
                CFSTR("1.2.840.113635.100.1.3.2"), NULL);
            if (policy == NULL) {
                policy = SecPolicyCreateSSL(false, NULL);
            }
        }
        else if (setting->policy == TEST_MAC_OTHER) {
            policy = SecPolicyCreateBasicX509();
        }
        else if (setting->policy == TEST_MAC_BAD) {
            CFDictionarySetValue(dict, kSecTrustSettingsPolicy, CFSTR("ssl"));
        }
        if (policy != NULL) {
            CFDictionarySetValue(dict, kSecTrustSettingsPolicy, policy);
            CFRelease(policy);
        }

        if (setting->result == TEST_MAC_BAD_RESULT) {
            CFDictionarySetValue(dict, kSecTrustSettingsResult, CFSTR("1"));
        }
        else if (setting->result != TEST_MAC_NO_RESULT) {
            test_mac_setting_num(dict, kSecTrustSettingsResult,
                (SInt32)setting->result);
        }

        if (setting->extra & TEST_MAC_HOST) {
            CFDictionarySetValue(dict, kSecTrustSettingsPolicyString,
                CFSTR("www.example.com"));
        }
        if (setting->extra & TEST_MAC_APP) {
            CFDictionarySetValue(dict, kSecTrustSettingsApplication,
                CFSTR("application"));
        }
        if (setting->extra & TEST_MAC_NO_SIGN) {
            test_mac_setting_num(dict, kSecTrustSettingsKeyUsage,
                (SInt32)kSecTrustSettingsKeyUseSignature);
        }
        if (setting->extra & TEST_MAC_BAD_USE) {
            CFDictionarySetValue(dict, kSecTrustSettingsKeyUsage, CFSTR("8"));
        }

        CFArrayAppendValue(settings, dict);
        CFRelease(dict);
    }
}
#endif

/* The trust settings of the user, admin and system domains decide whether a
 * certificate is loaded as a root for the peers that a context verifies. */
int test_wolfSSL_mac_trust_settings(void)
{
    EXPECT_DECLS;
#if defined(TEST_MAC_TRUST_SETTINGS) && defined(WOLFSSL_SYS_CA_CERTS) && \
    defined(__APPLE__) && defined(HAVE_SECURITY_SECTRUSTSETTINGS_H) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    static const struct {
        /* Settings in each domain, or -1 for a domain that has none. */
        int cnt[3];
        TestMacSetting setting[3][2];
        /* Whether a root for a client, a server and an either side context. */
        int client;
        int server;
        int either;
    } cases[] = {
        /* No usage constraints is a root for every use. */
        { {  0, -1, -1 }, { { { 0, 0, 0 } } }, 1, 1, 1 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_NO_RESULT, 0 } } },
          1, 1, 1 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          1, 1, 1 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_AS_ROOT, 0 } } },
          1, 1, 1 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_DENY, 0 } } },
          0, 0, 0 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_UNSPEC, 0 } } },
          0, 0, 0 },
        /* A client verifies server certificates and a server verifies client
         * certificates. Either side contexts verify both. */
        { {  1, -1, -1 }, { { { TEST_MAC_SRV, TEST_MAC_ROOT, 0 } } },
          1, 0, 0 },
        { {  1, -1, -1 }, { { { TEST_MAC_CLI, TEST_MAC_ROOT, 0 } } },
          0, 1, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_SRV, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_CLI, TEST_MAC_AS_ROOT, 0 } } },
          1, 1, 1 },
        { {  2, -1, -1 }, { { { TEST_MAC_SRV, TEST_MAC_DENY, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          0, 1, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_CLI, TEST_MAC_DENY, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          1, 0, 0 },
        /* A policy made from the identifier of a side is for that side. */
        { {  1, -1, -1 }, { { { TEST_MAC_SRV_ID, TEST_MAC_ROOT, 0 } } },
          1, 0, 0 },
        { {  1, -1, -1 }, { { { TEST_MAC_CLI_ID, TEST_MAC_ROOT, 0 } } },
          0, 1, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_SRV_ID, TEST_MAC_DENY, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          0, 1, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_CLI_ID, TEST_MAC_DENY, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          1, 0, 0 },
        { {  1,  1,  0 }, { { { TEST_MAC_SRV_ID, TEST_MAC_DENY, 0 } },
                            { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          0, 1, 0 },
        { {  1,  1,  0 }, { { { TEST_MAC_CLI_ID, TEST_MAC_DENY, 0 } },
                            { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          1, 0, 0 },
        /* Settings combine in any order: a denial wins, then a root. */
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_ANY, TEST_MAC_DENY, 0 } } },
          0, 0, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_DENY, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          0, 0, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_UNSPEC, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          1, 1, 1 },
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_ANY, TEST_MAC_UNSPEC, 0 } } },
          1, 1, 1 },
        /* Settings for other uses neither trust nor deny. */
        { {  1, -1, -1 }, { { { TEST_MAC_OTHER, TEST_MAC_ROOT, 0 } } },
          0, 0, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_OTHER, TEST_MAC_DENY, 0 },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          1, 1, 1 },
        { {  1, -1, -1 }, { { { TEST_MAC_SRV, TEST_MAC_ROOT,
                                TEST_MAC_HOST } } },
          0, 0, 0 },
        /* A denial for a host name or application is taken for every peer,
         * and a root for one for none. */
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_DENY, TEST_MAC_HOST },
                              { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } } },
          0, 0, 0 },
        { {  1, -1,  0 }, { { { TEST_MAC_ANY, TEST_MAC_DENY,
                                TEST_MAC_HOST } } },
          0, 0, 0 },
        { {  1, -1,  0 }, { { { TEST_MAC_ANY, TEST_MAC_DENY,
                                TEST_MAC_APP } } },
          0, 0, 0 },
        { {  1, -1,  0 }, { { { TEST_MAC_SRV, TEST_MAC_DENY,
                                TEST_MAC_HOST } } },
          0, 1, 0 },
        { {  1, -1,  0 }, { { { TEST_MAC_OTHER, TEST_MAC_DENY,
                                TEST_MAC_HOST } } },
          1, 1, 1 },
        { {  1, -1,  0 }, { { { TEST_MAC_ANY, TEST_MAC_DENY,
                                TEST_MAC_HOST | TEST_MAC_NO_SIGN } } },
          1, 1, 1 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT,
                                TEST_MAC_APP } } },
          0, 0, 0 },
        { {  1, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT,
                                TEST_MAC_NO_SIGN } } },
          0, 0, 0 },
        /* A setting that can't be read denies. */
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_BAD, TEST_MAC_ROOT, 0 } } },
          0, 0, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_BAD, TEST_MAC_ROOT,
                                TEST_MAC_HOST } } },
          0, 0, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_OTHER, TEST_MAC_BAD_RESULT, 0 } } },
          0, 0, 0 },
        { {  2, -1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 },
                              { TEST_MAC_OTHER, TEST_MAC_ROOT,
                                TEST_MAC_BAD_USE } } },
          0, 0, 0 },
        /* The first domain with a setting that applies overrides the rest. */
        { { -1, -1, -1 }, { { { 0, 0, 0 } } }, 0, 0, 0 },
        { { -1, -1,  0 }, { { { 0, 0, 0 } } }, 1, 1, 1 },
        { {  1, -1,  0 }, { { { TEST_MAC_ANY, TEST_MAC_DENY, 0 } } },
          0, 0, 0 },
        { { -1,  1,  0 }, { { { 0, 0, 0 } },
                            { { TEST_MAC_ANY, TEST_MAC_DENY, 0 } } },
          0, 0, 0 },
        { {  1,  1, -1 }, { { { TEST_MAC_ANY, TEST_MAC_ROOT, 0 } },
                            { { TEST_MAC_ANY, TEST_MAC_DENY, 0 } } },
          1, 1, 1 },
        { {  1, -1,  0 }, { { { TEST_MAC_OTHER, TEST_MAC_DENY, 0 } } },
          1, 1, 1 },
        { {  1, -1,  0 }, { { { TEST_MAC_ANY, TEST_MAC_UNSPEC, 0 } } },
          1, 1, 1 },
        { {  1,  1,  0 }, { { { TEST_MAC_SRV, TEST_MAC_ROOT, 0 } },
                            { { TEST_MAC_ANY, TEST_MAC_DENY, 0 } } },
          1, 0, 0 },
        { {  1,  1,  0 }, { { { TEST_MAC_SRV, TEST_MAC_DENY, 0 } },
                            { { TEST_MAC_CLI, TEST_MAC_DENY, 0 } } },
          0, 0, 0 }
    };
    const void* settings[3];
    CFMutableArrayRef domain;
    CFMutableArrayRef notSettings = NULL;
    size_t i;
    int d;
    int j;

    for (i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        for (d = 0; d < 3; d++) {
            domain = NULL;
            if (cases[i].cnt[d] >= 0) {
                ExpectNotNull(domain = CFArrayCreateMutable(NULL, 0,
                    &kCFTypeArrayCallBacks));
            }
            for (j = 0; (domain != NULL) && (j < cases[i].cnt[d]); j++) {
                test_mac_setting_add(domain, &cases[i].setting[d][j]);
            }
            if (domain != NULL) {
                ExpectIntEQ((int)CFArrayGetCount(domain), cases[i].cnt[d]);
            }
            settings[d] = domain;
        }

        ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 3,
            WOLFSSL_CLIENT_END), cases[i].client);
        ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 3,
            WOLFSSL_SERVER_END), cases[i].server);
        ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 3,
            WOLFSSL_NEITHER_END), cases[i].either);
        if (EXPECT_FAIL()) {
            fprintf(stderr, "trust settings case %d failed\n", (int)i);
            i = sizeof(cases) / sizeof(*cases);
        }

        for (d = 0; d < 3; d++) {
            if (settings[d] != NULL) {
                CFRelease((CFTypeRef)settings[d]);
            }
        }
    }

    /* No settings, and things that are not settings, are not trust. */
    ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(NULL, 3,
        WOLFSSL_CLIENT_END), 0);
    ExpectNotNull(notSettings = CFArrayCreateMutable(NULL, 0,
        &kCFTypeArrayCallBacks));
    settings[0] = notSettings;
    settings[1] = NULL;
    settings[2] = NULL;
    ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 0,
        WOLFSSL_CLIENT_END), 0);
    ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 3,
        WOLFSSL_CLIENT_END), 1);
    if (notSettings != NULL) {
        CFArrayAppendValue(notSettings, CFSTR("setting"));
    }
    ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 3,
        WOLFSSL_CLIENT_END), 0);
    settings[0] = CFSTR("settings");
    settings[2] = notSettings;
    ExpectIntEQ(wolfSSL_local_MacTrustSettingsIsRoot(settings, 3,
        WOLFSSL_CLIENT_END), 0);
    if (notSettings != NULL) {
        CFRelease(notSettings);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && \
    ((defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
      !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && \
      !defined(WOLFSSL_NO_CLIENT_AUTH) && \
      !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
      (defined(WOLFSSL_PEM_TO_DER) || defined(USE_WINDOWS_API) || \
       defined(PERSIST_CERT_CACHE) || \
       (defined(__APPLE__) && defined(HAVE_SECURITY_SECTRUSTSETTINGS_H) && \
        !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)))) || \
     (defined(USE_WINDOWS_API) && defined(HAVE_ECC)))
/* Count the CAs of a certificate manager with a side limit, or all for -1. */
static int test_cm_ca_count(WOLFSSL_CERT_MANAGER* cm, int noSides)
{
    int cnt = 0;
    int i;
    Signer* s;

    for (i = 0; (cm != NULL) && (i < CA_TABLE_SIZE); i++) {
        for (s = cm->caTable[i]; s != NULL; s = s->next) {
            if ((noSides < 0) || (SIGNER_NO_SIDES(s) == noSides)) {
                cnt++;
            }
        }
    }

    return cnt;
}

#endif

#if defined(WOLFSSL_SYS_CA_CERTS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
/* Limit every CA of a certificate manager to the sides given. */
static void test_cm_ca_limit(WOLFSSL_CERT_MANAGER* cm, byte noSides)
{
    int i;
    Signer* s;

    for (i = 0; (cm != NULL) && (i < CA_TABLE_SIZE); i++) {
        for (s = cm->caTable[i]; s != NULL; s = s->next) {
            WOLFSSL_ATOMIC_STORE(s->sysCaNoSides, noSides);
        }
    }
}

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT) && \
    defined(HAVE_ECC)
/* The CA at a position in the order the table is walked. */
static Signer* test_cm_ca_at(WOLFSSL_CERT_MANAGER* cm, int n)
{
    int i;
    Signer* s;

    for (i = 0; (cm != NULL) && (i < CA_TABLE_SIZE); i++) {
        for (s = cm->caTable[i]; s != NULL; s = s->next) {
            if (n-- == 0) {
                return s;
            }
        }
    }
    return NULL;
}
#endif

#ifdef WOLFSSL_PEM_TO_DER
static int test_sys_ca_cb_calls = 0;

static void test_sys_ca_cache_cb(unsigned char* der, int sz, int type)
{
    (void)der;
    (void)sz;
    (void)type;
    test_sys_ca_cb_calls++;
}
#endif

#if defined(OPENSSL_EXTRA) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT)
/* Accept the peer whatever the verification found. */
static int test_sys_ca_accept_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    return 1;
}
#endif

#ifdef OPENSSL_ALL
/* Leave the verification to X509_verify_cert(). */
static int test_sys_ca_verify_cert_cb(WOLFSSL_X509_STORE_CTX* store, void* arg)
{
    (void)arg;
    return wolfSSL_X509_verify_cert(store);
}
#endif
#endif

/* A connection does not anchor to a CA that system trust limits to the other
 * side, and a CA added from a chain keeps the limit of its issuer. */
int test_wolfSSL_sys_ca_side_switch(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx = NULL;
    int side;
    int runs = 2;
    int i;
    int err;
#ifdef WOLFSSL_PEM_TO_DER
    int cnt = 0;
#endif

#ifdef OPENSSL_ALL
    /* Again with a cert verify callback that uses X509_verify_cert(). */
    runs = 4;
#endif
    for (i = 0; i < runs; i++) {
        side = ((i & 1) == 0) ? WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile,
            NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    #ifdef WOLFSSL_TRUST_PEER_CERT
        /* The CA, not a trusted peer, is to verify the client. */
        ExpectIntEQ(wolfSSL_CTX_Unload_trust_peers(ctx_s), WOLFSSL_SUCCESS);
    #endif
        if (ctx_s != NULL) {
            /* The server verifies clients: only a server's CA is usable.
             * That verifiers with no side can't use it makes no difference. */
            test_cm_ca_limit(ctx_s->cm, WOLFSSL_CA_NO_SIDE |
                ((side == WOLFSSL_SERVER_END) ? WOLFSSL_CA_CLIENT_SIDE :
                WOLFSSL_CA_SERVER_SIDE));
        }
    #ifdef OPENSSL_ALL
        if (i >= 2) {
            wolfSSL_CTX_set_cert_verify_callback(ctx_s,
                test_sys_ca_verify_cert_cb, NULL);
        }
    #endif
        if (side == WOLFSSL_SERVER_END) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            /* As if the server had no such CA. */
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            if (i < 2) {
                err = wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR);
                ExpectTrue((err == WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)) ||
                    (err == WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E)));
            }
        }
        if (EXPECT_FAIL()) {
            fprintf(stderr, "side switch run %d failed\n", i);
        }
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
        ssl_c = NULL;
        ssl_s = NULL;
        ctx_c = NULL;
        ctx_s = NULL;
    }

#if defined(OPENSSL_EXTRA) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT)
    /* A client accepted by a callback has no chain to a CA for clients. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, test_sys_ca_accept_cb);
#ifdef WOLFSSL_TRUST_PEER_CERT
    ExpectIntEQ(wolfSSL_CTX_Unload_trust_peers(ctx_s), WOLFSSL_SUCCESS);
#endif
    if (ctx_s != NULL) {
        test_cm_ca_limit(ctx_s->cm, WOLFSSL_CA_SERVER_SIDE);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNull(wolfSSL_get0_verified_chain(ssl_s));
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL;
    ssl_s = NULL;
    ctx_c = NULL;
    ctx_s = NULL;
#endif

#ifdef WOLFSSL_PEM_TO_DER
    /* The intermediate CAs of the client's chain are kept for servers only. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, caCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_c,
        "./certs/intermediate/client-chain.pem"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
#ifdef WOLFSSL_TRUST_PEER_CERT
    ExpectIntEQ(wolfSSL_CTX_Unload_trust_peers(ctx_s), WOLFSSL_SUCCESS);
#endif
    if (ctx_s != NULL) {
        test_cm_ca_limit(ctx_s->cm, WOLFSSL_CA_CLIENT_SIDE);
        cnt = test_cm_ca_count(ctx_s->cm, -1);
    }
    test_sys_ca_cb_calls = 0;
    wolfSSL_CTX_SetCACb(ctx_s, test_sys_ca_cache_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ctx_s != NULL) {
        ExpectIntEQ(test_cm_ca_count(ctx_s->cm, -1), cnt + 2);
        ExpectIntEQ(test_cm_ca_count(ctx_s->cm, WOLFSSL_CA_CLIENT_SIDE),
            cnt + 2);
    }
    /* The application hears of a CA with a side limit too. */
    ExpectIntEQ(test_sys_ca_cb_calls, 2);
    /* Trusting the root again lifts its limit; the chain CAs keep theirs. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, caCertFile, NULL),
        WOLFSSL_SUCCESS);
    if (ctx_s != NULL) {
        ExpectIntEQ(test_cm_ca_count(ctx_s->cm, WOLFSSL_CA_CLIENT_SIDE),
            cnt + 1);
    }
    /* A chain through the root lets its own connection use them, but leaves
     * their limit, here one that denies servers, to the others. */
    if (ctx_s != NULL) {
        test_cm_ca_limit(ctx_s->cm, WOLFSSL_CA_SERVER_SIDE);
    }
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, caCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    ssl_c = NULL;
    ssl_s = NULL;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_c,
        "./certs/intermediate/client-chain.pem"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ctx_s != NULL) {
        ExpectIntEQ(test_cm_ca_count(ctx_s->cm, WOLFSSL_CA_SERVER_SIDE),
            cnt + 1);
    }
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL;
    ssl_s = NULL;
    ctx_c = NULL;
    ctx_s = NULL;
#endif

#if defined(USE_WINDOWS_API) || \
    (defined(__APPLE__) && defined(HAVE_SECURITY_SECTRUSTSETTINGS_H) && \
     !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION))
    /* A client context anchors to no system root that clients may not use;
     * it keeps a root trusted only for servers with no side allowed. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (wolfSSL_CTX_load_system_CA_certs(ctx) == WOLFSSL_SUCCESS) {
        ExpectIntGT(test_cm_ca_count(ctx->cm, -1), 0);
        ExpectIntEQ(test_cm_ca_count(ctx->cm, 0) +
            test_cm_ca_count(ctx->cm, WOLFSSL_CA_SERVER_SIDE) +
            test_cm_ca_count(ctx->cm,
                WOLFSSL_CA_CLIENT_SIDE | WOLFSSL_CA_NO_SIDE),
            test_cm_ca_count(ctx->cm, -1));
    }
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
    /* With no fixed side, a verifier that does not know its side can't use a
     * root trusted for one. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_method()));
    if (wolfSSL_CTX_load_system_CA_certs(ctx) == WOLFSSL_SUCCESS) {
        ExpectIntGT(test_cm_ca_count(ctx->cm, -1), 0);
        ExpectIntEQ(test_cm_ca_count(ctx->cm, 0) +
            test_cm_ca_count(ctx->cm,
                WOLFSSL_CA_CLIENT_SIDE | WOLFSSL_CA_NO_SIDE) +
            test_cm_ca_count(ctx->cm,
                WOLFSSL_CA_SERVER_SIDE | WOLFSSL_CA_NO_SIDE),
            test_cm_ca_count(ctx->cm, -1));
    }
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif
#endif
    (void)ctx;
#endif
    return EXPECT_RESULT();
}

/* A CA limited to one side does not verify for a verifier that does not know
 * its side when it was loaded for both, and saved CAs keep their limit. */
int test_wolfSSL_sys_ca_no_side(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    static const struct {
        byte noSides;
        int expected;
    } cases[] = {
        { 0, WOLFSSL_SUCCESS },
        { WOLFSSL_CA_SERVER_SIDE, WOLFSSL_SUCCESS },
        { WOLFSSL_CA_CLIENT_SIDE, WOLFSSL_SUCCESS },
        { WOLFSSL_CA_SERVER_SIDE | WOLFSSL_CA_NO_SIDE,
          WC_NO_ERR_TRACE(ASN_NO_SIGNER_E) },
        { WOLFSSL_CA_CLIENT_SIDE | WOLFSSL_CA_NO_SIDE,
          WC_NO_ERR_TRACE(ASN_NO_SIGNER_E) },
    };
    WOLFSSL_CTX* ctx = NULL;
    size_t i;
#if defined(HAVE_CRL) || defined(HAVE_OCSP)
    WOLFSSL_CERT_MANAGER* cm = NULL;
#endif
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT)
    WOLFSSL_STACK* sk = NULL;
#ifdef HAVE_ECC
    Signer* first = NULL;
    Signer* s = NULL;
    const byte* der = NULL;
    int derSz = 0;
#endif
#endif
#ifdef PERSIST_CERT_CACHE
    WOLFSSL_CTX* restored = NULL;
    byte* cache = NULL;
    int cacheSz = 0;
    int used = 0;
    int cnt = 0;
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx, caCertFile, NULL),
        WOLFSSL_SUCCESS);
#if defined(HAVE_CRL) || defined(HAVE_OCSP)
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, caCertFile, NULL),
        WOLFSSL_SUCCESS);
#endif
#ifdef HAVE_CRL
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.pem",
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#endif
#ifdef HAVE_OCSP
    ExpectIntEQ(wolfSSL_CertManagerEnableOCSP(cm, 0), WOLFSSL_SUCCESS);
#endif
    for (i = 0; (ctx != NULL) && (i < XELEM_CNT(cases)); i++) {
        test_cm_ca_limit(ctx->cm, cases[i].noSides);
        ExpectIntEQ(wolfSSL_CertManagerVerify(ctx->cm, svrCertFile,
            CERT_FILETYPE), cases[i].expected);
    #if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT)
        /* A copy can't keep the limit, so only a CA that its own context
         * trusts is given out. */
        sk = wolfSSL_CertManagerGetCerts(ctx->cm);
        ExpectIntEQ((sk == NULL) ? 0 : wolfSSL_sk_X509_num(sk),
            ((cases[i].noSides & WOLFSSL_CA_NO_SIDE) == 0) ? 1 : 0);
        wolfSSL_sk_X509_pop_free(sk, NULL);
        sk = NULL;
    #endif
    #if defined(HAVE_CRL) || defined(HAVE_OCSP)
        /* A revocation check only looks the issuer up. */
        test_cm_ca_limit(cm, cases[i].noSides);
    #endif
    #ifdef HAVE_CRL
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
    #endif
    #ifdef HAVE_OCSP
        ExpectIntEQ(wolfSSL_CertManagerCheckOCSP(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
    #endif
    #ifdef PERSIST_CERT_CACHE
        cnt = test_cm_ca_count(ctx->cm, -1);
        ExpectIntGT(cacheSz = wolfSSL_CTX_get_cert_cache_memsize(ctx), 0);
        ExpectNotNull(cache = (byte*)XMALLOC((size_t)cacheSz, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(wolfSSL_CTX_memsave_cert_cache(ctx, cache, cacheSz,
            &used), WOLFSSL_SUCCESS);
        ExpectIntEQ(used, cacheSz);
        ExpectNotNull(restored = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
        ExpectIntEQ(wolfSSL_CTX_memrestore_cert_cache(restored, cache,
            cacheSz), WOLFSSL_SUCCESS);
        if (restored != NULL) {
            ExpectIntEQ(test_cm_ca_count(restored->cm, cases[i].noSides), cnt);
            ExpectIntEQ(test_cm_ca_count(restored->cm, -1), cnt);
            ExpectIntEQ(wolfSSL_CertManagerVerify(restored->cm, svrCertFile,
                CERT_FILETYPE), cases[i].expected);
        }
        wolfSSL_CTX_free(restored);
        restored = NULL;
        XFREE(cache, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        cache = NULL;
    #endif
    }
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT) && \
    defined(HAVE_ECC)
    /* With the first CA walked barred, the one given out is the other. */
    if (ctx != NULL) {
        test_cm_ca_limit(ctx->cm, 0);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx, caEccCertFile,
            NULL), WOLFSSL_SUCCESS);
        ExpectNotNull(first = test_cm_ca_at(ctx->cm, 0));
        ExpectNotNull(s = test_cm_ca_at(ctx->cm, 1));
        if ((first != NULL) && (s != NULL)) {
            WOLFSSL_ATOMIC_STORE(first->sysCaNoSides,
                WOLFSSL_CA_SERVER_SIDE | WOLFSSL_CA_NO_SIDE);
        }
        ExpectNotNull(sk = wolfSSL_CertManagerGetCerts(ctx->cm));
    }
    ExpectIntEQ(wolfSSL_sk_X509_num(sk), 1);
    ExpectNotNull(der = wolfSSL_X509_get_der(wolfSSL_sk_X509_value(sk, 0),
        &derSz));
    if (EXPECT_SUCCESS() && (s != NULL)) {
        ExpectIntEQ(derSz, (int)s->derCert->length);
        ExpectBufEQ(der, s->derCert->buffer, s->derCert->length);
    }
    wolfSSL_sk_X509_pop_free(sk, NULL);
#endif
#if defined(HAVE_CRL) || defined(HAVE_OCSP)
    wolfSSL_CertManagerFree(cm);
#endif
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A CA barred for the verifier does not hide another CA of the same name and
 * key that it may use, for a certificate with no authority key identifier. */
int test_wolfSSL_sys_ca_same_name(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SKID) && \
    defined(WOLFSSL_PEM_TO_DER) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH) || \
     defined(OPENSSL_EXTRA)) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    /* The intermediate carries no authority key identifier. */
    const char* rootFile =
        "./certs/intermediate/untrusted_anchor/root-ca-cert.pem";
    const char* interFile =
        "./certs/intermediate/untrusted_anchor/int-ca-cert.pem";
    static const struct {
        byte firstNoSides;
        byte copyNoSides;
        int expected;
    } cases[] = {
        { 0, 0, WOLFSSL_SUCCESS },
        { WOLFSSL_CA_SERVER_SIDE | WOLFSSL_CA_NO_SIDE, 0, WOLFSSL_SUCCESS },
        { WOLFSSL_CA_SERVER_SIDE | WOLFSSL_CA_NO_SIDE,
          WOLFSSL_CA_SERVER_SIDE | WOLFSSL_CA_NO_SIDE,
          WC_NO_ERR_TRACE(ASN_NO_SIGNER_E) },
    };
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_CERT_MANAGER* other = NULL;
    Signer* first = NULL;
    Signer* copy = NULL;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT)
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509* inter = NULL;
    WOLFSSL_X509* issuer = NULL;
#endif
    size_t i;
    int row;

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT)
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectNotNull(inter = wolfSSL_X509_load_certificate_file(interFile,
        WOLFSSL_FILETYPE_PEM));
    /* Only then is the issuer looked up by name. */
    ExpectIntEQ((inter == NULL) ? -1 : (int)inter->authKeyIdSet, 0);
    if (store != NULL) {
        cm = store->cm;
    }
#else
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
#endif
    ExpectNotNull(other = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, rootFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(other, rootFile, NULL),
        WOLFSSL_SUCCESS);
    /* Walked after the root, its copy stands in for a root of the same name
     * and key under another key identifier. */
    for (row = 0; (cm != NULL) && (row < CA_TABLE_SIZE); row++) {
        if (cm->caTable[row] != NULL) {
            first = cm->caTable[row];
        }
    }
    for (row = 0; (first != NULL) && (other != NULL) && (copy == NULL) &&
            (row < CA_TABLE_SIZE); row++) {
        copy = other->caTable[row];
        if (copy != NULL) {
            other->caTable[row] = copy->next;
            copy->subjectKeyIdHash[0] ^= 1;
            copy->next = first->next;
            first->next = copy;
        }
    }
    ExpectNotNull(copy);

    for (i = 0; (copy != NULL) && (i < XELEM_CNT(cases)); i++) {
        WOLFSSL_ATOMIC_STORE(first->sysCaNoSides, cases[i].firstNoSides);
        WOLFSSL_ATOMIC_STORE(copy->sysCaNoSides, cases[i].copyNoSides);
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, interFile,
            WOLFSSL_FILETYPE_PEM), cases[i].expected);
    #if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT)
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, inter, NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_get1_issuer(&issuer, ctx, inter),
            (cases[i].expected == WOLFSSL_SUCCESS) ? WOLFSSL_SUCCESS :
            WOLFSSL_FAILURE);
        wolfSSL_X509_free(issuer);
        issuer = NULL;
        wolfSSL_X509_STORE_CTX_free(ctx);
        ctx = NULL;
    #endif
    }

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT)
    wolfSSL_X509_free(inter);
    wolfSSL_X509_STORE_free(store);
#else
    wolfSSL_CertManagerFree(cm);
#endif
    wolfSSL_CertManagerFree(other);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SKID) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && defined(WOLFSSL_PEM_TO_DER) && \
    (!defined(WOLFSSL_X509_TINY) || \
     defined(WOLFSSL_X509_TINY_NAME_CONSTRAINTS)) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH) || \
     defined(OPENSSL_EXTRA)) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
/* Verify the intermediate chain with its root barred as rootNoSides and a
 * constrained, cross-signed copy of the root, made from ncFile, after it. */
static int test_sys_ca_nc_cross_copy(const char* ncFile, byte rootNoSides,
    int expected)
{
    EXPECT_DECLS;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_CERT_MANAGER* other = NULL;
    Signer* root = NULL;
    Signer* copy = NULL;
    int row;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectNotNull(other = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(other, ncFile, NULL),
        WOLFSSL_SUCCESS);
    for (row = 0; (cm != NULL) && (row < CA_TABLE_SIZE); row++) {
        if (cm->caTable[row] != NULL) {
            root = cm->caTable[row];
        }
    }
    for (row = 0; (root != NULL) && (other != NULL) && (copy == NULL) &&
            (row < CA_TABLE_SIZE); row++) {
        copy = other->caTable[row];
        if (copy != NULL) {
            other->caTable[row] = copy->next;
            /* The root's name and key identifier, but issued by another CA. */
            XMEMCPY(copy->subjectKeyIdHash, root->subjectKeyIdHash,
                SIGNER_DIGEST_SIZE);
            XMEMCPY(copy->subjectNameHash, root->subjectNameHash,
                SIGNER_DIGEST_SIZE);
            copy->selfSigned = 0;
            copy->next = root->next;
            root->next = copy;
        }
    }
    ExpectNotNull(copy);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
        "./certs/intermediate/ca-int-cert.pem", NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
        "./certs/intermediate/ca-int2-cert.pem", NULL), WOLFSSL_SUCCESS);
    if (root != NULL) {
        WOLFSSL_ATOMIC_STORE(root->sysCaNoSides, rootNoSides);
    }
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
        "./certs/intermediate/server-int-cert.pem", WOLFSSL_FILETYPE_PEM),
        expected);

    wolfSSL_CertManagerFree(other);
    wolfSSL_CertManagerFree(cm);
    return EXPECT_RESULT();
}
#endif

/* A root barred for the verifier does not end the walk of name constraints
 * in place of a copy of it that another CA issued with constraints. */
int test_wolfSSL_sys_ca_nc_barred_root(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SKID) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && defined(WOLFSSL_PEM_TO_DER) && \
    (!defined(WOLFSSL_X509_TINY) || \
     defined(WOLFSSL_X509_TINY_NAME_CONSTRAINTS)) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH) || \
     defined(OPENSSL_EXTRA)) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    /* Permits only email addresses under wolfssl.com, not the leaf's. */
    const char* ncEmail = "./certs/test/cert-ext-nc.pem";
    /* Permits C=US, which the leaf's subject is in. */
    const char* ncDir = "./certs/test/cert-ext-ndir.pem";

    /* The root may be used and ends the walk. */
    ExpectIntEQ(test_sys_ca_nc_cross_copy(ncEmail, 0, WOLFSSL_SUCCESS),
        TEST_SUCCESS);
    ExpectIntEQ(test_sys_ca_nc_cross_copy(ncEmail,
        WOLFSSL_CA_CLIENT_SIDE, WOLFSSL_SUCCESS), TEST_SUCCESS);
    /* Barred, its copy's constraints apply. */
    ExpectIntEQ(test_sys_ca_nc_cross_copy(ncEmail,
        WOLFSSL_CA_CLIENT_SIDE | WOLFSSL_CA_NO_SIDE,
        WC_NO_ERR_TRACE(ASN_NAME_INVALID_E)), TEST_SUCCESS);
    ExpectIntEQ(test_sys_ca_nc_cross_copy(ncDir,
        WOLFSSL_CA_CLIENT_SIDE | WOLFSSL_CA_NO_SIDE, WOLFSSL_SUCCESS),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_SYS_CA_CERTS) && defined(USE_WINDOWS_API) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && defined(HAVE_ECC)
/* Certificates of a test store. */
#define TEST_WIN_RSA    0x1
#define TEST_WIN_ECC    0x2
/* No test store. */
#define TEST_WIN_NONE   (-1)
/* Uses Windows allows the RSA root: any, none, or the TLS ones listed. */
#define TEST_WIN_USE_ANY     0
#define TEST_WIN_USE_NONE    1
#define TEST_WIN_USE_SERVER  2
#define TEST_WIN_USE_CLIENT  3
#define TEST_WIN_USE_BOTH    4
#define TEST_WIN_USE_OTHER   5
#define TEST_WIN_USE_ANY_EKU 6
/* Side of the test context. */
#define TEST_WIN_CLIENT      0
#define TEST_WIN_SERVER      1
#define TEST_WIN_NEITHER     2

/* Restrict the uses Windows allows a certificate of a store.
 * Returns 1 on success and 0 on failure. */
static int test_win_cert_set_use(PCCERT_CONTEXT cert, int use)
{
    int ret = 1;
    LPSTR ids[2];
    CERT_ENHKEY_USAGE usage;

    usage.cUsageIdentifier = 0;
    usage.rgpszUsageIdentifier = ids;
    if ((use == TEST_WIN_USE_SERVER) || (use == TEST_WIN_USE_BOTH)) {
        ids[usage.cUsageIdentifier++] = (LPSTR)szOID_PKIX_KP_SERVER_AUTH;
    }
    if ((use == TEST_WIN_USE_CLIENT) || (use == TEST_WIN_USE_BOTH)) {
        ids[usage.cUsageIdentifier++] = (LPSTR)szOID_PKIX_KP_CLIENT_AUTH;
    }
    if (use == TEST_WIN_USE_OTHER) {
        ids[usage.cUsageIdentifier++] = (LPSTR)szOID_PKIX_KP_CODE_SIGNING;
    }
    if (use == TEST_WIN_USE_ANY_EKU) {
        ids[usage.cUsageIdentifier++] = (LPSTR)szOID_ANY_ENHANCED_KEY_USAGE;
    }
    if ((use != TEST_WIN_USE_ANY) &&
            ((cert == NULL) || !CertSetEnhancedKeyUsage(cert, &usage))) {
        ret = 0;
    }

    return ret;
}

/* Make a certificate store in memory that holds the certificates asked for. */
static int test_win_store_new(HCERTSTORE* store, int certs, const byte* rsa,
    size_t rsaSz, const byte* ecc, size_t eccSz, int rsaUse, int eccUse)
{
    EXPECT_DECLS;
    PCCERT_CONTEXT cert = NULL;

    ExpectNotNull(*store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0,
        NULL));
    if ((certs & TEST_WIN_RSA) != 0) {
        ExpectTrue(CertAddEncodedCertificateToStore(*store, X509_ASN_ENCODING,
            rsa, (DWORD)rsaSz, CERT_STORE_ADD_ALWAYS, &cert));
        ExpectIntEQ(test_win_cert_set_use(cert, rsaUse), 1);
        if (cert != NULL) {
            (void)CertFreeCertificateContext(cert);
        }
    }
    if ((certs & TEST_WIN_ECC) != 0) {
        cert = NULL;
        ExpectTrue(CertAddEncodedCertificateToStore(*store, X509_ASN_ENCODING,
            ecc, (DWORD)eccSz, CERT_STORE_ADD_ALWAYS, &cert));
        ExpectIntEQ(test_win_cert_set_use(cert, eccUse), 1);
        if (cert != NULL) {
            (void)CertFreeCertificateContext(cert);
        }
    }

    return EXPECT_RESULT();
}
#endif

/* Only the certificates of a Windows trust anchor store that are not in the
 * store of distrusted certificates, and that Windows allows to verify the TLS
 * peers of the context's side, are loaded. */
int test_wolfSSL_win_store_certs(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && defined(USE_WINDOWS_API) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && defined(HAVE_ECC)
    static const struct {
        /* Certificates in the trust anchor store. */
        int roots;
        /* Certificates in the store of distrusted certificates. */
        int disallowed;
        /* Certificates expected to be loaded. */
        int trusted;
        /* Uses Windows allows the RSA root. */
        int rsaUse;
        /* Side of the context. */
        int side;
    } cases[] = {
        { TEST_WIN_RSA | TEST_WIN_ECC, TEST_WIN_NONE,
          TEST_WIN_RSA | TEST_WIN_ECC, TEST_WIN_USE_ANY, 0 },
        { TEST_WIN_RSA | TEST_WIN_ECC, 0, TEST_WIN_RSA | TEST_WIN_ECC,
          TEST_WIN_USE_ANY, 0 },
        { TEST_WIN_RSA | TEST_WIN_ECC, TEST_WIN_ECC, TEST_WIN_RSA,
          TEST_WIN_USE_ANY, 0 },
        { TEST_WIN_RSA | TEST_WIN_ECC, TEST_WIN_RSA, TEST_WIN_ECC,
          TEST_WIN_USE_ANY, 0 },
        { TEST_WIN_ECC, TEST_WIN_RSA, TEST_WIN_ECC, TEST_WIN_USE_ANY, 0 },
        { TEST_WIN_ECC, TEST_WIN_ECC, 0, TEST_WIN_USE_ANY, 0 },
        { TEST_WIN_RSA | TEST_WIN_ECC, TEST_WIN_RSA | TEST_WIN_ECC, 0,
          TEST_WIN_USE_ANY, 0 },
        { 0, TEST_WIN_NONE, 0, TEST_WIN_USE_ANY, 0 },
        /* A root Windows disabled or limited to other uses is not loaded;
         * one for the other side is kept, but not as an anchor. */
        { TEST_WIN_RSA | TEST_WIN_ECC, 0, TEST_WIN_ECC, TEST_WIN_USE_NONE, 0 },
        { TEST_WIN_RSA | TEST_WIN_ECC, 0, TEST_WIN_ECC, TEST_WIN_USE_OTHER,
          0 },
        { TEST_WIN_RSA, 0, 0, TEST_WIN_USE_NONE, 0 },
        /* A client verifies servers and a server verifies clients. */
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_SERVER, 0 },
        { TEST_WIN_RSA, 0, 0, TEST_WIN_USE_CLIENT, 0 },
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_BOTH, 0 },
    #ifndef NO_WOLFSSL_SERVER
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_CLIENT, 1 },
        { TEST_WIN_RSA, 0, 0, TEST_WIN_USE_SERVER, 1 },
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_ANY, 1 },
        { TEST_WIN_RSA, 0, 0, TEST_WIN_USE_NONE, 1 },
    #endif
    #if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
        /* With no fixed side, a root trusted for either is loaded. */
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_SERVER,
          TEST_WIN_NEITHER },
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_CLIENT,
          TEST_WIN_NEITHER },
        { TEST_WIN_RSA, 0, TEST_WIN_RSA, TEST_WIN_USE_BOTH,
          TEST_WIN_NEITHER },
        { TEST_WIN_RSA, 0, 0, TEST_WIN_USE_OTHER, TEST_WIN_NEITHER },
    #endif
    };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    HCERTSTORE roots = NULL;
    HCERTSTORE disallowed = NULL;
    byte* rsa = NULL;
    byte* ecc = NULL;
    size_t rsaSz = 0;
    size_t eccSz = 0;
    byte loaded = 0;
    byte noSides;
    BOOL closed;
    int i;

    ExpectIntEQ(load_file("./certs/ca-cert.der", &rsa, &rsaSz), 0);
    ExpectIntEQ(load_file("./certs/ca-ecc-cert.der", &ecc, &eccSz), 0);

    for (i = 0; EXPECT_SUCCESS() && (i < (int)XELEM_CNT(cases)); i++) {
    #ifndef NO_WOLFSSL_SERVER
        if (cases[i].side == TEST_WIN_SERVER) {
            ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
        }
        else
    #endif
    #if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
        if (cases[i].side == TEST_WIN_NEITHER) {
            ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_method()));
        }
        else
    #endif
        {
            ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        }
        ExpectIntEQ(test_win_store_new(&roots, cases[i].roots, rsa, rsaSz,
            ecc, eccSz, cases[i].rsaUse, TEST_WIN_USE_ANY), TEST_SUCCESS);
        if (cases[i].disallowed != TEST_WIN_NONE) {
            ExpectIntEQ(test_win_store_new(&disallowed, cases[i].disallowed,
                rsa, rsaSz, ecc, eccSz, TEST_WIN_USE_ANY, TEST_WIN_USE_ANY),
                TEST_SUCCESS);
        }

        loaded = 0;
        ExpectIntEQ(wolfSSL_local_WinLoadStoreCerts(ctx, roots, disallowed,
            &loaded), 1);
        ExpectIntEQ(loaded, cases[i].trusted != 0);

        ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(ctx));
        /* A root trusted for one side is limited to it. */
        noSides = 0;
        if (cases[i].rsaUse == TEST_WIN_USE_SERVER) {
            noSides = WOLFSSL_CA_SERVER_SIDE;
        }
        else if (cases[i].rsaUse == TEST_WIN_USE_CLIENT) {
            noSides = WOLFSSL_CA_CLIENT_SIDE;
        }
        if ((noSides != 0) && ((cases[i].side == TEST_WIN_NEITHER) ||
                ((cases[i].trusted & TEST_WIN_RSA) == 0))) {
            noSides |= WOLFSSL_CA_NO_SIDE;
        }
        ExpectIntEQ(test_cm_ca_count(cm, 0),
            test_cm_ca_count(cm, -1) - ((noSides != 0) ? 1 : 0));
        if (noSides != 0) {
            ExpectIntEQ(test_cm_ca_count(cm, noSides), 1);
        }
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, "./certs/server-cert.der",
            WOLFSSL_FILETYPE_ASN1),
            (((cases[i].trusted & TEST_WIN_RSA) != 0) &&
                ((noSides & WOLFSSL_CA_NO_SIDE) == 0)) ? WOLFSSL_SUCCESS :
            WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, "./certs/server-ecc.der",
            WOLFSSL_FILETYPE_ASN1),
            ((cases[i].trusted & TEST_WIN_ECC) != 0) ? WOLFSSL_SUCCESS :
            WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
        if (EXPECT_FAIL()) {
            fprintf(stderr, "Windows store case %d failed\n", i);
        }

        /* Closed whether or not an expectation failed. */
        if (disallowed != NULL) {
            closed = CertCloseStore(disallowed, 0);
            disallowed = NULL;
            ExpectTrue(closed);
        }
        if (roots != NULL) {
            closed = CertCloseStore(roots, 0);
            roots = NULL;
            ExpectTrue(closed);
        }
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }

    /* Any use allows both sides. The ECC root has no EKU extension: with one,
     * Windows would allow only the uses both it and the property list. */
    for (i = 0; EXPECT_SUCCESS() && (i < 2); i++) {
    #ifndef NO_WOLFSSL_SERVER
        if (i == 1) {
            ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
        }
        else
    #endif
        {
            ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        }
        ExpectIntEQ(test_win_store_new(&roots, TEST_WIN_ECC, rsa, rsaSz, ecc,
            eccSz, TEST_WIN_USE_ANY, TEST_WIN_USE_ANY_EKU), TEST_SUCCESS);
        loaded = 0;
        ExpectIntEQ(wolfSSL_local_WinLoadStoreCerts(ctx, roots, NULL,
            &loaded), 1);
        ExpectIntEQ(loaded, 1);
        ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(ctx));
        ExpectIntEQ(test_cm_ca_count(cm, 0), 1);
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, "./certs/server-ecc.der",
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (roots != NULL) {
            closed = CertCloseStore(roots, 0);
            roots = NULL;
            ExpectTrue(closed);
        }
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }

    /* Nothing is loaded without a context, a store or a result. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(test_win_store_new(&roots, TEST_WIN_RSA, rsa, rsaSz, ecc,
        eccSz, TEST_WIN_USE_ANY, TEST_WIN_USE_ANY), TEST_SUCCESS);
    loaded = 0;
    ExpectIntEQ(wolfSSL_local_WinLoadStoreCerts(NULL, roots, NULL, &loaded),
        0);
    ExpectIntEQ(wolfSSL_local_WinLoadStoreCerts(ctx, NULL, NULL, &loaded), 0);
    ExpectIntEQ(wolfSSL_local_WinLoadStoreCerts(ctx, roots, NULL, NULL), 0);
    ExpectIntEQ(loaded, 0);
    if (roots != NULL) {
        closed = CertCloseStore(roots, 0);
        ExpectTrue(closed);
    }
    wolfSSL_CTX_free(ctx);

    XFREE(rsa, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ecc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertAlgorithmErrors(void)
{
    EXPECT_DECLS;
#if defined(WC_RSA_PSS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CM_VERIFY) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_SMALL_CERT_VERIFY)) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* der = NULL;
    size_t sz = 0;
    int err = WC_NO_ERR_TRACE(ASN_SIGALG_PARAMS_MISMATCH_E);

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(load_file("./certs/rsapss/server-rsapss.der", &der, &sz), 0);
    /* Change the outer saltLength, then remove that optional field.
     * Exercise both equal-length and different-length parameter sets. */
    ExpectIntGT((int)sz, 1036);
    if (EXPECT_SUCCESS()) {
        int i;
        ExpectIntEQ(der[1033], ASN_INTEGER);
        ExpectIntEQ(der[1035], 32);
        ExpectIntEQ(der[1036], ASN_BIT_STRING);
        for (i = 0; i < 2 && EXPECT_SUCCESS(); i++) {
            if (i == 0)
                der[1035] = 31;
            else {
                /* Shorten the certificate, AlgorithmIdentifier and PSS
                 * SEQUENCEs by the five bytes of [2] EXPLICIT INTEGER. */
                XMEMMOVE(der + 1031, der + 1036, sz - 1036);
                sz -= 5;
                der[2] = (byte)((sz - 4) >> 8);
                der[3] = (byte)(sz - 4);
                der[970] -= 5;
                der[983] -= 5;
            }
            ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)sz,
                WOLFSSL_FILETYPE_ASN1), err);
            ExpectIntEQ(wc_CheckCertSigPubKey(der, (word32)sz, NULL, der,
                (word32)sz, RSAk), err);
            ExpectIntEQ(wc_CheckCertSignature(der, (word32)sz, NULL, cm), err);
        }
    }
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    der = NULL;
    err = WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E);
    ExpectIntEQ(load_file("./certs/test/cert-detail/rsa-sigalg-params.der",
        &der, &sz), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)sz,
            WOLFSSL_FILETYPE_ASN1), err);
        ExpectIntEQ(wc_CheckCertSigPubKey(der, (word32)sz, NULL, der,
            (word32)sz, RSAk), err);
        ExpectIntEQ(wc_CheckCertSignature(der, (word32)sz, NULL, cm), err);
    }
    /* The fixture has an empty outer SEQUENCE and an inner NULL.
     * Insert a content byte into each NULL in turn. */
    ExpectIntEQ((int)sz, 1263);
    if (EXPECT_SUCCESS()) {
        byte invalid[1264];
        int inner;
        der[1000] = ASN_TAG_NULL;
        for (inner = 0; inner <= 1 && EXPECT_SUCCESS(); inner++) {
            int pos = inner ? 31 : 1002;
            ExpectIntEQ(der[pos - 2], ASN_TAG_NULL);
            ExpectIntEQ(der[pos - 1], 0);
            XMEMCPY(invalid, der, pos);
            invalid[pos] = 0;
            XMEMCPY(invalid + pos + 1, der + pos, sz - pos);
            invalid[3]++;
            if (inner)
                invalid[7]++;
            invalid[pos - 14]++;
            invalid[pos - 1] = 1;
            ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, invalid,
                sizeof(invalid), WOLFSSL_FILETYPE_ASN1), err);
            ExpectIntEQ(wc_CheckCertSigPubKey(invalid, sizeof(invalid), NULL,
                invalid, sizeof(invalid), RSAk), err);
            ExpectIntEQ(wc_CheckCertSignature(invalid, sizeof(invalid),
                NULL, cm), err);
        }
    }
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

/* The specific certificate parse codes are returned in every build. */
int test_wolfSSL_CertParseError(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
#ifdef WOLFSSL_ASN_TEMPLATE
#ifdef HAVE_ED25519
        {
            byte* der = NULL;
            size_t sz = 0;

            /* Ed25519 omits algorithm parameters. Empty Validity and
             * adjust the outer certificate and TBSCertificate lengths. */
            ExpectIntEQ(load_file("./certs/ed25519/ca-ed25519.der", &der,
                &sz), 0);
            ExpectIntGT((int)sz, 216);
            if (EXPECT_SUCCESS()) {
                word16 tbsLen;
                ato16(der + 6, &tbsLen);
                ExpectIntEQ(der[185], 30);
                der[185] = 0;
                XMEMMOVE(der + 186, der + 216, sz - 216);
                c16toa((word16)(sz - 34), der + 2);
                c16toa((word16)(tbsLen - 30), der + 6);
                ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der,
                    (long)sz - 30, WOLFSSL_FILETYPE_ASN1),
                    WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E));
            }
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/serial-empty.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SERIAL_E));
#ifndef NO_RSA
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/subject-malformed.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(SUBJECT_E));
#endif
#if defined(HAVE_ECC) && !defined(WOLFSSL_ECC_SIGALG_PARAMS_NULL_ALLOWED)
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/ecc-sigalg-null.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
#endif
#ifdef WC_RSA_PSS
#ifndef NO_RSA
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/rsa-sigalg-params.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
#endif
#ifdef HAVE_ECC
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/ecc-sigalg-params.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
#endif
#endif
#endif /* WOLFSSL_ASN_TEMPLATE */
#ifndef NO_RSA
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/validity-extra.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E));
#if !defined(WOLFSSL_NO_ASN_STRICT) && !defined(WOLFSSL_PYTHON) && \
    !defined(WOLFSSL_ASN_ALLOW_0_SERIAL)
        /* Both parsers reject a zero serial under the strict serial policy. */
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/serial-zero.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SERIAL_E));
#endif
        /* certs/server-cert.der with the notBefore tag changed from
         * UTCTime to PrintableString. Both parsers reject a validity time
         * whose tag is not a time tag with the validity field error. The
         * time tag check inside CheckDate() classifies it as ASN_TIME_E,
         * but neither certificate path surfaces that internal code. */
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/time-bad-tag.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E));
        {
            byte* der = NULL;
            size_t sz = 0;
            /* The commonName attribute OIDs in issuer and subject. */
            static const int offsets[] = { 127, 307 };
            static const int errors[] = { ISSUER_E, SUBJECT_E };
            size_t i;

            ExpectIntEQ(load_file("./certs/server-cert.der", &der, &sz), 0);
#ifdef WOLFSSL_ASN_TEMPLATE
            /* An invalid NULL length fails before Validity is reached. */
            ExpectIntGT((int)sz, 30);
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(der[30], 0);
                der[30] = 1;
                ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)sz,
                    WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
                der[30] = 0;
            }
#endif
            for (i = 0; i < XELEM_CNT(offsets) && EXPECT_SUCCESS(); i++) {
                ExpectIntGT((int)sz, offsets[i]);
                if (!EXPECT_SUCCESS())
                    break;
                ExpectIntEQ(der[offsets[i]], ASN_OBJECT_ID);
                der[offsets[i]] = ASN_INTEGER;
                ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)sz,
                    WOLFSSL_FILETYPE_ASN1), errors[i]);
                der[offsets[i]] = ASN_OBJECT_ID;
#ifdef WOLFSSL_ASN_TEMPLATE
                /* Extend the commonName over all but the final two bytes
                 * of the name, leaving an empty SET as the last RDN. */
                ExpectIntGT((int)sz, offsets[i] + 55);
                if (EXPECT_SUCCESS()) {
                    byte* rdn = der + offsets[i] - 4;
                    byte saved[60];

                    XMEMCPY(saved, rdn, sizeof(saved));
                    rdn[1] += 32;
                    rdn[3] += 32;
                    rdn[10] += 32;
                    XMEMSET(rdn + 26, 'a', 32);
                    rdn[58] = ASN_SET | ASN_CONSTRUCTED;
                    rdn[59] = 0;
                    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der,
                        (long)sz, WOLFSSL_FILETYPE_ASN1), errors[i]);
                    /* Also truncate a second attribute in the same SET. */
                    rdn[1] += 2;
                    rdn[58] = ASN_SEQUENCE | ASN_CONSTRUCTED;
                    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der,
                        (long)sz, WOLFSSL_FILETYPE_ASN1), errors[i]);
                    XMEMCPY(rdn, saved, sizeof(saved));
                }
#endif
            }
#if !defined(NO_ASN_TIME) && !defined(NO_ASN_TIME_CHECK)
            /* The two UTCTime values end in Z. A malformed value must
             * fail parsing before clock comparison or signature checking. */
            for (i = 199; i <= 214 && EXPECT_SUCCESS(); i += 15) {
                ExpectIntGT((int)sz, (int)i);
                if (!EXPECT_SUCCESS())
                    break;
                ExpectIntEQ(der[i], 'Z');
                der[i] = 'X';
                ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)sz,
                    WOLFSSL_FILETYPE_ASN1),
                        WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E));
                der[i] = 'Z';
            }
#endif
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif
        wolfSSL_CertManagerFree(cm);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_TEST_STATIC_BUILD) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
#define TEST_TLS_VERIFY_OVERRIDE
static int tlsOverrideCalls;

static int tlsOverrideAccept(int ok, WOLFSSL_X509_STORE_CTX* ctx)
{
    (void)ctx;
    if (!ok)
        tlsOverrideCalls++;
    return 1;
}
#endif

/* The extra callback option changes reporting. The TLS override rules
 * for an intermediate certificate apply with either setting. */
int test_wolfSSL_TlsVerifyOverride(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS_VERIFY_OVERRIDE
    WOLFSSL_CERT_MANAGER* cm = NULL;
    ProcPeerCertArgs args;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        wolfSSL_CertManagerSetVerify(cm, tlsOverrideAccept);
        XMEMSET(&args, 0, sizeof(args));
        args.certIdx = 1;
        tlsOverrideCalls = 0;
        ExpectIntEQ(DoVerifyCallback(cm, NULL, WC_NO_ERR_TRACE(ASN_SIG_OID_E),
            &args), WC_NO_ERR_TRACE(ASN_SIG_OID_E));
        ExpectIntEQ(tlsOverrideCalls, 1);
        ExpectIntEQ(DoVerifyCallback(cm, NULL,
            WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E), &args), 0);
        ExpectIntEQ(tlsOverrideCalls, 2);
        wolfSSL_CertManagerFree(cm);
    }
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
/* Detail the verify callback reads for one certificate check. */
static struct {
    int calls;
    int ok;
    int overridable;
    int accept;
    int err;
    int dateWaived;
} verifyDetail;

static int verifyDetailCb(int ok, WOLFSSL_X509_STORE_CTX* ctx)
{
    verifyDetail.calls++;
    verifyDetail.ok = ok;
    verifyDetail.err = wolfSSL_X509_STORE_CTX_get_error(ctx);
    verifyDetail.overridable =
        wolfSSL_X509_STORE_CTX_get_error_overridable(ctx);
    if (verifyDetail.accept)
        return 1;
    return ok;
}

/* The date case is the only caller. A PQC-only build has no RSA or ECC
 * certificate to expire, and a build with no PEM decoder or no certificate
 * time check has no date case, so this function stays out of those builds. */
#if !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_ASN_TIME) && \
    !defined(NO_ASN_TIME_CHECK) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
static time_t verifyDetailBeforeStart(time_t* t)
{
    time_t now = (time_t)1609459200; /* 2021-01-01, before the test cert. */

    if (t != NULL)
        *t = now;
    return now;
}

static time_t verifyDetailAfterExpiry(time_t* t)
{
    time_t now = (time_t)2145916800; /* 2038-01-01, after the test cert. */

    if (t != NULL)
        *t = now;
    return now;
}
#endif
#endif

int test_wolfSSL_CertVerifyDetail(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
    WOLFSSL_CERT_MANAGER* cm = NULL;

    XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL)
        wolfSSL_CertManagerSetVerify(cm, verifyDetailCb);

#ifdef WOLFSSL_TEST_STATIC_BUILD
    /* Use the TLS dispatcher with a CM callback that always accepts. */
    if (cm != NULL) {
        ProcPeerCertArgs args;

        XMEMSET(&args, 0, sizeof(args));
        verifyDetail.accept = 1;
        ExpectIntEQ(DoVerifyCallback(cm, NULL, WC_NO_ERR_TRACE(PSS_SALTLEN_E),
            &args), WC_NO_ERR_TRACE(PSS_SALTLEN_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.overridable, 0);
        ExpectIntEQ(DoVerifyCallback(cm, NULL, WC_NO_ERR_TRACE(BAD_STATE_E),
            &args), WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(verifyDetail.overridable, 0);
        ExpectIntEQ(DoVerifyCallback(cm, NULL,
            WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E), &args), 0);
        ExpectIntEQ(verifyDetail.overridable, 1);
        ExpectIntEQ(DoVerifyCallback(cm, NULL,
            WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH), &args), 0);
        ExpectIntEQ(verifyDetail.overridable, 1);
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
    }
#endif

    /* An empty serial, a bad subject, and extra validity content each
     * return their own code. The field says which part failed. Returning
     * ok keeps the failure. The template parser records the field. */
#ifdef WOLFSSL_ASN_TEMPLATE
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/serial-empty.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SERIAL_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#ifndef NO_RSA
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/subject-malformed.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(SUBJECT_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
    /* Two valid times and one extra value. The extra value is inside
     * validity, so the field is validity. */
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/validity-extra.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#endif
    /* A wrong extension OID tag returns before the OID bytes are stored.
     * The fixture key is RSA. This case runs when RSA is present. */
#ifndef NO_RSA
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/ext-bad-oid-tag.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_OBJECT_ID_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#endif /* NO_RSA */
    /* ECDSA and EdDSA reject a NULL after the signature algorithm.
     * WOLFSSL_ECC_SIGALG_PARAMS_NULL_ALLOWED accepts that NULL. */
#if defined(HAVE_ECC) && !defined(WOLFSSL_ECC_SIGALG_PARAMS_NULL_ALLOWED)
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/ecc-sigalg-null.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#endif
    /* A SEQUENCE parameter is rejected on an algorithm that is not RSA-PSS.
     * The template item exists when RSA-PSS is built. */
#ifdef WC_RSA_PSS
#ifndef NO_RSA
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/rsa-sigalg-params.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#endif
#ifdef HAVE_ECC
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/ecc-sigalg-params.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#endif
#endif /* WC_RSA_PSS */
#endif /* WOLFSSL_ASN_TEMPLATE */
    /* The mismatch certificate is RSA. Without RSA the key fails first. */
#ifndef NO_RSA
    if (cm != NULL) {
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm,
            "./certs/test/cert-detail/sigalg-mismatch.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_OID_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
#endif

    /* Returning ok keeps the date failure. Returning non-zero accepts it.
     * Apple native validation uses the system trust store, so this CA is
     * absent there. A build with no RSA uses the ECC certificate. */
#if !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_ASN_TIME) && \
    !defined(NO_ASN_TIME_CHECK) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    if (cm != NULL) {
#ifndef NO_RSA
        const char* caCert = "./certs/ca-cert.pem";
        const char* peerCert = "./certs/server-cert.pem";
#else
        const char* caCert = "./certs/ca-ecc-cert.pem";
        const char* peerCert = "./certs/server-ecc.pem";
#endif
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, caCert, NULL),
            WOLFSSL_SUCCESS);
#ifndef NO_RSA
        {
            byte* der = NULL;
            size_t sz = 0;

            ExpectIntEQ(load_file("./certs/server-cert.der", &der, &sz), 0);
            ExpectIntGT((int)sz, 214);
            if (EXPECT_SUCCESS()) {
                XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
                verifyDetail.accept = 1;
                der[214] = 'X'; /* Malformed notAfter. */
                ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)sz,
                    WOLFSSL_FILETYPE_ASN1),
                        WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E));
                ExpectIntEQ(verifyDetail.calls, 1);
                ExpectIntEQ(verifyDetail.overridable, 0);
            }
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif
        ExpectIntEQ(wc_SetTimeCb(verifyDetailBeforeStart), 0);
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, peerCert,
            WOLFSSL_FILETYPE_PEM), WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.overridable, 1);

        ExpectIntEQ(wc_SetTimeCb(verifyDetailAfterExpiry), 0);

        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, peerCert,
            WOLFSSL_FILETYPE_PEM), WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 1);

        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        verifyDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerVerify(cm, peerCert,
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 1);

        wc_SetTimeCb(NULL);
    }
#endif

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
    defined(WOLFSSL_PEM_TO_DER) && defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
#if defined(OPENSSL_ALL) && defined(WOLFSSL_ASN_TEMPLATE)
static int verifyDetailContextCb(WOLFSSL_X509_STORE_CTX* store, void* arg)
{
    (void)arg;
    return verifyDetailCb(0, store);
}
#endif

#if !defined(NO_ASN_TIME) && !defined(NO_ASN_TIME_CHECK) && !defined(NO_RSA)
static int verifyDetailWaiveDate(int ok, WOLFSSL_X509_STORE_CTX* ctx)
{
    int err = wolfSSL_X509_STORE_CTX_get_error(ctx);

#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    if (err == WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID) {
#else
    if (err == WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E)) {
#endif
        verifyDetail.dateWaived++;
        return 1;
    }
    return verifyDetailCb(ok, ctx);
}
#endif

static int verifyDetailDepth0(WOLFSSL_CTX* ctx)
{
    wolfSSL_CTX_set_verify_depth(ctx, 0);
    return TEST_SUCCESS;
}
#endif

/* The chain, key-size, empty Certificate, and chain-length conditions. */
int test_wolfSSL_CertVerifyDetail_tls(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && defined(WOLFSSL_PEM_TO_DER) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
    /* Apple native validation uses the system trust store for this chain.
     * These cases check wolfSSL's own verifier. */
#ifndef WOLFSSL_APPLE_NATIVE_CERT_VALIDATION
    struct {
        const char* file;
        int minRsa;
        int depth0;
        int error;
        int overridable;
    } cases[] = {
        /* The peer sent the issuer. That certificate is not a CA. */
        { "./certs/test/cert-detail/chain-signer-not-ca.pem", 0, 0,
          WC_NO_ERR_TRACE(NOT_CA_ERROR), 1 },
#if MAX_CHAIN_DEPTH >= 3
        /* Reverse traversal sees the matching non-CA first, then an
         * unrelated non-CA before the leaf. Keep both identities. */
        { "./certs/test/cert-detail/chain-two-non-ca.pem", 0, 0,
          WC_NO_ERR_TRACE(NOT_CA_ERROR), 1 },
#endif
#if !defined(NO_SKID) && !defined(NO_SHA) && !defined(WC_ASN_HASH_SHA256)
        /* The leaf AKID identifies the public key of the non-CA issuer. */
        { "./certs/test/cert-detail/chain-no-skid.pem", 0, 0,
          WC_NO_ERR_TRACE(NOT_CA_ERROR), 1 },
#endif
        /* Same issuer name, another key. The leaf names the other key,
         * so this stays a missing signer. */
        { "./certs/test/cert-detail/chain-same-name-other-key.pem", 0, 0,
          WC_NO_ERR_TRACE(ASN_NO_SIGNER_E), 1 },
#ifndef ALLOW_INVALID_CERTSIGN
        /* The issuer is a CA and its key usage omits keyCertSign.
         * ALLOW_INVALID_CERTSIGN accepts this certificate. The return
         * does not accept this failure. */
        { "./certs/test/cert-detail/chain-signer-no-certsign.pem", 0, 0,
          WC_NO_ERR_TRACE(NOT_CA_ERROR), 0 },
#endif
#ifdef WOLFSSL_ASN_TEMPLATE
        /* The issuer name does not decode. The callback still runs.
         * The return does not accept the parse failure. */
        { "./certs/test/cert-detail/chain-subject-malformed.pem", 0, 0,
          WC_NO_ERR_TRACE(SUBJECT_E), 0 },
#endif
        /* Every key is 2048 bits. Ask for more. The CA is checked first. */
        { "./certs/test/cert-detail/chain-good.pem", 4096, 0,
          WC_NO_ERR_TRACE(RSA_KEY_SIZE_E), 1 },
    #if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
        { "./certs/test/cert-detail/chain-good.pem", 0, 1,
          WC_NO_ERR_TRACE(MAX_CHAIN_ERROR), 1 },
    #endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        test_ssl_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        test_ctx.s_cb.certPemFile = cases[i].file;
        test_ctx.s_cb.keyPemFile = "./certs/server-key.pem";
        if (cases[i].depth0)
            test_ctx.c_cb.ctx_ready = verifyDetailDepth0;
        ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
        if (test_ctx.c_ssl != NULL) {
            wolfSSL_set_verify(test_ctx.c_ssl, WOLFSSL_VERIFY_PEER,
                verifyDetailCb);
            if (cases[i].minRsa != 0) {
                ExpectIntEQ(wolfSSL_SetMinRsaKey_Sz(test_ctx.c_ssl,
                    (short)cases[i].minRsa), WOLFSSL_SUCCESS);
            }
        }
        if (test_ctx.s_ssl != NULL)
            wolfSSL_set_verify(test_ctx.s_ssl, WOLFSSL_VERIFY_NONE, NULL);
        if (EXPECT_SUCCESS()) {
            ExpectIntNE(test_ssl_memio_do_handshake(&test_ctx, 10, NULL),
                TEST_SUCCESS);
        }
        /* A successful intermediate may be reported too. The failure is
         * the last call. */
        ExpectIntGT(verifyDetail.calls, 0);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, cases[i].overridable);
        if (test_ctx.c_ssl != NULL) {
            ExpectIntEQ(wolfSSL_get_error(test_ctx.c_ssl, 0),
                cases[i].error);
        }
        if (cases[i].error == WC_NO_ERR_TRACE(NOT_CA_ERROR)) {
#ifndef OPENSSL_COMPATIBLE_DEFAULTS
            ExpectIntEQ(verifyDetail.err, cases[i].error);
#else
            ExpectIntEQ(verifyDetail.err, WOLFSSL_X509_V_ERR_INVALID_CA);
#endif
        }
        if (cases[i].error == WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)) {
            /* The callback sees the missing signer. OpenSSL-compatible
             * defaults store the matching X509 error instead. */
#ifndef OPENSSL_COMPATIBLE_DEFAULTS
            ExpectIntEQ(verifyDetail.err, cases[i].error);
#else
            ExpectIntEQ(verifyDetail.err,
                WOLFSSL_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
#endif
        }
        test_ssl_memio_cleanup(&test_ctx);
    }

#if !defined(NO_ASN_TIME) && !defined(NO_ASN_TIME_CHECK) && !defined(NO_RSA)
    /* A waived date on the non-CA issuer must preserve its identity. */
    {
        test_ssl_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        test_ctx.s_cb.certPemFile =
            "./certs/test/cert-detail/chain-signer-not-ca.pem";
        test_ctx.s_cb.keyPemFile = "./certs/server-key.pem";
        ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
        if (EXPECT_SUCCESS()) {
            wolfSSL_set_verify(test_ctx.c_ssl, WOLFSSL_VERIFY_PEER,
                verifyDetailWaiveDate);
            wolfSSL_set_verify(test_ctx.s_ssl, WOLFSSL_VERIFY_NONE, NULL);
            ExpectIntEQ(wc_SetTimeCb(verifyDetailBeforeStart), 0);
            ExpectIntNE(test_ssl_memio_do_handshake(&test_ctx, 10, NULL),
                TEST_SUCCESS);
            wc_SetTimeCb(NULL);
            ExpectIntGT(verifyDetail.dateWaived, 0);
            ExpectIntEQ(wolfSSL_get_error(test_ctx.c_ssl, 0),
                WC_NO_ERR_TRACE(NOT_CA_ERROR));
            ExpectIntEQ(verifyDetail.overridable, 1);
        }
        test_ssl_memio_cleanup(&test_ctx);
    }
#endif
#endif

#if defined(OPENSSL_ALL) && defined(WOLFSSL_ASN_TEMPLATE) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    {
        test_ssl_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        verifyDetail.accept = 1;
        test_ctx.s_cb.certPemFile =
            "./certs/test/cert-detail/chain-subject-malformed.pem";
        test_ctx.s_cb.keyPemFile = "./certs/server-key.pem";
        ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
        if (EXPECT_SUCCESS()) {
            wolfSSL_set_verify(test_ctx.c_ssl, WOLFSSL_VERIFY_PEER, NULL);
            wolfSSL_CTX_set_cert_verify_callback(test_ctx.c_ctx,
                verifyDetailContextCb, NULL);
            wolfSSL_set_verify(test_ctx.s_ssl, WOLFSSL_VERIFY_NONE, NULL);
            ExpectIntNE(test_ssl_memio_do_handshake(&test_ctx, 10, NULL),
                TEST_SUCCESS);
            ExpectIntEQ(wolfSSL_get_error(test_ctx.c_ssl, 0),
                WC_NO_ERR_TRACE(SUBJECT_E));
            ExpectIntGT(verifyDetail.calls, 0);
            ExpectIntEQ(verifyDetail.overridable, 0);
        }
        test_ssl_memio_cleanup(&test_ctx);
    }
#endif

    /* A server that requires a client certificate and gets none. */
    {
        test_ssl_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        test_ctx.c_cb.certPemFile = "";
        test_ctx.c_cb.keyPemFile = "";
        ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
        if (test_ctx.s_ssl != NULL) {
            wolfSSL_set_verify(test_ctx.s_ssl,
                WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                verifyDetailCb);
        }
        if (EXPECT_SUCCESS()) {
            ExpectIntNE(test_ssl_memio_do_handshake(&test_ctx, 10, NULL),
                TEST_SUCCESS);
        }
        /* An empty Certificate has no certificate for the callback.
         * The error is still NO_PEER_CERT. */
        ExpectIntEQ(verifyDetail.calls, 0);
        if (test_ctx.s_ssl != NULL) {
            ExpectIntEQ(wolfSSL_get_error(test_ctx.s_ssl, 0),
                WC_NO_ERR_TRACE(NO_PEER_CERT));
        }
        test_ssl_memio_cleanup(&test_ctx);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
/* Detail the CRL error callback reads. accept makes a non-zero return. */
static struct {
    int calls;
    int err;
    int accept;
    int signatureOnly;
    int unregister;
    WOLFSSL_CERT_MANAGER* installOnMissing;
} crlDetail;

static int crlDetailCb(int ret, WOLFSSL_CRL* crl, WOLFSSL_CERT_MANAGER* cm,
    void* ctx)
{
    (void)crl;
    (void)ctx;
    if (crlDetail.unregister)
        (void)wolfSSL_CertManagerSetCRL_ErrorCb(cm, NULL, NULL);
    crlDetail.calls++;
    crlDetail.err = ret;
    if (crlDetail.signatureOnly)
        return ret == WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E);
    return crlDetail.accept ? 1 : 0;
}

#if !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_NO_CRL_DATE_CHECK) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && defined(WOLFSSL_PEM_TO_DER)
static void crlInstallOnMissing(const char* url)
{
    (void)url;
    (void)wolfSSL_CertManagerSetCRL_ErrorCb(crlDetail.installOnMissing,
        crlDetailCb, NULL);
}
#endif

#endif

/* At use, a stored nextUpdate that does not parse is a parse error. A
 * parsed date in the past is the expiration error. A deferred load leaves
 * the CRL in this stored state. */
int test_wolfSSL_CrlDeferredNextUpdate(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_NO_CRL_DATE_CHECK) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    WOLFSSL_CERT_MANAGER* cm = NULL;

#if defined(TEST_CRL_DATE_H) && defined(WOLFSSL_TEST_STATIC_BUILD)
    /* The custom validator accepts a leading '!'. With no CA installed,
     * a verified load must reach signer lookup. After installing the CA,
     * the deferred check must reach the invalid signature. */
    byte* der = NULL;
    size_t sz = 0;

    ExpectIntEQ(load_file(
        "./certs/test/cert-detail/crl-nextupdate-bad-date.der", &der, &sz), 0);
    ExpectIntGT((int)sz, 194);
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(der[194], 'A');
        der[194] = '!';
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(BufferLoadCRL(cm->crl, der, (long)sz,
            WOLFSSL_FILETYPE_ASN1, VERIFY),
            WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
        ExpectIntEQ(BufferLoadCRL(cm->crl, der, (long)sz,
            WOLFSSL_FILETYPE_ASN1, NO_VERIFY), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            (int)sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_MISSING));
        ExpectNotNull(cm->crl->crlList);
        if (cm->crl->crlList != NULL) {
            ExpectIntEQ(cm->crl->crlList->nextDateSz, 13);
            ExpectIntEQ(cm->crl->crlList->verified,
                WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        }
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

#ifdef WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA
    /* A signature waiver rechecks nextUpdate. The custom validator
     * accepts the leading '!' only when the encoded length is 13. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (EXPECT_SUCCESS() && (der != NULL) && ((int)sz > 8)) {
        der[(int)sz - 1] ^= 0xff;
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.signatureOnly = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, der, (int)sz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if ((cm->crl != NULL) && (cm->crl->crlList != NULL)) {
            ExpectIntEQ(cm->crl->crlList->nextDateSz, 13);
        }
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            (int)sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;
#endif
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.der",
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if ((cm->crl != NULL) && (cm->crl->crlList != NULL)) {
            ExpectIntEQ(cm->crl->crlList->nextDateSz, 13);
            XMEMSET(cm->crl->crlList->nextDate, 'A', 13);
            cm->crl->crlList->nextDateFormat = ASN_UTC_TIME;
            cm->crl->crlList->nextDateSz = 13;
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                (int)sizeof_server_cert_der_2048),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
            XMEMCPY(cm->crl->crlList->nextDate, "010101000000Z", 13);
            cm->crl->crlList->nextDateSz = 13;
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                (int)sizeof_server_cert_der_2048),
                WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        }
    }
    wolfSSL_CertManagerFree(cm);
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
    defined(WOLFSSL_PEM_TO_DER)
    /* A malformed stored date is a decode failure in either verify mode. */
    {
        int pass;

        for (pass = 0; pass < 2 && EXPECT_SUCCESS(); pass++) {
            test_ssl_memio_ctx test_ctx;

            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
            verifyDetail.accept = 1;
            ExpectIntEQ(test_ssl_memio_setup(&test_ctx), TEST_SUCCESS);
            if (test_ctx.c_ssl != NULL && test_ctx.s_ssl != NULL) {
                wolfSSL_set_verify(test_ctx.c_ssl,
                    pass == 0 ? WOLFSSL_VERIFY_PEER : WOLFSSL_VERIFY_NONE,
                    pass == 0 ? verifyDetailCb : NULL);
                wolfSSL_set_verify(test_ctx.s_ssl, WOLFSSL_VERIFY_NONE, NULL);
                ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(test_ctx.c_ctx));
                ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
                    WOLFSSL_SUCCESS);
                ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
                    "./certs/crl/crl.der", WOLFSSL_FILETYPE_ASN1),
                    WOLFSSL_SUCCESS);
                ExpectNotNull(cm->crl->crlList);
                if (EXPECT_SUCCESS()) {
                    XMEMSET(cm->crl->crlList->nextDate, 'A', 13);
                    cm->crl->crlList->nextDateFormat = ASN_UTC_TIME;
                    cm->crl->crlList->nextDateSz = 13;
                    ExpectIntNE(test_ssl_memio_do_handshake(&test_ctx, 10,
                        NULL), TEST_SUCCESS);
                    ExpectIntEQ(wolfSSL_get_error(test_ctx.c_ssl, 0),
                        WC_NO_ERR_TRACE(ASN_PARSE_E));
                    if (pass == 0) {
                        ExpectIntGT(verifyDetail.calls, 0);
                        ExpectIntEQ(verifyDetail.ok, 0);
                        ExpectIntEQ(verifyDetail.overridable, 0);
                    }
                }
            }
            test_ssl_memio_cleanup(&test_ctx);
        }
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CrlVerifyDetail(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
    WOLFSSL_CERT_MANAGER* cm = NULL;

    XMEMSET(&crlDetail, 0, sizeof(crlDetail));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
    }

#if !defined(NO_RSA) && defined(WOLFSSL_SHA384)
    if (cm != NULL) {
        byte* der = NULL;
        size_t sz = 0;
        ExpectIntEQ(load_file("./certs/crl/crl.der", &der, &sz), 0);
        ExpectIntGT((int)sz, 257);
        if (EXPECT_SUCCESS()) {
            /* Change only the outer sha256WithRSAEncryption OID. */
            ExpectIntEQ(der[257], 11);
            der[257] = 12;
            crlDetail.accept = 1;
            ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, der, (int)sz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_OID_E));
            ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_SIG_OID_E));
        }
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
#if !defined(NO_DSA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(NO_SHA256)
    if (cm != NULL) {
        byte* der = NULL;
        size_t sz = 0;
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.signatureOnly = 1;
        ExpectIntEQ(load_file("./certs/test/cert-detail/dsa-ca.der",
            &der, &sz), 0);
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, (long)sz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        der = NULL;
        ExpectIntEQ(load_file("./certs/test/cert-detail/dsa-crl.der",
            &der, &sz), 0);
        ExpectIntGT((int)sz, 89);
        if (EXPECT_SUCCESS()) {
            /* Break the DSA signature SEQUENCE, keeping its length. */
            ExpectIntEQ(der[89], ASN_SEQUENCE | ASN_CONSTRUCTED);
            der[89] = ASN_INTEGER;
            ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, der, (int)sz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_ECC_KEY_E));
            ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_ECC_KEY_E));
        }
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
    /* A CRL rejected while it is loaded. */
    if (cm != NULL) {
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/test/cert-detail/crl-malformed.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

#ifdef WOLFSSL_PEM_TO_DER
    /* PEM conversion fails before ParseCRL. Even an accepting callback
     * can only observe the decoder error, never waive it. */
    if (cm != NULL) {
        static const byte badPem[] = "AA==\n-----END X509 CRL-----\n";

        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, badPem,
            (long)sizeof(badPem) - 1, WOLFSSL_FILETYPE_PEM),
            WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER));
    }
#endif

#if !defined(NO_ASN_TIME) && !defined(WOLFSSL_NO_CRL_DATE_CHECK)
    /* certs/crl/crl.der with the nextUpdate value replaced by non-date
     * characters. A stored nextUpdate that does not parse is rejected at
     * load with the same code from both parsers. A nextUpdate that parses
     * but is in the past is the expiration error; that case needs a
     * correctly signed CRL, so it stays covered by the in-memory date
     * mutations in test_wolfSSL_CrlDeferredNextUpdate and
     * test_wolfSSL_CrlLoadWaiver. */
    if (cm != NULL) {
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/test/cert-detail/crl-nextupdate-bad-date.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }
#endif

#if !defined(IGNORE_KEY_EXTENSIONS) && !defined(NO_RSA)
    /* The issuer is an RSA certificate and its key usage omits cRLSign. */
    if (cm != NULL) {
        XFILE caFile = XBADFILE;
        byte caBuf[2048];
        long caSz = 0;

        ExpectTrue((caFile = XFOPEN(
            "./certs/test/cert-detail/ca-no-crlsign.der", "rb")) != XBADFILE);
        if (caFile != XBADFILE) {
            caSz = (long)XFREAD(caBuf, 1, sizeof(caBuf), caFile);
            XFCLOSE(caFile);
        }
        ExpectIntGT(caSz, 0);
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, caBuf, caSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/test/cert-detail/crl-signer-no-crlsign.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
    }
#endif

    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

/* The signer is loaded after the CRL. Both callbacks accept errors, but
 * a malformed signature must still stop TLS at the deferred check. */
int test_wolfSSL_CrlDeferredDsa(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_DSA) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && defined(WOLFSSL_PEM_TO_DER) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    test_ssl_memio_ctx ctx;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* ca = NULL;
    size_t sz = 0;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
    XMEMSET(&crlDetail, 0, sizeof(crlDetail));
    verifyDetail.accept = crlDetail.accept = 1;
    ctx.s_cb.certPemFile = "./certs/test/cert-detail/server-dsa-issuer.pem";
    ctx.s_cb.keyPemFile = "./certs/server-key.pem";
    ExpectIntEQ(test_ssl_memio_setup(&ctx), TEST_SUCCESS);
    if (EXPECT_SUCCESS()) {
        wolfSSL_set_verify(ctx.c_ssl, WOLFSSL_VERIFY_PEER, verifyDetailCb);
        wolfSSL_set_verify(ctx.s_ssl, WOLFSSL_VERIFY_NONE, NULL);
        ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(ctx.c_ctx));
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/test/cert-detail/dsa-crl.der", WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
        ExpectNotNull(cm->crl->crlList);
        ExpectIntEQ(load_file("./certs/test/cert-detail/dsa-ca.der",
            &ca, &sz), 0);
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, (long)sz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }
    if (EXPECT_SUCCESS()) {
        CRL_Entry* entry = cm->crl->crlList;
        ExpectIntEQ(entry->verified, 0);
        ExpectIntEQ(entry->signature[0], ASN_SEQUENCE | ASN_CONSTRUCTED);
        entry->signature[0] = ASN_INTEGER;
        /* A later name mismatch must not mask the closed CRL error. */
        ExpectIntEQ(wolfSSL_check_domain_name(ctx.c_ssl, "wrong.example"),
            WOLFSSL_SUCCESS);
        ExpectIntNE(test_ssl_memio_do_handshake(&ctx, 10, NULL), TEST_SUCCESS);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_ECC_KEY_E));
        ExpectIntEQ(wolfSSL_get_error(ctx.c_ssl, 0),
            WC_NO_ERR_TRACE(ASN_ECC_KEY_E));
        ExpectIntGT(verifyDetail.calls, 0);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_ssl_memio_cleanup(&ctx);
#endif
    return EXPECT_RESULT();
}

/* The peer sends only the leaf. CRL check-all then walks the held CAs.
 * A malformed CRL for a held CA is a closed error. A later hostname
 * mismatch must not replace it, even when the verify callback accepts. */
int test_wolfSSL_CrlChainCheckAllClosed(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_NO_CRL_DATE_CHECK) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && defined(WOLFSSL_PEM_TO_DER) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    test_ssl_memio_ctx ctx;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    CRL_Entry* leafCrl = NULL;
    CRL_Entry* entry = NULL;
    int mutated = 0;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
    verifyDetail.accept = 1;
    ctx.s_cb.certPemFile = "./certs/intermediate/server-int-cert.pem";
    ctx.s_cb.keyPemFile = "./certs/server-key.pem";
    ExpectIntEQ(test_ssl_memio_setup(&ctx), TEST_SUCCESS);
    if (EXPECT_SUCCESS()) {
        wolfSSL_set_verify(ctx.c_ssl, WOLFSSL_VERIFY_PEER, verifyDetailCb);
        wolfSSL_set_verify(ctx.s_ssl, WOLFSSL_VERIFY_NONE, NULL);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx.c_ctx,
            "./certs/intermediate/ca-int-cert.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx.c_ctx,
            "./certs/intermediate/ca-int2-cert.pem", NULL), WOLFSSL_SUCCESS);
        ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(ctx.c_ctx));
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/ca-int2.pem", WOLFSSL_FILETYPE_PEM),
            WOLFSSL_SUCCESS);
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if (EXPECT_SUCCESS()) {
            leafCrl = cm->crl->crlList;
        }
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/ca-int.pem", WOLFSSL_FILETYPE_PEM),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/crl.pem", WOLFSSL_FILETYPE_PEM),
            WOLFSSL_SUCCESS);
    }
    if (EXPECT_SUCCESS()) {
        for (entry = cm->crl->crlList; entry != NULL; entry = entry->next) {
            if (entry != leafCrl && entry->nextDateSz == 13) {
                XMEMSET(entry->nextDate, 'A', 13);
                entry->nextDateFormat = ASN_UTC_TIME;
                entry->nextDateSz = 13;
                mutated = 1;
            }
        }
        ExpectIntEQ(mutated, 1);
        ExpectIntEQ(wolfSSL_check_domain_name(ctx.c_ssl, "wrong.example"),
            WOLFSSL_SUCCESS);
        ExpectIntNE(test_ssl_memio_do_handshake(&ctx, 10, NULL), TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_get_error(ctx.c_ssl, 0),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntGT(verifyDetail.calls, 0);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 0);
    }
    test_ssl_memio_cleanup(&ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CrlLoadWaiver(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_NO_CRL_DATE_CHECK) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && defined(WOLFSSL_PEM_TO_DER) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte crlBuf[1024];
    long crlSz = 0;
    XFILE crlFile = XBADFILE;

    /* No issuer yet. A non-zero return keeps the CRL unverified. Loading
     * the issuer afterwards makes the use-time check verify the signature. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.der",
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        /* A deferred algorithm error must not become CRL_MISSING, which
         * a later certificate callback could waive. Retry with the original
         * algorithm to check that the error was not cached. */
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if (cm->crl != NULL && cm->crl->crlList != NULL) {
            CRL_Entry* entry = cm->crl->crlList;
            word32 savedOid = entry->signatureOID;

            entry->signatureOID = 0;
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                sizeof_server_cert_der_2048),
                WC_NO_ERR_TRACE(ASN_SIGALG_KEY_MISMATCH_E));
            ExpectIntEQ(crlDetail.err,
                WC_NO_ERR_TRACE(ASN_SIGALG_KEY_MISMATCH_E));
            entry->signatureOID = savedOid;
        }
        crlDetail.calls = 0;
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.calls, 0);
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* A verified equal-number CRL can replace a deferred entry whose
     * algorithm does not match the now available signer. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        crlDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.der",
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if (EXPECT_SUCCESS()) {
            crlDetail.accept = 0;
            cm->crl->crlList->signatureOID = 0;
            ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
                "./certs/crl/crl.der", WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
        }
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* A bad signature is kept, then reported again when the CRL is used. */
    ExpectTrue((crlFile = XFOPEN("./certs/crl/crl.der", "rb")) != XBADFILE);
    if (crlFile != XBADFILE) {
        crlSz = (long)XFREAD(crlBuf, 1, sizeof(crlBuf), crlFile);
        XFCLOSE(crlFile);
    }
    ExpectIntGT(crlSz, 1);
    ExpectIntLT(crlSz, (long)sizeof(crlBuf));
    if ((crlSz > 1) && (crlSz < (long)sizeof(crlBuf)))
        crlBuf[crlSz - 1] ^= 0x01;
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        /* Replace the final RSA-2048 BIT STRING with an empty one.
         * The outer SEQUENCE still needs two length octets. */
        if (crlSz > 261 && crlSz <= (long)sizeof(crlBuf)) {
            long pos = crlSz - 261;
            long len = pos + 3 - 4;
            byte saved[3];

            ExpectIntEQ(crlBuf[pos], ASN_BIT_STRING);
            XMEMCPY(saved, crlBuf + pos, sizeof(saved));
            crlBuf[2] = (byte)(len >> 8);
            crlBuf[3] = (byte)len;
            crlBuf[pos + 1] = 1;
            crlBuf[pos + 2] = 0;
            ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crlBuf,
                (int)pos + 3, WOLFSSL_FILETYPE_ASN1),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
            ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_PARSE_E));
            XMEMCPY(crlBuf + pos, saved, sizeof(saved));
            crlBuf[2] = (byte)((crlSz - 4) >> 8);
            crlBuf[3] = (byte)(crlSz - 4);
            crlDetail.calls = 0;
        }
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crlBuf, (int)crlSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
        /* The callback sees the bad signature. Accepting it keeps the
         * public result a success. */
        ExpectIntEQ(crlDetail.calls, 2);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        crlDetail.accept = 0;
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_MISSING));
        ExpectIntEQ(crlDetail.calls, 3);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));

#if !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
        /* A declined signature waiver leaves CRL_MISSING at the public
         * boundary. The ordinary callback sees the policy error. */
        XMEMSET(&verifyDetail, 0, sizeof(verifyDetail));
        wolfSSL_CertManagerSetVerify(cm, verifyDetailCb);
        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
            WC_NO_ERR_TRACE(CRL_MISSING));
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        ExpectIntEQ(verifyDetail.calls, 1);
        ExpectIntEQ(verifyDetail.ok, 0);
        ExpectIntEQ(verifyDetail.overridable, 1);
        wolfSSL_CertManagerSetVerify(cm, NULL);
#endif

        /* Let the cached CRL expire while the peer certificate stays valid.
         * A signature waiver must leave nextUpdate for a separate decision. */
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if (cm->crl != NULL && cm->crl->crlList != NULL) {
            CRL_Entry* entry = cm->crl->crlList;
            XMEMCPY(entry->nextDate, "010101000000Z", 13);
            entry->nextDateFormat = ASN_UTC_TIME;
            entry->nextDateSz = 13;
            crlDetail.calls = 0;
            /* Install the error callback only after the list scan. */
            crlDetail.installOnMissing = cm;
            ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, NULL, NULL), 1);
            ExpectIntEQ(wolfSSL_CertManagerSetCRL_Cb(cm,
                crlInstallOnMissing), 1);
            crlDetail.signatureOnly = 1;
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                sizeof_server_cert_der_2048),
                    WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
            ExpectIntEQ(crlDetail.calls, 2);
            ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));

            crlDetail.calls = 0;
            ExpectIntEQ(wolfSSL_CertManagerSetCRL_Cb(cm, NULL), 1);
            crlDetail.installOnMissing = NULL;
            crlDetail.signatureOnly = 0;
            crlDetail.accept = 1;
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
            ExpectIntEQ(crlDetail.calls, 2);
            ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));

            /* A callback that unregisters itself cannot waive expiration. */
            crlDetail.calls = 0;
            crlDetail.unregister = 1;
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                sizeof_server_cert_der_2048),
                    WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
            ExpectIntEQ(crlDetail.calls, 1);
            ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        }
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* An expired nextUpdate is kept, then reported again at use.
     * The CA is loaded while it is still current. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        /* The newer, signed CRL must replace this verified entry even
         * when its expiration needs a waiver. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.der",
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_AFTER_NEXTUPDATE;
        ExpectIntEQ(wc_SetTimeCb(test_cm_crl_out_of_date_time_cb), 0);
        /* No callback and a declining callback both reject expiry. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/crl.revoked", WOLFSSL_FILETYPE_PEM),
            WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/crl.revoked", WOLFSSL_FILETYPE_PEM),
            WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/crl.revoked", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        ExpectNotNull(cm->crl->crlList);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(cm->crl->crlList->verified, 1);
        /* Waiving expiration must not waive revocation. */
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
        ExpectIntEQ(crlDetail.calls, 2);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* An expired CRL with a bad signature reports the signature first.
     * A callback that accepts only the signature must still waive
     * nextUpdate before the CRL is loaded. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        crlFile = XFOPEN("./certs/crl/crl.der", "rb");
        crlSz = 0;
        ExpectTrue(crlFile != XBADFILE);
        if (crlFile != XBADFILE) {
            crlSz = (long)XFREAD(crlBuf, 1, sizeof(crlBuf), crlFile);
            XFCLOSE(crlFile);
        }
        ExpectIntGT(crlSz, 8);
        ExpectIntLT(crlSz, (long)sizeof(crlBuf));
        if ((crlSz > 8) && (crlSz < (long)sizeof(crlBuf)))
            crlBuf[crlSz - 1] ^= 0xff;
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        /* Load the CA while it is still current, then move the clock. */
        ExpectIntEQ(wc_SetTimeCb(NULL), 0);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_AFTER_NEXTUPDATE;
        ExpectIntEQ(wc_SetTimeCb(test_cm_crl_out_of_date_time_cb), 0);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.signatureOnly = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crlBuf, (int)crlSz,
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        ExpectIntEQ(crlDetail.calls, 2);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        crlDetail.signatureOnly = 0;
        crlDetail.accept = 1;
        crlDetail.calls = 0;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crlBuf, (int)crlSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.calls, 2);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

#ifdef WOLFSSL_TEST_STATIC_BUILD
    /* CRL_CHECKALL looks up a held CA by serial hash. After a signature
     * waiver, a declined expiration still reports the expired CRL. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        DecodedCert cert;
        byte serialHash[KEYID_SIZE];
        int certInit = 0;

        crlFile = XFOPEN("./certs/crl/crl.der", "rb");
        crlSz = 0;
        ExpectTrue(crlFile != XBADFILE);
        if (crlFile != XBADFILE) {
            crlSz = (long)XFREAD(crlBuf, 1, sizeof(crlBuf), crlFile);
            XFCLOSE(crlFile);
        }
        ExpectIntGT(crlSz, 1);
        ExpectIntLT(crlSz, (long)sizeof(crlBuf));
        if ((crlSz > 1) && (crlSz < (long)sizeof(crlBuf)))
            crlBuf[crlSz - 1] ^= 0x01;
        /* The previous case leaves the clock after nextUpdate. */
        ExpectIntEQ(wc_SetTimeCb(NULL), 0);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.signatureOnly = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, crlBuf, (int)crlSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if (EXPECT_SUCCESS()) {
            XMEMCPY(cm->crl->crlList->nextDate, "010101000000Z", 13);
            cm->crl->crlList->nextDateFormat = ASN_UTC_TIME;
            cm->crl->crlList->nextDateSz = 13;
        }
        wc_InitDecodedCert(&cert, server_cert_der_2048,
            (word32)sizeof_server_cert_der_2048, NULL);
        certInit = 1;
        ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
        ExpectIntEQ(CalcHashId(cert.serial, (word32)cert.serialSz, serialHash),
            0);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(CheckCertCRL_ex(cm, cert.issuerHash, NULL, 0,
                serialHash, NULL, 0, NULL, NULL),
                WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
        }
        if (certInit)
            wc_FreeDecodedCert(&cert);
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;
#endif

    /* After a signature waiver, a declined expiration keeps a revoked
     * serial. certs/crl/crl.revoked lists server_cert_der_2048. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        byte* pem = NULL;
        size_t pemSz = 0;
        DerBuffer* der = NULL;

        ExpectIntEQ(load_file("./certs/crl/crl.revoked", &pem, &pemSz), 0);
        ExpectIntEQ(wc_PemToDer(pem, (long)pemSz, CRL_TYPE, &der, NULL,
            NULL, NULL), 0);
        if ((der != NULL) && (der->length > 1))
            der->buffer[der->length - 1] ^= 0x01;
        ExpectIntEQ(wc_SetTimeCb(NULL), 0);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.signatureOnly = 1;
        if (der != NULL) {
            ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, der->buffer,
                (int)der->length, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(crlDetail.calls, 1);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        test_cm_crl_out_of_date_now = (time_t)TEST_CM_CRL_AFTER_NEXTUPDATE;
        ExpectIntEQ(wc_SetTimeCb(test_cm_crl_out_of_date_time_cb), 0);
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048),
            WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
        ExpectIntEQ(crlDetail.calls, 2);
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
        wc_FreeDer(&der);
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    wc_SetTimeCb(NULL);

    /* A non-zero return does not keep a malformed CRL. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/test/cert-detail/crl-malformed.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(crlDetail.calls, 1);
        /* The malformed CRL was not stored. A zero return keeps the miss. */
        crlDetail.accept = 0;
        ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
            sizeof_server_cert_der_2048), WC_NO_ERR_TRACE(CRL_MISSING));
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* A non-zero return does not keep an unknown critical entry extension.
     * The OID is still reported. Both parsers compile this test. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm,
            "./certs/crl/extra-crls/claim-root.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        ExpectIntNE(wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/crl/extra-crls/crl_critical_entry.pem",
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(crlDetail.calls, 1);
#ifdef WOLFSSL_ASN_TEMPLATE
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_CRIT_EXT_E));
#else
        ExpectIntEQ(crlDetail.err, WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    }
    wolfSSL_CertManagerFree(cm);
    cm = NULL;

    /* A stored CRL whose signature cannot be decoded must not block a
     * verified CRL of the same issuer. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlDetailCb, NULL),
            WOLFSSL_SUCCESS);
        XMEMSET(&crlDetail, 0, sizeof(crlDetail));
        crlDetail.accept = 1;
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.der",
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, "./certs/ca-cert.pem", NULL),
            WOLFSSL_SUCCESS);
        ExpectNotNull(cm->crl != NULL ? cm->crl->crlList : NULL);
        if ((cm->crl != NULL) && (cm->crl->crlList != NULL)) {
            /* VerifyCRL_Signature reports an empty signature as ASN_PARSE_E.
             * That error is not cached on the entry. */
            cm->crl->crlList->signatureSz = 0;
            crlDetail.accept = 0;
            ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm,
                "./certs/crl/crl.der", WOLFSSL_FILETYPE_ASN1),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CertManagerCheckCRL(cm, server_cert_der_2048,
                sizeof_server_cert_der_2048), WOLFSSL_SUCCESS);
        }
    }
    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
/* The first callback loads a second CRL. After that load, the getters
 * show the outer failure again. */
static struct {
    int calls;
    int outerErr;
    int innerErr;
} crlNest;

static int crlNestCb(int ret, WOLFSSL_CRL* crl, WOLFSSL_CERT_MANAGER* cm,
    void* ctx)
{
    (void)crl;
    (void)ctx;
    crlNest.calls++;
    if (crlNest.calls == 1) {
        crlNest.outerErr = ret;
        (void)wolfSSL_CertManagerLoadCRLFile(cm,
            "./certs/test/cert-detail/crl-malformed.der",
            WOLFSSL_FILETYPE_ASN1);
    }
    else {
        crlNest.innerErr = ret;
    }
    return 0;
}
#endif

int test_wolfSSL_CrlNestedDetail(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
    WOLFSSL_CERT_MANAGER* cm = NULL;

    XMEMSET(&crlNest, 0, sizeof(crlNest));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    if (cm != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_ErrorCb(cm, crlNestCb, NULL),
            WOLFSSL_SUCCESS);
        /* No CA yet, so the outer error is a missing signer. The callback
         * loads a malformed CRL, which is a different error. */
        ExpectIntEQ(wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.der",
            WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
    }
    ExpectIntEQ(crlNest.calls, 2);
    ExpectIntEQ(crlNest.outerErr, WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E));
    ExpectIntEQ(crlNest.innerErr, WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntNE(crlNest.outerErr, crlNest.innerErr);
    wolfSSL_CertManagerFree(cm);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_RSA) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
/* A success callback must see error 0. Returning 1 accepts the certificate. */
static struct {
    int okWithError;
} storeDetail;

static int storeDetailCb(int ok, WOLFSSL_X509_STORE_CTX* ctx)
{
    if (ok && (wolfSSL_X509_STORE_CTX_get_error(ctx) != 0))
        storeDetail.okWithError++;
    return 1;
}
#endif

int test_wolfSSL_StoreVerifyDetail(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_RSA) && \
    defined(WOLFSSL_CERT_VERIFY_CALLBACK_EXTRA)
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* cert = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* untrusted = NULL;

    XMEMSET(&storeDetail, 0, sizeof(storeDetail));
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file("./certs/ca-cert.pem",
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(
        "./certs/server-cert.pem", WOLFSSL_FILETYPE_PEM));
    if (store != NULL && ca != NULL)
        ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
    ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
    ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, cert, NULL),
        WOLFSSL_SUCCESS);
    if (ctx != NULL && ctx->param != NULL) {
        /* May 26, 2000. The server certificate is not yet valid. */
        ctx->param->check_time = (time_t)959320800;
        wolfSSL_X509_VERIFY_PARAM_set_flags(ctx->param, WOLFSSL_USE_CHECK_TIME);
        wolfSSL_X509_STORE_CTX_set_verify_cb(ctx, storeDetailCb);
    }
    /* The callback accepts the date failure. The issuer success callback
     * must not still describe that date failure. With NO_ASN_TIME the
     * date check is absent, so only the reuse checks below remain. */
    ExpectIntEQ(wolfSSL_X509_verify_cert(ctx), WOLFSSL_SUCCESS);
#ifndef NO_ASN_TIME
    ExpectIntEQ(storeDetail.okWithError, 0);
#endif

    /* Reuse the context for the trusted self-signed CA. Init clears the
     * date detail, including when verification does not enter the per-cert
     * helper. */
    ExpectNotNull(untrusted = wolfSSL_sk_X509_new_null());
    if (untrusted != NULL && ca != NULL)
        ExpectIntGT(wolfSSL_sk_X509_push(untrusted, ca), 0);
    ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, ca, untrusted),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_verify_cert(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_STORE_CTX_get_error(ctx), 0);

    wolfSSL_X509_STORE_CTX_free(ctx);
    wolfSSL_sk_X509_free(untrusted);
    wolfSSL_X509_free(cert);
    wolfSSL_X509_free(ca);
    wolfSSL_X509_STORE_free(store);
#endif
    return EXPECT_RESULT();
}

/* Signing a loaded CRL again keeps its CRL number, authority key id and reason
 * codes. A new issuer name drops the authority key id. */
int test_wolfSSL_X509_CRL_sign_loaded(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_CERT_GEN) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(NO_ASN) && defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME) && \
    !defined(NO_SKID) && !defined(NO_SHA256)
    const char* caCertDerFile = "./certs/ca-cert.der";
    const char* caKeyDerFile  = "./certs/ca-key.der";
    enum {
        ENTRY_AS_LOADED, ENTRY_NO_DATE, ENTRY_NO_CRL_NUM, ENTRY_EMPTY_CRL_NUM,
        ENTRY_BAD_CRL_NUM, ENTRY_V1, ENTRY_NO_AKID, ENTRY_NO_TBS,
        ENTRY_BAD_AKID_IDX, ENTRY_BAD_AKID_SZ, ENTRY_SAME_ISSUER,
        ENTRY_NEW_ISSUER, ENTRY_NO_ISSUER, ENTRY_REMOVE_FROM_CRL
    };
    static const struct {
        int change;
        int ret;
        int crlNumSet;      /* in the CRL signed again */
        int akidSet;
        int reason;
    } entries[] = {
        { ENTRY_AS_LOADED, WOLFSSL_SUCCESS, 1, 1, 1 },
        { ENTRY_NO_DATE, WC_NO_ERR_TRACE(BAD_FUNC_ARG), 0, 0, 0 },
        { ENTRY_NO_CRL_NUM, WOLFSSL_SUCCESS, 0, 1, 1 },
        { ENTRY_EMPTY_CRL_NUM, WC_NO_ERR_TRACE(BAD_STATE_E), 0, 0, 0 },
        { ENTRY_BAD_CRL_NUM, WC_NO_ERR_TRACE(BAD_STATE_E), 0, 0, 0 },
        { ENTRY_V1, WOLFSSL_SUCCESS, 0, 0, -1 },
        { ENTRY_NO_AKID, WOLFSSL_SUCCESS, 1, 0, 1 },
        { ENTRY_NO_TBS, WOLFSSL_SUCCESS, 1, 0, 1 },
        { ENTRY_BAD_AKID_IDX, WOLFSSL_SUCCESS, 1, 0, 1 },
        { ENTRY_BAD_AKID_SZ, WOLFSSL_SUCCESS, 1, 0, 1 },
        { ENTRY_SAME_ISSUER, WOLFSSL_SUCCESS, 1, 1, 1 },
        { ENTRY_NEW_ISSUER, WOLFSSL_SUCCESS, 1, 0, 1 },
        { ENTRY_NO_ISSUER, WOLFSSL_SUCCESS, 1, 0, 1 },
        /* Not accepted when adding an entry, but kept when loaded. */
        { ENTRY_REMOVE_FROM_CRL, WOLFSSL_SUCCESS, 1, 1, 8 }
    };
    const byte thisUpdate[] = "260101000000Z";  /* Jan 1, 2026 */
    const byte nextUpdate[] = "350101000000Z";  /* Jan 1, 2035 */
    const byte crlNum[] = { 0x05 };
    byte certBuf[4096];
    byte keyBuf[4096];
    byte issuerDer[512];
    byte tbs[1024];
    byte der[2048];
    byte skid[KEYID_SIZE];
    byte* issuerPtr = issuerDer;
    byte* newDer = NULL;
    byte* loadedTbs = NULL;
    const unsigned char* p = NULL;
    int certSz = 0;
    int keySz = 0;
    int issuerDerSz = 0;
    int skidSz = (int)sizeof(skid);
    int tbsSz = 0;
    int derSz = 0;
    int newDerSz = 0;
    int rngInit = 0;
    int rsaKeyInit = 0;
    int i;
    word32 idx = 0;
    XFILE f = XBADFILE;
    WC_RNG rng;
    RsaKey rsaKey;
    RevokedCert rc;
    CRL_Entry* entry = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectTrue((f = XFOPEN(caCertDerFile, "rb")) != XBADFILE);
    if (f != XBADFILE) {
        ExpectIntGT(certSz = (int)XFREAD(certBuf, 1, sizeof(certBuf), f), 0);
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectTrue((f = XFOPEN(caKeyDerFile, "rb")) != XBADFILE);
    if (f != XBADFILE) {
        ExpectIntGT(keySz = (int)XFREAD(keyBuf, 1, sizeof(keyBuf), f), 0);
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* The CRL issuer name and key id come from the CA. */
    p = certBuf;
    ExpectNotNull(ca = wolfSSL_d2i_X509(NULL, &p, certSz));
    ExpectIntGT(issuerDerSz = wolfSSL_i2d_X509_NAME(
        wolfSSL_X509_get_subject_name(ca), NULL), 0);
    ExpectIntLE(issuerDerSz, (int)sizeof(issuerDer));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT(wolfSSL_i2d_X509_NAME(wolfSSL_X509_get_subject_name(ca),
            &issuerPtr), 0);
    }
    ExpectNotNull(wolfSSL_X509_get_subjectKeyID(ca, skid, &skidSz));
    ExpectIntGT(skidSz, 0);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) {
        rngInit = 1;
    }
    ExpectIntEQ(wc_InitRsaKey(&rsaKey, NULL), 0);
    if (EXPECT_SUCCESS()) {
        rsaKeyInit = 1;
    }
    ExpectIntEQ(wc_RsaPrivateKeyDecode(keyBuf, &idx, &rsaKey, (word32)keySz),
        0);

    XMEMSET(&rc, 0, sizeof(rc));
    rc.serialNumber[0] = 0x42;
    rc.serialSz = 1;
    XMEMCPY(rc.revDate, thisUpdate, sizeof(thisUpdate) - 1);
    rc.revDateFormat = ASN_UTC_TIME;
    rc.reasonCode = 1;
    ExpectIntGT(tbsSz = wc_MakeCRL_ex2(issuerDer, (word32)issuerDerSz,
        thisUpdate, ASN_UTC_TIME, nextUpdate, ASN_UTC_TIME, &rc, crlNum,
        (word32)sizeof(crlNum), skid, (word32)skidSz, CTC_SHA256wRSA, 2, tbs,
        (word32)sizeof(tbs)), 0);
    ExpectIntGT(derSz = wc_SignCRL_ex(tbs, tbsSz, CTC_SHA256wRSA, der,
        (word32)sizeof(der), &rsaKey, NULL, &rng), 0);

    /* The signer is found by the authority key id. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, certBuf, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCRLBuffer(cm, der, derSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    p = keyBuf;
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p,
        keySz));

    /* The TBS is the same, so the DER is too as RSA PKCS#1 v1.5 is
     * deterministic. Done twice to check the key id is still found in the
     * re-encoded TBS. */
    ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, der, derSz));
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wolfSSL_X509_CRL_sign(crl, pkey, wolfSSL_EVP_sha256()),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(newDerSz = wolfSSL_i2d_X509_CRL(crl, &newDer), derSz);
        if (newDer != NULL) {
            ExpectBufEQ(newDer, der, derSz);
        }
        XFREE(newDer, NULL, DYNAMIC_TYPE_OPENSSL);
        newDer = NULL;
    }
    wolfSSL_X509_CRL_free(crl);
    crl = NULL;

    /* Entries that are not as they were loaded. */
    for (i = 0; EXPECT_SUCCESS() &&
                i < (int)(sizeof(entries) / sizeof(*entries)); i++) {
        ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, der, derSz));
        ExpectNotNull(entry = (crl != NULL) ? crl->crlList : NULL);
        if (entry == NULL) {
            break;
        }
        ExpectIntEQ(entry->crlNumberSet, 1);
        ExpectIntEQ(entry->extAuthKeyIdSet, 1);
        ExpectIntEQ(entry->certs->reasonCode, 1);
        switch (entries[i].change) {
            case ENTRY_NO_DATE:
                entry->lastDateFormat = 0;
                entry->lastDateAsn1.length = 0;
                break;
            case ENTRY_NO_CRL_NUM:
                entry->crlNumberSet = 0;
                break;
            case ENTRY_EMPTY_CRL_NUM:
                entry->crlNumber[0] = '\0';
                break;
            case ENTRY_BAD_CRL_NUM:
                entry->crlNumber[0] = 'x';
                break;
            case ENTRY_V1:
                entry->version = 1;
                break;
            case ENTRY_NO_AKID:
                entry->extAuthKeyIdSet = 0;
                break;
            case ENTRY_NO_TBS:
                loadedTbs = entry->toBeSigned;
                entry->toBeSigned = NULL;
                break;
            case ENTRY_BAD_AKID_IDX:
                entry->extAuthKeyIdRawIdx = entry->tbsSz + 1;
                break;
            case ENTRY_BAD_AKID_SZ:
                entry->extAuthKeyIdRawSz =
                    entry->tbsSz - entry->extAuthKeyIdRawIdx + 1;
                break;
            case ENTRY_NO_ISSUER:
                wolfSSL_X509_NAME_free(entry->issuer);
                entry->issuer = NULL;
                ExpectIntEQ(wolfSSL_X509_CRL_set_issuer_name(crl,
                    wolfSSL_X509_get_subject_name(ca)), WOLFSSL_SUCCESS);
                break;
            case ENTRY_SAME_ISSUER:
                ExpectIntEQ(wolfSSL_X509_CRL_set_issuer_name(crl,
                    wolfSSL_X509_get_subject_name(ca)), WOLFSSL_SUCCESS);
                break;
            case ENTRY_NEW_ISSUER:
                ExpectNotNull(name = wolfSSL_X509_NAME_new());
                ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(name, "CN",
                    MBSTRING_UTF8, (const byte*)"Other CA", -1, -1, 0),
                    WOLFSSL_SUCCESS);
                ExpectIntEQ(wolfSSL_X509_CRL_set_issuer_name(crl, name),
                    WOLFSSL_SUCCESS);
                wolfSSL_X509_NAME_free(name);
                name = NULL;
                break;
            case ENTRY_REMOVE_FROM_CRL:
                entry->certs->reasonCode = 8;
                break;
            default:
                break;
        }
        ExpectIntEQ(wolfSSL_X509_CRL_sign(crl, pkey, wolfSSL_EVP_sha256()),
            entries[i].ret);
        if (entries[i].ret == WOLFSSL_SUCCESS) {
            if (crl != NULL && crl->crlList != NULL) {
                ExpectIntEQ(crl->crlList->extAuthKeyIdSet, entries[i].akidSet);
            }
            ExpectIntGT(newDerSz = wolfSSL_i2d_X509_CRL(crl, &newDer), 0);
        }
        XFREE(loadedTbs, NULL, DYNAMIC_TYPE_CRL_ENTRY);
        loadedTbs = NULL;
        wolfSSL_X509_CRL_free(crl);
        crl = NULL;

        if (newDer != NULL) {
            ExpectNotNull(crl = wolfSSL_d2i_X509_CRL(NULL, newDer, newDerSz));
            if (crl != NULL && crl->crlList != NULL) {
                ExpectIntEQ(crl->crlList->crlNumberSet, entries[i].crlNumSet);
                ExpectIntEQ(crl->crlList->extAuthKeyIdSet, entries[i].akidSet);
                ExpectIntEQ(crl->crlList->totalCerts, 1);
                if (crl->crlList->totalCerts == 1) {
                    ExpectIntEQ(crl->crlList->certs->reasonCode,
                        entries[i].reason);
                }
            }
            wolfSSL_X509_CRL_free(crl);
            crl = NULL;
        }
        XFREE(newDer, NULL, DYNAMIC_TYPE_OPENSSL);
        newDer = NULL;
    }

    wolfSSL_X509_CRL_free(crl);
    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_CertManagerFree(cm);
    wolfSSL_X509_free(ca);
    if (rsaKeyInit) {
        wc_FreeRsaKey(&rsaKey);
    }
    if (rngInit) {
        wc_FreeRng(&rng);
    }
#endif
    return EXPECT_RESULT();
}

/* Reason codes that can't be in a generated CRL are rejected when added. */
int test_wolfSSL_X509_CRL_add_revoked_reason(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_CERT_GEN) && defined(HAVE_CRL) && defined(OPENSSL_EXTRA) \
    && !defined(NO_ASN_TIME)
    static const struct {
        int reason;
        int ret;
    } reasons[] = {
        { -1, WOLFSSL_SUCCESS }, { 0, WOLFSSL_SUCCESS },
        { 9, WOLFSSL_SUCCESS }, { 10, WOLFSSL_SUCCESS },
        { -2, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { 7, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { 8, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { 11, WC_NO_ERR_TRACE(BAD_FUNC_ARG) }
    };
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_ASN1_INTEGER* serial = NULL;
    WOLFSSL_X509_REVOKED revoked;
    int i;

    XMEMSET(&revoked, 0, sizeof(revoked));
    ExpectNotNull(serial = wolfSSL_ASN1_INTEGER_new());
    if (serial != NULL) {
        serial->data[0] = 0x42;
        serial->length = 1;
    }
    revoked.serialNumber = serial;
    for (i = 0; i < (int)(sizeof(reasons) / sizeof(*reasons)); i++) {
        revoked.reason = reasons[i].reason;
        ExpectNotNull(crl = wolfSSL_X509_CRL_new());
        ExpectIntEQ(wolfSSL_X509_CRL_add_revoked(crl, &revoked),
            reasons[i].ret);
        if (crl != NULL && crl->crlList != NULL) {
            ExpectIntEQ(crl->crlList->totalCerts,
                (reasons[i].ret == WOLFSSL_SUCCESS) ? 1 : 0);
        }
        wolfSSL_X509_CRL_free(crl);
        crl = NULL;
    }

    wolfSSL_ASN1_INTEGER_free(serial);
#endif
    return EXPECT_RESULT();
}

/* A signed CRL is matched to its issuer and verified the same way whether it is
 * added to a store directly or after being encoded and loaded. */
int test_wolfSSL_X509_CRL_sign_store(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_CERT_GEN) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(NO_ASN) && defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    static const char* files[] = {
        "./certs/ca-cert.der", "./certs/ca-key.der", "./certs/server-cert.der",
        "./certs/client-key.der"
    };
    static const struct {
        int otherIssuer;
        int otherKey;
        int ret;
    } signs[] = {
        { 0, 0, WC_NO_ERR_TRACE(CRL_CERT_REVOKED) },
        { 1, 0, WC_NO_ERR_TRACE(CRL_MISSING) },
        { 0, 1, WC_NO_ERR_TRACE(CRL_MISSING) }
    };
    byte bufs[4][4096];
    int sizes[4] = { 0, 0, 0, 0 };
    byte* der = NULL;
    const unsigned char* p = NULL;
    int derSz = 0;
    int i;
    int j;
    XFILE f = XBADFILE;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    WOLFSSL_EVP_PKEY* otherKey = NULL;
    WOLFSSL_X509_CRL* crl = NULL;
    WOLFSSL_X509_CRL* loaded = NULL;
    WOLFSSL_X509_STORE* store = NULL;

    for (i = 0; i < 4; i++) {
        ExpectTrue((f = XFOPEN(files[i], "rb")) != XBADFILE);
        if (f != XBADFILE) {
            ExpectIntGT(sizes[i] = (int)XFREAD(bufs[i], 1, sizeof(bufs[i]), f),
                0);
            XFCLOSE(f);
            f = XBADFILE;
        }
    }
    p = bufs[0];
    ExpectNotNull(ca = wolfSSL_d2i_X509(NULL, &p, sizes[0]));
    p = bufs[1];
    ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p,
        sizes[1]));
    p = bufs[3];
    ExpectNotNull(otherKey = wolfSSL_d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p,
        sizes[3]));
    ExpectNotNull(name = wolfSSL_X509_NAME_new());
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
        (const byte*)"Other CA", -1, -1, 0), WOLFSSL_SUCCESS);

    /* The same CRL is signed for the CA, for another issuer, and for the CA
     * with a key that is not the CA's. */
    ExpectNotNull(crl = wolfSSL_X509_CRL_new());
    ExpectIntEQ(wolfSSL_X509_CRL_add_revoked_cert(crl, bufs[2], sizes[2]),
        WOLFSSL_SUCCESS);
    for (i = 0; i < (int)(sizeof(signs) / sizeof(*signs)); i++) {
        ExpectIntEQ(wolfSSL_X509_CRL_set_issuer_name(crl,
            signs[i].otherIssuer ? name : wolfSSL_X509_get_subject_name(ca)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_CRL_sign(crl,
            signs[i].otherKey ? otherKey : pkey, wolfSSL_EVP_sha256()),
            WOLFSSL_SUCCESS);
        ExpectIntGT(derSz = wolfSSL_i2d_X509_CRL(crl, &der), 0);
        ExpectNotNull(loaded = wolfSSL_d2i_X509_CRL(NULL, der, derSz));

        for (j = 0; j < 2; j++) {
            ExpectNotNull(store = wolfSSL_X509_STORE_new());
            ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_X509_STORE_add_crl(store,
                (j == 0) ? crl : loaded), WOLFSSL_SUCCESS);
            if (store != NULL) {
                ExpectIntEQ(wolfSSL_CertManagerCheckCRL(store->cm, bufs[2],
                    sizes[2]), signs[i].ret);
            }
            wolfSSL_X509_STORE_free(store);
            store = NULL;
        }

        wolfSSL_X509_CRL_free(loaded);
        loaded = NULL;
        XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
        der = NULL;
    }
    wolfSSL_X509_CRL_free(crl);
    crl = NULL;

#ifdef WC_RSA_PSS
    /* The RSA-PSS parameters of a loaded CRL are dropped when it is signed with
     * PKCS#1 v1.5, and it can still be copied into a store. */
    ExpectTrue((f = XFOPEN("./certs/crl/crl_rsapss.pem", "rb")) != XBADFILE);
    if (f != XBADFILE) {
        ExpectNotNull(crl = wolfSSL_PEM_read_X509_CRL(f, NULL, NULL, NULL));
        XFCLOSE(f);
        f = XBADFILE;
    }
    if (crl != NULL && crl->crlList != NULL) {
        ExpectIntGT(crl->crlList->sigParamsSz, 0);
    }
    ExpectIntEQ(wolfSSL_X509_CRL_sign(crl, pkey, wolfSSL_EVP_sha256()),
        WOLFSSL_SUCCESS);
    if (crl != NULL && crl->crlList != NULL) {
        ExpectIntEQ(crl->crlList->sigParamsSz, 0);
    }
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_X509_STORE_add_crl(store, crl), WOLFSSL_SUCCESS);
    wolfSSL_X509_STORE_free(store);
#endif

    wolfSSL_X509_CRL_free(crl);
    wolfSSL_X509_NAME_free(name);
    wolfSSL_EVP_PKEY_free(pkey);
    wolfSSL_EVP_PKEY_free(otherKey);
    wolfSSL_X509_free(ca);
#endif
    return EXPECT_RESULT();
}
