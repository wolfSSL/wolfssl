/* test_ossl_x509_str.c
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
    #include <wolfssl/openssl/x509_vfy.h>
    #include <wolfssl/openssl/pem.h>
#endif
#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_x509_str.h>

#if defined(OPENSSL_ALL) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_ASN_TIME)
static int last_errcodes[10];
static int last_errdepths[10];
static int err_index = 0;

static int X509CallbackCount(int ok, X509_STORE_CTX *ctx)
{
    if (!ok) {
        if (err_index < 10) {
            last_errcodes[err_index]  = X509_STORE_CTX_get_error(ctx);
            last_errdepths[err_index] = X509_STORE_CTX_get_error_depth(ctx);
            err_index++;
        } else {
            /* Should not happen in test */
            WOLFSSL_MSG("Error index overflow in X509CallbackCount");
            err_index = 0;
        }
    }
    /* Always return OK to allow verification to continue.*/
    return 1;
}
#endif

int test_wolfSSL_X509_STORE_CTX_set_time(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    time_t c_time;

    ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
    c_time = 365*24*60*60;
    wolfSSL_X509_STORE_CTX_set_time(ctx, 0, c_time);
    ExpectTrue((ctx->param->flags & WOLFSSL_USE_CHECK_TIME) ==
        WOLFSSL_USE_CHECK_TIME);
    ExpectTrue(ctx->param->check_time == c_time);
    wolfSSL_X509_STORE_CTX_free(ctx);
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_check_time(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
        !defined(NO_ASN_TIME) && !defined(NO_RSA)
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* cert = NULL;
    int ret;
    time_t check_time;
    const char* srvCertFile = "./certs/server-cert.pem";
    const char* expiredCertFile = "./certs/test/expired/expired-cert.pem";

    /* Set check_time to May 26, 2000 - should fail "not yet valid" check */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    if (store != NULL) {
        /* Load CA certificate - should validate with current time by default */
        ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
                            SSL_FILETYPE_PEM));
        ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);

        /* Set check_time to May 26, 2000 (timestamp: 959320800) */
        check_time = (time_t)959320800; /* May 26, 2000 00:00:00 UTC */
        store->param->check_time = check_time;
        wolfSSL_X509_VERIFY_PARAM_set_flags(store->param,
            WOLFSSL_USE_CHECK_TIME);
        ExpectTrue(store->param->check_time == check_time);
        ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(srvCertFile,
                        SSL_FILETYPE_PEM));
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, cert, NULL),
                    WOLFSSL_SUCCESS);

        /* Verify that check_time was copied to context */
        ExpectTrue((ctx->param->flags & WOLFSSL_USE_CHECK_TIME) ==
            WOLFSSL_USE_CHECK_TIME);
        ExpectTrue(ctx->param->check_time == check_time);

        /* Verify certificate using the custom check_time - should fail because
        * certificate is not yet valid (use before check fails) */
        ret = wolfSSL_X509_verify_cert(ctx);
        ExpectIntNE(ret, WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_get_error(ctx),
                    WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID);
        wolfSSL_X509_STORE_CTX_free(ctx);
        ctx = NULL;
    }
    wolfSSL_X509_STORE_free(store);
    store = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;
    wolfSSL_X509_free(ca);
    ca = NULL;

    /* Verify without setting check_time - should work with current time */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    if (store != NULL) {
        ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
                            SSL_FILETYPE_PEM));
        ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
        ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(srvCertFile,
                        SSL_FILETYPE_PEM));
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, cert, NULL),
                    WOLFSSL_SUCCESS);
        ret = wolfSSL_X509_verify_cert(ctx);
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);
        wolfSSL_X509_STORE_CTX_free(ctx);
        ctx = NULL;
    }
    wolfSSL_X509_STORE_free(store);
    store = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;
    wolfSSL_X509_free(ca);
    ca = NULL;

    /* A CRL flag must not make verification use check_time */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    if (store != NULL) {
        ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
                            SSL_FILETYPE_PEM));
        ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
        ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(srvCertFile,
                        SSL_FILETYPE_PEM));
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, cert, NULL),
                    WOLFSSL_SUCCESS);
        if (ctx != NULL) {
            ctx->param->check_time = (time_t)959320800;
            ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set_flags(ctx->param,
                WOLFSSL_X509_V_FLAG_CRL_CHECK), WOLFSSL_SUCCESS);
            ExpectIntEQ(ctx->param->flags & WOLFSSL_USE_CHECK_TIME, 0);
        }
        ret = wolfSSL_X509_verify_cert(ctx);
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);
        wolfSSL_X509_STORE_CTX_free(ctx);
        ctx = NULL;
    }
    wolfSSL_X509_STORE_free(store);
    store = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;
    wolfSSL_X509_free(ca);
    ca = NULL;

    /* Test WOLFSSL_NO_CHECK_TIME flag with expired certificate */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    if (store != NULL) {
        /* Set NO_CHECK_TIME flag to skip time validation */
        wolfSSL_X509_VERIFY_PARAM_set_flags(store->param,
            WOLFSSL_NO_CHECK_TIME);
        ExpectTrue((store->param->flags & WOLFSSL_NO_CHECK_TIME) ==
            WOLFSSL_NO_CHECK_TIME);

        /* Load expired certificate (self-signed) */
        ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(expiredCertFile,
                        SSL_FILETYPE_PEM));
        /* Add expired certificate as trusted CA (self-signed) */
        ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, cert), WOLFSSL_SUCCESS);

        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, cert, NULL),
                    WOLFSSL_SUCCESS);
        /* Verify expired certificate with NO_CHECK_TIME - should succeed
        * because time validation is skipped */
        ret = wolfSSL_X509_verify_cert(ctx);
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);
    }
    wolfSSL_X509_STORE_CTX_free(ctx);
    ctx = NULL;
    wolfSSL_X509_STORE_free(store);
    store = NULL;
    wolfSSL_X509_free(cert);
    cert = NULL;

#if defined(OPENSSL_ALL) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)

    err_index = 0;

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
                        SSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);

    X509_STORE_set_verify_cb(store, X509CallbackCount);

    ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(expiredCertFile,
                        SSL_FILETYPE_PEM));

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, cert, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_verify_cert(ctx), WOLFSSL_SUCCESS);
    /* while verifying the certificate, it should have two errors */
    ExpectIntEQ(err_index, 2);
    /* self-signed */
    ExpectIntEQ(last_errcodes[err_index - 2],
                WOLFSSL_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    /* expired */
    ExpectIntEQ(last_errcodes[err_index - 1],
                WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED);

    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    X509_STORE_free(store);
    store = NULL;
    X509_free(cert);
    cert = NULL;
    X509_free(ca);
    ca = NULL;

    err_index = 0;

    ExpectNotNull(store = X509_STORE_new());
    /* Set NO_CHECK_TIME flag to skip time validation */
    ExpectIntEQ(X509_VERIFY_PARAM_set_flags(store->param,
                        WOLFSSL_NO_CHECK_TIME), WOLFSSL_SUCCESS);
    ExpectTrue((store->param->flags & WOLFSSL_NO_CHECK_TIME) ==
        WOLFSSL_NO_CHECK_TIME);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
                        SSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);

    X509_STORE_set_verify_cb(store, X509CallbackCount);

    ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(expiredCertFile,
                        SSL_FILETYPE_PEM));

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, cert, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_verify_cert(ctx), WOLFSSL_SUCCESS);
    /* while verifying the certificate, it should have an error */
    ExpectIntEQ(err_index, 1);
    /* self-signed */
    ExpectIntEQ(last_errcodes[err_index - 1],
                WOLFSSL_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    /* no expired because of no_check_time */
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    X509_STORE_free(store);
    store = NULL;
    X509_free(cert);
    cert = NULL;
    X509_free(ca);
    ca = NULL;
#endif
#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_ASN_TIME && !NO_RSA */
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
/* 2021-01-01, before the test certificates become valid and well before the
 * test CRL's nextUpdate. */
#define TEST_CRL_DATE_BEFORE_NOTBEFORE 1609459200L

static time_t test_crl_date_override_time_cb(time_t* t)
{
    if (t != NULL)
        *t = (time_t)TEST_CRL_DATE_BEFORE_NOTBEFORE;
    return (time_t)TEST_CRL_DATE_BEFORE_NOTBEFORE;
}
#endif

int test_wolfSSL_X509_verify_cert_crl_date_override(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    X509_STORE* store = NULL;
    X509_STORE_CTX* storeCtx = NULL;
    X509* ca = NULL;
    X509* revoked = NULL;
    X509_CRL* crl = NULL;
    XFILE fp = XBADFILE;
    const char caCert[] = "./certs/ca-cert.pem";
    const char srvRevokedCert[] = "./certs/server-revoked-cert.pem";
    const char crlRevoked[] = "./certs/crl/crl.revoked";
    /* The suite relies on the test certificates being valid now. */
    time_t inValidity = wc_Time(NULL);

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCert,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), SSL_SUCCESS);
    ExpectTrue((fp = XFOPEN(crlRevoked, "rb")) != XBADFILE);
    ExpectNotNull(crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL,
        NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectIntEQ(X509_STORE_add_crl(store, crl), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        SSL_SUCCESS);
    ExpectNotNull(revoked = wolfSSL_X509_load_certificate_file(srvRevokedCert,
        SSL_FILETYPE_PEM));
    ExpectNotNull(storeCtx = X509_STORE_CTX_new());

    /* The store's CRL is enforced while the certificate is in date. */
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, revoked, NULL),
        SSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
        WOLFSSL_X509_V_ERR_CERT_REVOKED);

    /* Put the clock before the certificate's notBefore. The CRL stays
     * current: its nextUpdate is later than either date. */
    ExpectIntEQ(wc_SetTimeCb(test_crl_date_override_time_cb), 0);

    /* Out of date and no override: still rejected. */
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, revoked, NULL),
        SSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);

    /* Waiving the date check must not waive revocation. */
    ExpectIntEQ(X509_VERIFY_PARAM_set_flags(X509_STORE_get0_param(store),
        X509_V_FLAG_NO_CHECK_TIME), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, revoked, NULL),
        SSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
        WOLFSSL_X509_V_ERR_CERT_REVOKED);
    ExpectIntEQ(X509_VERIFY_PARAM_clear_flags(X509_STORE_get0_param(store),
        X509_V_FLAG_NO_CHECK_TIME), SSL_SUCCESS);

    /* Same for a check time that does fall inside the validity period. */
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, revoked, NULL),
        SSL_SUCCESS);
    X509_STORE_CTX_set_time(storeCtx, 0, inValidity);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
        WOLFSSL_X509_V_ERR_CERT_REVOKED);

    /* Restore the real time source even if an expectation above failed. */
    wc_SetTimeCb(NULL);

    X509_STORE_CTX_free(storeCtx);
    X509_STORE_free(store);
    X509_CRL_free(crl);
    X509_free(revoked);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
static int test_crl_date_cb_waive[2];
static int test_crl_date_cb_seen[4];
static int test_crl_date_cb_calls;
#ifdef OPENSSL_ALL
static int test_crl_date_cb_ok_calls;
#endif

static int test_crl_date_verify_cb(int ok, X509_STORE_CTX* ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);

    if (ok) {
#ifdef OPENSSL_ALL
        test_crl_date_cb_ok_calls++;
#endif
        return ok;
    }
    if (test_crl_date_cb_calls < 4)
        test_crl_date_cb_seen[test_crl_date_cb_calls] = err;
    test_crl_date_cb_calls++;
    return (err == test_crl_date_cb_waive[0]) ||
           (err == test_crl_date_cb_waive[1]);
}

static int test_crl_date_verify(X509_STORE* store, X509* cert, int waive0,
    int waive1, int* err)
{
    X509_STORE_CTX* storeCtx = X509_STORE_CTX_new();
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

    test_crl_date_cb_waive[0] = waive0;
    test_crl_date_cb_waive[1] = waive1;
    test_crl_date_cb_calls = 0;
#ifdef OPENSSL_ALL
    test_crl_date_cb_ok_calls = 0;
#endif
    XMEMSET(test_crl_date_cb_seen, 0, sizeof(test_crl_date_cb_seen));
    if ((storeCtx != NULL) &&
            (X509_STORE_CTX_init(storeCtx, store, cert, NULL) ==
             WOLFSSL_SUCCESS)) {
        if ((waive0 != 0) || (waive1 != 0))
            X509_STORE_CTX_set_verify_cb(storeCtx, test_crl_date_verify_cb);
        ret = X509_verify_cert(storeCtx);
        *err = X509_STORE_CTX_get_error(storeCtx);
    }
    X509_STORE_CTX_free(storeCtx);
    return ret;
}

#ifdef OPENSSL_ALL
static int test_crl_date_reject_cb(int ok, X509_STORE_CTX* ctx)
{
    (void)ok;
    (void)ctx;
    return 0;
}
#endif

#if !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
static int test_crl_date_read_crl(STACK_OF(X509_CRL)* sk, const char* file)
{
    XFILE fp = XFOPEN(file, "rb");
    X509_CRL* crl = NULL;

    if (fp != XBADFILE) {
        crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL, NULL, NULL);
        XFCLOSE(fp);
    }
    if ((crl != NULL) && (sk_X509_CRL_push(sk, crl) > 0))
        return TEST_SUCCESS;
    X509_CRL_free(crl);
    return TEST_FAIL;
}

static int test_crl_date_cm_cb_waive;
static int test_crl_date_cm_cb_calls;

static int test_crl_date_cm_verify_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)store;
    if (preverify)
        return preverify;
    test_crl_date_cm_cb_calls++;
    return test_crl_date_cm_cb_calls <= test_crl_date_cm_cb_waive;
}
#endif
#endif

/* Each verdict reaches the callback once, revocation first, as in OpenSSL. */
int test_wolfSSL_X509_verify_cert_crl_date_callback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    X509_STORE* store = NULL;
    X509_STORE* setStore = NULL;
#ifdef OPENSSL_ALL
    X509_STORE* plainStore = NULL;
#endif
    X509_STORE_CTX* storeCtx = NULL;
    STACK_OF(X509_CRL)* crls = NULL;
    X509* ca = NULL;
    X509* cert = NULL;
    X509* revoked = NULL;
    X509_CRL* crl = NULL;
    X509_CRL* ctxCrl = NULL;
    XFILE fp = XBADFILE;
    int err = 0;
    const int noCrl = WOLFSSL_X509_V_ERR_UNABLE_TO_GET_CRL;
    const int notYet = WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID;
    const int revokedErr = WOLFSSL_X509_V_ERR_CERT_REVOKED;
    /* Waives no verdict the store reports. */
    const int none = -1;

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(
        "./certs/ca-cert.pem", SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        SSL_SUCCESS);
    ExpectNotNull(setStore = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(setStore, ca), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(setStore, X509_V_FLAG_CRL_CHECK),
        SSL_SUCCESS);
    ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(
        "./certs/server-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(revoked = wolfSSL_X509_load_certificate_file(
        "./certs/server-revoked-cert.pem", SSL_FILETYPE_PEM));

    /* A rejected missing CRL is reported once and ends the verification. */
    ExpectIntEQ(test_crl_date_verify(store, cert, notYet, none, &err), 0);
    ExpectIntEQ(err, noCrl);
    ExpectIntEQ(test_crl_date_cb_calls, 1);

#ifdef OPENSSL_ALL
    /* A certificate that verified is passed to the callback once. */
    ExpectNotNull(plainStore = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(plainStore, ca), SSL_SUCCESS);
    ExpectIntEQ(test_crl_date_verify(plainStore, cert, none, none, &err), 1);
    ExpectIntEQ(test_crl_date_cb_ok_calls, 1);
    ExpectIntEQ(test_crl_date_cb_calls, 0);
    /* A store callback can still reject it. */
    if (plainStore != NULL)
        X509_STORE_set_verify_cb(plainStore, test_crl_date_reject_cb);
    ExpectIntNE(test_crl_date_verify(plainStore, cert, 0, 0, &err), 1);
    ExpectIntEQ(err, WOLFSSL_X509_V_ERR_UNSPECIFIED);
    X509_STORE_free(plainStore);
    plainStore = NULL;
#endif

#if !defined(NO_WOLFSSL_CM_VERIFY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    {
        WOLFSSL_CTX* sslCtx = NULL;
        X509_STORE* ctxStore = NULL;

        /* A CertManager callback on the context's store sees the CRL
         * verdict. */
        ExpectNotNull(sslCtx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(sslCtx,
            "./certs/ca-cert.pem", NULL), WOLFSSL_SUCCESS);
        ExpectNotNull(ctxStore = wolfSSL_CTX_get_cert_store(sslCtx));
        ExpectIntEQ(X509_STORE_set_flags(ctxStore, X509_V_FLAG_CRL_CHECK),
            SSL_SUCCESS);
        if (sslCtx != NULL) {
            wolfSSL_CertManagerSetVerify(wolfSSL_CTX_GetCertManager(sslCtx),
                test_crl_date_cm_verify_cb);
        }

        test_crl_date_cm_cb_waive = 1;
        test_crl_date_cm_cb_calls = 0;
        ExpectIntEQ(test_crl_date_verify(ctxStore, cert, 0, 0, &err), 1);
        ExpectIntEQ(test_crl_date_cm_cb_calls, 1);

        test_crl_date_cm_cb_waive = 0;
        test_crl_date_cm_cb_calls = 0;
        ExpectIntEQ(test_crl_date_verify(ctxStore, cert, 0, 0, &err), 0);
        ExpectIntEQ(err, noCrl);
        ExpectIntEQ(test_crl_date_cm_cb_calls, 1);

        /* The context CRLs still apply after it rejected the missing CRL. */
        ExpectNotNull(crls = sk_X509_CRL_new_null());
        ExpectIntEQ(test_crl_date_read_crl(crls, "./certs/crl/crl.pem"),
            TEST_SUCCESS);
        ExpectNotNull(storeCtx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(storeCtx, ctxStore, cert, NULL),
            SSL_SUCCESS);
        X509_STORE_CTX_set0_crls(storeCtx, crls);
        ExpectIntEQ(X509_verify_cert(storeCtx), SSL_SUCCESS);
        sk_X509_CRL_pop_free(crls, X509_CRL_free);
        crls = NULL;

        ExpectNotNull(crls = sk_X509_CRL_new_null());
        ExpectIntEQ(test_crl_date_read_crl(crls, "./certs/crl/crl.revoked"),
            TEST_SUCCESS);
        ExpectIntEQ(X509_STORE_CTX_init(storeCtx, ctxStore, revoked, NULL),
            SSL_SUCCESS);
        X509_STORE_CTX_set0_crls(storeCtx, crls);
        X509_STORE_CTX_set_verify_cb(storeCtx, test_crl_date_verify_cb);
        test_crl_date_cb_waive[0] = noCrl;
        test_crl_date_cb_waive[1] = none;
        test_crl_date_cb_calls = 0;
        ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
        ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx), revokedErr);
        X509_STORE_CTX_free(storeCtx);
        storeCtx = NULL;
        sk_X509_CRL_pop_free(crls, X509_CRL_free);
        crls = NULL;

        /* Waiving the date error still leaves the CRL verdict to reject. */
        ExpectIntEQ(wc_SetTimeCb(test_crl_date_override_time_cb), 0);
        test_crl_date_cm_cb_waive = 1;
        test_crl_date_cm_cb_calls = 0;
        ExpectIntEQ(test_crl_date_verify(ctxStore, cert, 0, 0, &err), 0);
        ExpectIntEQ(err, noCrl);
        ExpectIntEQ(test_crl_date_cm_cb_calls, 2);
        wc_SetTimeCb(NULL);

        wolfSSL_CTX_free(sslCtx);
    }
#endif

    /* No CRL is loaded and the certificate is not yet valid. */
    ExpectIntEQ(wc_SetTimeCb(test_crl_date_override_time_cb), 0);

    ExpectIntEQ(test_crl_date_verify(store, cert, notYet, none, &err), 0);
    ExpectIntEQ(err, noCrl);
    ExpectIntEQ(test_crl_date_cb_calls, 1);

    ExpectIntEQ(test_crl_date_verify(store, cert, noCrl, none, &err), 0);
    ExpectIntEQ(err, notYet);
    ExpectIntEQ(test_crl_date_cb_calls, 2);
    ExpectIntEQ(test_crl_date_cb_seen[0], noCrl);
    ExpectIntEQ(test_crl_date_cb_seen[1], notYet);

    ExpectIntEQ(test_crl_date_verify(store, cert, noCrl, notYet, &err), 1);
    ExpectIntEQ(err, notYet);
    ExpectIntEQ(test_crl_date_cb_calls, 2);

#ifdef OPENSSL_ALL
    /* The dates are still checked once a missing issuer is waived. */
    ExpectNotNull(plainStore = X509_STORE_new());
    ExpectIntEQ(test_crl_date_verify(plainStore, cert,
        WOLFSSL_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, none, &err), 0);
    ExpectIntEQ(err, notYet);
    ExpectIntEQ(test_crl_date_cb_calls, 2);
    ExpectIntEQ(test_crl_date_cb_seen[1], notYet);
    X509_STORE_free(plainStore);
    plainStore = NULL;
#endif

    /* Waiving the date check does not waive the missing CRL. */
    ExpectIntEQ(X509_VERIFY_PARAM_set_flags(X509_STORE_get0_param(store),
        X509_V_FLAG_NO_CHECK_TIME), SSL_SUCCESS);
    ExpectIntEQ(test_crl_date_verify(store, cert, 0, 0, &err), 0);
    ExpectIntEQ(err, noCrl);
    ExpectIntEQ(X509_VERIFY_PARAM_clear_flags(X509_STORE_get0_param(store),
        X509_V_FLAG_NO_CHECK_TIME), SSL_SUCCESS);

    ExpectTrue((fp = XFOPEN("./certs/crl/crl.revoked", "rb")) != XBADFILE);
    ExpectNotNull(crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL,
        NULL, NULL));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectIntEQ(X509_STORE_add_crl(store, crl), SSL_SUCCESS);

    ExpectIntEQ(test_crl_date_verify(store, revoked, revokedErr, notYet,
        &err), 1);
    ExpectIntEQ(err, notYet);
    ExpectIntEQ(test_crl_date_cb_calls, 2);
    ExpectIntEQ(test_crl_date_cb_seen[0], revokedErr);
    ExpectIntEQ(test_crl_date_cb_seen[1], notYet);

    /* A CRL set on the context is consulted before the dates as well. */
    ExpectTrue((fp = XFOPEN("./certs/crl/crl.revoked", "rb")) != XBADFILE);
    ExpectNotNull(ctxCrl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL,
        NULL, NULL));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectNotNull(crls = sk_X509_CRL_new_null());
    if (EXPECT_SUCCESS() && (sk_X509_CRL_push(crls, ctxCrl) > 0))
        ctxCrl = NULL;
    ExpectNull(ctxCrl);
    ExpectNotNull(storeCtx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, setStore, revoked, NULL),
        SSL_SUCCESS);
    X509_STORE_CTX_set0_crls(storeCtx, crls);
    X509_STORE_CTX_set_verify_cb(storeCtx, test_crl_date_verify_cb);
    test_crl_date_cb_waive[0] = notYet;
    test_crl_date_cb_waive[1] = none;
    test_crl_date_cb_calls = 0;
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx), revokedErr);
    ExpectIntEQ(test_crl_date_cb_calls, 1);
    X509_STORE_CTX_free(storeCtx);

    wc_SetTimeCb(NULL);

    sk_X509_CRL_pop_free(crls, X509_CRL_free);
    X509_CRL_free(ctxCrl);
    X509_STORE_free(setStore);
    X509_STORE_free(store);
    X509_CRL_free(crl);
    X509_free(revoked);
    X509_free(cert);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_CTX_get0_store(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509_STORE_CTX* ctx_no_init = NULL;

    ExpectNotNull((store = X509_STORE_new()));
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(ctx_no_init = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, NULL, NULL), SSL_SUCCESS);

    ExpectNull(X509_STORE_CTX_get0_store(NULL));
    /* should return NULL if ctx has not bee initialized */
    ExpectNull(X509_STORE_CTX_get0_store(ctx_no_init));
    ExpectNotNull(X509_STORE_CTX_get0_store(ctx));

    wolfSSL_X509_STORE_CTX_free(ctx);
    wolfSSL_X509_STORE_CTX_free(ctx_no_init);
    X509_STORE_free(store);
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_CTX_get_ex_new_index(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_EX_DATA_CRYPTO)
    X509_STORE_CTX* ctx = NULL;
    int sslIdx = SSL_get_ex_data_X509_STORE_CTX_idx();
    int idx1;
    int idx2;
    int data1 = 1;
    int data2 = 2;
    int sslData = 3;

    /* New indexes are positive and never the index of the SSL object. */
    idx1 = X509_STORE_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    ExpectIntGT(idx1, 0);
    ExpectIntNE(idx1, sslIdx);
    /* Same index space as CRYPTO_get_ex_new_index() for the class. */
    idx2 = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_X509_STORE_CTX, 0, NULL,
        NULL, NULL, NULL);
    ExpectIntGT(idx2, 0);
    ExpectIntNE(idx2, sslIdx);
    ExpectIntNE(idx1, idx2);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNull(X509_STORE_CTX_get_ex_data(ctx, idx1));
    ExpectIntEQ(X509_STORE_CTX_set_ex_data(ctx, sslIdx, &sslData), 1);
    ExpectIntEQ(X509_STORE_CTX_set_ex_data(ctx, idx1, &data1), 1);
    ExpectIntEQ(X509_STORE_CTX_set_ex_data(ctx, idx2, &data2), 1);
    ExpectPtrEq(X509_STORE_CTX_get_ex_data(ctx, idx1), &data1);
    ExpectPtrEq(X509_STORE_CTX_get_ex_data(ctx, idx2), &data2);
    ExpectPtrEq(X509_STORE_CTX_get_ex_data(ctx, sslIdx), &sslData);

    ExpectNull(X509_STORE_CTX_get_ex_data(NULL, idx1));
    ExpectIntEQ(X509_STORE_CTX_set_ex_data(NULL, idx1, &data1), 0);

    X509_STORE_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_CTX_get0_untrusted(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* ca = NULL;
    X509* inter = NULL;
    X509* inter2 = NULL;
    X509* leaf = NULL;
    STACK_OF(X509)* untrusted = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* chain = NULL;

    ExpectNotNull(ca = X509_load_certificate_file("./certs/ca-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(inter = X509_load_certificate_file(
        "./certs/intermediate/ca-int-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(inter2 = X509_load_certificate_file(
        "./certs/intermediate/ca-int2-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(leaf = X509_load_certificate_file(
        "./certs/intermediate/server-chain.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter2), 0);
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, ca), 0);

    ExpectNull(X509_STORE_CTX_get0_untrusted(NULL));

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNull(X509_STORE_CTX_get0_untrusted(ctx));
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectNull(X509_STORE_CTX_get0_untrusted(ctx));

    /* The stack given to init, not a copy. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    ExpectPtrEq(X509_STORE_CTX_get0_untrusted(ctx), untrusted);
    /* The trusted stack is kept separately. */
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectPtrEq(X509_STORE_CTX_get0_untrusted(ctx), untrusted);
    X509_STORE_CTX_trusted_stack(ctx, NULL);

    /* Verification builds its own chain and leaves the stack as it was. */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), 4);
    ExpectPtrNE(chain, untrusted);
    ExpectPtrEq(X509_STORE_CTX_get0_untrusted(ctx), untrusted);
    ExpectIntEQ(sk_X509_num(untrusted), 2);
    ExpectPtrEq(sk_X509_value(untrusted, 0), inter2);
    ExpectPtrEq(sk_X509_value(untrusted, 1), inter);

    X509_STORE_CTX_cleanup(ctx);
    ExpectNull(X509_STORE_CTX_get0_untrusted(ctx));

    /* Freeing the context leaves the caller's stack and certificates. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    ExpectIntEQ(sk_X509_num(untrusted), 2);
    ExpectPtrEq(sk_X509_value(untrusted, 0), inter2);
    ExpectIntEQ(X509_cmp(sk_X509_value(untrusted, 1), inter), 0);

    X509_STORE_free(store);
    sk_X509_free(trusted);
    sk_X509_free(untrusted);
    X509_free(leaf);
    X509_free(inter2);
    X509_free(inter);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    defined(WC_ASN_UNKNOWN_EXT_CB)
static int test_accept_unknown_ext_cb(const word16* oid, word32 oidSz,
    int crit, const unsigned char* der, word32 derSz)
{
    (void)oid;
    (void)oidSz;
    (void)crit;
    (void)der;
    (void)derSz;
    return 0;
}

#ifndef WOLFSSL_DUAL_ALG_CERTS
/* Override any error but the unknown critical extension. */
static int test_peer_ext_verify_cb(int preverify_ok, X509_STORE_CTX* ctx)
{
    (void)preverify_ok;
    return X509_STORE_CTX_get_error(ctx) != WC_NO_ERR_TRACE(ASN_CRIT_EXT_E);
}

static int test_peer_ext_ctx_ready(WOLFSSL_CTX* ctx)
{
    SSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, test_peer_ext_verify_cb);
    return TEST_SUCCESS;
}

static int test_peer_ext_cb_ctx_ready(WOLFSSL_CTX* ctx)
{
    wolfSSL_CertManagerSetUnknownExtCallback(wolfSSL_CTX_GetCertManager(ctx),
        test_accept_unknown_ext_cb);
    return test_peer_ext_ctx_ready(ctx);
}
#endif /* !WOLFSSL_DUAL_ALG_CERTS */
#endif

/* The handshake parses the peer cert with the cert manager's unknown extension
 * callbacks. */
int test_wolfSSL_peer_cert_unknown_ext_cb(void)
{
    EXPECT_DECLS;
/* Dual alg builds decode all extensions when loading the server's own cert,
 * so the server can't load a cert with an unknown critical extension. */
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    defined(WC_ASN_UNKNOWN_EXT_CB) && !defined(WOLFSSL_DUAL_ALG_CERTS)
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;
    int i;

    for (i = 0; i < 2; i++) {
        XMEMSET(&client_cbs, 0, sizeof(client_cbs));
        XMEMSET(&server_cbs, 0, sizeof(server_cbs));
        /* Not the server's CA, so the verify callback is called. */
        client_cbs.caPemFile = "./certs/client-cert.pem";
        client_cbs.ctx_ready = (i == 0) ? test_peer_ext_ctx_ready :
            test_peer_ext_cb_ctx_ready;
        /* Leaf with an unknown critical extension. */
        server_cbs.certPemFile = "./certs/test/ca-cert-unknown-crit-ext.pem";
        server_cbs.keyPemFile = "./certs/ca-key.pem";
        /* Fails only without a callback that accepts the extension. */
        if (i == 0) {
            ExpectIntNE(test_wolfSSL_client_server_nofail_memio(&client_cbs,
                &server_cbs, NULL), TEST_SUCCESS);
        }
        else {
            ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
                &server_cbs, NULL), TEST_SUCCESS);
        }
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
static int test_untrusted_cb_calls;
static int test_untrusted_cb_bad;

/* Certs of server-chain.pem, in the order the server sends them. */
static const char* const test_untrusted_files[] = {
    "./certs/intermediate/server-int-cert.pem",
    "./certs/intermediate/ca-int2-cert.pem",
    "./certs/intermediate/ca-int-cert.pem"
};
/* server-cert.pem holds the leaf and ca-cert.pem. Then a CA with an unknown
 * critical extension, listed only when a callback accepts the extension. */
static const char* const test_untrusted_crit_files[] = {
    "./certs/server-cert.pem",
    "./certs/ca-cert.pem",
    "./certs/test/ca-cert-unknown-crit-ext.pem"
};
static const char* const* test_untrusted_expect = test_untrusted_files;
static int test_untrusted_expect_num = 3;

static int test_untrusted_verify_cb(int preverify_ok, X509_STORE_CTX* ctx)
{
    STACK_OF(X509)* sk = X509_STORE_CTX_get0_untrusted(ctx);
    X509* x509;
    int i;

    (void)preverify_ok;
    test_untrusted_cb_calls++;
    /* No stack expected when a peer cert does not decode. */
    if (test_untrusted_expect_num == 0) {
        if (sk != NULL)
            test_untrusted_cb_bad = 1;
        return 1;
    }
    if (sk == NULL || sk != X509_STORE_CTX_get0_untrusted(ctx) ||
            sk_X509_num(sk) != test_untrusted_expect_num) {
        test_untrusted_cb_bad = 1;
        return 1;
    }
    for (i = 0; i < test_untrusted_expect_num; i++) {
        byte* pem = NULL;
        size_t pemSz = 0;
        byte der[4096];
        int derSz = -1;

        /* Compare DER, as the cert may not decode with the X509 APIs. */
        if (load_file(test_untrusted_expect[i], &pem, &pemSz) == 0) {
            derSz = wc_CertPemToDer(pem, (int)pemSz, der, (int)sizeof(der),
                CERT_TYPE);
        }
        x509 = sk_X509_value(sk, i);
        if (derSz <= 0 || x509 == NULL || x509->derCert == NULL ||
                (int)x509->derCert->length != derSz ||
                XMEMCMP(x509->derCert->buffer, der, (size_t)derSz) != 0) {
            test_untrusted_cb_bad = 1;
        }
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    /* Override the missing CA error. */
    return 1;
}

static int test_untrusted_ctx_ready(WOLFSSL_CTX* ctx)
{
    SSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, test_untrusted_verify_cb);
    return TEST_SUCCESS;
}

#ifdef WC_ASN_UNKNOWN_EXT_CB
static int test_untrusted_ext_cb_ctx_ready(WOLFSSL_CTX* ctx)
{
    wolfSSL_CertManagerSetUnknownExtCallback(wolfSSL_CTX_GetCertManager(ctx),
        test_accept_unknown_ext_cb);
    return test_untrusted_ctx_ready(ctx);
}
#endif

/* Send server-cert.pem with the CA that has an unknown critical extension. */
static int test_untrusted_crit_server_ready(WOLFSSL_CTX* ctx)
{
    byte* leaf = NULL;
    byte* ca = NULL;
    byte* chain = NULL;
    size_t leafSz = 0;
    size_t caSz = 0;
    int ret = TEST_FAIL;

    if (load_file(test_untrusted_crit_files[0], &leaf, &leafSz) == 0 &&
            load_file(test_untrusted_crit_files[2], &ca, &caSz) == 0 &&
            (chain = (byte*)XMALLOC(leafSz + caSz, NULL,
                DYNAMIC_TYPE_TMP_BUFFER)) != NULL) {
        XMEMCPY(chain, leaf, leafSz);
        XMEMCPY(chain + leafSz, ca, caSz);
        if (wolfSSL_CTX_use_certificate_chain_buffer(ctx, chain,
                (long)(leafSz + caSz)) == WOLFSSL_SUCCESS) {
            ret = TEST_SUCCESS;
        }
    }
    XFREE(chain, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leaf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif

/* In a handshake verify callback the untrusted certs are the peer's. */
int test_wolfSSL_X509_STORE_CTX_get0_untrusted_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    /* Not the server's CA, so the verify callback is called. */
    client_cbs.caPemFile = "./certs/client-cert.pem";
    client_cbs.ctx_ready = test_untrusted_ctx_ready;
    server_cbs.certPemFile = "./certs/intermediate/server-chain.pem";
    test_untrusted_cb_calls = 0;
    test_untrusted_cb_bad = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), TEST_SUCCESS);
    ExpectIntGT(test_untrusted_cb_calls, 0);
    ExpectIntEQ(test_untrusted_cb_bad, 0);

    /* A peer cert with an unknown critical extension does not decode, so no
     * stack is returned. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.caPemFile = "./certs/client-cert.pem";
    client_cbs.ctx_ready = test_untrusted_ctx_ready;
    server_cbs.ctx_ready = test_untrusted_crit_server_ready;
    test_untrusted_expect = test_untrusted_crit_files;
    test_untrusted_expect_num = 0;
    test_untrusted_cb_calls = 0;
    test_untrusted_cb_bad = 0;
    (void)test_wolfSSL_client_server_nofail_memio(&client_cbs, &server_cbs,
        NULL);
    ExpectIntGT(test_untrusted_cb_calls, 0);
    ExpectIntEQ(test_untrusted_cb_bad, 0);

#ifdef WC_ASN_UNKNOWN_EXT_CB
    /* A cert manager callback that accepts the extension keeps the cert. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.caPemFile = "./certs/client-cert.pem";
    client_cbs.ctx_ready = test_untrusted_ext_cb_ctx_ready;
    server_cbs.ctx_ready = test_untrusted_crit_server_ready;
    test_untrusted_expect_num = 3;
    test_untrusted_cb_calls = 0;
    test_untrusted_cb_bad = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), TEST_SUCCESS);
    ExpectIntGT(test_untrusted_cb_calls, 0);
    ExpectIntEQ(test_untrusted_cb_bad, 0);
#endif
    test_untrusted_expect = test_untrusted_files;
    test_untrusted_expect_num = 3;
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
       !defined(NO_FILESYSTEM) && !defined(NO_RSA)
static int verify_cb(int ok, X509_STORE_CTX *ctx)
{
    (void) ok;
    (void) ctx;
    fprintf(stderr, "ENTER verify_cb\n");
    return SSL_SUCCESS;
}
#endif

int test_wolfSSL_X509_STORE_CTX(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
   !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* str = NULL;
    X509* x509 = NULL;
#ifdef OPENSSL_ALL
    X509* x5092 = NULL;
    STACK_OF(X509) *sk = NULL;
    STACK_OF(X509) *sk2 = NULL;
    STACK_OF(X509) *sk3 = NULL;
#endif

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull((str = wolfSSL_X509_STORE_new()));
    ExpectNotNull((x509 =
        wolfSSL_X509_load_certificate_file(svrCertFile, SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(str, x509), SSL_SUCCESS);
#ifdef OPENSSL_ALL
    /* sk_X509_new only in OPENSSL_ALL */
    sk = sk_X509_new_null();
    ExpectNotNull(sk);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, x509, sk), SSL_SUCCESS);
#else
    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, x509, NULL), SSL_SUCCESS);
#endif
    ExpectIntEQ(SSL_get_ex_data_X509_STORE_CTX_idx(), 0);
    X509_STORE_CTX_set_error(ctx, -5);
    X509_STORE_CTX_set_error(NULL, -5);

    X509_STORE_CTX_free(ctx);
    ctx = NULL;
#ifdef OPENSSL_ALL
    sk_X509_pop_free(sk, NULL);
    sk = NULL;
#endif
    X509_STORE_free(str);
    str = NULL;
    X509_free(x509);
    x509 = NULL;

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    X509_STORE_CTX_set_verify_cb(ctx, verify_cb);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

#ifdef OPENSSL_ALL
    /* test X509_STORE_CTX_get(1)_chain */
    ExpectNotNull((x509 = X509_load_certificate_file(svrCertFile,
                                                     SSL_FILETYPE_PEM)));
    ExpectNotNull((x5092 = X509_load_certificate_file(cliCertFile,
                                                     SSL_FILETYPE_PEM)));
    ExpectNotNull((sk = sk_X509_new_null()));
    ExpectIntEQ(sk_X509_push(sk, x509), 1);
    if (EXPECT_FAIL()) {
        X509_free(x509);
        x509 = NULL;
    }
    ExpectNotNull((str = X509_STORE_new()));
    ExpectNotNull((ctx = X509_STORE_CTX_new()));
    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, x5092, sk), 1);
    ExpectNull((sk2 = X509_STORE_CTX_get_chain(NULL)));
    ExpectNull((sk2 = X509_STORE_CTX_get_chain(ctx)));
    ExpectNull((sk3 = X509_STORE_CTX_get1_chain(NULL)));
    ExpectNull((sk3 = X509_STORE_CTX_get1_chain(ctx)));
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    X509_STORE_free(str);
    str = NULL;
    /* CTX certs not freed yet */
    X509_free(x5092);
    x5092 = NULL;
    sk_X509_pop_free(sk, NULL);
    sk = NULL;
    /* sk3 is dup so free here */
    sk_X509_pop_free(sk3, NULL);
    sk3 = NULL;
#endif

    /* test X509_STORE_CTX_get/set_ex_data */
    {
        int i = 0, tmpData = 5;
        void* tmpDataRet;
        ExpectNotNull(ctx = X509_STORE_CTX_new());
    #ifdef HAVE_EX_DATA
        for (i = 0; i < MAX_EX_DATA; i++) {
            ExpectIntEQ(X509_STORE_CTX_set_ex_data(ctx, i, &tmpData),
                        WOLFSSL_SUCCESS);
            tmpDataRet = (int*)X509_STORE_CTX_get_ex_data(ctx, i);
            ExpectNotNull(tmpDataRet);
            ExpectIntEQ(tmpData, *(int*)tmpDataRet);
        }
    #else
        ExpectIntEQ(X509_STORE_CTX_set_ex_data(ctx, i, &tmpData),
                    WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
        tmpDataRet = (int*)X509_STORE_CTX_get_ex_data(ctx, i);
        ExpectNull(tmpDataRet);
    #endif
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
    }

    /* test X509_STORE_get/set_ex_data */
    {
        int i = 0, tmpData = 99;
        void* tmpDataRet;
        ExpectNotNull(str = X509_STORE_new());
    #ifdef HAVE_EX_DATA
        for (i = 0; i < MAX_EX_DATA; i++) {
            ExpectIntEQ(X509_STORE_set_ex_data(str, i, &tmpData),
                        WOLFSSL_SUCCESS);
            tmpDataRet = (int*)X509_STORE_get_ex_data(str, i);
            ExpectNotNull(tmpDataRet);
            ExpectIntEQ(tmpData, *(int*)tmpDataRet);
        }
    #else
        ExpectIntEQ(X509_STORE_set_ex_data(str, i, &tmpData),
                    WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
        tmpDataRet = (int*)X509_STORE_get_ex_data(str, i);
        ExpectNull(tmpDataRet);
    #endif
        X509_STORE_free(str);
        str = NULL;
    }

#endif /* defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
        * !defined(NO_FILESYSTEM) && !defined(NO_RSA) */

    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
   !defined(NO_FILESYSTEM) && !defined(NO_RSA)

typedef struct {
    const char *caFile;
    const char *caIntFile;
    const char *caInt2File;
    const char *leafFile;
    X509 *x509Ca;
    X509 *x509CaInt;
    X509 *x509CaInt2;
    X509 *x509Leaf;
    STACK_OF(X509)* expectedChain;
} X509_STORE_test_data;

static X509 * test_wolfSSL_X509_STORE_CTX_ex_helper(const char *file)
{
    XFILE fp = XBADFILE;
    X509 *x = NULL;

    fp = XFOPEN(file, "rb");
    if (fp == NULL) {
        return NULL;
    }
    x = PEM_read_X509(fp, 0, 0, 0);
    XFCLOSE(fp);

    return x;
}

static int test_wolfSSL_X509_STORE_CTX_ex1(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    int i = 0;

    /* Test case 1, add X509 certs to store and verify */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509Ca), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex2(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    int i = 0;

    /* Test case 2, add certs by filename to store and verify */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_load_locations(
        store, testData->caFile, NULL), 1);
    ExpectIntEQ(X509_STORE_load_locations(
        store, testData->caIntFile, NULL), 1);
    ExpectIntEQ(X509_STORE_load_locations(
        store, testData->caInt2File, NULL), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex3(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    int i = 0;

    /* Test case 3, mix and match X509 with files */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectIntEQ(X509_STORE_load_locations(
        store, testData->caFile, NULL), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex4(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    STACK_OF(X509)* inter = NULL;
    int i = 0;

    /* Test case 4, CA loaded by file, intermediates passed on init */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_load_locations(
        store, testData->caFile, NULL), 1);
    ExpectNotNull(inter = sk_X509_new_null());
    ExpectIntGE(sk_X509_push(inter, testData->x509CaInt), 1);
    ExpectIntGE(sk_X509_push(inter, testData->x509CaInt2), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, inter), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(inter);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex5(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    STACK_OF(X509)* trusted = NULL;
    int i = 0;

    /* Test case 5, manually set trusted stack */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGE(sk_X509_push(trusted, testData->x509Ca), 1);
    ExpectIntGE(sk_X509_push(trusted, testData->x509CaInt), 1);
    ExpectIntGE(sk_X509_push(trusted, testData->x509CaInt2), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(trusted);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex6(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* inter = NULL;
    int i = 0;

    /* Test case 6, manually set trusted stack will be unified with
     * any intermediates provided on init */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectNotNull(inter = sk_X509_new_null());
    ExpectIntGE(sk_X509_push(trusted, testData->x509Ca), 1);
    ExpectIntGE(sk_X509_push(inter, testData->x509CaInt), 1);
    ExpectIntGE(sk_X509_push(inter, testData->x509CaInt2), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, inter), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(trusted);
    sk_X509_free(inter);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex7(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    int i = 0;

    /* Test case 7, certs added to store after ctx init are still used */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509Ca), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex8(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    int i = 0;

    /* Test case 8, Only full chain verifies */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509Ca), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    ExpectIntEQ(sk_X509_num(chain), sk_X509_num(testData->expectedChain));
    for (i = 0; i < sk_X509_num(chain); i++) {
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, i),
                             sk_X509_value(testData->expectedChain, i)), 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex9(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509_STORE_CTX* ctx2 = NULL;
    STACK_OF(X509)* trusted = NULL;

    /* Test case 9, certs added to store should not be reflected in ctx that
     * has been manually set with a trusted stack, but are reflected in ctx
     * that has not set trusted stack */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(ctx2 = X509_STORE_CTX_new());
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGE(sk_X509_push(trusted, testData->x509Ca), 1);
    ExpectIntGE(sk_X509_push(trusted, testData->x509CaInt), 1);
    ExpectIntGE(sk_X509_push(trusted, testData->x509CaInt2), 1);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    ExpectIntEQ(X509_STORE_CTX_init(ctx2, store, testData->x509Leaf, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntNE(X509_verify_cert(ctx2), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    /* CTX1 should now verify */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntNE(X509_verify_cert(ctx2), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509Ca), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    /* CTX2 should now verify */
    ExpectIntEQ(X509_verify_cert(ctx2), 1);
    X509_STORE_CTX_free(ctx);
    X509_STORE_CTX_free(ctx2);
    X509_STORE_free(store);
    sk_X509_free(trusted);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex10(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;

    /* Test case 10, ensure partial chain flag works */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    /* Fails because chain is incomplete */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
    /* Partial chain now OK */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex11(X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;

    /* Test case 11, test partial chain flag on ctx itself */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    /* Fails because chain is incomplete */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);
    /* Partial chain now OK */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex_partial_chain_neg(
    X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    /* Negative partial-chain test: with X509_V_FLAG_PARTIAL_CHAIN set, the
     * intermediates are supplied ONLY as untrusted (passed through the
     * X509_STORE_CTX_init "chain" argument and never added to the store).
     * No certificate in the chain is in the store, so verification must
     * fail.  Pre-fix, wolfSSL_X509_verify_cert would incorrectly accept
     * this chain because its partial-chain fallback only checked that some
     * intermediate had been temporarily loaded into the CertManager, not
     * that any chain certificate was actually trusted. */
    ExpectNotNull(store = X509_STORE_new());
    /* Intentionally do NOT add x509CaInt, x509CaInt2, or x509Ca. */
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);

    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, testData->x509CaInt2), 0);
    ExpectIntGT(sk_X509_push(untrusted, testData->x509CaInt), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, untrusted),
        1);
    /* Must NOT verify: partial-chain does not relax the trust requirement. */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    /* Verify the failure is specifically due to missing trust anchor, not
     * some unrelated error. */
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex_partial_chain_mixed(
    X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    /* Mixed trusted-store + untrusted-chain partial-chain test: the store
     * trusts an intermediate (x509CaInt2, the leaf's direct issuer), while
     * an additional intermediate (x509CaInt) is supplied only as untrusted
     * via the chain argument.  With X509_V_FLAG_PARTIAL_CHAIN, verification
     * must succeed by terminating at the trusted intermediate.  This test
     * exercises the snapshot-based trust check in X509StoreCertIsTrusted:
     * the untrusted intermediate injected during verification must not be
     * treated as a trust anchor, but the intermediate already in the store
     * must be. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509CaInt2), 1);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);

    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, testData->x509CaInt), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, untrusted),
        1);
    /* Must verify: chain terminates at trusted intermediate in the store. */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_CTX_ex_partial_chain_untrusted_terminal(
    X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    /* Partial-chain boundary test: the store trusts a CA (x509Ca) that is
     * NOT reachable from the leaf given the supplied untrusted intermediates,
     * and an untrusted intermediate (x509CaInt2) IS the terminal of the
     * (truncated) chain.  With X509_V_FLAG_PARTIAL_CHAIN set, verification
     * must FAIL because the chain terminates at an untrusted certificate.
     *
     * This test specifically targets the snapshot-based trust check in
     * X509StoreCertIsTrusted.  Before addAllButSelfSigned injects
     * x509CaInt2, origTrustedSk is snapshotted from the caller-trusted set
     * and contains only x509Ca.  When the chain terminates at x509CaInt2,
     * the trust check consults origTrustedSk (not the mutated working
     * stack) and correctly finds no match.  A regression that consulted
     * the post-injection working stack instead of the snapshot would
     * incorrectly mark x509CaInt2 as trusted and cause verification to
     * succeed. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509Ca), 1);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);

    /* Only x509CaInt2 supplied as untrusted; x509CaInt is intentionally
     * withheld so the chain cannot actually reach the trusted x509Ca. */
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, testData->x509CaInt2), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, untrusted),
        1);
    /* Must NOT verify: the chain terminal (x509CaInt2) is not in the
     * original trust set, even though the store is non-empty. */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Certificate the callback below vetoes, and whether it ever got to. */
static X509* partialChainRejectCert;
static int partialChainRejectSeen;

static int partial_chain_reject_cb(int ok, X509_STORE_CTX* store_ctx)
{
    if (ok && X509_STORE_CTX_get_current_cert(store_ctx) ==
            partialChainRejectCert) {
        partialChainRejectSeen = 1;
        /* Reject a certificate the verification itself accepted. */
        return 0;
    }
    return ok;
}

static int test_wolfSSL_X509_STORE_CTX_ex_partial_chain_cb_reject(
    X509_STORE_test_data *testData)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* trusted = NULL;

    /* A per-context verify callback that rejects a certificate must not be
     * overruled by the partial-chain terminus.  The store trusts the root, so
     * the intermediate the chain ends at verifies successfully - only the
     * callback rejects it.  The callback's veto is what makes
     * X509StoreVerifyCert fail, and the WOLFSSL_PARTIAL_CHAIN fallback would
     * then accept the chain at that same (caller-trusted) certificate and
     * clear ctx->error, reporting X509_V_OK for a chain the application
     * refused. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, testData->x509Ca), 1);

    /* Trust the two intermediates through the ctx override instead of the
     * store, so the chain runs out of issuers at x509CaInt while the root
     * that signed it is still a trusted CA in the CertManager.  That is what
     * makes the last X509StoreVerifyCert() succeed, leaving the callback as
     * the only reason for the failure. */
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, testData->x509CaInt2), 0);
    ExpectIntGT(sk_X509_push(trusted, testData->x509CaInt), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, testData->x509Leaf, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);
    /* After init, which clears any callback already on the context. */
    partialChainRejectCert = testData->x509CaInt;
    partialChainRejectSeen = 0;
    X509_STORE_CTX_set_verify_cb(ctx, partial_chain_reject_cb);

    /* Sanity check that the setup reached the veto at all - without it the
     * verification result below would prove nothing. */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(partialChainRejectSeen, 1);
    /* The rejection has to be reportable, not X509_V_OK. */
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_UNSPECIFIED);
#ifndef NO_ERROR_STRINGS
    /* And it has to render as a verification error.  Without a reason string
     * of its own, X509_V_ERR_UNSPECIFIED (1) falls through to the negated
     * lookup and comes back out as the unrelated TLS "fatal error". */
    ExpectStrEQ(X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)),
        "unspecified certificate verification error");
#endif

    partialChainRejectCert = NULL;
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(trusted);
    return EXPECT_RESULT();
}

#ifdef HAVE_ECC
static int test_wolfSSL_X509_STORE_CTX_ex12(void)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;
    X509* rootEccX509 = NULL;
    X509* badAkiX509 = NULL;
    X509* ca1X509 = NULL;

    const char* intCARootECCFile   = "./certs/ca-ecc-cert.pem";
    const char* intCA1ECCFile      = "./certs/intermediate/ca-int-ecc-cert.pem";
    const char* intCABadAKIECCFile = "./certs/intermediate/ca-ecc-bad-aki.pem";

    /* Test case 12, multiple CAs with the same SKI including 1 with
       intentionally bad/unregistered AKI.  x509_verify_cert should still form a
       valid chain using the valid CA, ignoring the bad CA. Developed from
       customer provided reproducer. */

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(rootEccX509 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        intCARootECCFile));
    ExpectIntEQ(X509_STORE_add_cert(store, rootEccX509), 1);
    ExpectNotNull(badAkiX509 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        intCABadAKIECCFile));
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, badAkiX509, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    X509_STORE_CTX_cleanup(ctx);

    ExpectIntEQ(X509_STORE_add_cert(store, badAkiX509), 1);
    ExpectNotNull(ca1X509 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        intCA1ECCFile));
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, ca1X509, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(rootEccX509);
    X509_free(badAkiX509);
    X509_free(ca1X509);
    return EXPECT_RESULT();
}
#endif
#endif

/* Regression test for the x509-limbo "pathlen" finding:
 * wolfSSL_X509_verify_cert() must enforce the BasicConstraints
 * pathLenConstraint (RFC 5280 sec. 4.2.1.9 / sec. 6.1.4).  A CA asserting
 * pathlen:0 may only issue end-entity certificates; it must not be permitted
 * to issue a further intermediate CA.  Reuses the certs/test-pathlen chains
 * (see certs/test-pathlen/assemble-chains.sh):
 *
 *   ca-cert -> chainF-ICA2 (CA, pathlen:0) -> chainF-ICA1 (CA) -> entity
 *
 * chainF-ICA1 is an intermediate CA following the pathlen:0 chainF-ICA2, which
 * RFC 5280 sec. 6.1.4 forbids, so the chain must be rejected with
 * X509_V_ERR_PATH_LENGTH_EXCEEDED.  Before the fix this OpenSSL-compatibility
 * path accepted the chain because each certificate was verified individually
 * (as CERT_TYPE) without the issuer pathLen check the TLS handshake path
 * performs. */
int test_wolfSSL_X509_verify_cert_pathlen(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509* root = NULL;
    X509* ica2 = NULL;
    X509* ica1 = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* inter = NULL;

    ExpectNotNull(root = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/ca-cert.pem"));
    ExpectNotNull(ica2 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-ICA2-pathlen0.pem"));
    ExpectNotNull(ica1 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-ICA1-pathlen1.pem"));
    ExpectNotNull(leaf = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-entity.pem"));

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(inter = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(inter, ica2), 0);
    ExpectIntGT(sk_X509_push(inter, ica1), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, inter), 1);
    /* Must be rejected: chainF-ICA1 violates chainF-ICA2's pathlen:0. */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_PATH_LENGTH_EXCEEDED);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(inter);
    X509_free(root);
    X509_free(ica2);
    X509_free(ica1);
    X509_free(leaf);
#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

/* Positive control: a legitimate chain whose intermediates assert pathlen:1
 * then pathlen:0 must still verify, guarding pathLen enforcement against
 * over-rejection.  Reuses the certs/test-pathlen chainB:
 *
 *   ca-cert -> chainB-ICA2 (CA, pathlen:1) -> chainB-ICA1 (CA, pathlen:0)
 *           -> entity
 *
 * chainB-ICA2 permits one following intermediate (chainB-ICA1), so the chain
 * is valid. */
int test_wolfSSL_X509_verify_cert_pathlen_ok(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509* root = NULL;
    X509* ica2 = NULL;
    X509* ica1 = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* inter = NULL;

    ExpectNotNull(root = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/ca-cert.pem"));
    ExpectNotNull(ica2 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainB-ICA2-pathlen1.pem"));
    ExpectNotNull(ica1 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainB-ICA1-pathlen0.pem"));
    ExpectNotNull(leaf = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainB-entity.pem"));

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(inter = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(inter, ica2), 0);
    ExpectIntGT(sk_X509_push(inter, ica1), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, inter), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(inter);
    X509_free(root);
    X509_free(ica2);
    X509_free(ica1);
    X509_free(leaf);
#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
/* Records whether the pathLen violation was surfaced to the verify callback,
 * then overrides it (returns 1) so verification continues - exercising the
 * verify_cb override branch in X509StoreCheckPathLen(). */
static int pathlen_override_seen = 0;
static int pathlen_override_cb(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    if (X509_STORE_CTX_get_error(ctx) == X509_V_ERR_PATH_LENGTH_EXCEEDED) {
        pathlen_override_seen = 1;
    }
    return 1; /* override: accept despite the error */
}

/* Drives the rejecting chainF with pathlen_override_cb installed on the store
 * context (onCtx) or on the store itself.  Either way the callback must reach
 * the override branch in X509StoreCheckPathLen() and the chain must verify. */
static int test_pathlen_override_with_cb(int onCtx)
{
    EXPECT_DECLS;
    X509* root = NULL;
    X509* ica2 = NULL;
    X509* ica1 = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* inter = NULL;

    pathlen_override_seen = 0;

    ExpectNotNull(root = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/ca-cert.pem"));
    ExpectNotNull(ica2 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-ICA2-pathlen0.pem"));
    ExpectNotNull(ica1 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-ICA1-pathlen1.pem"));
    ExpectNotNull(leaf = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-entity.pem"));

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    if (!onCtx) {
    #if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
        X509_STORE_set_verify_cb(store, pathlen_override_cb);
    #endif
    }
    ExpectNotNull(inter = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(inter, ica2), 0);
    ExpectIntGT(sk_X509_push(inter, ica1), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, inter), 1);
    if (onCtx) {
        /* After init, which clears any callback already on the context. */
        X509_STORE_CTX_set_verify_cb(ctx, pathlen_override_cb);
    }
    /* The callback overrides the violation, so verification now succeeds... */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    /* ...and the callback must actually have seen the pathLen error. */
    ExpectIntEQ(pathlen_override_seen, 1);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(inter);
    X509_free(root);
    X509_free(ica2);
    X509_free(ica1);
    X509_free(leaf);
    return EXPECT_RESULT();
}
#endif

/* A verify callback that returns 1 must be able to override the pathLen
 * violation, matching the INVALID_CA override handling in
 * wolfSSL_X509_verify_cert().  Reuses the rejecting chainF: with the override
 * callback installed the same chain must now verify, and the callback must have
 * observed X509_V_ERR_PATH_LENGTH_EXCEEDED. */
int test_wolfSSL_X509_verify_cert_pathlen_override(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    ExpectIntEQ(test_pathlen_override_with_cb(0), TEST_SUCCESS);
#endif /* OPENSSL_ALL && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

/* Same override, but through the per-context callback, which every
 * OPENSSL_EXTRA build can install - the store callback needs OPENSSL_ALL or
 * WOLFSSL_QT.  Without this the pathLen override branch goes untested in a
 * plain --enable-opensslextra build. */
int test_wolfSSL_X509_verify_cert_pathlen_override_ctx_cb(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    ExpectIntEQ(test_pathlen_override_with_cb(1), TEST_SUCCESS);
#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
/* Rejects whatever it is handed and records that it ran. Installed on the
 * store ctx, to prove the per-context callback is consulted. */
static int ctx_reject_seen = 0;
static int ctx_reject_cb(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    (void)ctx;
    ctx_reject_seen = 1;
    return 0; /* reject */
}

/* Rejects, but records an error of its own first, the way an application
 * enforcing extra policy does. That error must survive. */
static int ctx_reject_seterr_cb(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0; /* reject */
}

#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
/* Accepts whatever it is handed. Installed on the store, so the rejecting
 * per-context callback has something to take precedence over. */
static int store_accept_seen = 0;
static int store_accept_cb(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    (void)ctx;
    store_accept_seen = 1;
    return 1; /* accept */
}
#endif
#endif

/* A callback installed with X509_STORE_CTX_set_verify_cb must be honored by
 * X509_verify_cert().  The chain verifies cleanly on its own, so a rejecting
 * callback is the only thing that can fail it.  Also pins that the
 * per-context callback wins over the store's, and that
 * X509_STORE_CTX_init() clears it. */
int test_wolfSSL_X509_STORE_CTX_verify_cb(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
    X509* ca = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;

    ctx_reject_seen = 0;

    ExpectNotNull(ca = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/ca-cert.pem"));
    ExpectNotNull(leaf = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/server-cert.pem"));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), 1);

    /* Sanity check: the chain verifies with no callback installed. */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* Same chain, but now a per-context callback rejects it. */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, ctx_reject_cb);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(ctx_reject_seen, 1);
    /* A rejected verification must be reportable through get_error(). The
     * callback set no error of its own, so the generic one stands in, as in
     * OpenSSL. Leaving X509_V_OK here would tell the application the chain
     * was fine. */
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_UNSPECIFIED);

    /* Re-initializing the same context must drop that callback again. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ctx_reject_seen = 0;
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(ctx_reject_seen, 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* An error the callback records itself must not be replaced. */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, ctx_reject_seterr_cb);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_APPLICATION_VERIFICATION);

    X509_STORE_CTX_free(ctx);
    ctx = NULL;

#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
    /* The per-context callback takes precedence over the store's, so the
     * rejecting one still decides even though the store accepts. */
    X509_STORE_set_verify_cb(store, store_accept_cb);
    store_accept_seen = 0;
    ctx_reject_seen = 0;

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, ctx_reject_cb);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(ctx_reject_seen, 1);
    ExpectIntEQ(store_accept_seen, 0);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* A rejecting store callback is a veto too, with or without
     * NO_ASN_TIME. */
    X509_STORE_set_verify_cb(store, ctx_reject_cb);
    ctx_reject_seen = 0;
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(ctx_reject_seen, 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_UNSPECIFIED);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    X509_STORE_set_verify_cb(store, ctx_reject_seterr_cb);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_APPLICATION_VERIFICATION);
#endif

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(leaf);
    X509_free(ca);
#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && !defined(NO_ASN)
/* Records each rejection and its error, then overrides it only if
 * checkid_cb_accept says to; anything else is accepted. */
static int checkid_cb_rejects = 0;
static int checkid_cb_error = 0;
static int checkid_cb_accept = 1;
static int checkid_override_cb(int ok, X509_STORE_CTX* ctx)
{
    if (ok == 0) {
        checkid_cb_rejects++;
        checkid_cb_error = X509_STORE_CTX_get_error(ctx);
        return checkid_cb_accept;
    }
    return 1; /* accept */
}
#endif

/* A hostname or IP mismatch from X509_VERIFY_PARAM must be reported to the
 * verify callback with ok=0, and the callback's acceptance must override it,
 * as OpenSSL's check_id_error() does. */
int test_wolfSSL_X509_STORE_CTX_verify_cb_check_id(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && !defined(NO_ASN_TIME) && !defined(NO_ASN)
    X509* ca = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509_VERIFY_PARAM* param = NULL;

    ExpectNotNull(ca = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/ca-cert.pem"));
    /* server-cert.pem carries SAN DNS:example.com and IP:127.0.0.1. */
    ExpectNotNull(leaf = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/server-cert.pem"));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), 1);

    /* Sanity check: with a matching hostname the chain verifies and the
     * callback is never handed a rejection. */
    checkid_cb_rejects = 0;
    checkid_cb_error = 0;
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, checkid_override_cb);
    ExpectNotNull(param = X509_STORE_CTX_get0_param(ctx));
    ExpectIntEQ(X509_VERIFY_PARAM_set1_host(param, "example.com", 0), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(checkid_cb_rejects, 0);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    param = NULL;

    /* Same chain, mismatching hostname: the callback must see ok=0 with
     * X509_V_ERR_HOSTNAME_MISMATCH, and its acceptance must stand. */
    checkid_cb_rejects = 0;
    checkid_cb_error = 0;
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, checkid_override_cb);
    ExpectNotNull(param = X509_STORE_CTX_get0_param(ctx));
    ExpectIntEQ(X509_VERIFY_PARAM_set1_host(param, "not-example.com", 0), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(checkid_cb_rejects, 1);
    ExpectIntEQ(checkid_cb_error, X509_V_ERR_HOSTNAME_MISMATCH);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    param = NULL;

#ifdef WOLFSSL_IP_ALT_NAME
    /* Mismatching IP: same contract, with X509_V_ERR_IP_ADDRESS_MISMATCH. */
    checkid_cb_rejects = 0;
    checkid_cb_error = 0;
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, checkid_override_cb);
    ExpectNotNull(param = X509_STORE_CTX_get0_param(ctx));
    ExpectIntEQ(X509_VERIFY_PARAM_set1_ip_asc(param, "10.0.0.1"), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(checkid_cb_rejects, 1);
    ExpectIntEQ(checkid_cb_error, X509_V_ERR_IP_ADDRESS_MISMATCH);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    param = NULL;
#endif /* WOLFSSL_IP_ALT_NAME */

    /* A callback that declines to override must leave the mismatch fatal: only
     * a return of 1 overrides it. */
    checkid_cb_rejects = 0;
    checkid_cb_error = 0;
    checkid_cb_accept = 0;
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, checkid_override_cb);
    ExpectNotNull(param = X509_STORE_CTX_get0_param(ctx));
    ExpectIntEQ(X509_VERIFY_PARAM_set1_host(param, "not-example.com", 0), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(checkid_cb_rejects, 1);
    ExpectIntEQ(checkid_cb_error, X509_V_ERR_HOSTNAME_MISMATCH);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_HOSTNAME_MISMATCH);
    checkid_cb_accept = 1;
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    param = NULL;

    /* With no callback installed the mismatch must still fail closed and stay
     * reportable through get_error(). */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectNotNull(param = X509_STORE_CTX_get0_param(ctx));
    ExpectIntEQ(X509_VERIFY_PARAM_set1_host(param, "not-example.com", 0), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_HOSTNAME_MISMATCH);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(leaf);
    X509_free(ca);
#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA &&
        * !NO_ASN_TIME && !NO_ASN */
    return EXPECT_RESULT();
}

/* The trust anchor's own pathLenConstraint must bound the path (matching
 * OpenSSL's -partial_chain behavior and wolfSSL's native ParseCertRelative).
 * Trust chainF-ICA2 (pathlen:0) directly as a partial-chain anchor and verify
 * the entity through chainF-ICA1 (a CA): chainF-ICA1 exceeds the anchor's
 * pathlen:0, so it must be rejected.  This exercises the anchor-seeding branch
 * of X509StoreCheckPathLen() (the violation comes from the anchor's constraint,
 * not an intermediate's). */
int test_wolfSSL_X509_verify_cert_pathlen_anchor(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509* ica2 = NULL;
    X509* ica1 = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* inter = NULL;

    ExpectNotNull(ica2 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-ICA2-pathlen0.pem"));
    ExpectNotNull(ica1 = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-ICA1-pathlen1.pem"));
    ExpectNotNull(leaf = test_wolfSSL_X509_STORE_CTX_ex_helper(
        "./certs/test-pathlen/chainF-entity.pem"));

    /* Trust the pathlen:0 intermediate directly as a partial-chain anchor. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ica2), 1);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
    ExpectNotNull(inter = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(inter, ica1), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, inter), 1);
    /* Must be rejected: chainF-ICA1 exceeds anchor chainF-ICA2's pathlen:0. */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_PATH_LENGTH_EXCEEDED);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(inter);
    X509_free(ica2);
    X509_free(ica1);
    X509_free(leaf);
#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_CTX_ex(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
   !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509_STORE_test_data testData;
    XMEMSET((void *)&testData, 0, sizeof(X509_STORE_test_data));
    testData.caFile =     "./certs/ca-cert.pem";
    testData.caIntFile =  "./certs/intermediate/ca-int-cert.pem";
    testData.caInt2File = "./certs/intermediate/ca-int2-cert.pem";
    testData.leafFile =   "./certs/intermediate/server-chain.pem";

    ExpectNotNull(testData.x509Ca = \
                  test_wolfSSL_X509_STORE_CTX_ex_helper(testData.caFile));
    ExpectNotNull(testData.x509CaInt = \
                  test_wolfSSL_X509_STORE_CTX_ex_helper(testData.caIntFile));
    ExpectNotNull(testData.x509CaInt2 = \
                  test_wolfSSL_X509_STORE_CTX_ex_helper(testData.caInt2File));
    ExpectNotNull(testData.x509Leaf = \
                  test_wolfSSL_X509_STORE_CTX_ex_helper(testData.leafFile));
    ExpectNotNull(testData.expectedChain = sk_X509_new_null());
    ExpectIntGE(sk_X509_push(testData.expectedChain, testData.x509Leaf), 1);
    ExpectIntGE(sk_X509_push(testData.expectedChain, testData.x509CaInt2), 1);
    ExpectIntGE(sk_X509_push(testData.expectedChain, testData.x509CaInt), 1);
    ExpectIntGE(sk_X509_push(testData.expectedChain, testData.x509Ca), 1);

    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex1(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex2(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex3(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex4(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex5(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex6(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex7(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex8(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex9(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex10(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex11(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex_partial_chain_neg(&testData), 1);
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex_partial_chain_mixed(&testData),
        1);
    ExpectIntEQ(
        test_wolfSSL_X509_STORE_CTX_ex_partial_chain_untrusted_terminal(
            &testData), 1);
    ExpectIntEQ(
        test_wolfSSL_X509_STORE_CTX_ex_partial_chain_cb_reject(&testData), 1);
#ifdef HAVE_ECC
    ExpectIntEQ(test_wolfSSL_X509_STORE_CTX_ex12(), 1);
#endif

    if(testData.x509Ca) {
        X509_free(testData.x509Ca);
    }
    if(testData.x509CaInt) {
        X509_free(testData.x509CaInt);
    }
    if(testData.x509CaInt2) {
        X509_free(testData.x509CaInt2);
    }
    if(testData.x509Leaf) {
        X509_free(testData.x509Leaf);
    }
    if (testData.expectedChain) {
        sk_X509_free(testData.expectedChain);
    }

#endif /* defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
        * !defined(NO_FILESYSTEM) && !defined(NO_RSA) */

    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM)
/* Regression: an untrusted intermediate supplied to wolfSSL_X509_verify_cert()
 * via the X509_STORE_CTX_init "chain" argument must never be treated as a
 * trust anchor.  Verification may only succeed when the chain terminates at a
 * certificate the caller actually trusts.
 *
 *     leaf (CN=www.example.test) <- int-ca (CA) <- root-ca (self-signed)
 *
 * The attack sub-cases (empty trust store, a populated-but-wrong trust anchor,
 * and a tampered intermediate signature) must all be rejected; the single- and
 * two-intermediate chains that genuinely reach the trusted root must still
 * verify.  Certificates live in certs/intermediate/untrusted_anchor/.
 */
#define UA_CERT_DIR "./certs/intermediate/untrusted_anchor/"

static X509* untrusted_inter_load(const char* file)
{
    return X509_load_certificate_file(file, SSL_FILETYPE_PEM);
}

/* Positive control: leaf <- int-ca <- root with the genuine self-signed root
 * trusted.  Must verify - guards against a test that merely rejects
 * everything. */
static int test_untrusted_inter_sanity(X509* leaf, X509* inter, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    /* Chain reaches the trusted root -> must verify. */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Model a waived error retained on the leaf while an issuer two levels
 * above it is retried. A missing-issuer waiver must not rescue the path. */
static int retryLeafSeen;
static int retryMissing;
static int retryPathCb(int ok, X509_STORE_CTX* ctx)
{
    if (ok && !retryLeafSeen && ctx->error_depth == 0) {
        retryLeafSeen = 1;
        ctx->error = X509_V_ERR_CERT_HAS_EXPIRED;
    }
    if (!ok && ctx->error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY)
        retryMissing++;
    return 1;
}

enum RetryAnchor { RETRY_NONE, RETRY_CM, RETRY_PARTIAL, RETRY_LEAF };

static int test_inter_key_retry(X509* leaf, X509* inter, X509* inter2,
    X509* root, enum RetryAnchor anchor)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;
    int trusted = anchor != RETRY_NONE;
    int i;
    Signer* signer = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < CA_TABLE_SIZE && signer == NULL; i++)
            signer = store->cm->caTable[i];
        ExpectNotNull(signer);
    }
    /* Trust the intermediate directly in the CM only. The copy in the
     * untrusted list still leads to the incompatible root first. */
    if (anchor == RETRY_CM && EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(store->cm,
            inter->derCert->buffer, (long)inter->derCert->length,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }
    /* A trusted leaf requires backtracking past the first retry. */
    if (anchor == RETRY_PARTIAL || anchor == RETRY_LEAF) {
        ExpectIntEQ(X509_STORE_add_cert(store,
            anchor == RETRY_PARTIAL ? inter2 : leaf), 1);
        ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
    }
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectIntGT(sk_X509_push(untrusted, inter2), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    if (EXPECT_SUCCESS()) {
        signer->keyOID = 0;
        retryLeafSeen = retryMissing = 0;
        X509_STORE_CTX_set_verify_cb(ctx, retryPathCb);
        ExpectIntEQ(X509_verify_cert(ctx), trusted);
        ExpectIntEQ(retryLeafSeen, 1);
        ExpectIntEQ(retryMissing, 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), trusted ?
            X509_V_ERR_CERT_HAS_EXPIRED :
            X509_V_ERR_CERT_SIGNATURE_FAILURE);
        ExpectIntEQ(ctx->error_depth, trusted ? 0 : 2);
        if (anchor == RETRY_PARTIAL || anchor == RETRY_LEAF) {
            STACK_OF(X509)* chain = X509_STORE_CTX_get_chain(ctx);
            int count = anchor == RETRY_PARTIAL ? 2 : 1;

            ExpectNotNull(chain);
            ExpectIntEQ(sk_X509_num(chain), count);
            ExpectIntEQ(X509_cmp(sk_X509_value(chain, count - 1),
                anchor == RETRY_PARTIAL ? inter2 : leaf), 0);
        }
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* After a key mismatch, a later candidate can fail X509StoreAddCa or
 * verification. The saved mismatch must stay in force. A partial-chain
 * success must keep the retained path error, not the rejected candidate. */
static int test_inter_key_retry_failed_alt(X509* leaf, X509* inter,
    X509* inter2, X509* tampered, X509* root, int partial, int useCb)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;
    int i;
    Signer* signer = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < CA_TABLE_SIZE && signer == NULL; i++)
            signer = store->cm->caTable[i];
        ExpectNotNull(signer);
    }
    if (partial) {
        ExpectIntEQ(X509_STORE_add_cert(store, inter2), 1);
        ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
    }
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectIntGT(sk_X509_push(untrusted, inter2), 0);
    ExpectIntGT(sk_X509_push(untrusted, tampered), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    if (EXPECT_SUCCESS()) {
        signer->keyOID = 0;
        retryLeafSeen = retryMissing = 0;
        if (useCb)
            X509_STORE_CTX_set_verify_cb(ctx, retryPathCb);
        if (partial) {
            ExpectIntEQ(X509_verify_cert(ctx), 1);
            ExpectIntEQ(X509_STORE_CTX_get_error(ctx), useCb ?
                X509_V_ERR_CERT_HAS_EXPIRED : X509_V_OK);
            if (useCb) {
                ExpectIntEQ(retryLeafSeen, 1);
                ExpectIntEQ(ctx->error_depth, 0);
            }
        }
        else {
            ExpectIntEQ(X509_verify_cert(ctx), 0);
            ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
                X509_V_ERR_CERT_SIGNATURE_FAILURE);
            ExpectIntEQ(retryMissing, 0);
        }
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Positive control with two untrusted intermediates:
 *     leaf-deep <- int-ca2 <- int-ca <- root  (root trusted).
 * A legitimate multi-level chain that genuinely reaches the trusted root must
 * still verify; guards against over-rejecting deeper chains. */
static int test_untrusted_inter_two_level(X509* leafDeep, X509* inter,
    X509* inter2, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectIntGT(sk_X509_push(untrusted, inter2), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    /* Two-level chain reaches the trusted root -> must verify. */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Empty trust store.  The untrusted intermediate must not anchor the path -
 * with nothing trusted, verification must fail. */
static int test_untrusted_inter_empty_store(X509* leaf, X509* inter)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    /* Intentionally empty: no trusted certificates added. */
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    /* No trust anchor exists -> rejected with "issuer not found". */
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Populated but wrong trust store.  An unrelated self-signed root is trusted;
 * it did not issue the intermediate, so verification must fail. */
static int test_untrusted_inter_wrong_anchor(X509* leaf, X509* inter,
    X509* wrongRoot)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, wrongRoot), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    /* Trusted root did not issue the intermediate -> "issuer not found". */
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Tampered intermediate signature.  The real root is trusted but the
 * intermediate's outer signature is corrupt, so it is not authentically
 * signed - verification must fail. */
static int test_untrusted_inter_tampered(X509* leaf, X509* tamperedInter,
    X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, tamperedInter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    /* Intermediate is not authentically signed -> rejected.  Assert only the
     * rejection (error != X509_V_OK), not a specific code: wolfSSL currently
     * surfaces the corrupt intermediate as "no valid issuer" rather than a
     * signature-failure error, and pinning that quirk would turn a future
     * error-reporting improvement into a spurious test failure. */
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Reuse one store across a rejected verification followed immediately by a
 * good one.  The rejected attempt temporarily loads an intermediate into the
 * store's CertManager and pushes the caller intermediates onto its working
 * list; a failed check must clean both up so the store is left in a pristine
 * state.  Verifying a genuine chain on the same store right afterwards proves
 * nothing stale was left behind. */
static int test_untrusted_inter_reused_store(X509* leaf, X509* inter,
    X509* tamperedInter, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* badChain = NULL;
    STACK_OF(X509)* goodChain = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);

    /* First: a chain that must be rejected (tampered intermediate signature).
     * This is the path that loads the intermediate into the store. */
    ExpectNotNull(badChain = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(badChain, tamperedInter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, badChain), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* Then: reuse the SAME store for the genuine chain.  If the failed check
     * left stale state behind (a temporarily-loaded intermediate or
     * unrestored working list), this would misbehave. */
    ExpectNotNull(goodChain = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(goodChain, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, goodChain), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(badChain);
    sk_X509_free(goodChain);
    return EXPECT_RESULT();
}

/* A verification that loads an intermediate must not leave it behind to anchor
 * a later chain.  Verify a genuine chain on the store (which temporarily loads
 * the intermediate), then reuse the SAME store to verify the leaf alone with
 * NO intermediate supplied: the leaf's issuer is not in the trusted store, so
 * it must be rejected.  If the first check left the intermediate loaded, this
 * second one would wrongly succeed. */
static int test_untrusted_inter_no_stale_anchor(X509* leaf, X509* inter,
    X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* chain = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);

    /* First: genuine chain verifies (temporarily loads the intermediate). */
    ExpectNotNull(chain = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(chain, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, chain), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* Then: reuse the SAME store, leaf alone, NO intermediate supplied.  The
     * leaf's issuer is not trusted, so this must be rejected.  A stale
     * intermediate left behind by the first check would wrongly anchor it. */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(chain);
    return EXPECT_RESULT();
}

/* Depth exhaustion: a chain that cannot be walked to the trusted anchor within
 * the configured path-building depth budget must be rejected,.
 *
 *     leaf-deep <- int-ca2 <- int-ca <- root  (root trusted)
 *
 * The chain is genuine and verifies at the default depth (covered by
 * test_untrusted_inter_two_level); here the depth is capped below the chain
 * length so the budget is consumed before the trusted root is reached.  The
 * fix must report it as "certificate chain too long". Also covers valid,
 * negative, INT_MAX and unset depths. */
static int test_untrusted_inter_depth_exhaustion(X509* leafDeep, X509* inter,
    X509* inter2, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectIntGT(sk_X509_push(untrusted, inter2), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    /* depth N allows N intermediates; this chain has two */
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);
    /* Check that depth of 1 also fails */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    X509_STORE_CTX_set_depth(ctx, 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);
    /* check that correct depth value is accepted */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    X509_STORE_CTX_set_depth(ctx, 2);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    /* init clears a depth set before it */
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    /* negative depth rejects the chain */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    X509_STORE_CTX_set_depth(ctx, -1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);
    /* INT_MAX must not overflow the depth budget */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    X509_STORE_CTX_set_depth(ctx, INT_MAX);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    /* a positive depth written directly (no setter) is still honored */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
    if (ctx != NULL)
        ctx->depth = 1;
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Cert the callback below vetoes, and whether it was asked about it. */
static X509* depthRejectCert;
static int depthRejectSeen;

static int depth_reject_cb(int ok, X509_STORE_CTX* store_ctx)
{
    if (ok && X509_STORE_CTX_get_current_cert(store_ctx) == depthRejectCert) {
        depthRejectSeen = 1;
        /* Reject a certificate the verification itself accepted. */
        return 0;
    }
    return ok;
}

/* The trust anchor never counts against depth, including one from
 * trusted_stack or store->certs + PARTIAL_CHAIN.
 *
 *     int-ca <- root          verifies at depth 0
 *     leaf <- int-ca <- root  verifies at depth 1, too long at depth 0
 *     leaf <- int-ca          int-ca in store->certs: verifies at depth 0
 *                             only with PARTIAL_CHAIN (store or ctx flag);
 *                             int-ca is not self-issued, so without it the
 *                             chain is too long */
static int test_untrusted_inter_depth_trusted_stack(X509* leaf, X509* inter,
    X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, root), 0);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, inter, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    /* A negative depth rejects every chain, even a cert issued
     * directly by the anchor or the self-signed anchor itself */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, inter, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_depth(ctx, -1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);
    ExpectIntEQ(X509_STORE_CTX_get_error_depth(ctx), 0);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, root, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, root, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_depth(ctx, INT_MIN);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_depth(ctx, 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    X509_STORE_free(store);
    store = NULL;

    /* int-ca in store->certs is trusted but not self-issued: without
     * PARTIAL_CHAIN it cannot end the path, so depth 0 is too long */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, inter), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_CERT_CHAIN_TOO_LONG);

    /* ctx-level PARTIAL_CHAIN anchors the leaf at int-ca at depth 0 */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    /* fresh ctx below: init does not clear the ctx-level flag */
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* store-level PARTIAL_CHAIN does the same */
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_depth(ctx, 0);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    /* With root in the CertManager, int-ca verifies and only the verify
     * callback rejects it. That veto must hold at depth 0, where the budget
     * runs out on int-ca, just as it does at depth 1. */
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    depthRejectCert = inter;

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, depth_reject_cb);
    X509_STORE_CTX_set_depth(ctx, 1);
    depthRejectSeen = 0;
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(depthRejectSeen, 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_UNSPECIFIED);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, depth_reject_cb);
    X509_STORE_CTX_set_depth(ctx, 0);
    depthRejectSeen = 0;
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(depthRejectSeen, 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_UNSPECIFIED);
    depthRejectCert = NULL;

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    sk_X509_free(trusted);
    return EXPECT_RESULT();
}

/* Issuer cycle: loop-a and loop-b are CAs that issued each other and
 * loop-leaf is issued by loop-a; none reach the trusted root.  Path building
 * must not walk leaf <- loop-a <- loop-b <- loop-a <- ... until the depth
 * budget runs out: at INT_MAX ("unlimited") that is ~2^31 signature checks
 * and chain pushes.  A cert already on the path is never reused as an issuer,
 * so the cycle, not the budget, ends the search. */
static int test_untrusted_inter_issuer_cycle(X509* loopLeaf, X509* loopA,
    X509* loopB, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, loopA), 0);
    ExpectIntGT(sk_X509_push(untrusted, loopB), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, loopLeaf, untrusted), 1);
    X509_STORE_CTX_set_depth(ctx, INT_MAX);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    /* default depth: still "no issuer", not "chain too long" */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, loopLeaf, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}

/* Caller-owned trusted stack (X509_STORE_CTX_set0_trusted_stack): chain
 * building appends the caller-supplied intermediates to an internal working
 * copy, never to the caller's stack.  If the caller's stack were modified and
 * an intermediate left behind, a later verification reusing the stack/ctx
 * would treat it as a trust anchor.
 *
 *     leaf <- int-ca <- root, with root supplied via the trusted_stack.
 *
 * Verify the chain (which reaches root in the trusted stack), then assert the
 * trusted stack is left exactly as the caller supplied it: only root. */
static int test_untrusted_inter_trusted_stack_cleanup(X509* leaf, X509* inter,
    X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, root), 0);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    /* Chain reaches root in the trusted stack -> verifies. */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    /* The trusted stack must be left exactly as supplied: verification builds
     * the chain on a private copy, so nothing is appended to or removed from
     * the caller's stack - only root remains. */
    ExpectIntEQ(sk_X509_num(trusted), 1);
    ExpectPtrEq(sk_X509_value(trusted, 0), root);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    sk_X509_free(trusted);
    return EXPECT_RESULT();
}

/* Trusted-stack counterpart of test_untrusted_inter_store_stack_unchanged: the
 * caller's set0_trusted_stack must not be mutated - not even reordered - by the
 * retry path.  Put the tampered candidate ahead of root in the trusted stack so
 * the verifier hits it first and takes X509VerifyCertSetupRetry (which moves
 * failed candidates around on the internal copy), supply the genuine int-ca via
 * the untrusted stack, then assert the trusted stack's exact contents and order
 * after both a succeeding and a failing verification. */
static int test_untrusted_inter_trusted_stack_unchanged(X509* leaf, X509* inter,
    X509* tamperedInter, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(trusted = sk_X509_new_null());
    /* Tampered candidate ahead of root forces the retry path over the trusted
     * stack. */
    ExpectIntGT(sk_X509_push(trusted, tamperedInter), 0);
    ExpectIntGT(sk_X509_push(trusted, root), 0);

    /* Succeeding verification: genuine int-ca arrives via the untrusted stack. */
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* Trusted stack unchanged in contents and order. */
    ExpectIntEQ(sk_X509_num(trusted), 2);
    ExpectPtrEq(sk_X509_value(trusted, 0), tamperedInter);
    ExpectPtrEq(sk_X509_value(trusted, 1), root);

    /* Failing verification on the same trusted stack: no genuine issuer. */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);

    ExpectIntEQ(sk_X509_num(trusted), 2);
    ExpectPtrEq(sk_X509_value(trusted, 0), tamperedInter);
    ExpectPtrEq(sk_X509_value(trusted, 1), root);

    X509_STORE_free(store);
    sk_X509_free(untrusted);
    sk_X509_free(trusted);
    return EXPECT_RESULT();
}

/* One mixed-candidate verification: leaf with both the tampered intermediate
 * (broken outer signature, same subject as int-ca) and the genuine int-ca in
 * the untrusted stack, in the given push order.  The chain must verify - the
 * verifier tries the candidates and recovers via X509VerifyCertSetupRetry when
 * it hits the tampered one first.  A recovered chain reports X509_V_OK. */
static int untrusted_inter_retry_one(X509_STORE* store, X509* leaf,
    X509* first, X509* second)
{
    EXPECT_DECLS;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* mixed = NULL;

    ExpectNotNull(mixed = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(mixed, first), 0);
    ExpectIntGT(sk_X509_push(mixed, second), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, mixed), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    sk_X509_free(mixed);
    return EXPECT_RESULT();
}

/* Retry path: when several caller-supplied candidates share a subject, the
 * verifier tries one, fails, and retries with another
 * (X509VerifyCertSetupRetry), moving entries through an internal "failed" list.
 * Exercise BOTH push orderings so that, whichever order the verifier enumerates
 * same-subject candidates, at least one ordering forces it to hit the tampered
 * candidate first and recover.  Then prove the store is left clean: a later
 * verification on the same store with only the tampered intermediate must fail
 * (no genuine int-ca left behind), and one with the genuine intermediate must
 * still succeed. */
static int test_untrusted_inter_retry(X509* leaf, X509* inter,
    X509* tamperedInter, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* goodOnly = NULL;
    STACK_OF(X509)* badOnly = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);

    /* Both orderings verify and report X509_V_OK. */
    ExpectIntEQ(untrusted_inter_retry_one(store, leaf, tamperedInter, inter), 1);
    ExpectIntEQ(untrusted_inter_retry_one(store, leaf, inter, tamperedInter), 1);

    /* Reuse the SAME store with only the tampered intermediate: must fail.  If
     * a retry above left the genuine int-ca behind in the store, this would
     * wrongly succeed. */
    ExpectNotNull(badOnly = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(badOnly, tamperedInter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, badOnly), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* Reuse the SAME store with the genuine intermediate: must still succeed,
     * proving the retry left no stale state that breaks later verifications. */
    ExpectNotNull(goodOnly = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(goodOnly, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, goodOnly), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(goodOnly);
    sk_X509_free(badOnly);
    return EXPECT_RESULT();
}

/* A first-link signature failure must not leave the caller-supplied issuer
 * loaded in the store's CertManager.  X509_verify_cert() adds it as a
 * WOLFSSL_TEMP_CA before checking the child; if the check fails the anchor has
 * to go with it.  The compat verifier drops TEMP_CAs before its own trust
 * check, so residue is only visible through another user of the same
 * CertManager - signer lookups there do not filter on type. */
static int test_untrusted_inter_no_temp_ca_residue(X509* leaf, X509* inter,
    X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;
    X509* badLeaf = NULL;
    unsigned char* der = NULL;
    const unsigned char* p = NULL;
    int derSz = 0;

    /* Flip a bit in the trailing signature BIT STRING: the leaf still names
     * inter as its issuer, so inter is still selected and loaded, but the
     * signature check against it now fails. */
    ExpectIntGT(derSz = wolfSSL_i2d_X509(leaf, &der), 0);
    ExpectNotNull(der);
    if (EXPECT_SUCCESS() && der != NULL) {
        der[derSz - 1] ^= 0x01;
        p = der;
        ExpectNotNull(badLeaf = wolfSSL_d2i_X509(NULL, &p, derSz));
        der[derSz - 1] ^= 0x01;
    }

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, badLeaf, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    /* Only root was ever trusted, so the genuine leaf must not verify through
     * the CertManager.  It would if inter were still resident as a TEMP_CA. */
    if (EXPECT_SUCCESS() && store != NULL && der != NULL) {
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(store->cm, der, derSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    X509_free(badLeaf);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    return EXPECT_RESULT();
}

/* Retry-path chain integrity: a tampered same-subject candidate tried and
 * rejected before the genuine intermediate succeeds must not appear in the
 * reported chain.  Drive the retry path (tampered candidate ahead of the
 * genuine one), then confirm X509_STORE_CTX_get0_chain() contains the genuine
 * intermediate and never the rejected sibling.  Certs are compared by content
 * (X509_cmp) since the chain need not hold the caller's pointers.
 * NOTE: this exercises the retry/failedCerts machinery via the untrusted
 * stack.  The terminal-anchor failedCerts guard is covered separately by
 * test_untrusted_inter_terminal_anchor_rejected(). */
static int test_untrusted_inter_chain_excludes_rejected(X509* leaf, X509* inter,
    X509* tamperedInter, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* mixed = NULL;
    STACK_OF(X509)* chain = NULL;
    int i;
    int foundInter = 0;
    int foundTampered = 0;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);

    /* Tampered candidate first forces the verifier to try and reject it,
     * moving it into the internal failedCerts list, before recovering with the
     * genuine intermediate. */
    ExpectNotNull(mixed = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(mixed, tamperedInter), 0);
    ExpectIntGT(sk_X509_push(mixed, inter), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, mixed), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    ExpectNotNull(chain = X509_STORE_CTX_get0_chain(ctx));
    for (i = 0; i < sk_X509_num(chain); i++) {
        X509* c = sk_X509_value(chain, i);
        if (c != NULL && X509_cmp(c, inter) == 0)
            foundInter = 1;
        if (c != NULL && X509_cmp(c, tamperedInter) == 0)
            foundTampered = 1;
    }
    ExpectIntEQ(foundInter, 1);
    ExpectIntEQ(foundTampered, 0);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(mixed);
    return EXPECT_RESULT();
}

#ifndef NO_TLS
/* Terminal-anchor variant of the above: drive the failedCerts guard on the
 * issuer looked up after the CertManager verification succeeds.
 *
 * The anchors live in the CertManager (loaded from file) rather than on
 * store->certs, so the terminal lookup consults set0_trusted_stack.  That
 * stack holds only the tampered intermediate, which is a same-subject sibling
 * of the genuine one: the verifier tries it as the leaf's issuer, fails to
 * verify it against the root, and moves it to failedCerts.  The leaf then
 * verifies directly against the CertManager copy of int-ca, and the terminal
 * X509StoreGetIssuerEx() finds the tampered cert again by name+AKID.  Without
 * the guard it would be pushed onto the reported chain.
 *
 * The trusted stack replaces the store's anchors, so the CertManager copy of
 * int-ca may not anchor the leaf either: the verification fails, and the
 * tampered cert must still not be on the chain. */
static int test_untrusted_inter_terminal_anchor_rejected(X509* leaf,
    X509* inter, X509* tamperedInter, X509* root)
{
    EXPECT_DECLS;
    SSL_CTX* sslCtx = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* chain = NULL;
    int i;
    int foundTampered = 0;
    int storeOwned = 0;

    /* SSL_CTX_set_cert_store() pushes store->certs into the CertManager and
     * detaches the stack, so int-ca becomes a CM anchor and the terminal
     * lookup has to fall back to the caller's trusted stack. */
#ifndef NO_WOLFSSL_SERVER
    ExpectNotNull(sslCtx = SSL_CTX_new(wolfSSLv23_server_method()));
#else
    ExpectNotNull(sslCtx = SSL_CTX_new(wolfSSLv23_client_method()));
#endif
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, inter), 1);
    if (store != NULL && sslCtx != NULL) {
        SSL_CTX_set_cert_store(sslCtx, store);
        storeOwned = 1;
    }

    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, tamperedInter), 0);

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);

    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    chain = X509_STORE_CTX_get0_chain(ctx);
    for (i = 0; i < sk_X509_num(chain); i++) {
        X509* c = sk_X509_value(chain, i);
        if (c != NULL && X509_cmp(c, tamperedInter) == 0)
            foundTampered = 1;
    }
    ExpectIntEQ(foundTampered, 0);

    X509_STORE_CTX_free(ctx);
    sk_X509_free(trusted);
    /* store ownership passes to sslCtx only when both allocations succeeded */
    if (!storeOwned)
        X509_STORE_free(store);
    SSL_CTX_free(sslCtx);
    return EXPECT_RESULT();
}
#endif /* NO_TLS */

/* The store's cert stack is shared by every X509_STORE_CTX (and every SSL
 * connection) using the store, so verification must not modify it.  Chain
 * building appends caller-supplied intermediates and moves failed retry
 * candidates around on an internal copy only.  Put a tampered candidate on
 * store->certs ahead of the genuine one so the verifier takes the retry path
 * (which used to reorder the stack), then assert the stack's exact contents
 * and order after both a succeeding and a failing verification. */
static int test_untrusted_inter_store_stack_unchanged(X509* leaf, X509* inter,
    X509* tamperedInter, X509* inter2, X509* root)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    /* Non-self-signed certs land on store->certs, in add order. */
    ExpectIntEQ(X509_STORE_add_cert(store, tamperedInter), 1);
    ExpectIntEQ(X509_STORE_add_cert(store, inter2), 1);
    ExpectIntEQ(sk_X509_num(store->certs), 2);

    /* Succeeding verification: the tampered candidate is hit first and the
     * genuine intermediate arrives via the untrusted stack, forcing a retry.
     * A recovered chain reports X509_V_OK. */
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    ExpectIntEQ(sk_X509_num(store->certs), 2);
    ExpectPtrEq(sk_X509_value(store->certs, 0), tamperedInter);
    ExpectPtrEq(sk_X509_value(store->certs, 1), inter2);

    /* Failing verification on the same store: no genuine issuer available. */
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntNE(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);

    ExpectIntEQ(sk_X509_num(store->certs), 2);
    ExpectPtrEq(sk_X509_value(store->certs, 0), tamperedInter);
    ExpectPtrEq(sk_X509_value(store->certs, 1), inter2);

    X509_STORE_free(store);
    sk_X509_free(untrusted);
    return EXPECT_RESULT();
}
#endif /* OPENSSL_EXTRA && !NO_RSA && !NO_CERTS && !NO_FILESYSTEM */

int test_X509_verify_cert_untrusted_inter(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM)
    X509* leaf = NULL;
    X509* leafDeep = NULL;
    X509* inter = NULL;
    X509* inter2 = NULL;
    X509* tamperedInter = NULL;
    X509* root = NULL;
    X509* wrongRoot = NULL;
    X509* loopA = NULL;
    X509* loopB = NULL;
    X509* loopLeaf = NULL;
    int sanityRes = 0;
    int twoLevelRes = 0;
    int emptyStoreRes = 0;
    int wrongAnchorRes = 0;
    int tamperedRes = 0;
    int reusedStoreRes = 0;
    int noStaleRes = 0;
    int depthExhaustRes = 0;
    int depthTrustedStackRes = 0;
    int issuerCycleRes = 0;
    int trustedStackCleanupRes = 0;
    int trustedStackUnchangedRes = 0;
    int retryRes = 0;
    int noTempCaResidueRes = 0;
    int chainExcludesRes = 0;
#ifndef NO_TLS
    int terminalAnchorRes = 0;
#endif
    int storeStackRes = 0;

    ExpectNotNull(leaf = untrusted_inter_load(UA_CERT_DIR "leaf-cert.pem"));
    ExpectNotNull(leafDeep =
        untrusted_inter_load(UA_CERT_DIR "leaf-deep-cert.pem"));
    ExpectNotNull(inter = untrusted_inter_load(UA_CERT_DIR "int-ca-cert.pem"));
    ExpectNotNull(inter2 =
        untrusted_inter_load(UA_CERT_DIR "int-ca2-cert.pem"));
    ExpectNotNull(tamperedInter =
        untrusted_inter_load(UA_CERT_DIR "int-ca-tampered-cert.pem"));
    ExpectNotNull(root = untrusted_inter_load(UA_CERT_DIR "root-ca-cert.pem"));
    ExpectNotNull(wrongRoot =
        untrusted_inter_load(UA_CERT_DIR "alt-ca-cert.pem"));
    ExpectNotNull(loopA = untrusted_inter_load(UA_CERT_DIR "loop-a-cert.pem"));
    ExpectNotNull(loopB = untrusted_inter_load(UA_CERT_DIR "loop-b-cert.pem"));
    ExpectNotNull(loopLeaf =
        untrusted_inter_load(UA_CERT_DIR "loop-leaf-cert.pem"));

    /* Run every sub-case unconditionally - each reports its own result - so a
     * regression in one does not mask the others. */
    if (leaf != NULL && leafDeep != NULL && inter != NULL && inter2 != NULL &&
            tamperedInter != NULL && root != NULL && wrongRoot != NULL) {
        sanityRes      = test_untrusted_inter_sanity(leaf, inter, root);
        twoLevelRes    = test_untrusted_inter_two_level(leafDeep, inter,
                            inter2, root);
        emptyStoreRes  = test_untrusted_inter_empty_store(leaf, inter);
        wrongAnchorRes = test_untrusted_inter_wrong_anchor(leaf, inter,
                            wrongRoot);
        tamperedRes    = test_untrusted_inter_tampered(leaf, tamperedInter,
                            root);
        reusedStoreRes = test_untrusted_inter_reused_store(leaf, inter,
                            tamperedInter, root);
        noStaleRes     = test_untrusted_inter_no_stale_anchor(leaf, inter,
                            root);
        depthExhaustRes = test_untrusted_inter_depth_exhaustion(leafDeep,
                            inter, inter2, root);
        depthTrustedStackRes = test_untrusted_inter_depth_trusted_stack(leaf,
                            inter, root);
        trustedStackCleanupRes = test_untrusted_inter_trusted_stack_cleanup(
                            leaf, inter, root);
        trustedStackUnchangedRes =
                            test_untrusted_inter_trusted_stack_unchanged(
                            leaf, inter, tamperedInter, root);
        retryRes = test_untrusted_inter_retry(leaf, inter, tamperedInter, root);
        noTempCaResidueRes = test_untrusted_inter_no_temp_ca_residue(leaf,
                            inter, root);
        chainExcludesRes = test_untrusted_inter_chain_excludes_rejected(leaf,
                            inter, tamperedInter, root);
#ifndef NO_TLS
        terminalAnchorRes = test_untrusted_inter_terminal_anchor_rejected(leaf,
                            inter, tamperedInter, root);
#endif
        storeStackRes = test_untrusted_inter_store_stack_unchanged(leaf, inter,
                            tamperedInter, inter2, root);
        ExpectIntEQ(test_inter_key_retry(leafDeep, inter, inter2, root,
            RETRY_NONE), 1);
        ExpectIntEQ(test_inter_key_retry(leafDeep, inter, inter2, root,
            RETRY_CM), 1);
        ExpectIntEQ(test_inter_key_retry(leafDeep, inter, inter2, root,
            RETRY_PARTIAL), 1);
        ExpectIntEQ(test_inter_key_retry(leafDeep, inter, inter2, root,
            RETRY_LEAF), 1);
        ExpectIntEQ(test_inter_key_retry_failed_alt(leafDeep, inter, inter2,
            tamperedInter, root, 0, 1), 1);
        ExpectIntEQ(test_inter_key_retry_failed_alt(leafDeep, inter, inter2,
            tamperedInter, root, 0, 0), 1);
        ExpectIntEQ(test_inter_key_retry_failed_alt(leafDeep, inter, inter2,
            tamperedInter, root, 1, 1), 1);
        ExpectIntEQ(test_inter_key_retry_failed_alt(leafDeep, inter, inter2,
            tamperedInter, root, 1, 0), 1);
        ExpectIntEQ(sanityRes, 1);
        ExpectIntEQ(twoLevelRes, 1);
        ExpectIntEQ(emptyStoreRes, 1);
        ExpectIntEQ(wrongAnchorRes, 1);
        ExpectIntEQ(tamperedRes, 1);
        ExpectIntEQ(reusedStoreRes, 1);
        ExpectIntEQ(noStaleRes, 1);
        ExpectIntEQ(depthExhaustRes, 1);
        ExpectIntEQ(depthTrustedStackRes, 1);
        ExpectIntEQ(trustedStackCleanupRes, 1);
        ExpectIntEQ(trustedStackUnchangedRes, 1);
        ExpectIntEQ(retryRes, 1);
        ExpectIntEQ(noTempCaResidueRes, 1);
        ExpectIntEQ(chainExcludesRes, 1);
#ifndef NO_TLS
        ExpectIntEQ(terminalAnchorRes, 1);
#endif
        ExpectIntEQ(storeStackRes, 1);
    }
    /* Own guard so a missing loop fixture does not skip the sub-cases above. */
    if (loopA != NULL && loopB != NULL && loopLeaf != NULL && root != NULL) {
        issuerCycleRes = test_untrusted_inter_issuer_cycle(loopLeaf, loopA,
                            loopB, root);
        ExpectIntEQ(issuerCycleRes, 1);
    }

    X509_free(leaf);
    X509_free(leafDeep);
    X509_free(inter);
    X509_free(inter2);
    X509_free(tamperedInter);
    X509_free(root);
    X509_free(wrongRoot);
    X509_free(loopA);
    X509_free(loopB);
    X509_free(loopLeaf);
#undef UA_CERT_DIR
#endif /* OPENSSL_EXTRA && !NO_RSA && !NO_CERTS && !NO_FILESYSTEM */
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_ASN_TIME) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
static int reject_revoke_waive_missing(int ok, X509_STORE_CTX* ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);

    (void)ok;
    if (err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY ||
            err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT) {
        return 1;
    }
    if (err == X509_V_ERR_CERT_REVOKED)
        return 0;
    return ok;
}
#endif

/* A date or CRL failure stays on the certificate. A later missing-issuer
 * waiver must not accept the chain. A recovered issuer retry reports
 * X509_V_OK. */
int test_X509_verify_cert_issuer_retry_errors(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_ASN_TIME)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* leaf = NULL;
    X509* inter = NULL;
    X509* tampered = NULL;
    X509* root = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(leaf = X509_load_certificate_file(
        "./certs/intermediate/untrusted_anchor/leaf-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(inter = X509_load_certificate_file(
        "./certs/intermediate/untrusted_anchor/int-ca-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(tampered = X509_load_certificate_file(
        "./certs/intermediate/untrusted_anchor/int-ca-tampered-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(root = X509_load_certificate_file(
        "./certs/intermediate/untrusted_anchor/root-ca-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, tampered), 0);
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;
    sk_X509_free(untrusted);
    untrusted = NULL;

    /* The fixture certificates expire in 2056. A 32-bit time_t cannot
     * hold that date, so this case needs a wider time type. */
    if (sizeof(time_t) >= 8) {
        time_t afterLeaf = (time_t)2800000000;

        ExpectNotNull(untrusted = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(untrusted, inter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
        X509_STORE_CTX_set_time(ctx, 0, afterLeaf);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_HAS_EXPIRED);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(untrusted);
        untrusted = NULL;
    }

    {
        X509* leafDeep = NULL;
        X509* inter2 = NULL;

        ExpectNotNull(leafDeep = X509_load_certificate_file(
            "./certs/intermediate/untrusted_anchor/leaf-deep-cert.pem",
            SSL_FILETYPE_PEM));
        ExpectNotNull(inter2 = X509_load_certificate_file(
            "./certs/intermediate/untrusted_anchor/int-ca2-cert.pem",
            SSL_FILETYPE_PEM));
        ExpectNotNull(untrusted = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(untrusted, tampered), 0);
        ExpectIntGT(sk_X509_push(untrusted, inter), 0);
        ExpectIntGT(sk_X509_push(untrusted, inter2), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leafDeep, untrusted), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(untrusted);
        untrusted = NULL;
        X509_free(leafDeep);
        X509_free(inter2);
    }

#if defined(HAVE_CRL) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    {
        X509* ocspRoot = NULL;
        X509* ocspInter = NULL;
        X509* ocspLeaf = NULL;
        STACK_OF(X509_CRL)* crls = NULL;

        ExpectNotNull(ocspRoot = X509_load_certificate_file(
            "./certs/ocsp/root-ca-cert.pem", SSL_FILETYPE_PEM));
        ExpectNotNull(ocspInter = X509_load_certificate_file(
            "./certs/ocsp/intermediate1-ca-cert.pem", SSL_FILETYPE_PEM));
        ExpectNotNull(ocspLeaf = X509_load_certificate_file(
            "./certs/ocsp/server1-cert.pem", SSL_FILETYPE_PEM));
        X509_STORE_free(store);
        store = NULL;
        sk_X509_free(untrusted);
        untrusted = NULL;
        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, ocspRoot), 1);
        ExpectIntEQ(X509_STORE_set_flags(store,
            X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL), 1);
        ExpectNotNull(untrusted = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(untrusted, ocspInter), 0);
        ExpectNotNull(crls = sk_X509_CRL_new_null());
        {
            X509_CRL* crl = NULL;
            XFILE fp = XFOPEN(
                "./certs/ocsp/intermediate1-ca-crl-revoked.pem", "rb");
            ExpectTrue(fp != XBADFILE);
            if (fp != XBADFILE) {
                crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL,
                    NULL, NULL);
                XFCLOSE(fp);
            }
            ExpectNotNull(crl);
            ExpectIntGT(sk_X509_CRL_push(crls, crl), 0);
        }
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, ocspLeaf, untrusted), 1);
        X509_STORE_CTX_set0_crls(ctx, crls);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, ocspLeaf, untrusted), 1);
        X509_STORE_CTX_set0_crls(ctx, crls);
        X509_STORE_CTX_set_verify_cb(ctx, reject_revoke_waive_missing);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_CRL_pop_free(crls, X509_CRL_free);
        X509_free(ocspRoot);
        X509_free(ocspInter);
        X509_free(ocspLeaf);
    }
#endif

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    X509_free(leaf);
    X509_free(inter);
    X509_free(tampered);
    X509_free(root);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_KEY_GEN) && \
    !defined(NO_SHA256) && !defined(NO_ASN_TIME)
static int reject_date_waive_missing(int ok, X509_STORE_CTX* ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);

    (void)ok;
    if (err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY ||
            err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT) {
        return 1;
    }
    if (err == X509_V_ERR_CERT_HAS_EXPIRED ||
            err == X509_V_ERR_CERT_NOT_YET_VALID) {
        return 0;
    }
    return ok;
}

static int waive_expired_only(int ok, X509_STORE_CTX* ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);

    (void)ok;
    if (err == X509_V_ERR_CERT_HAS_EXPIRED ||
            err == X509_V_ERR_CERT_NOT_YET_VALID) {
        return 1;
    }
    return ok;
}

static int reject_sig_waive_missing(int ok, X509_STORE_CTX* ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);

    (void)ok;
    if (err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY ||
            err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT) {
        return 1;
    }
    if (err == X509_V_ERR_CERT_SIGNATURE_FAILURE)
        return 0;
    return ok;
}

static int accept_and_clear_error(int ok, X509_STORE_CTX* ctx)
{
    (void)ok;
    ctx->error = X509_V_OK;
    return 1;
}

static int gen_retry_rsa_cert(byte* out, int outMax, RsaKey* subj,
    RsaKey* issuer,
    WC_RNG* rng, const char* cn, const byte* issuerDer, int issuerDerSz,
    int isCA, int daysValid)
{
    Cert cert;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA = isCA;
    cert.sigType = CTC_SHA256wRSA;
    cert.daysValid = daysValid;
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (issuerDer == NULL)
        cert.selfSigned = 1;
    else if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    if (wc_MakeCert(&cert, out, (word32)outMax, subj, NULL, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        issuerDer == NULL ? subj : issuer, NULL, rng);
}

#ifdef WOLFSSL_CERT_EXT
static int gen_retry_rsa_cert_ids(byte* out, int outMax, RsaKey* subj,
    RsaKey* issuer, WC_RNG* rng, const char* cn, const byte* issuerDer,
    int issuerDerSz, int isCA, int daysValid, int setSkid, int setAkid)
{
    Cert cert;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA = isCA;
    cert.sigType = CTC_SHA256wRSA;
    cert.daysValid = daysValid;
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (issuerDer == NULL)
        cert.selfSigned = 1;
    else if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    if (setSkid && wc_SetSubjectKeyIdFromPublicKey(&cert, subj, NULL) != 0)
        return -1;
    if (setAkid && issuerDer != NULL &&
            wc_SetAuthKeyIdFromCert(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    if (wc_MakeCert(&cert, out, (word32)outMax, subj, NULL, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        issuerDer == NULL ? subj : issuer, NULL, rng);
}
#endif

#ifdef HAVE_ECC
static int gen_retry_ecc_ca(byte* out, int outMax, ecc_key* subj,
    RsaKey* issuer,
    WC_RNG* rng, const char* cn, const byte* issuerDer, int issuerDerSz)
{
    Cert cert;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA = 1;
    cert.sigType = CTC_SHA256wRSA;
    cert.daysValid = 3650;
#ifdef WOLFSSL_CERT_EXT
    cert.keyUsage = KEYUSE_KEY_CERT_SIGN | KEYUSE_CRL_SIGN;
#endif
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    if (wc_MakeCert(&cert, out, (word32)outMax, NULL, subj, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        issuer, NULL, rng);
}
#endif

static int gen_retry_expired_ca(byte* out, int outMax, RsaKey* subj,
    RsaKey* issuer, WC_RNG* rng, const char* cn, const byte* issuerDer,
    int issuerDerSz)
{
    Cert cert;
    static const byte before[] = {
        0x17, 0x0d, '0', '1', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0',
        'Z'
    };
    static const byte after[] = {
        0x17, 0x0d, '0', '2', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0',
        'Z'
    };

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA = 1;
    cert.sigType = CTC_SHA256wRSA;
    cert.daysValid = 3650;
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    XMEMCPY(cert.beforeDate, before, sizeof(before));
    cert.beforeDateSz = (int)sizeof(before);
    XMEMCPY(cert.afterDate, after, sizeof(after));
    cert.afterDateSz = (int)sizeof(after);
    if (wc_MakeCert(&cert, out, (word32)outMax, subj, NULL, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        issuer, NULL, rng);
}

static X509* load_retry_der(const byte* der, int derSz)
{
    const byte* p = der;

    if (der == NULL || derSz <= 0)
        return NULL;
    return d2i_X509(NULL, &p, derSz);
}

static int retry_der_len_size(int len)
{
    if (len < 128)
        return 1;
    if (len < 256)
        return 2;
    return 3;
}

static int retry_der_put_len(byte* out, int len)
{
    if (len < 128) {
        out[0] = (byte)len;
        return 1;
    }
    if (len < 256) {
        out[0] = 0x81;
        out[1] = (byte)len;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (byte)(len >> 8);
    out[2] = (byte)len;
    return 3;
}

static int retry_der_get_len(const byte* in, int inSz, int* idx, int* len)
{
    int n;

    if (*idx >= inSz)
        return -1;
    n = in[*idx];
    (*idx)++;
    if ((n & 0x80) == 0) {
        *len = n;
        return 0;
    }
    n &= 0x7f;
    if ((n == 0) || (n > 2) || (*idx + n > inSz))
        return -1;
    *len = 0;
    while (n--) {
        *len = (*len << 8) | in[*idx];
        (*idx)++;
    }
    return 0;
}

/* Copy DER and replace the 2048-bit modulus INTEGER with INTEGER 0.
 * The RSA public key sits inside a BIT STRING. */
static int retry_rewrite_zero_mod(const byte* in, int inSz, int* idx,
    byte* out, int outMax, int* outIdx, int target)
{
    int start = *idx;
    int hdr;
    int len;
    int content;
    int wrote;
    int lenSz;
    int nest;
    int end;
    byte tag;

    if (*idx >= inSz)
        return -1;
    tag = in[*idx];
    (*idx)++;
    if (retry_der_get_len(in, inSz, idx, &len) != 0)
        return -1;
    content = *idx;
    if (content + len > inSz)
        return -1;
    nest = ((tag & 0x20) != 0) ||
        ((tag == 0x03) && (target >= content) && (target < content + len));

    if (!nest && (start == target)) {
        if (*outIdx + 3 > outMax)
            return -1;
        out[(*outIdx)++] = 0x02;
        out[(*outIdx)++] = 0x01;
        out[(*outIdx)++] = 0x00;
        *idx = content + len;
        return 0;
    }

    hdr = *outIdx;
    if (*outIdx + 4 > outMax)
        return -1;
    out[(*outIdx)++] = tag;
    *outIdx += 3;
    if (nest) {
        end = content + len;
        *idx = content;
        if (tag == 0x03) {
            if ((len < 1) || (*outIdx >= outMax))
                return -1;
            out[(*outIdx)++] = in[(*idx)++];
        }
        while (*idx < end) {
            if (retry_rewrite_zero_mod(in, inSz, idx, out, outMax, outIdx,
                    target) != 0)
                return -1;
        }
        wrote = *outIdx - (hdr + 4);
    }
    else {
        if (*outIdx + len > outMax)
            return -1;
        XMEMCPY(out + *outIdx, in + content, (size_t)len);
        *outIdx += len;
        *idx = content + len;
        wrote = len;
    }

    lenSz = retry_der_len_size(wrote);
    if (lenSz < 3) {
        XMEMMOVE(out + hdr + 1 + lenSz, out + hdr + 4,
            (size_t)(*outIdx - (hdr + 4)));
        *outIdx -= (3 - lenSz);
    }
    retry_der_put_len(out + hdr + 1, wrote);
    return 0;
}

static int retry_make_zero_mod(const byte* in, int inSz, byte* out, int outMax)
{
    int i;
    int idx = 0;
    int outIdx = 0;
    int target = -1;

    for (i = 0; i < inSz - 5; i++) {
        if ((in[i] == 0x02) && (in[i + 1] == 0x82) &&
                (in[i + 2] == 0x01) && (in[i + 3] == 0x01) &&
                (in[i + 4] == 0x00)) {
            target = i;
            break;
        }
    }
    if (target < 0)
        return -1;
    if (retry_rewrite_zero_mod(in, inSz, &idx, out, outMax, &outIdx,
            target) != 0)
        return -1;
    return outIdx;
}

static int verify_retry_chain(X509* leaf, X509* root, X509** untrusted, int n,
    int (*cb)(int, X509_STORE_CTX*), time_t checkTime, short minRsa,
    int* verifyRet, int* verifyErr)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* un = NULL;
    int i;

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    if (minRsa > 0 && store != NULL && store->cm != NULL)
        store->cm->minRsaKeySz = minRsa;
    ExpectNotNull(un = sk_X509_new_null());
    for (i = 0; i < n; i++)
        ExpectIntGT(sk_X509_push(un, untrusted[i]), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
    if (cb != NULL)
        X509_STORE_CTX_set_verify_cb(ctx, cb);
    if (checkTime != 0)
        X509_STORE_CTX_set_time(ctx, 0, checkTime);
    if (verifyRet != NULL)
        *verifyRet = X509_verify_cert(ctx);
    if (verifyErr != NULL && ctx != NULL)
        *verifyErr = X509_STORE_CTX_get_error(ctx);
    X509_STORE_CTX_free(ctx);
    sk_X509_free(un);
    X509_STORE_free(store);
    return EXPECT_RESULT();
}

/* Reject the leaf after the chain verifies. */
static int reject_leaf_only(int ok, X509_STORE_CTX* ctx)
{
    if (ok && X509_STORE_CTX_get_error_depth(ctx) == 0) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    return ok;
}

/* After a signature failure, reject the trusted self-issued issuer.
 * Handshake issuer reporting uses X509StoreVerifyIssuer(). CERT_REJECTED
 * is already kept at exit. APPLICATION_VERIFICATION shows whether a
 * recovered mismatch still replaces the callback result. */
static int rejectAfterSigFail = 0;

static int reject_after_signature_failure(int ok, X509_STORE_CTX* ctx)
{
    X509* cert = X509_STORE_CTX_get_current_cert(ctx);

    if (!ok) {
        rejectAfterSigFail = 1;
        return ok;
    }
    if (rejectAfterSigFail && (cert != NULL) &&
            (X509_check_issued(cert, cert) == X509_V_OK)) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    return ok;
}

/* Reject a non-CA issuer. Other certificates keep the library result. */
static int reject_invalid_ca(int ok, X509_STORE_CTX* ctx)
{
    if (!ok && (X509_STORE_CTX_get_error(ctx) == X509_V_ERR_INVALID_CA)) {
        return 0;
    }
    return ok;
}

/* Copy src and flip one signature bit. The copy still loads. */
static X509* tamper_retry_sig(X509* src)
{
    unsigned char* der = NULL;
    int derSz;
    const unsigned char* p;
    X509* out = NULL;

    derSz = wolfSSL_i2d_X509(src, &der);
    if ((derSz <= 0) || (der == NULL))
        return NULL;
    der[derSz - 1] ^= 0x01;
    p = der;
    out = wolfSSL_d2i_X509(NULL, &p, derSz);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    return out;
}

#if !defined(NO_DSA) && !defined(HAVE_SELFTEST)
#include <wolfssl/wolfcrypt/dsa.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/asn.h>

/* Encode one DSA INTEGER. Return the encoded size, or -1. */
static int dsa_put_int(byte* out, int outMax, const byte* v, int vSz)
{
    int i = 0;
    int pad = 0;
    int n;

    if ((out == NULL) || (v == NULL) || (vSz <= 0) || (outMax < 3)) {
        return -1;
    }
    while ((i < (vSz - 1)) && (v[i] == 0)) {
        i++;
    }
    if ((v[i] & 0x80) != 0) {
        pad = 1;
    }
    n = vSz - i;
    if ((2 + pad + n) > outMax) {
        return -1;
    }
    out[0] = ASN_INTEGER;
    out[1] = (byte)(pad + n);
    if (pad != 0) {
        out[2] = 0x00;
    }
    XMEMCPY(out + 2 + pad, v + i, (size_t)n);
    return 2 + pad + n;
}

/* Encode a raw r||s DSA signature as a DER SEQUENCE. */
static int dsa_raw_to_der(const byte* raw, int half, byte* out, int outMax)
{
    byte body[80];
    int rSz;
    int sSz;
    int bodySz;

    if ((raw == NULL) || (out == NULL) || (half <= 0) ||
            (half > DSA_MAX_HALF_SIZE)) {
        return -1;
    }
    rSz = dsa_put_int(body, (int)sizeof(body), raw, half);
    if (rSz <= 0) {
        return -1;
    }
    sSz = dsa_put_int(body + rSz, (int)sizeof(body) - rSz, raw + half, half);
    if (sSz <= 0) {
        return -1;
    }
    bodySz = rSz + sSz;
    if ((bodySz >= 0x80) || ((2 + bodySz) > outMax)) {
        return -1;
    }
    out[0] = (byte)(ASN_SEQUENCE | ASN_CONSTRUCTED);
    out[1] = (byte)bodySz;
    XMEMCPY(out + 2, body, (size_t)bodySz);
    return 2 + bodySz;
}

/* Return the larger DSA signature component size, or -1. */
static int dsa_sig_max_comp(X509* cert)
{
    byte sig[128];
    int sigSz = (int)sizeof(sig);
    int idx = 0;
    int seqLen = 0;
    int rLen = 0;
    int sLen = 0;

    if ((cert == NULL) ||
            (wolfSSL_X509_get_signature(cert, sig, &sigSz) !=
                WOLFSSL_SUCCESS) ||
            (sigSz < 8) || (sig[idx++] != (ASN_SEQUENCE | ASN_CONSTRUCTED))) {
        return -1;
    }
    if (sig[idx] < 0x80) {
        seqLen = sig[idx++];
    }
    else if (sig[idx] == 0x81) {
        idx++;
        seqLen = sig[idx++];
    }
    else {
        return -1;
    }
    if ((idx + seqLen) > sigSz) {
        return -1;
    }
    if ((sig[idx++] != ASN_INTEGER) || (idx >= sigSz)) {
        return -1;
    }
    rLen = sig[idx++];
    if ((rLen <= 0) || ((idx + rLen) > sigSz)) {
        return -1;
    }
    if (sig[idx] == 0x00) {
        idx++;
        rLen--;
    }
    idx += rLen;
    if ((idx >= sigSz) || (sig[idx++] != ASN_INTEGER) || (idx >= sigSz)) {
        return -1;
    }
    sLen = sig[idx++];
    if ((sLen <= 0) || ((idx + sLen) > sigSz)) {
        return -1;
    }
    if (sig[idx] == 0x00) {
        sLen--;
    }
    return (rLen > sLen) ? rLen : sLen;
}

static int gen_retry_dsa_ca(byte* out, int outMax, DsaKey* subj, RsaKey* issuer,
    WC_RNG* rng, const char* cn, const byte* issuerDer, int issuerDerSz)
{
    Cert cert;
    int sz;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA = 1;
    cert.sigType = CTC_SHA256wRSA;
    cert.daysValid = 3650;
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    sz = wc_MakeCert_ex(&cert, out, (word32)outMax, DSA_TYPE, subj, rng);
    if (sz <= 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        issuer, NULL, rng);
}

static int gen_retry_dsa_leaf(byte* out, int outMax, RsaKey* subj,
    DsaKey* issuer, WC_RNG* rng, const char* cn, const byte* issuerDer,
    int issuerDerSz)
{
    Cert cert;
    int sz;

    if (wc_InitCert(&cert) != 0)
        return -1;
    /* Exercise the full SHA-256 digest with the 256-bit issuer q. */
    cert.sigType = CTC_SHA256wDSA;
    cert.daysValid = 3650;
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    sz = wc_MakeCert(&cert, out, (word32)outMax, subj, NULL, rng);
    if (sz <= 0)
        return -1;
    /* The template SignCert path does not take a DSA key. Sign the TBS
     * here and append the certificate signature. */
    {
        byte hash[WC_SHA256_DIGEST_SIZE];
        byte raw[DSA_MAX_SIG_SIZE];
        byte derSig[80];
        int half;
        int derSigSz;

        if (wc_Sha256Hash(out, (word32)cert.bodySz, hash) != 0) {
            return -1;
        }
        /* The leaf issuer is a 2048-bit DSA key. q is 256 bits.
         * Do not call mp_unsigned_bin_size. Some builds do not export it. */
        half = DSA_256_HALF_SIZE;
        if ((half <= 0) || (half > DSA_MAX_HALF_SIZE) ||
                ((half * 2) > (int)sizeof(raw))) {
            return -1;
        }
        if (wc_DsaSign_ex(hash, (word32)sizeof(hash), raw, issuer, rng) != 0) {
            return -1;
        }
        derSigSz = dsa_raw_to_der(raw, half, derSig, (int)sizeof(derSig));
        if (derSigSz <= 0) {
            return -1;
        }
        return AddSignature(out, cert.bodySz, derSig, derSigSz, cert.sigType);
    }
}
#endif
#endif

/* A key mismatch tries the next issuer of the same certificate. A date or
 * key-size failure stays on that certificate. A missing-issuer waiver must
 * not accept the chain. */
int test_X509_verify_cert_issuer_retry_candidates(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_KEY_GEN) && \
    !defined(NO_SHA256) && !defined(NO_ASN_TIME)
    WC_RNG rng;
    RsaKey kRoot, kInter, kInter2, kLeaf, kDeep;
#ifdef HAVE_ECC
    ecc_key kEcc;
#endif
    byte derRoot[2048], derInter[2048], derInter2[2048], derLeaf[2048];
    byte derDeep[2048], derShort[2048], derExp[2048];
#ifdef HAVE_ECC
    byte derEcc[2048];
#endif
    int szRoot = 0, szInter = 0, szInter2 = 0, szLeaf = 0, szDeep = 0;
    int szShort = 0, szExp = 0;
#ifdef HAVE_ECC
    int szEcc = 0;
#endif
    X509 *root = NULL, *inter = NULL, *inter2 = NULL, *leaf = NULL;
    X509 *deep = NULL, *shortInter = NULL, *expired = NULL;
#ifdef HAVE_ECC
    X509 *ecc = NULL;
#endif
    int ret = 0, err = 0;
    int rngOk = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&kRoot, 0, sizeof(kRoot));
    XMEMSET(&kInter, 0, sizeof(kInter));
    XMEMSET(&kInter2, 0, sizeof(kInter2));
    XMEMSET(&kLeaf, 0, sizeof(kLeaf));
    XMEMSET(&kDeep, 0, sizeof(kDeep));
#ifdef HAVE_ECC
    XMEMSET(&kEcc, 0, sizeof(kEcc));
#endif

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS())
        rngOk = 1;
    ExpectIntEQ(wc_InitRsaKey(&kRoot, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kInter, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kInter2, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kLeaf, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kDeep, NULL), 0);
#ifdef HAVE_ECC
    ExpectIntEQ(wc_ecc_init(&kEcc), 0);
#endif
    ExpectIntEQ(wc_MakeRsaKey(&kRoot, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kInter, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kInter2, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kLeaf, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kDeep, 2048, 65537, &rng), 0);
#ifdef HAVE_ECC
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &kEcc), 0);
#endif

    if (EXPECT_SUCCESS()) {
        ExpectIntGT(szRoot = gen_retry_rsa_cert(derRoot, (int)sizeof(derRoot),
            &kRoot, NULL, &rng, "Root", NULL, 0, 1, 3650), 0);
        ExpectIntGT(szInter = gen_retry_rsa_cert(derInter,
            (int)sizeof(derInter),
            &kInter, &kRoot, &rng, "Inter", derRoot, szRoot, 1, 3650), 0);
        ExpectIntGT(szInter2 = gen_retry_rsa_cert(derInter2,
            (int)sizeof(derInter2), &kInter2, &kInter, &rng, "Inter2",
            derInter, szInter, 1, 3650), 0);
        ExpectIntGT(szLeaf = gen_retry_rsa_cert(derLeaf, (int)sizeof(derLeaf),
            &kLeaf, &kInter, &rng, "leaf", derInter, szInter, 0, 3650), 0);
        ExpectIntGT(szDeep = gen_retry_rsa_cert(derDeep, (int)sizeof(derDeep),
            &kDeep, &kInter2, &rng, "deep", derInter2, szInter2, 0, 3650), 0);
        ExpectIntGT(szShort = gen_retry_rsa_cert(derShort,
            (int)sizeof(derShort),
            &kInter, &kRoot, &rng, "Inter", derRoot, szRoot, 1, 1), 0);
        ExpectIntGT(szExp = gen_retry_expired_ca(derExp, (int)sizeof(derExp),
            &kInter, &kRoot, &rng, "Inter", derRoot, szRoot), 0);
#ifdef HAVE_ECC
        ExpectIntGT(szEcc = gen_retry_ecc_ca(derEcc, (int)sizeof(derEcc),
            &kEcc, &kRoot, &rng, "Inter", derRoot, szRoot), 0);
#endif
    }

    ExpectNotNull(root = load_retry_der(derRoot, szRoot));
    ExpectNotNull(inter = load_retry_der(derInter, szInter));
    ExpectNotNull(inter2 = load_retry_der(derInter2, szInter2));
    ExpectNotNull(leaf = load_retry_der(derLeaf, szLeaf));
    ExpectNotNull(deep = load_retry_der(derDeep, szDeep));
    ExpectNotNull(shortInter = load_retry_der(derShort, szShort));
    ExpectNotNull(expired = load_retry_der(derExp, szExp));
#ifdef HAVE_ECC
    ExpectNotNull(ecc = load_retry_der(derEcc, szEcc));
#endif

#if !defined(NO_MD5) && !defined(WOLFSSL_ALLOW_MD5_CERT_SIGS) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* The first intermediate uses an unsupported signature hash. It must
     * fail alone, but a second certificate for the same key can work. */
    if (EXPECT_SUCCESS()) {
        static const byte sha256Rsa[] = {
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11
        };
        int i, changed = 0;
        X509* candidates[2] = { NULL, inter };

        /* Change both signature identifiers to md5WithRSAEncryption. */
        for (i = 0; i <= szShort - (int)sizeof(sha256Rsa); i++) {
            if (XMEMCMP(derShort + i, sha256Rsa, sizeof(sha256Rsa)) == 0) {
                derShort[i + sizeof(sha256Rsa) - 1] = 4;
                changed++;
            }
        }
        ExpectIntEQ(changed, 2);
        ExpectNotNull(candidates[0] = load_retry_der(derShort, szShort));
        ExpectIntEQ(verify_retry_chain(leaf, root, candidates, 1, NULL,
            0, 0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, HASH_TYPE_E);
        ExpectIntEQ(verify_retry_chain(leaf, root, candidates, 2, NULL,
            0, 0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);
        X509_free(candidates[0]);
    }
#endif

#ifdef HAVE_ECC
    if (EXPECT_SUCCESS()) {
        X509* orderBad[2];
        X509* orderGood[2];
        X509* deepBad[3];

        orderBad[0] = ecc;
        orderBad[1] = inter;
        orderGood[0] = inter;
        orderGood[1] = ecc;
        ExpectIntEQ(verify_retry_chain(leaf, root, orderBad, 2, NULL, 0, 0,
            &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);
        ExpectIntEQ(verify_retry_chain(leaf, root, orderGood, 2, NULL, 0, 0,
            &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);

        deepBad[0] = inter2;
        deepBad[1] = ecc;
        deepBad[2] = inter;
        ExpectIntEQ(verify_retry_chain(deep, root, deepBad, 3, NULL, 0, 0,
            &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);
    }
#endif

    if (EXPECT_SUCCESS()) {
        X509* onlyExp[1];
        X509* expThenGood[2];

        onlyExp[0] = expired;
        ExpectIntEQ(verify_retry_chain(leaf, root, onlyExp, 1, NULL, 0, 0,
            &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, X509_V_ERR_CERT_HAS_EXPIRED);
        ExpectIntEQ(verify_retry_chain(leaf, root, onlyExp, 1,
            reject_date_waive_missing, 0, 0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, X509_V_ERR_CERT_HAS_EXPIRED);

        expThenGood[0] = expired;
        expThenGood[1] = inter;
        ExpectIntEQ(verify_retry_chain(leaf, root, expThenGood, 2, NULL, 0, 0,
            &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);
    }

    if (EXPECT_SUCCESS()) {
        X509* onlyShort[1];
        time_t future = (time_t)1893456000; /* 2030-01-01 */

        onlyShort[0] = shortInter;
        ExpectIntEQ(verify_retry_chain(leaf, root, onlyShort, 1, NULL, future,
            0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, X509_V_ERR_CERT_HAS_EXPIRED);
        ExpectIntEQ(verify_retry_chain(leaf, root, onlyShort, 1,
            reject_date_waive_missing, future, 0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, X509_V_ERR_CERT_HAS_EXPIRED);
    }

    if (EXPECT_SUCCESS()) {
        X509* onlyInter[1];

        onlyInter[0] = inter;
        ExpectIntEQ(verify_retry_chain(leaf, root, onlyInter, 1, NULL, 0, 4096,
            &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, RSA_KEY_SIZE_E);
        ExpectIntEQ(verify_retry_chain(leaf, root, onlyInter, 1,
            reject_date_waive_missing, 0, 4096, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(err, RSA_KEY_SIZE_E);
    }

#ifdef HAVE_ECC
    if (EXPECT_SUCCESS()) {
        RsaKey kDead, kOrphan;
        byte derDead[2048], derOrphan[2048], derLeafAlt[2048];
        int szDead = 0, szOrphan = 0, szLeafAlt = 0;
        X509 *dead = NULL, *orphan = NULL, *leafAlt = NULL;
        X509* eccThenOrphan[2];

        XMEMSET(&kDead, 0, sizeof(kDead));
        XMEMSET(&kOrphan, 0, sizeof(kOrphan));
        ExpectIntEQ(wc_InitRsaKey(&kDead, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kOrphan, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kDead, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kOrphan, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szDead = gen_retry_rsa_cert(derDead,
                (int)sizeof(derDead), &kDead, NULL, &rng, "Dead", NULL, 0, 1,
                3650), 0);
            ExpectIntGT(szOrphan = gen_retry_rsa_cert(derOrphan,
                (int)sizeof(derOrphan), &kOrphan, &kDead, &rng, "Inter",
                derDead, szDead, 1, 3650), 0);
            ExpectIntGT(szLeafAlt = gen_retry_rsa_cert(derLeafAlt,
                (int)sizeof(derLeafAlt), &kLeaf, &kOrphan, &rng, "leafAlt",
                derOrphan, szOrphan, 0, 3650), 0);
        }
        ExpectNotNull(dead = load_retry_der(derDead, szDead));
        ExpectNotNull(orphan = load_retry_der(derOrphan, szOrphan));
        ExpectNotNull(leafAlt = load_retry_der(derLeafAlt, szLeafAlt));
        if (EXPECT_SUCCESS()) {
            eccThenOrphan[0] = ecc;
            eccThenOrphan[1] = orphan;
            ExpectIntEQ(verify_retry_chain(leafAlt, root, eccThenOrphan, 2,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
            ExpectIntEQ(verify_retry_chain(leafAlt, root, eccThenOrphan, 2,
                reject_date_waive_missing, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
        }
        X509_free(dead);
        X509_free(orphan);
        X509_free(leafAlt);
        wc_FreeRsaKey(&kDead);
        wc_FreeRsaKey(&kOrphan);
    }

    /* A mismatch, then a same-name issuer that verifies the leaf, then a
     * same-name issuer of that intermediate with no matching key. The
     * closed mismatch must survive the tentative descent. */
    if (EXPECT_SUCCESS()) {
        RsaKey kDead, kAlt, kMidBad;
        byte derDead[2048], derAlt[2048], derMidBad[2048], derLeafAlt[2048];
        int szDead = 0, szAlt = 0, szMidBad = 0, szLeafAlt = 0;
        X509 *dead = NULL, *alt = NULL, *midBad = NULL, *leafAlt = NULL;
        X509* descendNoSigner[3];

        XMEMSET(&kDead, 0, sizeof(kDead));
        XMEMSET(&kAlt, 0, sizeof(kAlt));
        XMEMSET(&kMidBad, 0, sizeof(kMidBad));
        ExpectIntEQ(wc_InitRsaKey(&kDead, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kAlt, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kMidBad, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kDead, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kAlt, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kMidBad, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
#ifdef WOLFSSL_CERT_EXT
            ExpectIntGT(szDead = gen_retry_rsa_cert_ids(derDead,
                (int)sizeof(derDead), &kDead, NULL, &rng, "Dead", NULL, 0, 1,
                3650, 1, 0), 0);
            ExpectIntGT(szAlt = gen_retry_rsa_cert_ids(derAlt,
                (int)sizeof(derAlt), &kAlt, &kDead, &rng, "Inter", derDead,
                szDead, 1, 3650, 1, 1), 0);
            ExpectIntGT(szMidBad = gen_retry_rsa_cert_ids(derMidBad,
                (int)sizeof(derMidBad), &kMidBad, &kRoot, &rng, "Dead",
                derRoot, szRoot, 1, 3650, 0, 0), 0);
            ExpectIntGT(szLeafAlt = gen_retry_rsa_cert_ids(derLeafAlt,
                (int)sizeof(derLeafAlt), &kLeaf, &kAlt, &rng, "leafAlt",
                derAlt, szAlt, 0, 3650, 0, 0), 0);
#else
            ExpectIntGT(szDead = gen_retry_rsa_cert(derDead,
                (int)sizeof(derDead), &kDead, NULL, &rng, "Dead", NULL, 0, 1,
                3650), 0);
            ExpectIntGT(szAlt = gen_retry_rsa_cert(derAlt, (int)sizeof(derAlt),
                &kAlt, &kDead, &rng, "Inter", derDead, szDead, 1, 3650), 0);
            ExpectIntGT(szMidBad = gen_retry_rsa_cert(derMidBad,
                (int)sizeof(derMidBad), &kMidBad, &kRoot, &rng, "Dead",
                derRoot, szRoot, 1, 3650), 0);
            ExpectIntGT(szLeafAlt = gen_retry_rsa_cert(derLeafAlt,
                (int)sizeof(derLeafAlt), &kLeaf, &kAlt, &rng, "leafAlt",
                derAlt, szAlt, 0, 3650), 0);
#endif
        }
        ExpectNotNull(dead = load_retry_der(derDead, szDead));
        ExpectNotNull(alt = load_retry_der(derAlt, szAlt));
        ExpectNotNull(midBad = load_retry_der(derMidBad, szMidBad));
        ExpectNotNull(leafAlt = load_retry_der(derLeafAlt, szLeafAlt));
        if (EXPECT_SUCCESS()) {
            descendNoSigner[0] = ecc;
            descendNoSigner[1] = alt;
            descendNoSigner[2] = midBad;
            ExpectIntEQ(verify_retry_chain(leafAlt, root, descendNoSigner, 3,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
        }
        X509_free(dead);
        X509_free(alt);
        X509_free(midBad);
        X509_free(leafAlt);
        wc_FreeRsaKey(&kDead);
        wc_FreeRsaKey(&kAlt);
        wc_FreeRsaKey(&kMidBad);
    }
#endif

    if (EXPECT_SUCCESS()) {
        X509* mismatchThenGood[3];

        mismatchThenGood[0] = expired;
        mismatchThenGood[1] = inter;
        ExpectIntEQ(verify_retry_chain(leaf, root, mismatchThenGood, 2,
            waive_expired_only, 0, 0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);
#ifdef HAVE_ECC
        mismatchThenGood[0] = ecc;
        mismatchThenGood[1] = expired;
        mismatchThenGood[2] = inter;
        ExpectIntEQ(verify_retry_chain(leaf, root, mismatchThenGood, 3,
            waive_expired_only, 0, 0, &ret, &err), TEST_SUCCESS);
        ExpectIntEQ(ret, 1);
        ExpectIntEQ(err, X509_V_OK);

        /* A recovered key mismatch must not hide a later hostname error. */
        {
            X509_STORE* hStore = NULL;
            X509_STORE_CTX* hCtx = NULL;
            STACK_OF(X509)* hUn = NULL;
            X509* eccThenInter[2];

            eccThenInter[0] = ecc;
            eccThenInter[1] = inter;
            ExpectNotNull(hStore = X509_STORE_new());
            ExpectIntEQ(X509_STORE_add_cert(hStore, root), 1);
            ExpectNotNull(hUn = sk_X509_new_null());
            ExpectIntGT(sk_X509_push(hUn, eccThenInter[0]), 0);
            ExpectIntGT(sk_X509_push(hUn, eccThenInter[1]), 0);
            ExpectNotNull(hCtx = X509_STORE_CTX_new());
            ExpectIntEQ(X509_STORE_CTX_init(hCtx, hStore, leaf, hUn), 1);
            ExpectIntEQ(X509_VERIFY_PARAM_set1_host(
                X509_STORE_CTX_get0_param(hCtx), "no-such-host.example", 0),
                1);
            ExpectIntEQ(X509_verify_cert(hCtx), 0);
            ExpectIntEQ(X509_STORE_CTX_get_error(hCtx),
                X509_V_ERR_HOSTNAME_MISMATCH);
            X509_STORE_CTX_free(hCtx);
            sk_X509_free(hUn);
            X509_STORE_free(hStore);
        }
#endif
    }

#ifdef WOLFSSL_CERT_EXT
    if (EXPECT_SUCCESS()) {
        RsaKey kNoSkid;
        byte derRootId[2048], derGoodId[2048], derExpId[2048];
        byte derNoSkid[2048], derLeafId[2048];
#ifdef HAVE_ECC
        byte derEccId[2048];
        int szEccId = 0;
        X509* eccId = NULL;
#endif
        int szRootId = 0, szGoodId = 0, szExpId = 0, szNoSkid = 0;
        int szLeafId = 0;
        X509 *rootId = NULL, *goodId = NULL, *expId = NULL;
        X509 *noSkid = NULL, *leafId = NULL;
        X509* expNoSkidGood[3];

        XMEMSET(&kNoSkid, 0, sizeof(kNoSkid));
        ExpectIntEQ(wc_InitRsaKey(&kNoSkid, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kNoSkid, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szRootId = gen_retry_rsa_cert_ids(derRootId,
                (int)sizeof(derRootId), &kRoot, NULL, &rng, "Root", NULL, 0,
                1, 3650, 1, 0), 0);
            ExpectIntGT(szGoodId = gen_retry_rsa_cert_ids(derGoodId,
                (int)sizeof(derGoodId), &kInter, &kRoot, &rng, "Inter",
                derRootId, szRootId, 1, 3650, 1, 1), 0);
            ExpectIntGT(szExpId = gen_retry_rsa_cert_ids(derExpId,
                (int)sizeof(derExpId), &kInter, &kRoot, &rng, "Inter",
                derRootId, szRootId, 1, -1, 1, 1), 0);
            ExpectIntGT(szNoSkid = gen_retry_rsa_cert_ids(derNoSkid,
                (int)sizeof(derNoSkid), &kNoSkid, &kRoot, &rng, "Inter",
                derRootId, szRootId, 1, 3650, 0, 1), 0);
            ExpectIntGT(szLeafId = gen_retry_rsa_cert_ids(derLeafId,
                (int)sizeof(derLeafId), &kLeaf, &kInter, &rng, "leaf",
                derGoodId, szGoodId, 0, 3650, 0, 1), 0);
#ifdef HAVE_ECC
            {
                Cert eccCert;

                ExpectIntEQ(wc_InitCert(&eccCert), 0);
                eccCert.isCA = 1;
                eccCert.sigType = CTC_SHA256wRSA;
                eccCert.daysValid = 3650;
                eccCert.keyUsage = KEYUSE_KEY_CERT_SIGN | KEYUSE_CRL_SIGN;
                XSTRNCPY(eccCert.subject.commonName, "Inter",
                    CTC_NAME_SIZE - 1);
                ExpectIntEQ(wc_SetIssuerBuffer(&eccCert, derRootId, szRootId),
                    0);
                /* Use the good intermediate SKID so the leaf AKID selects
                 * this ECC candidate before the no-SKID candidate. */
                ExpectIntEQ(wc_SetSubjectKeyIdFromPublicKey(&eccCert, &kInter,
                    NULL), 0);
                ExpectIntEQ(wc_SetAuthKeyIdFromCert(&eccCert, derRootId,
                    szRootId), 0);
                ExpectIntGT(szEccId = wc_MakeCert(&eccCert, derEccId,
                    (word32)sizeof(derEccId), NULL, &kEcc, &rng), 0);
                if (szEccId > 0) {
                    ExpectIntGT(szEccId = wc_SignCert(eccCert.bodySz,
                        eccCert.sigType, derEccId, (word32)sizeof(derEccId),
                        &kRoot, NULL, &rng), 0);
                }
            }
#endif
        }
        ExpectNotNull(rootId = load_retry_der(derRootId, szRootId));
        ExpectNotNull(goodId = load_retry_der(derGoodId, szGoodId));
        ExpectNotNull(expId = load_retry_der(derExpId, szExpId));
        ExpectNotNull(noSkid = load_retry_der(derNoSkid, szNoSkid));
        ExpectNotNull(leafId = load_retry_der(derLeafId, szLeafId));
#ifdef HAVE_ECC
        ExpectNotNull(eccId = load_retry_der(derEccId, szEccId));
#endif
        if (EXPECT_SUCCESS()) {
            X509* onlyNoSkid[1];
            X509* expThenNoSkid[2];
#ifdef HAVE_ECC
            X509* eccThenNoSkid[2];
#endif

            onlyNoSkid[0] = noSkid;
            ExpectIntEQ(verify_retry_chain(leafId, rootId, onlyNoSkid, 1,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

            expThenNoSkid[0] = expId;
            expThenNoSkid[1] = noSkid;
            ExpectIntEQ(verify_retry_chain(leafId, rootId, expThenNoSkid, 2,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_HAS_EXPIRED);

#ifdef HAVE_ECC
            eccThenNoSkid[0] = eccId;
            eccThenNoSkid[1] = noSkid;
            ExpectIntEQ(verify_retry_chain(leafId, rootId, eccThenNoSkid, 2,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
#endif

            expNoSkidGood[0] = expId;
            expNoSkidGood[1] = noSkid;
            expNoSkidGood[2] = goodId;
            ExpectIntEQ(verify_retry_chain(leafId, rootId, expNoSkidGood, 3,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 1);
            ExpectIntEQ(err, X509_V_OK);
        }
        X509_free(rootId);
        X509_free(goodId);
        X509_free(expId);
        X509_free(noSkid);
        X509_free(leafId);
#ifdef HAVE_ECC
        X509_free(eccId);
#endif
        wc_FreeRsaKey(&kNoSkid);
    }
#endif

    /* A same-name issuer with a larger RSA key returns a length mismatch.
     * Path building must try the next issuer of that name. */
    if (EXPECT_SUCCESS()) {
        RsaKey kBig;
        byte derBig[2048];
        int szBig = 0;
        X509* big = NULL;
        X509* bigThenGood[2];
        X509* onlyBig[1];

        XMEMSET(&kBig, 0, sizeof(kBig));
        ExpectIntEQ(wc_InitRsaKey(&kBig, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kBig, 4096, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szBig = gen_retry_rsa_cert(derBig, (int)sizeof(derBig),
                &kBig, &kRoot, &rng, "Inter", derRoot, szRoot, 1, 3650), 0);
        }
        ExpectNotNull(big = load_retry_der(derBig, szBig));
        if (EXPECT_SUCCESS()) {
            onlyBig[0] = big;
            ExpectIntEQ(verify_retry_chain(leaf, root, onlyBig, 1, NULL, 0, 0,
                &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
            bigThenGood[0] = big;
            bigThenGood[1] = inter;
            ExpectIntEQ(verify_retry_chain(leaf, root, bigThenGood, 2, NULL, 0,
                0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 1);
            ExpectIntEQ(err, X509_V_OK);
        }
        X509_free(big);
        wc_FreeRsaKey(&kBig);
    }

    /* A same-name issuer with another RSA key fails the signature. A
     * missing-issuer waiver must not accept that chain. */
    if (EXPECT_SUCCESS()) {
        RsaKey kWrong;
        byte derWrong[2048];
        int szWrong = 0;
        X509* wrong = NULL;
        X509* onlyWrong[1];

        XMEMSET(&kWrong, 0, sizeof(kWrong));
        ExpectIntEQ(wc_InitRsaKey(&kWrong, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kWrong, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szWrong = gen_retry_rsa_cert(derWrong,
                (int)sizeof(derWrong), &kWrong, &kRoot, &rng, "Inter",
                derRoot, szRoot, 1, 3650), 0);
        }
        ExpectNotNull(wrong = load_retry_der(derWrong, szWrong));
        if (EXPECT_SUCCESS()) {
            onlyWrong[0] = wrong;
            ExpectIntEQ(verify_retry_chain(leaf, root, onlyWrong, 1, NULL, 0,
                0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
            ExpectIntEQ(verify_retry_chain(leaf, root, onlyWrong, 1,
                reject_sig_waive_missing, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
        }
        X509_free(wrong);
        wc_FreeRsaKey(&kWrong);
    }

#ifdef HAVE_ECC
    /* A callback that clears a closed key mismatch must not let a later
     * missing issuer succeed. */
    if (EXPECT_SUCCESS()) {
        RsaKey kDead, kOrphan;
        byte derDead[2048], derOrphan[2048];
        int szDead = 0, szOrphan = 0;
        X509 *dead = NULL, *orphan = NULL;
        X509* eccThenOrphan[2];

        XMEMSET(&kDead, 0, sizeof(kDead));
        XMEMSET(&kOrphan, 0, sizeof(kOrphan));
        ExpectIntEQ(wc_InitRsaKey(&kDead, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kOrphan, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kDead, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kOrphan, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szDead = gen_retry_rsa_cert(derDead,
                (int)sizeof(derDead), &kDead, NULL, &rng, "Dead", NULL, 0, 1,
                3650), 0);
            ExpectIntGT(szOrphan = gen_retry_rsa_cert(derOrphan,
                (int)sizeof(derOrphan), &kOrphan, &kDead, &rng, "Inter",
                derDead, szDead, 1, 3650), 0);
        }
        ExpectNotNull(dead = load_retry_der(derDead, szDead));
        ExpectNotNull(orphan = load_retry_der(derOrphan, szOrphan));
        if (EXPECT_SUCCESS()) {
            eccThenOrphan[0] = ecc;
            eccThenOrphan[1] = orphan;
            ExpectIntEQ(verify_retry_chain(leaf, root, eccThenOrphan, 2,
                accept_and_clear_error, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
        }
        X509_free(dead);
        X509_free(orphan);
        wc_FreeRsaKey(&kDead);
        wc_FreeRsaKey(&kOrphan);
    }

    /* PARTIAL_CHAIN must still accept a trusted intermediate when the
     * store also holds a same-name CA of another key type. */
    if (EXPECT_SUCCESS()) {
        ecc_key kEccRoot;
        byte derEccRoot[2048];
        int szEccRoot = 0;
        X509* eccRoot = NULL;
        X509_STORE* pStore = NULL;
        X509_STORE_CTX* pCtx = NULL;
        STACK_OF(X509)* pUn = NULL;
        Cert eccCert;

        XMEMSET(&kEccRoot, 0, sizeof(kEccRoot));
        ExpectIntEQ(wc_ecc_init(&kEccRoot), 0);
        ExpectIntEQ(wc_ecc_make_key(&rng, 32, &kEccRoot), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wc_InitCert(&eccCert), 0);
            eccCert.isCA = 1;
            eccCert.sigType = CTC_SHA256wECDSA;
            eccCert.daysValid = 3650;
            eccCert.selfSigned = 1;
            XSTRNCPY(eccCert.subject.commonName, "Root", CTC_NAME_SIZE - 1);
            ExpectIntGT(szEccRoot = wc_MakeCert(&eccCert, derEccRoot,
                (word32)sizeof(derEccRoot), NULL, &kEccRoot, &rng), 0);
            if (szEccRoot > 0) {
                ExpectIntGT(szEccRoot = wc_SignCert(eccCert.bodySz,
                    eccCert.sigType, derEccRoot, (word32)sizeof(derEccRoot),
                    NULL, &kEccRoot, &rng), 0);
            }
        }
        ExpectNotNull(eccRoot = load_retry_der(derEccRoot, szEccRoot));
        ExpectNotNull(pStore = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(pStore, inter), 1);
        ExpectIntEQ(X509_STORE_add_cert(pStore, eccRoot), 1);
        ExpectIntEQ(X509_STORE_set_flags(pStore, X509_V_FLAG_PARTIAL_CHAIN), 1);
        ExpectNotNull(pUn = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(pUn, inter), 0);
        ExpectNotNull(pCtx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(pCtx, pStore, leaf, pUn), 1);
        ExpectIntEQ(X509_verify_cert(pCtx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(pCtx), X509_V_OK);
        X509_STORE_CTX_free(pCtx);
        /* Depth 0 must also accept the trusted intermediate. A same-name
         * CA of another key type must not turn that into a closed error. */
        ExpectNotNull(pCtx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(pCtx, pStore, leaf, pUn), 1);
        X509_STORE_CTX_set_depth(pCtx, 0);
        ExpectIntEQ(X509_verify_cert(pCtx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(pCtx), X509_V_OK);
        X509_STORE_CTX_free(pCtx);
        sk_X509_free(pUn);
        X509_STORE_free(pStore);
        X509_free(eccRoot);
        wc_ecc_free(&kEccRoot);
    }

    /* A key mismatch leaves savedError set. A later bad signature on the
     * same certificate must still keep that closed error. */
    if (EXPECT_SUCCESS()) {
        RsaKey kWrong;
        byte derWrong[2048];
        int szWrong = 0;
        X509* wrong = NULL;
        X509* eccThenWrong[2];

        XMEMSET(&kWrong, 0, sizeof(kWrong));
        ExpectIntEQ(wc_InitRsaKey(&kWrong, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kWrong, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szWrong = gen_retry_rsa_cert(derWrong,
                (int)sizeof(derWrong), &kWrong, &kRoot, &rng, "Inter",
                derRoot, szRoot, 1, 3650), 0);
        }
        ExpectNotNull(wrong = load_retry_der(derWrong, szWrong));
        if (EXPECT_SUCCESS()) {
            eccThenWrong[0] = ecc;
            eccThenWrong[1] = wrong;
            ExpectIntEQ(verify_retry_chain(leaf, root, eccThenWrong, 2, NULL,
                0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
        }
        X509_free(wrong);
        wc_FreeRsaKey(&kWrong);
    }

    /* After a mismatch, a later issuer can complete the leaf. A bad
     * signature on that issuer must keep the closed path error.
     * The bad root is not self-signed, so chain building keeps it. */
    if (EXPECT_SUCCESS()) {
        RsaKey kOther, kWrongRoot;
        byte derOther[2048], derWrongRoot[2048];
        int szOther = 0, szWrongRoot = 0;
        X509* wrongRoot = NULL;
        X509* eccThenInterThenWrong[3];

        XMEMSET(&kOther, 0, sizeof(kOther));
        XMEMSET(&kWrongRoot, 0, sizeof(kWrongRoot));
        ExpectIntEQ(wc_InitRsaKey(&kOther, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kWrongRoot, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kOther, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kWrongRoot, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szOther = gen_retry_rsa_cert(derOther,
                (int)sizeof(derOther), &kOther, NULL, &rng, "Other",
                NULL, 0, 1, 3650), 0);
            ExpectIntGT(szWrongRoot = gen_retry_rsa_cert(derWrongRoot,
                (int)sizeof(derWrongRoot), &kWrongRoot, &kOther, &rng, "Root",
                derOther, szOther, 1, 3650), 0);
        }
        ExpectNotNull(wrongRoot = load_retry_der(derWrongRoot, szWrongRoot));
        if (EXPECT_SUCCESS()) {
            eccThenInterThenWrong[0] = ecc;
            eccThenInterThenWrong[1] = inter;
            eccThenInterThenWrong[2] = wrongRoot;
            /* The store holds the real root, so a same-name lookup can
             * still complete the chain. */
            ExpectIntEQ(verify_retry_chain(leaf, root, eccThenInterThenWrong, 3,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 1);
            ExpectIntEQ(err, X509_V_OK);
            /* Without the real root, the intermediate must verify against
             * the bad root. The closed mismatch must stay. */
            {
                X509_STORE* wStore = NULL;
                X509_STORE_CTX* wCtx = NULL;
                STACK_OF(X509)* wUn = NULL;

                ExpectNotNull(wStore = X509_STORE_new());
                ExpectNotNull(wUn = sk_X509_new_null());
                ExpectIntGT(sk_X509_push(wUn, ecc), 0);
                ExpectIntGT(sk_X509_push(wUn, inter), 0);
                ExpectIntGT(sk_X509_push(wUn, wrongRoot), 0);
                ExpectNotNull(wCtx = X509_STORE_CTX_new());
                ExpectIntEQ(X509_STORE_CTX_init(wCtx, wStore, leaf, wUn), 1);
                ExpectIntEQ(X509_verify_cert(wCtx), 0);
                ExpectIntEQ(X509_STORE_CTX_get_error(wCtx),
                    X509_V_ERR_CERT_SIGNATURE_FAILURE);
                X509_STORE_CTX_free(wCtx);
                sk_X509_free(wUn);
                X509_STORE_free(wStore);
            }
        }
        X509_free(wrongRoot);
        wc_FreeRsaKey(&kWrongRoot);
        wc_FreeRsaKey(&kOther);
    }
#endif

#if defined(WC_RSA_PSS) && !defined(NO_FILESYSTEM)
    /* A PSS padding failure is retryable. Keep it so a missing-issuer
     * waiver cannot accept the chain. */
    if (EXPECT_SUCCESS()) {
        byte derPssRoot[2048], derPssLeaf[2048];
        int szPssRoot = 0, szPssLeaf = 0;
        X509* pssRoot = NULL;
        X509* pssLeaf = NULL;
        XFILE fp;

        fp = XFOPEN("./certs/rsapss/ca-rsapss.der", "rb");
        ExpectTrue(fp != XBADFILE);
        if (fp != XBADFILE) {
            szPssRoot = (int)XFREAD(derPssRoot, 1, sizeof(derPssRoot), fp);
            XFCLOSE(fp);
        }
        fp = XFOPEN("./certs/rsapss/server-rsapss.der", "rb");
        ExpectTrue(fp != XBADFILE);
        if (fp != XBADFILE) {
            szPssLeaf = (int)XFREAD(derPssLeaf, 1, sizeof(derPssLeaf), fp);
            XFCLOSE(fp);
        }
        ExpectIntGT(szPssRoot, 8);
        ExpectIntGT(szPssLeaf, 8);
        ExpectIntLT(szPssLeaf, (int)sizeof(derPssLeaf));
        if (szPssLeaf > 8 && szPssLeaf < (int)sizeof(derPssLeaf))
            derPssLeaf[szPssLeaf - 1] ^= 0xff;
        ExpectNotNull(pssRoot = load_retry_der(derPssRoot, szPssRoot));
        ExpectNotNull(pssLeaf = load_retry_der(derPssLeaf, szPssLeaf));
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(verify_retry_chain(pssLeaf, pssRoot, NULL, 0,
                reject_sig_waive_missing, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
        }
        X509_free(pssLeaf);
        X509_free(pssRoot);
    }
#endif

#if !defined(NO_DSA) && !defined(HAVE_SELFTEST)
    /* A DSA signature component larger than the first issuer q is a
     * signature failure for that candidate. The actual signer must still
     * complete the path. */
    if (EXPECT_SUCCESS()) {
        DsaKey kShort, kLong;
        RsaKey kDsaLeaf;
        byte derDsaShort[4096], derDsaLong[4096], derDsaLeaf[4096];
        int szDsaShort = 0, szDsaLong = 0, szDsaLeaf = 0;
        int tries;
        X509* shortCa = NULL;
        X509* longCa = NULL;
        X509* dsaLeaf = NULL;
        X509* onlyShort[1];
        X509* shortThenLong[2];

        XMEMSET(&kShort, 0, sizeof(kShort));
        XMEMSET(&kLong, 0, sizeof(kLong));
        XMEMSET(&kDsaLeaf, 0, sizeof(kDsaLeaf));
        ExpectIntEQ(wc_InitDsaKey(&kShort), 0);
        ExpectIntEQ(wc_InitDsaKey(&kLong), 0);
        ExpectIntEQ(wc_InitRsaKey(&kDsaLeaf, NULL), 0);
        ExpectIntEQ(wc_MakeDsaParameters(&rng, 1024, &kShort), 0);
        ExpectIntEQ(wc_MakeDsaKey(&rng, &kShort), 0);
        ExpectIntEQ(wc_MakeDsaParameters(&rng, 2048, &kLong), 0);
        ExpectIntEQ(wc_MakeDsaKey(&rng, &kLong), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kDsaLeaf, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szDsaShort = gen_retry_dsa_ca(derDsaShort,
                (int)sizeof(derDsaShort), &kShort, &kRoot, &rng, "Inter",
                derRoot, szRoot), 0);
            ExpectIntGT(szDsaLong = gen_retry_dsa_ca(derDsaLong,
                (int)sizeof(derDsaLong), &kLong, &kRoot, &rng, "Inter",
                derRoot, szRoot), 0);
        }
        for (tries = 0; EXPECT_SUCCESS() && (tries < 8); tries++) {
            ExpectIntGT(szDsaLeaf = gen_retry_dsa_leaf(derDsaLeaf,
                (int)sizeof(derDsaLeaf), &kDsaLeaf, &kLong, &rng, "leaf",
                derDsaLong, szDsaLong), 0);
            ExpectNotNull(dsaLeaf = load_retry_der(derDsaLeaf, szDsaLeaf));
            if ((dsaLeaf != NULL) && (dsa_sig_max_comp(dsaLeaf) > 20)) {
                break;
            }
            X509_free(dsaLeaf);
            dsaLeaf = NULL;
        }
        ExpectIntGT(dsa_sig_max_comp(dsaLeaf), 20);
        ExpectNotNull(shortCa = load_retry_der(derDsaShort, szDsaShort));
        ExpectNotNull(longCa = load_retry_der(derDsaLong, szDsaLong));
        if (EXPECT_SUCCESS()) {
            onlyShort[0] = shortCa;
            ExpectIntEQ(verify_retry_chain(dsaLeaf, root, onlyShort, 1, NULL, 0,
                0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(err, X509_V_ERR_CERT_SIGNATURE_FAILURE);
            shortThenLong[0] = shortCa;
            shortThenLong[1] = longCa;
            ExpectIntEQ(verify_retry_chain(dsaLeaf, root, shortThenLong, 2,
                NULL, 0, 0, &ret, &err), TEST_SUCCESS);
            ExpectIntEQ(ret, 1);
            ExpectIntEQ(err, X509_V_OK);
        }
        X509_free(dsaLeaf);
        X509_free(shortCa);
        X509_free(longCa);
        wc_FreeDsaKey(&kShort);
        wc_FreeDsaKey(&kLong);
        wc_FreeRsaKey(&kDsaLeaf);
    }
#endif

    /* A zero-modulus issuer is PUBLIC_KEY_E when the minimum RSA size
     * is 0. A later same-name issuer must still complete the path. */
    if (EXPECT_SUCCESS()) {
        byte mut[2048];
        int szMut = 0;
        X509* bad = NULL;
        X509_STORE* store = NULL;
        X509_STORE_CTX* ctx = NULL;
        STACK_OF(X509)* un = NULL;

        ExpectIntGT(szMut = retry_make_zero_mod(derInter, szInter, mut,
            (int)sizeof(mut)), 0);
        ExpectNotNull(bad = load_retry_der(mut, szMut));
        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        if (store != NULL && store->cm != NULL)
            store->cm->minRsaKeySz = 0;

        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, bad), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), PUBLIC_KEY_E);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, bad), 0);
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        X509_STORE_CTX_free(ctx);
        sk_X509_free(un);
        X509_STORE_free(store);
        X509_free(bad);
    }

    X509_free(root);
    X509_free(inter);
    X509_free(inter2);
    X509_free(leaf);
    X509_free(deep);
    X509_free(shortInter);
    X509_free(expired);
#ifdef HAVE_ECC
    X509_free(ecc);
    wc_ecc_free(&kEcc);
#endif
    wc_FreeRsaKey(&kRoot);
    wc_FreeRsaKey(&kInter);
    wc_FreeRsaKey(&kInter2);
    wc_FreeRsaKey(&kLeaf);
    wc_FreeRsaKey(&kDeep);
    if (rngOk)
        wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* Review cases for recovered key mismatch, depth-0 partial chain,
 * sibling issuer retry, a closed AddCA field error, a later expired
 * leaf, a malformed issuer followed by a valid same-name issuer, and a
 * later INVALID_CA or issuer callback rejection. */
int test_X509_verify_cert_review_comments(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_KEY_GEN) && \
    !defined(NO_SHA256) && !defined(NO_ASN_TIME)
    WC_RNG rng;
    RsaKey kRoot, kI0, kInter, kLeaf;
#ifdef HAVE_ECC
    ecc_key kEcc;
#endif
    byte derRoot[2048], derI0[2048], derInter[2048], derLeaf[2048];
#ifdef HAVE_ECC
    byte derEcc[2048];
#endif
    int szRoot = 0, szI0 = 0, szInter = 0, szLeaf = 0;
#ifdef HAVE_ECC
    int szEcc = 0;
#endif
    X509 *root = NULL, *i0 = NULL, *inter = NULL, *leaf = NULL;
    X509 *tampered = NULL;
#ifdef HAVE_ECC
    X509 *ecc = NULL;
#endif
    int rngOk = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&kRoot, 0, sizeof(kRoot));
    XMEMSET(&kI0, 0, sizeof(kI0));
    XMEMSET(&kInter, 0, sizeof(kInter));
    XMEMSET(&kLeaf, 0, sizeof(kLeaf));
#ifdef HAVE_ECC
    XMEMSET(&kEcc, 0, sizeof(kEcc));
#endif

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS())
        rngOk = 1;
    ExpectIntEQ(wc_InitRsaKey(&kRoot, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kI0, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kInter, NULL), 0);
    ExpectIntEQ(wc_InitRsaKey(&kLeaf, NULL), 0);
#ifdef HAVE_ECC
    ExpectIntEQ(wc_ecc_init(&kEcc), 0);
#endif
    ExpectIntEQ(wc_MakeRsaKey(&kRoot, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kI0, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kInter, 2048, 65537, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&kLeaf, 2048, 65537, &rng), 0);
#ifdef HAVE_ECC
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &kEcc), 0);
#endif

    if (EXPECT_SUCCESS()) {
        ExpectIntGT(szRoot = gen_retry_rsa_cert(derRoot, (int)sizeof(derRoot),
            &kRoot, NULL, &rng, "Root", NULL, 0, 1, 3650), 0);
        ExpectIntGT(szI0 = gen_retry_rsa_cert(derI0, (int)sizeof(derI0),
            &kI0, &kRoot, &rng, "I0", derRoot, szRoot, 1, 3650), 0);
        ExpectIntGT(szInter = gen_retry_rsa_cert(derInter,
            (int)sizeof(derInter),
            &kInter, &kI0, &rng, "Inter", derI0, szI0, 1, 3650), 0);
        ExpectIntGT(szLeaf = gen_retry_rsa_cert(derLeaf, (int)sizeof(derLeaf),
            &kLeaf, &kInter, &rng, "leaf", derInter, szInter, 0, 3650), 0);
#ifdef HAVE_ECC
        ExpectIntGT(szEcc = gen_retry_ecc_ca(derEcc, (int)sizeof(derEcc),
            &kEcc, &kRoot, &rng, "Inter", derRoot, szRoot), 0);
#endif
    }

    ExpectNotNull(root = load_retry_der(derRoot, szRoot));
    ExpectNotNull(i0 = load_retry_der(derI0, szI0));
    ExpectNotNull(inter = load_retry_der(derInter, szInter));
    ExpectNotNull(leaf = load_retry_der(derLeaf, szLeaf));
    ExpectNotNull(tampered = tamper_retry_sig(inter));
#ifdef HAVE_ECC
    ExpectNotNull(ecc = load_retry_der(derEcc, szEcc));
#endif

    /* A failed same-name issuer must stay available for a later cert. */
    if (EXPECT_SUCCESS()) {
        X509_STORE* store = NULL;
        X509_STORE_CTX* ctx = NULL;
        STACK_OF(X509)* un = NULL;

        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, tampered), 0);
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectIntGT(sk_X509_push(un, i0), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectIntGT(sk_X509_push(un, tampered), 0);
        ExpectIntGT(sk_X509_push(un, i0), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        X509_STORE_CTX_free(ctx);
        sk_X509_free(un);
        X509_STORE_free(store);
    }

    /* An undecodable validity field on the issuer must keep the field error. */
    if (EXPECT_SUCCESS()) {
        byte mut[2048];
        int i;
        int patched = 0;
        X509* bad = NULL;
        X509_STORE* store = NULL;
        X509_STORE_CTX* ctx = NULL;
        STACK_OF(X509)* un = NULL;

        XMEMCPY(mut, derInter, (size_t)szInter);
        for (i = 0; i < szInter - 15; i++) {
            if ((mut[i] == 0x17) && (mut[i + 1] == 0x0d) && !patched) {
                mut[i + 2] = 'X';
                mut[i + 3] = 'X';
                patched = 1;
            }
        }
        ExpectIntEQ(patched, 1);
        ExpectNotNull(bad = load_retry_der(mut, szInter));
        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, bad), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
            X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        /* A valid same-name issuer after the malformed candidate must
         * still complete the path. */
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, bad), 0);
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectIntGT(sk_X509_push(un, i0), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectIntGT(sk_X509_push(un, bad), 0);
        ExpectIntGT(sk_X509_push(un, i0), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 1);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        X509_STORE_CTX_free(ctx);
        sk_X509_free(un);
        X509_STORE_free(store);
        X509_free(bad);
    }

#ifdef HAVE_ECC
    /* A recovered mismatch must not hide a later hostname, callback,
     * or depth error. Partial-chain completion leaves done unset. */
    if (EXPECT_SUCCESS()) {
        X509_STORE* store = NULL;
        X509_STORE_CTX* ctx = NULL;
        STACK_OF(X509)* un = NULL;
        X509* twoLevelInter = NULL;
        X509* twoLevelLeaf = NULL;
        RsaKey kTwoInter, kTwoLeaf;
        byte derTwoInter[2048], derTwoLeaf[2048];
        int szTwoInter = 0, szTwoLeaf = 0;

        XMEMSET(&kTwoInter, 0, sizeof(kTwoInter));
        XMEMSET(&kTwoLeaf, 0, sizeof(kTwoLeaf));
        ExpectIntEQ(wc_InitRsaKey(&kTwoInter, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kTwoLeaf, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kTwoInter, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kTwoLeaf, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szTwoInter = gen_retry_rsa_cert(derTwoInter,
                (int)sizeof(derTwoInter), &kTwoInter, &kRoot, &rng, "Inter",
                derRoot, szRoot, 1, 3650), 0);
            ExpectIntGT(szTwoLeaf = gen_retry_rsa_cert(derTwoLeaf,
                (int)sizeof(derTwoLeaf), &kTwoLeaf, &kTwoInter, &rng, "leaf",
                derTwoInter, szTwoInter, 0, 3650), 0);
        }
        ExpectNotNull(twoLevelInter = load_retry_der(derTwoInter, szTwoInter));
        ExpectNotNull(twoLevelLeaf = load_retry_der(derTwoLeaf, szTwoLeaf));

        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, ecc), 0);
        ExpectIntGT(sk_X509_push(un, twoLevelInter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, twoLevelLeaf, un), 1);
        ExpectIntEQ(X509_VERIFY_PARAM_set1_host(
            X509_STORE_CTX_get0_param(ctx), "no-such-host.example", 0), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
            X509_V_ERR_HOSTNAME_MISMATCH);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, twoLevelLeaf, un), 1);
        if (EXPECT_SUCCESS())
            X509_STORE_CTX_set_verify_cb(ctx, reject_leaf_only);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REJECTED);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, twoLevelLeaf, un), 1);
        X509_STORE_CTX_set_depth(ctx, 0);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
            X509_V_ERR_CERT_CHAIN_TOO_LONG);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;
        X509_STORE_free(store);

        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, i0), 1);
        ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, ecc), 0);
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_VERIFY_PARAM_set1_host(
            X509_STORE_CTX_get0_param(ctx), "no-such-host.example", 0), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
            X509_V_ERR_HOSTNAME_MISMATCH);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        if (EXPECT_SUCCESS())
            X509_STORE_CTX_set_verify_cb(ctx, reject_leaf_only);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REJECTED);
        X509_STORE_CTX_free(ctx);
        sk_X509_free(un);
        X509_STORE_free(store);

        X509_free(twoLevelInter);
        X509_free(twoLevelLeaf);
        wc_FreeRsaKey(&kTwoInter);
        wc_FreeRsaKey(&kTwoLeaf);
    }

    /* A recovered mismatch must not hide a later expired issuer. */
    if (EXPECT_SUCCESS()) {
        X509_STORE* store = NULL;
        X509_STORE_CTX* ctx = NULL;
        STACK_OF(X509)* un = NULL;
        X509* expInter = NULL;
        X509* expLeaf = NULL;
        RsaKey kExpInter, kExpLeaf;
        byte derExpInter[2048], derExpLeaf[2048];
        int szExpInter = 0, szExpLeaf = 0;

        XMEMSET(&kExpInter, 0, sizeof(kExpInter));
        XMEMSET(&kExpLeaf, 0, sizeof(kExpLeaf));
        ExpectIntEQ(wc_InitRsaKey(&kExpInter, NULL), 0);
        ExpectIntEQ(wc_InitRsaKey(&kExpLeaf, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kExpInter, 2048, 65537, &rng), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kExpLeaf, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szExpInter = gen_retry_expired_ca(derExpInter,
                (int)sizeof(derExpInter), &kExpInter, &kRoot, &rng, "Inter",
                derRoot, szRoot), 0);
            ExpectIntGT(szExpLeaf = gen_retry_rsa_cert(derExpLeaf,
                (int)sizeof(derExpLeaf), &kExpLeaf, &kExpInter, &rng, "leaf",
                derExpInter, szExpInter, 0, 3650), 0);
        }
        ExpectNotNull(expInter = load_retry_der(derExpInter, szExpInter));
        ExpectNotNull(expLeaf = load_retry_der(derExpLeaf, szExpLeaf));

        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, ecc), 0);
        ExpectIntGT(sk_X509_push(un, expInter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, expLeaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_HAS_EXPIRED);
        ExpectIntEQ(X509_STORE_CTX_get_error_depth(ctx), 1);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, expInter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, expLeaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_HAS_EXPIRED);
        ExpectIntEQ(X509_STORE_CTX_get_error_depth(ctx), 1);
        X509_STORE_CTX_free(ctx);
        sk_X509_free(un);
        X509_STORE_free(store);

        X509_free(expInter);
        X509_free(expLeaf);
        wc_FreeRsaKey(&kExpInter);
        wc_FreeRsaKey(&kExpLeaf);
    }

    /* A recovered mismatch must not hide a later INVALID_CA or an issuer
     * callback rejection. */
    if (EXPECT_SUCCESS()) {
        X509_STORE* store = NULL;
        X509_STORE_CTX* ctx = NULL;
        STACK_OF(X509)* un = NULL;
        X509* nonCa = NULL;
        RsaKey kNonCa;
        byte derNonCa[2048];
        int szNonCa = 0;

        XMEMSET(&kNonCa, 0, sizeof(kNonCa));
        ExpectIntEQ(wc_InitRsaKey(&kNonCa, NULL), 0);
        ExpectIntEQ(wc_MakeRsaKey(&kNonCa, 2048, 65537, &rng), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(szNonCa = gen_retry_rsa_cert(derNonCa,
                (int)sizeof(derNonCa), &kNonCa, &kRoot, &rng, "Inter",
                derRoot, szRoot, 0, 3650), 0);
        }
        ExpectNotNull(nonCa = load_retry_der(derNonCa, szNonCa));

        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        ExpectNotNull(un = sk_X509_new_null());
        ExpectIntGT(sk_X509_push(un, nonCa), 0);
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_INVALID_CA);
        ExpectIntEQ(X509_STORE_CTX_get_error_depth(ctx), 1);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        ExpectNotNull(un = sk_X509_new_null());
#ifdef HAVE_ECC
        ExpectIntGT(sk_X509_push(un, ecc), 0);
#endif
        ExpectIntGT(sk_X509_push(un, nonCa), 0);
        ExpectIntGT(sk_X509_push(un, inter), 0);
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_INVALID_CA);
        ExpectIntEQ(X509_STORE_CTX_get_error_depth(ctx), 1);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;

        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
        if (EXPECT_SUCCESS())
            X509_STORE_CTX_set_verify_cb(ctx, reject_invalid_ca);
        ExpectIntEQ(X509_verify_cert(ctx), 0);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_INVALID_CA);
        ExpectIntEQ(X509_STORE_CTX_get_error_depth(ctx), 1);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        sk_X509_free(un);
        un = NULL;

        /* Inter in this fixture is issued by I0. Issue a same-key Inter
         * from Root so the trusted issuer report can run. */
        if (EXPECT_SUCCESS()) {
            byte derRootInter[2048];
            int szRootInter = 0;
            X509* rootInter = NULL;

            ExpectIntGT(szRootInter = gen_retry_rsa_cert(derRootInter,
                (int)sizeof(derRootInter), &kInter, &kRoot, &rng, "Inter",
                derRoot, szRoot, 1, 3650), 0);
            ExpectNotNull(rootInter = load_retry_der(derRootInter,
                szRootInter));

            ExpectNotNull(un = sk_X509_new_null());
#ifdef HAVE_ECC
            ExpectIntGT(sk_X509_push(un, ecc), 0);
#endif
            ExpectIntGT(sk_X509_push(un, rootInter), 0);
            ExpectNotNull(ctx = X509_STORE_CTX_new());
            ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, un), 1);
            /* Handshake issuer reporting runs only when peer certs are
             * present. */
            if (ctx != NULL && EXPECT_SUCCESS()) {
                ctx->totalCerts = 1;
                rejectAfterSigFail = 0;
                X509_STORE_CTX_set_verify_cb(ctx,
                    reject_after_signature_failure);
                ExpectIntEQ(X509_verify_cert(ctx), 0);
                ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
                    X509_V_ERR_APPLICATION_VERIFICATION);
            }
            X509_STORE_CTX_free(ctx);
            sk_X509_free(un);
            X509_free(rootInter);
        }
        X509_STORE_free(store);

        X509_free(nonCa);
        wc_FreeRsaKey(&kNonCa);
    }
#endif

#ifdef HAVE_ECC
    X509_free(ecc);
    wc_ecc_free(&kEcc);
#endif
    X509_free(root);
    X509_free(i0);
    X509_free(inter);
    X509_free(leaf);
    X509_free(tampered);
    wc_FreeRsaKey(&kRoot);
    wc_FreeRsaKey(&kI0);
    wc_FreeRsaKey(&kInter);
    wc_FreeRsaKey(&kLeaf);
    if (rngOk)
        wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* X509_STORE_CTX_get_error() reports an OpenSSL verify code. The new
 * certificate field errors must not leak as raw wolfSSL codes.
 * GetX509Error() is WOLFSSL_LOCAL, so this check links only on a
 * static build. */
int test_X509_verify_cert_field_error_map(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TEST_STATIC_BUILD) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(ASN_CERT_VALIDITY_E)),
        WOLFSSL_X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD);
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(ASN_CERT_SERIAL_E)),
        WOLFSSL_X509_V_ERR_CERT_REJECTED);
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(SUBJECT_E)),
        WOLFSSL_X509_V_ERR_CERT_REJECTED);
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(ISSUER_E)),
        WOLFSSL_X509_V_ERR_CERT_REJECTED);
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(ASN_CERT_SIGALG_E)),
        WOLFSSL_X509_V_ERR_CERT_REJECTED);
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(ASN_SIGALG_PARAMS_MISMATCH_E)),
        WOLFSSL_X509_V_ERR_CERT_REJECTED);
    ExpectIntEQ(GetX509Error(WC_NO_ERR_TRACE(ASN_SIGALG_KEY_MISMATCH_E)),
        WOLFSSL_X509_V_ERR_CERT_SIGNATURE_FAILURE);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_ASN_TIME) && !defined(ALLOW_INVALID_CERTSIGN)
/* Build a CA:TRUE certificate signed by the 2048-bit test root, or self-signed
 * with subjKey when selfSigned is set (caKey may then be NULL). cn NULL copies
 * the root's subject. keyUsage NULL omits the KeyUsage extension. */
static int gen_ca_int_keyusage(byte* out, int outMax, RsaKey* subjKey,
    RsaKey* caKey, WC_RNG* rng, const char* cn, const char* keyUsage,
    int selfSigned)
{
    Cert cert;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 1;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    if (cn != NULL)
        XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    else if (wc_SetSubjectBuffer(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0)
        return -1;
    if (wc_SetSubjectKeyIdFromPublicKey(&cert, subjKey, NULL) != 0)
        return -1;
    if (!selfSigned && wc_SetAuthKeyIdFromCert(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0)
        return -1;
    if (keyUsage != NULL && wc_SetKeyUsage(&cert, keyUsage) != 0)
        return -1;
    /* A self-signed certificate names no issuer; the subject stands in. */
    if (!selfSigned && wc_SetIssuerBuffer(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0)
        return -1;
    if (wc_MakeCert(&cert, out, (word32)outMax, subjKey, NULL, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        selfSigned ? subjKey : caKey, NULL, rng);
}

/* Build a leaf signed by the given intermediate (its DER + private key). */
static int gen_leaf_under_int(byte* out, int outMax, RsaKey* leafKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* cn)
{
    Cert cert;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 0;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetSubjectKeyIdFromPublicKey(&cert, leafKey, NULL) != 0)
        return -1;
    if (wc_SetAuthKeyIdFromCert(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    if (wc_SetKeyUsage(&cert, "digitalSignature") != 0)
        return -1;
    if (wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        return -1;
    if (wc_MakeCert(&cert, out, (word32)outMax, leafKey, NULL, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
        issuerKey, NULL, rng);
}

/* Verify "leaf <- intermediate <- root(ca-cert)" where the intermediate is
 * supplied only as an untrusted candidate.  Returns the X509_verify_cert()
 * result (1 verified, 0 rejected) via *verifyRet. */
static int run_int_keyusage_case(const byte* intDer, int intSz,
    const byte* leafDer, int leafSz, X509* root, int* verifyRet)
{
    EXPECT_DECLS;
    X509* inter = NULL;
    X509* leaf  = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;
    const byte* p;

    p = intDer;
    ExpectNotNull(inter = d2i_X509(NULL, &p, intSz));
    p = leafDer;
    ExpectNotNull(leaf = d2i_X509(NULL, &p, leafSz));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, inter), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted), 1);
    if (verifyRet != NULL)
        *verifyRet = X509_verify_cert(ctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(untrusted);
    X509_free(leaf);
    X509_free(inter);
    return EXPECT_RESULT();
}

/* Verify leafDer with caDer trusted only through the context, so that path
 * building can reach the anchor only as a temporary CA. Partial chains are
 * allowed so an anchor that is not self-signed can end the path. */
static int run_selfsigned_anchor_case(const byte* caDer, int caSz,
    const byte* leafDer, int leafSz, int* verifyRet)
{
    EXPECT_DECLS;
    X509* ca   = NULL;
    X509* leaf = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* trusted = NULL;
    const byte* p;

    p = caDer;
    ExpectNotNull(ca = d2i_X509(NULL, &p, caSz));
    p = leafDer;
    ExpectNotNull(leaf = d2i_X509(NULL, &p, leafSz));
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, ca), 0);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);
    if (verifyRet != NULL)
        *verifyRet = X509_verify_cert(ctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(trusted);
    X509_free(leaf);
    X509_free(ca);
    return EXPECT_RESULT();
}
#endif

/* Regression: a chain-supplied (untrusted) intermediate that is CA:TRUE but
 * whose KeyUsage extension does NOT assert keyCertSign must NOT be usable to
 * sign the leaf - RFC 5280 4.2.1.3.  Previously such an intermediate, added as
 * a temporary CA during path building, was accepted as a signing CA.
 *
 * Conversely, an intermediate with NO KeyUsage extension implies all usages
 * (including keyCertSign) and must still verify - the fix must not over-reject
 * those. */
int test_X509_verify_cert_ca_no_keycertsign(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_ASN_TIME) && !defined(ALLOW_INVALID_CERTSIGN)
    /* ALLOW_INVALID_CERTSIGN disables the keyCertSign enforcement that Case 1
     * relies on, so the test is only meaningful when it is not defined. */
    WC_RNG rng;
    RsaKey caKey, intKey, leafKey;
    int rngI = 0, caI = 0, intI = 0, leafI = 0;
    word32 idx;
    byte* intDer = NULL;
    byte* leafDer = NULL;
    int intSz = 0, leafSz = 0;
    int verifyRet = -1;
    const byte* p;
    X509* root = NULL;

    intDer  = (byte*)XMALLOC(FOURK_BUF, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    leafDer = (byte*)XMALLOC(FOURK_BUF, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(intDer);
    ExpectNotNull(leafDer);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngI = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&intKey, NULL), 0);
    if (EXPECT_SUCCESS()) intI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &intKey,
        sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        sizeof_client_key_der_2048), 0);

    p = ca_cert_der_2048;
    ExpectNotNull(root = d2i_X509(NULL, &p, (int)sizeof_ca_cert_der_2048));

    /* Case 1: intermediate CA WITHOUT keyCertSign -> verification must fail. */
    ExpectIntGT((intSz = gen_ca_int_keyusage(intDer, FOURK_BUF, &intKey, &caKey,
        &rng, "No keyCertSign Intermediate", "digitalSignature", 0)), 0);
    ExpectIntGT((leafSz = gen_leaf_under_int(leafDer, FOURK_BUF, &leafKey,
        intDer, intSz, &intKey, &rng, "Leaf under bad int")), 0);
    verifyRet = -1;
    ExpectIntEQ(run_int_keyusage_case(intDer, intSz, leafDer, leafSz, root,
        &verifyRet), 1);
    ExpectIntNE(verifyRet, 1);

    /* Case 2: intermediate CA with NO KeyUsage extension -> must verify. */
    ExpectIntGT((intSz = gen_ca_int_keyusage(intDer, FOURK_BUF, &intKey, &caKey,
        &rng, "No KeyUsage Intermediate", NULL, 0)), 0);
    ExpectIntGT((leafSz = gen_leaf_under_int(leafDer, FOURK_BUF, &leafKey,
        intDer, intSz, &intKey, &rng, "Leaf under noKU int")), 0);
    verifyRet = -1;
    ExpectIntEQ(run_int_keyusage_case(intDer, intSz, leafDer, leafSz, root,
        &verifyRet), 1);
    ExpectIntEQ(verifyRet, 1);

    X509_free(root);
    if (rngI)  wc_FreeRng(&rng);
    if (caI)   wc_FreeRsaKey(&caKey);
    if (intI)  wc_FreeRsaKey(&intKey);
    if (leafI) wc_FreeRsaKey(&leafKey);
    XFREE(intDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A self-signed trust anchor stays usable when its KeyUsage extension omits
 * keyCertSign. A self-issued key rollover certificate signed by the root is not
 * self-signed, so it needs keyCertSign to act as a trust anchor.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_X509_verify_cert_selfsigned_anchor_no_keycertsign(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_ASN_TIME) && !defined(ALLOW_INVALID_CERTSIGN)
    static const struct {
        int selfSigned;         /* else a rollover signed by the test root */
        const char* keyUsage;
        int expectVerify;       /* expected X509_verify_cert() result */
    } cases[] = {
        { 1, "digitalSignature",             1 },
        { 0, "digitalSignature",             0 },
        { 0, "digitalSignature,keyCertSign", 1 },
    };
    WC_RNG rng;
    RsaKey rootKey, caKey, leafKey;
    int rngI = 0, rootI = 0, caI = 0, leafI = 0;
    word32 idx;
    byte* caDer = NULL;
    byte* leafDer = NULL;
    DecodedCert* dc = NULL;
    int caSz = 0, leafSz = 0;
    int verifyRet;
    size_t i;

    caDer   = (byte*)XMALLOC(FOURK_BUF, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    leafDer = (byte*)XMALLOC(FOURK_BUF, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    dc      = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                    DYNAMIC_TYPE_DCERT);
    ExpectNotNull(caDer);
    ExpectNotNull(leafDer);
    ExpectNotNull(dc);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngI = 1;
    ExpectIntEQ(wc_InitRsaKey(&rootKey, NULL), 0);
    if (EXPECT_SUCCESS()) rootI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &rootKey,
        sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &caKey,
        sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        sizeof_client_key_der_2048), 0);

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        ExpectIntGT((caSz = gen_ca_int_keyusage(caDer, FOURK_BUF, &caKey,
            &rootKey, &rng, cases[i].selfSigned ? "Self Signed Anchor" : NULL,
            cases[i].keyUsage, cases[i].selfSigned)), 0);
        /* A plain parse sets selfSigned only for the self-signed anchor. */
        wc_InitDecodedCert(dc, caDer, (word32)caSz, NULL);
        ExpectIntEQ(wc_ParseCert(dc, CA_TYPE, NO_VERIFY, NULL), 0);
        ExpectIntEQ(dc->selfIssued, 1);
        ExpectIntEQ(dc->selfSigned, cases[i].selfSigned);
        wc_FreeDecodedCert(dc);
        ExpectIntGT((leafSz = gen_leaf_under_int(leafDer, FOURK_BUF, &leafKey,
            caDer, caSz, &caKey, &rng, "Leaf under anchor")), 0);
        verifyRet = -1;
        ExpectIntEQ(run_selfsigned_anchor_case(caDer, caSz, leafDer, leafSz,
            &verifyRet), 1);
        ExpectIntEQ(verifyRet, cases[i].expectVerify);
    }

    if (rngI)  wc_FreeRng(&rng);
    if (rootI) wc_FreeRsaKey(&rootKey);
    if (caI)   wc_FreeRsaKey(&caKey);
    if (leafI) wc_FreeRsaKey(&leafKey);
    XFREE(caDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(dc, NULL, DYNAMIC_TYPE_DCERT);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_ASN_TIME)
/* Build a certificate for key, signed with signKey, from bare common names.
 * issuerCn NULL names the 2048-bit test root. skid and akid fill a key id with
 * that byte, 0 omits the extension. */
static X509* gen_named_cert(const char* subjCn, const char* issuerCn, int isCA,
    byte skid, byte akid, RsaKey* key, RsaKey* signKey, WC_RNG* rng)
{
    Cert cert;
    X509* x509 = NULL;
    byte* der = NULL;
    const byte* p;
    int derSz = -1;

    if (wc_InitCert(&cert) != 0)
        return NULL;
    cert.isCA       = isCA;
    cert.sigType    = CTC_SHA256wRSA;
    cert.selfSigned = 0;
    XSTRNCPY(cert.subject.commonName, subjCn, CTC_NAME_SIZE - 1);
    if (issuerCn != NULL)
        XSTRNCPY(cert.issuer.commonName, issuerCn, CTC_NAME_SIZE - 1);
    else if (wc_SetIssuerBuffer(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0) {
    #ifdef WOLFSSL_CERT_GEN_CACHE
        wc_SetCert_Free(&cert); /* release DecodedCert from wc_SetIssuerBuffer */
    #endif
        return NULL;
    }
    if (skid != 0) {
        XMEMSET(cert.skid, skid, KEYID_SIZE);
        cert.skidSz = KEYID_SIZE;
    }
    if (akid != 0) {
        XMEMSET(cert.akid, akid, KEYID_SIZE);
        cert.akidSz = KEYID_SIZE;
    }

    der = (byte*)XMALLOC(FOURK_BUF, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (der != NULL && wc_MakeCert(&cert, der, FOURK_BUF, key, NULL, rng) > 0)
        derSz = wc_SignCert(cert.bodySz, cert.sigType, der, FOURK_BUF, signKey,
            NULL, rng);
    if (derSz > 0) {
        p = der;
        x509 = d2i_X509(NULL, &p, derSz);
    }
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert); /* release DecodedCert from wc_SetIssuerBuffer */
#endif
    return x509;
}
#endif

/* X509_verify_cert() loads each candidate issuer into the CertManager as a
 * temporary CA, and the CertManager picks the signer on its own from all it
 * holds. An untrusted CA loaded for a link below, or for a path that was
 * abandoned, must be gone when the next link is verified: otherwise a
 * certificate signed by it passes while the path goes on with a same-named
 * genuine intermediate that leads to the root.
 *
 * The attacker knows the genuine intermediate's certificate and holds none of
 * its keys. Every forged path must be rejected. */
int test_X509_verify_cert_stale_temp_ca(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_ASN_TIME)
    enum { K_ROOT, K_INT, K_ATK, K_CNT };
    enum { C_INT, C_HONEST, C_FORGED, C_LOOP_TWIN, C_LOOP_UP, C_BARE_TWIN,
           C_DECOY, C_FORGED_B, C_TWIN_A, C_TWIN_B, C_UP, C_UP_OTHER, C_CNT };
    static const struct {
        const char* subj;
        const char* issuer;     /* NULL is the test root */
        int  isCA;
        byte skid;
        byte akid;
        int  key;
        int  signKey;
    } certs[C_CNT] = {
        /* The genuine intermediate and a leaf it issued. */
        { "Issuing CA", NULL,         1, 0x03, 0,    K_INT, K_ROOT },
        { "honest",     "Issuing CA", 0, 0,    0x03, K_ATK, K_INT  },
        /* Signed by the attacker in the intermediate's name. */
        { "forged",     "Issuing CA", 0, 0,    0,    K_ATK, K_ATK  },
        /* Two CAs that issued each other, one named like the intermediate. */
        { "Issuing CA", "Upper CA",   1, 0x0b, 0,    K_ATK, K_ATK  },
        { "Upper CA",   "Issuing CA", 1, 0x16, 0,    K_ATK, K_ATK  },
        /* No subject key id, and not signed by the issuer it names. */
        { "Issuing CA", "Decoy CA",   1, 0,    0,    K_ATK, K_ATK  },
        { "Decoy CA",   "Nowhere",    1, 0x16, 0,    K_INT, K_ATK  },
        /* Twin A verifies under Upper CA, which names twin B as its issuer but
         * is not signed by it. The other Upper CA did not sign twin A. */
        { "forged",     "Issuing CA", 0, 0x16, 0,    K_ATK, K_ATK  },
        { "Issuing CA", "Upper CA",   1, 0x0b, 0,    K_ATK, K_INT  },
        { "Issuing CA", "Nowhere",    1, 0x16, 0,    K_ATK, K_ROOT },
        { "Upper CA",   "Issuing CA", 1, 0x21, 0x16, K_INT, K_ROOT },
        { "Upper CA",   "Nowhere",    1, 0x2c, 0,    K_ATK, K_ROOT },
    };
    static const struct {
        int leaf;
        int untrusted[6];       /* in push order, ends with -1 */
        int expectVerify;       /* expected X509_verify_cert() result */
    } cases[] = {
        { C_HONEST,   { C_INT, -1 }, 1 },
        { C_FORGED,   { C_INT, -1 }, 0 },
        /* Left from a link below: no link fails on the way up. */
        { C_FORGED,   { C_LOOP_TWIN, C_LOOP_UP, C_INT, -1 }, 0 },
        /* Left from an abandoned path: the certificate that failed. */
        { C_FORGED,   { C_BARE_TWIN, C_DECOY, C_INT, -1 }, 0 },
        /* Left from an abandoned path: the issuer it failed against. */
        { C_FORGED_B, { C_TWIN_A, C_INT, C_TWIN_B, C_UP, C_UP_OTHER, -1 }, 0 },
    };
    WC_RNG rng;
    RsaKey keys[K_CNT];
    int rngI = 0;
    int keysI = 0;
    word32 idx;
    X509* x509[C_CNT];
    X509* root = NULL;
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    STACK_OF(X509)* untrusted = NULL;
    const byte* p;
    size_t i;
    int j;

    XMEMSET(x509, 0, sizeof(x509));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngI = 1;
    for (j = 0; j < K_CNT; j++) {
        ExpectIntEQ(wc_InitRsaKey(&keys[j], NULL), 0);
        if (EXPECT_SUCCESS()) keysI = j + 1;
    }
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &keys[K_ROOT],
        sizeof_ca_key_der_2048), 0);
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &keys[K_INT],
        sizeof_server_key_der_2048), 0);
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &keys[K_ATK],
        sizeof_client_key_der_2048), 0);

    p = ca_cert_der_2048;
    ExpectNotNull(root = d2i_X509(NULL, &p, (int)sizeof_ca_cert_der_2048));
    for (j = 0; j < C_CNT; j++) {
        ExpectNotNull(x509[j] = gen_named_cert(certs[j].subj, certs[j].issuer,
            certs[j].isCA, certs[j].skid, certs[j].akid, &keys[certs[j].key],
            &keys[certs[j].signKey], &rng));
    }

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, root), 1);
        ExpectNotNull(untrusted = sk_X509_new_null());
        for (j = 0; cases[i].untrusted[j] >= 0; j++) {
            ExpectIntGT(sk_X509_push(untrusted, x509[cases[i].untrusted[j]]),
                0);
        }
        ExpectNotNull(ctx = X509_STORE_CTX_new());
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, x509[cases[i].leaf],
            untrusted), 1);
        ExpectIntEQ(X509_verify_cert(ctx), cases[i].expectVerify);
        X509_STORE_CTX_free(ctx);
        ctx = NULL;
        X509_STORE_free(store);
        store = NULL;
        sk_X509_free(untrusted);
        untrusted = NULL;
    }

    for (j = 0; j < C_CNT; j++)
        X509_free(x509[j]);
    X509_free(root);
    while (keysI > 0)
        wc_FreeRsaKey(&keys[--keysI]);
    if (rngI) wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
static int test_X509_STORE_untrusted_load_cert_to_stack(const char* filename,
        STACK_OF(X509)* chain)
{
    EXPECT_DECLS;
    XFILE fp = XBADFILE;
    X509* cert = NULL;

    ExpectTrue((fp = XFOPEN(filename, "rb"))
            != XBADFILE);
    ExpectNotNull(cert = PEM_read_X509(fp, 0, 0, 0 ));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectIntGT(sk_X509_push(chain, cert), 0);
    if (EXPECT_FAIL())
        X509_free(cert);

    return EXPECT_RESULT();
}

static int test_X509_STORE_untrusted_certs(const char** filenames, int ret,
        int err, int loadCA)
{
    EXPECT_DECLS;
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* str = NULL;
    XFILE fp = XBADFILE;
    X509* cert = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectTrue((fp = XFOPEN("./certs/intermediate/server-int-cert.pem", "rb"))
            != XBADFILE);
    ExpectNotNull(cert = PEM_read_X509(fp, 0, 0, 0 ));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectNotNull(str = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(untrusted = sk_X509_new_null());

    ExpectIntEQ(X509_STORE_set_flags(str, 0), 1);
    if (loadCA) {
        ExpectIntEQ(X509_STORE_load_locations(str, "./certs/ca-cert.pem", NULL),
                1);
    }
    for (; *filenames; filenames++) {
        ExpectIntEQ(test_X509_STORE_untrusted_load_cert_to_stack(*filenames,
                untrusted), TEST_SUCCESS);
    }

    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, cert, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), ret);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), err);

    X509_free(cert);
    X509_STORE_free(str);
    X509_STORE_CTX_free(ctx);
    sk_X509_pop_free(untrusted, NULL);

    return EXPECT_RESULT();
}
#endif

int test_X509_STORE_untrusted(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    const char* untrusted1[] = {
        "./certs/intermediate/ca-int2-cert.pem",
        NULL
    };
    const char* untrusted2[] = {
        "./certs/intermediate/ca-int-cert.pem",
        "./certs/intermediate/ca-int2-cert.pem",
        NULL
    };
    const char* untrusted3[] = {
        "./certs/intermediate/ca-int-cert.pem",
        "./certs/intermediate/ca-int2-cert.pem",
        "./certs/ca-cert.pem",
        NULL
    };
    /* Adding unrelated certs that should be ignored */
    const char* untrusted4[] = {
        "./certs/client-ca.pem",
        "./certs/intermediate/ca-int-cert.pem",
        "./certs/server-cert.pem",
        "./certs/intermediate/ca-int2-cert.pem",
        NULL
    };

    /* Only immediate issuer in untrusted chain. Fails since can't build chain
     * to loaded CA. */
    ExpectIntEQ(test_X509_STORE_untrusted_certs(untrusted1, 0,
            X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, 1), TEST_SUCCESS);
    /* Succeeds because path to loaded CA is available. */
    ExpectIntEQ(test_X509_STORE_untrusted_certs(untrusted2, 1, 0, 1),
            TEST_SUCCESS);
    /* Root CA in untrusted chain is OK so long as CA has been loaded
     * properly */
    ExpectIntEQ(test_X509_STORE_untrusted_certs(untrusted3, 1, 0, 1),
            TEST_SUCCESS);
    /* Still needs properly loaded CA, while including it in untrusted
     * list is not an error, it also doesn't count for verify */
    ExpectIntEQ(test_X509_STORE_untrusted_certs(untrusted3, 0,
                X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, 0),
            TEST_SUCCESS);
    /* Succeeds because path to loaded CA is available. */
    ExpectIntEQ(test_X509_STORE_untrusted_certs(untrusted4, 1, 0, 1),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_X509_STORE_ALLOW_NON_CA_INTERMEDIATE)

static int last_errcode;
static int last_errdepth;

static int X509Callback(int ok, X509_STORE_CTX *ctx)
{

    if (!ok) {
        last_errcode  = X509_STORE_CTX_get_error(ctx);
        last_errdepth = X509_STORE_CTX_get_error_depth(ctx);
    }
    /* Always return OK to allow verification to continue.*/
    return 1;
}

#endif

int test_X509_STORE_InvalidCa(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_X509_STORE_ALLOW_NON_CA_INTERMEDIATE)
    const char* filename = "./certs/intermediate/ca_false_intermediate/"
                                                    "test_int_not_cacert.pem";
    const char* srvfile = "./certs/intermediate/ca_false_intermediate/"
                                            "test_sign_bynoca_srv.pem";
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* str = NULL;
    XFILE fp = XBADFILE;
    X509* cert = NULL;
    STACK_OF(X509)* untrusted = NULL;

    last_errcode = 0;
    last_errdepth = 0;

    ExpectTrue((fp = XFOPEN(srvfile, "rb"))
            != XBADFILE);
    ExpectNotNull(cert = PEM_read_X509(fp, 0, 0, 0 ));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectNotNull(str = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(untrusted = sk_X509_new_null());

    /* create cert chain stack */
    ExpectIntEQ(test_X509_STORE_untrusted_load_cert_to_stack(filename,
                untrusted), TEST_SUCCESS);

    X509_STORE_set_verify_cb(str, X509Callback);

    ExpectIntEQ(X509_STORE_load_locations(str,
                "./certs/intermediate/ca_false_intermediate/test_ca.pem",
                                                                    NULL), 1);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, cert, untrusted), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(last_errcode, X509_V_ERR_INVALID_CA);
    (void)last_errdepth;
    /* The callback saw the issuer that is not a CA. */
    /* Defense in depth: ctx->error must not be clobbered back to X509_V_OK
     * by the later successful verification of the intermediate against the
     * trusted root.  The worst-seen error must persist. */
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_INVALID_CA);

    X509_free(cert);
    X509_STORE_free(str);
    X509_STORE_CTX_free(ctx);
    sk_X509_pop_free(untrusted, NULL);
#endif
    return EXPECT_RESULT();
}

/* Same override as test_X509_STORE_InvalidCa, but through the per-context
 * callback.  It is settable in every OPENSSL_EXTRA build, so the INVALID_CA
 * override in wolfSSL_X509_verify_cert() is reachable there too - the store
 * callback the test above uses needs OPENSSL_ALL or WOLFSSL_QT. */
int test_X509_STORE_InvalidCa_CtxCallback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_X509_STORE_ALLOW_NON_CA_INTERMEDIATE)
    const char* filename = "./certs/intermediate/ca_false_intermediate/"
                                                    "test_int_not_cacert.pem";
    const char* srvfile = "./certs/intermediate/ca_false_intermediate/"
                                            "test_sign_bynoca_srv.pem";
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* str = NULL;
    XFILE fp = XBADFILE;
    X509* cert = NULL;
    STACK_OF(X509)* untrusted = NULL;

    last_errcode = 0;
    last_errdepth = 0;

    ExpectTrue((fp = XFOPEN(srvfile, "rb"))
            != XBADFILE);
    ExpectNotNull(cert = PEM_read_X509(fp, 0, 0, 0 ));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectNotNull(str = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(untrusted = sk_X509_new_null());

    /* Create cert chain stack with an intermediate that is CA:FALSE. */
    ExpectIntEQ(test_X509_STORE_untrusted_load_cert_to_stack(filename,
                untrusted), TEST_SUCCESS);

    ExpectIntEQ(X509_STORE_load_locations(str,
                "./certs/intermediate/ca_false_intermediate/test_ca.pem",
                                                                    NULL), 1);

    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, cert, untrusted), 1);
    /* After init, which clears any callback already on the context. */
    X509_STORE_CTX_set_verify_cb(ctx, X509Callback);
    /* The callback overrides the CA:FALSE issuer, so verification succeeds... */
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    /* ...and it must actually have been handed the INVALID_CA error. */
    ExpectIntEQ(last_errcode, X509_V_ERR_INVALID_CA);
    (void)last_errdepth;
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_INVALID_CA);

    X509_free(cert);
    X509_STORE_free(str);
    X509_STORE_CTX_free(ctx);
    sk_X509_pop_free(untrusted, NULL);
#endif
    return EXPECT_RESULT();
}

int test_X509_STORE_InvalidCa_NoCallback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_X509_STORE_ALLOW_NON_CA_INTERMEDIATE)
    const char* filename = "./certs/intermediate/ca_false_intermediate/"
                                                    "test_int_not_cacert.pem";
    const char* srvfile = "./certs/intermediate/ca_false_intermediate/"
                                            "test_sign_bynoca_srv.pem";
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* str = NULL;
    XFILE fp = XBADFILE;
    X509* cert = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectTrue((fp = XFOPEN(srvfile, "rb"))
            != XBADFILE);
    ExpectNotNull(cert = PEM_read_X509(fp, 0, 0, 0 ));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectNotNull(str = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull(untrusted = sk_X509_new_null());

    /* Create cert chain stack with an intermediate that is CA:FALSE. */
    ExpectIntEQ(test_X509_STORE_untrusted_load_cert_to_stack(filename,
                untrusted), TEST_SUCCESS);

    ExpectIntEQ(X509_STORE_load_locations(str,
                "./certs/intermediate/ca_false_intermediate/test_ca.pem",
                                                                    NULL), 1);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, cert, untrusted), 1);
    /* No verify callback: verification must fail on CA:FALSE issuer. */
    ExpectIntNE(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_INVALID_CA);

    X509_free(cert);
    X509_STORE_free(str);
    X509_STORE_CTX_free(ctx);
    sk_X509_pop_free(untrusted, NULL);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_CTX_trusted_stack_cleanup(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA)
    X509_STORE_CTX_cleanup(NULL);
    X509_STORE_CTX_trusted_stack(NULL, NULL);

    res = TEST_SUCCESS;
#endif
    return res;
}

/* A trusted stack set with X509_STORE_CTX_trusted_stack() replaces the trust
 * anchors of the store for that verification, as OpenSSL's
 * X509_STORE_CTX_set0_trusted_stack() does. A CA that is only in the store
 * must not anchor the chain. */
int test_wolfSSL_X509_STORE_CTX_trusted_stack_replaces_store(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_FILESYSTEM)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* ca = NULL;
    X509* eccCa = NULL;
    X509* svr = NULL;
    X509* eccSvr = NULL;
    X509* eccInt = NULL;
    X509* eccLookAlike = NULL;
    X509_STORE* eccStore = NULL;
    STACK_OF(X509)* trusted = NULL;
    STACK_OF(X509)* empty = NULL;
    STACK_OF(X509)* lookAlike = NULL;

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(eccCa = wolfSSL_X509_load_certificate_file(caEccCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(svr = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(eccSvr = wolfSSL_X509_load_certificate_file(eccCertFile,
        SSL_FILETYPE_PEM));

    /* The store trusts ca-cert, the stack only ca-ecc-cert. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), 1);
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, eccCa), 0);
    ExpectNotNull(empty = sk_X509_new_null());
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    /* Issued by the CA in the stack: accepted. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, eccSvr, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    /* Issued by a CA that is only in the store: refused. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, svr, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    /* An empty stack trusts nothing. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, svr, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, empty);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    /* Without a stack the store's CA is trusted again. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, svr, NULL), 1);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    /* With partial chains a CA that is only in the store does not end the
     * path either. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, ca, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    /* The stack holds a CA with the same subject and key id as the CA that
     * signed ca-int-ecc, but another key. The CertManager verifies the cert
     * with the real CA from the store, which must not let the path end at
     * the look-alike in the stack. */
    ExpectNotNull(eccInt = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/ca-int-ecc-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(eccLookAlike = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/ca-ecc-same-dn-akid-cert.pem",
        SSL_FILETYPE_PEM));
    ExpectNotNull(eccStore = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(eccStore, eccCa), 1);
    ExpectNotNull(lookAlike = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(lookAlike, eccLookAlike), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, eccStore, eccInt, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, lookAlike);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    /* No CA in the stack signed it. */
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    /* With the real CA in the stack it verifies, before or after the
     * look-alike. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, eccStore, eccInt, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntGT(sk_X509_push(lookAlike, eccCa), 0);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, eccStore, eccInt, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, lookAlike);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntGT(sk_X509_push(trusted, eccLookAlike), 0);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, eccStore, eccInt, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(eccStore);
    X509_STORE_free(store);
    sk_X509_free(lookAlike);
    sk_X509_free(trusted);
    sk_X509_free(empty);
    X509_free(eccLookAlike);
    X509_free(eccInt);
    X509_free(eccSvr);
    X509_free(svr);
    X509_free(eccCa);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

/* Like OpenSSL without X509_V_FLAG_CHECK_SS_SIGNATURE, the self-signature of
 * a root in the trusted stack is not checked. Its key still has to have
 * signed the cert it issued. */
int test_wolfSSL_X509_STORE_CTX_trusted_stack_self_sig(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* root = NULL;
    X509* svr = NULL;
    STACK_OF(X509)* trusted = NULL;
    XFILE fp = XBADFILE;
    byte der[2048];
    int derSz = 0;

    /* ca-cert with a byte of its self-signature changed. */
    ExpectTrue((fp = XFOPEN("./certs/ca-cert.der", "rb")) != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
    if (derSz > 0)
        der[derSz - 1] ^= 0x01;
    ExpectNotNull(root = wolfSSL_X509_d2i(NULL, der, derSz));
    ExpectNotNull(svr = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(trusted, root), 0);
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, svr, NULL), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(trusted);
    X509_free(svr);
    X509_free(root);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ALT_NAMES) && !defined(NO_SHA256)
/* Waives every error except a missing or untrusted issuer. */
static int test_tsk_waive_policy_cb(int ok, X509_STORE_CTX* ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);

    if (!ok && err != X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY &&
            err != X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) {
        return 1;
    }
    return ok;
}
#endif

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
/* Waives only a missing issuer. */
static int test_tsk_waive_issuer_cb(int ok, X509_STORE_CTX* ctx)
{
    if (!ok && X509_STORE_CTX_get_error(ctx) ==
            X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) {
        return 1;
    }
    return ok;
}
#endif

/* The CertManager's revocation verdict for a cert must still be reported
 * when the cert's issuer is not in the trusted stack, so that a verify
 * callback waiving the missing issuer does not accept a revoked cert. */
int test_wolfSSL_X509_STORE_CTX_trusted_stack_revoked(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* ca = NULL;
    X509* revoked = NULL;
    X509_CRL* crl = NULL;
    XFILE fp = XBADFILE;
    STACK_OF(X509)* empty = NULL;

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(revoked = wolfSSL_X509_load_certificate_file(
        "./certs/server-revoked-cert.pem", SSL_FILETYPE_PEM));
    ExpectTrue((fp = XFOPEN("./certs/crl/crl.pem", "rb")) != XBADFILE);
    ExpectNotNull(crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL,
        NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), 1);
    ExpectIntEQ(X509_STORE_add_crl(store, crl), 1);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK), 1);
    ExpectNotNull(empty = sk_X509_new_null());
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, revoked, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, test_tsk_waive_issuer_cb);
    X509_STORE_CTX_trusted_stack(ctx, empty);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(empty);
    X509_CRL_free(crl);
    X509_free(revoked);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

/* A verify callback that waives a policy error of a cert, here a name
 * constraint violation, must not also waive the trusted stack's restriction
 * when the cert's issuer is only in the store. */
int test_wolfSSL_X509_STORE_CTX_trusted_stack_policy_error(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ALT_NAMES) && !defined(NO_SHA256)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* ncCa = NULL;
    X509* leaf = NULL;
    X509_NAME* name = NULL;
    EVP_PKEY* priv = NULL;
    XFILE fp = XBADFILE;
    STACK_OF(X509)* empty = NULL;

    /* cert-ext-nc permits only .wolfssl.com email names and is signed with
     * server-key. Issue a leaf from it with a name outside of that. */
    ExpectNotNull(ncCa = wolfSSL_X509_load_certificate_file(
        "./certs/test/cert-ext-nc.der", WOLFSSL_FILETYPE_ASN1));
    ExpectTrue((fp = XFOPEN(svrKeyFile, "rb")) != XBADFILE);
    ExpectNotNull(priv = PEM_read_PrivateKey(fp, NULL, NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(
        "./certs/test/server-goodcn.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(name = wolfSSL_X509_get_subject_name(ncCa));
    ExpectIntEQ(wolfSSL_X509_set_issuer_name(leaf, name), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_altname(leaf, "wolfssl@info.com",
        ASN_RFC822_TYPE), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(leaf, priv, EVP_sha256()), 0);

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ncCa), 1);
    ExpectNotNull(empty = sk_X509_new_null());
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    /* Without a trusted stack the callback waives the violation. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, test_tsk_waive_policy_cb);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    /* With a stack that does not hold the CA the issuer is still missing. */
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), 1);
    X509_STORE_CTX_set_verify_cb(ctx, test_tsk_waive_policy_cb);
    X509_STORE_CTX_trusted_stack(ctx, empty);
    ExpectIntEQ(X509_verify_cert(ctx), 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(empty);
    EVP_PKEY_free(priv);
    X509_free(leaf);
    X509_free(ncCa);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    !defined(NO_RSA) && defined(HAVE_ECC)
static STACK_OF(X509)* test_tsk_trusted = NULL;
static int test_tsk_depth = -1; /* depth set in the callback, -1 for none */
static int test_tsk_error = -1; /* error of the first failed verify */
static int test_tsk_calls = 0;  /* number of cert verify callbacks */

/* Restricts the trust of one verification to test_tsk_trusted. */
static int test_tsk_cert_verify_cb(X509_STORE_CTX* ctx, void* arg)
{
    int ret;

    (void)arg;
    test_tsk_calls++;
    X509_STORE_CTX_trusted_stack(ctx, test_tsk_trusted);
    if (test_tsk_depth >= 0)
        X509_STORE_CTX_set_depth(ctx, test_tsk_depth);
    ret = X509_verify_cert(ctx);
    if (ret != 1 && test_tsk_error < 0)
        test_tsk_error = X509_STORE_CTX_get_error(ctx);
    return ret;
}

static int test_tsk_ctx_ready(WOLFSSL_CTX* ctx)
{
    EXPECT_DECLS;

    /* The store trusts ca-cert (the default CA) and ca-ecc-cert. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx, caEccCertFile, NULL),
        WOLFSSL_SUCCESS);
    SSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(ctx, test_tsk_cert_verify_cb, NULL);
    return EXPECT_RESULT();
}

/* caFile is NULL for the default CA and "" for none. Returns the result of
 * the handshake. test_tsk_calls is 0 when no handshake ran. */
static int test_tsk_run(const char* caFile, const char* anchorFile,
    const char* certFile, const char* keyFile, int depth)
{
    int ret = TEST_FAIL;
    X509* anchor = NULL;
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_tsk_ctx_ready;
    client_cbs.caPemFile = caFile;
    server_cbs.certPemFile = certFile;
    server_cbs.keyPemFile = keyFile;

    anchor = wolfSSL_X509_load_certificate_file(anchorFile,
        WOLFSSL_FILETYPE_PEM);
    test_tsk_trusted = sk_X509_new_null();
    test_tsk_depth = depth;
    test_tsk_error = -1;
    test_tsk_calls = 0;
    if (anchor != NULL && test_tsk_trusted != NULL &&
            sk_X509_push(test_tsk_trusted, anchor) > 0) {
        ret = test_wolfSSL_client_server_nofail_memio(&client_cbs,
            &server_cbs, NULL);
    }
    sk_X509_free(test_tsk_trusted);
    test_tsk_trusted = NULL;
    test_tsk_depth = -1;
    X509_free(anchor);
    return ret;
}
#endif

/* A trusted stack set from the cert verify callback restricts the trust of
 * the handshake the same way, also for a peer that sends intermediates. */
int test_wolfSSL_X509_STORE_CTX_trusted_stack_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    !defined(NO_RSA) && defined(HAVE_ECC)
    /* Peer cert issued by the CA in the stack. */
    ExpectIntEQ(test_tsk_run(NULL, caEccCertFile, eccCertFile, eccKeyFile,
        -1), TEST_SUCCESS);
    /* Peer chain with intermediates up to the CA in the stack. */
    ExpectIntEQ(test_tsk_run(NULL, caCertFile,
        "./certs/intermediate/server-chain.pem", svrKeyFile, -1),
        TEST_SUCCESS);
    /* The same with the CA only in the stack, not in the store. */
    ExpectIntEQ(test_tsk_run("", caCertFile,
        "./certs/intermediate/server-chain.pem", svrKeyFile, -1),
        TEST_SUCCESS);
    ExpectIntEQ(test_tsk_error, -1);
    /* Peer cert or chain issued by a CA that is only in the store. */
    ExpectIntNE(test_tsk_run(NULL, caCertFile, eccCertFile, eccKeyFile, -1),
        TEST_SUCCESS);
    ExpectIntGT(test_tsk_calls, 0);
    ExpectIntEQ(test_tsk_error, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    ExpectIntNE(test_tsk_run(NULL, caEccCertFile,
        "./certs/intermediate/server-chain.pem", svrKeyFile, -1),
        TEST_SUCCESS);
    ExpectIntGT(test_tsk_calls, 0);
    ExpectIntEQ(test_tsk_error, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    /* The depth set in the callback limits the peer's intermediates. */
    ExpectIntNE(test_tsk_run(NULL, caCertFile,
        "./certs/intermediate/server-chain.pem", svrKeyFile, 0),
        TEST_SUCCESS);
    ExpectIntGT(test_tsk_calls, 0);
    ExpectIntEQ(test_tsk_error, X509_V_ERR_CERT_CHAIN_TOO_LONG);
    ExpectIntEQ(test_tsk_run(NULL, caCertFile,
        "./certs/intermediate/server-chain.pem", svrKeyFile, 2),
        TEST_SUCCESS);
    ExpectIntEQ(test_tsk_error, -1);
#endif
    return EXPECT_RESULT();
}

/* The trusted stack set with X509_STORE_CTX_trusted_stack() is borrowed from
 * the caller and must not survive a cleanup/re-init into a different store. */
int test_wolfSSL_X509_STORE_CTX_trusted_stack_reinit(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* store1 = NULL;
    X509_STORE* store2 = NULL;
    X509* x509Ca = NULL;
    X509* x509Svr = NULL;
    STACK_OF(X509)* trusted = NULL;
#ifdef WOLFSSL_TEST_STALE_TRUSTED_STACK_UAF
    int verifyRet = 0;
#endif

    ExpectNotNull(x509Ca = wolfSSL_X509_load_certificate_file(caCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(x509Svr = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(trusted = sk_X509_new_null());
    ExpectIntGE(sk_X509_push(trusted, x509Ca), 1);

    /* Both stores are empty, so the caller's stack is the only trust source. */
    ExpectNotNull(store1 = X509_STORE_new());
    ExpectNotNull(store2 = X509_STORE_new());
    ExpectNotNull(ctx = X509_STORE_CTX_new());

    ExpectIntEQ(X509_STORE_CTX_init(ctx, store1, x509Svr, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);
    X509_STORE_CTX_trusted_stack(ctx, trusted);
    ExpectIntEQ(X509_verify_cert(ctx), 1);

    /* Re-init against a different store: the previous trust domain must be
     * gone, so this must fail. */
    X509_STORE_CTX_cleanup(ctx);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store2, x509Svr, NULL), 1);
    ExpectIntNE(X509_verify_cert(ctx), 1);

#ifdef WOLFSSL_TEST_STALE_TRUSTED_STACK_UAF
    /* Opt-in ASAN repro: the ctx must hold no reference left to free. Call
     * verify outside the Expect macro, which stops running after a failure. */
    sk_X509_free(trusted);
    trusted = NULL;
    verifyRet = X509_verify_cert(ctx);
    ExpectIntNE(verifyRet, 1);
#endif

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store1);
    X509_STORE_free(store2);
    sk_X509_free(trusted);
    X509_free(x509Svr);
    X509_free(x509Ca);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_CTX_get_issuer(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    X509_STORE_CTX* ctx = NULL;
    X509_STORE* str = NULL;
    X509* x509Ca = NULL;
    X509* x509Svr = NULL;
    X509* issuer = NULL;
    X509_NAME* caName = NULL;
    X509_NAME* issuerName = NULL;

    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectNotNull((str = wolfSSL_X509_STORE_new()));
    ExpectNotNull((x509Ca =
            wolfSSL_X509_load_certificate_file(caCertFile, SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(str, x509Ca), SSL_SUCCESS);
    ExpectNotNull((x509Svr =
            wolfSSL_X509_load_certificate_file(svrCertFile, SSL_FILETYPE_PEM)));

    ExpectIntEQ(X509_STORE_CTX_init(ctx, str, x509Svr, NULL), SSL_SUCCESS);

    /* Issuer0 is not set until chain is built for verification */
    ExpectNull(X509_STORE_CTX_get0_current_issuer(NULL));
    ExpectNull(issuer = X509_STORE_CTX_get0_current_issuer(ctx));

    /* Issuer1 will use the store to make a new issuer */
    ExpectIntEQ(X509_STORE_CTX_get1_issuer(&issuer, ctx, x509Svr), 1);
    ExpectNotNull(issuer);
    X509_free(issuer);

    ExpectIntEQ(X509_verify_cert(ctx), 1);
    ExpectNotNull(issuer = X509_STORE_CTX_get0_current_issuer(ctx));
    ExpectNotNull(caName = X509_get_subject_name(x509Ca));
    ExpectNotNull(issuerName = X509_get_subject_name(issuer));
#ifdef WOLFSSL_SIGNER_DER_CERT
    ExpectIntEQ(X509_NAME_cmp(caName, issuerName), 0);
#endif

    X509_STORE_CTX_free(ctx);
    X509_free(x509Svr);
    X509_STORE_free(str);
    X509_free(x509Ca);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_set_flags(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
   !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509_STORE* store = NULL;
    X509* x509 = NULL;
#ifdef HAVE_CRL
    X509_STORE_CTX* storeCtx = NULL;
    X509* ca = NULL;
    int err = 0;
#endif

    /* The CRL flags must not share bits with the other verify flags */
    ExpectIntEQ((X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) &
        (X509_V_FLAG_USE_CHECK_TIME | X509_V_FLAG_NO_CHECK_TIME |
         X509_V_FLAG_PARTIAL_CHAIN), 0);

    ExpectNotNull((store = wolfSSL_X509_STORE_new()));
    ExpectNotNull((x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(store, x509), WOLFSSL_SUCCESS);

#ifdef HAVE_CRL
    ExpectIntEQ(X509_STORE_set_flags(store, WOLFSSL_CRL_CHECKALL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK_ALL),
        WOLFSSL_SUCCESS);
#else
    ExpectIntEQ(X509_STORE_set_flags(store, WOLFSSL_CRL_CHECKALL),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif

    wolfSSL_X509_STORE_free(store);
    store = NULL;

#ifdef HAVE_CRL
    /* X509_V_FLAG_CRL_CHECK turns on CRL checks. No CRL is loaded. */
    ExpectNotNull((store = wolfSSL_X509_STORE_new()));
    ExpectNotNull((ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        WOLFSSL_SUCCESS);
    ExpectNotNull((storeCtx = X509_STORE_CTX_new()));
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, x509, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), WOLFSSL_SUCCESS);
    err = X509_STORE_CTX_get_error(storeCtx);
    ExpectTrue((err == WOLFSSL_X509_V_ERR_UNABLE_TO_GET_CRL) ||
               (err == WC_NO_ERR_TRACE(CRL_MISSING)));
    X509_STORE_CTX_free(storeCtx);
    wolfSSL_X509_free(ca);
    wolfSSL_X509_STORE_free(store);
#endif

    wolfSSL_X509_free(x509);
#endif /* defined(OPENSSL_EXTRA) && !defined(NO_CERTS) &&
        * !defined(NO_FILESYSTEM) && !defined(NO_RSA) */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM)
    X509_STORE *store = NULL;

#ifdef HAVE_CRL
    X509_STORE_CTX *storeCtx = NULL;
    X509 *ca = NULL;
    X509 *cert = NULL;
    const char srvCert[] = "./certs/server-revoked-cert.pem";
    const char caCert[] = "./certs/ca-cert.pem";
#ifndef WOLFSSL_CRL_ALLOW_MISSING_CDP
    X509_CRL *crl = NULL;
    const char crlPem[] = "./certs/crl/crl.revoked";
    XFILE fp = XBADFILE;
#endif /* !WOLFSSL_CRL_ALLOW_MISSING_CDP */

    ExpectNotNull(store = (X509_STORE *)X509_STORE_new());
    ExpectNotNull((ca = wolfSSL_X509_load_certificate_file(caCert,
                           SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), SSL_SUCCESS);
    ExpectNotNull((cert = wolfSSL_X509_load_certificate_file(srvCert,
                    SSL_FILETYPE_PEM)));
    ExpectNotNull((storeCtx = X509_STORE_CTX_new()));
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, cert, NULL), SSL_SUCCESS);
    ExpectIntEQ(X509_verify_cert(storeCtx), SSL_SUCCESS);
    X509_STORE_free(store);
    store = NULL;
    X509_STORE_CTX_free(storeCtx);
    storeCtx = NULL;
    X509_free(cert);
    cert = NULL;
    X509_free(ca);
    ca = NULL;

#ifndef WOLFSSL_CRL_ALLOW_MISSING_CDP
    /* should fail to verify now after adding in CRL */
    ExpectNotNull(store = (X509_STORE *)X509_STORE_new());
    ExpectNotNull((ca = wolfSSL_X509_load_certificate_file(caCert,
                           SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), SSL_SUCCESS);
    ExpectTrue((fp = XFOPEN(crlPem, "rb")) != XBADFILE);
    ExpectNotNull(crl = (X509_CRL *)PEM_read_X509_CRL(fp, (X509_CRL **)NULL,
                NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectIntEQ(X509_STORE_add_crl(store, crl), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),SSL_SUCCESS);
    ExpectNotNull((storeCtx = X509_STORE_CTX_new()));
    ExpectNotNull((cert = wolfSSL_X509_load_certificate_file(srvCert,
                    SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, cert, NULL), SSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
                WOLFSSL_X509_V_ERR_CERT_REVOKED);
    X509_CRL_free(crl);
    crl = NULL;
    X509_STORE_free(store);
    store = NULL;
    X509_STORE_CTX_free(storeCtx);
    storeCtx = NULL;
    X509_free(cert);
    cert = NULL;
    X509_free(ca);
    ca = NULL;
#endif /* !WOLFSSL_CRL_ALLOW_MISSING_CDP */
#endif /* HAVE_CRL */

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_FILESYSTEM)
    {
    #if !defined(NO_WOLFSSL_CLIENT) || !defined(NO_WOLFSSL_SERVER)
        SSL_CTX* ctx = NULL;
        SSL* ssl = NULL;
        int i;
        for (i = 0; i < 2; i++) {
        #ifndef NO_WOLFSSL_SERVER
            ExpectNotNull(ctx = SSL_CTX_new(wolfSSLv23_server_method()));
        #else
            ExpectNotNull(ctx = SSL_CTX_new(wolfSSLv23_client_method()));
        #endif
            ExpectNotNull(store = (X509_STORE *)X509_STORE_new());
            SSL_CTX_set_cert_store(ctx, store);
            ExpectNotNull(store = (X509_STORE *)X509_STORE_new());
            SSL_CTX_set_cert_store(ctx, store);
            ExpectNotNull(store = (X509_STORE *)X509_STORE_new());
            ExpectIntEQ(SSL_CTX_use_certificate_file(ctx, svrCertFile,
                    SSL_FILETYPE_PEM), SSL_SUCCESS);
            ExpectIntEQ(SSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                    SSL_FILETYPE_PEM), SSL_SUCCESS);
            ExpectNotNull(ssl = SSL_new(ctx));
            if (i == 0) {
                ExpectIntEQ(SSL_set0_verify_cert_store(ssl, store),
                    SSL_SUCCESS);
            }
            else {
                ExpectIntEQ(SSL_set1_verify_cert_store(ssl, store),
                    SSL_SUCCESS);
                #ifdef OPENSSL_ALL
                ExpectIntEQ(SSL_CTX_set1_verify_cert_store(ctx, store),
                    SSL_SUCCESS);
                #endif
            }
            if (EXPECT_FAIL() || (i == 1)) {
                X509_STORE_free(store);
                store = NULL;
            }
            SSL_free(ssl);
            ssl = NULL;
            SSL_CTX_free(ctx);
            ctx = NULL;
        }
    #endif /* !NO_WOLFSSL_CLIENT || !NO_WOLFSSL_SERVER */
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_load_locations(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_APACHE_HTTPD)) && \
    !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_DIR) && !defined(NO_RSA) && \
    !defined(NO_TLS)
    SSL_CTX *ctx = NULL;
    X509_STORE *store = NULL;

    const char ca_file[] = "./certs/ca-cert.pem";
    const char client_pem_file[] = "./certs/client-cert.pem";
    const char client_der_file[] = "./certs/client-cert.der";
    const char ecc_file[] = "./certs/ecc-key.pem";
    const char certs_path[] = "./certs/";
    const char bad_path[] = "./bad-path/";
#ifdef HAVE_CRL
    const char crl_path[] = "./certs/crl/";
    const char crl_file[] = "./certs/crl/crl.pem";
#endif

#ifndef NO_WOLFSSL_SERVER
    ExpectNotNull(ctx = SSL_CTX_new(SSLv23_server_method()));
#else
    ExpectNotNull(ctx = SSL_CTX_new(SSLv23_client_method()));
#endif
    ExpectNotNull(store = SSL_CTX_get_cert_store(ctx));
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(store->cm, ca_file, NULL),
        WOLFSSL_SUCCESS);

    /* Test bad arguments */
    ExpectIntEQ(X509_STORE_load_locations(NULL, ca_file, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_STORE_load_locations(store, NULL, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_STORE_load_locations(store, client_der_file, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_STORE_load_locations(store, ecc_file, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(X509_STORE_load_locations(store, NULL, bad_path),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

#ifdef HAVE_CRL
    /* Test with CRL */
    ExpectIntEQ(X509_STORE_load_locations(store, crl_file, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_load_locations(store, NULL, crl_path),
        WOLFSSL_SUCCESS);
#endif

    /* Test with CA */
    ExpectIntEQ(X509_STORE_load_locations(store, ca_file, NULL),
        WOLFSSL_SUCCESS);

    /* Test with client_cert and certs path */
    ExpectIntEQ(X509_STORE_load_locations(store, client_pem_file, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_load_locations(store, NULL, certs_path),
        WOLFSSL_SUCCESS);

#if defined(XGETENV) && !defined(NO_GETENV) && defined(_POSIX_C_SOURCE) && \
    _POSIX_C_SOURCE >= 200112L
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(ctx), WOLFSSL_SUCCESS);
    /* Test with env vars */
    ExpectIntEQ(setenv("SSL_CERT_FILE", client_pem_file, 1), 0);
    ExpectIntEQ(setenv("SSL_CERT_DIR", certs_path, 1), 0);
    ExpectIntEQ(X509_STORE_set_default_paths(store), WOLFSSL_SUCCESS);
#endif

#if defined(OPENSSL_EXTRA) || defined(DEBUG_WOLFSSL_VERBOSE)
    /* Clear nodes */
    ERR_clear_error();
#endif

    SSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_X509_STORE_get0_objects(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_FILESYSTEM) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_DIR) && !defined(NO_RSA)
    X509_STORE *store = NULL;
    X509_STORE *store_cpy = NULL;
    SSL_CTX *ctx = NULL;
    X509_OBJECT *obj = NULL;
#ifdef HAVE_CRL
    X509_OBJECT *objCopy = NULL;
#endif
    STACK_OF(X509_OBJECT) *objs = NULL;
    STACK_OF(X509_OBJECT) *objsCopy = NULL;
    int i;

    /* Setup store */
#ifndef NO_WOLFSSL_SERVER
    ExpectNotNull(ctx = SSL_CTX_new(SSLv23_server_method()));
#else
    ExpectNotNull(ctx = SSL_CTX_new(SSLv23_client_method()));
#endif
    ExpectNotNull(store_cpy = X509_STORE_new());
    ExpectNotNull(store = SSL_CTX_get_cert_store(ctx));
    ExpectIntEQ(X509_STORE_load_locations(store, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_load_locations(store, caCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_load_locations(store, svrCertFile, NULL),
        WOLFSSL_SUCCESS);
#ifdef HAVE_CRL
    ExpectIntEQ(X509_STORE_load_locations(store, NULL, crlPemDir),
        WOLFSSL_SUCCESS);
#endif
    /* Store ready */

    /* Similar to HaProxy ssl_set_cert_crl_file use case */
    ExpectNotNull(objs = X509_STORE_get0_objects(store));
#ifdef HAVE_CRL
#ifdef WOLFSSL_SIGNER_DER_CERT
    ExpectIntEQ(sk_X509_OBJECT_num(objs), 4);
#else
    ExpectIntEQ(sk_X509_OBJECT_num(objs), 1);
#endif
#else
#ifdef WOLFSSL_SIGNER_DER_CERT
    ExpectIntEQ(sk_X509_OBJECT_num(objs), 3);
#else
    ExpectIntEQ(sk_X509_OBJECT_num(objs), 0);
#endif
#endif
    ExpectIntEQ(sk_X509_OBJECT_num(NULL), 0);
    ExpectNull(sk_X509_OBJECT_value(NULL, 0));
    ExpectNull(sk_X509_OBJECT_value(NULL, 1));
    ExpectNull(sk_X509_OBJECT_value(objs, sk_X509_OBJECT_num(objs)));
    ExpectNull(sk_X509_OBJECT_value(objs, sk_X509_OBJECT_num(objs) + 1));
#ifndef NO_WOLFSSL_STUB
    ExpectNull(sk_X509_OBJECT_delete(objs, 0));
#endif
    ExpectNotNull(objsCopy = sk_X509_OBJECT_deep_copy(objs, NULL, NULL));
    ExpectIntEQ(sk_X509_OBJECT_num(objs), sk_X509_OBJECT_num(objsCopy));
    for (i = 0; i < sk_X509_OBJECT_num(objs) && EXPECT_SUCCESS(); i++) {
        obj = (X509_OBJECT*)sk_X509_OBJECT_value(objs, i);
    #ifdef HAVE_CRL
        objCopy = (X509_OBJECT*)sk_X509_OBJECT_value(objsCopy, i);
    #endif
        switch (X509_OBJECT_get_type(obj)) {
        case X509_LU_X509:
        {
            X509* x509 = NULL;
            X509_NAME *subj_name = NULL;
            ExpectNull(X509_OBJECT_get0_X509_CRL(NULL));
            ExpectNull(X509_OBJECT_get0_X509_CRL(obj));
            ExpectNotNull(x509 = X509_OBJECT_get0_X509(obj));
            ExpectIntEQ(X509_STORE_add_cert(store_cpy, x509), WOLFSSL_SUCCESS);
            ExpectNotNull(subj_name = X509_get_subject_name(x509));
            ExpectPtrEq(obj, X509_OBJECT_retrieve_by_subject(objs, X509_LU_X509,
                    subj_name));

            break;
        }
        case X509_LU_CRL:
#ifdef HAVE_CRL
        {
            X509_CRL* crl = NULL;
            ExpectNull(X509_OBJECT_get0_X509(NULL));
            ExpectNull(X509_OBJECT_get0_X509(obj));
            ExpectNotNull(crl = X509_OBJECT_get0_X509_CRL(obj));
            ExpectIntEQ(X509_STORE_add_crl(store_cpy, crl), WOLFSSL_SUCCESS);
            ExpectNotNull(crl = X509_OBJECT_get0_X509_CRL(objCopy));
            break;
        }
#endif
        case X509_LU_NONE:
        default:
            Fail(("X509_OBJECT_get_type should return x509 or crl "
                    "(when built with crl support)"),
                    ("Unrecognized X509_OBJECT type or none"));
        }
    }

    X509_STORE_free(store_cpy);
    SSL_CTX_free(ctx);

    wolfSSL_sk_X509_OBJECT_free(NULL);
    objs = NULL;
    wolfSSL_sk_pop_free(objsCopy, NULL);
    objsCopy = NULL;
    ExpectNotNull(objs = wolfSSL_sk_X509_OBJECT_new());
    ExpectIntEQ(wolfSSL_sk_X509_OBJECT_push(NULL, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_sk_X509_OBJECT_push(objs, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_sk_X509_OBJECT_push(NULL, obj), WOLFSSL_FAILURE);
    ExpectNotNull(objsCopy = sk_X509_OBJECT_deep_copy(objs, NULL, NULL));
    wolfSSL_sk_X509_OBJECT_free(objsCopy);
    wolfSSL_sk_X509_OBJECT_free(objs);
#endif
    return EXPECT_RESULT();
}

int test_X509_STORE_get0_objects_borrowed_crl(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_CRL) && \
    defined(WOLFSSL_SIGNER_DER_CERT) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
    int pass;

    /* pass 0: one get0_objects call.  pass 1: a second call, which rebuilds
     * the list and so tears the first one down while the store is alive. */
    for (pass = 0; pass < 2 && EXPECT_SUCCESS(); pass++) {
        X509_STORE* store = NULL;
        X509* borrowed = NULL;
        STACK_OF(X509_OBJECT)* objs = NULL;

        /* Not self-signed, so add_cert up_refs it onto store->certs. */
        ExpectNotNull(borrowed = wolfSSL_X509_load_certificate_file(svrCertFile,
            WOLFSSL_FILETYPE_PEM));
        ExpectNotNull(store = X509_STORE_new());
        ExpectIntEQ(X509_STORE_add_cert(store, borrowed), 1);
        /* Arms cm->crl and puts one decoded CA in the CertManager. */
        ExpectIntEQ(X509_STORE_load_locations(store, caCertFile, NULL),
            WOLFSSL_SUCCESS);

        ExpectNotNull(objs = X509_STORE_get0_objects(store));
        /* CM decode + borrowed cert + CRL. */
        ExpectIntEQ(sk_X509_OBJECT_num(objs), 3);
        if (pass == 1) {
            ExpectNotNull(objs = X509_STORE_get0_objects(store));
            ExpectIntEQ(sk_X509_OBJECT_num(objs), 3);
        }

        X509_STORE_free(store);

        /* The store is gone but the caller's reference must have survived. */
        ExpectNotNull(X509_get_subject_name(borrowed));
        X509_free(borrowed);
    }
#endif
    return EXPECT_RESULT();
}

/* X509_OBJECT_retrieve_by_subject must discriminate between and find
 * x509 and CRLs based on subject and issuer respectively */
int test_X509_OBJECT_retrieve_by_subject_crl(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(HAVE_CRL) && \
    defined(WOLFSSL_SIGNER_DER_CERT) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && defined(HAVE_ECC)
    X509_STORE* store = NULL;
    X509* caRsa = NULL;
    X509* caEcc = NULL;
    X509* svr = NULL;
    X509_CRL* crl = NULL;
    X509_OBJECT* obj = NULL;
    STACK_OF(X509_OBJECT)* objs = NULL;
    XFILE fp = XBADFILE;
    const char* crlFiles[] = {
        "./certs/crl/crl.pem",       /* issued by certs/ca-cert.pem */
        "./certs/crl/caEccCrl.pem",  /* issued by certs/ca-ecc-cert.pem */
    };
    int i;

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(caRsa = wolfSSL_X509_load_certificate_file(
        "./certs/ca-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(caEcc = wolfSSL_X509_load_certificate_file(
        "./certs/ca-ecc-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(svr = wolfSSL_X509_load_certificate_file(
        "./certs/server-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(X509_STORE_add_cert(store, caRsa), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_cert(store, caEcc), WOLFSSL_SUCCESS);

    for (i = 0; i < (int)(sizeof(crlFiles) / sizeof(crlFiles[0])); i++) {
        crl = NULL;
        ExpectTrue((fp = XFOPEN(crlFiles[i], "rb")) != XBADFILE);
        ExpectNotNull(crl = (X509_CRL*)PEM_read_X509_CRL(fp, NULL, NULL,
            NULL));
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectIntEQ(X509_STORE_add_crl(store, crl), WOLFSSL_SUCCESS);
        X509_CRL_free(crl);
    }

    /* Certificates and the CRL object share one stack. */
    ExpectNotNull(objs = X509_STORE_get0_objects(store));
    ExpectIntEQ(sk_X509_OBJECT_num(objs), 3);

    /* The CRL object is found by the head CRL's issuer, even though
     * certificate objects come before it in the stack. X509_STORE_add_crl
     * appends, so the head here is the first CRL added. Other load paths
     * such as AddCRL prepend instead. */
    ExpectNotNull(obj = X509_OBJECT_retrieve_by_subject(objs, X509_LU_CRL,
        X509_get_subject_name(caRsa)));
    ExpectTrue(X509_OBJECT_get_type(obj) == X509_LU_CRL);
    ExpectNotNull(X509_OBJECT_get0_X509_CRL(obj));
    /* Only the head CRL is matched, not the CRLs behind it. */
    ExpectNull(X509_OBJECT_retrieve_by_subject(objs, X509_LU_CRL,
        X509_get_subject_name(caEcc)));

    /* Certificate lookups still skip the CRL object. */
    ExpectNotNull(obj = X509_OBJECT_retrieve_by_subject(objs, X509_LU_X509,
        X509_get_subject_name(caRsa)));
    ExpectTrue(X509_OBJECT_get_type(obj) == X509_LU_X509);
    ExpectNotNull(obj = X509_OBJECT_retrieve_by_subject(objs, X509_LU_X509,
        X509_get_subject_name(caEcc)));
    ExpectTrue(X509_OBJECT_get_type(obj) == X509_LU_X509);

    /* No CRL or certificate for a name the store does not hold. */
    ExpectNull(X509_OBJECT_retrieve_by_subject(objs, X509_LU_CRL,
        X509_get_subject_name(svr)));
    ExpectNull(X509_OBJECT_retrieve_by_subject(objs, X509_LU_X509,
        X509_get_subject_name(svr)));

    /* Unsupported lookup type. */
    ExpectNull(X509_OBJECT_retrieve_by_subject(objs, X509_LU_NONE,
        X509_get_subject_name(caRsa)));

    X509_STORE_free(store);
    X509_free(svr);
    X509_free(caEcc);
    X509_free(caRsa);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_STORE_get1_certs(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SIGNER_DER_CERT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    X509_STORE_CTX *storeCtx = NULL;
    X509_STORE *store = NULL;
    X509 *caX509 = NULL;
    X509 *svrX509 = NULL;
    X509_NAME *subject = NULL;
    WOLF_STACK_OF(WOLFSSL_X509) *certs = NULL;

    ExpectNotNull(caX509 = X509_load_certificate_file(caCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull((svrX509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM)));
    ExpectNotNull(storeCtx = X509_STORE_CTX_new());
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(subject = X509_get_subject_name(caX509));

    /* Errors */
    ExpectNull(X509_STORE_get1_certs(storeCtx, subject));
    ExpectNull(X509_STORE_get1_certs(NULL, subject));
    ExpectNull(X509_STORE_get1_certs(storeCtx, NULL));

    ExpectIntEQ(X509_STORE_add_cert(store, caX509), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, caX509, NULL),
        SSL_SUCCESS);

    /* Should find the cert */
    ExpectNotNull(certs = X509_STORE_get1_certs(storeCtx, subject));
    ExpectIntEQ(1, wolfSSL_sk_X509_num(certs));

    sk_X509_pop_free(certs, NULL);
    certs = NULL;

    /* Should not find the cert */
    ExpectNotNull(subject = X509_get_subject_name(svrX509));
    ExpectNotNull(certs = X509_STORE_get1_certs(storeCtx, subject));
    ExpectIntEQ(0, wolfSSL_sk_X509_num(certs));

    sk_X509_pop_free(certs, NULL);
    certs = NULL;

    X509_STORE_free(store);
    X509_STORE_CTX_free(storeCtx);
    X509_free(svrX509);
    X509_free(caX509);
#endif /* OPENSSL_EXTRA && WOLFSSL_SIGNER_DER_CERT && !NO_FILESYSTEM */
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_LOCAL_X509_STORE) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_QT)) && defined(HAVE_CRL)
static int test_wolfSSL_X509_STORE_set_get_crl_provider(X509_STORE_CTX* ctx,
        X509_CRL** crl_out, X509* cert) {
    X509_CRL *crl = NULL;
    XFILE fp = XBADFILE;
    char* cert_issuer = X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
    int ret = 0;

    (void)ctx;

    if (cert_issuer == NULL)
        return 0;

    if ((fp = XFOPEN("certs/crl/crl.pem", "rb")) != XBADFILE) {
        PEM_read_X509_CRL(fp, &crl, NULL, NULL);
        XFCLOSE(fp);
        if (crl != NULL) {
            char* crl_issuer = X509_NAME_oneline(
                    X509_CRL_get_issuer(crl), NULL, 0);
            if ((crl_issuer != NULL) &&
                   (XSTRCMP(cert_issuer, crl_issuer) == 0)) {
                *crl_out = X509_CRL_dup(crl);
                if (*crl_out != NULL)
                    ret = 1;
            }
            OPENSSL_free(crl_issuer);
        }
    }

    X509_CRL_free(crl);
    OPENSSL_free(cert_issuer);
    return ret;
}

static int test_wolfSSL_X509_STORE_set_get_crl_provider2(X509_STORE_CTX* ctx,
        X509_CRL** crl_out, X509* cert) {
    (void)ctx;
    (void)cert;
    *crl_out = NULL;
    return 1;
}

#ifndef NO_WOLFSSL_STUB
static int test_wolfSSL_X509_STORE_set_get_crl_check(X509_STORE_CTX* ctx,
        X509_CRL* crl) {
    (void)ctx;
    (void)crl;
    return 1;
}
#endif

static int test_wolfSSL_X509_STORE_set_get_crl_verify(int ok,
        X509_STORE_CTX* ctx) {
    int cert_error = X509_STORE_CTX_get_error(ctx);
    X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx);
    int flags = X509_VERIFY_PARAM_get_flags(param);
    if ((flags & (X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL)) !=
            (X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL)) {
        /* Make sure the flags are set */
        return 0;
    }
    /* Ignore CRL missing error */
#ifndef OPENSSL_COMPATIBLE_DEFAULTS
    if (cert_error == WC_NO_ERR_TRACE(CRL_MISSING))
#else
    if (cert_error == X509_V_ERR_UNABLE_TO_GET_CRL)
#endif
        return 1;
    return ok;
}

static int test_wolfSSL_X509_STORE_set_get_crl_ctx_ready(WOLFSSL_CTX* ctx)
{
    EXPECT_DECLS;
    X509_STORE* cert_store = NULL;

    ExpectIntEQ(wolfSSL_CTX_EnableCRL(ctx, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
    ExpectNotNull(cert_store = SSL_CTX_get_cert_store(ctx));
    X509_STORE_set_get_crl(cert_store,
            test_wolfSSL_X509_STORE_set_get_crl_provider);
#ifndef NO_WOLFSSL_STUB
    X509_STORE_set_check_crl(cert_store,
            test_wolfSSL_X509_STORE_set_get_crl_check);
#endif

    return EXPECT_RESULT();
}

static int test_wolfSSL_X509_STORE_set_get_crl_ctx_ready2(WOLFSSL_CTX* ctx)
{
    EXPECT_DECLS;
    X509_STORE* cert_store = NULL;
    X509_VERIFY_PARAM* param = NULL;

    SSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_CTX_EnableCRL(ctx, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
    ExpectNotNull(cert_store = SSL_CTX_get_cert_store(ctx));
    X509_STORE_set_get_crl(cert_store,
            test_wolfSSL_X509_STORE_set_get_crl_provider2);
#ifndef NO_WOLFSSL_STUB
    X509_STORE_set_check_crl(cert_store,
            test_wolfSSL_X509_STORE_set_get_crl_check);
#endif
    X509_STORE_set_verify_cb(cert_store,
            test_wolfSSL_X509_STORE_set_get_crl_verify);
    ExpectNotNull(X509_STORE_get0_param(cert_store));
    ExpectNotNull(param = X509_VERIFY_PARAM_new());
    ExpectIntEQ(X509_VERIFY_PARAM_inherit(NULL, NULL) , WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_VERIFY_PARAM_inherit(param, NULL) , WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_VERIFY_PARAM_inherit(param,
            X509_STORE_get0_param(cert_store)), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_VERIFY_PARAM_inherit(param,
            X509_STORE_get0_param(cert_store)), 1);
    ExpectIntEQ(X509_VERIFY_PARAM_set_flags(
        param, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL), 1);
    ExpectIntEQ(X509_STORE_set1_param(cert_store, param), 1);
    ExpectIntEQ(X509_STORE_set_flags(cert_store,
            X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL), 1);


    X509_VERIFY_PARAM_free(param);
    return EXPECT_RESULT();
}
#endif

/* This test mimics the usage of the CRL provider in gRPC */
int test_wolfSSL_X509_STORE_set_get_crl(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_LOCAL_X509_STORE) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_QT)) && defined(HAVE_CRL)
    test_ssl_cbf func_cb_client;
    test_ssl_cbf func_cb_server;

    XMEMSET(&func_cb_client, 0, sizeof(func_cb_client));
    XMEMSET(&func_cb_server, 0, sizeof(func_cb_server));

    func_cb_client.ctx_ready = test_wolfSSL_X509_STORE_set_get_crl_ctx_ready;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&func_cb_client,
        &func_cb_server, NULL), TEST_SUCCESS);

    XMEMSET(&func_cb_client, 0, sizeof(func_cb_client));
    XMEMSET(&func_cb_server, 0, sizeof(func_cb_server));

    func_cb_client.ctx_ready = test_wolfSSL_X509_STORE_set_get_crl_ctx_ready2;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&func_cb_client,
        &func_cb_server, NULL), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_LOCAL_X509_STORE) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_QT)) && defined(HAVE_CRL) && \
    defined(WOLFSSL_SIGNER_DER_CERT) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)

static int test_get_crl_ancestor_ca_calls;

/* Returns the CRL issued by the issuer of cert. */
static int test_get_crl_ancestor_provider(X509_STORE_CTX* ctx,
        X509_CRL** crl_out, X509* cert)
{
    static const char* files[] = {
        "./certs/crl/ca-int2.pem",
        "./certs/crl/ca-int.pem",
        /* From the root: revokes the first intermediate. */
        "./certs/crl/extra-crls/ca-int-cert-revoked.pem"
    };
    size_t i;

    (void)ctx;
    if (X509_check_ca(cert))
        test_get_crl_ancestor_ca_calls++;
    for (i = 0; i < XELEM_CNT(files); i++) {
        X509_CRL* crl = NULL;
        XFILE fp = XFOPEN(files[i], "rb");

        if (fp == XBADFILE)
            continue;
        crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL, NULL, NULL);
        XFCLOSE(fp);
        if (crl != NULL && X509_NAME_cmp(X509_CRL_get_issuer(crl),
                X509_get_issuer_name(cert)) == 0) {
            *crl_out = crl;
            return 1;
        }
        X509_CRL_free(crl);
    }
    return 0;
}

/* With CRL check all, the get_crl callback is asked about each CA above the
 * peer's chain and cannot clear a revocation found in a loaded CRL. */
int test_wolfSSL_X509_STORE_get_crl_ancestor(void)
{
    EXPECT_DECLS;
    int loadCrls;

    for (loadCrls = 0; loadCrls < 2 && !EXPECT_FAIL(); loadCrls++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_get_crl_ancestor_ca_calls = 0;
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
            wolfTLS_client_method, wolfTLS_server_method), 0);
        /* The server sends only its leaf. */
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s,
            "./certs/intermediate/server-int-cert.pem", WOLFSSL_FILETYPE_PEM),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s,
            "./certs/server-key.pem", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c,
            "./certs/intermediate/ca-int-cert.pem", NULL), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c,
            "./certs/intermediate/ca-int2-cert.pem", NULL), WOLFSSL_SUCCESS);
        wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER, NULL);
        ExpectIntEQ(wolfSSL_CTX_EnableCRL(ctx_c, WOLFSSL_CRL_CHECKALL),
            WOLFSSL_SUCCESS);
        if (loadCrls) {
            ExpectIntEQ(wolfSSL_CTX_LoadCRLFile(ctx_c,
                "./certs/crl/ca-int2.pem", WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_LoadCRLFile(ctx_c,
                "./certs/crl/ca-int.pem", WOLFSSL_FILETYPE_PEM),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_LoadCRLFile(ctx_c,
                "./certs/crl/extra-crls/ca-int-cert-revoked.pem",
                WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        }
        X509_STORE_set_get_crl(SSL_CTX_get_cert_store(ctx_c),
            test_get_crl_ancestor_provider);
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLS_client_method, wolfTLS_server_method), 0);

        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (ssl_c != NULL)
            ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(CRL_CERT_REVOKED));
        /* Loaded CRLs answer for the CAs. Without them the callback does. */
        if (loadCrls)
            ExpectIntEQ(test_get_crl_ancestor_ca_calls, 0);
        else
            ExpectIntEQ(test_get_crl_ancestor_ca_calls, 2);
        if (EXPECT_FAIL())
            fprintf(stderr, "loadCrls %d\n", loadCrls);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
    return EXPECT_RESULT();
}
#else
int test_wolfSSL_X509_STORE_get_crl_ancestor(void)
{
    return TEST_SKIPPED;
}
#endif

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
/* Load a CRL from a PEM file and push it onto sk. */
static int test_set0_crls_push_crl(STACK_OF(X509_CRL)* sk, const char* file)
{
    EXPECT_DECLS;
    X509_CRL* crl = NULL;
    XFILE fp = XBADFILE;

    ExpectTrue((fp = XFOPEN(file, "rb")) != XBADFILE);
    ExpectNotNull(crl = (X509_CRL*)PEM_read_X509_CRL(fp, (X509_CRL**)NULL,
        NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectIntGT(sk_X509_CRL_push(sk, crl), 0);
    if (EXPECT_RESULT() != TEST_SUCCESS)
        X509_CRL_free(crl);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_X509_STORE_CTX_set0_crls(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP)
    X509_STORE* store = NULL;
    X509_STORE_CTX* storeCtx = NULL;
    X509* ca = NULL;
    X509* cert = NULL;
    X509* revoked = NULL;
    STACK_OF(X509_CRL)* crls = NULL;
    const char caCert[] = "./certs/ca-cert.pem";
    const char srvCert[] = "./certs/server-cert.pem";
    const char srvRevokedCert[] = "./certs/server-revoked-cert.pem";
    const char crlPem[] = "./certs/crl/crl.pem";
    const char crlRevoked[] = "./certs/crl/crl.revoked";

    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCert,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_set_flags(store,
        X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL), SSL_SUCCESS);
    ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(srvCert,
        SSL_FILETYPE_PEM));
    ExpectNotNull(revoked = wolfSSL_X509_load_certificate_file(srvRevokedCert,
        SSL_FILETYPE_PEM));
    ExpectNotNull(storeCtx = X509_STORE_CTX_new());

    ExpectNotNull(crls = sk_X509_CRL_new_null());
    ExpectIntEQ(test_set0_crls_push_crl(crls, crlPem), TEST_SUCCESS);

    /* No CRLs available. Verification has to fail. */
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, cert, NULL), SSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
        WOLFSSL_X509_V_ERR_UNABLE_TO_GET_CRL);

    /* The CRL from the ctx satisfies the CRL check. */
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, cert, NULL), SSL_SUCCESS);
    X509_STORE_CTX_set0_crls(storeCtx, crls);
    ExpectIntEQ(X509_verify_cert(storeCtx), SSL_SUCCESS);

    /* X509_STORE_CTX_init clears the CRLs again. */
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, cert, NULL), SSL_SUCCESS);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
        WOLFSSL_X509_V_ERR_UNABLE_TO_GET_CRL);

    /* A revocation in any CRL of the stack is found. */
    ExpectIntEQ(test_set0_crls_push_crl(crls, crlRevoked), TEST_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, revoked, NULL),
        SSL_SUCCESS);
    X509_STORE_CTX_set0_crls(storeCtx, crls);
    ExpectIntNE(X509_verify_cert(storeCtx), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_CTX_get_error(storeCtx),
        WOLFSSL_X509_V_ERR_CERT_REVOKED);

    /* The ctx does not own the CRL stack. Freeing it here must not lead to a
     * double free when the ctx is freed. */
    sk_X509_CRL_pop_free(crls, X509_CRL_free);
    X509_STORE_CTX_free(storeCtx);
    X509_STORE_free(store);
    X509_free(revoked);
    X509_free(cert);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
static void* test_add_crl_fail_malloc(size_t size)
{
    (void)size;
    return NULL;
}
#endif

/* Adding a CRL to a store that already holds one fails when copying the new
 * CRL's entries runs out of memory. */
int test_wolfSSL_X509_STORE_add_crl_oom(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
    X509_STORE* store = NULL;
    X509_CRL* crl = NULL;
    X509_CRL* crl2 = NULL;
    XFILE fp = XBADFILE;
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;

    ExpectNotNull(store = X509_STORE_new());
    ExpectTrue((fp = XFOPEN("./certs/crl/crl.pem", "rb")) != XBADFILE);
    ExpectNotNull(crl = PEM_read_X509_CRL(fp, NULL, NULL, NULL));
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectTrue((fp = XFOPEN("./certs/crl/crl.revoked", "rb")) != XBADFILE);
    ExpectNotNull(crl2 = PEM_read_X509_CRL(fp, NULL, NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectIntEQ(X509_STORE_add_crl(store, crl), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(test_add_crl_fail_malloc, prevF, prevR),
        0);
    ExpectIntNE(X509_STORE_add_crl(store, crl2), WOLFSSL_SUCCESS);
    (void)wolfSSL_SetAllocators(prevM, prevF, prevR);

    X509_CRL_free(crl2);
    X509_CRL_free(crl);
    X509_STORE_free(store);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    defined(HAVE_CRL) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && \
    !defined(NO_FILESYSTEM)
static STACK_OF(X509_CRL)* test_set0_crls_stack;
static int test_set0_crls_preverify; /* preverify_ok seen at depth 0 */
static int test_set0_crls_error;     /* error seen when preverify_ok == 0 */
static int test_set0_crls_reject_peer; /* verify cb rejects the peer cert */
static int test_set0_crls_chain_local; /* chain CAs on the connection's list */

/* Mimics OpenVPN's cert_verify_callback. */
static int test_set0_crls_cert_verify_cb(X509_STORE_CTX* ctx, void* arg)
{
    (void)arg;
    X509_STORE_CTX_set0_crls(ctx, test_set0_crls_stack);
    return X509_verify_cert(ctx);
}

/* Mimics OpenVPN's verify_callback. */
static int test_set0_crls_verify_cb(int preverify_ok, X509_STORE_CTX* ctx)
{
    if (X509_STORE_CTX_get_error_depth(ctx) == 0) {
        test_set0_crls_preverify = preverify_ok;
        test_set0_crls_chain_local = (ctx->extraCa != NULL);
        if (test_set0_crls_reject_peer)
            return 0;
    }
    if (!preverify_ok) {
        test_set0_crls_error = X509_STORE_CTX_get_error(ctx);
        return 0;
    }
    return 1;
}

static int test_set0_crls_ctx_ready(WOLFSSL_CTX* ctx)
{
    EXPECT_DECLS;
    X509_STORE* store = NULL;

    SSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, test_set0_crls_verify_cb);
    SSL_CTX_set_cert_verify_callback(ctx, test_set0_crls_cert_verify_cb, NULL);
    ExpectNotNull(store = SSL_CTX_get_cert_store(ctx));
    ExpectIntEQ(X509_STORE_set_flags(store,
        X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL), SSL_SUCCESS);
    return EXPECT_RESULT();
}

static int test_set0_crls_chain_cached; /* chain CAs left in the store */

static int test_set0_crls_ctx_cleanup(WOLFSSL_CTX* ctx)
{
    WOLFSSL_CERT_MANAGER* cm = wolfSSL_CTX_GetCertManager(ctx);

    /* A chain CA left in the store would let the peer cert verify on its own. */
    (void)wolfSSL_CertManagerDisableCRL(cm);
    test_set0_crls_chain_cached = (wolfSSL_CertManagerVerify(cm,
        "./certs/intermediate/server-int-cert.pem", WOLFSSL_FILETYPE_PEM) ==
        WOLFSSL_SUCCESS);
    return TEST_SUCCESS;
}
#endif

/* Mimics OpenVPN's CRL handling. OpenVPN keeps the CRLs in its own stack and
 * passes them to each verification with X509_STORE_CTX_set0_crls from the
 * cert verify callback. No CRLs are ever loaded into the store. */
int test_wolfSSL_X509_STORE_CTX_set0_crls_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    defined(HAVE_CRL) && !defined(WOLFSSL_CRL_ALLOW_MISSING_CDP) && \
    !defined(NO_FILESYSTEM)
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;

    /* The CRL stack covers the whole chain. The handshake succeeds and the
     * verify callback sees the good result of the cert verify callback. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_set0_crls_ctx_ready;
    ExpectNotNull(test_set0_crls_stack = sk_X509_CRL_new_null());
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/crl.pem"), TEST_SUCCESS);
    test_set0_crls_preverify = -1;
    test_set0_crls_error = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), TEST_SUCCESS);
    ExpectIntEQ(test_set0_crls_preverify, 1);
    sk_X509_CRL_pop_free(test_set0_crls_stack, X509_CRL_free);
    test_set0_crls_stack = NULL;

    /* The verify callback rejects the peer cert, like OpenVPN does for a
     * wrong --verify-x509-name. The handshake has to fail. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_set0_crls_ctx_ready;
    ExpectNotNull(test_set0_crls_stack = sk_X509_CRL_new_null());
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/crl.pem"), TEST_SUCCESS);
    test_set0_crls_preverify = -1;
    test_set0_crls_error = 0;
    test_set0_crls_reject_peer = 1;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), -1001);
    ExpectIntEQ(test_set0_crls_preverify, 1);
    test_set0_crls_reject_peer = 0;
    sk_X509_CRL_pop_free(test_set0_crls_stack, X509_CRL_free);
    test_set0_crls_stack = NULL;

    /* The server presents a revoked cert. The handshake has to fail. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_set0_crls_ctx_ready;
    server_cbs.certPemFile = "./certs/server-revoked-cert.pem";
    server_cbs.keyPemFile = "./certs/server-revoked-key.pem";
    ExpectNotNull(test_set0_crls_stack = sk_X509_CRL_new_null());
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/crl.pem"), TEST_SUCCESS);
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/crl.revoked"), TEST_SUCCESS);
    test_set0_crls_preverify = -1;
    test_set0_crls_error = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), -1001);
    ExpectIntEQ(test_set0_crls_error, WOLFSSL_X509_V_ERR_CERT_REVOKED);
    sk_X509_CRL_pop_free(test_set0_crls_stack, X509_CRL_free);
    test_set0_crls_stack = NULL;

    /* The server presents intermediates. Their CRLs are only in the stack. The
     * handshake succeeds, and the chain CAs are kept for this connection only:
     * the callback cleared the error wolfSSL reported for them. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_set0_crls_ctx_ready;
    client_cbs.on_ctx_cleanup = test_set0_crls_ctx_cleanup;
    server_cbs.certPemFile = "./certs/intermediate/server-chain.pem";
    ExpectNotNull(test_set0_crls_stack = sk_X509_CRL_new_null());
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/crl.pem"), TEST_SUCCESS);
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/ca-int.pem"), TEST_SUCCESS);
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/ca-int2.pem"), TEST_SUCCESS);
    test_set0_crls_preverify = -1;
    test_set0_crls_error = 0;
    test_set0_crls_chain_cached = 0;
    test_set0_crls_chain_local = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), TEST_SUCCESS);
    ExpectIntEQ(test_set0_crls_preverify, 1);
    ExpectIntEQ(test_set0_crls_chain_local, 1);
    ExpectIntEQ(test_set0_crls_chain_cached, 0);
    sk_X509_CRL_pop_free(test_set0_crls_stack, X509_CRL_free);
    test_set0_crls_stack = NULL;

    /* The CRL issued by the first intermediate is missing. The handshake has
     * to fail and the second intermediate must not be added to the store. */
    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_set0_crls_ctx_ready;
    client_cbs.on_ctx_cleanup = test_set0_crls_ctx_cleanup;
    server_cbs.certPemFile = "./certs/intermediate/server-chain.pem";
    ExpectNotNull(test_set0_crls_stack = sk_X509_CRL_new_null());
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/crl.pem"), TEST_SUCCESS);
    ExpectIntEQ(test_set0_crls_push_crl(test_set0_crls_stack,
        "./certs/crl/ca-int2.pem"), TEST_SUCCESS);
    test_set0_crls_preverify = -1;
    test_set0_crls_error = 0;
    test_set0_crls_chain_cached = 1;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), -1001);
    ExpectIntEQ(test_set0_crls_error, WOLFSSL_X509_V_ERR_UNABLE_TO_GET_CRL);
    ExpectIntEQ(test_set0_crls_chain_cached, 0);
    sk_X509_CRL_pop_free(test_set0_crls_stack, X509_CRL_free);
    test_set0_crls_stack = NULL;
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL)
#define TEST_CVCB_DEPTHS 4
static X509* test_cvcb_peer;          /* peer cert the verify cb expects */
static X509* test_cvcb_chain[TEST_CVCB_DEPTHS]; /* expected CA certs */
/* Files of the CA certs expected above the peer cert of server-chain.pem */
static const char* test_cvcb_int_chain[TEST_CVCB_DEPTHS] = {
    NULL, "./certs/intermediate/ca-int2-cert.pem",
    "./certs/intermediate/ca-int-cert.pem", "./certs/ca-cert.pem"
};
static const char* const* test_cvcb_chain_files = test_cvcb_int_chain;
static int test_cvcb_pin;             /* reject unexpected CA certs */
static ctx_cb test_cvcb_ready;        /* client ctx setup */
static const char* test_cvcb_extra_ca;   /* another CA the client trusts */
static const char* test_cvcb_extra_cert; /* cert the server adds to its chain */
static const char* test_cvcb_host;    /* host name to verify */
static const char* test_cvcb_ip;      /* IP address to verify */
static int test_cvcb_verify_ret;      /* verify cb result for the peer cert:
                                       * -1 check it, -2 preverify_ok */
static int test_cvcb_cert_verify_ret; /* cert verify cb result, -1: verify */
static int test_cvcb_in_cert_verify;
static int test_cvcb_cert_verify_calls;
static int test_cvcb_leaf_calls;      /* verify cb calls for the peer cert */
static int test_cvcb_leaf_outside;    /* those outside the cert verify cb */
static int test_cvcb_depths;          /* depths seen by the verify cb */
static int test_cvcb_depth_calls[TEST_CVCB_DEPTHS]; /* calls per depth */
static int test_cvcb_first_depth;     /* depth of the first call */
static int test_cvcb_bad_depth;       /* certs seen at the wrong depth */
static long test_cvcb_verify_result;  /* SSL_get_verify_result() */

/* Like OpenVPN's cert_verify_callback, which returns X509_verify_cert(). */
static int test_cvcb_cert_verify_cb(X509_STORE_CTX* ctx, void* arg)
{
    int ret = test_cvcb_cert_verify_ret;

    (void)arg;
    test_cvcb_cert_verify_calls++;
    if (ret < 0) {
        test_cvcb_in_cert_verify = 1;
        ret = X509_verify_cert(ctx);
        test_cvcb_in_cert_verify = 0;
    }
    return ret;
}

/* Like OpenVPN's verify_callback with --peer-fingerprint and no CA. Chain
 * errors are ignored and the peer cert has to be the expected one. */
static int test_cvcb_verify_cb(int preverify_ok, X509_STORE_CTX* ctx)
{
    int depth = X509_STORE_CTX_get_error_depth(ctx);
    X509* cert = X509_STORE_CTX_get_current_cert(ctx);

    if (depth < 0 || depth >= TEST_CVCB_DEPTHS) {
        test_cvcb_bad_depth++;
        return 0;
    }
    if (test_cvcb_depths == 0)
        test_cvcb_first_depth = depth;
    test_cvcb_depths |= 1 << depth;
    test_cvcb_depth_calls[depth]++;
    if (depth > 0) {
        /* Each CA cert is reported at its depth in the peer's chain. Like
         * OpenVPN's --verify-hash, a pin rejects an unexpected one. */
        if (test_cvcb_chain[depth] == NULL ||
                X509_cmp(cert, test_cvcb_chain[depth]) != 0) {
            test_cvcb_bad_depth++;
            if (test_cvcb_pin)
                return 0;
        }
        return (test_cvcb_verify_ret == -2) ? preverify_ok : 1;
    }
    test_cvcb_leaf_calls++;
    if (!test_cvcb_in_cert_verify)
        test_cvcb_leaf_outside++;
    if (test_cvcb_verify_ret == -2)
        return preverify_ok;
    if (test_cvcb_verify_ret >= 0)
        return test_cvcb_verify_ret;
    return X509_cmp(cert, test_cvcb_peer) == 0;
}

static int test_cvcb_ctx_ready(WOLFSSL_CTX* ctx)
{
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, test_cvcb_verify_cb);
    SSL_CTX_set_cert_verify_callback(ctx, test_cvcb_cert_verify_cb, NULL);
    return TEST_SUCCESS;
}

#ifdef HAVE_ECC
static int test_cvcb_ctx_ready_none(WOLFSSL_CTX* ctx)
{
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, test_cvcb_verify_cb);
    SSL_CTX_set_cert_verify_callback(ctx, test_cvcb_cert_verify_cb, NULL);
    return TEST_SUCCESS;
}

/* The verify callback is set on the store, not on the SSL. */
static int test_cvcb_ctx_ready_store(WOLFSSL_CTX* ctx)
{
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    X509_STORE_set_verify_cb(SSL_CTX_get_cert_store(ctx),
        test_cvcb_verify_cb);
    SSL_CTX_set_cert_verify_callback(ctx, test_cvcb_cert_verify_cb, NULL);
    return TEST_SUCCESS;
}

#ifndef NO_WOLFSSL_CM_VERIFY
static int test_cvcb_cm_verify_cb(int preverify_ok, X509_STORE_CTX* ctx)
{
    (void)preverify_ok;
    (void)ctx;
    return 1;
}

/* A CertManager verify callback overrides all errors. */
static int test_cvcb_ctx_ready_cm(WOLFSSL_CTX* ctx)
{
    (void)test_cvcb_ctx_ready(ctx);
    wolfSSL_CertManagerSetVerify(wolfSSL_CTX_GetCertManager(ctx),
        test_cvcb_cm_verify_cb);
    return TEST_SUCCESS;
}
#endif
#endif

static int test_cvcb_ssl_ready(WOLFSSL* ssl)
{
    if (test_cvcb_host != NULL && X509_VERIFY_PARAM_set1_host(
            SSL_get0_param(ssl), test_cvcb_host, 0) != 1) {
        return TEST_FAIL;
    }
    if (test_cvcb_ip != NULL && X509_VERIFY_PARAM_set1_ip_asc(
            SSL_get0_param(ssl), test_cvcb_ip) != 1) {
        return TEST_FAIL;
    }
    return TEST_SUCCESS;
}

static int test_cvcb_client_cleanup(WOLFSSL* ssl)
{
    test_cvcb_verify_result = SSL_get_verify_result(ssl);
    return TEST_SUCCESS;
}

static int test_cvcb_client_ready(WOLFSSL_CTX* ctx)
{
    if (test_cvcb_ready(ctx) != TEST_SUCCESS)
        return TEST_FAIL;
    if (test_cvcb_extra_ca != NULL && wolfSSL_CTX_load_verify_locations(ctx,
            test_cvcb_extra_ca, NULL) != WOLFSSL_SUCCESS) {
        return TEST_FAIL;
    }
    return TEST_SUCCESS;
}

static int test_cvcb_server_ready(WOLFSSL_CTX* ctx)
{
    int ret = TEST_FAIL;
    X509* x509 = wolfSSL_X509_load_certificate_file(test_cvcb_extra_cert,
        WOLFSSL_FILETYPE_PEM);

    if (x509 != NULL && wolfSSL_CTX_add1_chain_cert(ctx, x509) ==
            WOLFSSL_SUCCESS) {
        ret = TEST_SUCCESS;
    }
    X509_free(x509);
    return ret;
}

/* Handshake with the callbacks above set on the client. caFile is NULL for
 * the default CA and "" for none. */
static int test_cvcb_run(ctx_cb ready, const char* caFile,
    const char* certFile, const char* keyFile, const char* peerFile,
    int verifyRet, int certVerifyRet)
{
    int ret;
    int i;
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    test_cvcb_ready = ready;
    client_cbs.ctx_ready = test_cvcb_client_ready;
    client_cbs.ssl_ready = test_cvcb_ssl_ready;
    client_cbs.on_cleanup = test_cvcb_client_cleanup;
    client_cbs.caPemFile = caFile;
    server_cbs.certPemFile = certFile;
    server_cbs.keyPemFile = keyFile;
    if (test_cvcb_extra_cert != NULL)
        server_cbs.ctx_ready = test_cvcb_server_ready;

    test_cvcb_peer = wolfSSL_X509_load_certificate_file(peerFile,
        WOLFSSL_FILETYPE_PEM);
    for (i = 1; i < TEST_CVCB_DEPTHS; i++) {
        test_cvcb_chain[i] = (test_cvcb_chain_files[i] == NULL) ? NULL :
            wolfSSL_X509_load_certificate_file(test_cvcb_chain_files[i],
                WOLFSSL_FILETYPE_PEM);
        test_cvcb_depth_calls[i] = 0;
    }
    test_cvcb_depth_calls[0] = 0;
    test_cvcb_first_depth = -1;
    test_cvcb_verify_ret = verifyRet;
    test_cvcb_cert_verify_ret = certVerifyRet;
    test_cvcb_in_cert_verify = 0;
    test_cvcb_cert_verify_calls = 0;
    test_cvcb_leaf_calls = 0;
    test_cvcb_leaf_outside = 0;
    test_cvcb_depths = 0;
    test_cvcb_bad_depth = 0;
    test_cvcb_verify_result = -1;
    ret = test_wolfSSL_client_server_nofail_memio(&client_cbs, &server_cbs,
        NULL);
    for (i = 1; i < TEST_CVCB_DEPTHS; i++) {
        X509_free(test_cvcb_chain[i]);
        test_cvcb_chain[i] = NULL;
    }
    X509_free(test_cvcb_peer);
    test_cvcb_peer = NULL;
    return ret;
}
#endif

/* OpenVPN with --peer-fingerprint and no CA. Its verify callback accepts the
 * expected peer cert despite the chain errors. It is only called from
 * X509_verify_cert() in the cert verify callback. */
int test_wolfSSL_CTX_set_cert_verify_callback_fingerprint(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL)
#ifdef HAVE_ECC
    /* Self-signed peer cert */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, "",
        "./certs/server-ecc-self.pem", "./certs/ecc-key.pem",
        "./certs/server-ecc-self.pem", -1, -1), TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
    ExpectIntGT(test_cvcb_leaf_calls, 0);
    ExpectIntEQ(test_cvcb_leaf_outside, 0);

    /* Another peer cert is expected */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, "",
        "./certs/server-ecc-self.pem", "./certs/ecc-key.pem", svrCertFile,
        -1, -1), -1001);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
    ExpectIntEQ(test_cvcb_leaf_outside, 0);
#endif
#ifndef NO_RSA
    /* Peer cert with intermediates. The cert verify callback is called for
     * each cert. */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, "",
        "./certs/intermediate/server-chain.pem", svrKeyFile,
        "./certs/intermediate/server-int-cert.pem", -1, -1), TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 3);
    ExpectIntGT(test_cvcb_leaf_calls, 0);
    ExpectIntEQ(test_cvcb_leaf_outside, 0);
    ExpectIntEQ(test_cvcb_depths, 0x7);
    ExpectIntEQ(test_cvcb_bad_depth, 0);

    /* An intermediate is not the peer cert */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, "",
        "./certs/intermediate/server-chain.pem", svrKeyFile,
        "./certs/intermediate/ca-int2-cert.pem", -1, -1), -1001);
    ExpectIntEQ(test_cvcb_leaf_outside, 0);
    ExpectIntEQ(test_cvcb_bad_depth, 0);
#endif
#endif
    return EXPECT_RESULT();
}

/* The cert verify callback replaces the chain verification. Its result is
 * final, and ignored with SSL_VERIFY_NONE. */
int test_wolfSSL_CTX_set_cert_verify_callback_result(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    defined(HAVE_ECC)
    /* Rejects a peer cert that verifies. The verify callback is not used. */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, "./certs/ca-ecc-cert.pem",
        "./certs/server-ecc.pem", "./certs/ecc-key.pem",
        "./certs/server-ecc.pem", 1, 0), -1001);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
    ExpectIntEQ(test_cvcb_leaf_calls, 0);

#ifndef NO_WOLFSSL_CM_VERIFY
    /* Rejects, also when a CertManager verify callback overrides the host
     * name error. */
    test_cvcb_host = "wrong.example.com";
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready_cm,
        "./certs/ca-ecc-cert.pem", "./certs/server-ecc.pem",
        "./certs/ecc-key.pem", "./certs/server-ecc.pem", 1, 0), -1001);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
    test_cvcb_host = NULL;
#endif

    /* X509_verify_cert() uses the verify callback of the store when the SSL
     * has none. Its rejection is final. */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready_store,
        "./certs/ca-ecc-cert.pem", "./certs/server-ecc.pem",
        "./certs/ecc-key.pem", "./certs/server-ecc.pem", 0, -1), -1001);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
    ExpectIntEQ(test_cvcb_leaf_calls, 1);
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready_store,
        "./certs/ca-ecc-cert.pem", "./certs/server-ecc.pem",
        "./certs/ecc-key.pem", "./certs/server-ecc.pem", 1, -1),
        TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_leaf_calls, 1);

    /* Accepts without X509_verify_cert(). The verify callback is not used. */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, "",
        "./certs/server-ecc-self.pem", "./certs/ecc-key.pem",
        "./certs/server-ecc-self.pem", 0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
    ExpectIntEQ(test_cvcb_leaf_calls, 0);

    /* Rejects with SSL_VERIFY_NONE */
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready_none, "",
        "./certs/server-ecc-self.pem", "./certs/ecc-key.pem",
        "./certs/server-ecc-self.pem", 0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 1);
#endif
    return EXPECT_RESULT();
}

/* The host name and IP address set on the SSL are checked against the peer
 * cert only, also when X509_verify_cert() runs for an intermediate. */
int test_wolfSSL_CTX_set_cert_verify_callback_host(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    !defined(NO_RSA)
    test_cvcb_host = "wolfSSL Server Chain";
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, NULL,
        "./certs/intermediate/server-chain.pem", svrKeyFile,
        "./certs/intermediate/server-int-cert.pem", -2, -1), TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 3);
#ifdef WOLFSSL_SIGNER_DER_CERT
    /* The trust anchor too */
    ExpectIntEQ(test_cvcb_depths, 0xf);
#else
    ExpectIntEQ(test_cvcb_depths, 0x7);
#endif
    ExpectIntEQ(test_cvcb_bad_depth, 0);

    test_cvcb_host = "wolfSSL Intermediate2 CA";
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, NULL,
        "./certs/intermediate/server-chain.pem", svrKeyFile,
        "./certs/intermediate/server-int-cert.pem", -2, -1), -1001);
    test_cvcb_host = NULL;

    /* Same for the IP address. */
    test_cvcb_ip = "127.0.0.1";
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, NULL, NULL, NULL,
        svrCertFile, -2, -1), TEST_SUCCESS);
    test_cvcb_ip = "1.2.3.4";
    ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready, NULL, NULL, NULL,
        svrCertFile, -2, -1), -1001);
    test_cvcb_ip = NULL;
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL)
static int test_cvcb_no_peer_cert(method_provider cm, method_provider sm)
{
    EXPECT_DECLS;
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.method = cm;
    client_cbs.certPemFile = "";
    client_cbs.keyPemFile = "";
    server_cbs.method = sm;
    server_cbs.ctx_ready = test_cvcb_ctx_ready;
    test_cvcb_verify_ret = 1;
    test_cvcb_cert_verify_ret = -1;
    test_cvcb_cert_verify_calls = 0;
    test_cvcb_leaf_calls = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), TEST_SUCCESS);
    ExpectIntEQ(test_cvcb_cert_verify_calls, 0);
    ExpectIntEQ(test_cvcb_leaf_calls, 0);
    return EXPECT_RESULT();
}
#endif

/* The client sends no cert and the server does not require one. Like in
 * OpenSSL, no callback is called and the handshake succeeds. */
int test_wolfSSL_CTX_set_cert_verify_callback_no_peer_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL)
    ExpectIntEQ(test_cvcb_no_peer_cert(NULL, NULL), TEST_SUCCESS);
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_cvcb_no_peer_cert(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    defined(WOLFSSL_SIGNER_DER_CERT)
/* The verify callback without a cert verify callback */
static int test_cvcb_ctx_ready_verify(WOLFSSL_CTX* ctx)
{
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, test_cvcb_verify_cb);
    return TEST_SUCCESS;
}

#if defined(HAVE_ECC) && !defined(NO_RSA) && defined(WC_ASN_UNKNOWN_EXT_CB)
static ctx_cb test_cvcb_ext_ready;
static int test_cvcb_ext32; /* use the 32-bit OID callback */

static int test_cvcb_unknown_ext_cb(const word16* oid, word32 oidSz, int crit,
    const unsigned char* der, word32 derSz)
{
    (void)oid;
    (void)oidSz;
    (void)crit;
    (void)der;
    (void)derSz;
    return 0;
}

static int test_cvcb_unknown_ext_cb32(const word32* oid, word32 oidSz,
    int crit, const unsigned char* der, word32 derSz)
{
    (void)oid;
    (void)oidSz;
    (void)crit;
    (void)der;
    (void)derSz;
    return 0;
}

/* The CertManager accepts unknown extensions, and trusts a CA with one. */
static int test_cvcb_ctx_ready_ext(WOLFSSL_CTX* ctx)
{
    WOLFSSL_CERT_MANAGER* cm = wolfSSL_CTX_GetCertManager(ctx);
    byte* ca = NULL;
    size_t caSz = 0;
    int ret = TEST_FAIL;

    if (test_cvcb_ext32) {
        wolfSSL_CertManagerSetUnknownExtCallback32(cm,
            test_cvcb_unknown_ext_cb32);
    }
    else {
        wolfSSL_CertManagerSetUnknownExtCallback(cm, test_cvcb_unknown_ext_cb);
    }
    if (load_file("./certs/test/ca-cert-unknown-crit-ext.pem", &ca, &caSz)
            == 0) {
        /* Loading it as a trusted peer cert too may fail, as that does not use
         * the callback. The handshake fails if the CA was not loaded. */
        (void)wolfSSL_CertManagerLoadCABuffer(cm, ca, (long)caSz,
            WOLFSSL_FILETYPE_PEM);
        ret = test_cvcb_ext_ready(ctx);
    }
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif
#endif

/* The verify callback sees the CA that signed each cert at the depth after it,
 * like in OpenSSL, also when the peer did not send it: the trust anchor, or the
 * real issuer when the peer sends another cert in its place. OpenVPN's
 * --verify-hash checks the CA that signed the peer cert there. Without a cert
 * verify callback, and with one that calls X509_verify_cert(). */
int test_wolfSSL_verify_cb_trust_anchor(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    defined(WOLFSSL_SIGNER_DER_CERT)
#ifdef HAVE_ECC
    static const char* eccCa[TEST_CVCB_DEPTHS] = {
        NULL, "./certs/ca-ecc-cert.pem", NULL, NULL
    };
#endif
    static const char* rsaCa[TEST_CVCB_DEPTHS] = {
        NULL, "./certs/ca-cert.pem", NULL, NULL
    };
    ctx_cb ready[2];
    int i;

    ready[0] = test_cvcb_ctx_ready_verify;
    ready[1] = test_cvcb_ctx_ready;
    for (i = 0; i < 2; i++) {
    #ifdef HAVE_ECC
        /* The peer sends no chain. The anchor is reported first. */
        test_cvcb_chain_files = eccCa;
        ExpectIntEQ(test_cvcb_run(ready[i], "./certs/ca-ecc-cert.pem",
            "./certs/server-ecc.pem", "./certs/ecc-key.pem",
            "./certs/server-ecc.pem", 1, -1), TEST_SUCCESS);
        ExpectIntEQ(test_cvcb_depths, 0x3);
        ExpectIntEQ(test_cvcb_depth_calls[1], 1);
        ExpectIntEQ(test_cvcb_bad_depth, 0);
        ExpectIntEQ(test_cvcb_first_depth, 1);

        /* Pinned to another CA, like --verify-hash */
        test_cvcb_chain_files = rsaCa;
        test_cvcb_pin = 1;
        ExpectIntEQ(test_cvcb_run(ready[i], "./certs/ca-ecc-cert.pem",
            "./certs/server-ecc.pem", "./certs/ecc-key.pem",
            "./certs/server-ecc.pem", 1, -1), -1001);
        test_cvcb_pin = 0;
        test_cvcb_chain_files = test_cvcb_int_chain;
    #endif
    #if defined(HAVE_ECC) && !defined(NO_RSA)
        /* The peer sends another trusted CA as if it signed its cert. The real
         * issuer is reported at that depth too, so a pin on the other CA
         * rejects it. */
        test_cvcb_extra_ca = caCertFile;
        test_cvcb_extra_cert = caCertFile;
        test_cvcb_chain_files = rsaCa;
        ExpectIntEQ(test_cvcb_run(ready[i], "./certs/ca-ecc-cert.pem",
            "./certs/server-ecc.pem", "./certs/ecc-key.pem",
            "./certs/server-ecc.pem", 1, -1), TEST_SUCCESS);
        ExpectIntEQ(test_cvcb_depth_calls[1], 2);
        test_cvcb_pin = 1;
        ExpectIntEQ(test_cvcb_run(ready[i], "./certs/ca-ecc-cert.pem",
            "./certs/server-ecc.pem", "./certs/ecc-key.pem",
            "./certs/server-ecc.pem", 1, -1), -1001);
        test_cvcb_pin = 0;
        test_cvcb_chain_files = test_cvcb_int_chain;
        test_cvcb_extra_cert = NULL;
        test_cvcb_extra_ca = NULL;
    #endif
    #ifndef NO_RSA
        /* Above the chain the peer sends */
        ExpectIntEQ(test_cvcb_run(ready[i], NULL,
            "./certs/intermediate/server-chain.pem", svrKeyFile,
            "./certs/intermediate/server-int-cert.pem", 1, -1),
            TEST_SUCCESS);
        ExpectIntEQ(test_cvcb_depths, 0xf);
        ExpectIntEQ(test_cvcb_depth_calls[3], 1);
        ExpectIntEQ(test_cvcb_bad_depth, 0);
        ExpectIntEQ(test_cvcb_first_depth, 3);

        /* Reported once when the peer sends it too */
        test_cvcb_chain_files = rsaCa;
        ExpectIntEQ(test_cvcb_run(ready[i], NULL, NULL, NULL, svrCertFile, 1,
            -1), TEST_SUCCESS);
        ExpectIntEQ(test_cvcb_depths, 0x3);
        ExpectIntEQ(test_cvcb_depth_calls[1], 1);
        ExpectIntEQ(test_cvcb_bad_depth, 0);

        /* The peer cert has the name of its CA, not its key. The CA is
         * reported, so a pin on another CA rejects it. */
        ExpectIntEQ(test_cvcb_run(ready[i], NULL,
            "./certs/test/server-self-issued-cert.pem", svrKeyFile,
            "./certs/test/server-self-issued-cert.pem", 1, -1),
            TEST_SUCCESS);
        ExpectIntEQ(test_cvcb_depths, 0x3);
        ExpectIntEQ(test_cvcb_depth_calls[1], 1);
        ExpectIntEQ(test_cvcb_bad_depth, 0);
        ExpectIntEQ(test_cvcb_verify_result, X509_V_OK);
        test_cvcb_chain_files = test_cvcb_int_chain;
        test_cvcb_pin = 1;
        ExpectIntEQ(test_cvcb_run(ready[i], NULL,
            "./certs/test/server-self-issued-cert.pem", svrKeyFile,
            "./certs/test/server-self-issued-cert.pem", 1, -1), -1001);
        ExpectIntEQ(test_cvcb_verify_result, X509_V_ERR_CERT_REJECTED);
        test_cvcb_pin = 0;
    #endif
    #if defined(HAVE_ECC) && !defined(NO_RSA) && \
        defined(WC_ASN_UNKNOWN_EXT_CB)
        /* The CA has an unknown critical extension that the CertManager
         * accepts. It is reported, so a pin on another CA rejects it. */
        test_cvcb_ext_ready = ready[i];
        for (test_cvcb_ext32 = 0; test_cvcb_ext32 <= 1; test_cvcb_ext32++) {
            ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready_ext, "",
                "./certs/server-ecc-rsa.pem", "./certs/ecc-key.pem",
                "./certs/server-ecc-rsa.pem", 1, -1), TEST_SUCCESS);
            ExpectIntEQ(test_cvcb_depths, 0x3);
            ExpectIntEQ(test_cvcb_depth_calls[1], 1);
            test_cvcb_pin = 1;
            ExpectIntEQ(test_cvcb_run(test_cvcb_ctx_ready_ext, "",
                "./certs/server-ecc-rsa.pem", "./certs/ecc-key.pem",
                "./certs/server-ecc-rsa.pem", 1, -1), -1001);
            ExpectIntEQ(test_cvcb_verify_result, X509_V_ERR_CERT_REJECTED);
            test_cvcb_pin = 0;
        }
        test_cvcb_ext32 = 0;
    #endif
    }
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
static int test_verify_cert_cb_calls[3];

static int test_verify_cert_cb(int ok, X509_STORE_CTX* ctx)
{
    int depth = X509_STORE_CTX_get_error_depth(ctx);

    if (depth >= 0 && depth < 3)
        test_verify_cert_cb_calls[depth]++;
    return ok;
}
#endif

/* X509_verify_cert() reports a cert that verified once to the verify
 * callback, like OpenSSL. */
int test_wolfSSL_X509_verify_cert_cb_calls(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* ca = NULL;
    X509* int1 = NULL;
    X509* int2 = NULL;
    X509* leaf = NULL;
    STACK_OF(X509)* untrusted = NULL;

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(int1 = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/ca-int-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(int2 = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/ca-int2-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/server-int-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, int2), 0);
    ExpectIntGT(sk_X509_push(untrusted, int1), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted),
        WOLFSSL_SUCCESS);
    X509_STORE_CTX_set_verify_cb(ctx, test_verify_cert_cb);
    XMEMSET(test_verify_cert_cb_calls, 0, sizeof(test_verify_cert_cb_calls));
    ExpectIntEQ(X509_verify_cert(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_verify_cert_cb_calls[0], 1);
    ExpectIntEQ(test_verify_cert_cb_calls[1], 1);
    ExpectIntEQ(test_verify_cert_cb_calls[2], 1);

    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    X509_free(leaf);
    X509_free(int2);
    X509_free(int1);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
static X509* test_set_cur_cert_x509; /* cert the verify cb sets */
static int test_set_cur_cert_calls;
static int test_set_cur_cert_bad;    /* the getter did not return it */

/* Reports another cert, as an application may do. */
static int test_set_cur_cert_cb(int ok, X509_STORE_CTX* ctx)
{
    test_set_cur_cert_calls++;
    X509_STORE_CTX_set_current_cert(ctx, test_set_cur_cert_x509);
    if (X509_STORE_CTX_get_current_cert(ctx) != test_set_cur_cert_x509)
        test_set_cur_cert_bad = 1;
    return ok;
}
#endif

/* X509_STORE_CTX_set_current_cert() sets what
 * X509_STORE_CTX_get_current_cert() returns. A verify callback that calls it
 * does not change what X509_verify_cert() verifies. */
int test_wolfSSL_X509_STORE_CTX_set_current_cert(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    X509_STORE* store = NULL;
    X509_STORE_CTX* ctx = NULL;
    X509* ca = NULL;
    X509* int1 = NULL;
    X509* int2 = NULL;
    X509* leaf = NULL;
    X509* other = NULL;
    STACK_OF(X509)* untrusted = NULL;
    STACK_OF(X509)* chain = NULL;
    int i;

    ExpectNotNull(ca = X509_load_certificate_file(caCertFile,
        SSL_FILETYPE_PEM));
    ExpectNotNull(int1 = X509_load_certificate_file(
        "./certs/intermediate/ca-int-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(int2 = X509_load_certificate_file(
        "./certs/intermediate/ca-int2-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(leaf = X509_load_certificate_file(
        "./certs/intermediate/server-int-cert.pem", SSL_FILETYPE_PEM));
    ExpectNotNull(other = X509_load_certificate_file(cliCertFile,
        SSL_FILETYPE_PEM));

    X509_STORE_CTX_set_current_cert(NULL, leaf);
    X509_STORE_CTX_set_current_cert(NULL, NULL);
    ExpectNull(X509_STORE_CTX_get_current_cert(NULL));

    ExpectNotNull(store = X509_STORE_new());
    ExpectIntEQ(X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
    ExpectNotNull(untrusted = sk_X509_new_null());
    ExpectIntGT(sk_X509_push(untrusted, int2), 0);
    ExpectIntGT(sk_X509_push(untrusted, int1), 0);
    ExpectNotNull(ctx = X509_STORE_CTX_new());
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted),
        WOLFSSL_SUCCESS);

    ExpectPtrEq(X509_STORE_CTX_get_current_cert(ctx), leaf);
    X509_STORE_CTX_set_current_cert(ctx, other);
    ExpectPtrEq(X509_STORE_CTX_get_current_cert(ctx), other);
    X509_STORE_CTX_set_current_cert(ctx, NULL);
    ExpectNull(X509_STORE_CTX_get_current_cert(ctx));
    X509_STORE_CTX_set_current_cert(ctx, leaf);
    ExpectPtrEq(X509_STORE_CTX_get_current_cert(ctx), leaf);

    /* The callback sets another cert, then none. The same chain is built. */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, untrusted),
            WOLFSSL_SUCCESS);
        X509_STORE_CTX_set_verify_cb(ctx, test_set_cur_cert_cb);
        test_set_cur_cert_x509 = (i == 0) ? other : NULL;
        test_set_cur_cert_calls = 0;
        test_set_cur_cert_bad = 0;
        ExpectIntEQ(X509_verify_cert(ctx), WOLFSSL_SUCCESS);
        ExpectIntEQ(X509_STORE_CTX_get_error(ctx), X509_V_OK);
        ExpectIntEQ(test_set_cur_cert_calls, 3);
        ExpectIntEQ(test_set_cur_cert_bad, 0);
        ExpectNotNull(chain = X509_STORE_CTX_get_chain(ctx));
        ExpectIntEQ(sk_X509_num(chain), 4);
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, 0), leaf), 0);
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, 1), int2), 0);
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, 2), int1), 0);
        ExpectIntEQ(X509_cmp(sk_X509_value(chain, 3), ca), 0);
        ExpectPtrEq(X509_STORE_CTX_get_current_cert(ctx), leaf);
    }

    /* The leaf has no issuer. Setting a trusted cert from the callback must
     * not end a partial chain there. */
    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN), 1);
    ExpectIntEQ(X509_STORE_CTX_init(ctx, store, leaf, NULL), WOLFSSL_SUCCESS);
    X509_STORE_CTX_set_verify_cb(ctx, test_set_cur_cert_cb);
    test_set_cur_cert_x509 = ca;
    test_set_cur_cert_calls = 0;
    ExpectIntNE(X509_verify_cert(ctx), WOLFSSL_SUCCESS);
    ExpectIntGT(test_set_cur_cert_calls, 0);
    ExpectIntEQ(X509_STORE_CTX_get_error(ctx),
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    ExpectPtrEq(X509_STORE_CTX_get_current_cert(ctx), leaf);

    test_set_cur_cert_x509 = NULL;
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    X509_free(other);
    X509_free(leaf);
    X509_free(int2);
    X509_free(int1);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA)
/* Sets the current cert on the first call only. That call is for an
 * intermediate the handshake made a cert for. */
static int test_set_cur_cert_hs_cb(int ok, X509_STORE_CTX* ctx)
{
    if (test_set_cur_cert_calls++ == 0)
        X509_STORE_CTX_set_current_cert(ctx, test_set_cur_cert_x509);
    return ok;
}

static int test_set_cur_cert_ctx_ready(WOLFSSL_CTX* ctx)
{
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, test_set_cur_cert_hs_cb);
    return TEST_SUCCESS;
}
#endif

/* The handshake frees the cert it made for the verify callback, not one the
 * callback set. */
int test_wolfSSL_X509_STORE_CTX_set_current_cert_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA)
    test_ssl_cbf client_cbs;
    test_ssl_cbf server_cbs;
    X509* cert = NULL;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.ctx_ready = test_set_cur_cert_ctx_ready;
    server_cbs.certPemFile = "./certs/intermediate/server-chain.pem";

    ExpectNotNull(cert = X509_load_certificate_file(cliCertFile,
        SSL_FILETYPE_PEM));
    /* A second reference keeps the cert valid if it is freed by mistake. */
    ExpectIntEQ(X509_up_ref(cert), 1);
    test_set_cur_cert_x509 = cert;
    test_set_cur_cert_calls = 0;
    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbs,
        &server_cbs, NULL), TEST_SUCCESS);
    ExpectIntGE(test_set_cur_cert_calls, 3);
    if (cert != NULL)
        ExpectIntEQ(wolfSSL_RefCur(cert->ref), 2);

    test_set_cur_cert_x509 = NULL;
    X509_free(cert);
    X509_free(cert);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
static int test_set_cur_cert_ssl_calls;

/* Called first. Sets another cert and accepts the cert. */
static int test_set_cur_cert_cm_cb(int ok, X509_STORE_CTX* ctx)
{
    (void)ok;
    test_set_cur_cert_calls++;
    X509_STORE_CTX_set_current_cert(ctx, test_set_cur_cert_x509);
    return 1;
}

/* Called next. Must see the cert being verified. */
static int test_set_cur_cert_ssl_cb(int ok, X509_STORE_CTX* ctx)
{
    (void)ok;
    test_set_cur_cert_ssl_calls++;
    if (X509_STORE_CTX_get_current_cert(ctx) == test_set_cur_cert_x509)
        test_set_cur_cert_bad = 1;
    return 1;
}
#endif

/* A cert set by one verify callback of the handshake is not seen by the next
 * one. */
int test_wolfSSL_X509_STORE_CTX_set_current_cert_cbs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    X509* cert = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(cert = X509_load_certificate_file(cliCertFile,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    /* Without the CA, the SSL callback is called for every cert. */
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(ctx_c), WOLFSSL_SUCCESS);
    wolfSSL_CertManagerSetVerify(wolfSSL_CTX_GetCertManager(ctx_c),
        test_set_cur_cert_cm_cb);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, test_set_cur_cert_ssl_cb);

    test_set_cur_cert_x509 = cert;
    test_set_cur_cert_calls = 0;
    test_set_cur_cert_ssl_calls = 0;
    test_set_cur_cert_bad = 0;
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntGT(test_set_cur_cert_calls, 0);
    ExpectIntGT(test_set_cur_cert_ssl_calls, 0);
    ExpectIntEQ(test_set_cur_cert_bad, 0);

    test_set_cur_cert_x509 = NULL;
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    X509_free(cert);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_CA_num(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    defined(HAVE_ECC) && !defined(NO_RSA)
    WOLFSSL_X509_STORE *store = NULL;
    WOLFSSL_X509 *x509_1 = NULL;
    WOLFSSL_X509 *x509_2 = NULL;
    int ca_num = 0;

    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectNotNull(x509_1 = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, x509_1), 1);
    ExpectIntEQ(ca_num = wolfSSL_X509_CA_num(store), 1);

    ExpectNotNull(x509_2 = wolfSSL_X509_load_certificate_file(eccCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, x509_2), 1);
    ExpectIntEQ(ca_num = wolfSSL_X509_CA_num(store), 2);

    wolfSSL_X509_free(x509_1);
    wolfSSL_X509_free(x509_2);
    wolfSSL_X509_STORE_free(store);
#endif
    return EXPECT_RESULT();
}

/* Test of X509 store use outside of SSL context w/ CRL lookup (ALWAYS
 * returns 0) */
int test_X509_STORE_No_SSL_CTX(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && \
    (defined(WOLFSSL_CERT_REQ) || defined(WOLFSSL_CERT_EXT)) && \
    !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_DIR)  && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_WPAS_SMALL)) && \
    defined(HAVE_CRL) && !defined(NO_RSA)

    X509_STORE *     store = NULL;
    X509_STORE_CTX * storeCtx = NULL;
    X509_CRL *       crl = NULL;
    X509 *           ca = NULL;
    X509 *           cert = NULL;
    const char       cliCrlPem[] = "./certs/crl/cliCrl.pem";
    const char       srvCert[] = "./certs/server-cert.pem";
    const char       caCert[] = "./certs/ca-cert.pem";
    const char       caDir[] = "./certs/crl/hash_pem";
    XFILE            fp = XBADFILE;
    X509_LOOKUP *    lookup = NULL;

    ExpectNotNull(store = (X509_STORE *)X509_STORE_new());

    /* Set up store with CA */
    ExpectNotNull((ca = wolfSSL_X509_load_certificate_file(caCert,
        SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_add_cert(store, ca), SSL_SUCCESS);

    /* Add CRL lookup directory to store
     * NOTE: test uses ./certs/crl/hash_pem/0fdb2da4.r0, which is a copy
     * of crl.pem */
    ExpectNotNull((lookup = X509_STORE_add_lookup(store,
        X509_LOOKUP_hash_dir())));
    ExpectIntEQ(X509_LOOKUP_ctrl(lookup, X509_L_ADD_DIR, caDir,
        X509_FILETYPE_PEM, NULL), SSL_SUCCESS);

    ExpectIntEQ(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK),
        SSL_SUCCESS);

    /* Add CRL to store NOT containing the verified certificate, which
     * forces use of the CRL lookup directory */
    ExpectTrue((fp = XFOPEN(cliCrlPem, "rb")) != XBADFILE);
    ExpectNotNull(crl = (X509_CRL *)PEM_read_X509_CRL(fp, (X509_CRL **)NULL,
        NULL, NULL));
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectIntEQ(X509_STORE_add_crl(store, crl), SSL_SUCCESS);

    /* Create verification context outside of an SSL session */
    ExpectNotNull((storeCtx = X509_STORE_CTX_new()));
    ExpectNotNull((cert = wolfSSL_X509_load_certificate_file(srvCert,
        SSL_FILETYPE_PEM)));
    ExpectIntEQ(X509_STORE_CTX_init(storeCtx, store, cert, NULL), SSL_SUCCESS);

    /* Perform verification, which should NOT indicate CRL missing due to the
     * store CM's X509 store pointer being NULL */
    ExpectIntNE(X509_verify_cert(storeCtx), WC_NO_ERR_TRACE(CRL_MISSING));

    X509_CRL_free(crl);
    X509_STORE_free(store);
    X509_STORE_CTX_free(storeCtx);
    X509_free(cert);
    X509_free(ca);
#endif
    return EXPECT_RESULT();
}

/* Test that SSL_CTX_set_cert_store propagates certificates (including
 * non-self-signed intermediates) into the CertManager, and that certs
 * added to the store after set_cert_store also reach the CertManager.
 * Regression test for ZD 19760 / GitHub PR #8708.
 */
int test_wolfSSL_CTX_set_cert_store(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    SSL_CTX* ctx = NULL;
    X509_STORE* store = NULL;
    X509* rootCa = NULL;
    X509* intCa = NULL;
    X509* int2Ca = NULL;
    X509_STORE_CTX* storeCtx = NULL;
    X509* svrCert = NULL;

    const char caCert[]     = "./certs/ca-cert.pem";
    const char intCaCert[]  = "./certs/intermediate/ca-int-cert.pem";
    const char int2CaCert[] = "./certs/intermediate/ca-int2-cert.pem";
    const char svrIntCert[] = "./certs/intermediate/server-int-cert.pem";

    /* --- Part 1: Add certs to store BEFORE set_cert_store ---
     * Non-self-signed intermediates should be pushed into the CertManager
     * when set_cert_store is called. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(rootCa = wolfSSL_X509_load_certificate_file(caCert,
                    SSL_FILETYPE_PEM));
    ExpectNotNull(intCa = wolfSSL_X509_load_certificate_file(intCaCert,
                    SSL_FILETYPE_PEM));
    ExpectNotNull(int2Ca = wolfSSL_X509_load_certificate_file(int2CaCert,
                    SSL_FILETYPE_PEM));

    ExpectIntEQ(X509_STORE_add_cert(store, rootCa), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_cert(store, intCa), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_cert(store, int2Ca), SSL_SUCCESS);

    ExpectNotNull(ctx = SSL_CTX_new(TLS_client_method()));

    /* This should push intermediates from store->certs into the CM */
    SSL_CTX_set_cert_store(ctx, store);
    if (SSL_CTX_get_cert_store(ctx) != store) {
        X509_STORE_free(store);
        store = NULL;
    }

    /* After set_cert_store, store->certs and store->trusted should be NULLed
     * to signal CTX ownership */
    if ((store != NULL) && EXPECT_SUCCESS()) {
        ExpectNull(store->certs);
        ExpectNull(store->trusted);
    }

    /* Verify using CertManagerVerify - this only checks the CM, not the
     * store's certs stack, so it proves the intermediates were pushed */
    ExpectIntEQ(wolfSSL_CertManagerVerify(wolfSSL_CTX_GetCertManager(ctx),
                svrIntCert, SSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

    /* Also verify using X509_verify_cert for completeness */
    ExpectNotNull(svrCert = wolfSSL_X509_load_certificate_file(svrIntCert,
                    SSL_FILETYPE_PEM));
    ExpectNotNull(storeCtx = X509_STORE_CTX_new());
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(X509_STORE_CTX_init(storeCtx,
                    SSL_CTX_get_cert_store(ctx), svrCert, NULL), SSL_SUCCESS);
        ExpectIntEQ(X509_verify_cert(storeCtx), SSL_SUCCESS);
    }

    X509_STORE_CTX_free(storeCtx);
    storeCtx = NULL;
    X509_free(svrCert);
    svrCert = NULL;
    SSL_CTX_free(ctx);
    ctx = NULL;
    /* store is freed by SSL_CTX_free */
    store = NULL;

    X509_free(rootCa);
    rootCa = NULL;
    X509_free(intCa);
    intCa = NULL;
    X509_free(int2Ca);
    int2Ca = NULL;

    /* --- Part 2: Add certs to store AFTER set_cert_store ---
     * When store->certs is NULL (CTX-owned), X509_STORE_add_cert should
     * route non-self-signed certs directly to the CertManager. */
    ExpectNotNull(store = X509_STORE_new());
    ExpectNotNull(ctx = SSL_CTX_new(TLS_client_method()));

    /* Attach empty store first */
    SSL_CTX_set_cert_store(ctx, store);
    if (!EXPECT_SUCCESS()) {
        X509_STORE_free(store);
    }

    /* Now add certs after ownership transfer */
    ExpectNotNull(rootCa = wolfSSL_X509_load_certificate_file(caCert,
                    SSL_FILETYPE_PEM));
    ExpectNotNull(intCa = wolfSSL_X509_load_certificate_file(intCaCert,
                    SSL_FILETYPE_PEM));
    ExpectNotNull(int2Ca = wolfSSL_X509_load_certificate_file(int2CaCert,
                    SSL_FILETYPE_PEM));

    ExpectIntEQ(X509_STORE_add_cert(store, rootCa), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_cert(store, intCa), SSL_SUCCESS);
    ExpectIntEQ(X509_STORE_add_cert(store, int2Ca), SSL_SUCCESS);

    /* Verify that certs added after set_cert_store are in the CM */
    ExpectIntEQ(wolfSSL_CertManagerVerify(wolfSSL_CTX_GetCertManager(ctx),
                svrIntCert, SSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

    SSL_CTX_free(ctx);
    /* store freed by SSL_CTX_free */
    X509_free(rootCa);
    X509_free(intCa);
    X509_free(int2Ca);
#endif
    return EXPECT_RESULT();
}

/* A path through an untrusted intermediate verifies when the copy the store
 * holds is limited for this side, as long as the root allows it or the caller
 * trusts the root itself. */
int test_wolfSSL_sys_ca_x509_held_intermediate(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION)
    static const struct {
        byte rootNoSides;
        int untrusted;
        int trustRoot;
        int expected;
    } cases[] = {
        { 0, 1, 0, 1 },
        { WOLFSSL_CA_CLIENT_SIDE, 1, 0, 0 },
        { 0, 0, 0, 0 },
        { WOLFSSL_CA_CLIENT_SIDE, 1, 1, 1 },
    };
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509* root = NULL;
    WOLFSSL_X509* inter = NULL;
    WOLFSSL_X509* leaf = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* untrusted = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* trusted = NULL;
#ifdef WOLFSSL_SIGNER_DER_CERT
    WOLFSSL_X509* issuer = NULL;
#endif
    Signer* s;
    size_t i;
    int j;

    ExpectNotNull(root = wolfSSL_X509_load_certificate_file(
        "./certs/ocsp/root-ca-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(inter = wolfSSL_X509_load_certificate_file(
        "./certs/ocsp/intermediate1-ca-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(
        "./certs/ocsp/server1-cert.pem", WOLFSSL_FILETYPE_PEM));
    for (i = 0; (i < XELEM_CNT(cases)) && !EXPECT_FAIL(); i++) {
        ExpectNotNull(store = wolfSSL_X509_STORE_new());
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectNotNull(untrusted = wolfSSL_sk_X509_new_null());
        if ((store != NULL) && (root != NULL) && (inter != NULL)) {
            ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(store->cm,
                inter->derCert->buffer, (long)inter->derCert->length,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            for (j = 0; j < CA_TABLE_SIZE; j++) {
                for (s = store->cm->caTable[j]; s != NULL; s = s->next) {
                    WOLFSSL_ATOMIC_STORE(s->sysCaNoSides,
                        WOLFSSL_CA_CLIENT_SIDE);
                }
            }
            ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(store->cm,
                root->derCert->buffer, (long)root->derCert->length,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            for (j = 0; j < CA_TABLE_SIZE; j++) {
                for (s = store->cm->caTable[j]; s != NULL; s = s->next) {
                    if (SIGNER_NO_SIDES(s) == 0) {
                        WOLFSSL_ATOMIC_STORE(s->sysCaNoSides,
                            cases[i].rootNoSides);
                    }
                }
            }
        }
        if (cases[i].untrusted) {
            ExpectIntGT(wolfSSL_sk_X509_push(untrusted, inter), 0);
        }
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, leaf, untrusted),
            WOLFSSL_SUCCESS);
        if (cases[i].trustRoot) {
            ExpectNotNull(trusted = wolfSSL_sk_X509_new_null());
            ExpectIntGT(wolfSSL_sk_X509_push(trusted, root), 0);
            wolfSSL_X509_STORE_CTX_trusted_stack(ctx, trusted);
        }
        if (ctx != NULL) {
            ctx->sysCaSide = WOLFSSL_CA_CLIENT_SIDE;
        }
        ExpectIntEQ(wolfSSL_X509_verify_cert(ctx) == WOLFSSL_SUCCESS,
            cases[i].expected);
    #ifdef WOLFSSL_SIGNER_DER_CERT
        /* The store names the root as an issuer only where it is usable. */
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_get1_issuer(&issuer, ctx, inter) ==
            WOLFSSL_SUCCESS,
            (cases[i].rootNoSides & WOLFSSL_CA_CLIENT_SIDE) == 0);
        wolfSSL_X509_free(issuer);
        issuer = NULL;
    #endif
        if (EXPECT_FAIL()) {
            fprintf(stderr, "case: %u\n", (unsigned)i);
        }
        wolfSSL_X509_STORE_CTX_free(ctx);
        ctx = NULL;
        wolfSSL_sk_X509_free(trusted);
        trusted = NULL;
        wolfSSL_sk_X509_free(untrusted);
        untrusted = NULL;
        wolfSSL_X509_STORE_free(store);
        store = NULL;
    }
    wolfSSL_X509_free(leaf);
    wolfSSL_X509_free(inter);
    wolfSSL_X509_free(root);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_SYS_CA_CERTS) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
static int cm_oom_failAt = -1;
static int cm_oom_count = 0;
static int cm_oom_failed = 0;
static int cm_oom_noIssuer = 0;
static wolfSSL_Malloc_cb cm_oom_prev_malloc = NULL;
static wolfSSL_Free_cb cm_oom_prev_free = NULL;
static wolfSSL_Realloc_cb cm_oom_prev_realloc = NULL;

/* Fail only the allocation numbered cm_oom_failAt. */
static void* cm_oom_malloc(size_t size)
{
    int i = cm_oom_count++;

    if (i == cm_oom_failAt) {
        cm_oom_failed = 1;
        return NULL;
    }
    if (cm_oom_prev_malloc != NULL)
        return cm_oom_prev_malloc(size);
    return malloc(size);
}

static void cm_oom_free(void* ptr)
{
    if (cm_oom_prev_free != NULL)
        cm_oom_prev_free(ptr);
    else
        free(ptr);
}

static void* cm_oom_realloc(void* ptr, size_t size)
{
    int i = cm_oom_count++;

    if (i == cm_oom_failAt) {
        cm_oom_failed = 1;
        return NULL;
    }
    if (cm_oom_prev_realloc != NULL)
        return cm_oom_prev_realloc(ptr, size);
    return realloc(ptr, size);
}

/* Waive every error, noting a missing issuer. */
static int cm_oom_waive_cb(int ok, WOLFSSL_X509_STORE_CTX* ctx)
{
    (void)ok;
    if (wolfSSL_X509_STORE_CTX_get_error(ctx) ==
            WOLFSSL_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) {
        cm_oom_noIssuer = 1;
    }
    return 1;
}
#endif

/* Running out of memory building the signer for an intermediate the store
 * holds limited never passes as a missing issuer a verify callback waives. */
int test_wolfSSL_sys_ca_x509_held_intermediate_oom(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SYS_CA_CERTS) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_APPLE_NATIVE_CERT_VALIDATION) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509* root = NULL;
    WOLFSSL_X509* inter = NULL;
    WOLFSSL_X509* leaf = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* untrusted = NULL;
    Signer* s;
    int done = 0;
    int failed = 0;
    int ret;
    int n;
    int j;

    ExpectNotNull(root = wolfSSL_X509_load_certificate_file(
        "./certs/ocsp/root-ca-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(inter = wolfSSL_X509_load_certificate_file(
        "./certs/ocsp/intermediate1-ca-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(leaf = wolfSSL_X509_load_certificate_file(
        "./certs/ocsp/server1-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    if ((store != NULL) && (root != NULL) && (inter != NULL)) {
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(store->cm,
            inter->derCert->buffer, (long)inter->derCert->length,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        for (j = 0; j < CA_TABLE_SIZE; j++) {
            for (s = store->cm->caTable[j]; s != NULL; s = s->next) {
                WOLFSSL_ATOMIC_STORE(s->sysCaNoSides, WOLFSSL_CA_CLIENT_SIDE);
            }
        }
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(store->cm,
            root->derCert->buffer, (long)root->derCert->length,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }

    /* Fail each allocation the verify makes in turn, until one runs with
     * none failed. */
    for (n = 0; (n < 10000) && !done && !EXPECT_FAIL(); n++) {
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectNotNull(untrusted = wolfSSL_sk_X509_new_null());
        ExpectIntGT(wolfSSL_sk_X509_push(untrusted, inter), 0);
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, leaf, untrusted),
            WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS()) {
            wolfSSL_X509_STORE_CTX_set_verify_cb(ctx, cm_oom_waive_cb);
            ctx->sysCaSide = WOLFSSL_CA_CLIENT_SIDE;
            (void)wolfSSL_GetAllocators(&cm_oom_prev_malloc,
                &cm_oom_prev_free, &cm_oom_prev_realloc);
            ExpectIntEQ(wolfSSL_SetAllocators(cm_oom_malloc, cm_oom_free,
                cm_oom_realloc), 0);
            cm_oom_count = 0;
            cm_oom_failed = 0;
            cm_oom_noIssuer = 0;
            cm_oom_failAt = n;
            ret = wolfSSL_X509_verify_cert(ctx);
            cm_oom_failAt = -1;
            (void)wolfSSL_SetAllocators(cm_oom_prev_malloc, cm_oom_prev_free,
                cm_oom_prev_realloc);
            if (cm_oom_failed) {
                failed++;
                ExpectFalse((ret == WOLFSSL_SUCCESS) && cm_oom_noIssuer);
                if (EXPECT_FAIL()) {
                    fprintf(stderr, "allocation: %d\n", n);
                }
            }
            else {
                ExpectIntEQ(ret, WOLFSSL_SUCCESS);
                ExpectIntEQ(cm_oom_noIssuer, 0);
                done = 1;
            }
        }
        wolfSSL_X509_STORE_CTX_free(ctx);
        ctx = NULL;
        wolfSSL_sk_X509_free(untrusted);
        untrusted = NULL;
    }
    ExpectIntEQ(done, 1);
    ExpectIntGT(failed, 0);

    /* Some math backends report an allocation failure while decoding
     * the root key as a decode error. Exercise that path independently
     * of the backend by limiting the stored root key to one byte. */
    if (EXPECT_SUCCESS()) {
        Signer* rootSigner = NULL;
        WOLF_STACK_OF(WOLFSSL_X509)* empty = NULL;

        for (j = 0; j < CA_TABLE_SIZE; j++) {
            for (s = store->cm->caTable[j]; s != NULL; s = s->next) {
                if (SIGNER_NO_SIDES(s) == 0)
                    rootSigner = s;
            }
        }
        ExpectNotNull(rootSigner);
        ExpectNotNull(empty = wolfSSL_sk_X509_new_null());
        ExpectNotNull(ctx = wolfSSL_X509_STORE_CTX_new());
        ExpectNotNull(untrusted = wolfSSL_sk_X509_new_null());
        ExpectIntGT(wolfSSL_sk_X509_push(untrusted, inter), 0);
        ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(ctx, store, leaf, untrusted),
            WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS()) {
            word32 saved = rootSigner->pubKeySize;
            rootSigner->pubKeySize = 1;
            cm_oom_noIssuer = 0;
            ctx->sysCaSide = WOLFSSL_CA_CLIENT_SIDE;
            /* An empty trusted stack must not replace the decode error
             * with a missing issuer that the callback accepts. */
            wolfSSL_X509_STORE_CTX_trusted_stack(ctx, empty);
            wolfSSL_X509_STORE_CTX_set_verify_cb(ctx, cm_oom_waive_cb);
            ret = wolfSSL_X509_verify_cert(ctx);
            rootSigner->pubKeySize = saved;
            ExpectIntNE(ret, WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_X509_STORE_CTX_get_error(ctx),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
            ExpectIntEQ(cm_oom_noIssuer, 0);
        }
        wolfSSL_X509_STORE_CTX_free(ctx);
        wolfSSL_sk_X509_free(untrusted);
        wolfSSL_sk_X509_free(empty);
    }

    wolfSSL_X509_STORE_free(store);
    wolfSSL_X509_free(leaf);
    wolfSSL_X509_free(inter);
    wolfSSL_X509_free(root);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_HAVE_OOM) && defined(OPENSSL_EXTRA) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_DIR) && !defined(NO_RSA) && defined(WOLFSSL_PEM_TO_DER)
#define TEST_X509_STORE_LOAD_OOM
static int x509_store_load_oom_op(int failAt)
{
    X509_STORE* store = X509_STORE_new();
    int usable = 0;

    if (store != NULL) {
        test_oom_arm(failAt);
        (void)X509_STORE_load_locations(store, NULL, "./certs/no-such-dir");
        test_oom_arm(0);
        usable = X509_STORE_load_locations(store, caCertFile, NULL) == 1;
    }
    X509_STORE_free(store);
    /* The directory never loads, so the result is whether the store is usable
     * in both cases. */
    return test_oom_failed() ? !usable : usable;
}
#endif

/* A store stays usable after an allocation fails while loading a directory. */
int test_X509_STORE_load_locations_oom(void)
{
    EXPECT_DECLS;
#ifdef TEST_X509_STORE_LOAD_OOM
    ExpectIntGT(test_oom_sweep(x509_store_load_oom_op, 256), 0);
#endif
    return EXPECT_RESULT();
}
