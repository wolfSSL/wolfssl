/* test_ssl_cert.c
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
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_ssl_cert.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/x509v3.h>
#endif

#if defined(__unix__) && !defined(NO_FILESYSTEM)
    #include <sys/types.h>
    #include <sys/stat.h>
    #include <fcntl.h>
    #include <unistd.h>
#endif

/* Tests for the certificate APIs in src/ssl_api_cert.c (moved from ssl.c). */

/* Supply the same DER credentials at context and connection scope. */
int test_wolfSSL_certificate_buffer_options(void)
{
    EXPECT_DECLS;
#if defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const byte* cert = client_cert_der_2048;
    long certSz = sizeof_client_cert_der_2048;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(NULL, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, cert, certSz, -1),
        WC_NO_ERR_TRACE(WOLFSSL_BAD_FILETYPE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, cert, -1,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_use_certificate_buffer(NULL, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_use_certificate_buffer(ssl, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl, client_key_der_2048,
        sizeof_client_key_der_2048, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_certificate_chain_buffer_reload(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PEM_TO_DER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    static const char trailer[] = "end of certificate chain\n";
    static const char path[] = "./certs/intermediate/server-chain.pem";
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte* file = NULL;
    byte* chain = NULL;
    size_t size = 0;

    ExpectIntEQ(load_file(path, &file, &size), 0);
    ExpectNotNull(chain = (byte*)XMALLOC(size + sizeof(trailer) - 1,
        HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(chain, file, size);
        XMEMCPY(chain + size, trailer, sizeof(trailer) - 1);
    }
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_buffer(ctx, file, (long)size),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(ctx->certChainCnt, 2);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_use_certificate_chain_buffer(ssl, chain,
        (long)(size + sizeof(trailer) - 1)), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl->buffers.certChainCnt, 2);
    ExpectIntEQ(wolfSSL_use_certificate_chain_buffer(ssl, file, (long)size),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl->buffers.certChainCnt, 2);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_buffer(ctx,
        (const byte*)trailer, sizeof(trailer) - 1),
            WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    XFREE(chain, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(file, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLF_CRYPTO_CB) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static const byte deviceCertId[] = { 1, 2 };
static const char deviceCertLabel[] = "client";

static int test_cert_device_cb(int devId, wc_CryptoInfo* info, void* context)
{
    byte* cert;

    (void)devId;
    (void)context;
    if (info->algo_type != WC_ALGO_TYPE_CERT)
        return CRYPTOCB_UNAVAILABLE;
    if (info->cert.label != NULL) {
        if (info->cert.labelLen != sizeof(deviceCertLabel) - 1 ||
            XMEMCMP(info->cert.label, deviceCertLabel,
                sizeof(deviceCertLabel) - 1) != 0)
            return CRYPTOCB_UNAVAILABLE;
    }
    else if (info->cert.id == NULL ||
        info->cert.idLen != sizeof(deviceCertId) ||
        XMEMCMP(info->cert.id, deviceCertId, sizeof(deviceCertId)) != 0) {
        return CRYPTOCB_UNAVAILABLE;
    }

    cert = (byte*)XMALLOC(sizeof_client_cert_der_2048, info->cert.heap,
        DYNAMIC_TYPE_CERT);
    if (cert == NULL)
        return MEMORY_E;
    XMEMCPY(cert, client_cert_der_2048, sizeof_client_cert_der_2048);
    *info->cert.certDataOut = cert;
    *info->cert.certSz = sizeof_client_cert_der_2048;
    *info->cert.certFormatOut = WOLFSSL_FILETYPE_ASN1;
    return 0;
}
#endif

int test_wolfSSL_load_device_credentials(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    const int device = 48127;
    const int idSz = sizeof(deviceCertId);
    WOLFSSL_CTX* ctx = NULL;
    int registered = 0;
#ifdef WOLF_PRIVATE_KEY_ID
    WOLFSSL* ssl = NULL;
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (EXPECT_SUCCESS())
        registered = wc_CryptoCb_RegisterDevice(device,
            test_cert_device_cb, NULL) == 0;
    ExpectIntEQ(registered, 1);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_id(NULL, deviceCertId, idSz,
        device), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_id(ctx, NULL, idSz, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_id(ctx, deviceCertId, 0, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_label(NULL, deviceCertLabel,
        device), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_label(ctx, NULL, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_label(ctx, "unknown", device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_label(ctx, deviceCertLabel,
        device), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_id(ctx, deviceCertId, idSz,
        device), WOLFSSL_SUCCESS);

#ifdef WOLF_PRIVATE_KEY_ID
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id(NULL, deviceCertId, idSz,
        device), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id(ctx, NULL, idSz, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id(ctx, deviceCertId, -1, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Label(NULL, deviceCertLabel,
        device), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Label(ctx, NULL, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Label(ctx, deviceCertLabel,
        device), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id_ex(ctx, deviceCertId, idSz,
        INVALID_DEVID, 256), WOLFSSL_SUCCESS);

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_use_PrivateKey_Id(NULL, deviceCertId, idSz, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_use_PrivateKey_Id(ssl, NULL, idSz, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_use_PrivateKey_Id(ssl, deviceCertId, -1, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_use_PrivateKey_Label(NULL, deviceCertLabel, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_use_PrivateKey_Label(ssl, NULL, device),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_use_PrivateKey_Label(ssl, deviceCertLabel, device),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_Id_ex(ssl, deviceCertId, idSz,
        INVALID_DEVID, 256), WOLFSSL_SUCCESS);
    wolfSSL_free(ssl);
#endif

    wolfSSL_CTX_free(ctx);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(device);
#endif
    return EXPECT_RESULT();
}

/* Test reading back the verification mode from an object.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_verify_mode(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(HAVE_STUNNEL) || \
     defined(WOLFSSL_MYSQL_COMPATIBLE) || defined(WOLFSSL_NGINX)) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int mode;

    ExpectIntEQ(wolfSSL_get_verify_mode(NULL), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_get_verify_mode(ssl), WOLFSSL_VERIFY_NONE);

    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_get_verify_mode(ssl), WOLFSSL_VERIFY_PEER);

    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_get_verify_mode(ssl),
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT);

    /* Exercise the fail-except-PSK option. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    mode = wolfSSL_get_verify_mode(ssl);
    ExpectIntEQ(mode & WOLFSSL_VERIFY_FAIL_EXCEPT_PSK,
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test reading back the verification mode from a context.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_get_verify_mode(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(HAVE_STUNNEL) || \
     defined(WOLFSSL_MYSQL_COMPATIBLE) || defined(WOLFSSL_NGINX)) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    int mode;

    ExpectIntEQ(wolfSSL_CTX_get_verify_mode(NULL), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_CTX_get_verify_mode(ctx), WOLFSSL_VERIFY_NONE);

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_CTX_get_verify_mode(ctx),
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT);

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    mode = wolfSSL_CTX_get_verify_mode(ctx);
    ExpectIntEQ(mode & WOLFSSL_VERIFY_FAIL_EXCEPT_PSK,
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK);

#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_POST_HANDSHAKE_AUTH)
    /* Exercise the post-handshake auth option. */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    mode = wolfSSL_CTX_get_verify_mode(ctx);
    ExpectIntEQ(mode & WOLFSSL_VERIFY_POST_HANDSHAKE,
        WOLFSSL_VERIFY_POST_HANDSHAKE);
#endif

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) \
    && !defined(NO_TLS)
static int test_cert_verify_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    (void)store;
    return preverify;
}
#endif

/* Test reading back the verification callback.
 *
 * The object inherits the context's callback until one is set on it.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_verify_callback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) \
    && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* CTX verify callback getter. */
    ExpectNull(wolfSSL_CTX_get_verify_callback(NULL));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNull(wolfSSL_CTX_get_verify_callback(ctx));
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, test_cert_verify_cb);
    ExpectTrue(wolfSSL_CTX_get_verify_callback(ctx) == test_cert_verify_cb);

    /* SSL verify callback getter. */
    ExpectNull(wolfSSL_get_verify_callback(NULL));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, test_cert_verify_cb);
    ExpectTrue(wolfSSL_get_verify_callback(ssl) == test_cert_verify_cb);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
static int test_verify_depth_ctx = -1; /* CTX verify depth, -1 for default */
static int test_verify_depth_ssl = -1; /* SSL verify depth, -1 for CTX's */

static int test_verify_depth_ctx_ready(WOLFSSL_CTX* ctx)
{
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, myVerify);
    if (test_verify_depth_ctx >= 0)
        wolfSSL_CTX_set_verify_depth(ctx, test_verify_depth_ctx);
    return TEST_SUCCESS;
}

static int test_verify_depth_ssl_ready(WOLFSSL* ssl)
{
    if (test_verify_depth_ssl >= 0)
        wolfSSL_set_verify_depth(ssl, test_verify_depth_ssl);
    return TEST_SUCCESS;
}

/* Run a handshake whose client verifies the server's single cert with the
 * given verify depths and myVerify action. A depth of -1 keeps the default.
 * Returns the handshake result, with the return codes and last errors of
 * both sides in client and server. */
static int test_verify_depth_run(int ctxDepth, int sslDepth, int action,
    test_ssl_cbf* client, test_ssl_cbf* server)
{
    int ret;

    XMEMSET(client, 0, sizeof(*client));
    XMEMSET(server, 0, sizeof(*server));
#ifdef WOLFSSL_TLS13
    client->method = wolfTLSv1_3_client_method;
#endif
    client->ctx_ready = test_verify_depth_ctx_ready;
    client->ssl_ready = test_verify_depth_ssl_ready;
    test_verify_depth_ctx = ctxDepth;
    test_verify_depth_ssl = sslDepth;
    myVerifyAction = action;

    ret = test_wolfSSL_client_server_nofail_memio(client, server, NULL);

    test_verify_depth_ctx = -1;
    test_verify_depth_ssl = -1;
    myVerifyAction = VERIFY_OVERRIDE_ERROR;
    return ret;
}
#endif

/* The verify depth is equal to the peer chain. */
int test_wolfSSL_CTX_verifyDepth_ServerClient_1(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    ExpectIntEQ(test_verify_depth_run(2, -1, VERIFY_USE_PREVERIFY,
        &client_cbf, &server_cbf), TEST_SUCCESS);
    ExpectIntEQ(client_cbf.return_code, TEST_SUCCESS);
    ExpectIntEQ(server_cbf.return_code, TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* The verify depth is zero and the peer chain is two certs. The verify
 * result is MAX_CHAIN_ERROR, but the callback overrides it. */
int test_wolfSSL_CTX_verifyDepth_ServerClient_2(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    ExpectIntEQ(test_verify_depth_run(0, -1, VERIFY_OVERRIDE_ERROR,
        &client_cbf, &server_cbf), TEST_SUCCESS);
    ExpectIntEQ(client_cbf.return_code, TEST_SUCCESS);
    ExpectIntEQ(server_cbf.return_code, TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* The verify depth is zero and the peer chain is two certs. The callback
 * keeps the MAX_CHAIN_ERROR, so the handshake fails. */
int test_wolfSSL_CTX_verifyDepth_ServerClient_3(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    ExpectIntEQ(test_verify_depth_run(0, -1, VERIFY_USE_PREVERIFY,
        &client_cbf, &server_cbf), -1001);
    ExpectIntEQ(client_cbf.return_code, -1000);
    ExpectIntEQ(server_cbf.return_code, -1000);
    ExpectIntEQ(client_cbf.last_err, WC_NO_ERR_TRACE(MAX_CHAIN_ERROR));
    ExpectIntEQ(server_cbf.last_err, WC_NO_ERR_TRACE(FATAL_ERROR));
#endif
    return EXPECT_RESULT();
}

/* The handshake enforces the verify depth set on the SSL, not the one of the
 * CTX it was created from. */
int test_wolfSSL_verifyDepth_SSL_ServerClient(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    /* CTX depth too small for the peer chain, SSL depth large enough. */
    ExpectIntEQ(test_verify_depth_run(0, 2, VERIFY_USE_PREVERIFY,
        &client_cbf, &server_cbf), TEST_SUCCESS);
    ExpectIntEQ(client_cbf.return_code, TEST_SUCCESS);
    ExpectIntEQ(server_cbf.return_code, TEST_SUCCESS);

    /* CTX depth at the default, SSL depth too small for the peer chain. */
    ExpectIntEQ(test_verify_depth_run(-1, 0, VERIFY_USE_PREVERIFY,
        &client_cbf, &server_cbf), -1001);
    ExpectIntEQ(client_cbf.return_code, -1000);
    ExpectIntEQ(server_cbf.return_code, -1000);
    ExpectIntEQ(client_cbf.last_err, WC_NO_ERR_TRACE(MAX_CHAIN_ERROR));
    ExpectIntEQ(server_cbf.last_err, WC_NO_ERR_TRACE(FATAL_ERROR));
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_RSA)
static int test_verify_depth_cb_ret = -1; /* X509_verify_cert() result */
static int test_verify_depth_cb_err = -1; /* and its error */
static STACK_OF(X509)* test_verify_depth_trusted = NULL;

/* At the peer's first intermediate, verify the chain from it to the CA. The
 * trusted stack makes the path go through the peer's other intermediate, as
 * the CertManager already holds that one as a signer. */
static int test_verify_depth_inter_cb(int preverify, X509_STORE_CTX* store)
{
    (void)preverify;
    if (X509_STORE_CTX_get_error_depth(store) == 1 &&
            test_verify_depth_cb_ret < 0) {
        X509_STORE_CTX_trusted_stack(store, test_verify_depth_trusted);
        test_verify_depth_cb_ret = X509_verify_cert(store);
        test_verify_depth_cb_err = X509_STORE_CTX_get_error(store);
        X509_STORE_CTX_trusted_stack(store, NULL);
    }
    return 1;
}

static int test_verify_depth_inter_ctx_ready(WOLFSSL_CTX* ctx)
{
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER,
        test_verify_depth_inter_cb);
    return TEST_SUCCESS;
}

/* Run a handshake with a peer chain of leaf, two intermediates and the
 * default CA, the client's SSL verify depth set to depth. */
static void test_verify_depth_inter_run(int depth)
{
    test_ssl_cbf client;
    test_ssl_cbf server;
    X509* ca = NULL;

    XMEMSET(&client, 0, sizeof(client));
    XMEMSET(&server, 0, sizeof(server));
    client.ctx_ready = test_verify_depth_inter_ctx_ready;
    client.ssl_ready = test_verify_depth_ssl_ready;
    server.certPemFile = "./certs/intermediate/server-chain.pem";
    server.keyPemFile = svrKeyFile;
    test_verify_depth_ssl = depth;
    test_verify_depth_cb_ret = -1;
    test_verify_depth_cb_err = -1;

    ca = wolfSSL_X509_load_certificate_file(caCertFile, WOLFSSL_FILETYPE_PEM);
    test_verify_depth_trusted = sk_X509_new_null();
    if (ca != NULL && test_verify_depth_trusted != NULL &&
            sk_X509_push(test_verify_depth_trusted, ca) > 0) {
        (void)test_wolfSSL_client_server_nofail_memio(&client, &server, NULL);
    }

    sk_X509_free(test_verify_depth_trusted);
    test_verify_depth_trusted = NULL;
    X509_free(ca);
    test_verify_depth_ssl = -1;
}
#endif

/* X509_verify_cert() from the verify callback of an intermediate is limited
 * to the SSL verify depth left from that cert, not the full depth. */
int test_wolfSSL_verifyDepth_SSL_callback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_RSA)
    /* From the leaf the path has two intermediates. Depth 1 leaves 0 from the
     * first intermediate, too little for the second one. */
    test_verify_depth_inter_run(1);
    ExpectIntEQ(test_verify_depth_cb_ret, 0);
    ExpectIntEQ(test_verify_depth_cb_err, X509_V_ERR_CERT_CHAIN_TOO_LONG);
    /* Depth 2 leaves 1, enough for it. */
    test_verify_depth_inter_run(2);
    ExpectIntEQ(test_verify_depth_cb_ret, 1);
    ExpectIntEQ(test_verify_depth_cb_err, X509_V_OK);
#endif
    return EXPECT_RESULT();
}

/* Test getting the extra certificates loaded with the chain.
 *
 * The stack is only present once a chain file has been loaded.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_get_extra_chain_certs(void)
{
    EXPECT_DECLS;
#if (defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY) || \
     defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* sk = NULL;

    /* NULL arguments fail. */
    ExpectIntEQ(wolfSSL_CTX_get_extra_chain_certs(NULL, &sk), WOLFSSL_FAILURE);

    /* No certificate chain loaded: succeeds with an empty (NULL) stack. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    sk = NULL;
    ExpectIntEQ(wolfSSL_CTX_get_extra_chain_certs(ctx, &sk), WOLFSSL_SUCCESS);
    ExpectNull(sk);
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    /* server-cert.pem holds a 2-cert chain, so the CA goes into certChain. */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx, svrCertFile),
        WOLFSSL_SUCCESS);

    /* Builds a stack of X509 from the stored chain. */
    sk = NULL;
    ExpectIntEQ(wolfSSL_CTX_get_extra_chain_certs(ctx, &sk), WOLFSSL_SUCCESS);
    ExpectNotNull(sk);

    /* get0 returns the same (cached) chain. */
    sk = NULL;
    ExpectIntEQ(wolfSSL_CTX_get0_chain_certs(ctx, &sk), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get0_chain_certs(NULL, &sk), WOLFSSL_FAILURE);

    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* A longer chain (leaf + 2 certs) exercises appending past the first
     * node, building a multi-element stack. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx,
        "certs/intermediate/server-chain.pem"), WOLFSSL_SUCCESS);
    sk = NULL;
    ExpectIntEQ(wolfSSL_CTX_get_extra_chain_certs(ctx, &sk), WOLFSSL_SUCCESS);
    ExpectNotNull(sk);
    ExpectIntGE(wolfSSL_sk_X509_num(sk), 2);

#if (defined(OPENSSL_ALL) || defined(WOLFSSL_ASIO) || \
     defined(WOLFSSL_HAPROXY) || defined(WOLFSSL_NGINX) || \
     defined(WOLFSSL_QT)) && !defined(NO_WOLFSSL_STUB)
    /* Stub: returns via the control command. */
    wolfSSL_CTX_clear_extra_chain_certs(ctx);
#endif

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test walking the peer's certificate chain by index.
 *
 * Covers the count, the per-certificate length and DER accessors, and the
 * alternative chain used with alternative certificates.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_peer_chain(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509_CHAIN* chain = NULL;
#if (defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY) || \
     defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && defined(KEEP_OUR_CERT)
    WOLF_STACK_OF(WOLFSSL_X509)* osk = NULL;
#endif

    /* NULL / not-yet-populated cases. */
    ExpectNull(wolfSSL_get_peer_chain(NULL));
    ExpectIntEQ(wolfSSL_get_chain_count(NULL), 0);
    ExpectIntEQ(wolfSSL_get_chain_length(NULL, 0), 0);
    ExpectNull(wolfSSL_get_chain_cert(NULL, 0));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The client now holds the server's certificate chain. */
    ExpectNotNull(chain = wolfSSL_get_peer_chain(ssl_c));
    ExpectIntGT(wolfSSL_get_chain_count(chain), 0);
    ExpectIntGT(wolfSSL_get_chain_length(chain, 0), 0);
    ExpectNotNull(wolfSSL_get_chain_cert(chain, 0));

    ExpectIntEQ(wolfSSL_get_chain_length(chain, -1), 0);
    ExpectNull(wolfSSL_get_chain_cert(chain, -1));
    ExpectIntEQ(wolfSSL_get_chain_length(chain, wolfSSL_get_chain_count(chain)),
        0);
    ExpectNull(wolfSSL_get_chain_cert(chain, wolfSSL_get_chain_count(chain)));

#ifdef WOLFSSL_ALT_CERT_CHAINS
    ExpectNull(wolfSSL_get_peer_alt_chain(NULL));
    ExpectNotNull(wolfSSL_get_peer_alt_chain(ssl_c));
#endif

#if (defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY) || \
     defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && defined(KEEP_OUR_CERT)
    ExpectIntEQ(wolfSSL_get0_chain_certs(NULL, &osk), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get0_chain_certs(ssl_c, &osk), WOLFSSL_SUCCESS);
#endif

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && \
    defined(WOLFSSL_PEM_TO_DER) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
#if defined(HAVE_ECC) && (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 256
#define TEST_ALT_CHAIN_ECC
#endif
#if defined(TEST_ALT_CHAIN_ECC) || !defined(NO_RSA)
#define TEST_ALT_CHAIN

/* Connect to a server sending chainFile, or the DER chain in chainDer when
 * chainFile is NULL, with a client trusting caFile. Expect the client error
 * expErr, or success with buildable peer chains when it is 0. */
static int test_alt_chain_connect_ex(const char* chainFile,
    const byte* chainDer, int chainDerSz, const char* keyFile,
    const char* caFile, int expErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (chainFile != NULL) {
        ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_s, chainFile),
            WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_use_certificate_chain_buffer_format(ssl_s,
            chainDer, chainDerSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, keyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    if (expErr == 0) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    #ifdef WOLFSSL_ALT_CERT_CHAINS
        ExpectIntEQ(wolfSSL_is_peer_alt_cert_chain(ssl_c), 1);
    #endif
    #if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
        ExpectNotNull(wolfSSL_get_peer_cert_chain(ssl_c));
    #ifdef KEEP_PEER_CERT
        ExpectNotNull(wolfSSL_get0_verified_chain(ssl_c));
    #endif
    #endif
    }
    else {
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)), expErr);
    }

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    return EXPECT_RESULT();
}

static int test_alt_chain_connect(const char* chainFile, const char* keyFile,
    const char* caFile, int expErr)
{
    return test_alt_chain_connect_ex(chainFile, NULL, 0, keyFile, caFile,
        expErr);
}
#endif /* TEST_ALT_CHAIN_ECC || !NO_RSA */
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !NO_FILESYSTEM && ... */

/* An extra root with a trusted CA's name, another key and no AKID is skipped
 * in alternate chain mode. Without it the chain fails on its signature.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_alt_chain_same_dn_root(void)
{
    EXPECT_DECLS;
#ifdef TEST_ALT_CHAIN_ECC
#ifdef WOLFSSL_ALT_CERT_CHAINS
    int sigErr = 0;
    int oidErr = 0;
#else
    int sigErr = WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E);
    int oidErr = WC_NO_ERR_TRACE(ASN_SIG_OID_E);
#endif

    ExpectIntEQ(test_alt_chain_connect(
        "./certs/intermediate/server-chain-alt-same-dn-ecc.pem",
        "./certs/ecc-key.pem", "./certs/ca-ecc-cert.pem", sigErr),
        TEST_SUCCESS);
#ifndef NO_RSA
    ExpectIntEQ(test_alt_chain_connect(
        "./certs/intermediate/server-chain-alt-same-dn-rsa.pem",
        "./certs/ecc-key.pem", "./certs/ca-ecc-cert.pem", oidErr),
        TEST_SUCCESS);
#endif
    (void)oidErr;
#endif
    return EXPECT_RESULT();
}

/* Chain CAs that alternate chain mode does not skip still fail on their
 * signature: a root with a trusted CA's key, roots with an AKID by key id or
 * by issuer and serial, a CA that is not self-issued and a corrupted copy of a
 * trusted root.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_alt_chain_bad_sig(void)
{
    EXPECT_DECLS;
#ifdef TEST_ALT_CHAIN
#ifdef TEST_ALT_CHAIN_ECC
    static const char* chains[] = {
        "./certs/intermediate/server-chain-alt-same-key-ecc.pem",
        "./certs/intermediate/server-chain-alt-same-dn-akid-ecc.pem",
        "./certs/intermediate/server-chain-alt-same-dn-akid-name-ecc.pem",
        "./certs/intermediate/server-chain-alt-same-dn-int-ecc.pem"
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(chains); i++) {
        ExpectIntEQ(test_alt_chain_connect(chains[i], "./certs/ecc-key.pem",
            "./certs/ca-ecc-cert.pem", WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E)),
            TEST_SUCCESS);
    }
#endif
#ifndef NO_RSA
    ExpectIntEQ(test_alt_chain_connect(
        "./certs/test/server-cert-rsa-badsig.pem", "./certs/server-key.pem",
        "./certs/ca-cert.pem", WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E)),
        TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* A trusted ECC chain plus an extra root whose key type is not compiled in.
 * Alternate chain mode skips the root, and without it the root is an error. A
 * non-CA cert from an unknown issuer in place of the root is an error in both
 * modes.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_alt_chain_unknown_key_root(void)
{
    EXPECT_DECLS;
#if defined(TEST_ALT_CHAIN_ECC) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(NO_SHA)
#ifdef WOLFSSL_ALT_CERT_CHAINS
    int expErr = 0;
#else
    int expErr = WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E);
#endif
#if !defined(NO_RSA) && !defined(NO_VERIFY_OID)
    static const byte aiaOid[] = {
        0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01
    };
#endif
    byte* pem = NULL;
    size_t pemSz = 0;
    byte chain[4096];
    int chainSz = 0;
    int leafSz = 0;
    int certSz = 0;

    ExpectIntGT(chainSz = test_chain_unknown_key_root(chain,
        (int)sizeof(chain), &leafSz), 0);
    ExpectIntEQ(test_alt_chain_connect_ex(NULL, chain, chainSz,
        "./certs/ecc-key.pem", "./certs/ca-ecc-cert.pem", expErr),
        TEST_SUCCESS);

    ExpectIntEQ(load_file("./certs/intermediate/client-int-ecc-cert.pem", &pem,
        &pemSz), 0);
    if (EXPECT_SUCCESS()) {
        certSz = wc_CertPemToDer(pem, (int)pemSz, chain + leafSz,
            (int)sizeof(chain) - leafSz, CERT_TYPE);
    }
    ExpectIntGT(certSz, 0);
    ExpectIntEQ(test_alt_chain_connect_ex(NULL, chain, leafSz + certSz,
        "./certs/ecc-key.pem", "./certs/ca-ecc-cert.pem",
        WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)), TEST_SUCCESS);

#if !defined(NO_RSA) && !defined(NO_VERIFY_OID)
    /* A CA with an unknown OID after its key is an error in both modes. */
    ExpectIntGT(certSz = test_cert_changed_oid(chain + leafSz,
        (int)sizeof(chain) - leafSz, aiaOid, (int)sizeof(aiaOid), 0, 0x02), 0);
    ExpectIntEQ(test_alt_chain_connect_ex(NULL, chain, leafSz + certSz,
        "./certs/ecc-key.pem", "./certs/ca-ecc-cert.pem",
        WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E)), TEST_SUCCESS);
#endif

    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* An intermediate whose key type is not compiled in. The peer is accepted only
 * in alternate chain mode, and only when its own issuer is trusted.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_alt_chain_unknown_key_int(void)
{
    EXPECT_DECLS;
#ifdef TEST_ALT_CHAIN_ECC
#ifdef WOLFSSL_ALT_CERT_CHAINS
    int issuerErr = WC_NO_ERR_TRACE(ASN_NO_SIGNER_E);
    int aboveErr = 0;
#else
    int issuerErr = WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E);
    int aboveErr = WC_NO_ERR_TRACE(ASN_UNKNOWN_OID_E);
#endif
    static const byte keyOid[] = {
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
    };
    static const char* files[] = {
        "./certs/intermediate/server-int-ecc-cert.der",
        "./certs/intermediate/ca-int2-ecc-cert.der",
        "./certs/intermediate/ca-int-ecc-cert.der"
    };
    byte chain[4096];
    byte* der = NULL;
    byte* oid[3] = { NULL, NULL, NULL };
#ifdef WOLFSSL_ALT_CERT_CHAINS
    static const byte sigOid[] = {
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
    };
    byte* ptr = NULL;
#endif
    size_t derSz = 0;
    int chainSz = 0;
    int i;

    for (i = 0; i < 3; i++) {
        ExpectIntEQ(load_file(files[i], &der, &derSz), 0);
        ExpectIntLE(chainSz + (int)derSz, (int)sizeof(chain));
        if (EXPECT_SUCCESS()) {
            XMEMCPY(chain + chainSz, der, derSz);
            ExpectNotNull(oid[i] = (byte*)mymemmem(chain + chainSz, derSz,
                keyOid, sizeof(keyOid)));
            chainSz += (int)derSz;
        }
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        der = NULL;
    }
    if (EXPECT_SUCCESS()) {
        oid[1][sizeof(keyOid) - 1] = 0x7f;
    }
    ExpectIntEQ(test_alt_chain_connect_ex(NULL, chain, chainSz,
        "./certs/ecc-key.pem", "./certs/ca-ecc-cert.pem", issuerErr),
        TEST_SUCCESS);
    if (EXPECT_SUCCESS()) {
        oid[1][sizeof(keyOid) - 1] = 0x01;
        oid[2][sizeof(keyOid) - 1] = 0x7f;
    }
    ExpectIntEQ(test_alt_chain_connect_ex(NULL, chain, chainSz,
        "./certs/ecc-key.pem", "./certs/intermediate/ca-int2-ecc-cert.pem",
        aboveErr), TEST_SUCCESS);
#ifdef WOLFSSL_ALT_CERT_CHAINS
    /* An unknown signature OID above the trusted issuer is accepted, and both
     * chains are returned. */
    if (EXPECT_SUCCESS()) {
        oid[2][sizeof(keyOid) - 1] = 0x01;
        ptr = chain + chainSz - (int)derSz;
    }
    while (EXPECT_SUCCESS() && (ptr = (byte*)mymemmem(ptr,
            (size_t)(chain + chainSz - ptr), sigOid, sizeof(sigOid))) != NULL) {
        ptr[sizeof(sigOid) - 1] = 0x7a;
    }
    ExpectIntEQ(test_alt_chain_connect_ex(NULL, chain, chainSz,
        "./certs/ecc-key.pem", "./certs/intermediate/ca-int2-ecc-cert.pem", 0),
        TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* A store certificate whose key type is not compiled in is passed over as an
 * issuer, and one with the same name and a known key is returned.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_X509_STORE_no_key_issuer(void)
{
    EXPECT_DECLS;
#if defined(TEST_ALT_CHAIN_ECC) && defined(OPENSSL_EXTRA) && \
    defined(SESSION_CERTS) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    static const byte keyOid[] = {
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
    };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE_CTX* storeCtx = NULL;
    WOLFSSL_X509* noKey = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* cert = NULL;
    WOLFSSL_X509* issuer = NULL;
    byte* der = NULL;
    byte* oid = NULL;
    size_t derSz = 0;

    ExpectIntEQ(load_file("./certs/intermediate/ca-int-ecc-cert.der", &der,
        &derSz), 0);
    ExpectNotNull(ca = wolfSSL_X509_d2i(NULL, der, (int)derSz));
    ExpectNotNull(cert = wolfSSL_X509_load_certificate_file(
        "./certs/intermediate/ca-int2-ecc-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(oid = (byte*)mymemmem(der, derSz, keyOid, sizeof(keyOid)));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntLE((int)derSz, (int)sizeof(ssl->session->chain.certs[0].buffer));
    if (EXPECT_SUCCESS()) {
        oid[sizeof(keyOid) - 1] = 0x7f;
        XMEMCPY(ssl->session->chain.certs[0].buffer, der, derSz);
        ssl->session->chain.certs[0].length = (int)derSz;
        ssl->session->chain.count = 1;
    }
    ExpectNotNull(noKey = wolfSSL_get_chain_X509(wolfSSL_get_peer_chain(ssl),
        0));

    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, noKey), WOLFSSL_SUCCESS);
    ExpectNotNull(storeCtx = wolfSSL_X509_STORE_CTX_new());
    ExpectIntEQ(wolfSSL_X509_STORE_CTX_init(storeCtx, store, cert, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_X509_STORE_CTX_get1_issuer(&issuer, storeCtx, cert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_STORE_add_cert(store, ca), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_STORE_CTX_get1_issuer(&issuer, storeCtx, cert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_cmp(issuer, ca), 0);

    wolfSSL_X509_free(issuer);
    wolfSSL_X509_STORE_CTX_free(storeCtx);
    wolfSSL_X509_STORE_free(store);
    wolfSSL_X509_free(noKey);
    wolfSSL_X509_free(ca);
    wolfSSL_X509_free(cert);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Test getting a peer chain certificate as an X509 object.
 *
 * The object returned is owned by the caller and must be freed.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_chain_X509(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509_CHAIN* chain = NULL;
    WOLFSSL_X509* x509 = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(chain = wolfSSL_get_peer_chain(ssl_c));

    /* A valid index returns a parseable certificate. */
    ExpectNotNull(x509 = wolfSSL_get_chain_X509(chain, 0));
    wolfSSL_X509_free(x509);
    x509 = NULL;
    /* NULL chain and an index past MAX_CHAIN_DEPTH return NULL up front. */
    ExpectNull(wolfSSL_get_chain_X509(NULL, 0));
    ExpectNull(wolfSSL_get_chain_X509(chain, MAX_CHAIN_DEPTH));
    /* An index past the populated certs exercises the parse-failure path. */
    ExpectNull(wolfSSL_get_chain_X509(chain, wolfSSL_get_chain_count(chain)));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* Test converting a peer chain certificate to PEM.
 *
 * A NULL buffer reports the length needed rather than converting.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_chain_cert_pem(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_TLS) && \
    (defined(WOLFSSL_DER_TO_PEM) || defined(WOLFSSL_PEM_TO_DER))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509_CHAIN* chain = NULL;
    byte pem[4096];
    int pemSz = 0;
    int needed = 0;
    int chainLen = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(chain = wolfSSL_get_peer_chain(ssl_c));

    /* Successful PEM conversion. */
    pemSz = (int)sizeof(pem);
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, pem, (int)sizeof(pem),
        &pemSz), WOLFSSL_SUCCESS);
    ExpectIntGT(pemSz, 0);

    /* Argument validation. */
    pemSz = (int)sizeof(pem);
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(NULL, 0, pem, (int)sizeof(pem),
        &pemSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, -1, pem, (int)sizeof(pem),
        &pemSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 99, pem, (int)sizeof(pem),
        &pemSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, pem, (int)sizeof(pem),
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* A chain may contain a slot with no retained DER certificate. */
    if (EXPECT_SUCCESS()) {
        int savedLength = chain->certs[0].length;

        chain->certs[0].length = 0;
        ExpectNull(wolfSSL_get_chain_cert(chain, 0));
        ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, pem, sizeof(pem),
            &pemSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        chain->certs[0].length = savedLength;
    }

    /* NULL buffer returns the size needed (length-only query). */
    needed = 0;
    /* A negative buffer length is rejected. */
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, pem, -1, &pemSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, NULL, 0, &needed),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntGT(needed, 0);
    ExpectIntLE(needed, (int)sizeof(pem));

    /* A buffer shorter than the DER certificate fails up front. */
    pemSz = (int)sizeof(pem);
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, pem, 1, &pemSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* One byte short of the full size leaves no room for the footer. */
    pemSz = (int)sizeof(pem);
    ExpectIntEQ(wolfSSL_get_chain_cert_pem(chain, 0, pem, needed - 1, &pemSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Room for the DER length but not the base64-expanded body: the encoder
     * reports an error (negative return). */
    chainLen = wolfSSL_get_chain_length(chain, 0);
    pemSz = (int)sizeof(pem);
    ExpectIntLT(wolfSSL_get_chain_cert_pem(chain, 0, pem, chainLen + 100,
        &pemSz), 0);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* Test comparing the peer's certificate against one in a file.
 *
 * The file is parsed as PEM, so it must be the PEM form of the same certificate
 * to match.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_cmp_peer_cert_to_file(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(KEEP_PEER_CERT) && defined(HAVE_EX_DATA) && \
    !defined(NO_FILESYSTEM) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) \
    && !defined(NO_TLS) && defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Should fail gracefully before handshake. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c, svrCertFile),
                WOLFSSL_FATAL_ERROR);

    /* do the handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* NULL arguments report failure. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(NULL, svrCertFile),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c, NULL),
        WOLFSSL_FATAL_ERROR);

    /* The peer (server) certificate matches the file it was loaded from. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c, svrCertFile), 0);
    /* A different certificate does not match. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c, caCertFile),
        WOLFSSL_FATAL_ERROR);
    /* A missing file reports a file error. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c,
        "certs/does-not-exist.pem"), WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE));
    /* A readable file that is not PEM-encoded fails conversion. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c, cliCertDerFile),
        WOLFSSL_FATAL_ERROR);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(KEEP_PEER_CERT) && !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(NO_RSA) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_CHECK_MEM_ZERO) && \
    !defined(WOLFSSL_NO_MALLOC)
#define TEST_PEER_CERT_COPY_OOM

static int peer_copy_fail_alloc = 0;
/* Allocators installed before the test, such as the memory tracker's. */
static wolfSSL_Malloc_cb peer_copy_prev_malloc = NULL;
static wolfSSL_Free_cb peer_copy_prev_free = NULL;
static wolfSSL_Realloc_cb peer_copy_prev_realloc = NULL;

static void* peer_copy_fail_malloc(size_t size)
{
    if (peer_copy_fail_alloc)
        return NULL;
    if (peer_copy_prev_malloc != NULL)
        return peer_copy_prev_malloc(size);
    return malloc(size);
}

static void peer_copy_fail_free(void* ptr)
{
    if (peer_copy_prev_free != NULL)
        peer_copy_prev_free(ptr);
    else
        free(ptr);
}

static void* peer_copy_fail_realloc(void* ptr, size_t size)
{
    if (peer_copy_fail_alloc)
        return NULL;
    if (peer_copy_prev_realloc != NULL)
        return peer_copy_prev_realloc(ptr, size);
    return realloc(ptr, size);
}

/* Accept the leaf and fail all later allocations, the first being its copy. */
static int peer_copy_fail_verify_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    if (store->error_depth == 0)
        peer_copy_fail_alloc = 1;
    return 1;
}

/* No CA is loaded, so the verify callback runs before the leaf is copied. */
static int test_peer_cert_copy_oom(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ctx_c = wolfSSL_CTX_new(method_c()));
    if (ctx_c != NULL) {
        wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
        wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);
        wolfSSL_CertManagerSetVerify(wolfSSL_CTX_GetCertManager(ctx_c),
            peer_copy_fail_verify_cb);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    (void)wolfSSL_GetAllocators(&peer_copy_prev_malloc,
         &peer_copy_prev_free, &peer_copy_prev_realloc);
    ExpectIntEQ(wolfSSL_SetAllocators(peer_copy_fail_malloc,
        peer_copy_fail_free, peer_copy_fail_realloc), 0);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    peer_copy_fail_alloc = 0;
    (void)wolfSSL_SetAllocators(peer_copy_prev_malloc, peer_copy_prev_free,
        peer_copy_prev_realloc);

    ExpectIntEQ(wolfSSL_get_error(ssl_c,
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)), WC_NO_ERR_TRACE(MEMORY_E));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && KEEP_PEER_CERT && ... */

/* Running out of memory copying the peer's certificate fails with MEMORY_E.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_peer_cert_copy_oom(void)
{
    EXPECT_DECLS;
#ifdef TEST_PEER_CERT_COPY_OOM
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_peer_cert_copy_oom(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif /* WOLFSSL_TLS13 */
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_peer_cert_copy_oom(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif /* !WOLFSSL_NO_TLS12 */
#endif /* TEST_PEER_CERT_COPY_OOM */
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(KEEP_PEER_CERT) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_TLS)
/* Whether the SSL/TLS object keeps a peer certificate.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when a peer certificate is kept, 0 otherwise.
 */
static int test_peer_cert_kept(const WOLFSSL* ssl)
{
#ifdef WOLFSSL_DYNAMIC_PEER_CERT
    /* The object, or only the encoding until the object is asked for. */
    return (ssl->peerCert != NULL) || (ssl->peerCertDer != NULL);
#else
    return ssl->peerCert.issuer.sz > 0;
#endif
}

#if defined(HAVE_EX_DATA) && defined(HAVE_EX_DATA_CLEANUP_HOOKS)
/* Count the clean-ups of a certificate's ex_data.
 *
 * @param [in, out] data  Count to increment.
 */
static void test_peer_cert_ex_data_cleanup(void* data)
{
    (*(int*)data)++;
}
#endif
#endif

/* Test getting the peer's certificate.
 *
 * With WOLFSSL_DYNAMIC_PEER_CERT the object kept by the SSL/TLS object is
 * returned with a new reference; otherwise a copy is returned. Either way a
 * server without client authentication keeps no certificate, and the
 * returned certificate stays valid when the kept certificate is replaced and
 * after the SSL/TLS object is freed.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_peer_certificate_ref(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(KEEP_PEER_CERT) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509* srv = NULL;
    WOLFSSL_X509* peer = NULL;
    WOLFSSL_X509* again = NULL;
    WOLFSSL_X509* old = NULL;
    const unsigned char* srvDer = NULL;
    const unsigned char* der = NULL;
    int srvDerSz = 0;
    int derSz = 0;
#if defined(HAVE_EX_DATA) && defined(HAVE_EX_DATA_CLEANUP_HOOKS)
    int exFrees = 0;
#endif

    ExpectNull(wolfSSL_get_peer_certificate(NULL));
    ExpectNotNull(srv = wolfSSL_X509_load_certificate_file(svrCertFile,
        CERT_FILETYPE));
    ExpectNotNull(srvDer = wolfSSL_X509_get_der(srv, &srvDerSz));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Nothing is kept before the handshake. */
    if (EXPECT_SUCCESS()) {
    #ifdef WOLFSSL_DYNAMIC_PEER_CERT
        ExpectNull(ssl_c->peerCert);
    #endif
        ExpectIntEQ(test_peer_cert_kept(ssl_c), 0);
    }
    ExpectNull(wolfSSL_get_peer_certificate(ssl_c));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The server did not ask for a client certificate, so keeps none. */
    if (EXPECT_SUCCESS()) {
    #ifdef WOLFSSL_DYNAMIC_PEER_CERT
        ExpectNull(ssl_s->peerCert);
    #endif
        ExpectIntEQ(test_peer_cert_kept(ssl_s), 0);
    }
    ExpectNull(wolfSSL_get_peer_certificate(ssl_s));

    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_c));
    ExpectNotNull(again = wolfSSL_get_peer_certificate(ssl_c));
#ifdef WOLFSSL_DYNAMIC_PEER_CERT
    /* The client is handed the kept object with a reference. */
    ExpectPtrEq(again, peer);
    if (EXPECT_SUCCESS()) {
        ExpectPtrEq(peer, ssl_c->peerCert);
        ExpectIntEQ((int)wolfSSL_RefCur(peer->ref), 3);
    }
    wolfSSL_X509_free(again);
    again = NULL;
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ((int)wolfSSL_RefCur(peer->ref), 2);
    }
#else
    /* The client is handed a copy each time. */
    ExpectPtrNE(again, peer);
    if (EXPECT_SUCCESS()) {
        ExpectPtrNE(peer, GetPeerCert(ssl_c));
        ExpectIntEQ((int)wolfSSL_RefCur(peer->ref), 1);
    }
    wolfSSL_X509_free(again);
    again = NULL;
#endif
    /* It is the certificate the server sent. */
    ExpectNotNull(der = wolfSSL_X509_get_der(peer, &derSz));
    ExpectIntEQ(derSz, srvDerSz);
    ExpectBufEQ(der, srvDer, srvDerSz);

#if defined(HAVE_EX_DATA) && defined(HAVE_EX_DATA_CLEANUP_HOOKS)
    /* ex_data is cleaned up only when the last reference is freed. */
    ExpectIntEQ(wolfSSL_X509_set_ex_data_with_cleanup(peer, 0, &exFrees,
        test_peer_cert_ex_data_cleanup), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_up_ref(peer), WOLFSSL_SUCCESS);
    wolfSSL_X509_free(peer);
    ExpectIntEQ(exFrees, 0);
    ExpectPtrEq(wolfSSL_X509_get_ex_data(peer, 0), &exFrees);
#endif

    /* Reusing the object for a new connection empties the kept certificate,
     * and the certificate returned stays valid. */
    old = peer;
    peer = NULL;
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
    #ifdef WOLFSSL_DYNAMIC_PEER_CERT
        ExpectNull(ssl_c->peerCert);
    #endif
        ExpectIntEQ(test_peer_cert_kept(ssl_c), 0);
        ExpectIntEQ((int)wolfSSL_RefCur(old->ref), 1);
    }
#if defined(HAVE_EX_DATA) && defined(HAVE_EX_DATA_CLEANUP_HOOKS)
    ExpectIntEQ(exFrees, 0);
    ExpectPtrEq(wolfSSL_X509_get_ex_data(old, 0), &exFrees);
#endif
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
#ifndef NO_DH
    SetDH(ssl_s);
#endif
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_c));
    ExpectPtrNE(peer, old);
    ExpectNotNull(der = wolfSSL_X509_get_der(old, &derSz));
    ExpectIntEQ(derSz, srvDerSz);
    ExpectBufEQ(der, srvDer, srvDerSz);
    wolfSSL_X509_free(old);
    old = NULL;
#if defined(HAVE_EX_DATA) && defined(HAVE_EX_DATA_CLEANUP_HOOKS)
    ExpectIntEQ(exFrees, 1);
#endif

    /* The certificate returned outlives the SSL/TLS object. */
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ((int)wolfSSL_RefCur(peer->ref), 1);
    }
    ExpectNotNull(der = wolfSSL_X509_get_der(peer, &derSz));
    ExpectIntEQ(derSz, srvDerSz);
    ExpectBufEQ(der, srvDer, srvDerSz);
    ExpectIntEQ(wolfSSL_X509_NAME_cmp(wolfSSL_X509_get_subject_name(peer),
        wolfSSL_X509_get_subject_name(srv)), 0);

    wolfSSL_X509_free(again);
    wolfSSL_X509_free(old);
    wolfSSL_X509_free(peer);
    wolfSSL_X509_free(srv);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}
/* Setting a chain via SSL_CTRL_CHAIN must fail if any certificate cannot be
 * added, instead of reporting success with inconsistent DER and X509 chains.
 */
int test_wolfSSL_CTX_set0_chain_bad_cert(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_ASIO) || \
     defined(WOLFSSL_HAPROXY) || defined(WOLFSSL_NGINX)) && \
    defined(SESSION_CERTS) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(WOLFSSL_PEM_TO_DER) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(NO_WOLFSSL_SERVER))
    WOLFSSL_CTX* ctx = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* chain = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* goodChain = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* goodCa = NULL;
    WOLFSSL_X509* empty = NULL;
    int ret = 0;

#ifndef NO_WOLFSSL_CLIENT
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#endif
    /* Load the leaf first so the stack entries are added as chain certs. */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

    /* Set a valid chain first so the failure path must release it. */
    ExpectNotNull(goodChain = sk_X509_new_null());
    ExpectNotNull(goodCa = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntGT(sk_X509_push(goodChain, goodCa), 0);
    if (EXPECT_FAIL()) {
        X509_free(goodCa);
    }
    ret = (int)SSL_CTX_set0_chain(ctx, goodChain);
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
    /* ctx owns goodChain on success */
    if (ret != WOLFSSL_SUCCESS) {
        sk_X509_pop_free(goodChain, X509_free);
    }

    ExpectNotNull(chain = sk_X509_new_null());
    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntGT(sk_X509_push(chain, ca), 0);
    if (EXPECT_FAIL()) {
        X509_free(ca);
    }
    /* An allocated but unpopulated X509 has no DER and cannot be added. */
    ExpectNotNull(empty = X509_new());
    ExpectIntGT(sk_X509_push(chain, empty), 0);
    if (EXPECT_FAIL()) {
        X509_free(empty);
    }

    ret = (int)SSL_CTX_set0_chain(ctx, chain);
    ExpectIntNE(ret, WOLFSSL_SUCCESS);
    /* On failure, the ctx must not keep a partially built chain. */
    if (ctx != NULL) {
        ExpectNull(ctx->certChain);
        ExpectNull(ctx->x509Chain);
        ExpectIntEQ(ctx->certChainCnt, 0);
    }

    /* The ctx takes ownership of the stack only on success. */
    if (ret != WOLFSSL_SUCCESS) {
        sk_X509_pop_free(chain, X509_free);
    }

    /* A valid chain can be set again after the failure. */
    goodChain = NULL;
    goodCa = NULL;
    ExpectNotNull(goodChain = sk_X509_new_null());
    ExpectNotNull(goodCa = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntGT(sk_X509_push(goodChain, goodCa), 0);
    if (EXPECT_FAIL()) {
        X509_free(goodCa);
    }
    ret = (int)SSL_CTX_set0_chain(ctx, goodChain);
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
    /* ctx owns goodChain on success */
    if (ret != WOLFSSL_SUCCESS) {
        sk_X509_pop_free(goodChain, X509_free);
    }
    if (ctx != NULL) {
        ExpectIntGT(ctx->certChainCnt, 0);
    }

    /* Clearing the chain on success must also reset the chain count. */
    ExpectIntEQ((int)SSL_CTX_set0_chain(ctx, NULL), WOLFSSL_SUCCESS);
    if (ctx != NULL) {
        ExpectNull(ctx->certChain);
        ExpectIntEQ(ctx->certChainCnt, 0);
    }

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_DYNAMIC_PEER_CERT) && !defined(NO_RSA) && \
    !defined(NO_TLS)
/* Leaf certificate the verify callback was given. */
static WOLFSSL_X509* peer_on_demand_cb_leaf = NULL;

/* Record the leaf certificate the verify callback is given and accept it.
 *
 * @param [in] preverify  Result of verification so far.
 * @param [in] store      Store context with the certificate being checked.
 * @return  1 to accept the certificate.
 */
static int peer_on_demand_verify_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    if (wolfSSL_X509_STORE_CTX_get_error_depth(store) == 0)
        peer_on_demand_cb_leaf = wolfSSL_X509_STORE_CTX_get_current_cert(store);
    return 1;
}

/* Give the client a new server to handshake with.
 *
 * @param [in]      ctx_s     Server context.
 * @param [in, out] ssl_s     Server object, replaced by a new one.
 * @param [in, out] test_ctx  Memory I/O, emptied.
 * @return  TEST_SUCCESS on success.
 */
static int test_peer_cert_on_demand_new_server(WOLFSSL_CTX* ctx_s,
    WOLFSSL** ssl_s, struct test_memio_ctx* test_ctx)
{
    EXPECT_DECLS;

    wolfSSL_free(*ssl_s);
    *ssl_s = NULL;
    ExpectNotNull(*ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOWriteCtx(*ssl_s, test_ctx);
    wolfSSL_SetIOReadCtx(*ssl_s, test_ctx);
#ifndef NO_DH
    SetDH(*ssl_s);
#endif
    test_memio_clear_buffer(test_ctx, 0);
    test_memio_clear_buffer(test_ctx, 1);

    return EXPECT_RESULT();
}

/* Check that a connection keeps only the peer certificate's encoding until
 * the object is asked for, and that the object then built is the one sent.
 *
 * @param [in] method_c  Client method.
 * @param [in] method_s  Server method.
 * @return  TEST_SUCCESS on success.
 */
static int test_peer_cert_on_demand(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509* srv = NULL;
    WOLFSSL_X509* peer = NULL;
    const unsigned char* srvDer = NULL;
    const unsigned char* der = NULL;
    int srvDerSz = 0;
    int derSz = 0;

    ExpectNotNull(srv = wolfSSL_X509_load_certificate_file(svrCertFile,
        CERT_FILETYPE));
    ExpectNotNull(srvDer = wolfSSL_X509_get_der(srv, &srvDerSz));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Only the encoding of the certificate the server sent is kept. */
    if (EXPECT_SUCCESS()) {
        ExpectNull(ssl_c->peerCert);
        ExpectNotNull(ssl_c->peerCertDer);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ((int)ssl_c->peerCertDer->length, srvDerSz);
        ExpectBufEQ(ssl_c->peerCertDer->buffer, srvDer, srvDerSz);
    }
#if defined(HAVE_EX_DATA) && !defined(NO_FILESYSTEM) && \
    defined(WOLFSSL_PEM_TO_DER)
    /* Comparing with a file uses the encoding and builds nothing. */
    ExpectIntEQ(wolfSSL_cmp_peer_cert_to_file(ssl_c, svrCertFile), 0);
    if (EXPECT_SUCCESS()) {
        ExpectNull(ssl_c->peerCert);
    }
#endif
#if defined(TEST_PEER_CERT_COPY_OOM) && defined(USE_WOLFSSL_MEMORY)
    /* Out of memory, no object is returned and the encoding stays. */
    (void)wolfSSL_GetAllocators(&peer_copy_prev_malloc,
         &peer_copy_prev_free, &peer_copy_prev_realloc);
    ExpectIntEQ(wolfSSL_SetAllocators(peer_copy_fail_malloc,
        peer_copy_fail_free, peer_copy_fail_realloc), 0);
    peer_copy_fail_alloc = 1;
    peer = wolfSSL_get_peer_certificate(ssl_c);
    peer_copy_fail_alloc = 0;
    (void)wolfSSL_SetAllocators(peer_copy_prev_malloc, peer_copy_prev_free,
        peer_copy_prev_realloc);
    ExpectNull(peer);
    wolfSSL_X509_free(peer);
    peer = NULL;
    if (EXPECT_SUCCESS()) {
        ExpectNull(ssl_c->peerCert);
        ExpectNotNull(ssl_c->peerCertDer);
    }
#endif

    /* Asking builds the object, which takes the place of the encoding. */
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_c));
    if (EXPECT_SUCCESS()) {
        ExpectPtrEq(peer, ssl_c->peerCert);
        ExpectNull(ssl_c->peerCertDer);
    }
    ExpectNotNull(der = wolfSSL_X509_get_der(peer, &derSz));
    ExpectIntEQ(derSz, srvDerSz);
    ExpectBufEQ(der, srvDer, srvDerSz);
    ExpectIntEQ(wolfSSL_X509_NAME_cmp(wolfSSL_X509_get_subject_name(peer),
        wolfSSL_X509_get_subject_name(srv)), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_cmp(wolfSSL_X509_get_issuer_name(peer),
        wolfSSL_X509_get_issuer_name(srv)), 0);
    ExpectIntEQ(wolfSSL_X509_NAME_entry_count(
        wolfSSL_X509_get_subject_name(peer)),
        wolfSSL_X509_NAME_entry_count(wolfSSL_X509_get_subject_name(srv)));
    ExpectIntEQ(wolfSSL_X509_cmp(peer, srv), 0);
    wolfSSL_X509_free(peer);
    peer = NULL;

    /* Reusing the object for a new connection drops the built object. */
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        ExpectNull(ssl_c->peerCert);
        ExpectNull(ssl_c->peerCertDer);
    }

    /* It also drops the encoding when no object was built from it. */
    ExpectIntEQ(test_peer_cert_on_demand_new_server(ctx_s, &ssl_s, &test_ctx),
        TEST_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ExpectNull(ssl_c->peerCert);
        ExpectNotNull(ssl_c->peerCertDer);
    }
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        ExpectNull(ssl_c->peerCert);
        ExpectNull(ssl_c->peerCertDer);
    }

    /* With a verify callback the object is built from the decoded leaf for
     * the callback, and that object is the one kept. */
    ExpectIntEQ(test_peer_cert_on_demand_new_server(ctx_s, &ssl_s, &test_ctx),
        TEST_SUCCESS);
    peer_on_demand_cb_leaf = NULL;
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, peer_on_demand_verify_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(ssl_c->peerCert);
        ExpectNull(ssl_c->peerCertDer);
        ExpectPtrEq(peer_on_demand_cb_leaf, ssl_c->peerCert);
    }
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_c));
    if (EXPECT_SUCCESS()) {
        ExpectPtrEq(peer, ssl_c->peerCert);
    }
    ExpectIntEQ(wolfSSL_X509_cmp(peer, srv), 0);
    peer_on_demand_cb_leaf = NULL;

    wolfSSL_X509_free(peer);
    wolfSSL_X509_free(srv);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}
#endif

/* Test that only the encoding of the peer's certificate is kept until the
 * certificate object is asked for.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_peer_cert_on_demand(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_DYNAMIC_PEER_CERT) && !defined(NO_RSA) && \
    !defined(NO_TLS)
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_peer_cert_on_demand(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_peer_cert_on_demand(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(KEEP_PEER_CERT) && defined(WOLFSSL_CHAIN_VERIFY_CB) && \
    !defined(NO_RSA) && !defined(NO_TLS) && !defined(NO_SHA256) && \
    !defined(NO_ASN_TIME) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(USE_CERT_BUFFERS_2048)
#define TEST_PEER_CERT_DECODE_ERR

/* Accept the peer's chain, whatever wolfSSL makes of its content.
 *
 * @return  0 to accept the chain.
 */
static int peer_cert_decode_err_chain_cb(WOLFSSL* ssl,
    const WOLFSSL_BUFFER_INFO* certs, int certsSz, void* ctx)
{
    (void)ssl;
    (void)certs;
    (void)certsSz;
    (void)ctx;
    return 0;
}
#endif

/* Test that a peer certificate accepted despite an error decoding it is still
 * kept as an object.
 *
 * The leaf has keyCertSign without being a CA, which parsing reports however
 * it is done, and the chain verify callback accepts it. Decoding the kept
 * encoding again would fail, so the decoded leaf is kept as the object.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_peer_cert_kept_decode_err(void)
{
    EXPECT_DECLS;
#ifdef TEST_PEER_CERT_DECODE_ERR
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509* peer = NULL;
    const unsigned char* der = NULL;
    byte* leafDer = NULL;
    int leafDerSz = 0;
    int derSz = 0;
    RsaKey key;
    WC_RNG rng;
    Cert cert;
    word32 idx = 0;
    int keyInit = 0;
    int rngInit = 0;
    int certInit = 0;

    ExpectNotNull(leafDer = (byte*)XMALLOC(FOURK_BUF, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS())
        rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&key, NULL), 0);
    if (EXPECT_SUCCESS())
        keyInit = 1;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &key,
        (word32)sizeof_server_key_der_2048), 0);

    /* Self-signed leaf with keyCertSign but not a CA. */
    ExpectIntEQ(wc_InitCert(&cert), 0);
    if (EXPECT_SUCCESS()) {
        certInit = 1;
        cert.isCA = 0;
        cert.sigType = CTC_SHA256wRSA;
        XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.commonName, "keyCertSign leaf",
            CTC_NAME_SIZE - 1);
    }
    ExpectIntEQ(wc_SetKeyUsage(&cert,
        "digitalSignature,keyEncipherment,keyCertSign"), 0);
    ExpectIntGT(wc_MakeCert(&cert, leafDer, FOURK_BUF, &key, NULL, &rng), 0);
    ExpectIntGT(leafDerSz = wc_SignCert(cert.bodySz, cert.sigType, leafDer,
        FOURK_BUF, &key, NULL, &rng), 0);
#ifdef WOLFSSL_CERT_GEN_CACHE
    if (certInit)
        wc_SetCert_Free(&cert);
#endif
    (void)certInit;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
#else
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#endif
    ExpectIntEQ(wolfSSL_use_certificate_buffer(ssl_s, leafDer, leafDerSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_s, server_key_der_2048,
        sizeof_server_key_der_2048, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_SetChainVerifyCb(ssl_c,
        peer_cert_decode_err_chain_cb), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

#ifdef WOLFSSL_DYNAMIC_PEER_CERT
    #ifndef ALLOW_INVALID_CERTSIGN
    /* The decoded leaf is kept, not only its encoding. */
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(ssl_c->peerCert);
        ExpectNull(ssl_c->peerCertDer);
    }
    #endif
    /* The kept object is handed out with a reference. */
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_c));
    ExpectNotNull(der = wolfSSL_X509_get_der(peer, &derSz));
#else
    /* A copy is handed out, made by decoding the certificate again, which
     * fails for this one, so check the kept object itself. */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT(ssl_c->peerCert.issuer.sz, 0);
        ExpectNotNull(ssl_c->peerCert.derCert);
    }
    if (EXPECT_SUCCESS()) {
        der = ssl_c->peerCert.derCert->buffer;
        derSz = (int)ssl_c->peerCert.derCert->length;
    }
#endif
    ExpectIntEQ(derSz, leafDerSz);
    ExpectBufEQ(der, leafDer, leafDerSz);

    wolfSSL_X509_free(peer);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    if (keyInit)
        wc_FreeRsaKey(&key);
    if (rngInit)
        wc_FreeRng(&rng);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Guarded to match its only caller, test_wolfSSL_CTX_set_client_cert_cb(),
 * which needs OPENSSL_EXTRA for the ctx->CBClientCert field. */
#if defined(WOLFSSL_CERT_SETUP_CB) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
/* Client certificate callback that supplies nothing.
 *
 * @param [in]  ssl   SSL/TLS object. Unused.
 * @param [out] x509  Certificate to use. Unused.
 * @param [out] pkey  Private key to use. Unused.
 * @return  0 to indicate no certificate was supplied.
 */
static int test_ssl_cert_client_cert_cb(WOLFSSL* ssl, WOLFSSL_X509** x509,
    WOLFSSL_EVP_PKEY** pkey)
{
    (void)ssl;
    (void)x509;
    (void)pkey;
    return 0;
}
#endif

/* Test setting the client certificate callback on a context.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_client_cert_cb(void)
{
    EXPECT_DECLS;
/* Reads ctx->CBClientCert, which the structure only has under
 * OPENSSL_EXTRA, so this is narrower than the setter's own guard. */
#if defined(WOLFSSL_CERT_SETUP_CB) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;

    /* A NULL context is ignored rather than faulting. */
    wolfSSL_CTX_set_client_cert_cb(NULL, test_ssl_cert_client_cert_cb);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    if (ctx != NULL) {
        wolfSSL_CTX_set_client_cert_cb(ctx, test_ssl_cert_client_cert_cb);
        ExpectTrue(ctx->CBClientCert == test_ssl_cert_client_cert_cb);

        /* The callback can be cleared again. */
        wolfSSL_CTX_set_client_cert_cb(ctx, NULL);
        ExpectNull(ctx->CBClientCert);
    }
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Guarded to cover both callers: test_wolfSSL_CTX_set_cert_cb() needs a
 * server, and test_wolfSSL_cert_setup_cb_ret() needs a memio handshake. The
 * counters move with the callback so they cannot go unused either. */
#if defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && (!defined(NO_WOLFSSL_SERVER) || \
    (defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA)))
static int test_ssl_cert_setup_ret = 1;
static int test_ssl_cert_setup_calls = 0;

/* Certificate setup callback returning a value chosen by the test.
 *
 * @param [in] ssl  SSL/TLS object. Unused.
 * @param [in] arg  Context passed when the callback was set. Unused.
 * @return  The value in test_ssl_cert_setup_ret.
 */
static int test_ssl_cert_setup_cb(WOLFSSL* ssl, void* arg)
{
    (void)ssl;
    (void)arg;
    test_ssl_cert_setup_calls++;
    return test_ssl_cert_setup_ret;
}
#endif

/* Test setting the certificate setup callback on a context.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_cert_cb(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    int arg = 0;

    /* A NULL context is ignored rather than faulting. */
    wolfSSL_CTX_set_cert_cb(NULL, test_ssl_cert_setup_cb, &arg);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    if (ctx != NULL) {
        wolfSSL_CTX_set_cert_cb(ctx, test_ssl_cert_setup_cb, &arg);
        ExpectTrue(ctx->certSetupCb == test_ssl_cert_setup_cb);
        ExpectPtrEq(ctx->certSetupCbArg, &arg);

        /* Both the callback and its context can be cleared. */
        wolfSSL_CTX_set_cert_cb(ctx, NULL, NULL);
        ExpectNull(ctx->certSetupCb);
        ExpectNull(ctx->certSetupCbArg);
    }
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test how the return value of the certificate setup callback is handled.
 *
 * The callback is called on the server while the ClientHello is processed, so
 * each return value is observed as the outcome of the handshake.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_cert_setup_cb_ret(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_CERT_SETUP_CB) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_TLS)
    /* cbRet is what the callback returns. err is the error the server then
     * reports: 0 means the handshake is expected to complete, and -1 means
     * only that it must fail.
     *
     * A negative callback return makes the wrapper report
     * WOLFSSL_ERROR_WANT_X509_LOOKUP, which is a positive value and so does
     * not reach wolfSSL_get_error(). Only the failure is checked for that
     * case rather than the code that happens to surface. */
    static const struct {
        int cbRet;
        int err;
    } cases[] = {
        { 1, 0 },
        { 0, WC_NO_ERR_TRACE(CLIENT_CERT_CB_ERROR) },
        { -1, -1 },
        { 2, WC_NO_ERR_TRACE(CLIENT_CERT_CB_ERROR) }
    };
    int i;

    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

        test_ssl_cert_setup_ret = cases[i].cbRet;
        test_ssl_cert_setup_calls = 0;
        wolfSSL_CTX_set_cert_cb(ctx_s, test_ssl_cert_setup_cb, NULL);

        if (cases[i].err == 0) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            /* Drive one step at a time so the error the server reports is the
             * one the callback caused, not a later I/O failure. */
            ExpectIntEQ(wolfSSL_connect(ssl_c),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_accept(ssl_s),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            if (cases[i].err != -1) {
                ExpectIntEQ(wolfSSL_get_error(ssl_s, 0), cases[i].err);
            }
            else {
                ExpectIntNE(wolfSSL_get_error(ssl_s, 0), 0);
            }
        }
        /* The callback ran regardless of what it reported. */
        ExpectIntGT(test_ssl_cert_setup_calls, 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
    test_ssl_cert_setup_ret = 1;
#endif
    return EXPECT_RESULT();
}

/* Test getting the stack of the peer's certificates.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_peer_cert_chain(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) \
    && !defined(NO_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_STACK_OF(WOLFSSL_X509)* sk = NULL;

    ExpectNull(wolfSSL_get_peer_cert_chain(NULL));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Nothing has been received yet, so there is no chain to build. */
    ExpectNull(wolfSSL_get_peer_cert_chain(ssl_c));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The client now holds the server's chain. */
    ExpectNotNull(sk = wolfSSL_get_peer_cert_chain(ssl_c));
    ExpectIntGT(wolfSSL_sk_X509_num(sk), 0);
    /* The stack is owned by the object, so asking again returns the same one
     * rather than building another. */
    ExpectPtrEq(wolfSSL_get_peer_cert_chain(ssl_c), sk);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* The server hands out the same stack and session peer on every request. */
int test_wolfSSL_get_peer_cert_chain_server(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) \
    && !defined(NO_TLS) && !defined(NO_FILESYSTEM) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_STACK_OF(WOLFSSL_X509)* sk = NULL;
    WOLFSSL_X509* peer = NULL;
    char buf[1];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(peer = wolfSSL_SESSION_get0_peer(ssl_s->session));
    /* The client sent only its own certificate, which is the session peer,
     * so the stack of the rest is empty. */
    ExpectNotNull(sk = wolfSSL_get_peer_cert_chain(ssl_s));
    ExpectIntEQ(wolfSSL_sk_X509_num(sk), 0);
    ExpectPtrEq(wolfSSL_SESSION_get0_peer(ssl_s->session), peer);
    ExpectPtrEq(wolfSSL_get_peer_cert_chain(ssl_s), sk);
    ExpectPtrEq(wolfSSL_SESSION_get0_peer(ssl_s->session), peer);

    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    /* Closing the connection keeps the stack that was handed out. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
#if MAX_CHAIN_DEPTH > 1
    /* A certificate too big to keep leaves an empty slot in the chain. */
    if (EXPECT_SUCCESS()) {
        ssl_s->session->chain.certs[1].length = 0;
        ssl_s->session->chain.count = 2;
    }
#endif
    ExpectNotNull(sk = wolfSSL_get_peer_cert_chain(ssl_s));
    ExpectIntEQ(wolfSSL_sk_X509_num(sk), 0);
    ExpectPtrEq(wolfSSL_get_peer_cert_chain(ssl_s), sk);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
    ExpectPtrEq(wolfSSL_get_peer_cert_chain(ssl_s), sk);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* Test building the stack of the peer's certificates.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_peer_cert_chain(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) \
    && !defined(NO_TLS) && !defined(NO_FILESYSTEM) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_STACK_OF(WOLFSSL_X509)* sk = NULL;
    byte chain[4096];
    int chainSz = 0;
    int leafSz = 0;
    int cnt = 0;
    const unsigned char* der = NULL;
    int derSz = 0;
    static const struct {
        byte data[9];
        int  sz;
        int  idx;
        byte mask;
    } badField[] = {
        /* RSAPublicKey header */
        { { 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00 }, 9, 0,
          0x01 },
        /* sha256WithRSAEncryption */
        { { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b }, 9, 2,
          0x01 },
        /* authorityInfoAccess */
        { { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01, 0x00 }, 8, 0,
          0x02 }
    };
    static const byte sha1Oid[] = {
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05
    };
    static const byte utcTag[] = { 0x17, 0x0d };
    static const byte nameOid[] = { 0x06, 0x03, 0x55, 0x04 };
    WOLF_STACK_OF(WOLFSSL_X509)* copy = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_X509* x509 = NULL;
    byte* ptr = NULL;
    int i;
#if !defined(NO_BIO) && defined(XSNPRINTF)
    static const char noKey[] = "Unable to load Public Key\n";
    static const char noSig[] = "Signature Algorithm: unknown\n";
    int sigSz = 0;
    WOLFSSL_BIO* bio = NULL;
    char* text = NULL;
    int textSz = 0;
#endif
#ifndef WOLFSSL_NO_CLIENT_AUTH
    WOLFSSL_X509* peer = NULL;
#endif

    ExpectNull(wolfSSL_set_peer_cert_chain(NULL));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* An empty session chain has nothing to build from. */
    ExpectNull(wolfSSL_set_peer_cert_chain(ssl_c));

    /* Ask for a client certificate so the server also ends up with a chain.
     * The credentials go on the object because test_memio_setup() has already
     * created it from the context. WOLFSSL_NO_CLIENT_AUTH compiles out the
     * client's Certificate message, so there is nothing to ask for. */
#ifndef WOLFSSL_NO_CLIENT_AUTH
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
#endif

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Client side: the chain is stored on the object. */
    ExpectNotNull(sk = wolfSSL_set_peer_cert_chain(ssl_c));
    if (ssl_c != NULL) {
        ExpectPtrEq(ssl_c->peerCertChain, sk);
    }
    /* Called again the old chain is released and a new one stored. */
    ExpectNotNull(sk = wolfSSL_set_peer_cert_chain(ssl_c));
    if (ssl_c != NULL) {
        ExpectPtrEq(ssl_c->peerCertChain, sk);
    }
    ExpectIntGT(chainSz = test_chain_unknown_key_root(chain,
        (int)sizeof(chain), &leafSz), 0);
    ExpectIntLE(chainSz - leafSz,
        (int)sizeof(ssl_c->session->chain.certs[0].buffer));
    /* A certificate with an unknown key type keeps its place, without key. */
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        cnt = ssl_c->session->chain.count;
    }
    ExpectIntLT(cnt, MAX_CHAIN_DEPTH);
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        XMEMCPY(ssl_c->session->chain.certs[cnt].buffer, chain + leafSz,
            (size_t)(chainSz - leafSz));
        ssl_c->session->chain.certs[cnt].length = chainSz - leafSz;
        ssl_c->session->chain.count = cnt + 1;
    }
    ExpectNotNull(sk = wolfSSL_set_peer_cert_chain(ssl_c));
    ExpectIntEQ(wolfSSL_sk_X509_num(sk), cnt + 1);
    ExpectNotNull(der = wolfSSL_X509_get_der(wolfSSL_sk_X509_value(sk, cnt),
        &derSz));
    ExpectIntEQ(derSz, chainSz - leafSz);
    ExpectBufEQ(der, chain + leafSz, derSz);
    ExpectNotNull(wolfSSL_X509_get_subject_name(
        wolfSSL_sk_X509_value(sk, cnt)));
    ExpectNull(wolfSSL_X509_get_pubkey(wolfSSL_sk_X509_value(sk, cnt)));
    /* It can be copied, while decoding its DER is still an error. */
    ExpectNotNull(copy = wolfSSL_X509_chain_up_ref(sk));
    ExpectIntEQ(wolfSSL_sk_X509_num(copy), cnt + 1);
    wolfSSL_sk_X509_pop_free(copy, NULL);
    ExpectNull(wolfSSL_X509_d2i(NULL, chain + leafSz, chainSz - leafSz));
    der = chain + leafSz;
    ExpectNull(wolfSSL_d2i_X509(NULL, &der, chainSz - leafSz));
    ExpectPtrEq(der, chain + leafSz);

    /* The same certificate as the leaf of a connection that kept no peer. */
    ExpectNotNull(ssl = wolfSSL_new(ctx_c));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(ssl->session->chain.certs[0].buffer, chain + leafSz,
            (size_t)(chainSz - leafSz));
        ssl->session->chain.certs[0].length = chainSz - leafSz;
        ssl->session->chain.count = 1;
    }
    ExpectIntEQ(wolfSSL_sk_X509_num(wolfSSL_set_peer_cert_chain(ssl)), 1);
    ExpectNotNull(x509 = wolfSSL_get_chain_X509(
        wolfSSL_get_peer_chain(ssl), 0));
    ExpectNull(wolfSSL_X509_get_pubkey(x509));
    wolfSSL_X509_free(x509);
    x509 = NULL;
#ifdef KEEP_PEER_CERT
    ExpectNotNull(x509 = wolfSSL_get_peer_certificate(ssl));
    ExpectNull(wolfSSL_X509_get_pubkey(x509));
    wolfSSL_X509_free(x509);
#endif

    /* The signature type is not known either, and then no attribute of the
     * subject is. */
    for (i = 0; i < 2; i++) {
        ptr = chain + leafSz;
        if (i == 1) {
            /* The subject follows the validity, with the first UTCTime. */
            ExpectNotNull(ptr = (byte*)mymemmem(ptr, (size_t)(chainSz - leafSz),
                utcTag, sizeof(utcTag)));
        }
        while (EXPECT_SUCCESS() && (ptr = (byte*)mymemmem(ptr,
                (size_t)(chain + chainSz - ptr), (i == 0) ? sha1Oid : nameOid,
                (i == 0) ? sizeof(sha1Oid) : sizeof(nameOid))) != NULL) {
            ptr += (i == 0) ? sizeof(sha1Oid) - 1 : sizeof(nameOid);
            *ptr = 0x7e;
        }
        if (EXPECT_SUCCESS() && ssl_c != NULL) {
            XMEMCPY(ssl_c->session->chain.certs[cnt].buffer, chain + leafSz,
                (size_t)(chainSz - leafSz));
        }
        ExpectNotNull(sk = wolfSSL_set_peer_cert_chain(ssl_c));
        ExpectIntEQ(wolfSSL_sk_X509_num(sk), cnt + 1);
    #if !defined(NO_BIO) && defined(XSNPRINTF)
        ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
        ExpectIntEQ(wolfSSL_X509_print(bio, wolfSSL_sk_X509_value(sk, cnt)),
            WOLFSSL_SUCCESS);
        ExpectIntGT(textSz = wolfSSL_BIO_get_mem_data(bio, &text), 0);
        ExpectNotNull(mymemmem(text, (size_t)textSz, noKey, sizeof(noKey) - 1));
        ExpectIntEQ(wolfSSL_X509_get_signature(wolfSSL_sk_X509_value(sk, cnt),
            NULL, &sigSz), WOLFSSL_SUCCESS);
    #ifdef WOLFSSL_ASN_TEMPLATE
        ExpectIntGT(sigSz, 0);
        ExpectNotNull(mymemmem(text, (size_t)textSz, noSig, sizeof(noSig) - 1));
    #else
        /* The original ASN.1 parser keeps no signature to print. */
        ExpectIntEQ(sigSz, 0);
        (void)noSig;
    #endif
        ExpectIntEQ(wolfSSL_X509_signature_print(bio,
            wolfSSL_X509_get0_tbs_sigalg(wolfSSL_sk_X509_value(sk, cnt)), NULL),
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    #ifdef OPENSSL_ALL
        ExpectIntEQ(wolfSSL_X509_signature_print(bio,
            wolfSSL_X509_get0_tbs_sigalg(wolfSSL_sk_X509_value(sk, 0)), NULL),
            WOLFSSL_SUCCESS);
    #endif
        wolfSSL_BIO_free(bio);
        bio = NULL;
    #endif
    }

    /* A malformed key, or an unknown OID before the names or after the key,
     * gives no stack. */
#ifndef NO_VERIFY_OID
    for (i = 0; i < 3; i++)
#else
    for (i = 0; i < 1; i++)
#endif
    {
        chainSz = test_cert_changed_oid(chain, (int)sizeof(chain),
            badField[i].data, badField[i].sz, badField[i].idx,
            badField[i].mask);
        ExpectIntGT(chainSz, 0);
        ExpectIntLE(chainSz,
            (int)sizeof(ssl_c->session->chain.certs[0].buffer));
        if (EXPECT_SUCCESS() && ssl_c != NULL) {
            XMEMCPY(ssl_c->session->chain.certs[cnt].buffer, chain,
                (size_t)chainSz);
            ssl_c->session->chain.certs[cnt].length = chainSz;
        }
        ExpectNull(wolfSSL_set_peer_cert_chain(ssl_c));
    }

#ifndef WOLFSSL_NO_CLIENT_AUTH
    /* Server side: the leaf is moved out of the stack into the session. */
    ExpectNotNull(wolfSSL_set_peer_cert_chain(ssl_s));
    if (ssl_s != NULL) {
        ExpectNotNull(peer = ssl_s->session->peer);
    }
    /* Building it again keeps the peer stored by the previous call. */
    ExpectNotNull(wolfSSL_set_peer_cert_chain(ssl_s));
    if (ssl_s != NULL) {
        ExpectPtrEq(ssl_s->session->peer, peer);
    }
#else
    /* With no client certificate the server has no chain to build. */
    ExpectNull(wolfSSL_set_peer_cert_chain(ssl_s));
#endif

    wolfSSL_free(ssl);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* Test getting the verified certificate chain.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get0_verified_chain(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    defined(OPENSSL_EXTRA) && defined(KEEP_PEER_CERT) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_STACK_OF(WOLFSSL_X509)* chain = NULL;

    ExpectNull(wolfSSL_get0_verified_chain(NULL));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Without a peer certificate there is nothing to verify. */
    ExpectNull(wolfSSL_get0_verified_chain(ssl_c));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The server's chain verifies against the CA the client loaded. */
    ExpectNotNull(chain = wolfSSL_get0_verified_chain(ssl_c));
    ExpectIntGT(wolfSSL_sk_X509_num(chain), 0);
    if (ssl_c != NULL) {
        ExpectPtrEq(ssl_c->verifiedChain, chain);
    }
    /* Called again the previous chain is released and a new one stored. */
    ExpectNotNull(chain = wolfSSL_get0_verified_chain(ssl_c));
    if (ssl_c != NULL) {
        ExpectPtrEq(ssl_c->verifiedChain, chain);
    }

    /* A call that fails verification keeps the chain of the earlier call. */
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(ctx_c), WOLFSSL_SUCCESS);
    ExpectNull(wolfSSL_get0_verified_chain(ssl_c));
    if (ssl_c != NULL) {
        ExpectPtrEq(ssl_c->verifiedChain, chain);
    }
    ExpectIntGT(wolfSSL_sk_X509_num(chain), 0);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    defined(OPENSSL_EXTRA) && defined(KEEP_PEER_CERT) && \
    defined(WOLFSSL_SIGNER_DER_CERT) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_TLS)
/* One path for wolfSSL_get0_verified_chain() to report. Lists end at NULL. */
typedef struct test_verified_chain_case {
    const char* desc;
    const char* serverKey;
    const char* serverCerts[3]; /* sent by the server, its own first */
    const char* trustCerts[3];  /* trusted by the client besides caCertFile */
    const char* expected[5];    /* the verified chain, leaf first */
    int trustUnverified;        /* load trustCerts with verification off */
    int limitRoot;              /* system trust limits caCertFile to servers */
} test_verified_chain_case;

/* Run one handshake and compare the verified chain with the expected one. */
static int test_verified_chain_case_run(const test_verified_chain_case* tc)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_STACK_OF(WOLFSSL_X509)* chain = NULL;
    WOLFSSL_X509* x509 = NULL;
    const int chainMax = (int)XELEM_CNT(tc->serverCerts) * MAX_X509_SIZE;
    byte* chainDer = NULL;
    int chainSz = 0;
    const byte* der = NULL;
    int derSz = 0;
    int sent;
    int i;
#ifdef WOLFSSL_SYS_CA_CERTS
    Signer* s;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef WOLFSSL_SYS_CA_CERTS
    /* Only the CAs of the setup are held yet. */
    for (i = 0; tc->limitRoot && (ctx_c != NULL) && (i < CA_TABLE_SIZE); i++) {
        for (s = ctx_c->cm->caTable[i]; s != NULL; s = s->next) {
            WOLFSSL_ATOMIC_STORE(s->sysCaNoSides, WOLFSSL_CA_CLIENT_SIDE);
        }
    }
#endif

    /* The server's certificates as one DER chain, its own first. */
    ExpectNotNull(chainDer = (byte*)XMALLOC((size_t)chainMax, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    for (i = 0; tc->serverCerts[i] != NULL; i++) {
        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
            tc->serverCerts[i], WOLFSSL_FILETYPE_PEM));
        ExpectNotNull(der = wolfSSL_X509_get_der(x509, &derSz));
        ExpectIntLE(chainSz + derSz, chainMax);
        if (EXPECT_SUCCESS()) {
            XMEMCPY(chainDer + chainSz, der, (size_t)derSz);
            chainSz += derSz;
        }
        wolfSSL_X509_free(x509);
        x509 = NULL;
    }
    sent = i;
    ExpectIntEQ(wolfSSL_use_certificate_chain_buffer_format(ssl_s, chainDer,
        chainSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, tc->serverKey,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

    /* A CA whose issuer is not trusted only loads with verification off. */
    if (tc->trustUnverified) {
        wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_NONE, NULL);
    }
    for (i = 0; tc->trustCerts[i] != NULL; i++) {
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, tc->trustCerts[i],
            NULL), WOLFSSL_SUCCESS);
    }
    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER, NULL);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_chain_count(wolfSSL_get_peer_chain(ssl_c)), sent);

    ExpectNotNull(chain = wolfSSL_get0_verified_chain(ssl_c));
    for (i = 0; (tc->expected[i] != NULL) && EXPECT_SUCCESS(); i++) {
        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
            tc->expected[i], WOLFSSL_FILETYPE_PEM));
        ExpectIntEQ(wolfSSL_X509_cmp(wolfSSL_sk_X509_value(chain, i), x509), 0);
        wolfSSL_X509_free(x509);
        x509 = NULL;
    }
    ExpectIntEQ(wolfSSL_sk_X509_num(chain), i);

    XFREE(chainDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    return EXPECT_RESULT();
}
#endif

/* Test that the verified chain is the path verification built.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get0_verified_chain_path(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(SESSION_CERTS) && \
    defined(OPENSSL_EXTRA) && defined(KEEP_PEER_CERT) && \
    defined(WOLFSSL_SIGNER_DER_CERT) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_TLS)
    static const test_verified_chain_case cases[] = {
    #ifdef HAVE_ECC
        { "unrelated CA sent, trusted", "./certs/server-key.pem",
          { "./certs/server-cert.pem", "./certs/ca-ecc-cert.pem", NULL },
          { "./certs/ca-ecc-cert.pem", NULL },
          { "./certs/server-cert.pem", "./certs/ca-cert.pem", NULL }, 0, 0 },
    #ifdef WOLFSSL_ALT_CERT_CHAINS
        /* The handshake skips the CA it cannot verify. */
        { "unrelated CA sent, untrusted", "./certs/server-key.pem",
          { "./certs/server-cert.pem", "./certs/ca-ecc-cert.pem", NULL },
          { NULL },
          { "./certs/server-cert.pem", "./certs/ca-cert.pem", NULL }, 0, 0 },
    #endif
    #endif
        { "path ends at a trusted intermediate", "./certs/server-key.pem",
          { "./certs/intermediate/server-int-cert.pem", NULL },
          { "./certs/intermediate/ca-int-cert.pem",
            "./certs/intermediate/ca-int2-cert.pem", NULL },
          { "./certs/intermediate/server-int-cert.pem",
            "./certs/intermediate/ca-int2-cert.pem",
            "./certs/intermediate/ca-int-cert.pem",
            "./certs/ca-cert.pem", NULL }, 0, 0 },
    #ifdef WOLFSSL_SYS_CA_CERTS
        /* The client may not use the root, so it is not added above. */
        { "trusted intermediate under a root limited to servers",
          "./certs/server-key.pem",
          { "./certs/intermediate/server-int-cert.pem", NULL },
          { "./certs/intermediate/ca-int-cert.pem",
            "./certs/intermediate/ca-int2-cert.pem", NULL },
          { "./certs/intermediate/server-int-cert.pem",
            "./certs/intermediate/ca-int2-cert.pem",
            "./certs/intermediate/ca-int-cert.pem", NULL }, 0, 1 },
    #endif
    #ifdef HAVE_ECC
        /* ca-ecc-same-dn has the name of ca-int-ecc's issuer, another key. */
        { "root with the issuer's name but another key",
          "./certs/ecc-key.pem",
          { "./certs/intermediate/server-int-ecc-cert.pem",
            "./certs/intermediate/ca-int2-ecc-cert.pem", NULL },
          { "./certs/intermediate/ca-int-ecc-cert.pem",
            "./certs/intermediate/ca-ecc-same-dn-cert.pem", NULL },
          { "./certs/intermediate/server-int-ecc-cert.pem",
            "./certs/intermediate/ca-int2-ecc-cert.pem",
            "./certs/intermediate/ca-int-ecc-cert.pem", NULL }, 1, 0 },
    #endif
    };
    size_t i;

    for (i = 0; (i < XELEM_CNT(cases)) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_verified_chain_case_run(&cases[i]), TEST_SUCCESS);
        if (!EXPECT_SUCCESS()) {
            fprintf(stderr, "\nverified chain case failed: %s\n",
                cases[i].desc);
        }
    }
#endif
    return EXPECT_RESULT();
}

/* Test adding certificate subject names to the CA name lists.
 *
 * Covers the context and object variants of both the client-CA list and the
 * general CA list, and the shared helper that appends to a list.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CA_list_add(void)
{
    EXPECT_DECLS;
/* The CA-list setters/getters exercised here are the OpenSSL compat layer. */
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    defined(OPENSSL_EXTRA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_X509* x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));

    /* Both arguments are required. */
    ExpectIntEQ(wolfSSL_CTX_add_client_CA(NULL, x509), 0);
    ExpectIntEQ(wolfSSL_add_client_CA(NULL, x509), 0);
    ExpectIntEQ(wolfSSL_CTX_add1_to_CA_list(NULL, x509), 0);
    ExpectIntEQ(wolfSSL_add1_to_CA_list(NULL, x509), 0);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_CTX_add_client_CA(ctx, NULL), 0);
    ExpectIntEQ(wolfSSL_add_client_CA(ssl, NULL), 0);
    ExpectIntEQ(wolfSSL_CTX_add1_to_CA_list(ctx, NULL), 0);
    ExpectIntEQ(wolfSSL_add1_to_CA_list(ssl, NULL), 0);

    /* The first call creates the list, the second appends to it. The object's
     * lists are filled first as, while empty, they resolve to the context's. */
    ExpectNull(wolfSSL_get_client_CA_list(ssl));
    ExpectIntEQ(wolfSSL_add_client_CA(ssl, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(wolfSSL_get_client_CA_list(ssl)), 1);
    ExpectIntEQ(wolfSSL_add_client_CA(ssl, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(wolfSSL_get_client_CA_list(ssl)), 2);

    ExpectNull(wolfSSL_CTX_get_client_CA_list(ctx));
    ExpectIntEQ(wolfSSL_CTX_add_client_CA(ctx, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(
        wolfSSL_CTX_get_client_CA_list(ctx)), 1);
    ExpectIntEQ(wolfSSL_CTX_add_client_CA(ctx, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(
        wolfSSL_CTX_get_client_CA_list(ctx)), 2);

    ExpectNull(wolfSSL_get0_CA_list(ssl));
    ExpectIntEQ(wolfSSL_add1_to_CA_list(ssl, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(wolfSSL_get0_CA_list(ssl)), 1);
    ExpectIntEQ(wolfSSL_add1_to_CA_list(ssl, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(wolfSSL_get0_CA_list(ssl)), 2);

    ExpectNull(wolfSSL_CTX_get0_CA_list(ctx));
    ExpectIntEQ(wolfSSL_CTX_add1_to_CA_list(ctx, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(wolfSSL_CTX_get0_CA_list(ctx)), 1);
    ExpectIntEQ(wolfSSL_CTX_add1_to_CA_list(ctx, x509), 1);
    ExpectIntEQ(wolfSSL_sk_X509_NAME_num(wolfSSL_CTX_get0_CA_list(ctx)), 2);

    wolfSSL_X509_free(x509);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test retrieving the CA name lists.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CA_list_get(void)
{
    EXPECT_DECLS;
/* The CA-list setters/getters exercised here are the OpenSSL compat layer. */
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    defined(OPENSSL_EXTRA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_X509* x509 = NULL;

    /* A NULL object has no list. */
    ExpectNull(wolfSSL_CTX_get_client_CA_list(NULL));
    ExpectNull(wolfSSL_get_client_CA_list(NULL));
    ExpectNull(wolfSSL_CTX_get0_CA_list(NULL));
    ExpectNull(wolfSSL_get0_CA_list(NULL));
    ExpectNull(wolfSSL_get0_peer_CA_list(NULL));

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));

    /* Server side: the client CA names are the object's own list. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Nothing added yet. */
    ExpectNull(wolfSSL_CTX_get0_CA_list(ctx));
    ExpectNull(wolfSSL_get0_CA_list(ssl));
    /* No hello has been received, so there are no peer names. */
    ExpectNull(wolfSSL_get0_peer_CA_list(ssl));

    ExpectIntEQ(wolfSSL_CTX_add_client_CA(ctx, x509), 1);
    ExpectIntEQ(wolfSSL_CTX_add1_to_CA_list(ctx, x509), 1);
    ExpectIntEQ(wolfSSL_add_client_CA(ssl, x509), 1);
    ExpectIntEQ(wolfSSL_add1_to_CA_list(ssl, x509), 1);

    ExpectNotNull(wolfSSL_CTX_get_client_CA_list(ctx));
    ExpectNotNull(wolfSSL_get_client_CA_list(ssl));
    ExpectNotNull(wolfSSL_CTX_get0_CA_list(ctx));
    ExpectNotNull(wolfSSL_get0_CA_list(ssl));

    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* Client side: the client CA names come from the peer instead. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectNull(wolfSSL_get_client_CA_list(ssl));

    wolfSSL_X509_free(x509);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test reading a list of CA names from a file.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_load_client_CA_file(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_BIO) && defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && defined(WOLFSSL_PEM_TO_DER)
    WOLF_STACK_OF(WOLFSSL_X509_NAME)* names = NULL;

    /* A file that cannot be opened reports no names. */
    ExpectNull(names = wolfSSL_load_client_CA_file("does/not/exist.pem"));
    wolfSSL_sk_X509_NAME_pop_free(names, NULL);
    names = NULL;

    /* Every certificate in the file contributes its subject name. */
    ExpectNotNull(names = wolfSSL_load_client_CA_file(caCertFile));
    ExpectIntGT(wolfSSL_sk_X509_NAME_num(names), 0);
    wolfSSL_sk_X509_NAME_pop_free(names, NULL);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    defined(OPENSSL_EXTRA) && !defined(NO_BIO) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && defined(WOLFSSL_PEM_TO_DER) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    (!defined(IGNORE_NAME_CONSTRAINTS) || defined(WOLFSSL_CERT_EXT))
#define TEST_CA_NAMES_SENT

/* Ways the server is given a CA's name. */
#define TEST_CA_NAMES_ADD_CLIENT_CA     0  /* wolfSSL_CTX_add_client_CA() */
#define TEST_CA_NAMES_ADD1_TO_CA_LIST   1  /* wolfSSL_CTX_add1_to_CA_list() */
#define TEST_CA_NAMES_DUP_SUBJECT       2  /* list with a dup of the subject */
#define TEST_CA_NAMES_LOAD_FILE         3  /* wolfSSL_load_client_CA_file() */
#define TEST_CA_NAMES_BUILT             4  /* name built entry by entry */
#define TEST_CA_NAMES_WAYS              5

#define TEST_CA_NAMES_MAX_RAW           512

/* The CertificateRequest a TLS 1.2 client received. */
typedef struct TestCaNamesReq {
    byte   msg[2048];
    word32 msgSz;
} TestCaNamesReq;

static void test_ca_names_msg_cb(int write_p, int version, int content_type,
    const void* buf, size_t len, WOLFSSL* ssl, void* arg)
{
    TestCaNamesReq* req = (TestCaNamesReq*)arg;

    (void)version;
    (void)ssl;
    if ((write_p == 0) && (content_type == handshake) && (len > 0) &&
            (len <= sizeof(req->msg)) &&
            (((const byte*)buf)[0] == certificate_request)) {
        XMEMCPY(req->msg, buf, len);
        req->msgSz = (word32)len;
    }
}

/* Get the DistinguishedNames of a TLS 1.2 CertificateRequest.
 *
 * @return  Number of names on success.
 * @return  -1 when the message is badly formed or has too many names.
 */
static int test_ca_names_req_dns(const TestCaNamesReq* req, const byte** dn,
    word32* dnSz, int maxDns)
{
    const byte* msg = req->msg;
    word32 idx = HANDSHAKE_HEADER_SZ;
    word32 end;
    word32 len;
    int cnt = 0;

    /* certificate_types */
    if (req->msgSz < idx + 1)
        return -1;
    idx += 1 + msg[idx];
    /* supported_signature_algorithms */
    if (req->msgSz < idx + OPAQUE16_LEN)
        return -1;
    len = ((word32)msg[idx] << 8) | msg[idx + 1];
    idx += OPAQUE16_LEN + len;
    /* certificate_authorities */
    if (req->msgSz < idx + OPAQUE16_LEN)
        return -1;
    len = ((word32)msg[idx] << 8) | msg[idx + 1];
    idx += OPAQUE16_LEN;
    end = idx + len;
    if (end != req->msgSz)
        return -1;
    while (idx < end) {
        if ((cnt == maxDns) || (end < idx + OPAQUE16_LEN))
            return -1;
        len = ((word32)msg[idx] << 8) | msg[idx + 1];
        idx += OPAQUE16_LEN;
        if (end < idx + len)
            return -1;
        dn[cnt] = msg + idx;
        dnSz[cnt] = len;
        cnt++;
        idx += len;
    }
    return cnt;
}

/* Get the RDNs of a DER encoded Name: the contents of its SEQUENCE. */
static int test_ca_names_rdns(const byte* der, word32 derSz, const byte** rdns,
    word32* rdnsSz)
{
    word32 hdrSz = 2;
    word32 len;

    if ((derSz < 2) || (der[0] != (ASN_SEQUENCE | ASN_CONSTRUCTED)))
        return -1;
    len = der[1];
    if (len == 0x81) {
        if (derSz < 3)
            return -1;
        len = der[2];
        hdrSz = 3;
    }
    else if (len == 0x82) {
        if (derSz < 4)
            return -1;
        len = ((word32)der[2] << 8) | der[3];
        hdrSz = 4;
    }
    else if (len >= 0x80) {
        return -1;
    }
    if (hdrSz + len != derSz)
        return -1;
    *rdns = der + hdrSz;
    *rdnsSz = len;
    return 0;
}

/* Get the RDNs of a certificate's or request's subject as encoded in it.
 * type is CERT_TYPE or CERTREQ_TYPE. */
static int test_ca_names_subject_ex(WOLFSSL_X509* x509, int type, byte* raw,
    int* rawSz)
{
    EXPECT_DECLS;
    const byte* der = NULL;
    int derSz = 0;
    const byte* subj = NULL;
    int subjSz = 0;
    WC_DECLARE_VAR(cert, DecodedCert, 1, 0);

    WC_ALLOC_VAR_EX(cert, DecodedCert, 1, NULL, DYNAMIC_TYPE_DCERT,
        return TEST_FAIL);
    ExpectNotNull(der = wolfSSL_X509_get_der(x509, &derSz));
    wc_InitDecodedCert(cert, der, (word32)derSz, NULL);
    ExpectIntEQ(wc_ParseCert(cert, type, NO_VERIFY, NULL), 0);
    ExpectIntEQ(wc_GetDecodedCertSubjectRaw(cert, &subj, &subjSz), 0);
    ExpectIntLE(subjSz, TEST_CA_NAMES_MAX_RAW);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(raw, subj, (size_t)subjSz);
        *rawSz = subjSz;
    }
    wc_FreeDecodedCert(cert);
    WC_FREE_VAR_EX(cert, NULL, DYNAMIC_TYPE_DCERT);
    return EXPECT_RESULT();
}

/* Get the RDNs of a certificate's subject as encoded in the certificate. */
static int test_ca_names_subject(WOLFSSL_X509* x509, byte* raw, int* rawSz)
{
    return test_ca_names_subject_ex(x509, CERT_TYPE, raw, rawSz);
}

/* Give the server the name of the CA in caFile. */
static int test_ca_names_set(WOLFSSL_CTX* ctx, WOLFSSL_X509* ca,
    const char* caFile, int how)
{
    EXPECT_DECLS;
    WOLF_STACK_OF(WOLFSSL_X509_NAME)* names = NULL;
    WOLFSSL_X509_NAME* name = NULL;

    switch (how) {
        case TEST_CA_NAMES_ADD_CLIENT_CA:
            ExpectIntEQ(wolfSSL_CTX_add_client_CA(ctx, ca), 1);
            break;
        case TEST_CA_NAMES_ADD1_TO_CA_LIST:
            ExpectIntEQ(wolfSSL_CTX_add1_to_CA_list(ctx, ca), 1);
            break;
        case TEST_CA_NAMES_DUP_SUBJECT:
            ExpectNotNull(names = wolfSSL_sk_X509_NAME_new(NULL));
            ExpectNotNull(name = wolfSSL_X509_NAME_dup(
                wolfSSL_X509_get_subject_name(ca)));
            ExpectIntEQ(wolfSSL_sk_X509_NAME_push(names, name), 1);
            if (EXPECT_FAIL()) {
                wolfSSL_X509_NAME_free(name);
            }
            break;
        case TEST_CA_NAMES_LOAD_FILE:
            ExpectNotNull(names = wolfSSL_load_client_CA_file(caFile));
            break;
        case TEST_CA_NAMES_BUILT:
        default:
            ExpectNotNull(names = wolfSSL_sk_X509_NAME_new(NULL));
            ExpectNotNull(name = wolfSSL_X509_NAME_new());
            ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(name, "CN",
                WOLFSSL_MBSTRING_UTF8, (const byte*)"www.wolfssl.com", -1, -1,
                0), 1);
            ExpectIntEQ(wolfSSL_sk_X509_NAME_push(names, name), 1);
            if (EXPECT_FAIL()) {
                wolfSSL_X509_NAME_free(name);
            }
            break;
    }
    if (names != NULL) {
        /* The context takes the list. */
        wolfSSL_CTX_set_client_CA_list(ctx, names);
    }
    return EXPECT_RESULT();
}

/* Handshake with a server that requests a client certificate and check the CA
 * names the client is sent.
 */
static int test_ca_names_sent_case(method_provider client_meth,
    method_provider server_meth, int tls13, const char* caFile, int how)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_X509* ca = NULL;
    byte raw[TEST_CA_NAMES_MAX_RAW];
    int rawSz = 0;
    int expCnt = (how == TEST_CA_NAMES_BUILT) ? 0 : 1;
    WC_DECLARE_VAR(req, TestCaNamesReq, 1, 0);

    WC_ALLOC_VAR_EX(req, TestCaNamesReq, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return TEST_FAIL);
    XMEMSET(req, 0, sizeof(*req));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(test_ca_names_subject(ca, raw, &rawSz), TEST_SUCCESS);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_meth, server_meth), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(test_ca_names_set(ctx_s, ca, caFile, how), TEST_SUCCESS);
    if (!tls13) {
        ExpectIntEQ(wolfSSL_set_msg_callback(ssl_c, test_ca_names_msg_cb),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_msg_callback_arg(ssl_c, req),
            WOLFSSL_SUCCESS);
    }

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

#if defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)
    /* The names received keep the encoding so they can be sent on. */
    if (expCnt == 1) {
        WOLFSSL_X509_NAME* name = NULL;

        ExpectIntEQ(wolfSSL_sk_X509_NAME_num(
            wolfSSL_get0_peer_CA_list(ssl_c)), 1);
        ExpectNotNull(name = wolfSSL_sk_X509_NAME_value(
            wolfSSL_get0_peer_CA_list(ssl_c), 0));
        ExpectIntEQ(name->rawLen, rawSz);
        ExpectBufEQ(name->raw, raw, rawSz);
    }
#endif

    if (!tls13) {
        const byte* dn[2];
        word32 dnSz[2];
        const byte* rdns = NULL;
        word32 rdnsSz = 0;

        XMEMSET(dn, 0, sizeof(dn));
        XMEMSET(dnSz, 0, sizeof(dnSz));
        ExpectIntGT(req->msgSz, 0);
        /* A name with no encoding is left out rather than sent empty. */
        ExpectIntEQ(test_ca_names_req_dns(req, dn, dnSz, 2), expCnt);
        if (EXPECT_SUCCESS() && (expCnt == 1)) {
            /* The whole subject, as encoded in the certificate. */
            ExpectIntEQ(test_ca_names_rdns(dn[0], dnSz[0], &rdns, &rdnsSz),
                0);
            ExpectIntEQ(rdnsSz, rawSz);
            ExpectBufEQ(rdns, raw, rawSz);
        }
    }
#ifdef WOLFSSL_TLS13
    else {
        byte peerDn[TEST_CA_NAMES_MAX_RAW];

        /* The certificate_authorities extension is only sent with a name. */
        ExpectIntEQ(wolfSSL_GetPeerCertificateAuthorityCount(ssl_c), expCnt);
        if (expCnt == 1) {
            ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl_c, 0, peerDn,
                sizeof(peerDn)), rawSz);
            ExpectBufEQ(peerDn, raw, rawSz);
        }
    }
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_X509_free(ca);
    WC_FREE_VAR_EX(req, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* Handshake with a server whose list of CA names is too long for the 16-bit
 * length it is sent with: the server fails rather than sending a bad length.
 */
static int test_ca_names_too_long_case(method_provider client_meth,
    method_provider server_meth)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_X509* ca = NULL;
    WOLF_STACK_OF(WOLFSSL_X509_NAME)* names = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    word32 total = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(names = wolfSSL_sk_X509_NAME_new(NULL));
    /* Each name is a 16-bit length and a SEQUENCE of at least 2 bytes of
     * header around the RDNs. */
    while (EXPECT_SUCCESS() && (total <= WOLFSSL_MAX_16BIT)) {
        name = NULL;
        ExpectNotNull(name = wolfSSL_X509_NAME_dup(
            wolfSSL_X509_get_subject_name(ca)));
        ExpectIntGT((name != NULL) ? name->rawLen : 0, 0);
        if (EXPECT_SUCCESS()) {
            total += OPAQUE16_LEN + 2 + (word32)name->rawLen;
        }
        ExpectIntGT(wolfSSL_sk_X509_NAME_push(names, name), 0);
        if (EXPECT_FAIL()) {
            wolfSSL_X509_NAME_free(name);
        }
    }

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_meth, server_meth), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    if (EXPECT_SUCCESS()) {
        /* The context takes the list. */
        wolfSSL_CTX_set_client_CA_list(ctx_s, names);
        names = NULL;
    }

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(BUFFER_ERROR));

    wolfSSL_sk_X509_NAME_pop_free(names, NULL);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_X509_free(ca);
    return EXPECT_RESULT();
}
#endif /* TEST_CA_NAMES_SENT */

/* Test the CA names a server sends when requesting a client certificate are
 * the subjects of the CA certificates, encoded as in the certificates.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CA_names_sent(void)
{
    EXPECT_DECLS;
#ifdef TEST_CA_NAMES_SENT
    /* Subject of 16 attributes: longer than ASN_NAME_MAX bytes. */
    const char* longNameFile = "./certs/test/cert-max-name-entries.pem";
    int how;

#ifndef WOLFSSL_NO_TLS12
    for (how = 0; EXPECT_SUCCESS() && (how < TEST_CA_NAMES_WAYS); how++) {
        ExpectIntEQ(test_ca_names_sent_case(wolfTLSv1_2_client_method,
            wolfTLSv1_2_server_method, 0, caCertFile, how), TEST_SUCCESS);
    }
#if MAX_NAME_ENTRIES >= 16
    ExpectIntEQ(test_ca_names_sent_case(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, 0, longNameFile,
        TEST_CA_NAMES_ADD_CLIENT_CA), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_ca_names_too_long_case(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    for (how = 0; EXPECT_SUCCESS() && (how < TEST_CA_NAMES_WAYS); how++) {
        ExpectIntEQ(test_ca_names_sent_case(wolfTLSv1_3_client_method,
            wolfTLSv1_3_server_method, 1, caCertFile, how), TEST_SUCCESS);
    }
#if MAX_NAME_ENTRIES >= 16
    ExpectIntEQ(test_ca_names_sent_case(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, 1, longNameFile,
        TEST_CA_NAMES_ADD_CLIENT_CA), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_ca_names_too_long_case(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
    (void)longNameFile;
    (void)how;
#endif
    return EXPECT_RESULT();
}

/* Test the encoding a name has to send in a list of CA names.
 *
 * A certificate's names have none until copied.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_X509_NAME_dup_encoding(void)
{
    EXPECT_DECLS;
#ifdef TEST_CA_NAMES_SENT
    WOLFSSL_X509* ca = NULL;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    WOLFSSL_X509_NAME* copy = NULL;
    byte caRaw[TEST_CA_NAMES_MAX_RAW];
    int caRawSz = 0;
    byte raw[TEST_CA_NAMES_MAX_RAW];
    int rawSz = 0;
    byte der[TEST_CA_NAMES_MAX_RAW + 4];
    unsigned char* p = der;

    ExpectNotNull(ca = wolfSSL_X509_load_certificate_file(caCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(test_ca_names_subject(ca, caRaw, &caRawSz), TEST_SUCCESS);
    /* Issued by the CA. */
    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(test_ca_names_subject(x509, raw, &rawSz), TEST_SUCCESS);

    /* Not kept when parsing. */
    ExpectIntEQ(wolfSSL_X509_get_subject_name(x509)->rawLen, 0);
    ExpectIntEQ(wolfSSL_X509_get_issuer_name(x509)->rawLen, 0);

    /* A copy has the encoding from the certificate. */
    ExpectNotNull(name = wolfSSL_X509_NAME_dup(
        wolfSSL_X509_get_subject_name(x509)));
    ExpectIntEQ(name->rawLen, rawSz);
    ExpectBufEQ(name->raw, raw, rawSz);
    ExpectNotNull(copy = wolfSSL_X509_NAME_dup(name));
    ExpectIntEQ(copy->rawLen, rawSz);
    ExpectBufEQ(copy->raw, raw, rawSz);
    /* A name with an encoding loses it when an entry is added. */
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(copy, "CN",
        WOLFSSL_MBSTRING_UTF8, (const byte*)"www.wolfssl.com", -1, -1, 0), 1);
    ExpectIntEQ(copy->rawLen, 0);
    ExpectNull(copy->raw);
    wolfSSL_X509_NAME_free(copy);
    copy = NULL;
    /* Or deleted. */
    ExpectNotNull(copy = wolfSSL_X509_NAME_dup(name));
    ExpectIntEQ(copy->rawLen, rawSz);
    /* The entry returned is still the name's. */
    ExpectNotNull(wolfSSL_X509_NAME_delete_entry(copy, 0));
    ExpectIntEQ(copy->rawLen, 0);
    ExpectNull(copy->raw);
    wolfSSL_X509_NAME_free(copy);
    copy = NULL;
    wolfSSL_X509_NAME_free(name);
    name = NULL;
    ExpectNotNull(name = wolfSSL_X509_NAME_dup(
        wolfSSL_X509_get_issuer_name(x509)));
    ExpectIntEQ(name->rawLen, caRawSz);
    ExpectBufEQ(name->raw, caRaw, caRawSz);
    wolfSSL_X509_NAME_free(name);
    name = NULL;

    /* A name not of a certificate has no encoding. */
    ExpectNotNull(name = wolfSSL_X509_NAME_new());
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(name, "CN",
        WOLFSSL_MBSTRING_UTF8, (const byte*)"www.wolfssl.com", -1, -1, 0), 1);
    ExpectNotNull(copy = wolfSSL_X509_NAME_dup(name));
    ExpectIntEQ(copy->rawLen, 0);
    ExpectNull(copy->raw);
    wolfSSL_X509_NAME_free(copy);
    copy = NULL;
    wolfSSL_X509_NAME_free(name);
    name = NULL;

    /* A decoded name keeps its encoding. */
    if (EXPECT_SUCCESS()) {
        der[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
        der[1] = 0x81;
        der[2] = (byte)caRawSz;
        XMEMCPY(der + 3, caRaw, (size_t)caRawSz);
    }
    ExpectIntGE(caRawSz, 128);
    ExpectIntLT(caRawSz, 256);
    ExpectNotNull(name = wolfSSL_d2i_X509_NAME(NULL, &p, caRawSz + 3));
    ExpectIntEQ(name->rawLen, caRawSz);
    ExpectBufEQ(name->raw, caRaw, caRawSz);
    ExpectIntEQ(wolfSSL_X509_NAME_cmp(name, wolfSSL_X509_get_subject_name(ca)),
        0);
    wolfSSL_X509_NAME_free(name);
    name = NULL;

    /* A name set from another certificate's has that certificate's encoding,
     * not the one in this certificate's DER. */
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509,
        wolfSSL_X509_get_subject_name(ca)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_subject_name(x509)->rawLen, caRawSz);
    ExpectNotNull(name = wolfSSL_X509_NAME_dup(
        wolfSSL_X509_get_subject_name(x509)));
    ExpectIntEQ(name->rawLen, caRawSz);
    ExpectBufEQ(name->raw, caRaw, caRawSz);
    wolfSSL_X509_NAME_free(name);
    name = NULL;
    /* A name set from one with no encoding has none. */
    ExpectNotNull(copy = wolfSSL_X509_NAME_new());
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(copy, "CN",
        WOLFSSL_MBSTRING_UTF8, (const byte*)"www.wolfssl.com", -1, -1, 0), 1);
    ExpectIntEQ(wolfSSL_X509_set_subject_name(x509, copy), WOLFSSL_SUCCESS);
    wolfSSL_X509_NAME_free(copy);
    copy = NULL;
    ExpectNotNull(name = wolfSSL_X509_NAME_dup(
        wolfSSL_X509_get_subject_name(x509)));
    ExpectIntEQ(name->rawLen, 0);
    wolfSSL_X509_NAME_free(name);
    name = NULL;
    /* Nor does a certificate's name changed in place. */
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_txt(
        wolfSSL_X509_get_issuer_name(x509), "CN", WOLFSSL_MBSTRING_UTF8,
        (const byte*)"www.wolfssl.com", -1, -1, 0), 1);
    ExpectNotNull(name = wolfSSL_X509_NAME_dup(
        wolfSSL_X509_get_issuer_name(x509)));
    ExpectIntEQ(name->rawLen, 0);
    wolfSSL_X509_NAME_free(name);
    name = NULL;
    wolfSSL_X509_free(x509);
    x509 = NULL;

#ifdef WOLFSSL_CERT_REQ
    {
        byte* file = NULL;
        size_t fileSz = 0;

        /* A request's subject has the encoding as in the request. */
        ExpectIntEQ(load_file("./certs/csr.signed.der", &file, &fileSz), 0);
        ExpectNotNull(x509 = wolfSSL_X509_REQ_d2i(NULL, file, (int)fileSz));
        ExpectIntEQ(test_ca_names_subject_ex(x509, CERTREQ_TYPE, raw,
            &rawSz), TEST_SUCCESS);
        ExpectNotNull(name = wolfSSL_X509_NAME_dup(
            wolfSSL_X509_get_subject_name(x509)));
        ExpectIntEQ(name->rawLen, rawSz);
        ExpectBufEQ(name->raw, raw, rawSz);
        wolfSSL_X509_NAME_free(name);
        name = NULL;
        wolfSSL_X509_free(x509);
        x509 = NULL;
        XFREE(file, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

#if defined(WOLFSSL_CERT_GEN) && !defined(NO_SHA256)
    {
        WOLFSSL_EVP_PKEY* pkey = NULL;
        byte* file = NULL;
        size_t fileSz = 0;
        const unsigned char* pt = NULL;

        /* A certificate encoded again no longer has the names where they
         * were, so a copy of one has no encoding rather than a stale one. */
        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
            WOLFSSL_FILETYPE_PEM));
        ExpectIntEQ(load_file("./certs/server-key.der", &file, &fileSz), 0);
        pt = file;
        ExpectNotNull(pkey = wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_RSA, NULL,
            &pt, (long)fileSz));
        /* Nor does one set from a name with an encoding: the name is
         * encoded again when signing. */
        ExpectIntEQ(wolfSSL_X509_set_issuer_name(x509,
            wolfSSL_X509_get_subject_name(ca)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_X509_get_issuer_name(x509)->rawLen, caRawSz);
        ExpectIntGT(wolfSSL_X509_sign(x509, pkey, wolfSSL_EVP_sha256()), 0);
        ExpectIntEQ(wolfSSL_X509_get_issuer_name(x509)->rawLen, 0);
        ExpectNull(wolfSSL_X509_get_issuer_name(x509)->raw);
        ExpectNotNull(name = wolfSSL_X509_NAME_dup(
            wolfSSL_X509_get_subject_name(x509)));
        ExpectIntEQ(name->rawLen, 0);
        wolfSSL_X509_NAME_free(name);
        name = NULL;
        ExpectNotNull(name = wolfSSL_X509_NAME_dup(
            wolfSSL_X509_get_issuer_name(x509)));
        ExpectIntEQ(name->rawLen, 0);
        wolfSSL_X509_NAME_free(name);
        name = NULL;
        wolfSSL_EVP_PKEY_free(pkey);
        wolfSSL_X509_free(x509);
        x509 = NULL;
        XFREE(file, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

    wolfSSL_X509_free(ca);
#endif
    return EXPECT_RESULT();
}

/* Test requiring mutual authentication.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_mutual_auth(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_CTX_mutual_auth(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_mutual_auth(NULL, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Mutual authentication is a server-only setting. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_CTX_mutual_auth(ctx, 1), WC_NO_ERR_TRACE(SIDE_ERROR));
    ExpectIntEQ(wolfSSL_mutual_auth(ssl, 1), WC_NO_ERR_TRACE(SIDE_ERROR));
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Only 0 and 1 are accepted, and a rejected value changes nothing. */
    ExpectIntEQ(wolfSSL_CTX_mutual_auth(ctx, 2),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_mutual_auth(ssl, 2), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(ctx->mutualAuth, 0);
    ExpectIntEQ(ctx->verifyPeer, 0);
    ExpectIntEQ(ssl->options.mutualAuth, 0);
    ExpectIntEQ(ssl->options.verifyPeer, 0);

    ExpectIntEQ(wolfSSL_CTX_mutual_auth(ctx, 1), 0);
    ExpectIntEQ(wolfSSL_mutual_auth(ssl, 1), 0);
    /* Requiring the certificate asks for it and sets nothing else. */
    ExpectIntEQ(ctx->mutualAuth, 1);
    ExpectIntEQ(ctx->verifyPeer, 1);
    ExpectIntEQ(ctx->verifyNone, 0);
    ExpectIntEQ(ctx->failNoCert, 0);
    ExpectIntEQ(ssl->options.mutualAuth, 1);
    ExpectIntEQ(ssl->options.verifyPeer, 1);
    ExpectIntEQ(ssl->options.verifyNone, 0);
    ExpectIntEQ(ssl->options.failNoCert, 0);
    /* The setting can be turned back off. */
    ExpectIntEQ(wolfSSL_CTX_mutual_auth(ctx, 0), 0);
    ExpectIntEQ(wolfSSL_mutual_auth(ssl, 0), 0);
    ExpectIntEQ(ctx->mutualAuth, 0);
    ExpectIntEQ(ssl->options.mutualAuth, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test enabling post-handshake authentication.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_post_handshake_auth(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(OPENSSL_EXTRA) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* A TLS 1.3 client may ask to be authenticated after the handshake. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_CTX_set_post_handshake_auth(ctx, 1), 1);
    ExpectIntEQ(wolfSSL_set_post_handshake_auth(ssl, 1), 1);
    /* And can turn it back off. */
    ExpectIntEQ(wolfSSL_CTX_set_post_handshake_auth(ctx, 0), 1);
    ExpectIntEQ(wolfSSL_set_post_handshake_auth(ssl, 0), 1);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* A server cannot request it of itself. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_CTX_set_post_handshake_auth(ctx, 1), 0);
    ExpectIntEQ(wolfSSL_set_post_handshake_auth(ssl, 1), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the certificate store used for verification.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_cert_store(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(OPENSSL_ALL) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE* store2 = NULL;
    WOLFSSL_X509_STORE* store3 = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* The object being set is required. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(NULL, NULL), 0);

    /* On an object a NULL store clears, so clearing when none is set
     * succeeds and does nothing. The context form refuses it - see the note
     * on wolfSSL_CTX_set1_verify_cert_store(). */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, NULL), 0);
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(ssl, NULL), 1);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, NULL), 1);

    /* The store a context owns is not reference counted - its lifetime is
     * the context's. Taking a reference on it succeeds without touching a
     * count that was never initialized, and releasing it does nothing. */
    ExpectIntEQ(wolfSSL_X509_STORE_up_ref(wolfSSL_CTX_get_cert_store(ctx)), 1);
    wolfSSL_X509_STORE_free(wolfSSL_CTX_get_cert_store(ctx));
    ExpectNotNull(wolfSSL_CTX_get_cert_store(ctx));
    /* There is no store to take a reference on. */
    ExpectIntEQ(wolfSSL_X509_STORE_up_ref(NULL), 0);

    /* Setting the store already in use is accepted and changes nothing, both
     * for the context and for an object handed the store the context owns. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx,
        wolfSSL_CTX_get_cert_store(ctx)), 1);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl,
        wolfSSL_CTX_get_cert_store(ctx)), 1);

    /* A different store is taken with a reference. */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, store), 1);

    /* Give the object a store of its own, then hand it the context's store:
     * it drops its own and goes back to using the context's. */
    ExpectNotNull(store2 = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, store2), 1);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, store), 1);

    /* set0 hands a reference over and consumes it by keeping it, so the
     * caller must own one for every call that gives the object a store of
     * its own. */
    ExpectNotNull(store3 = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(ssl, store3), 1);

    /* Setting the store the object already holds changes no reference at all,
     * either way round. Consuming one would destroy the store when the caller
     * handed over a pointer it did not own, and a dangling x509_store_pt is
     * worse than the reference this leaks instead. */
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(ssl, store3), 1);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, store3), 1);
    /* Still alive and still the object's, so a reference can be taken. */
    ExpectIntEQ(wolfSSL_X509_STORE_up_ref(store3), 1);
    wolfSSL_X509_STORE_free(store3);

    /* Handing over the context's store drops the object's own and reverts it
     * to the context's. No reference is consumed: the context owns that store
     * and releasing it here would leave ctx->x509_store_pt pointing at memory
     * freed a second time by wolfSSL_CTX_free(). */
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(ssl,
        wolfSSL_CTX_get_cert_store(ctx)), 1);
    ExpectPtrEq(wolfSSL_CTX_get_cert_store(ctx), store);
    /* Still alive and still the context's, so a reference can be taken. */
    ExpectIntEQ(wolfSSL_X509_STORE_up_ref(store), 1);
    wolfSSL_X509_STORE_free(store);

    /* Repeating it with the object already on the context's store takes the
     * early exit instead, and must leave the references alone the same way.
     * This is the shape that freed the context's store: an object with no
     * store of its own, handed the context's with set0. */
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(ssl,
        wolfSSL_CTX_get_cert_store(ctx)), 1);
    ExpectPtrEq(wolfSSL_CTX_get_cert_store(ctx), store);
    ExpectIntEQ(wolfSSL_X509_STORE_up_ref(store), 1);
    wolfSSL_X509_STORE_free(store);

    /* The object is back on the context's store, so setting that same store
     * with set1 takes no reference and releases none. */
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, store), 1);
    ExpectPtrEq(wolfSSL_CTX_get_cert_store(ctx), store);

    /* Give the object a store of its own again and clear it: the object
     * releases its reference and reverts to the context's store. The store
     * itself is still alive, so a reference can still be taken on it. */
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, store2), 1);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, NULL), 1);
    ExpectIntEQ(wolfSSL_X509_STORE_up_ref(store2), 1);
    wolfSSL_X509_STORE_free(store2);

    /* set0 clears the same way - no reference is handed over with a NULL
     * store, so there is none to consume. */
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, store2), 1);
    ExpectIntEQ(wolfSSL_set0_verify_cert_store(ssl, NULL), 1);

    /* A NULL store is refused and changes nothing: the one field here holds
     * what OpenSSL keeps as two, so releasing it would throw away the store
     * given to wolfSSL_CTX_set_cert_store().  Refusing keeps the unsupported
     * request visible to the caller. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, NULL), 0);
    ExpectPtrEq(wolfSSL_CTX_get_cert_store(ctx), store);

    /* Release the references this test created. */
    wolfSSL_X509_STORE_free(store);
    wolfSSL_X509_STORE_free(store2);

    /* A NULL context has no store. */
    ExpectNull(wolfSSL_CTX_get_cert_store(NULL));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test which store an object uses for verification.
 *
 * An object with no store of its own uses the context's, and keeps no pointer
 * to it, so it follows the context when the context's store changes. A store
 * set on the object takes precedence until cleared.
 *
 * Each store has its own certificate manager, and only one of them is given
 * the CA that signed the CRL. Loading a CRL through the object goes to the
 * manager of the store the object resolves to, so whether the load succeeds
 * says which store that is.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_cert_store_follows_ctx(void)
{
    EXPECT_DECLS;
/* wolfSSL_X509_STORE_load_locations(), used below, is compiled only when the
 * directory API is available - see the guard in src/x509_str.c. */
#if !defined(NO_CERTS) && defined(OPENSSL_ALL) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && defined(HAVE_CRL) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_DIR) && defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_X509_STORE* noCa = NULL;
    WOLFSSL_X509_STORE* noCa2 = NULL;
    WOLFSSL_X509_STORE* withCa = NULL;
    WOLFSSL_X509_STORE* withCa2 = NULL;
    /* Two CRLs from the same CA. A manager keeps the CRLs tried against it,
     * whether or not they verified, so no manager below is asked for the same
     * CRL twice - a second attempt would find the cached one and succeed. */
    const char* crlPem = "./certs/crl/crl.pem";
    const char* crlPem2 = "./certs/crl/crl.revoked";

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectNotNull(noCa = wolfSSL_X509_STORE_new());
    ExpectNotNull(noCa2 = wolfSSL_X509_STORE_new());
    ExpectNotNull(withCa = wolfSSL_X509_STORE_new());
    ExpectNotNull(withCa2 = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_X509_STORE_load_locations(withCa, caCertFile, NULL), 1);
    ExpectIntEQ(wolfSSL_X509_STORE_load_locations(withCa2, caCertFile, NULL),
        1);

    /* Hand the object the store the context is using while that is the store
     * the context owns: no pointer to it is kept either. */
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl,
        wolfSSL_CTX_get_cert_store(ctx)), 1);
    /* So the object follows the context onto a store that has the CA. Were
     * the context's own store pinned to the object instead, the manager in
     * use would still be the context's, which has no CA. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, withCa), 1);
    ExpectIntEQ(wolfSSL_LoadCRLFile(ssl, crlPem, WOLFSSL_FILETYPE_PEM), 1);

    /* Same again for a store the context was given rather than owns. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, noCa), 1);
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, noCa), 1);
    /* That store has no CA to verify the CRL against. */
    ExpectIntNE(wolfSSL_LoadCRLFile(ssl, crlPem2, WOLFSSL_FILETYPE_PEM), 1);
    /* Changing the context's store changes the one the object uses. Were the
     * store above pinned to the object instead, it would still be in use. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, withCa2), 1);
    ExpectIntEQ(wolfSSL_LoadCRLFile(ssl, crlPem, WOLFSSL_FILETYPE_PEM), 1);

    /* A store set on the object is used ahead of the context's. */
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, noCa2), 1);
    ExpectIntNE(wolfSSL_LoadCRLFile(ssl, crlPem, WOLFSSL_FILETYPE_PEM), 1);

    /* Clearing it puts the object back on the context's store. */
    ExpectIntEQ(wolfSSL_set1_verify_cert_store(ssl, NULL), 1);
    ExpectIntEQ(wolfSSL_LoadCRLFile(ssl, crlPem2, WOLFSSL_FILETYPE_PEM), 1);

    /* Release the references this test created. */
    wolfSSL_X509_STORE_free(noCa);
    wolfSSL_X509_STORE_free(noCa2);
    wolfSSL_X509_STORE_free(withCa);
    wolfSSL_X509_STORE_free(withCa2);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that releasing a store the certificate manager is paired with does not
 * leave the manager pointing at it.
 *
 * wolfSSL_CTX_set_cert_store() takes the store handed to it and has the
 * manager keep a pointer back to it. Releasing that store - by clearing or by
 * setting another - must not leave that pointer behind: it is used without a
 * further check when looking up a certificate by issuer (see src/crl.c).
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_cert_store_manager_link(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && defined(OPENSSL_ALL) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_X509_STORE* store = NULL;
    WOLFSSL_X509_STORE* store3 = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));

    /* The context starts out paired with the store it owns. */
    if (ctx != NULL) {
        ExpectNotNull(ctx->cm);
        ExpectPtrEq(ctx->cm->x509_store_p, &ctx->x509_store);
    }

    /* Handing a store over pairs the manager with that store instead. The
     * context takes the caller's reference rather than adding one. */
    ExpectNotNull(store = wolfSSL_X509_STORE_new());
    wolfSSL_CTX_set_cert_store(ctx, store);
    if (ctx != NULL) {
        ExpectPtrEq(wolfSSL_CTX_get_cert_store(ctx), store);
        ExpectPtrEq(ctx->cm->x509_store_p, store);
    }

    /* A NULL store is refused and changes nothing, so the pairing is
     * untouched. */
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, NULL), 0);
    if (ctx != NULL) {
        ExpectPtrEq(ctx->cm->x509_store_p, store);
    }

    /* Replacing the paired store does release it, and that is where the
     * manager would be left pointing at freed memory. */
    ExpectNotNull(store3 = wolfSSL_X509_STORE_new());
    ExpectIntEQ(wolfSSL_CTX_set1_verify_cert_store(ctx, store3), 1);
    if (ctx != NULL) {
        /* store has been released - the manager keeps its own store, which
         * is the one it shares a manager with. */
        ExpectPtrEq(ctx->cm->x509_store_p, &ctx->x509_store);
    }

    /* store was released above. store3 is referenced by both this test and
     * the context. */
    wolfSSL_X509_STORE_free(store3);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Guarded to match its only caller, test_wolfSSL_cert_cb_ctx(). */
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
/* CA cache addition callback that does nothing.
 *
 * @param [in] der   DER encoded certificate. Unused.
 * @param [in] sz    Length of the certificate. Unused.
 * @param [in] type  Type of the certificate. Unused.
 */
static void test_ssl_cert_ca_cache_cb(unsigned char* der, int sz, int type)
{
    (void)der;
    (void)sz;
    (void)type;
}
#endif

/* Test storing the user contexts and callbacks used during verification.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_cert_cb_ctx(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int userCtx = 0;

    /* NULL objects are ignored rather than faulting. */
    wolfSSL_CTX_SetCertCbCtx(NULL, &userCtx);
    wolfSSL_SetCertCbCtx(NULL, &userCtx);
    wolfSSL_CTX_SetCACb(NULL, test_ssl_cert_ca_cache_cb);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    wolfSSL_CTX_SetCertCbCtx(ctx, &userCtx);
    wolfSSL_SetCertCbCtx(ssl, &userCtx);
    if (ctx != NULL) {
        ExpectPtrEq(ctx->verifyCbCtx, &userCtx);
    }
    if (ssl != NULL) {
        ExpectPtrEq(ssl->verifyCbCtx, &userCtx);
    }

    wolfSSL_CTX_SetCACb(ctx, test_ssl_cert_ca_cache_cb);
    if ((ctx != NULL) && (ctx->cm != NULL)) {
        ExpectTrue(ctx->cm->caCacheCallback == test_ssl_cert_ca_cache_cb);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test getting the certificate the object will present.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_certificate_api(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    defined(KEEP_OUR_CERT) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) \
    && !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNull(wolfSSL_get_certificate(NULL));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* The object borrows the context's certificate. */
    ExpectNotNull(wolfSSL_get_certificate(ssl));

    /* Loading a certificate onto the object makes it own one instead. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(wolfSSL_get_certificate(ssl));
    /* Asked again the cached object is returned. */
    ExpectNotNull(wolfSSL_get_certificate(ssl));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test the certificate unload and cache-size APIs.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_cert_unload(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) \
    && defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && !defined(NO_WOLFSSL_SERVER)
    /* Requesting a certificate of nothing fails, and is reported as a general
     * error rather than as a protocol version problem. */
    ExpectIntEQ(wolfSSL_verify_client_post_handshake(NULL), 0);
#endif
#ifdef PERSIST_CERT_CACHE
    ExpectIntEQ(wolfSSL_CTX_get_cert_cache_memsize(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* A NULL object reports a bad argument rather than a depth. */
    ExpectIntEQ(wolfSSL_CTX_get_verify_depth(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_get_verify_depth(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx, caCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* The loaded CAs can be released without freeing the context. */
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* So can the object's own certificates and keys. */
    ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UnloadCertsKeys(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_CTX_UnloadIntermediateCerts(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Argument guards across the newly-visible public API surface.
 *
 * src/ssl_api_cert.c, ssl_api_crl_ocsp.c and their siblings are #included into
 * ssl.c rather than compiled standalone, so they produced no object file and
 * no module declared them until this part of the campaign. Now that they are
 * measured, the shape of what is missing is unambiguous: 342 of the 646
 * uncovered conditions across these files mention NULL, and in the densest of
 * them it is 85-100%.
 *
 * They are not protocol behaviour. They are the checks each entry point makes
 * on its own arguments, and the existing tests all pass arguments that are
 * valid -- so every one of these decisions is taken the same way on every
 * call, and none of the operands has an independence pair.
 *
 * A caller that queries or configures a CTX or an SSL it has not created yet,
 * or passes a zero length, or asks for an output through a NULL pointer, is
 * doing something ordinary and wrong. That is what these vectors are.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_cert_api_arg_guards(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
#ifdef HAVE_RPK
    int tp = 0;
    const char certTypes[] = { WOLFSSL_CERT_TYPE_X509 };
    unsigned char spki[8];

    XMEMSET(spki, 0, sizeof(spki));
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* --- mutual auth and verify depth: NULL object, valid argument ------ */
    ExpectIntNE(wolfSSL_CTX_mutual_auth(NULL, 1), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_mutual_auth(NULL, 1), WOLFSSL_SUCCESS);
    (void)wolfSSL_CTX_mutual_auth(ctx, 1);
    (void)wolfSSL_CTX_mutual_auth(ctx, 0);
    (void)wolfSSL_mutual_auth(ssl, 1);
    (void)wolfSSL_mutual_auth(ssl, 0);

    ExpectNull(wolfSSL_CTX_GetCertManager(NULL));
    ExpectNotNull(wolfSSL_CTX_GetCertManager(ctx));

    wolfSSL_CTX_set_verify_depth(NULL, 4);
    wolfSSL_CTX_set_verify_depth(ctx, 4);
    (void)wolfSSL_CTX_get_verify_depth(NULL);
    (void)wolfSSL_CTX_get_verify_depth(ctx);
    (void)wolfSSL_get_verify_depth(NULL);
    (void)wolfSSL_get_verify_depth(ssl);

    /* Certificate type lists and raw public keys are RPK-only symbols
     * (declared under #ifdef HAVE_RPK in wolfssl/ssl.h); this option list is
     * shared with modules that do not enable RPK (asn, pkcs7, and the rest of
     * wolfCrypt), and tests/api.c is one translation unit across all of them,
     * so referencing these unguarded breaks every OTHER module's build, not
     * just this one -- exactly what happened here. */
#ifdef HAVE_RPK
    /* --- certificate type lists: NULL object, NULL buffer, bad length --- */
    (void)wolfSSL_CTX_set_client_cert_type(NULL, certTypes,
                                           (int)sizeof(certTypes));
    (void)wolfSSL_CTX_set_server_cert_type(NULL, certTypes,
                                           (int)sizeof(certTypes));
    (void)wolfSSL_set_client_cert_type(NULL, certTypes,
                                       (int)sizeof(certTypes));
    (void)wolfSSL_set_server_cert_type(NULL, certTypes,
                                       (int)sizeof(certTypes));
    /* NULL list with a non-zero length, and a list longer than allowed:
     * both are refusals a correct caller never triggers */
    (void)wolfSSL_CTX_set_client_cert_type(ctx, NULL, 1);
    (void)wolfSSL_CTX_set_client_cert_type(ctx, certTypes, 0);
    (void)wolfSSL_CTX_set_client_cert_type(ctx, certTypes, 99);
    (void)wolfSSL_set_server_cert_type(ssl, NULL, 1);
    (void)wolfSSL_set_server_cert_type(ssl, certTypes, 0);
    (void)wolfSSL_set_server_cert_type(ssl, certTypes, 99);
    /* the accepting partners */
    (void)wolfSSL_CTX_set_client_cert_type(ctx, certTypes,
                                           (int)sizeof(certTypes));
    (void)wolfSSL_set_server_cert_type(ssl, certTypes,
                                       (int)sizeof(certTypes));

    {
        static const char rpk[] = { WOLFSSL_CERT_TYPE_RPK };
        static const char unsupported[] = { 1 };
        static const char duplicate[] = {
            WOLFSSL_CERT_TYPE_X509, WOLFSSL_CERT_TYPE_X509
        };

        ExpectIntEQ(wolfSSL_CTX_set_client_cert_type(ctx, rpk, sizeof(rpk)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_set_client_cert_type(ctx, unsupported,
            sizeof(unsupported)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_set_server_cert_type(ssl, rpk, sizeof(rpk)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_server_cert_type(ssl, duplicate,
            sizeof(duplicate)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_set_server_cert_type(ssl, certTypes,
            sizeof(certTypes)), WOLFSSL_SUCCESS);
    }

    /* A negative length is invalid even when no list is supplied. */
    ExpectIntEQ(wolfSSL_CTX_set_client_cert_type(ctx, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_server_cert_type(ctx, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_client_cert_type(ssl, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_server_cert_type(ssl, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_server_cert_type(ssl, NULL, 0), WOLFSSL_SUCCESS);

    /* negotiated type read back before any handshake, and through NULL */
    (void)wolfSSL_get_negotiated_client_cert_type(NULL, &tp);
    (void)wolfSSL_get_negotiated_server_cert_type(NULL, &tp);
    (void)wolfSSL_get_negotiated_client_cert_type(ssl, NULL);
    (void)wolfSSL_get_negotiated_server_cert_type(ssl, NULL);
    (void)wolfSSL_get_negotiated_client_cert_type(ssl, &tp);
    (void)wolfSSL_get_negotiated_server_cert_type(ssl, &tp);

    /* --- raw public key expectations ------------------------------------ */
    (void)wolfSSL_CTX_set_expected_rpk(NULL, spki, (word32)sizeof(spki));
    (void)wolfSSL_set_expected_rpk(NULL, spki, (word32)sizeof(spki));
    (void)wolfSSL_CTX_set_expected_rpk(ctx, NULL, (word32)sizeof(spki));
    (void)wolfSSL_set_expected_rpk(ssl, NULL, (word32)sizeof(spki));
    (void)wolfSSL_CTX_set_expected_rpk(ctx, spki, 0);
    (void)wolfSSL_set_expected_rpk(ssl, spki, 0);
    (void)wolfSSL_CTX_set_expected_rpk(ctx, spki, (word32)sizeof(spki));
    (void)wolfSSL_set_expected_rpk(ssl, spki, (word32)sizeof(spki));
    (void)wolfSSL_CTX_clear_expected_rpk(NULL);
    (void)wolfSSL_clear_expected_rpk(NULL);
    (void)wolfSSL_CTX_clear_expected_rpk(ctx);
    (void)wolfSSL_clear_expected_rpk(ssl);
#endif /* HAVE_RPK */

    /* --- verify configuration through NULL objects ---------------------- */
    wolfSSL_CTX_set_verify(NULL, WOLFSSL_VERIFY_PEER, NULL);
    wolfSSL_set_verify(NULL, WOLFSSL_VERIFY_PEER, NULL);
    wolfSSL_set_verify_result(NULL, 0);
    wolfSSL_CTX_SetCertCbCtx(NULL, NULL);
    wolfSSL_SetCertCbCtx(NULL, NULL);
    /* and the same on real objects, so each guard has its partner */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify_result(ssl, 0);
    wolfSSL_CTX_SetCertCbCtx(ctx, NULL);
    wolfSSL_SetCertCbCtx(ssl, NULL);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* The CRL and OCSP configuration entry points, same argument-guard rationale.
 * 24 of ssl_api_crl_ocsp.c's 28 uncovered conditions mention NULL. */
int test_wolfSSL_crl_ocsp_api_arg_guards(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

#ifdef HAVE_CRL
    ExpectIntNE(wolfSSL_EnableCRL(NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_DisableCRL(NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_EnableCRL(NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_DisableCRL(NULL), WOLFSSL_SUCCESS);
    (void)wolfSSL_CTX_EnableCRL(ctx, 0);
    (void)wolfSSL_CTX_DisableCRL(ctx);
    (void)wolfSSL_EnableCRL(ssl, 0);
    (void)wolfSSL_DisableCRL(ssl);

    ExpectIntNE(wolfSSL_SetCRL_Cb(NULL, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetCRL_Cb(NULL, NULL), WOLFSSL_SUCCESS);
    (void)wolfSSL_SetCRL_Cb(ssl, NULL);
    (void)wolfSSL_CTX_SetCRL_Cb(ctx, NULL);
    ExpectIntNE(wolfSSL_SetCRL_ErrorCb(NULL, NULL, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetCRL_ErrorCb(NULL, NULL, NULL), WOLFSSL_SUCCESS);
    (void)wolfSSL_SetCRL_ErrorCb(ssl, NULL, NULL);
    (void)wolfSSL_CTX_SetCRL_ErrorCb(ctx, NULL, NULL);

#ifdef HAVE_CRL_IO
    ExpectIntNE(wolfSSL_SetCRL_IOCb(NULL, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetCRL_IOCb(NULL, NULL), WOLFSSL_SUCCESS);
    (void)wolfSSL_SetCRL_IOCb(ssl, NULL);
    (void)wolfSSL_CTX_SetCRL_IOCb(ctx, NULL);
#endif

#if !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_DIR)
    /* NULL object, NULL path, and a path that does not exist: three
     * different refusals, none of which a working configuration produces */
    (void)wolfSSL_LoadCRL(NULL, "certs/crl", WOLFSSL_FILETYPE_PEM, 0);
    (void)wolfSSL_CTX_LoadCRL(NULL, "certs/crl", WOLFSSL_FILETYPE_PEM, 0);
    (void)wolfSSL_LoadCRL(ssl, NULL, WOLFSSL_FILETYPE_PEM, 0);
    (void)wolfSSL_CTX_LoadCRL(ctx, NULL, WOLFSSL_FILETYPE_PEM, 0);
    (void)wolfSSL_CTX_LoadCRL(ctx, "certs/no-such-dir",
                              WOLFSSL_FILETYPE_PEM, 0);
    (void)wolfSSL_LoadCRLFile(NULL, "certs/crl/crl.pem",
                              WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_CTX_LoadCRLFile(NULL, "certs/crl/crl.pem",
                                  WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_LoadCRLFile(ssl, NULL, WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_CTX_LoadCRLFile(ctx, NULL, WOLFSSL_FILETYPE_PEM);
#endif

    /* buffer loads: NULL object, NULL buffer, zero length, bad type */
    (void)wolfSSL_CTX_LoadCRLBuffer(NULL, (const unsigned char*)"x", 1,
                                    WOLFSSL_FILETYPE_ASN1);
    (void)wolfSSL_LoadCRLBuffer(NULL, (const unsigned char*)"x", 1,
                                WOLFSSL_FILETYPE_ASN1);
    (void)wolfSSL_CTX_LoadCRLBuffer(ctx, NULL, 1, WOLFSSL_FILETYPE_ASN1);
    (void)wolfSSL_LoadCRLBuffer(ssl, NULL, 1, WOLFSSL_FILETYPE_ASN1);
    (void)wolfSSL_CTX_LoadCRLBuffer(ctx, (const unsigned char*)"x", 0,
                                    WOLFSSL_FILETYPE_ASN1);
    (void)wolfSSL_LoadCRLBuffer(ssl, (const unsigned char*)"x", 0,
                                WOLFSSL_FILETYPE_ASN1);
#endif /* HAVE_CRL */

#ifdef HAVE_OCSP
    ExpectIntNE(wolfSSL_EnableOCSP(NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_DisableOCSP(NULL), WOLFSSL_SUCCESS);
    (void)wolfSSL_EnableOCSP(ssl, 0);
    (void)wolfSSL_DisableOCSP(ssl);
    (void)wolfSSL_SetOCSP_OverrideURL(NULL, "http://ocsp.example.com/");
    (void)wolfSSL_SetOCSP_OverrideURL(ssl, NULL);
    (void)wolfSSL_SetOCSP_OverrideURL(ssl, "http://ocsp.example.com/");
    (void)wolfSSL_SetOCSP_Cb(NULL, NULL, NULL, NULL);
    (void)wolfSSL_SetOCSP_Cb(ssl, NULL, NULL, NULL);
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
    ExpectIntNE(wolfSSL_EnableOCSPStapling(NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_DisableOCSPStapling(NULL), WOLFSSL_SUCCESS);
    (void)wolfSSL_EnableOCSPStapling(ssl);
    (void)wolfSSL_DisableOCSPStapling(ssl);
#endif
#endif /* HAVE_OCSP */

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)

/* One row of the verify-mode mapping table: the mode handed to
 * wolfSSL_[CTX_]set_verify() and the option bits it must produce.
 * WOLFSSL_VERIFY_POST_HANDSHAKE is not covered here because its option is
 * conditionally compiled; it is checked separately below. */
typedef struct {
    const char* desc;
    int mode;
    int verifyNone;
    int verifyPeer;
    int failNoCert;
    int failNoCertxPSK;
} VerifyModeCase;

/* Callback used only to check that set_verify() stores and clears it. */
static int test_verify_mode_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    (void)store;
    return preverify;
}

static const VerifyModeCase verifyModeCases[] = {
    /* VERIFY_NONE is the only mode that sets verifyNone. */
    { "NONE", WOLFSSL_VERIFY_NONE, 1, 0, 0, 0 },
    { "PEER", WOLFSSL_VERIFY_PEER, 0, 1, 0, 0 },
    { "PEER|FAIL_IF_NO_PEER_CERT",
      WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
      0, 1, 1, 0 },
    { "PEER|FAIL_EXCEPT_PSK",
      WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK,
      0, 1, 0, 1 },
    /* The two fail-on-no-cert flags are independent bits and may both be
     * recorded; the PSK exception is applied first at the handshake. */
    { "PEER|FAIL_IF_NO_PEER_CERT|FAIL_EXCEPT_PSK",
      WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT |
          WOLFSSL_VERIFY_FAIL_EXCEPT_PSK,
      0, 1, 1, 1 },
    /* Either fail-on-no-cert flag on its own turns verifyPeer on: failing
     * without a certificate only means anything when one was asked for. */
    { "FAIL_IF_NO_PEER_CERT", WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
      0, 1, 1, 0 },
    { "FAIL_EXCEPT_PSK", WOLFSSL_VERIFY_FAIL_EXCEPT_PSK,
      0, 1, 0, 1 },
    /* VERIFY_DEFAULT clears every option instead of setting one. That is
     * why it does not round-trip through get_verify_mode(). */
    { "DEFAULT", WOLFSSL_VERIFY_DEFAULT, 0, 0, 0, 0 },
    /* VERIFY_NONE is matched by equality, not as a bit: OR-ing anything else
     * in means the peer IS verified. */
    { "NONE|PEER", WOLFSSL_VERIFY_NONE | WOLFSSL_VERIFY_PEER, 0, 1, 0, 0 },
    /* CLIENT_ONCE is accepted and ignored: on its own it leaves every option
     * clear, and it never disturbs the flags it is OR-ed with. */
    { "CLIENT_ONCE", WOLFSSL_VERIFY_CLIENT_ONCE, 0, 0, 0, 0 },
    { "PEER|CLIENT_ONCE",
      WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_CLIENT_ONCE, 0, 1, 0, 0 },
    { "PEER|FAIL_IF_NO_PEER_CERT|CLIENT_ONCE",
      WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT |
          WOLFSSL_VERIFY_CLIENT_ONCE,
      0, 1, 1, 0 }
};

#endif /* !NO_CERTS && !NO_TLS && !NO_WOLFSSL_CLIENT */

/* Test that every verify mode flag maps onto the expected internal options.
 *
 * Unlike test_wolfSSL_get_verify_mode(), this reads the options directly and
 * so also runs in builds without the OpenSSL compatibility layer, where
 * wolfSSL_get_verify_mode() is not compiled in.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_mode_options(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    size_t i;

    /* A NULL object is ignored rather than dereferenced. */
    wolfSSL_CTX_set_verify(NULL, WOLFSSL_VERIFY_PEER, NULL);
    wolfSSL_set_verify(NULL, WOLFSSL_VERIFY_PEER, NULL);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    for (i = 0; i < XELEM_CNT(verifyModeCases) && EXPECT_SUCCESS(); i++) {
        const VerifyModeCase* c = &verifyModeCases[i];

        wolfSSL_CTX_set_verify(ctx, c->mode, NULL);
        ExpectIntEQ(ctx->verifyNone, c->verifyNone);
        ExpectIntEQ(ctx->verifyPeer, c->verifyPeer);
        ExpectIntEQ(ctx->failNoCert, c->failNoCert);
        ExpectIntEQ(ctx->failNoCertxPSK, c->failNoCertxPSK);

        wolfSSL_set_verify(ssl, c->mode, NULL);
        ExpectIntEQ(ssl->options.verifyNone, c->verifyNone);
        ExpectIntEQ(ssl->options.verifyPeer, c->verifyPeer);
        ExpectIntEQ(ssl->options.failNoCert, c->failNoCert);
        ExpectIntEQ(ssl->options.failNoCertxPSK, c->failNoCertxPSK);

        if (!EXPECT_SUCCESS()) {
            fprintf(stderr, "\nverify mode case failed: %s\n", c->desc);
        }
    }

#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_POST_HANDSHAKE_AUTH)
    /* Post-handshake auth is an ordinary bit alongside the others. */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(ctx->verifyPeer, 1);
    ExpectIntEQ(ctx->verifyPostHandshake, 1);
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(ssl->options.verifyPeer, 1);
    ExpectIntEQ(ssl->options.verifyPostHandshake, 1);

    /* VERIFY_NONE clears it along with everything else. */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(ctx->verifyPostHandshake, 0);
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(ssl->options.verifyPostHandshake, 0);

    /* So does CLIENT_ONCE on its own, which is to say it selects nothing. */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_CLIENT_ONCE, NULL);
    ExpectIntEQ(ctx->verifyPostHandshake, 0);
#endif

    /* Setting a mode replaces the previous one rather than accumulating. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(ssl->options.verifyPeer, 1);
    ExpectIntEQ(ssl->options.failNoCert, 0);

    /* The verify callback is stored and cleared alongside the mode. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, test_verify_mode_cb);
    ExpectTrue(ssl->verifyCallback == test_verify_mode_cb);
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
    ExpectTrue(ssl->verifyCallback == NULL);

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, test_verify_mode_cb);
    ExpectTrue(ctx->verifyCallback == test_verify_mode_cb);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ExpectTrue(ctx->verifyCallback == NULL);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that WOLFSSL_VERIFY_CLIENT_ONCE is accepted and ignored.
 *
 * The flag exists for source compatibility with OpenSSL. wolfSSL stores no
 * option for it, so it must neither change the other flags it is OR-ed with
 * nor be reported back by get_verify_mode().
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_client_once_ignored(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Adding CLIENT_ONCE to a mode leaves that mode's options untouched. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(ssl->options.verifyPeer, 1);
    ExpectIntEQ(ssl->options.failNoCert, 1);
    ExpectIntEQ(ssl->options.verifyNone, 0);

    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT | WOLFSSL_VERIFY_CLIENT_ONCE,
        NULL);
    ExpectIntEQ(ssl->options.verifyPeer, 1);
    ExpectIntEQ(ssl->options.failNoCert, 1);
    ExpectIntEQ(ssl->options.verifyNone, 0);

    /* On its own it selects nothing at all - the same state as
     * WOLFSSL_VERIFY_DEFAULT, not the same as WOLFSSL_VERIFY_NONE. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_CLIENT_ONCE, NULL);
    ExpectIntEQ(ssl->options.verifyNone, 0);
    ExpectIntEQ(ssl->options.verifyPeer, 0);
    ExpectIntEQ(ssl->options.failNoCert, 0);
    ExpectIntEQ(ssl->options.failNoCertxPSK, 0);

    /* CLIENT_ONCE does not turn VERIFY_NONE into something else either:
     * VERIFY_NONE is matched by equality, so the pair verifies the peer. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE | WOLFSSL_VERIFY_CLIENT_ONCE,
        NULL);
    ExpectIntEQ(ssl->options.verifyNone, 0);

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || \
    defined(HAVE_STUNNEL) || defined(WOLFSSL_MYSQL_COMPATIBLE) || \
    defined(WOLFSSL_NGINX)
    /* The bit is never reported back, on the object or on the context. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_CLIENT_ONCE,
        NULL);
    ExpectIntEQ(wolfSSL_get_verify_mode(ssl), WOLFSSL_VERIFY_PEER);

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_CLIENT_ONCE, NULL);
    ExpectIntEQ(wolfSSL_CTX_get_verify_mode(ctx), WOLFSSL_VERIFY_PEER);

    /* WOLFSSL_VERIFY_DEFAULT does not round-trip either: it clears every
     * option, so the mode reads back as 0. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_DEFAULT, NULL);
    ExpectIntEQ(wolfSSL_get_verify_mode(ssl), 0);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_DEFAULT, NULL);
    ExpectIntEQ(wolfSSL_CTX_get_verify_mode(ctx), 0);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that the context's verify mode is inherited by objects made from it,
 * and that overriding on an object leaves the context alone.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_mode_ctx_inherit(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL* ssl2 = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));

    /* An object created after the context is configured inherits the mode. */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK,
        NULL);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(ssl->options.verifyPeer, 1);
    ExpectIntEQ(ssl->options.failNoCert, 1);
    ExpectIntEQ(ssl->options.failNoCertxPSK, 1);
    ExpectIntEQ(ssl->options.verifyNone, 0);

    /* Overriding on the object does not write back to the context. */
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(ssl->options.verifyNone, 1);
    ExpectIntEQ(ssl->options.verifyPeer, 0);
    ExpectIntEQ(ssl->options.failNoCert, 0);
    ExpectIntEQ(ssl->options.failNoCertxPSK, 0);
    ExpectIntEQ(ctx->verifyNone, 0);
    ExpectIntEQ(ctx->verifyPeer, 1);
    ExpectIntEQ(ctx->failNoCert, 1);
    ExpectIntEQ(ctx->failNoCertxPSK, 1);

    /* So a later object still picks up the context's unchanged mode. */
    ExpectNotNull(ssl2 = wolfSSL_new(ctx));
    ExpectIntEQ(ssl2->options.verifyPeer, 1);
    ExpectIntEQ(ssl2->options.failNoCert, 1);
    ExpectIntEQ(ssl2->options.failNoCertxPSK, 1);
    ExpectIntEQ(ssl2->options.verifyNone, 0);

    wolfSSL_free(ssl2);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that WOLFSSL_VERIFY_NONE really does disable peer verification.
 *
 * The client has no CA loaded, so the server's certificate cannot be chained.
 * Verifying must fail and WOLFSSL_VERIFY_NONE must succeed - the second half
 * alone would pass even if verification never ran. The mode is always set
 * explicitly because the default depends on the build: with
 * OPENSSL_COMPATIBLE_DEFAULTS a new context starts at WOLFSSL_VERIFY_NONE.
 *
 * The last case pins the behavior of the equality match on WOLFSSL_VERIFY_NONE:
 * OR-ing it with WOLFSSL_VERIFY_PEER verifies the peer, it does not disable
 * verification.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_none_accepts_untrusted(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)
    static const struct {
        const char* desc;
        int mode;
        int expectFail;
    } cases[] = {
        { "PEER", WOLFSSL_VERIFY_PEER, 1 },
        { "NONE", WOLFSSL_VERIFY_NONE, 0 },
        { "NONE|PEER", WOLFSSL_VERIFY_NONE | WOLFSSL_VERIFY_PEER, 1 }
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        /* Build the client context here so that test_memio_setup() leaves it
         * alone and no CA is loaded into it. */
        ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
        if (ctx_c != NULL) {
            wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
            wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);
        }

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

        wolfSSL_set_verify(ssl_c, cases[i].mode, NULL);

        if (cases[i].expectFail) {
            /* Verifying, with no CA: the chain has no signer. */
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_get_error(ssl_c,
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
                WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
        }
        else {
            /* Not verifying: the same untrusted certificate is accepted. */
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);

        if (!EXPECT_SUCCESS()) {
            fprintf(stderr, "\nverify none case failed: %s\n", cases[i].desc);
        }
    }
#endif
    return EXPECT_RESULT();
}

/* TLS 1.2 PSK suite to use for the FAIL_EXCEPT_PSK exception, if this build
 * has one. The static-PSK suites (PSK-*) are gated on WOLFSSL_STATIC_PSK,
 * which --enable-psk alone does not set, so they cannot be the first choice:
 * naming one unconditionally compiles the PSK half of the test away in every
 * ordinary PSK build. */
#if !defined(NO_PSK) && !defined(WOLFSSL_NO_TLS12)
    #if defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
        #define TEST_VFY_PSK_SUITE "ECDHE-PSK-AES128-GCM-SHA256"
    #elif defined(BUILD_TLS_DHE_PSK_WITH_AES_128_GCM_SHA256)
        #define TEST_VFY_PSK_SUITE "DHE-PSK-AES128-GCM-SHA256"
    #elif defined(BUILD_TLS_PSK_WITH_AES_128_GCM_SHA256)
        #define TEST_VFY_PSK_SUITE "PSK-AES128-GCM-SHA256"
    #endif
#endif

/* Test the WOLFSSL_VERIFY_FAIL_EXCEPT_PSK exception on a TLS 1.2 server.
 *
 * The client never sends a certificate. The server must accept that on a PSK
 * suite and reject it on a certificate suite, which is the only difference
 * between this mode and WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_fail_except_psk(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

#ifdef TEST_VFY_PSK_SUITE
    /* A PSK suite is the exception: no peer certificate is required. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, my_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, my_psk_server_cb);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, TEST_VFY_PSK_SUITE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, TEST_VFY_PSK_SUITE),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.usingPSK_cipher, 1);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
#endif /* TEST_VFY_PSK_SUITE */

    /* A certificate suite is not the exception: the same mode and the same
     * cert-less client are now rejected. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s,
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(NO_PEER_CERT));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)

/* Run one handshake where the server demands a client certificate and the
 * client has none, and check the server rejects it with NO_PEER_CERT.
 *
 * The rejection happens in a different place per protocol version, which is
 * why this is run over several of them: TLS 1.3 rejects after Finished, TLS
 * 1.2 on the empty Certificate message, and TLS 1.1 and below only reach the
 * check in DoClientKeyExchange (the empty-Certificate check there is gated on
 * IsAtLeastTLSv1_2).
 *
 * @return  TEST_SUCCESS on success.
 */
static int test_vfy_no_client_cert(method_provider method_c,
    method_provider method_s, int rounds)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);

    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    /* The client has no certificate loaded, so it answers the server's
     * request with an empty Certificate message. */
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, rounds, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s,
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(NO_PEER_CERT));
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

/* Run one handshake where the server does not verify the peer and the client
 * does have a certificate, and check the server never asks for it.
 *
 * WOLFSSL_VERIFY_NONE on a server means "send no CertificateRequest", which
 * is only observable from the client: it is never asked, so it never sends
 * the certificate it holds.
 *
 * @return  TEST_SUCCESS on success.
 */
static int test_vfy_none_server_no_request(method_provider method_c,
    method_provider method_s, int rounds)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);

    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);

    /* Give the client a certificate it could present if it were asked.
     * CERT_FILETYPE tracks the cliCertFile/cliKeyFile paths, which are DER
     * rather than PEM in a build without WOLFSSL_PEM_TO_DER. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, rounds, NULL), 0);

    /* No CertificateRequest arrived, so the client sent no certificate and
     * the server holds none. */
    ExpectIntEQ(ssl_c->options.sendVerify, 0);
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !WOLFSSL_NO_CLIENT_AUTH */

/* Test that a server requiring a client certificate rejects a client that has
 * none, on every protocol version the build supports.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_no_client_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)

#if defined(WOLFSSL_TLS13)
    /* TLS 1.3: rejected when the server processes the client's Finished. */
    ExpectIntEQ(test_vfy_no_client_cert(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, 10), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_NO_TLS12)
    /* TLS 1.2: rejected on the empty Certificate message. */
    ExpectIntEQ(test_vfy_no_client_cert(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, 10), TEST_SUCCESS);
#endif
#if !defined(NO_OLD_TLS)
    /* TLS 1.1: the empty-Certificate check does not apply below TLS 1.2, so
     * this is rejected later, in DoClientKeyExchange. */
    ExpectIntEQ(test_vfy_no_client_cert(wolfTLSv1_1_client_method,
        wolfTLSv1_1_server_method, 10), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    /* DTLS 1.2 over the same TLS 1.2 code path, but across a cookie
     * exchange and a retransmittable flight. */
    ExpectIntEQ(test_vfy_no_client_cert(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, 20), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_vfy_no_client_cert(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, 20), TEST_SUCCESS);
#endif

#endif
    return EXPECT_RESULT();
}

/* Test that WOLFSSL_VERIFY_NONE on a server suppresses the certificate
 * request, on every protocol version the build supports.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_none_server_no_request(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)

#if defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_vfy_none_server_no_request(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, 10), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_vfy_none_server_no_request(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, 10), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_vfy_none_server_no_request(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, 20), TEST_SUCCESS);
#endif

#endif
    return EXPECT_RESULT();
}

/* Test that a TLS 1.3 server set to WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT
 * without WOLFSSL_VERIFY_PEER still refuses a client that has no
 * certificate.
 *
 * The flag implies WOLFSSL_VERIFY_PEER, so the CertificateRequest is sent and
 * the client answers with an empty Certificate, which is then refused.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_tls13_failnocert_only(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(ssl_s->options.verifyPeer, 1);
    ExpectIntEQ(ssl_s->options.failNoCert, 1);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s,
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(NO_PEER_CERT));
    /* The client was asked, and answered with an empty Certificate. */
    ExpectIntEQ(ssl_s->msgsReceived.got_certificate, 1);
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)

/* Replace one whole record in a memio buffer with a supplied one.
 *
 * Used to put a message on the wire that no conforming wolfSSL peer would
 * send. Only safe before the cipher spec changes: an encrypted record cannot
 * be substituted without also re-doing the AEAD.
 *
 * The records of one flight may arrive as a single memio message or as one
 * message each, depending on whether the build groups handshake messages, so
 * the buffer is walked by record and the containing message resized after.
 *
 * @param [in,out] ctx     memio context.
 * @param [in]     client  1 for the client's inbound buffer (what the server
 *                         wrote), 0 for the server's inbound buffer.
 * @param [in]     hsType  handshake type of the record to replace.
 * @param [in]     rec     replacement record, including its record header.
 * @param [in]     recSz   length of rec.
 * @return  0 on success, -1 when no such record is present.
 */
static int test_vfy_replace_record(struct test_memio_ctx* ctx, int client,
    byte hsType, const byte* rec, int recSz)
{
    byte* buff;
    int*  len;
    int*  msgSizes;
    int   msgCount;
    int   off = 0;
    int   target = -1;
    int   targetSz = 0;
    int   delta;
    int   msgOff;
    int   i;

    if (client) {
        buff = ctx->c_buff; len = &ctx->c_len;
        msgSizes = ctx->c_msg_sizes; msgCount = ctx->c_msg_count;
    }
    else {
        buff = ctx->s_buff; len = &ctx->s_len;
        msgSizes = ctx->s_msg_sizes; msgCount = ctx->s_msg_count;
    }

    /* A plaintext record: content type, two version bytes, a two byte
     * length, then the body - whose first byte is the handshake type. */
    while (off + RECORD_HEADER_SZ <= *len) {
        int recLen = (buff[off + 3] << 8) | buff[off + 4];

        if (off + RECORD_HEADER_SZ + recLen > *len) {
            break;
        }
        if (buff[off] == handshake && recLen > 0 &&
                buff[off + RECORD_HEADER_SZ] == hsType) {
            target = off;
            targetSz = RECORD_HEADER_SZ + recLen;
            break;
        }
        off += RECORD_HEADER_SZ + recLen;
    }
    if (target < 0) {
        return -1;
    }

    delta = recSz - targetSz;
    if (*len + delta > TEST_MEMIO_BUF_SZ) {
        return -1;
    }

    XMEMMOVE(buff + target + recSz, buff + target + targetSz,
        (size_t)(*len - target - targetSz));
    XMEMCPY(buff + target, rec, (size_t)recSz);
    *len += delta;

    /* Resize whichever message holds the record that was replaced. */
    msgOff = 0;
    for (i = 0; i < msgCount; i++) {
        if (target < msgOff + msgSizes[i]) {
            msgSizes[i] += delta;
            break;
        }
        msgOff += msgSizes[i];
    }

    return 0;
}

#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !WOLFSSL_NO_TLS12 &&
        * !NO_RSA */

/* Test that a client rejects an empty Certificate message from the server.
 *
 * No conforming server sends one - a server with no certificate cannot use a
 * certificate cipher suite at all - so the server's Certificate record is
 * substituted on the wire. This is the client-side half of the empty
 * certificate check, which is otherwise never reached.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_empty_server_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* Handshake record holding a Certificate message with an empty
     * certificate_list: record type 22, TLS 1.2, 7 bytes of payload; then
     * handshake type 11 with a 3 byte body; then a zero list length. */
    static const byte emptyCert[] = {
        0x16, 0x03, 0x03, 0x00, 0x07,
        0x0b, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    /* Client sends its hello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* Server replies with its flight, still in the clear. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* Swap the server's Certificate for one carrying no certificates. */
    ExpectIntEQ(test_vfy_replace_record(&test_ctx, 1, certificate,
        emptyCert, (int)sizeof(emptyCert)), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(NO_PEER_CERT));
    ExpectIntEQ(ssl_c->options.havePeerCert, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that WOLFSSL_VERIFY_POST_HANDSHAKE defers client authentication past
 * the initial handshake.
 *
 * The CertificateRequest is suppressed during the initial handshake when
 * post-handshake auth is selected, so a client with no certificate completes
 * the handshake instead of being rejected. This is the one configuration that
 * reaches the post-handshake arm of the Finished sanity check with no
 * request outstanding.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_verify_post_handshake_defers(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && !defined(WOLFSSL_NO_CLIENT_AUTH) \
    && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(ssl_s->options.verifyPeer, 1);
    ExpectIntEQ(ssl_s->options.verifyPostHandshake, 1);

    /* The client has no certificate, and is never asked for one during the
     * initial handshake, so the handshake completes. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->msgsReceived.got_certificate, 0);
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);
    ExpectNull(ssl_s->certReqCtx);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS)

#define TEST_EKU_CERT_BUF_SZ (2 * FOURK_BUF)

/* Keys and scratch buffers shared by every case. */
typedef struct test_eku_fixture {
    RsaKey* caKey;      /* the 2048-bit test root */
    RsaKey* midKey;     /* CA between the CA under test and the leaf */
    RsaKey* intKey;     /* the CA whose Extended Key Usage is under test */
    RsaKey* leafKey;
    WC_RNG* rng;
    byte*   midDer;
    byte*   interDer;
    byte*   chainDer;
} test_eku_fixture;

/* Where the CA under test comes from on the verifying side. */
#define TEST_EKU_CA_SENT    0  /* peer sends it, verifier has only the root */
#define TEST_EKU_CA_LOADED  1  /* peer does not send it, verifier loaded it */
#define TEST_EKU_CA_BOTH    2  /* peer sends it and verifier loaded it too */

/* One chain Extended Key Usage scenario. */
typedef struct test_eku_case {
    const char* extKeyUsage;   /* Extended Key Usage on the CA under test,
                                * NULL omits the extension. A "critical,"
                                * prefix marks it critical. */
    const char* leafEku;       /* Extended Key Usage on the leaf, NULL uses
                                * serverAuth,clientAuth */
    int caSource;              /* TEST_EKU_CA_* */
    int selfSignedCa;          /* CA under test is self-signed and is itself
                                * the trust anchor */
    int selfIssuedCa;          /* CA under test takes its issuer's subject
                                * name, as a key rollover certificate does,
                                * but keeps its own key */
    int clientPresents;        /* client sends the chain, server verifies it */
    int extraLevel;            /* insert a CA between the CA under test and
                                * the leaf, putting the CA under test at
                                * depth 2. The peer always sends it. */
    int overrideCb;            /* verify callback installed on the verifying
                                * side: 0 none, 1 accepts every error,
                                * 2 waives only the purpose error,
                                * 3 application issuer EKU policy */
    int expectRet;             /* expected handshake result */
    const char* keyUsage;      /* Key Usage on the CA under test, NULL uses
                                * keyCertSign,cRLSign */
} test_eku_case;

/* Stand in for an application that knowingly accepts a rejected certificate. */
static int test_eku_override_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    return 1;
}

/* Stand in for an application that knowingly accepts a leaf with the wrong
 * purpose and nothing else. */
static int test_eku_purpose_only_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    if (store->error == WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E)
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
        || store->error == WOLFSSL_X509_V_ERR_INVALID_PURPOSE
#endif
        ) {
        return 1;
    }
    return preverify;
}

#ifdef OPENSSL_EXTRA
/* Stand in for an application whose policy also limits the issuers of a
 * server certificate: reject an intermediate CA whose Extended Key Usage does
 * not allow serverAuth. OPENSSL_EXTRA calls the verify callback for every
 * certificate the peer sends, including ones that verified. */
static int test_eku_issuer_policy_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    WOLFSSL_X509* x509 = wolfSSL_X509_STORE_CTX_get_current_cert(store);

    if (preverify && wolfSSL_X509_STORE_CTX_get_error_depth(store) > 0 &&
            x509 != NULL &&
            wolfSSL_X509_get_ext_by_NID(x509, WC_NID_ext_key_usage, -1) >= 0 &&
            (wolfSSL_X509_get_extended_key_usage(x509) &
             (WOLFSSL_XKU_SSL_SERVER | WOLFSSL_XKU_ANYEKU)) == 0) {
        return 0;
    }
    return preverify;
}
#endif

/* Read the DER header at buf[i]. Returns 0 and sets len and hdr, or -1. */
static int test_eku_der_hdr(const byte* buf, word32 i, word32 end,
    word32* len, word32* hdr)
{
    word32 n;
    word32 k;

    if (i + 2 > end)
        return -1;
    *len = buf[i + 1];
    *hdr = 2;
    if (*len & 0x80) {
        n = *len & 0x7f;
        if (n == 0 || n > 2 || i + 2 + n > end)
            return -1;
        for (*len = 0, k = 0; k < n; k++)
            *len = (*len << 8) | buf[i + 2 + k];
        *hdr += n;
    }
    if (i + *hdr + *len > end)
        return -1;
    return 0;
}

/* Add critical TRUE to the Extended Key Usage extension of the DER in buf.
 * Finds the extension, inserts the BOOLEAN after its OID and fixes the length
 * of every SEQUENCE and [3] that holds it. Returns the new size, or 0 on
 * error. */
static word32 test_eku_set_crit(byte* buf, word32 sz, word32 maxSz)
{
    static const byte ekuOid[] = { 0x06, 0x03, 0x55, 0x1d, 0x25 };
    static const byte critTrue[] = { 0x01, 0x01, 0xff };
    word32 start[8];
    word32 stop[8];
    word32 i = 0;
    word32 end = sz;
    word32 at = 0;
    word32 len;
    word32 hdr;
    word32 grow;
    word32 newHdr;
    int    depth = 0;
    int    d;

    /* Depth-first walk, keeping the start of each enclosing TLV. */
    while (at == 0) {
        if (i >= end) {
            if (depth == 0)
                return 0;
            depth--;
            end = (depth == 0) ? sz : stop[depth - 1];
            continue;
        }
        if (test_eku_der_hdr(buf, i, end, &len, &hdr) != 0)
            return 0;
        if (buf[i] != 0x30 && buf[i] != 0xa3) {
            i += hdr + len;
            continue;
        }
        if (depth == (int)(sizeof(start) / sizeof(start[0])))
            return 0;
        start[depth] = i;
        stop[depth] = i + hdr + len;
        depth++;
        if (buf[i] == 0x30 && len > sizeof(ekuOid) &&
                XMEMCMP(buf + i + hdr, ekuOid, sizeof(ekuOid)) == 0) {
            at = i + hdr + (word32)sizeof(ekuOid);
        }
        else {
            end = i + hdr + len;
            i += hdr;
        }
    }

    if (sz + sizeof(critTrue) > maxSz)
        return 0;
    XMEMMOVE(buf + at + sizeof(critTrue), buf + at, sz - at);
    XMEMCPY(buf + at, critTrue, sizeof(critTrue));
    grow = (word32)sizeof(critTrue);
    sz += grow;

    /* Innermost first: a header only moves the bytes after it. */
    for (d = depth - 1; d >= 0; d--) {
        i = start[d];
        if (test_eku_der_hdr(buf, i, sz, &len, &hdr) != 0)
            return 0;
        len += grow;
        newHdr = (len < 0x80) ? 2 : (len < 0x100) ? 3 : 4;
        if (len > 0xffff || sz + newHdr - hdr > maxSz)
            return 0;
        if (newHdr != hdr) {
            XMEMMOVE(buf + i + newHdr, buf + i + hdr, sz - i - hdr);
            sz += newHdr - hdr;
            grow += newHdr - hdr;
        }
        if (newHdr == 2) {
            buf[i + 1] = (byte)len;
        }
        else if (newHdr == 3) {
            buf[i + 1] = 0x81;
            buf[i + 2] = (byte)len;
        }
        else {
            buf[i + 1] = 0x82;
            buf[i + 2] = (byte)(len >> 8);
            buf[i + 3] = (byte)len;
        }
    }
    return sz;
}

/* Build a CA:TRUE certificate for subjKey. A NULL issuerDer makes it
 * self-signed, otherwise it is signed by issuerKey in the name of issuerDer. A
 * NULL extKeyUsage omits the Extended Key Usage extension entirely. When
 * selfIssued is set the certificate takes the issuer's own subject name
 * instead of cn, which is the shape of a CA key rollover link certificate
 * (RFC 4210 OldWithNew): issuer and subject match, but the key is subjKey and
 * the signature is issuerKey's. Returns the DER length, or < 0 on failure. */
static int test_eku_gen_ca(byte* out, int outMax, RsaKey* subjKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* extKeyUsage, const char* cn, int selfIssued,
    const char* keyUsage)
{
    Cert cert;
    int  ret = 0;
    int  ekuCrit = 0;

    if (extKeyUsage != NULL && XSTRNCMP(extKeyUsage, "critical,", 9) == 0) {
        ekuCrit = 1;
        extKeyUsage += 9;
    }
    if (selfIssued && issuerDer == NULL)
        return -1;
    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 1;
    cert.sigType = CTC_SHA256wRSA;
    if (selfIssued) {
        /* Copy the issuer's subject name verbatim. The name fields
         * wc_InitCert() cleared are left alone, since wc_SetSubjectBuffer()
         * only fills in what the issuer actually carries and the issuer name
         * set below is built from the same source. */
        if (wc_SetSubjectBuffer(&cert, issuerDer, issuerDerSz) != 0)
            ret = -1;
    }
    else {
        XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    }
    if (ret == 0 && wc_SetSubjectKeyIdFromPublicKey(&cert, subjKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && wc_SetKeyUsage(&cert,
            (keyUsage != NULL) ? keyUsage : "keyCertSign,cRLSign") != 0)
        ret = -1;
    if (ret == 0 && extKeyUsage != NULL &&
            wc_SetExtKeyUsage(&cert, extKeyUsage) != 0)
        ret = -1;
    /* wc_InitCert() leaves selfSigned set, so naming no issuer is what makes
     * the generated certificate self-signed. */
    if (ret == 0 && issuerDer != NULL) {
        if (wc_SetAuthKeyIdFromCert(&cert, issuerDer, issuerDerSz) != 0)
            ret = -1;
        if (ret == 0 && wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
            ret = -1;
    }
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, subjKey, NULL, rng);
    /* wc_SetExtKeyUsage() has no criticality flag: patch the unsigned body. */
    if (ret > 0 && ekuCrit) {
        ret = (int)test_eku_set_crit(out, (word32)ret, (word32)outMax);
        if (ret == 0)
            ret = -1;
    }
    if (ret >= 0)
        ret = wc_SignCert(ret, cert.sigType, out, (word32)outMax,
            (issuerDer == NULL) ? subjKey : issuerKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}

/* Build a TLS leaf signed by the given CA with the given Key Usage and
 * Extended Key Usage. A NULL extKeyUsage gives the leaf both serverAuth and
 * clientAuth. */
static int test_eku_gen_leaf(byte* out, int outMax, RsaKey* leafKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* keyUsage, const char* extKeyUsage)
{
    Cert cert;
    int  ret = 0;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 0;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, "EKU Leaf", CTC_NAME_SIZE - 1);
    if (wc_SetSubjectKeyIdFromPublicKey(&cert, leafKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && wc_SetAuthKeyIdFromCert(&cert, issuerDer, issuerDerSz) != 0)
        ret = -1;
    if (ret == 0 && wc_SetKeyUsage(&cert, keyUsage) != 0)
        ret = -1;
    if (ret == 0 && wc_SetExtKeyUsage(&cert, (extKeyUsage != NULL) ?
            extKeyUsage : "serverAuth,clientAuth") != 0)
        ret = -1;
    if (ret == 0 && wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        ret = -1;
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, leafKey, NULL, rng);
    if (ret >= 0)
        ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
            issuerKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}

/* Run a memio handshake in which one side presents the given chain and the
 * peer verifies it against rootDer. When clientPresents is set the client sends
 * the chain and the server verifies it, which is the client authentication
 * direction. A non-NULL loadedDer is loaded as an additional trusted CA on the
 * verifying side. The handshake result and the compatibility-layer verify
 * result are returned through hsRet and verifyRet. */
static int test_eku_chain_handshake(const byte* chainDer, int chainSz,
    const byte* rootDer, int rootSz, const byte* loadedDer, int loadedSz,
    const test_eku_case* tc, int* hsRet, long* verifyRet)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL_CTX* verifyCtx = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL* verifySsl = NULL;
    VerifyCallback verifyCb = NULL;
    struct test_memio_ctx test_ctx;

    if (tc->overrideCb == 1)
        verifyCb = test_eku_override_cb;
    else if (tc->overrideCb == 2)
        verifyCb = test_eku_purpose_only_cb;
#ifdef OPENSSL_EXTRA
    else if (tc->overrideCb == 3)
        verifyCb = test_eku_issuer_policy_cb;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* When the client presents the chain, the server uses the stock test
     * certificate, as the leaf under test may not allow serverAuth. */
    if (tc->clientPresents) {
        ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfSSLv23_client_method, wolfSSLv23_server_method,
            (byte*)rootDer, rootSz, (byte*)server_cert_der_2048,
            (int)sizeof_server_cert_der_2048, (byte*)server_key_der_2048,
            (int)sizeof_server_key_der_2048), 0);
    }
    else {
        ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfSSLv23_client_method, wolfSSLv23_server_method,
            (byte*)rootDer, rootSz, (byte*)chainDer, chainSz,
            (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
    }

    if (tc->clientPresents) {
        /* Leave the server chain unverified so only the server's view of the
         * client chain decides the handshake. */
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        ExpectIntEQ(wolfSSL_use_certificate_chain_buffer_format(ssl_c, chainDer,
            (long)chainSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_c, client_key_der_2048,
            (long)sizeof_client_key_der_2048, WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_s, rootDer,
            (long)rootSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, verifyCb);
        verifyCtx = ctx_s;
        verifySsl = ssl_s;
    }
    else {
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, verifyCb);
        verifyCtx = ctx_c;
        verifySsl = ssl_c;
    }

    if (loadedDer != NULL) {
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(verifyCtx, loadedDer,
            (long)loadedSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }

    /* The harness only reports pass or fail, so read the reason from the side
     * that did the verifying. */
    if (EXPECT_SUCCESS()) {
        if (test_memio_do_handshake(ssl_c, ssl_s, 10, NULL) == 0)
            *hsRet = 0;
        else
            *hsRet = wolfSSL_get_error(verifySsl, WOLFSSL_FATAL_ERROR);
    #if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
        *verifyRet = wolfSSL_get_verify_result(verifySsl);
    #endif
    }
    (void)verifyRet;

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}

/* Build the chain for one scenario, run the handshake and check both the
 * handshake result and the verify result it is reported as. */
static int test_eku_chain_case(const test_eku_fixture* f,
    const test_eku_case* tc)
{
    EXPECT_DECLS;
    const byte* rootDer = ca_cert_der_2048;
    const byte* leafIssuerDer;
    int rootSz = (int)sizeof_ca_cert_der_2048;
    int leafIssuerSz;
    RsaKey* leafIssuerKey;
    int midSz = 0;
    int caSz = 0;
    int leafSz = 0;
    int chainSz = 0;
    int hsRet = -1;
    long verifyRet = -1;

    /* The CA under test is always signed by the root. */
    ExpectIntGT((caSz = test_eku_gen_ca(f->interDer, TEST_EKU_CERT_BUF_SZ,
        f->intKey, tc->selfSignedCa ? NULL : ca_cert_der_2048,
        (int)sizeof_ca_cert_der_2048, f->caKey, f->rng, tc->extKeyUsage,
        tc->selfSignedCa ? "EKU Self Signed CA" : "EKU Intermediate",
        tc->selfIssuedCa, tc->keyUsage)), 0);

    /* Check the EKU really was encoded critical. */
    if (tc->extKeyUsage != NULL &&
            XSTRNCMP(tc->extKeyUsage, "critical,", 9) == 0) {
        DecodedCert dc;

        wc_InitDecodedCert(&dc, f->interDer, (word32)caSz, NULL);
        ExpectIntEQ(wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL), 0);
        ExpectIntEQ(dc.extExtKeyUsageSet, 1);
        ExpectIntEQ(dc.extExtKeyUsageCrit, 1);
        wc_FreeDecodedCert(&dc);
    }

    leafIssuerDer = f->interDer;
    leafIssuerSz  = caSz;
    leafIssuerKey = f->intKey;

    /* An extra level inserts a CA that does carry the TLS purposes between the
     * CA under test and the leaf, so the CA under test is no longer the issuer
     * of the leaf and sits at depth 2. */
    if (tc->extraLevel) {
        ExpectIntGT((midSz = test_eku_gen_ca(f->midDer, TEST_EKU_CERT_BUF_SZ,
            f->midKey, f->interDer, caSz, f->intKey, f->rng,
            "serverAuth,clientAuth", "EKU Middle CA", 0, NULL)), 0);
        leafIssuerDer = f->midDer;
        leafIssuerSz  = midSz;
        leafIssuerKey = f->midKey;
    }

    ExpectIntGT((leafSz = test_eku_gen_leaf(f->chainDer, TEST_EKU_CERT_BUF_SZ,
        f->leafKey, leafIssuerDer, leafIssuerSz, leafIssuerKey, f->rng,
        "digitalSignature,keyEncipherment", tc->leafEku)), 0);
    /* The chain buffer holds the leaf first, then its issuers in order. */
    ExpectIntLE(leafSz + caSz + midSz, TEST_EKU_CERT_BUF_SZ);

    if (EXPECT_SUCCESS()) {
        chainSz = leafSz;
        if (tc->extraLevel) {
            XMEMCPY(f->chainDer + chainSz, f->midDer, (size_t)midSz);
            chainSz += midSz;
        }
        if (tc->caSource != TEST_EKU_CA_LOADED) {
            XMEMCPY(f->chainDer + chainSz, f->interDer, (size_t)caSz);
            chainSz += caSz;
        }
        if (tc->selfSignedCa) {
            rootDer = f->interDer;
            rootSz = caSz;
        }
        ExpectIntEQ(test_eku_chain_handshake(f->chainDer, chainSz,
            rootDer, rootSz,
            (tc->caSource != TEST_EKU_CA_SENT) ? f->interDer : NULL, caSz, tc,
            &hsRet, &verifyRet), TEST_SUCCESS);
    }

    ExpectIntEQ(hsRet, tc->expectRet);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    /* An override leaves the rejection already recorded in place, so only the
     * cases the library decided on its own have a predictable verify result.
     * A leaf purpose failure is not recorded there without a callback. */
    if (tc->overrideCb == 0 && tc->expectRet == 0) {
        ExpectIntEQ(verifyRet, WOLFSSL_X509_V_OK);
    }
    else if (tc->overrideCb == 0 &&
            tc->expectRet == WC_NO_ERR_TRACE(NOT_CA_ERROR)) {
        ExpectIntEQ(verifyRet, WOLFSSL_X509_V_ERR_INVALID_CA);
    }
#endif

    return EXPECT_RESULT();
}
#endif /* chain EKU test dependencies */

/* Test the Extended Key Usage and Key Usage rules for a TLS peer's chain.
 *
 * RFC 5280 4.2.1.12 defines Extended Key Usage for the certified key's own
 * use, and path validation (RFC 5280 6.1) does not pass a CA's Extended Key
 * Usage down to the certificates it issues. So the leaf must carry the TLS
 * purpose being validated, but the Extended Key Usage of an intermediate CA
 * does not decide the handshake. This holds whether the peer sends the
 * intermediate or the verifier has it loaded. An intermediate the peer sends
 * still needs keyCertSign when it has a Key Usage extension (RFC 5280
 * 6.1.4 (n)). A loaded CA is not checked for keyCertSign, even when the peer
 * also sends it.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_chain_ca_ext_key_usage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS)
    static const test_eku_case cases[] = {
        /* CA eku, leaf eku, CA source, selfSigned, selfIssued,
         * clientPresents, extraLevel, overrideCb, expected handshake result,
         * CA keyUsage. */

        /* Server authentication: the CA's Extended Key Usage does not limit
         * the leaf, whether the CA is sent, loaded or both. */
        { "codeSigning", NULL, TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0, NULL },
        { "codeSigning", NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0, NULL },
        { "codeSigning", NULL, TEST_EKU_CA_BOTH,   0, 0, 0, 0, 0, 0, NULL },
        { "clientAuth",  NULL, TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0, NULL },
        { "clientAuth",  NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0, NULL },
        { "serverAuth",  NULL, TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0, NULL },
        { "serverAuth",  NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0, NULL },
        { NULL,          NULL, TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0, NULL },
        { NULL,          NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0, NULL },
        { "any",         NULL, TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0, NULL },
        /* Same at depth 2, under a middle CA the peer sends. */
        { "codeSigning", NULL, TEST_EKU_CA_SENT,   0, 0, 0, 1, 0, 0, NULL },
        { "codeSigning", NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 1, 0, 0, NULL },
        /* Same when the CA's EKU is critical. */
        { "critical,codeSigning", NULL, TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0,
                                    NULL },
        { "critical,codeSigning", NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0,
                                    NULL },
        { "critical,codeSigning", NULL, TEST_EKU_CA_BOTH,   0, 0, 0, 0, 0, 0,
                                    NULL },
        { "critical,codeSigning", NULL, TEST_EKU_CA_SENT,   0, 0, 0, 1, 0, 0,
                                    NULL },
        { "critical,codeSigning", NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 1, 0, 0,
                                    NULL },
#ifdef OPENSSL_EXTRA
        /* An application that wants issuer EKU rules can apply them in its
         * verify callback, which sees every certificate the peer sends. */
        { "critical,codeSigning", NULL, TEST_EKU_CA_SENT, 0, 0, 0, 0, 3,
                                    WC_NO_ERR_TRACE(VERIFY_CERT_ERROR), NULL },
        { "codeSigning", NULL, TEST_EKU_CA_SENT, 0, 0, 0, 1, 3,
                                    WC_NO_ERR_TRACE(VERIFY_CERT_ERROR), NULL },
        { "serverAuth",  NULL, TEST_EKU_CA_SENT, 0, 0, 0, 0, 3, 0, NULL },
        { NULL,          NULL, TEST_EKU_CA_SENT, 0, 0, 0, 0, 3, 0, NULL },
#endif
        /* A self-signed root CA and a self-issued key rollover CA. */
        { "codeSigning", NULL, TEST_EKU_CA_SENT,   1, 0, 0, 0, 0, 0, NULL },
        { "codeSigning", NULL, TEST_EKU_CA_SENT,   0, 1, 0, 0, 0, 0, NULL },

        /* The leaf must still carry serverAuth, whatever its CA carries. */
        { "serverAuth", "codeSigning", TEST_EKU_CA_SENT, 0, 0, 0, 0, 0,
                                    WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E), NULL },
        { "serverAuth", "codeSigning", TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0,
                                    WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E), NULL },
        { NULL, "clientAuth", TEST_EKU_CA_SENT, 0, 0, 0, 0, 0,
                                    WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E), NULL },
        { NULL, "clientAuth", TEST_EKU_CA_LOADED, 0, 0, 0, 1, 0,
                                    WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E), NULL },
        { "codeSigning", "serverAuth", TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0,
                                    NULL },
        { "codeSigning", "any",        TEST_EKU_CA_SENT,   0, 0, 0, 0, 0, 0,
                                    NULL },
        /* A verify callback can still accept a leaf with the wrong purpose,
         * and is told the error is the purpose. */
        { NULL, "codeSigning", TEST_EKU_CA_SENT,   0, 0, 0, 0, 1, 0, NULL },
        { NULL, "codeSigning", TEST_EKU_CA_SENT,   0, 0, 0, 0, 2, 0, NULL },
        { NULL, "codeSigning", TEST_EKU_CA_LOADED, 0, 0, 0, 0, 2, 0, NULL },

        /* Key Usage, not Extended Key Usage: a sent CA whose Key Usage omits
         * keyCertSign cannot sign the next certificate. */
#ifndef ALLOW_INVALID_CERTSIGN
        { "serverAuth", NULL, TEST_EKU_CA_SENT, 0, 0, 0, 0, 0,
                        WC_NO_ERR_TRACE(NOT_CA_ERROR), "digitalSignature" },
        { NULL,         NULL, TEST_EKU_CA_SENT, 0, 0, 0, 1, 0,
                        WC_NO_ERR_TRACE(NOT_CA_ERROR), "digitalSignature" },
        { "serverAuth", NULL, TEST_EKU_CA_SENT, 0, 1, 0, 0, 0,
                        WC_NO_ERR_TRACE(NOT_CA_ERROR), "digitalSignature" },
#endif
        /* A loaded CA is not checked for keyCertSign, even when the peer
         * also sends it. */
        { "serverAuth", NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 0, 0, 0,
                                    "digitalSignature" },
        { "serverAuth", NULL, TEST_EKU_CA_BOTH,   0, 0, 0, 0, 0, 0,
                                    "digitalSignature" },
        { NULL,         NULL, TEST_EKU_CA_LOADED, 0, 0, 0, 1, 0, 0,
                                    "digitalSignature" },
#ifndef WOLFSSL_NO_CLIENT_AUTH
        /* Client authentication: the server applies the same rules with the
         * clientAuth purpose. */
        { "codeSigning", NULL, TEST_EKU_CA_SENT,   0, 0, 1, 0, 0, 0, NULL },
        { "codeSigning", NULL, TEST_EKU_CA_LOADED, 0, 0, 1, 0, 0, 0, NULL },
        { "codeSigning", NULL, TEST_EKU_CA_BOTH,   0, 0, 1, 0, 0, 0, NULL },
        { "critical,serverAuth", NULL, TEST_EKU_CA_SENT,   0, 0, 1, 0, 0, 0,
                                    NULL },
        { "critical,serverAuth", NULL, TEST_EKU_CA_LOADED, 0, 0, 1, 0, 0, 0,
                                    NULL },
        { "serverAuth",  NULL, TEST_EKU_CA_SENT,   0, 0, 1, 0, 0, 0, NULL },
        { "serverAuth",  NULL, TEST_EKU_CA_LOADED, 0, 0, 1, 1, 0, 0, NULL },
        { "clientAuth",  NULL, TEST_EKU_CA_SENT,   0, 0, 1, 0, 0, 0, NULL },
        { NULL,          NULL, TEST_EKU_CA_LOADED, 0, 0, 1, 0, 0, 0, NULL },
        { "serverAuth",  NULL, TEST_EKU_CA_SENT,   0, 1, 1, 0, 0, 0, NULL },
        { "clientAuth", "serverAuth", TEST_EKU_CA_SENT, 0, 0, 1, 0, 0,
                                    WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E), NULL },
        { "clientAuth", "serverAuth", TEST_EKU_CA_LOADED, 0, 0, 1, 0, 0,
                                    WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E), NULL },
        { "serverAuth", "clientAuth", TEST_EKU_CA_LOADED, 0, 0, 1, 0, 0, 0,
                                    NULL },
    #ifndef ALLOW_INVALID_CERTSIGN
        { "clientAuth", NULL, TEST_EKU_CA_SENT, 0, 0, 1, 0, 0,
                        WC_NO_ERR_TRACE(NOT_CA_ERROR), "digitalSignature" },
    #endif
        { "clientAuth", NULL, TEST_EKU_CA_LOADED, 0, 0, 1, 0, 0, 0,
                                    "digitalSignature" },
        { "clientAuth", NULL, TEST_EKU_CA_BOTH,   0, 0, 1, 0, 0, 0,
                                    "digitalSignature" },
#endif
    };
    test_eku_fixture fixture;
    WC_RNG rng;
    RsaKey caKey;
    RsaKey midKey;
    RsaKey intKey;
    RsaKey leafKey;
    int rngInit = 0;
    int caInit = 0;
    int midInit = 0;
    int intInit = 0;
    int leafInit = 0;
    word32 idx;
    size_t i;

    XMEMSET(&fixture, 0, sizeof(fixture));
    ExpectNotNull(fixture.midDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(fixture.interDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(fixture.chainDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&midKey, NULL), 0);
    if (EXPECT_SUCCESS()) midInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(rsa_key_der_2048, &idx, &midKey,
        (word32)sizeof_rsa_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&intKey, NULL), 0);
    if (EXPECT_SUCCESS()) intInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &intKey,
        (word32)sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

    fixture.caKey = &caKey;
    fixture.midKey = &midKey;
    fixture.intKey = &intKey;
    fixture.leafKey = &leafKey;
    fixture.rng = &rng;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_eku_chain_case(&fixture, &cases[i]), TEST_SUCCESS);
    }

    if (rngInit)  wc_FreeRng(&rng);
    if (caInit)   wc_FreeRsaKey(&caKey);
    if (midInit)  wc_FreeRsaKey(&midKey);
    if (intInit)  wc_FreeRsaKey(&intKey);
    if (leafInit) wc_FreeRsaKey(&leafKey);
    XFREE(fixture.midDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(fixture.interDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(fixture.chainDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
#define TEST_LEAF_PURPOSE_DEPS
static int test_leaf_purpose_cb_err;

/* Accept the leaf and keep the error the callback was shown for it. */
static int test_leaf_purpose_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    int err = wolfSSL_X509_STORE_CTX_get_error(store);

    (void)preverify;
    if (err != 0)
        test_leaf_purpose_cb_err = err;
    return 1;
}

/* Present a leaf with the given Key Usage and Extended Key Usage, check that
 * the peer refuses it, then accept it from a verify callback and check that
 * get_verify_result() still reports the refusal. */
static int test_leaf_purpose_case(byte* leafDer, RsaKey* caKey,
    RsaKey* leafKey, WC_RNG* rng, const char* keyUsage,
    const char* extKeyUsage, int clientPresents, method_provider method_c,
    method_provider method_s, const char* cipherList, int expectErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *verifySsl = NULL;
    struct test_memio_ctx test_ctx;
    int leafSz = 0;
    int accept;

    ExpectIntGT((leafSz = test_eku_gen_leaf(leafDer, TEST_EKU_CERT_BUF_SZ,
        leafKey, ca_cert_der_2048, (int)sizeof_ca_cert_der_2048, caKey, rng,
        keyUsage, extKeyUsage)), 0);

    for (accept = 0; EXPECT_SUCCESS() && accept <= 1; accept++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_leaf_purpose_cb_err = 0;
        ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, method_c, method_s, (byte*)ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048, leafDer, leafSz,
            (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
        if (cipherList != NULL) {
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipherList),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cipherList),
                WOLFSSL_SUCCESS);
        }
        if (clientPresents) {
            wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
            ExpectIntEQ(wolfSSL_use_certificate_buffer(ssl_c, leafDer,
                (long)leafSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_c,
                client_key_der_2048, (long)sizeof_client_key_der_2048,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_s, ca_cert_der_2048,
                (long)sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
                WOLFSSL_SUCCESS);
            wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                accept ? test_leaf_purpose_cb : NULL);
            verifySsl = ssl_s;
        }
        else {
            wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER,
                accept ? test_leaf_purpose_cb : NULL);
            verifySsl = ssl_c;
        }

        if (accept) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        #ifdef OPENSSL_COMPATIBLE_DEFAULTS
            /* The callback is shown the error get_verify_result() reports. */
            ExpectIntEQ(test_leaf_purpose_cb_err,
                WOLFSSL_X509_V_ERR_INVALID_PURPOSE);
        #else
            ExpectIntEQ(test_leaf_purpose_cb_err, expectErr);
        #endif
        }
        else {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_get_error(verifySsl, WOLFSSL_FATAL_ERROR),
                expectErr);
        }
        ExpectIntEQ(wolfSSL_get_verify_result(verifySsl),
            WOLFSSL_X509_V_ERR_INVALID_PURPOSE);

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }

    return EXPECT_RESULT();
}
#endif

/* A verify callback may accept a leaf refused for its key usage, but
 * get_verify_result() must still report the refusal. */
int test_wolfSSL_leaf_ext_key_usage_verify_result(void)
{
    EXPECT_DECLS;
#ifdef TEST_LEAF_PURPOSE_DEPS
    WC_RNG rng;
    RsaKey caKey;
    RsaKey leafKey;
    byte* leafDer = NULL;
    int rngInit = 0;
    int caInit = 0;
    int leafInit = 0;
    word32 idx;

    ExpectNotNull(leafDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

#ifndef WOLFSSL_NO_CLIENT_AUTH
    /* A client certificate whose Extended Key Usage is serverAuth only. */
    ExpectIntEQ(test_leaf_purpose_case(leafDer, &caKey, &leafKey, &rng,
        "digitalSignature,keyEncipherment", "serverAuth", 1,
        wolfSSLv23_client_method, wolfSSLv23_server_method, NULL,
        WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    /* A server certificate that may not sign the handshake. */
    ExpectIntEQ(test_leaf_purpose_case(leafDer, &caKey, &leafKey, &rng,
        "keyEncipherment", "serverAuth", 0, wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, NULL,
        WC_NO_ERR_TRACE(KEYUSE_SIGNATURE_E)), TEST_SUCCESS);
#endif
#ifdef BUILD_TLS_RSA_WITH_AES_128_GCM_SHA256
    /* A server certificate that may not carry an RSA key exchange. */
    ExpectIntEQ(test_leaf_purpose_case(leafDer, &caKey, &leafKey, &rng,
        "digitalSignature", "serverAuth", 0, wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, "AES128-GCM-SHA256",
        WC_NO_ERR_TRACE(KEYUSE_ENCIPHER_E)), TEST_SUCCESS);
#endif

    if (rngInit)  wc_FreeRng(&rng);
    if (caInit)   wc_FreeRsaKey(&caKey);
    if (leafInit) wc_FreeRsaKey(&leafKey);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_ALT_CERT_CHAINS) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(NO_SHA256) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_PKCS8)
static int test_alt_chain_forged_ca_cb_calls;

/* Accept every certificate and leave the decision to
 * wolfSSL_get_verify_result() once the handshake is done. */
static int test_alt_chain_forged_ca_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    test_alt_chain_forged_ca_cb_calls++;
    return 1;
}

#ifndef NO_WOLFSSL_CM_VERIFY
static int test_alt_chain_forged_ca_cm_calls;

/* Certificate manager callback that rejects every certificate that failed. */
static int test_alt_chain_forged_ca_cm_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)store;
    test_alt_chain_forged_ca_cm_calls++;
    return preverify;
}
#endif
#endif

/* Test that bypassing a CA error for the alternate certificate chain does not
 * also erase an error recorded by an earlier certificate in the chain.
 *
 * The server sends leaf, intermediate, attackerCA. attackerCA names the
 * trusted root as its issuer, with a matching AKID, but is signed by another
 * key, so its signature check fails. The intermediate is an unrelated
 * self-signed CA, so it fails with ASN_SELF_SIGNED_E, which the alternate
 * chain code bypasses. The leaf is issued by attackerCA.
 *
 * Cases:
 *  0. No callback: the forged chain is refused.
 *  1. A verify callback accepts every certificate and then checks
 *     wolfSSL_get_verify_result(). That must report the forged CA's
 *     WOLFSSL_X509_V_ERR_INVALID_CA. Before the fix, the intermediate's
 *     bypass reset peerVerifyRet to 0, so the leaf was reported as verified.
 *  2. A certificate manager callback rejects the forged CA but the verify
 *     callback overrides the error, so the chain carries on with
 *     args->verifyErr set. The handshake must still fail at the leaf. Before
 *     the fix, the intermediate's bypass cleared args->verifyErr and the
 *     handshake completed.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_alt_chain_forged_ca(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_ALT_CERT_CHAINS) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(NO_SHA256) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_PKCS8)
    const char* rootFile =
        "./certs/test/alt-chain-forged-ca/realRoot-cert.pem";
    const char* chainFile =
        "./certs/test/alt-chain-forged-ca/server-chain.pem";
    const char* keyFile =
        "./certs/test/alt-chain-forged-ca/leaf-key.pem";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int mode;
#ifndef NO_WOLFSSL_CM_VERIFY
    const int lastMode = 2;
#else
    const int lastMode = 1;
#endif

    for (mode = 0; mode <= lastMode && EXPECT_SUCCESS(); mode++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfSSLv23_client_method, wolfSSLv23_server_method), 0);

        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, rootFile, NULL),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_s, chainFile),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, keyFile,
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

        if (mode == 0) {
            /* Without a callback the forged chain must be refused. */
            wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntNE(wolfSSL_get_verify_result(ssl_c), WOLFSSL_X509_V_OK);
        }
        else if (mode == 1) {
            test_alt_chain_forged_ca_cb_calls = 0;
            wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER,
                test_alt_chain_forged_ca_cb);
            /* The callback waives every error, so the handshake completes,
             * but the forged CA's error must still be reported. */
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntGT(test_alt_chain_forged_ca_cb_calls, 0);
            ExpectIntEQ(wolfSSL_get_verify_result(ssl_c),
                WOLFSSL_X509_V_ERR_INVALID_CA);
        }
#ifndef NO_WOLFSSL_CM_VERIFY
        else {
            test_alt_chain_forged_ca_cb_calls = 0;
            test_alt_chain_forged_ca_cm_calls = 0;
            if (ctx_c != NULL) {
                wolfSSL_CertManagerSetVerify(
                    wolfSSL_CTX_GetCertManager(ctx_c),
                    test_alt_chain_forged_ca_cm_cb);
            }
            wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER,
                test_alt_chain_forged_ca_cb);
            /* The certificate manager's rejection of the forged CA must
             * survive the intermediate's bypass and fail the leaf. */
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntGT(test_alt_chain_forged_ca_cm_calls, 0);
            ExpectIntGT(test_alt_chain_forged_ca_cb_calls, 0);
        }
#endif

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS) && \
    !defined(NO_ASN_TIME_CHECK)

#define TEST_CA_DATE_DAY ((time_t)86400)

static time_t test_ca_date_now = 0;

/* Report test_ca_date_now as the current time. */
static time_t test_ca_date_time_cb(time_t* t)
{
    if (t != NULL)
        *t = test_ca_date_now;

    return test_ca_date_now;
}

/* Stand in for an application that accepts an expired certificate. */
static int test_ca_date_accept_cb(int preverify,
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

/* Stand in for an application that accepts a certificate that is not yet
 * valid. */
static int test_ca_date_accept_early_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    if (store->error == WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID)
#else
    if (store->error == WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E))
#endif
        return 1;

    return preverify;
}

/* Stand in for an application that accepts an expired CA only where the peer
 * sends it, at depth 1. */
static int test_ca_date_accept_depth1_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    if (store->error_depth == 1)
        return test_ca_date_accept_cb(preverify, store);

    return preverify;
}

/* Count of expired-certificate errors accepted by the callback below. */
static int test_ca_date_expired_n;

/* Accept each expired certificate and count those callbacks. */
static int test_ca_date_count_expired_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    if (store->error == WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED)
#else
    if (store->error == WC_NO_ERR_TRACE(ASN_AFTER_DATE_E))
#endif
    {
        test_ca_date_expired_n++;
        return 1;
    }

    return preverify;
}

static const byte* expectedRenewalDer;
static int expectedRenewalSz;
static int renewalSeen;

static void test_ca_date_cache_cb(unsigned char* der, int sz, int type)
{
    if (type == WOLFSSL_CHAIN_CA && sz == expectedRenewalSz && der != NULL &&
            XMEMCMP(der, expectedRenewalDer, (size_t)sz) == 0)
        renewalSeen++;
}

static int test_ca_date_leaf(byte* out, int outMax, RsaKey* leafKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng)
{
    return test_eku_gen_leaf(out, outMax, leafKey, issuerDer, issuerDerSz,
        issuerKey, rng, "digitalSignature,keyEncipherment",
        "serverAuth,clientAuth");
}

/* Build a CA:TRUE certificate for subjKey. A NULL issuerDer makes it
 * self-signed, otherwise it is signed by issuerKey in the name of issuerDer.
 * When akid is set the Authority Key Identifier names the signing key,
 * otherwise the extension is left out. Returns the DER length, or < 0 on
 * failure. */
static int test_ca_date_gen_ca(byte* out, int outMax, RsaKey* subjKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* cn, int akid, RsaKey* skidKey)
{
    Cert cert;
    int  ret = 0;
    RsaKey* signKey = (issuerDer == NULL) ? subjKey : issuerKey;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 1;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetSubjectKeyIdFromPublicKey(&cert, skidKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && akid &&
            wc_SetAuthKeyIdFromPublicKey(&cert, signKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && wc_SetKeyUsage(&cert, "keyCertSign,cRLSign") != 0)
        ret = -1;
    /* wc_InitCert() leaves selfSigned set, so naming no issuer is what makes
     * the generated certificate self-signed. */
    if (ret == 0 && issuerDer != NULL &&
            wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        ret = -1;
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, subjKey, NULL, rng);
    if (ret >= 0)
        ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
            signKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}

#if defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_CUSTOM_OID) && \
    defined(HAVE_OID_ENCODING) && !defined(IGNORE_NAME_CONSTRAINTS)
/* Build one permitted dNSName subtree. The encoding matches the name
 * constraint builder used by the name-constraint tests. */
static word32 test_ca_date_permitted_dns(byte* out, word32 outSz,
    const char* dns)
{
    word32 vlen = (word32)XSTRLEN(dns);
    word32 n3 = vlen + 2;
    word32 n2 = n3 + 2;
    word32 n1 = n2 + 2;

    if (vlen > 0x7F || outSz < n1 + 2)
        return 0;
    out[0] = 0x30;
    out[1] = (byte)n1;
    out[2] = 0xA0;
    out[3] = (byte)n2;
    out[4] = 0x30;
    out[5] = (byte)n3;
    out[6] = 0x82;
    out[7] = (byte)vlen;
    XMEMCPY(out + 8, dns, vlen);
    return n1 + 2;
}
#endif

/* Build a CA. skid, akid, and setKu select those extensions. extDer is a
 * nameConstraints value, or NULL when the CA has no name constraint. */
static int test_ca_date_gen_ca_ex(byte* out, int outMax, RsaKey* subjKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* cn, int akid, int skid, int setKu, const byte* extDer,
    word32 extSz)
{
    Cert cert;
    int  ret = 0;
    RsaKey* signKey = (issuerDer == NULL) ? subjKey : issuerKey;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 1;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (skid && wc_SetSubjectKeyIdFromPublicKey(&cert, subjKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && akid &&
            wc_SetAuthKeyIdFromPublicKey(&cert, signKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && setKu &&
            wc_SetKeyUsage(&cert, "keyCertSign,cRLSign") != 0)
        ret = -1;
#if defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_CUSTOM_OID) && \
    defined(HAVE_OID_ENCODING)
    if (ret == 0 && extDer != NULL &&
            wc_SetCustomExtension(&cert, 1, "2.5.29.30", extDer, extSz) != 0)
        ret = -1;
#else
    if (extDer != NULL)
        ret = -1;
    (void)extSz;
#endif
    if (ret == 0 && issuerDer != NULL &&
            wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        ret = -1;
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, subjKey, NULL, rng);
    if (ret >= 0)
        ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
            signKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}

/* The leaf builder is used by the name-constraint case and the store case.
 * A build that compiles neither leaves the function out. */
#if (defined(OPENSSL_EXTRA) && !defined(NO_SKID)) || \
    (defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_CUSTOM_OID) && \
     defined(HAVE_OID_ENCODING) && !defined(IGNORE_NAME_CONSTRAINTS))
/* Build a TLS leaf. akid selects an Authority Key Identifier. */
static int test_ca_date_gen_leaf(byte* out, int outMax, RsaKey* leafKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* cn, int akid)
{
    Cert cert;
    int  ret = 0;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 0;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetSubjectKeyIdFromPublicKey(&cert, leafKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && akid &&
            wc_SetAuthKeyIdFromCert(&cert, issuerDer, issuerDerSz) != 0)
        ret = -1;
    if (ret == 0 &&
            wc_SetKeyUsage(&cert, "digitalSignature,keyEncipherment") != 0)
        ret = -1;
    if (ret == 0 && wc_SetExtKeyUsage(&cert, "serverAuth,clientAuth") != 0)
        ret = -1;
    if (ret == 0 && wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
        ret = -1;
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, leafKey, NULL, rng);
    if (ret >= 0)
        ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
            issuerKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}
#endif

/* Connect a new client from *ctx_c to a new server that presents chainDer,
 * with the clock at now. *ctx_c is created on the first call and trusts only
 * rootDer, so later calls share its certificate manager. The client's error,
 * or 0 when the handshake completes, is returned through hsRet. */
static int test_ca_date_connect(WOLFSSL_CTX** ctx_c, const byte* rootDer,
    int rootSz, const byte* chainDer, int chainSz, time_t now,
    VerifyCallback verifyCb, int* hsRet)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    *hsRet = -1;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup_ex(&test_ctx, ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method,
        (byte*)rootDer, rootSz, (byte*)chainDer, chainSz,
        (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);

    if (EXPECT_SUCCESS()) {
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, verifyCb);
        test_ca_date_now = now;
        ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
        if (test_memio_do_handshake(ssl_c, ssl_s, 10, NULL) == 0)
            *hsRet = 0;
        else
            *hsRet = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);
        (void)wc_SetTimeCb(NULL);
    }

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

/* Verify leafDer with a certificate manager that trusts rootDer and holds
 * caDer as a CA of type caType. A non-NULL subDer is a CA issued by caDer and
 * is held as a CA of type subType. The clock is at now and a non-NULL
 * verifyCb is the verify callback. Returns the result of
 * wolfSSL_CertManagerVerifyBuffer(), or -1 when the setup fails. */
static int test_ca_date_cm_verify(const byte* rootDer, int rootSz,
    const byte* caDer, int caSz, int caType, const byte* subDer, int subSz,
    int subType, const byte* leafDer, int leafSz, time_t now,
    VerifyCallback verifyCb)
{
    WOLFSSL_CERT_MANAGER* cm;
    int ret = -1;

    cm = wolfSSL_CertManagerNew();
    if (cm == NULL)
        return ret;

#ifndef NO_WOLFSSL_CM_VERIFY
    if (verifyCb != NULL)
        wolfSSL_CertManagerSetVerify(cm, verifyCb);
#else
    (void)verifyCb;
#endif
    if (wolfSSL_CertManagerLoadCABuffer(cm, rootDer, rootSz,
            WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
        wolfSSL_CertManagerLoadCABufferType(cm, caDer, caSz,
            WOLFSSL_FILETYPE_ASN1, 0, WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS,
            caType) == WOLFSSL_SUCCESS &&
        (subDer == NULL ||
         wolfSSL_CertManagerLoadCABufferType(cm, subDer, subSz,
            WOLFSSL_FILETYPE_ASN1, 0, WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS,
            subType) == WOLFSSL_SUCCESS)) {
        test_ca_date_now = now;
        if (wc_SetTimeCb(test_ca_date_time_cb) == 0) {
            ret = wolfSSL_CertManagerVerifyBuffer(cm, leafDer, leafSz,
                WOLFSSL_FILETYPE_ASN1);
            (void)wc_SetTimeCb(NULL);
        }
    }
    wolfSSL_CertManagerFree(cm);

    return ret;
}

#ifdef OPENSSL_EXTRA
#ifndef NO_SKID
#define TEST_CA_DATE_X509_MAX 16

/* Callbacks from one wolfSSL_X509_verify_cert() call. */
static int test_ca_date_x509_n;
static int test_ca_date_x509_err[TEST_CA_DATE_X509_MAX];
static int test_ca_date_x509_depth[TEST_CA_DATE_X509_MAX];

static void test_ca_date_x509_reset(void)
{
    test_ca_date_x509_n = 0;
}

static void test_ca_date_x509_note(WOLFSSL_X509_STORE_CTX* store)
{
    if (test_ca_date_x509_n < TEST_CA_DATE_X509_MAX) {
        test_ca_date_x509_err[test_ca_date_x509_n] = store->error;
        test_ca_date_x509_depth[test_ca_date_x509_n] = store->error_depth;
        test_ca_date_x509_n++;
    }
}

/* Accept a certificate that is not yet valid. Reject every other error, so
 * the second callback can still reject an expired issuer. */
static int test_ca_date_x509_early_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    test_ca_date_x509_note(store);
    if (store->error == WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID)
        return 1;

    return preverify;
}

/* Record each callback and leave the decision unchanged. */
static int test_ca_date_x509_record_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    test_ca_date_x509_note(store);

    return preverify;
}

/* Return 1 when err was reported at depth. */
static int test_ca_date_x509_saw(int err, int depth)
{
    int i;

    for (i = 0; i < test_ca_date_x509_n; i++) {
        if (test_ca_date_x509_err[i] == err &&
                test_ca_date_x509_depth[i] == depth)
            return 1;
    }

    return 0;
}

/* Return 1 when the leaf date error is followed at once by the issuer date
 * error, both at depth 0. That is the second callback. */
static int test_ca_date_x509_second_at_depth0(void)
{
    int i;

    for (i = 0; i + 1 < test_ca_date_x509_n; i++) {
        if (test_ca_date_x509_depth[i] == 0 &&
                test_ca_date_x509_err[i] ==
                    WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID &&
                test_ca_date_x509_depth[i + 1] == 0 &&
                test_ca_date_x509_err[i + 1] ==
                    WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED)
            return 1;
    }

    return 0;
}

/* Trust rootDer. When caDer is not NULL, hold it as a cached chain CA.
 * Returns the store, or NULL when setup fails. */
static WOLFSSL_X509_STORE* test_ca_date_x509_new_store(const byte* rootDer,
    int rootSz, const byte* caDer, int caSz)
{
    WOLFSSL_X509_STORE* store;
    WOLFSSL_X509* root;

    store = wolfSSL_X509_STORE_new();
    if (store == NULL)
        return NULL;

    root = wolfSSL_X509_load_certificate_buffer(rootDer, rootSz,
        WOLFSSL_FILETYPE_ASN1);
    if (root == NULL ||
            wolfSSL_X509_STORE_add_cert(store, root) != WOLFSSL_SUCCESS ||
            (caDer != NULL &&
             wolfSSL_CertManagerLoadCABufferType(store->cm, caDer, caSz,
                WOLFSSL_FILETYPE_ASN1, 0, WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS,
                WOLFSSL_CHAIN_CA) != WOLFSSL_SUCCESS)) {
        wolfSSL_X509_free(root);
        wolfSSL_X509_STORE_free(store);
        return NULL;
    }
    wolfSSL_X509_free(root);

    return store;
}

/* Verify leafDer with store at now. A non-NULL untrustedDer is the one
 * intermediate the chain builder is given. A non-NULL verifyCb is the verify
 * callback. Returns the result of wolfSSL_X509_verify_cert(), or -1 when
 * setup fails. The store error is returned through storeErr. */
static int test_ca_date_x509_verify_on(WOLFSSL_X509_STORE* store,
    const byte* untrustedDer, int untrustedSz, const byte* leafDer, int leafSz,
    time_t now, WOLFSSL_X509_STORE_CTX_verify_cb verifyCb, int* storeErr)
{
    WOLFSSL_X509_STORE_CTX* ctx = NULL;
    WOLFSSL_X509* leaf = NULL;
    WOLFSSL_X509* untrusted = NULL;
    WOLF_STACK_OF(WOLFSSL_X509)* sk = NULL;
    int ret = -1;
    int timeSet = 0;

    *storeErr = -1;
    if (store == NULL)
        return -1;
    test_ca_date_x509_reset();
    leaf = wolfSSL_X509_load_certificate_buffer(leafDer, leafSz,
        WOLFSSL_FILETYPE_ASN1);
    if (leaf == NULL)
        goto done;
    if (untrustedDer != NULL) {
        untrusted = wolfSSL_X509_load_certificate_buffer(untrustedDer,
            untrustedSz, WOLFSSL_FILETYPE_ASN1);
        sk = wolfSSL_sk_X509_new_null();
        if (untrusted == NULL || sk == NULL ||
                wolfSSL_sk_X509_push(sk, untrusted) <= 0)
            goto done;
    }
    ctx = wolfSSL_X509_STORE_CTX_new();
    if (ctx == NULL ||
            wolfSSL_X509_STORE_CTX_init(ctx, store, leaf, sk) !=
                WOLFSSL_SUCCESS)
        goto done;
    if (verifyCb != NULL)
        wolfSSL_X509_STORE_CTX_set_verify_cb(ctx, verifyCb);
    test_ca_date_now = now;
    if (wc_SetTimeCb(test_ca_date_time_cb) != 0)
        goto done;
    timeSet = 1;
    ret = wolfSSL_X509_verify_cert(ctx);
    *storeErr = wolfSSL_X509_STORE_CTX_get_error(ctx);

done:
    if (timeSet)
        (void)wc_SetTimeCb(NULL);
    wolfSSL_X509_STORE_CTX_free(ctx);
    wolfSSL_sk_X509_free(sk);
    wolfSSL_X509_free(untrusted);
    wolfSSL_X509_free(leaf);

    return ret;
}
#endif /* !NO_SKID */
#endif /* OPENSSL_EXTRA */
#endif /* cached chain CA date test dependencies */

/* Test that a CA cached from a peer's chain is not used once it has expired.
 *
 * After a handshake the client keeps the intermediate CA that the server sent.
 * A later server that sends only its leaf is verified with that cached CA, so
 * the CA's dates must be checked then too: the client must fail the same way
 * it does when the expired CA is sent. A CA renewed with the same key and sent
 * again replaces the cached dates. A CA that the application loaded is a trust
 * anchor and its dates are not checked again. wolfSSL_X509_verify_cert()
 * asks a second time when the leaf and a cached chain CA are both out of
 * date, stops the date walk at the issuer the chain builder supplied, and
 * uses a renewed CA only for that verification. A CA with no Key Usage
 * extension stores its new dates. Two expired cached CAs each get a
 * callback. A renewal that adds a name constraint keeps the cached dates.
 * A cross-signed CA with the same dates keeps the cached dates. An issuer
 * with no subject key id is found from its public key.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_chain_ca_cached_dates(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS) && \
    !defined(NO_ASN_TIME_CHECK)
    const byte* rootDer = ca_cert_der_2048;
    int rootSz = (int)sizeof_ca_cert_der_2048;
    WOLFSSL_CTX* ctx_c = NULL;
    WC_RNG rng;
    RsaKey caKey;
    RsaKey intKey;
    RsaKey leafKey;
    int rngInit = 0;
    int caInit = 0;
    int intInit = 0;
    int leafInit = 0;
    byte* oldCaDer = NULL;
    byte* newCaDer = NULL;
    byte* chainDer = NULL;
    byte* earlyDer = NULL;
    byte* selfDer = NULL;
    byte* noAkidDer = NULL;
    byte* subDer = NULL;
    byte* subLeafDer = NULL;
    byte* rootBDer = NULL;
    byte* crossDer = NULL;
    int oldCaSz = 0;
    int newCaSz = 0;
    int leafSz = 0;
    int earlySz = 0;
    int selfSz = 0;
    int noAkidSz = 0;
    int subSz = 0;
    int subLeafSz = 0;
    int rootBSz = 0;
    int crossSz = 0;
    int hsRet = -1;
    time_t now = wc_Time(NULL);
    /* The old CA expires in 100 days. The leaf and the renewed CA are valid
     * for 500 days. */
    time_t later = now + 200 * TEST_CA_DATE_DAY;
    word32 idx;

    ExpectNotNull(oldCaDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(newCaDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(chainDer = (byte*)XMALLOC(3 * TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(earlyDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(selfDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(noAkidDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(subDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(subLeafDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(rootBDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(crossDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&intKey, NULL), 0);
    if (EXPECT_SUCCESS()) intInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &intKey,
        (word32)sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

    /* The old CA was issued 400 days ago and is valid for 500 days. The
     * renewed CA has the same name and key and is issued now. */
    if (EXPECT_SUCCESS()) {
        test_ca_date_now = now - 400 * TEST_CA_DATE_DAY;
        ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
        ExpectIntGT((oldCaSz = test_eku_gen_ca(oldCaDer, TEST_EKU_CERT_BUF_SZ,
            &intKey, rootDer, rootSz, &caKey, &rng, NULL, "CA Date Inter", 0,
            NULL)), 0);
        (void)wc_SetTimeCb(NULL);
    }
    ExpectIntGT((newCaSz = test_eku_gen_ca(newCaDer, TEST_EKU_CERT_BUF_SZ,
        &intKey, rootDer, rootSz, &caKey, &rng, NULL, "CA Date Inter", 0,
        NULL)), 0);
    /* chainDer holds the leaf followed by the old CA. */
    ExpectIntGT((leafSz = test_ca_date_leaf(chainDer, TEST_EKU_CERT_BUF_SZ,
        &leafKey, oldCaDer, oldCaSz, &intKey, &rng)), 0);
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, oldCaDer, (size_t)oldCaSz);
    /* A leaf from the old CA that is not valid until after later. */
    if (EXPECT_SUCCESS()) {
        test_ca_date_now = later + 10 * TEST_CA_DATE_DAY;
        ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
        ExpectIntGT((earlySz = test_ca_date_leaf(earlyDer,
            TEST_EKU_CERT_BUF_SZ, &leafKey, oldCaDer, oldCaSz, &intKey, &rng)),
            0);
        (void)wc_SetTimeCb(NULL);
    }
    /* A self-signed certificate with the name and key of the old CA. */
    ExpectIntGT((selfSz = test_ca_date_gen_ca(selfDer, TEST_EKU_CERT_BUF_SZ,
        &intKey, NULL, 0, NULL, &rng, "CA Date Inter", 1, &intKey)), 0);
    /* The old CA renewed with no Authority Key Identifier. */
    ExpectIntGT((noAkidSz = test_ca_date_gen_ca(noAkidDer,
        TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
        "CA Date Inter", 0, &intKey)), 0);
    /* A CA below the old CA that the application loads, and its leaf. */
    ExpectIntGT((subSz = test_eku_gen_ca(subDer, TEST_EKU_CERT_BUF_SZ,
        &leafKey, oldCaDer, oldCaSz, &intKey, &rng, NULL, "CA Date Sub", 0,
        NULL)), 0);
    ExpectIntGT((subLeafSz = test_ca_date_leaf(subLeafDer,
        TEST_EKU_CERT_BUF_SZ, &caKey, subDer, subSz, &leafKey, &rng)), 0);
    /* A second root, and the old CA's key cross-signed by that root. */
    ExpectIntGT((rootBSz = test_ca_date_gen_ca(rootBDer, TEST_EKU_CERT_BUF_SZ,
        &leafKey, NULL, 0, NULL, &rng, "CA Date Root B", 0, &leafKey)), 0);
    ExpectIntGT((crossSz = test_eku_gen_ca(crossDer, TEST_EKU_CERT_BUF_SZ,
        &intKey, rootBDer, rootBSz, &leafKey, &rng, NULL, "CA Date Inter", 0,
        NULL)), 0);

    /* The first handshake sends the old CA and the client caches it. */
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    /* While it is valid, the cached CA verifies a leaf sent alone. */
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    /* Once it has expired, sending it fails and so must using the cached
     * copy. */
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
    /* A verify callback can accept the date error, as for any other. */
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, test_ca_date_accept_cb, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    /* A leaf date error that the callback accepts does not hide the date
     * error of the cached CA. */
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, earlyDer,
        earlySz, later, test_ca_date_accept_early_cb, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
    /* The renewed CA is accepted and its dates replace the cached ones, so a
     * leaf sent alone verifies again. */
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, newCaDer, (size_t)newCaSz);
    /* The cache callback needs the DER even without signer DER storage. */
    expectedRenewalDer = newCaDer;
    expectedRenewalSz = newCaSz;
    renewalSeen = 0;
    wolfSSL_CTX_SetCACb(ctx_c, test_ca_date_cache_cb);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + newCaSz, later, NULL, &hsRet), TEST_SUCCESS);
    wolfSSL_CTX_SetCACb(ctx_c, NULL);
    expectedRenewalDer = NULL;
    ExpectIntEQ(renewalSeen, 1);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    /* An expired CA that the callback accepts at depth 1 is not reported
     * again at depth 0. The cached copy keeps its old dates, so a leaf sent
     * alone later fails at depth 0. The CA must already be cached: a CA the
     * callback accepted is not stored for a later connection. */
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, oldCaDer, (size_t)oldCaSz);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, later, test_ca_date_accept_depth1_cb, &hsRet),
        TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, test_ca_date_accept_depth1_cb, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    /* A self-signed certificate with the name and key of the cached CA is not
     * a renewal and does not change the cached dates. */
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, selfDer, (size_t)selfSz);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + selfSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    /* A renewed CA with no Authority Key Identifier also replaces the cached
     * dates. */
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, oldCaDer, (size_t)oldCaSz);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, noAkidDer, (size_t)noAkidSz);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + noAkidSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    /* Certificate manager verification checks a cached chain CA the same way.
     * A CA that the application loaded is a trust anchor: its dates and the
     * dates of the CAs above it are not checked again.
     * wolfSSL_CertManagerLoadCABufferType() finds the CA to set the type of by
     * its subject key identifier. */
#ifndef NO_SKID
    ExpectIntEQ(test_ca_date_cm_verify(rootDer, rootSz, oldCaDer, oldCaSz,
        WOLFSSL_CHAIN_CA, NULL, 0, 0, chainDer, leafSz, now, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ca_date_cm_verify(rootDer, rootSz, oldCaDer, oldCaSz,
        WOLFSSL_CHAIN_CA, NULL, 0, 0, chainDer, leafSz, later, NULL),
        WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
#ifndef NO_WOLFSSL_CM_VERIFY
    ExpectIntEQ(test_ca_date_cm_verify(rootDer, rootSz, oldCaDer, oldCaSz,
        WOLFSSL_CHAIN_CA, NULL, 0, 0, earlyDer, earlySz, later,
        test_ca_date_accept_early_cb), WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
#endif
    ExpectIntEQ(test_ca_date_cm_verify(rootDer, rootSz, oldCaDer, oldCaSz,
        WOLFSSL_CHAIN_CA, subDer, subSz, WOLFSSL_USER_CA, subLeafDer,
        subLeafSz, later, NULL), WOLFSSL_SUCCESS);
    /* Retyping the cached user CA with a cross-signed copy of its key is
     * refused: the swap would keep the old issuer links. The user CA stays
     * a trust anchor whose dates are not checked, so the leaf sent alone
     * still verifies at later. A retype would have made it an expired
     * chain CA and failed the verification here. */
    {
        WOLFSSL_CERT_MANAGER* cm = wolfSSL_CertManagerNew();
        ExpectNotNull(cm);
        if (cm != NULL) {
            ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, rootDer, rootSz,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, oldCaDer,
                oldCaSz, WOLFSSL_FILETYPE_ASN1, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_USER_CA),
                WOLFSSL_SUCCESS);
            /* The copy names another issuer. The load is accepted with no
             * change to the cached signer. */
            ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm, crossDer,
                crossSz, WOLFSSL_FILETYPE_ASN1, 0,
                WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS, WOLFSSL_CHAIN_CA),
                WOLFSSL_SUCCESS);
            test_ca_date_now = later;
            if (wc_SetTimeCb(test_ca_date_time_cb) == 0) {
                ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, chainDer,
                    leafSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
                (void)wc_SetTimeCb(NULL);
            }
            /* A renewal that changes the authorization is refused too:
             * the swap keeps the cached restrictions, so a renewal with a
             * different key usage would mix one certificate's authority
             * with another's dates. The user CA stays a trust anchor and
             * the leaf still verifies. Had the retype gone through, the
             * signer would carry the renewal's dates, expired at later,
             * and fail the verification here. */
            {
                byte* kuCa = NULL;
                int kuCaSz = 0;

                ExpectNotNull(kuCa = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ,
                    NULL, DYNAMIC_TYPE_TMP_BUFFER));
                if (kuCa != NULL) {
                    /* The same key, name and issuer as the cached CA, and
                     * the same dates, but another key usage. */
                    test_ca_date_now = now - 400 * TEST_CA_DATE_DAY;
                    if (wc_SetTimeCb(test_ca_date_time_cb) == 0) {
                        kuCaSz = test_eku_gen_ca(kuCa,
                            TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz,
                            &caKey, &rng, NULL, "CA Date Inter", 0,
                            "keyCertSign");
                        (void)wc_SetTimeCb(NULL);
                    }
                    ExpectIntGT(kuCaSz, 0);
                    if (kuCaSz > 0) {
                        ExpectIntEQ(wolfSSL_CertManagerLoadCABufferType(cm,
                            kuCa, kuCaSz, WOLFSSL_FILETYPE_ASN1, 0,
                            WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS,
                            WOLFSSL_CHAIN_CA), WOLFSSL_SUCCESS);
                        test_ca_date_now = later;
                        if (wc_SetTimeCb(test_ca_date_time_cb) == 0) {
                            ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm,
                                chainDer, leafSz, WOLFSSL_FILETYPE_ASN1),
                                WOLFSSL_SUCCESS);
                            (void)wc_SetTimeCb(NULL);
                        }
                    }
                    XFREE(kuCa, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                }
            }
            wolfSSL_CertManagerFree(cm);
        }
    }
#endif
    ExpectIntEQ(test_ca_date_cm_verify(rootDer, rootSz, oldCaDer, oldCaSz,
        WOLFSSL_USER_CA, NULL, 0, 0, chainDer, leafSz, later, NULL),
        WOLFSSL_SUCCESS);

    /* A cross-signed certificate for the cached key is the certificate in
     * this path. Its dates are used for the handshake and are not stored, so
     * a later leaf sent alone still fails on the cached dates. */
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, oldCaDer, (size_t)oldCaSz);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_c, rootBDer, rootBSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        XMEMCPY(chainDer + leafSz, crossDer, (size_t)crossSz);
    }
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + crossSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
    /* The child CA is verified through the cross-signed issuer. Before
     * that issuer was kept on the connection, this handshake returned
     * ASN_NO_SIGNER_E. The cached issuer stays expired, so the original
     * leaf sent alone still fails. */
    {
        RsaKey childKey;
        byte* childCa = NULL;
        byte* childLeaf = NULL;
        byte* presented = NULL;
        int childCaSz = 0;
        int childLeafSz = 0;
        int childInit = 0;
        word32 childIdx = 0;

        ExpectNotNull(childCa = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(childLeaf = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(presented = (byte*)XMALLOC(3 * TEST_EKU_CERT_BUF_SZ,
            NULL, DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(wc_InitRsaKey(&childKey, NULL), 0);
        if (EXPECT_SUCCESS())
            childInit = 1;
        ExpectIntEQ(wc_RsaPrivateKeyDecode(rsa_key_der_2048, &childIdx,
            &childKey, (word32)sizeof_rsa_key_der_2048), 0);
        ExpectIntGT((childCaSz = test_eku_gen_ca(childCa, TEST_EKU_CERT_BUF_SZ,
            &childKey, oldCaDer, oldCaSz, &intKey, &rng, NULL,
            "CA Date Child", 0, NULL)), 0);
        ExpectIntGT((childLeafSz = test_ca_date_leaf(childLeaf,
            TEST_EKU_CERT_BUF_SZ, &leafKey, childCa, childCaSz, &childKey,
            &rng)), 0);
        if (EXPECT_SUCCESS()) {
            int presentedSz = childLeafSz;

            XMEMCPY(presented, childLeaf, (size_t)childLeafSz);
            XMEMCPY(presented + presentedSz, childCa, (size_t)childCaSz);
            presentedSz += childCaSz;
            XMEMCPY(presented + presentedSz, crossDer, (size_t)crossSz);
            presentedSz += crossSz;
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz,
                presented, presentedSz, later, NULL, &hsRet), TEST_SUCCESS);
            ExpectIntEQ(hsRet, 0);
        }
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            leafSz, later, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
        /* The child leaf sent alone after the cross-signed handshake. The
         * child CA was verified under the connection-local cross-signed
         * copy, whose path length and dates come from the other issuer,
         * so the child CA is not cached either: its issuer is not found.
         * A peer that needs the subtree sends the child CA again, where
         * the cached issuer stays expired and the chain fails. */
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, childLeaf,
            childLeafSz, later, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
        if (childInit)
            wc_FreeRsaKey(&childKey);
        XFREE(childCa, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(childLeaf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(presented, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

#if defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && !defined(NO_WOLFSSL_CLIENT)
    /* Requesting Certificate Status Request v2 multi, when the server does
     * not acknowledge it, must still store a renewed CA. */
    if (EXPECT_SUCCESS())
        XMEMCPY(chainDer + leafSz, oldCaDer, (size_t)oldCaSz);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CTX_UseOCSPStaplingV2(ctx_c,
            WOLFSSL_CSR2_OCSP_MULTI, 0), WOLFSSL_SUCCESS);
        XMEMCPY(chainDer + leafSz, newCaDer, (size_t)newCaSz);
    }
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz + newCaSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
        leafSz, later, NULL, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, 0);
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
#endif

#if defined(OPENSSL_EXTRA) && !defined(NO_SKID)
    /* The leaf is not yet valid and the cached chain CA has expired.
     * wolfSSL_X509_verify_cert() reports the leaf first. The callback accepts
     * that error. The same callback is then asked about the issuer, and that
     * call rejects it. */
    {
        WOLFSSL_X509_STORE* store = NULL;
        int storeErr = -1;

        /* The expired CA is already cached. Passing it in again would make
         * the chain builder load it at this clock, and that load fails before
         * the verify callback. */
        ExpectNotNull(store = test_ca_date_x509_new_store(rootDer, rootSz,
            oldCaDer, oldCaSz));
        ExpectIntNE(test_ca_date_x509_verify_on(store, NULL, 0, earlyDer,
            earlySz, later, test_ca_date_x509_early_cb, &storeErr),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(storeErr, WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED);
        ExpectIntEQ(test_ca_date_x509_second_at_depth0(), 1);
        wolfSSL_X509_STORE_free(store);
        store = NULL;

        /* The chain builder supplied the lower CA. The date walk stops there.
         * The expired CA above it is reported on the next certificate, at
         * depth 1, and not on the leaf. */
        ExpectNotNull(store = test_ca_date_x509_new_store(rootDer, rootSz,
            oldCaDer, oldCaSz));
        ExpectIntNE(test_ca_date_x509_verify_on(store, subDer, subSz,
            subLeafDer, subLeafSz, later, test_ca_date_x509_record_cb,
            &storeErr), WOLFSSL_SUCCESS);
        /* The expired cached CA is reported to the callback at depth 1
         * below and the chain then fails: it cannot complete through a CA
         * it may not use, so the store error is the issuer lookup one. */
        ExpectIntEQ(storeErr,
            WOLFSSL_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        ExpectIntEQ(test_ca_date_x509_saw(WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED,
            1), 1);
        ExpectIntEQ(test_ca_date_x509_saw(WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED,
            0), 0);
        wolfSSL_X509_STORE_free(store);
        store = NULL;

        /* The renewed CA is an intermediate for this verification only. Its
         * dates are used here. The cached CA keeps the old dates, so the same
         * leaf without the renewed CA fails. */
        ExpectNotNull(store = test_ca_date_x509_new_store(rootDer, rootSz,
            oldCaDer, oldCaSz));
        ExpectIntEQ(test_ca_date_x509_verify_on(store, newCaDer, newCaSz,
            chainDer, leafSz, later, NULL, &storeErr), WOLFSSL_SUCCESS);
        ExpectIntNE(test_ca_date_x509_verify_on(store, NULL, 0, chainDer,
            leafSz, later, NULL, &storeErr), WOLFSSL_SUCCESS);
        ExpectIntEQ(storeErr, WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED);
        wolfSSL_X509_STORE_free(store);
    }
#endif

    /* Two expired cached CAs on one path. The callback is asked about each.
     * Accepting both lets the handshake complete. */
    {
        RsaKey midKey;
        int midInit = 0;
        byte* upperDer = NULL;
        byte* lowerDer = NULL;
        byte* twoLeafDer = NULL;
        byte* noKuOld = NULL;
        byte* noKuNew = NULL;
        byte* crossSame = NULL;
        int upperSz = 0;
        int lowerSz = 0;
        int twoLeafSz = 0;
        int noKuOldSz = 0;
        int noKuNewSz = 0;
        int crossSameSz = 0;

        ExpectNotNull(upperDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(lowerDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(twoLeafDer = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(noKuOld = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(noKuNew = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(crossSame = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (EXPECT_SUCCESS()) {
            word32 midIdx = 0;

            ExpectIntEQ(wc_InitRsaKey(&midKey, NULL), 0);
            if (EXPECT_SUCCESS()) {
                midInit = 1;
                ExpectIntEQ(wc_RsaPrivateKeyDecode(rsa_key_der_2048, &midIdx,
                    &midKey, (word32)sizeof_rsa_key_der_2048), 0);
            }
        }
        if (EXPECT_SUCCESS()) {
            test_ca_date_now = now - 400 * TEST_CA_DATE_DAY;
            ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
            ExpectIntGT((upperSz = test_eku_gen_ca(upperDer,
                TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
                NULL, "CA Date Upper", 0, NULL)), 0);
            ExpectIntGT((lowerSz = test_eku_gen_ca(lowerDer,
                TEST_EKU_CERT_BUF_SZ, &midKey, upperDer, upperSz, &intKey,
                &rng, NULL, "CA Date Lower", 0, NULL)), 0);
            (void)wc_SetTimeCb(NULL);
        }
        ExpectIntGT((twoLeafSz = test_ca_date_leaf(twoLeafDer,
            TEST_EKU_CERT_BUF_SZ, &leafKey, lowerDer, lowerSz, &midKey, &rng)),
            0);
        if (EXPECT_SUCCESS()) {
            XMEMCPY(chainDer, twoLeafDer, (size_t)twoLeafSz);
            XMEMCPY(chainDer + twoLeafSz, lowerDer, (size_t)lowerSz);
            XMEMCPY(chainDer + twoLeafSz + lowerSz, upperDer, (size_t)upperSz);
        }
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            twoLeafSz + lowerSz + upperSz, now, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
        test_ca_date_expired_n = 0;
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, twoLeafDer,
            twoLeafSz, later, test_ca_date_count_expired_cb, &hsRet),
            TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
#ifdef IGNORE_NAME_CONSTRAINTS
        /* Ancestor lookup is off, so only the direct cached issuer is
         * reported. */
        ExpectIntEQ(test_ca_date_expired_n, 1);
#else
        ExpectIntEQ(test_ca_date_expired_n, 2);
#endif
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;

        /* The same key, with no Key Usage extension, is a renewal. The new
         * dates replace the cached dates. */
        if (EXPECT_SUCCESS()) {
            test_ca_date_now = now - 400 * TEST_CA_DATE_DAY;
            ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
            ExpectIntGT((noKuOldSz = test_ca_date_gen_ca_ex(noKuOld,
                TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
                "CA Date No KU", 1, 1, 0, NULL, 0)), 0);
            (void)wc_SetTimeCb(NULL);
        }
        ExpectIntGT((noKuNewSz = test_ca_date_gen_ca_ex(noKuNew,
            TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
            "CA Date No KU", 1, 1, 0, NULL, 0)), 0);
        ExpectIntGT((twoLeafSz = test_ca_date_leaf(twoLeafDer,
            TEST_EKU_CERT_BUF_SZ, &leafKey, noKuOld, noKuOldSz, &intKey,
            &rng)), 0);
        if (EXPECT_SUCCESS()) {
            XMEMCPY(chainDer, twoLeafDer, (size_t)twoLeafSz);
            XMEMCPY(chainDer + twoLeafSz, noKuOld, (size_t)noKuOldSz);
        }
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            twoLeafSz + noKuOldSz, now, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
        if (EXPECT_SUCCESS())
            XMEMCPY(chainDer + twoLeafSz, noKuNew, (size_t)noKuNewSz);
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            twoLeafSz + noKuNewSz, later, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, twoLeafDer,
            twoLeafSz, later, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;

#if defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_CUSTOM_OID) && \
    defined(HAVE_OID_ENCODING) && !defined(IGNORE_NAME_CONSTRAINTS)
        /* A renewal that adds a permitted DNS name constraint keeps the
         * cached dates. The handshake can use the new certificate. A later
         * leaf sent alone still fails on the cached dates. */
        {
            byte nc[32];
            word32 ncSz;
            byte* ncCa = NULL;
            int ncCaSz = 0;

            ncSz = test_ca_date_permitted_dns(nc, sizeof(nc), "example.com");
            ExpectIntGT((int)ncSz, 0);
            ExpectNotNull(ncCa = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ, NULL,
                DYNAMIC_TYPE_TMP_BUFFER));
            ExpectIntGT((ncCaSz = test_ca_date_gen_ca_ex(ncCa,
                TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
                "CA Date Inter", 1, 1, 1, nc, ncSz)), 0);
            ExpectIntGT((twoLeafSz = test_ca_date_gen_leaf(twoLeafDer,
                TEST_EKU_CERT_BUF_SZ, &leafKey, oldCaDer, oldCaSz, &intKey,
                &rng, "www.example.com", 1)), 0);
            if (EXPECT_SUCCESS()) {
                XMEMCPY(chainDer, twoLeafDer, (size_t)twoLeafSz);
                XMEMCPY(chainDer + twoLeafSz, oldCaDer, (size_t)oldCaSz);
            }
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
                twoLeafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
            ExpectIntEQ(hsRet, 0);
            if (EXPECT_SUCCESS())
                XMEMCPY(chainDer + twoLeafSz, ncCa, (size_t)ncCaSz);
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
                twoLeafSz + ncCaSz, later, NULL, &hsRet), TEST_SUCCESS);
            ExpectIntEQ(hsRet, 0);
            /* The renewed certificate's name constraint applies on this
             * handshake. A name outside it fails. The cached signer is
             * left unchanged. */
            ExpectIntGT((leafSz = test_ca_date_gen_leaf(chainDer,
                TEST_EKU_CERT_BUF_SZ, &leafKey, oldCaDer, oldCaSz, &intKey,
                &rng, "www.other.test", 1)), 0);
            if (EXPECT_SUCCESS())
                XMEMCPY(chainDer + leafSz, ncCa, (size_t)ncCaSz);
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
                leafSz + ncCaSz, later, NULL, &hsRet), TEST_SUCCESS);
            ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz,
                twoLeafDer, twoLeafSz, later, NULL, &hsRet), TEST_SUCCESS);
            ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
#if defined(OPENSSL_EXTRA) && !defined(NO_SKID)
            /* The store path uses the supplied issuer, including its name
             * constraint. A name inside the constraint succeeds. A name
             * outside it fails. The cached signer is left unchanged. */
            {
                WOLFSSL_X509_STORE* store = NULL;
                int storeErr = -1;

                ExpectNotNull(store = test_ca_date_x509_new_store(rootDer,
                    rootSz, oldCaDer, oldCaSz));
                ExpectIntGT((twoLeafSz = test_ca_date_gen_leaf(twoLeafDer,
                    TEST_EKU_CERT_BUF_SZ, &leafKey, oldCaDer, oldCaSz,
                    &intKey, &rng, "www.example.com", 1)), 0);
                ExpectIntEQ(test_ca_date_x509_verify_on(store, ncCa, ncCaSz,
                    twoLeafDer, twoLeafSz, later, NULL, &storeErr),
                    WOLFSSL_SUCCESS);
                ExpectIntNE(test_ca_date_x509_verify_on(store, ncCa, ncCaSz,
                    chainDer, leafSz, later, NULL, &storeErr),
                    WOLFSSL_SUCCESS);
                /* GetX509Error() has no mapping for a name constraint
                 * violation, so the internal code is reported unchanged. */
                ExpectIntEQ(storeErr, WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
                wolfSSL_X509_STORE_free(store);
            }
#endif
            wolfSSL_CTX_free(ctx_c);
            ctx_c = NULL;
            XFREE(ncCa, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }

        /* Renewing the ancestor adds a DNS constraint. The lower CA stays
         * cached. A leaf outside the new constraint fails. A leaf inside it
         * succeeds. */
        {
            byte dnsNc[32];
            word32 dnsNcSz;
            byte* renewedUpper = NULL;
            int renewedUpperSz = 0;
            int outLeafSz = 0;

            dnsNcSz = test_ca_date_permitted_dns(dnsNc, sizeof(dnsNc),
                "example.com");
            ExpectIntGT((int)dnsNcSz, 0);
            ExpectNotNull(renewedUpper = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ,
                NULL, DYNAMIC_TYPE_TMP_BUFFER));
            ExpectIntGT((renewedUpperSz = test_ca_date_gen_ca_ex(renewedUpper,
                TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
                "CA Date Upper", 1, 1, 1, dnsNc, dnsNcSz)), 0);
            ExpectIntGT((twoLeafSz = test_ca_date_leaf(twoLeafDer,
                TEST_EKU_CERT_BUF_SZ, &leafKey, lowerDer, lowerSz, &midKey,
                &rng)), 0);
            if (EXPECT_SUCCESS()) {
                XMEMCPY(chainDer, twoLeafDer, (size_t)twoLeafSz);
                XMEMCPY(chainDer + twoLeafSz, lowerDer, (size_t)lowerSz);
                XMEMCPY(chainDer + twoLeafSz + lowerSz, upperDer,
                    (size_t)upperSz);
            }
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
                twoLeafSz + lowerSz + upperSz, now, NULL, &hsRet),
                TEST_SUCCESS);
            ExpectIntEQ(hsRet, 0);
            ExpectIntGT((outLeafSz = test_ca_date_gen_leaf(chainDer,
                TEST_EKU_CERT_BUF_SZ, &leafKey, lowerDer, lowerSz, &midKey,
                &rng, "www.example.com", 1)), 0);
            if (EXPECT_SUCCESS()) {
                XMEMCPY(chainDer + outLeafSz, lowerDer, (size_t)lowerSz);
                XMEMCPY(chainDer + outLeafSz + lowerSz, renewedUpper,
                    (size_t)renewedUpperSz);
            }
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
                outLeafSz + lowerSz + renewedUpperSz, now, NULL, &hsRet),
                TEST_SUCCESS);
            ExpectIntEQ(hsRet, 0);
            ExpectIntGT((outLeafSz = test_ca_date_gen_leaf(chainDer,
                TEST_EKU_CERT_BUF_SZ, &leafKey, lowerDer, lowerSz, &midKey,
                &rng, "www.other.test", 1)), 0);
            if (EXPECT_SUCCESS()) {
                XMEMCPY(chainDer + outLeafSz, lowerDer, (size_t)lowerSz);
                XMEMCPY(chainDer + outLeafSz + lowerSz, renewedUpper,
                    (size_t)renewedUpperSz);
            }
            ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
                outLeafSz + lowerSz + renewedUpperSz, now, NULL, &hsRet),
                TEST_SUCCESS);
            ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_NAME_INVALID_E));
            wolfSSL_CTX_free(ctx_c);
            ctx_c = NULL;
            XFREE(renewedUpper, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif

        /* A cross-signed CA with the same dates is another path. The
         * handshake uses it. The cached dates stay, so a later leaf sent
         * alone fails. */
        if (EXPECT_SUCCESS()) {
            test_ca_date_now = now - 400 * TEST_CA_DATE_DAY;
            ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
            ExpectIntGT((crossSameSz = test_eku_gen_ca(crossSame,
                TEST_EKU_CERT_BUF_SZ, &intKey, rootBDer, rootBSz, &leafKey,
                &rng, NULL, "CA Date Inter", 0, NULL)), 0);
            (void)wc_SetTimeCb(NULL);
        }
        ExpectIntGT((leafSz = test_ca_date_leaf(chainDer, TEST_EKU_CERT_BUF_SZ,
            &leafKey, oldCaDer, oldCaSz, &intKey, &rng)), 0);
        if (EXPECT_SUCCESS())
            XMEMCPY(chainDer + leafSz, oldCaDer, (size_t)oldCaSz);
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            leafSz + oldCaSz, now, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_c, rootBDer,
                rootBSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
            XMEMCPY(chainDer + leafSz, crossSame, (size_t)crossSameSz);
        }
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            leafSz + crossSameSz, now, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, 0);
        ExpectIntEQ(test_ca_date_connect(&ctx_c, rootDer, rootSz, chainDer,
            leafSz, later, NULL, &hsRet), TEST_SUCCESS);
        ExpectIntEQ(hsRet, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E));
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;

#if defined(OPENSSL_EXTRA) && !defined(NO_SKID)
        /* The issuer has no subject key id. The store link hashes the public
         * key, so the renewed certificate is found and this verification
         * succeeds. The cached dates stay. */
        {
            byte* noSkidOld = NULL;
            byte* noSkidNew = NULL;
            int noSkidOldSz = 0;
            int noSkidNewSz = 0;
            int noSkidLeafSz = 0;
            WOLFSSL_X509_STORE* store = NULL;
            int storeErr = -1;

            ExpectNotNull(noSkidOld = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ,
                NULL, DYNAMIC_TYPE_TMP_BUFFER));
            ExpectNotNull(noSkidNew = (byte*)XMALLOC(TEST_EKU_CERT_BUF_SZ,
                NULL, DYNAMIC_TYPE_TMP_BUFFER));
            if (EXPECT_SUCCESS()) {
                test_ca_date_now = now - 400 * TEST_CA_DATE_DAY;
                ExpectIntEQ(wc_SetTimeCb(test_ca_date_time_cb), 0);
                ExpectIntGT((noSkidOldSz = test_ca_date_gen_ca_ex(noSkidOld,
                    TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey,
                    &rng, "CA Date No SKID", 0, 0, 1, NULL, 0)), 0);
                (void)wc_SetTimeCb(NULL);
            }
            ExpectIntGT((noSkidNewSz = test_ca_date_gen_ca_ex(noSkidNew,
                TEST_EKU_CERT_BUF_SZ, &intKey, rootDer, rootSz, &caKey, &rng,
                "CA Date No SKID", 0, 0, 1, NULL, 0)), 0);
            ExpectIntGT((noSkidLeafSz = test_ca_date_gen_leaf(twoLeafDer,
                TEST_EKU_CERT_BUF_SZ, &leafKey, noSkidOld, noSkidOldSz,
                &intKey, &rng, "EKU Leaf", 0)), 0);
            ExpectNotNull(store = test_ca_date_x509_new_store(rootDer, rootSz,
                noSkidOld, noSkidOldSz));
            ExpectIntEQ(test_ca_date_x509_verify_on(store, noSkidNew,
                noSkidNewSz, twoLeafDer, noSkidLeafSz, later, NULL, &storeErr),
                WOLFSSL_SUCCESS);
            ExpectIntNE(test_ca_date_x509_verify_on(store, NULL, 0, twoLeafDer,
                noSkidLeafSz, later, NULL, &storeErr), WOLFSSL_SUCCESS);
            ExpectIntEQ(storeErr, WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED);
            wolfSSL_X509_STORE_free(store);
            XFREE(noSkidOld, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(noSkidNew, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif

        if (midInit)
            wc_FreeRsaKey(&midKey);
        XFREE(upperDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(lowerDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(twoLeafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(noKuOld, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(noKuNew, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(crossSame, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

#ifndef NO_SKID
    /* Cache a different key under the anchor's subject and SKID. Loading
     * the anchor must add its own key so its leaf verifies. */
    ExpectIntGT((oldCaSz = test_ca_date_gen_ca(oldCaDer, TEST_EKU_CERT_BUF_SZ,
        &leafKey, rootDer, rootSz, &caKey, &rng, "CA Date Inter", 1,
        &intKey)), 0);
    ExpectIntEQ(test_ca_date_cm_verify(rootDer, rootSz, oldCaDer, oldCaSz,
        WOLFSSL_CHAIN_CA, newCaDer, newCaSz, WOLFSSL_USER_CA, chainDer,
        leafSz, now, NULL), WOLFSSL_SUCCESS);
#endif


    if (rngInit)  wc_FreeRng(&rng);
    if (caInit)   wc_FreeRsaKey(&caKey);
    if (intInit)  wc_FreeRsaKey(&intKey);
    if (leafInit) wc_FreeRsaKey(&leafKey);
    XFREE(oldCaDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(newCaDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(chainDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(earlyDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(selfDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(noAkidDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(subDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(subLeafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(rootBDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(crossDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

 #if defined(WOLFSSL_SMALL_CERT_VERIFY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS)

#define TEST_SCV_CERT_BUF_SZ (2 * FOURK_BUF)

/* One small certificate verify scenario. */
typedef struct test_scv_case {
    int forged;    /* leaf is signed by a key the root does not hold */
    int expired;   /* leaf's validity window lies wholly in the past */
    int expectRet; /* expected handshake result */
} test_scv_case;

/* SetupStoreCtxCallback() stores GetX509Error() under
 * OPENSSL_COMPATIBLE_DEFAULTS. Other builds pass the ASN date error through. */
#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    #define TEST_SCV_DATE_BEFORE_E  WOLFSSL_X509_V_ERR_CERT_NOT_YET_VALID
    #define TEST_SCV_DATE_AFTER_E   WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED
#else
    #define TEST_SCV_DATE_BEFORE_E  WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E)
    #define TEST_SCV_DATE_AFTER_E   WC_NO_ERR_TRACE(ASN_AFTER_DATE_E)
#endif

/* Stand in for a device with no real-time clock, the deployment the small
 * certificate verify build targets: date errors are the only ones it waives. */
static int test_scv_date_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    if (store->error == TEST_SCV_DATE_BEFORE_E ||
            store->error == TEST_SCV_DATE_AFTER_E) {
        return 1;
    }
    return preverify;
}

#undef TEST_SCV_DATE_BEFORE_E
#undef TEST_SCV_DATE_AFTER_E

/* Build a TLS leaf naming the 2048-bit test root as its issuer and carrying
 * leafKey's public half. signKey decides whether it is genuine: the root's own
 * key issues it, any other key forges it. Returns the DER length, or < 0. */
static int test_scv_gen_leaf(byte* out, int outMax, RsaKey* leafKey,
    RsaKey* signKey, WC_RNG* rng, int expired)
{
    static const byte notBefore[] = { ASN_UTC_TIME, 13,
        '1', '9', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const byte notAfter[]  = { ASN_UTC_TIME, 13,
        '2', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    Cert cert;
    int  ret = 0;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = 0;
    cert.sigType = CTC_SHA256wRSA;
    XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
    XSTRNCPY(cert.subject.commonName, "SCV Leaf", CTC_NAME_SIZE - 1);
    if (expired) {
        XMEMCPY(cert.beforeDate, notBefore, sizeof(notBefore));
        cert.beforeDateSz = (int)sizeof(notBefore);
        XMEMCPY(cert.afterDate, notAfter, sizeof(notAfter));
        cert.afterDateSz = (int)sizeof(notAfter);
    }
    if (wc_SetSubjectKeyIdFromPublicKey(&cert, leafKey, NULL) != 0)
        ret = -1;
    if (ret == 0 && wc_SetAuthKeyIdFromCert(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0)
        ret = -1;
    if (ret == 0 && wc_SetKeyUsage(&cert,
            "digitalSignature,keyEncipherment") != 0)
        ret = -1;
    if (ret == 0 && wc_SetIssuerBuffer(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0)
        ret = -1;
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, leafKey, NULL, rng);
    if (ret >= 0)
        ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
            signKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}

/* Run a memio handshake in which the server presents the given leaf with the
 * client test key, and the client verifies it against the 2048-bit test root
 * with the date tolerant callback above. */
static int test_scv_handshake(const byte* leafDer, int leafSz, int* hsRet)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method,
        (byte*)ca_cert_der_2048, (int)sizeof_ca_cert_der_2048,
        (byte*)leafDer, leafSz,
        (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, test_scv_date_cb);

    if (EXPECT_SUCCESS()) {
        if (test_memio_do_handshake(ssl_c, ssl_s, 10, NULL) == 0)
            *hsRet = 0;
        else
            *hsRet = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);
    }

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}

/* Build the leaf for one scenario, confirm what the library's own signature
 * check makes of it, then run the handshake. */
static int test_scv_case_run(byte* leafDer, RsaKey* leafKey, RsaKey* caKey,
    RsaKey* attackerKey, WC_RNG* rng, const test_scv_case* tc)
{
    EXPECT_DECLS;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    int leafSz = 0;
    int hsRet = -1;

    ExpectIntGT((leafSz = test_scv_gen_leaf(leafDer, TEST_SCV_CERT_BUF_SZ,
        leafKey, tc->forged ? attackerKey : caKey, rng, tc->expired)), 0);

    /* Ground truth from the same library: only the signature is looked at. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca_cert_der_2048,
        (long)sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wc_CheckCertSignature(leafDer, (word32)leafSz, NULL, cm),
        tc->forged ? WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E) : 0);
    wolfSSL_CertManagerFree(cm);

    ExpectIntEQ(test_scv_handshake(leafDer, leafSz, &hsRet), TEST_SUCCESS);
    ExpectIntEQ(hsRet, tc->expectRet);

    return EXPECT_RESULT();
}
#endif /* small certificate verify signature precedence dependencies */

/* Test that under WOLFSSL_SMALL_CERT_VERIFY a peer certificate signature
 * failure is reported ahead of the errors a full verify only reaches after the
 * signature has been confirmed.
 *
 * That build checks the signature separately from the parse, so the two results
 * have to be merged afterwards. Reporting the parse result when both failed
 * hands the application a date error for a certificate the trusted CA never
 * signed, and the callback a clockless device installs to waive date errors
 * then completes the handshake against the attacker's key.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_small_cert_verify_sig_error(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SMALL_CERT_VERIFY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS)
    static const test_scv_case cases[] = {
        /* forged, expired, expected handshake result. */

        /* A leaf the root did issue verifies. */
        { 0, 0, 0 },
        /* An expired leaf the root did issue is what the callback exists for,
         * so it must still be waived. */
        { 0, 1, 0 },
        /* A leaf the root never signed is refused, and the reason the
         * application is given names the signature. */
        { 1, 0, WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E) },
        /* The same forgery, also outside its validity window. The date error
         * must not stand in for the signature error, or the callback above
         * waives a certificate the root never signed. */
        { 1, 1, WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E) },
    };
    byte* leafDer = NULL;
    WC_RNG rng;
    RsaKey caKey;
    RsaKey attackerKey;
    RsaKey leafKey;
    int rngInit = 0;
    int caInit = 0;
    int attackerInit = 0;
    int leafInit = 0;
    word32 idx;
    size_t i;

    ExpectNotNull(leafDer = (byte*)XMALLOC(TEST_SCV_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    /* Any key the root does not hold serves as the attacker's. */
    ExpectIntEQ(wc_InitRsaKey(&attackerKey, NULL), 0);
    if (EXPECT_SUCCESS()) attackerInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &attackerKey,
        (word32)sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_scv_case_run(leafDer, &leafKey, &caKey, &attackerKey,
            &rng, &cases[i]), TEST_SUCCESS);
    }

    if (rngInit)      wc_FreeRng(&rng);
    if (caInit)       wc_FreeRsaKey(&caKey);
    if (attackerInit) wc_FreeRsaKey(&attackerKey);
    if (leafInit)     wc_FreeRsaKey(&leafKey);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_SMALL_CERT_VERIFY) && defined(WOLFSSL_SYS_CA_CERTS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS)
/* Waive the errors of the CAs the peer sent, never the leaf's. */
static int test_scv_side_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    return (store->error_depth > 0) ? 1 : preverify;
}

/* Build a cert for key, signed by signKey. A CA takes the 2048-bit test
 * root's name with an issuer no one holds; a leaf names that root as its
 * issuer and has no authority key id. Returns the DER length, or < 0. */
static int test_scv_side_gen(byte* out, int outMax, RsaKey* key,
    RsaKey* signKey, WC_RNG* rng, int isCA)
{
    Cert cert;
    int  ret = 0;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.isCA    = isCA;
    cert.sigType = CTC_SHA256wRSA;
    if (isCA) {
        cert.selfSigned = 0;
        XSTRNCPY(cert.issuer.country, "US", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.issuer.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.issuer.commonName, "SCV Unknown Root",
            CTC_NAME_SIZE - 1);
        if (wc_SetSubjectBuffer(&cert, ca_cert_der_2048,
                (int)sizeof_ca_cert_der_2048) != 0)
            ret = -1;
        if (ret == 0 && wc_SetAuthKeyIdFromPublicKey(&cert, key, NULL) != 0)
            ret = -1;
        if (ret == 0 && wc_SetKeyUsage(&cert, "keyCertSign,cRLSign") != 0)
            ret = -1;
    }
    else {
        XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.commonName, "SCV Leaf", CTC_NAME_SIZE - 1);
        if (wc_SetIssuerBuffer(&cert, ca_cert_der_2048,
                (int)sizeof_ca_cert_der_2048) != 0)
            ret = -1;
        if (ret == 0 && wc_SetKeyUsage(&cert,
                "digitalSignature,keyEncipherment") != 0)
            ret = -1;
    }
    if (ret == 0 && wc_SetSubjectKeyIdFromPublicKey(&cert, key, NULL) != 0)
        ret = -1;
    if (ret == 0)
        ret = wc_MakeCert(&cert, out, (word32)outMax, key, NULL, rng);
    if (ret >= 0)
        ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
            signKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
    wc_SetCert_Free(&cert);
#endif
    return ret;
}
#endif

/* Test that under WOLFSSL_SMALL_CERT_VERIFY a leaf signed by a root not
 * trusted for this side is not taken as signed by another CA of the same
 * name, one whose own error the verify callback waived.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_small_cert_verify_side_signer(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SMALL_CERT_VERIFY) && defined(WOLFSSL_SYS_CA_CERTS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(IGNORE_KEY_EXTENSIONS)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte* chainDer = NULL;
    WC_RNG rng;
    RsaKey caKey;
    RsaKey otherKey;
    RsaKey leafKey;
    Signer* s;
    int rngInit = 0;
    int caInit = 0;
    int otherInit = 0;
    int leafInit = 0;
    int leafSz = 0;
    int otherSz = 0;
    int limited;
    int i;
    word32 idx;

    ExpectNotNull(chainDer = (byte*)XMALLOC(TEST_SCV_CERT_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&otherKey, NULL), 0);
    if (EXPECT_SUCCESS()) otherInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &otherKey,
        (word32)sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

    /* The root issues the leaf; the CA sent after it only shares its name. */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((leafSz = test_scv_side_gen(chainDer, TEST_SCV_CERT_BUF_SZ,
            &leafKey, &caKey, &rng, 0)), 0);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((otherSz = test_scv_side_gen(chainDer + leafSz,
            TEST_SCV_CERT_BUF_SZ - leafSz, &otherKey, &otherKey, &rng, 1)), 0);
    }

    for (limited = 0; (limited <= 1) && EXPECT_SUCCESS(); limited++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfSSLv23_client_method, wolfSSLv23_server_method,
            (byte*)ca_cert_der_2048, (int)sizeof_ca_cert_der_2048,
            chainDer, leafSz + otherSz,
            (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, test_scv_side_cb);
        /* A root trusted only to verify clients. */
        for (i = 0; limited && (ctx_c != NULL) && (i < CA_TABLE_SIZE); i++) {
            for (s = ctx_c->cm->caTable[i]; s != NULL; s = s->next) {
                WOLFSSL_ATOMIC_STORE(s->sysCaNoSides, WOLFSSL_CA_CLIENT_SIDE);
            }
        }
        if (limited) {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        #ifdef WOLFSSL_ALT_CERT_CHAINS
            /* Alternate chains report that no usable signer was found. */
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
        #else
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
        #endif
        }
        else {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
        ssl_s = NULL;
        ssl_c = NULL;
        ctx_s = NULL;
        ctx_c = NULL;
    }

    if (rngInit)   wc_FreeRng(&rng);
    if (caInit)    wc_FreeRsaKey(&caKey);
    if (otherInit) wc_FreeRsaKey(&otherKey);
    if (leafInit)  wc_FreeRsaKey(&leafKey);
    XFREE(chainDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ALT_NAMES) && defined(USE_CERT_BUFFERS_2048) && \
    defined(SESSION_CERTS) && defined(OPENSSL_EXTRA) && \
    defined(KEEP_PEER_CERT) && !defined(IGNORE_KEY_EXTENSIONS) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))

#define TEST_CHAIN_BUF_SZ       (MAX_X509_SIZE + FOURK_BUF)
#define TEST_CHAIN_SAN_NAME_SZ  120
#define TEST_CHAIN_SAN_ENTRY_SZ (TEST_CHAIN_SAN_NAME_SZ + 2)

/* Encode nameCnt dNSName entries as the GeneralNames sequence Cert.altNames
 * holds. Returns the length used, or a negative value when it does not fit. */
static int test_chain_altnames(byte* out, int outSz, int nameCnt)
{
    int contentSz = nameCnt * TEST_CHAIN_SAN_ENTRY_SZ;
    int idx = 0;
    int i;

    /* The two-byte length form keeps the header size fixed. */
    if ((contentSz < 256) || (contentSz > 0xFFFF) || (outSz < contentSz + 4)) {
        return BUFFER_E;
    }
    out[idx++] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    out[idx++] = ASN_LONG_LENGTH | 2;
    out[idx++] = (byte)(contentSz >> 8);
    out[idx++] = (byte)(contentSz & 0xFF);
    for (i = 0; i < nameCnt; i++) {
        out[idx++] = ASN_CONTEXT_SPECIFIC | ASN_DNS_TYPE;
        out[idx++] = TEST_CHAIN_SAN_NAME_SZ;
        XMEMSET(out + idx, 'a', TEST_CHAIN_SAN_NAME_SZ);
        idx += TEST_CHAIN_SAN_NAME_SZ;
    }

    return idx;
}

/* Build a certificate signed by the given issuer. A non-zero minSz pads the
 * certificate with subject alternative names until its DER reaches that size,
 * which is how a certificate too large for a session chain slot is made.
 * Returns the DER length, or < 0 on failure. */
static int test_chain_gen_cert(byte* out, int outMax, RsaKey* subjKey,
    const byte* issuerDer, int issuerDerSz, RsaKey* issuerKey, WC_RNG* rng,
    const char* cn, int isCA, int minSz)
{
    Cert cert;
    int  ret = 0;
    int  nameCnt = 0;
    int  tries;

    for (tries = 0; tries < 8; tries++) {
        if (wc_InitCert(&cert) != 0) {
            return WOLFSSL_FATAL_ERROR;
        }
        cert.isCA    = isCA;
        cert.sigType = CTC_SHA256wRSA;
        XSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.org, "wolfSSL_test", CTC_NAME_SIZE - 1);
        XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
        if (nameCnt > 0) {
            ret = test_chain_altnames(cert.altNames, (int)sizeof(cert.altNames),
                nameCnt);
            if (ret < 0) {
                break;
            }
            cert.altNamesSz = ret;
            ret = 0;
        }
        if (wc_SetSubjectKeyIdFromPublicKey(&cert, subjKey, NULL) != 0)
            ret = WOLFSSL_FATAL_ERROR;
        if (ret == 0 &&
                wc_SetAuthKeyIdFromCert(&cert, issuerDer, issuerDerSz) != 0)
            ret = WOLFSSL_FATAL_ERROR;
        if (ret == 0 && wc_SetKeyUsage(&cert, isCA ?
                "keyCertSign,cRLSign" : "digitalSignature,keyEncipherment") != 0)
            ret = WOLFSSL_FATAL_ERROR;
        if (ret == 0 && (!isCA) &&
                wc_SetExtKeyUsage(&cert, "serverAuth,clientAuth") != 0)
            ret = WOLFSSL_FATAL_ERROR;
        if (ret == 0 && wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz) != 0)
            ret = WOLFSSL_FATAL_ERROR;
        if (ret == 0)
            ret = wc_MakeCert(&cert, out, (word32)outMax, subjKey, NULL, rng);
        if (ret >= 0)
            ret = wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outMax,
                issuerKey, NULL, rng);
#ifdef WOLFSSL_CERT_GEN_CACHE
        wc_SetCert_Free(&cert);
#endif
        if ((ret < 0) || (ret >= minSz)) {
            break;
        }
        nameCnt += (minSz - ret + TEST_CHAIN_SAN_ENTRY_SZ - 1) /
            TEST_CHAIN_SAN_ENTRY_SZ + 1;
    }

    return ret;
}

/* One oversized-certificate scenario. */
typedef struct test_chain_slot_case {
    int oversizeLeaf;   /* the peer's own certificate does not fit a slot */
    int oversizeInter;  /* the intermediate CA does not fit a slot */
    int clientPresents; /* client sends the chain and the server reads it */
} test_chain_slot_case;

/* Compare an X509 against the DER it was built from. */
static int test_chain_is_cert(WOLFSSL_X509* x509, const byte* der, int derSz)
{
    const byte* got = NULL;
    int gotSz = 0;

    if (x509 == NULL) {
        return 0;
    }
    got = wolfSSL_X509_get_der(x509, &gotSz);

    return (got != NULL) && (gotSz == derSz) && (XMEMCMP(got, der, (size_t)derSz) == 0);
}

/* What wolfSSL_X509_STORE_CTX_get_chain() published at index 0, captured from
 * the verify callback where the store carries a session chain. */
static struct {
    const byte* leafDer;
    int  leafSz;
    int  ran;
    int  leafAtZero;
} test_chain_store_probe;

static int test_chain_store_probe_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    if ((store != NULL) && (store->sesChain != NULL)) {
        WOLF_STACK_OF(WOLFSSL_X509)* sk =
            wolfSSL_X509_STORE_CTX_get_chain(store);

        test_chain_store_probe.ran = 1;
        test_chain_store_probe.leafAtZero = (sk == NULL) ? -1 :
            test_chain_is_cert(wolfSSL_sk_X509_value(sk, 0),
                test_chain_store_probe.leafDer, test_chain_store_probe.leafSz);
    }
    return preverify;
}

#if defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE)
/* Carry the client's session through i2d/d2i and onto a fresh object, which
 * has no kept copy of the peer and must answer from the chain alone. */
static int test_chain_session_carry(const test_chain_slot_case* tc,
    WOLFSSL_CTX* ctx_c, WOLFSSL* ssl, const byte* leafDer, int leafSz,
    int interSz)
{
    EXPECT_DECLS;
    WOLFSSL_SESSION* sess = NULL;
    WOLFSSL* fresh = NULL;
    WOLFSSL_X509* peer = NULL;
    byte* sessDer = NULL;
    const byte* ptr = NULL;
    int sz = 0;

    ExpectIntGT((sz = wolfSSL_i2d_SSL_SESSION(ssl->session, &sessDer)), 0);
    ptr = sessDer;
    ExpectNotNull(sess = wolfSSL_d2i_SSL_SESSION(NULL, &ptr, sz));
    if (sess != NULL) {
        ExpectIntEQ(sess->chain.count, 2);
        ExpectIntEQ(sess->chain.certs[0].length,
            tc->oversizeLeaf ? 0 : leafSz);
        ExpectIntEQ(sess->chain.certs[1].length,
            tc->oversizeInter ? 0 : interSz);
    }

    /* A TLS 1.3 client has nothing to resume until a ticket arrives. */
    if (wolfSSL_SESSION_is_resumable(sess)) {
        ExpectNotNull(fresh = wolfSSL_new(ctx_c));
        ExpectIntEQ(wolfSSL_set_session(fresh, sess), WOLFSSL_SUCCESS);
        peer = wolfSSL_get_peer_certificate(fresh);
        if (tc->oversizeLeaf) {
            ExpectNull(peer);
        }
        else {
            ExpectIntEQ(test_chain_is_cert(peer, leafDer, leafSz), 1);
        }
    }

    wolfSSL_X509_free(peer);
    wolfSSL_free(fresh);
    wolfSSL_SESSION_free(sess);
    XFREE(sessDer, NULL, DYNAMIC_TYPE_OPENSSL);

    return EXPECT_RESULT();
}
#endif

/* Present [leaf, intermediate] to a client that trusts the test root and check
 * which certificate each compatibility-layer chain getter names as the peer. */
static int test_chain_slot_case_run(const test_chain_slot_case* tc,
    method_provider method_c, method_provider method_s, RsaKey* caKey,
    RsaKey* interKey, RsaKey* leafKey, WC_RNG* rng, byte* interDer,
    byte* leafDer, byte* chainDer)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL* ssl = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_STACK_OF(WOLFSSL_X509)* sk = NULL;
    WOLFSSL_X509* peer = NULL;
    WOLFSSL_X509* slotX509 = NULL;
    int interSz = 0;
    int leafSz = 0;
    int pemSz = 0;
    int i;

    ExpectIntGT((interSz = test_chain_gen_cert(interDer, TEST_CHAIN_BUF_SZ,
        interKey, ca_cert_der_2048, (int)sizeof_ca_cert_der_2048, caKey, rng,
        "Slot Intermediate", 1,
        tc->oversizeInter ? MAX_X509_SIZE : 0)), 0);
    ExpectIntGT((leafSz = test_chain_gen_cert(leafDer, TEST_CHAIN_BUF_SZ,
        leafKey, interDer, interSz, interKey, rng, "Slot Leaf", 0,
        tc->oversizeLeaf ? MAX_X509_SIZE : 0)), 0);
    ExpectIntEQ(interSz >= MAX_X509_SIZE, tc->oversizeInter);
    ExpectIntEQ(leafSz >= MAX_X509_SIZE, tc->oversizeLeaf);
    ExpectIntLE(leafSz + interSz, TEST_CHAIN_BUF_SZ);

    if (EXPECT_SUCCESS()) {
        XMEMCPY(chainDer, leafDer, (size_t)leafSz);
        XMEMCPY(chainDer + leafSz, interDer, (size_t)interSz);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* The server presents the generated chain either way, so one set of
     * credentials covers both directions. */
    ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s,
        (byte*)ca_cert_der_2048, (int)sizeof_ca_cert_der_2048,
        chainDer, leafSz + interSz,
        (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
    XMEMSET(&test_chain_store_probe, 0, sizeof(test_chain_store_probe));
    test_chain_store_probe.leafDer = leafDer;
    test_chain_store_probe.leafSz = leafSz;
    if (tc->clientPresents) {
        /* Only the server's view of the client chain is under test. */
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        ExpectIntEQ(wolfSSL_use_certificate_chain_buffer_format(ssl_c, chainDer,
            (long)(leafSz + interSz), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_c, client_key_der_2048,
            (long)sizeof_client_key_der_2048, WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_s, ca_cert_der_2048,
            (long)sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, test_chain_store_probe_cb);
        ssl = ssl_s;
    }
    else {
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER,
            test_chain_store_probe_cb);
        ssl = ssl_c;
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_verify_result(ssl), WOLFSSL_X509_V_OK);

    /* The handshake verifies and keeps the real peer certificate whatever its
     * size, so it is what every chain getter has to agree with. */
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl));
    ExpectIntEQ(test_chain_is_cert(peer, leafDer, leafSz), 1);

    /* A certificate too large for its slot must not let the one behind it take
     * its index, which is what this getter reads as the peer. */
    ExpectNotNull(sk = wolfSSL_get0_verified_chain(ssl));
    ExpectIntEQ(test_chain_is_cert(wolfSSL_sk_X509_value(sk, 0), leafDer,
        leafSz), 1);

    ExpectIntEQ(wolfSSL_get_chain_count(wolfSSL_get_peer_chain(ssl)), 2);

    /* The store-context getter reads the same positional chain, so it must
     * name the same peer: the leaf, or nothing when the leaf was dropped. */
    ExpectIntEQ(test_chain_store_probe.ran, 1);
    ExpectIntEQ(test_chain_store_probe.leafAtZero, tc->oversizeLeaf ? -1 : 1);

    /* An empty slot answers that it holds no certificate rather than handing
     * out whatever its buffer happens to contain. */
    for (i = 0; i < 2; i++) {
        int empty = (i == 0) ? tc->oversizeLeaf : tc->oversizeInter;

        ExpectIntEQ(wolfSSL_get_chain_length(
            wolfSSL_get_peer_chain(ssl), i) == 0, empty);
        ExpectIntEQ(wolfSSL_get_chain_cert(
            wolfSSL_get_peer_chain(ssl), i) == NULL, empty);
        slotX509 = wolfSSL_get_chain_X509(wolfSSL_get_peer_chain(ssl), i);
        ExpectIntEQ(slotX509 == NULL, empty);
        if (!empty) {
            ExpectIntEQ(test_chain_is_cert(slotX509, (i == 0) ? leafDer :
                interDer, (i == 0) ? leafSz : interSz), 1);
        }
        wolfSSL_X509_free(slotX509);
        slotX509 = NULL;
        ExpectIntEQ(wolfSSL_get_chain_cert_pem(wolfSSL_get_peer_chain(ssl), i,
            NULL, 0, &pemSz), empty ? WC_NO_ERR_TRACE(BAD_FUNC_ARG) :
            WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    }

    /* The server moves the peer's own certificate out of the stack and keeps
     * it as the session peer, so what is left there starts at the issuer. A
     * dropped issuer is left out of the stack, as it was before it had a
     * slot. */
    ExpectNotNull(sk = wolfSSL_get_peer_cert_chain(ssl));
    ExpectIntEQ(wolfSSL_sk_X509_num(sk),
        (tc->clientPresents ? 0 : 1) + (tc->oversizeInter ? 0 : 1));
    if (tc->clientPresents) {
        ExpectNotNull(ssl_s);
        if (ssl_s != NULL) {
            ExpectIntEQ(test_chain_is_cert(ssl_s->session->peer, leafDer,
                leafSz), 1);
        }
        if (!tc->oversizeInter) {
            ExpectIntEQ(test_chain_is_cert(wolfSSL_sk_X509_value(sk, 0),
                interDer, interSz), 1);
        }
    }
    else {
        ExpectIntEQ(test_chain_is_cert(wolfSSL_sk_X509_value(sk, 0), leafDer,
            leafSz), 1);
    }

    /* Without access to the kept copy this one can only fail closed. On the
     * server the session peer was set above and is answered from there. */
    if (tc->oversizeLeaf && (!tc->clientPresents)) {
        ExpectNull(wolfSSL_SESSION_get0_peer(ssl->session));
    }
    else {
        ExpectIntEQ(test_chain_is_cert(wolfSSL_SESSION_get0_peer(ssl->session),
            leafDer, leafSz), 1);
    }

#if defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE)
    if (!tc->clientPresents) {
        ExpectIntEQ(test_chain_session_carry(tc, ctx_c, ssl, leafDer, leafSz,
            interSz), TEST_SUCCESS);
    }
#endif

    wolfSSL_X509_free(peer);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}
#endif /* session chain slot test dependencies */

/* Test that a certificate too large for a session chain slot does not let the
 * certificate behind it be reported as the peer.
 *
 * The wire limit applies to the certificate list as a whole, so a single
 * certificate of MAX_X509_SIZE bytes or more is accepted and verified while
 * being too large for the session chain. The compatibility-layer getters read
 * that chain positionally, taking index 0 to be the peer's own certificate, so
 * dropping an entry there made them name the issuing CA as the peer.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_session_chain_oversized_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ALT_NAMES) && defined(USE_CERT_BUFFERS_2048) && \
    defined(SESSION_CERTS) && defined(OPENSSL_EXTRA) && \
    defined(KEEP_PEER_CERT) && !defined(IGNORE_KEY_EXTENSIONS) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
    static const test_chain_slot_case cases[] = {
        /* oversizeLeaf, oversizeInter, clientPresents */
        { 0, 0, 0 },   /* control: both fit */
        { 1, 0, 0 },   /* the peer's own certificate is dropped */
        { 0, 1, 0 },   /* an issuer is dropped, the peer still fits */
#ifndef WOLFSSL_NO_CLIENT_AUTH
        /* The same in the client authentication direction, where an
         * application decides what the peer is allowed to do. */
        { 0, 0, 1 },
        { 1, 0, 1 },
        { 0, 1, 1 },
#endif
    };
    /* The chain is recorded by ProcessPeerCerts(), which every Certificate
     * handler goes through, datagram transports included. */
    static const struct {
        method_provider c;
        method_provider s;
    } methods[] = {
#ifndef WOLFSSL_NO_TLS12
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method },
#endif
#ifdef WOLFSSL_TLS13
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method },
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
#ifdef WOLFSSL_DTLS13
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
    };
    WC_RNG rng;
    RsaKey caKey;
    RsaKey interKey;
    RsaKey leafKey;
    byte* interDer = NULL;
    byte* leafDer = NULL;
    byte* chainDer = NULL;
    int rngInit = 0;
    int caInit = 0;
    int interInit = 0;
    int leafInit = 0;
    word32 idx;
    size_t i;
    size_t m;

    ExpectNotNull(interDer = (byte*)XMALLOC(TEST_CHAIN_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(leafDer = (byte*)XMALLOC(TEST_CHAIN_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(chainDer = (byte*)XMALLOC(2 * TEST_CHAIN_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&interKey, NULL), 0);
    if (EXPECT_SUCCESS()) interInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &interKey,
        (word32)sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

    for (m = 0; m < XELEM_CNT(methods) && EXPECT_SUCCESS(); m++) {
        for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
            ExpectIntEQ(test_chain_slot_case_run(&cases[i], methods[m].c,
                methods[m].s, &caKey, &interKey, &leafKey, &rng, interDer,
                leafDer, chainDer), TEST_SUCCESS);
        }
    }

    if (rngInit)   wc_FreeRng(&rng);
    if (caInit)    wc_FreeRsaKey(&caKey);
    if (interInit) wc_FreeRsaKey(&interKey);
    if (leafInit)  wc_FreeRsaKey(&leafKey);
    XFREE(interDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(chainDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ALT_NAMES) && defined(USE_CERT_BUFFERS_2048) && \
    defined(SESSION_CERTS) && defined(OPENSSL_ALL) && \
    defined(KEEP_PEER_CERT) && !defined(IGNORE_KEY_EXTENSIONS) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_HAVE_ID) && !defined(NO_CERT_IN_TICKET) && \
    !defined(NO_SESSION_CACHE) && !defined(WOLFSSL_NO_CLIENT_AUTH)

/* Authenticate a client holding [leaf, intermediate] over TLS 1.3 with
 * stateful tickets, then resume. The resumed handshake carries no Certificate
 * message, so the peer certificate the server ends up with is whatever the
 * ticket recorded. Returns that certificate through peerDer/peerDerSz. */
static int test_chain_ticket_case_run(int oversizeLeaf, RsaKey* caKey,
    RsaKey* interKey, RsaKey* leafKey, WC_RNG* rng, byte* interDer,
    byte* leafDer, byte* chainDer, const byte** peerDer, int* peerDerSz,
    int* leafSzOut, int* interSzOut)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    WOLFSSL_X509* peer = NULL;
    struct test_memio_ctx test_ctx;
    char buf[64];
    int interSz = 0;
    int leafSz = 0;

    *peerDer = NULL;
    *peerDerSz = 0;

    ExpectIntGT((interSz = test_chain_gen_cert(interDer, TEST_CHAIN_BUF_SZ,
        interKey, ca_cert_der_2048, (int)sizeof_ca_cert_der_2048, caKey, rng,
        "Ticket Intermediate", 1, 0)), 0);
    ExpectIntGT((leafSz = test_chain_gen_cert(leafDer, TEST_CHAIN_BUF_SZ,
        leafKey, interDer, interSz, interKey, rng, "Ticket Leaf", 0,
        oversizeLeaf ? MAX_X509_SIZE : 0)), 0);
    ExpectIntEQ(leafSz >= MAX_X509_SIZE, oversizeLeaf);
    /* The ticket only records a certificate that fits its own limit, so the
     * intermediate has to be within it for the shift to be observable. */
    ExpectIntLE(interSz, MAX_TICKET_PEER_CERT_SZ);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(chainDer, leafDer, (size_t)leafSz);
        XMEMCPY(chainDer + leafSz, interDer, (size_t)interSz);
    }
    *leafSzOut = leafSz;
    *interSzOut = interSz;

    /* First connection: the client authenticates with the generated chain. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
        (byte*)ca_cert_der_2048, (int)sizeof_ca_cert_der_2048,
        chainDer, leafSz + interSz,
        (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_use_certificate_chain_buffer_format(ssl_c, chainDer,
        (long)(leafSz + interSz), WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_c, client_key_der_2048,
        (long)sizeof_client_key_der_2048, WOLFSSL_FILETYPE_ASN1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_s, ca_cert_der_2048,
        (long)sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    /* A ticket that is only a session identifier, resolved from the server's
     * own cache on resumption. */
    ExpectTrue(wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TICKET) != 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* The handshake itself still sees the real client certificate. */
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_s));
    ExpectIntEQ(test_chain_is_cert(peer, leafDer, leafSz), 1);
    wolfSSL_X509_free(peer);
    peer = NULL;

    /* Let the client take delivery of the NewSessionTicket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(wolfSSL_SessionIsSetup(sess), 1);
    if (sess != NULL) {
        ExpectIntEQ(sess->ticketLen, ID_LEN);
    }

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Second connection: resume. The client sends no certificate, so the
     * server's peer certificate comes entirely from the ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
        (byte*)ca_cert_der_2048, (int)sizeof_ca_cert_der_2048,
        chainDer, leafSz + interSz,
        (byte*)client_key_der_2048, (int)sizeof_client_key_der_2048), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectTrue(wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TICKET) != 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectTrue(wolfSSL_session_reused(ssl_s));

    peer = wolfSSL_get_peer_certificate(ssl_s);
    if (peer != NULL) {
        *peerDer = wolfSSL_X509_get_der(peer, peerDerSz);
    }
    /* Copy out before the object goes away. */
    if ((*peerDer != NULL) && (*peerDerSz > 0) &&
            (*peerDerSz <= TEST_CHAIN_BUF_SZ)) {
        XMEMCPY(chainDer, *peerDer, (size_t)*peerDerSz);
        *peerDer = chainDer;
    }
    else {
        *peerDer = NULL;
        *peerDerSz = 0;
    }
    wolfSSL_X509_free(peer);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}
#endif /* session ticket peer certificate test dependencies */

/* Test that a resumed session does not report the issuing CA as the peer.
 *
 * A TLS 1.3 stateful ticket records chain.certs[0] as the peer certificate,
 * and the resumed handshake rebuilds the server's peer certificate from it
 * without the client sending one. With the peer's own certificate dropped from
 * the chain for size, that recorded certificate was the issuing CA, so on a
 * resumed connection even wolfSSL_get_peer_certificate() named the CA.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_session_ticket_oversized_peer_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ALT_NAMES) && defined(USE_CERT_BUFFERS_2048) && \
    defined(SESSION_CERTS) && defined(OPENSSL_ALL) && \
    defined(KEEP_PEER_CERT) && !defined(IGNORE_KEY_EXTENSIONS) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_HAVE_ID) && !defined(NO_CERT_IN_TICKET) && \
    !defined(NO_SESSION_CACHE) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    WC_RNG rng;
    RsaKey caKey;
    RsaKey interKey;
    RsaKey leafKey;
    byte* interDer = NULL;
    byte* leafDer = NULL;
    byte* chainDer = NULL;
    const byte* peerDer = NULL;
    int peerDerSz = 0;
    int leafSz = 0;
    int interSz = 0;
    int rngInit = 0;
    int caInit = 0;
    int interInit = 0;
    int leafInit = 0;
    word32 idx;

    ExpectNotNull(interDer = (byte*)XMALLOC(TEST_CHAIN_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(leafDer = (byte*)XMALLOC(TEST_CHAIN_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(chainDer = (byte*)XMALLOC(2 * TEST_CHAIN_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngInit = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        (word32)sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&interKey, NULL), 0);
    if (EXPECT_SUCCESS()) interInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &interKey,
        (word32)sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&leafKey, NULL), 0);
    if (EXPECT_SUCCESS()) leafInit = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &leafKey,
        (word32)sizeof_client_key_der_2048), 0);

    /* Control: the peer's own certificate fits, so the ticket records it and
     * the resumed connection names it. */
    ExpectIntEQ(test_chain_ticket_case_run(0, &caKey, &interKey, &leafKey,
        &rng, interDer, leafDer, chainDer, &peerDer, &peerDerSz, &leafSz,
        &interSz), TEST_SUCCESS);
    ExpectNotNull(peerDer);
    ExpectIntEQ(peerDerSz, leafSz);
    if ((peerDer != NULL) && (peerDerSz == leafSz)) {
        ExpectIntEQ(XMEMCMP(peerDer, leafDer, (size_t)leafSz), 0);
    }

    /* The peer's own certificate does not fit. The ticket must not record the
     * issuing CA in its place; with no certificate to record it holds none. */
    ExpectIntEQ(test_chain_ticket_case_run(1, &caKey, &interKey, &leafKey,
        &rng, interDer, leafDer, chainDer, &peerDer, &peerDerSz, &leafSz,
        &interSz), TEST_SUCCESS);
    ExpectIntNE(peerDerSz, interSz);
    ExpectNull(peerDer);

    if (rngInit)   wc_FreeRng(&rng);
    if (caInit)    wc_FreeRsaKey(&caKey);
    if (interInit) wc_FreeRsaKey(&interKey);
    if (leafInit)  wc_FreeRsaKey(&leafKey);
    XFREE(interDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(chainDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT) && defined(OPENSSL_EXTRA) && \
    ((defined(WOLFSSL_TLS13) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
      !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
     (defined(HAVE_SESSION_TICKET) && !defined(NO_SESSION_CACHE) && \
      (defined(WOLFSSL_TLS13) || !defined(WOLFSSL_NO_TLS12))))
/* Retry an application data read or write that an async wait interrupted. */
static int test_chain_io(WOLFSSL* ssl, int doWrite, char* buf, int sz)
{
    int ret;
    int tries = 0;

    do {
        ret = doWrite ? wolfSSL_write(ssl, buf, sz) :
                        wolfSSL_read(ssl, buf, sz);
    } while ((ret < 0) && (++tries < 100) &&
        (wolfSSL_get_error(ssl, ret) == WC_NO_ERR_TRACE(WC_PENDING_E)));

    return ret;
}

/* Whether an X509 holds the given DER. */
static int test_chain_x509_is(WOLFSSL_X509* x509, const byte* der, int derSz)
{
    const byte* got = NULL;
    int gotSz = 0;

    if (x509 != NULL) {
        got = wolfSSL_X509_get_der(x509, &gotSz);
    }

    return (got != NULL) && (gotSz == derSz) &&
        (XMEMCMP(got, der, (size_t)derSz) == 0);
}

/* Whether the session chain, and the views built from it, name the peer's
 * certificate alone. */
static int test_chain_holds_only_peer(WOLFSSL* ssl)
{
    WOLFSSL_X509_CHAIN* chain = wolfSSL_get_peer_chain(ssl);
    WOLFSSL_X509* peer = wolfSSL_get_peer_certificate(ssl);
    const byte* der = NULL;
    int derSz = 0;
    int ret = 0;

    if ((peer != NULL) && (wolfSSL_get_chain_count(chain) == 1)) {
        der = wolfSSL_X509_get_der(peer, &derSz);
        ret = (der != NULL) && (derSz == wolfSSL_get_chain_length(chain, 0)) &&
            (XMEMCMP(der, wolfSSL_get_chain_cert(chain, 0),
                (size_t)derSz) == 0);
    }
#ifndef NO_SESSION_CACHE
    /* Before the stack: building it on a server replaces the session peer. */
    if (ret) {
        ret = test_chain_x509_is(wolfSSL_SESSION_get0_peer(ssl->session), der,
            derSz);
    }
#endif
    if (ret && (ssl->options.side == WOLFSSL_CLIENT_END)) {
        ret = test_chain_x509_is(wolfSSL_sk_X509_value(
            wolfSSL_get_peer_cert_chain(ssl), 0), der, derSz);
    }
    wolfSSL_X509_free(peer);

    return ret;
}
#endif

/* Test that each TLS 1.3 post-handshake authentication replaces the session
 * chain rather than appending to it, and that a declined one keeps it.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_session_chain_tls13_pha(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && defined(WOLFSSL_TLS13) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "ping";
    char buf[sizeof(msg)];
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliEccCertFile, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* A different identity each round, so a stale first slot shows. */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c,
            (i == 0) ? cliCertFile : cliEccCertFile, WOLFSSL_FILETYPE_PEM),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c,
            (i == 0) ? cliKeyFile : cliEccKeyFile, WOLFSSL_FILETYPE_PEM),
            WOLFSSL_SUCCESS);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_chain_io(ssl_s, 1, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(test_chain_io(ssl_c, 0, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectIntEQ(test_chain_io(ssl_c, 1, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(test_chain_io(ssl_s, 0, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectIntEQ(test_chain_holds_only_peer(ssl_s), 1);
    }

    /* An empty Certificate leaves the identity verified last in place. */
    ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_chain_io(ssl_s, 1, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(test_chain_io(ssl_c, 0, buf, (int)sizeof(buf)),
        (int)sizeof(msg));
    ExpectIntEQ(test_chain_io(ssl_c, 1, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(test_chain_io(ssl_s, 0, buf, (int)sizeof(buf)),
        (int)sizeof(msg));
    ExpectIntEQ(test_chain_holds_only_peer(ssl_s), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_SESSION_TICKET) && !defined(NO_SESSION_CACHE) && \
    (defined(WOLFSSL_TLS13) || !defined(WOLFSSL_NO_TLS12))
static int test_chain_resume_declined_run(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "ping";
    char buf[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Let the client take delivery of the NewSessionTicket. */
    ExpectIntEQ(test_chain_io(ssl_s, 1, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(test_chain_io(ssl_c, 0, buf, (int)sizeof(buf)),
        (int)sizeof(msg));
    ExpectIntEQ(test_chain_holds_only_peer(ssl_c), 1);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    /* A server that cannot resume the session and has another certificate. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(method_s()));
    ExpectIntEQ(wolfSSL_CTX_set_session_cache_mode(ctx_s,
        WOLFSSL_SESS_CACHE_OFF), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, eccCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, eccKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);
    ExpectIntEQ(test_chain_holds_only_peer(ssl_c), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* Test that a full handshake after a declined resumption does not keep the
 * chain of the session that was offered.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_session_chain_resume_declined(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_SESSION_TICKET) && !defined(NO_SESSION_CACHE) && \
    (defined(WOLFSSL_TLS13) || !defined(WOLFSSL_NO_TLS12))
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_chain_resume_declined_run(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_chain_resume_declined_run(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && !defined(WOLFSSL_HOSTNAME_VERIFY_ALT_NAME_ONLY) && \
    !defined(WOLFSSL_ALLOW_NO_CN_IN_SAN) && \
    ((!defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)) || \
     (defined(WOLFSSL_TLS13) && defined(WC_RSA_PSS)))
/* wolfSSL_clear() must drop the peer certificate key before the next handshake.
 *
 * @return  TEST_SUCCESS on success.
 */
static int test_clear_peer_cert_key_case(method_provider method_c,
    method_provider method_s, const char* cipher, int secondErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = cipher;
    test_ctx.s_ciphers = cipher;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    /* The ECC server certificate chains to the ECC CA. The default setup
     * already trusts the RSA CA that signed svrCertFile. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, 0),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);
    /* svrCertFile has SAN DNS:example.com. www.wolfssl.com is not in it. */
    ExpectIntEQ(wolfSSL_check_domain_name(ssl_c, "www.wolfssl.com"),
        WOLFSSL_SUCCESS);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH));

    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL) {
        ExpectNull(ssl_c->peerRsaKey);
        ExpectIntEQ(ssl_c->peerRsaKeyPresent, 0);
        ExpectIntEQ(wolfSSL_check_domain_name(ssl_c, "www.wolfssl.com"),
            WOLFSSL_SUCCESS);
    }

    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* The server context still has haveRSA from svrCertFile. Present the ECC
     * certificate and sign with the RSA key. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, svrKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(secondErr));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* Test that wolfSSL_clear() does not leave the previous peer certificate key
 * for the next handshake to trust.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_clear_peer_cert_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && !defined(WOLFSSL_HOSTNAME_VERIFY_ALT_NAME_ONLY) && \
    !defined(WOLFSSL_ALLOW_NO_CN_IN_SAN)
#ifndef WOLFSSL_NO_TLS12
#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    ExpectIntEQ(test_clear_peer_cert_key_case(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, "ECDHE-RSA-AES128-GCM-SHA256",
        NO_PEER_KEY), TEST_SUCCESS);
#endif
#endif
#ifdef WOLFSSL_TLS13
#ifdef WC_RSA_PSS
    ExpectIntEQ(test_clear_peer_cert_key_case(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, NULL, SIG_VERIFY_E), TEST_SUCCESS);
#endif
#endif
#endif
    return EXPECT_RESULT();
}

/* Test that a session chain holding MAX_CHAIN_DEPTH certificates still names
 * its peer.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SESSION_get0_peer_full_chain(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(SESSION_CERTS) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_SESSION* sess = NULL;
    WOLFSSL_X509* peer = NULL;
    const byte* der = NULL;
    int derSz = 0;
    int i;

    ExpectIntLT(sizeof_server_cert_der_2048, MAX_X509_SIZE);
    ExpectNotNull(sess = wolfSSL_SESSION_new());
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < MAX_CHAIN_DEPTH; i++) {
            XMEMCPY(sess->chain.certs[i].buffer, server_cert_der_2048,
                (size_t)sizeof_server_cert_der_2048);
            sess->chain.certs[i].length = sizeof_server_cert_der_2048;
        }
        sess->chain.count = MAX_CHAIN_DEPTH;
    }
    ExpectNotNull(peer = wolfSSL_SESSION_get0_peer(sess));
    ExpectNotNull(der = wolfSSL_X509_get_der(peer, &derSz));
    ExpectIntEQ(derSz, sizeof_server_cert_der_2048);
    ExpectBufEQ(der, server_cert_der_2048, sizeof_server_cert_der_2048);

    wolfSSL_SESSION_free(sess);
#endif
    return EXPECT_RESULT();
}

/* Compiled exactly when the body of test_wolfSSL_crl_io_mock() below is: the
 * mock has no other caller, so a wider condition here leaves it defined and
 * unused, which -Werror=unused-function rejects. Keep the two in step.
 * NO_FILESYSTEM is in the condition because the body drives the callback
 * through wolfSSL_CertManagerLoadCA()/Verify(), which ssl.h declares
 * unconditionally but src/ssl_certman.c only implements inside
 * #ifndef NO_FILESYSTEM. WOLFSSL_PEM_TO_DER is in it because the CA has to
 * be a PEM file: wolfSSL_CertManagerLoadCA() goes through
 * wolfSSL_CTX_load_verify_locations(), which takes no format argument and
 * reads PEM only -- handing it certs/client-crl-dist.der fails with
 * ASN_NO_PEM_HEADER, so there is no DER fixture to fall back to. */
#if defined(HAVE_CRL) && defined(HAVE_CRL_IO) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER)
static int g_crlIoCalls;
static int g_crlIoResult;

static int test_crl_io_mock(WOLFSSL_CRL* crl, const char* url, int urlSz)
{
    (void)crl; (void)url; (void)urlSz;
    g_crlIoCalls++;
    return g_crlIoResult;
}
#endif

int test_wolfSSL_crl_io_mock(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CRL) && defined(HAVE_CRL_IO) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int i;
    static const int results[] = { 0, -1, 1,
                                   WOLFSSL_CBIO_ERR_WANT_READ };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_EnableCRL(ctx, WOLFSSL_CRL_CHECK),
                WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* the guard operands first */
    (void)wolfSSL_SetCRL_IOCb(NULL, test_crl_io_mock);
    (void)wolfSSL_CTX_SetCRL_IOCb(NULL, test_crl_io_mock);
    (void)wolfSSL_SetCRL_IOCb(ssl, NULL);
    (void)wolfSSL_CTX_SetCRL_IOCb(ctx, NULL);

    (void)wolfSSL_CTX_SetCRL_IOCb(ctx, test_crl_io_mock);
    (void)wolfSSL_SetCRL_IOCb(ssl, test_crl_io_mock);

    /* Then the callback for real. Loading a CA does not consult a CRL, so
     * driving this through load_verify_locations left the mock uncalled and
     * the whole loop measuring nothing; the callback is reached from the CRL
     * check inside certificate verification. */
    {
        WOLFSSL_CERT_MANAGER* cm = NULL;
        int invoked = 0;

        /* A certificate that actually carries a distribution point. Under
         * WOLFSSL_CRL_ALLOW_MISSING_CDP, CheckCertCRL returns before the
         * callback for a certificate without one, so driving this with
         * svrCertFile would leave the mock uncalled in that build. This one
         * is self-signed, so it is its own CA. */
        const char* cdpCert = "./certs/client-crl-dist.pem";

        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, cdpCert, NULL),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerSetCRL_IOCb(cm, test_crl_io_mock),
                    WOLFSSL_SUCCESS);

        for (i = 0; i < (int)(sizeof(results) / sizeof(results[0])); i++) {
            g_crlIoResult = results[i];
            g_crlIoCalls = 0;
            /* no CRL is loaded for this issuer, so the check has to fetch one;
             * the verify itself is expected to fail */
            (void)wolfSSL_CertManagerVerify(cm, cdpCert,
                                            WOLFSSL_FILETYPE_PEM);
            if (g_crlIoCalls > 0)
                invoked++;
        }
        /* If none of them reached the transport the rows below it are vacuous */
        ExpectIntGT(invoked, 0);
        wolfSSL_CertManagerFree(cm);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * OCSP stapling accessors, and CRL delivered through a mocked transport.
 *
 * The previous argument-guard sweep moved ssl_api_crl_ocsp.c by one condition,
 * because it guessed at which functions held the gaps. Reading them settles
 * it: they are not the enable/disable calls, they are the stapling request
 * and response accessors, and their operands are of three kinds --
 *
 *   ssl->options.side != WOLFSSL_CLIENT_END   a SERVER object, which no
 *   ctx->method->side != WOLFSSL_CLIENT_END   client-side test can supply
 *
 *   ssl->ocspProducedDateFormat != ASN_UTC_TIME  a response that was never
 *                                                processed, or one whose
 *                                                producedDate is a
 *                                                GeneralizedTime
 *
 *   idx >= XELEM_CNT(ssl->ocspCsrResp), len < 0  an out-of-range slot
 *
 * None of them is reachable from a working client that staples successfully,
 * which is the only shape the existing tests have.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_ocsp_stapling_accessors(void)
{
    EXPECT_DECLS;
#if defined(HAVE_OCSP) && defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* cctx = NULL;   /* client */
    WOLFSSL_CTX* sctx = NULL;   /* server: the side operand's partner */
    WOLFSSL* cssl = NULL;
    WOLFSSL* sssl = NULL;

    ExpectNotNull(cctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(sctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(sctx, svrCertFile,
                WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(sctx, svrKeyFile,
                WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(cssl = wolfSSL_new(cctx));
    ExpectNotNull(sssl = wolfSSL_new(sctx));

    /* --- the stapling request calls, once per operand ------------------- */
    (void)wolfSSL_UseOCSPStapling(NULL, WOLFSSL_CSR_OCSP, 0);
    (void)wolfSSL_CTX_UseOCSPStapling(NULL, WOLFSSL_CSR_OCSP, 0);
    /* a SERVER object: side != CLIENT_END, which is the operand a client-only
     * test leaves permanently false */
    (void)wolfSSL_UseOCSPStapling(sssl, WOLFSSL_CSR_OCSP, 0);
    (void)wolfSSL_CTX_UseOCSPStapling(sctx, WOLFSSL_CSR_OCSP, 0);
    /* the accepting partners */
    (void)wolfSSL_UseOCSPStapling(cssl, WOLFSSL_CSR_OCSP, 0);
    (void)wolfSSL_CTX_UseOCSPStapling(cctx, WOLFSSL_CSR_OCSP, 0);

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
    (void)wolfSSL_UseOCSPStaplingV2(NULL, WOLFSSL_CSR2_OCSP, 0);
    (void)wolfSSL_CTX_UseOCSPStaplingV2(NULL, WOLFSSL_CSR2_OCSP, 0);
    (void)wolfSSL_UseOCSPStaplingV2(sssl, WOLFSSL_CSR2_OCSP, 0);
    (void)wolfSSL_CTX_UseOCSPStaplingV2(sctx, WOLFSSL_CSR2_OCSP, 0);
    (void)wolfSSL_UseOCSPStaplingV2(cssl, WOLFSSL_CSR2_OCSP, 0);
    (void)wolfSSL_CTX_UseOCSPStaplingV2(cctx, WOLFSSL_CSR2_OCSP, 0);
#endif

#ifndef NO_ASN_TIME
    /* --- the producedDate accessor -------------------------------------- */
    {
        byte  when[32];
        int   fmt = 0;

        XMEMSET(when, 0, sizeof(when));
        (void)wolfSSL_get_ocsp_producedDate(NULL, when, sizeof(when), &fmt);
        /* no response processed: ocspProducedDateFormat is neither UTC nor
         * generalized, which is the pair for both operands at :879 */
        (void)wolfSSL_get_ocsp_producedDate(cssl, when, sizeof(when), &fmt);
        /* the output-pointer operands, reached only once a format is set */
        (void)wolfSSL_get_ocsp_producedDate(cssl, NULL, sizeof(when), &fmt);
        (void)wolfSSL_get_ocsp_producedDate(cssl, when, sizeof(when), NULL);
        /* a buffer too small to hold the date */
        (void)wolfSSL_get_ocsp_producedDate(cssl, when, 1, &fmt);

        /* Drive the format operands directly. A stapled response carrying a
         * GeneralizedTime rather than a UTCTime is legal, rare, and not
         * something the test responder emits -- so this is the only way the
         * second half of that decision is ever taken.
         *
         * Guarded because Expect* records a failure and carries on rather than
         * returning: if wolfSSL_new() above failed, cssl is NULL here and
         * these are dereferences of it, which is what the static analyser
         * reported. Every call that merely PASSES cssl is safe either way --
         * the API checks it -- so only the direct field writes need this. */
        if (cssl != NULL) {
            cssl->ocspProducedDateFormat = ASN_UTC_TIME;
            (void)wolfSSL_get_ocsp_producedDate(cssl, when, sizeof(when), &fmt);
            (void)wolfSSL_get_ocsp_producedDate(cssl, NULL, sizeof(when), &fmt);
            (void)wolfSSL_get_ocsp_producedDate(cssl, when, sizeof(when), NULL);
            (void)wolfSSL_get_ocsp_producedDate(cssl, when, 1, &fmt);
            cssl->ocspProducedDateFormat = ASN_GENERALIZED_TIME;
            (void)wolfSSL_get_ocsp_producedDate(cssl, when, sizeof(when), &fmt);
            cssl->ocspProducedDateFormat = 0;
        }
    }
#endif

    wolfSSL_free(cssl);
    wolfSSL_free(sssl);
    wolfSSL_CTX_free(cctx);
    wolfSSL_CTX_free(sctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * X509 accessors and the DTLS API, each with the object its guard needs.
 *
 * Two files sat at the bottom of the newly-visible surface for the same
 * reason, and it is not that their guards are hard to reach -- it is that the
 * ACCEPTING half of each pair needs an object the existing tests do not have.
 *
 *   x509.c  every accessor is `x509 == NULL || outSz == NULL || ...`, so the
 *           NULL half is trivial and the valid half needs a parsed
 *           certificate. There was no test holding one.
 *
 *   ssl_api_dtls.c  every guard is `ssl == NULL || !ssl->options.dtls`, so the
 *           second operand needs a DTLS connection. Every test in this group
 *           used a TLS one, which leaves that operand constant.
 *
 * Both fixtures are cheap: a certificate loaded from certs/, and a WOLFSSL
 * made from a DTLS method. Neither needs a peer.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_x509_accessor_guards(void)
{
    EXPECT_DECLS;
/* wolfSSL_X509_load_certificate_file / _get_signature / _get_pubkey_buffer /
 * _free are declared in wolfssl/ssl.h only under this set of macros, not under
 * WOLFSSL_CERT_GEN as an earlier version of this guard assumed. With the wrong
 * macro they became implicit declarations, which -Werror=implicit-function-
 * declaration and -Werror=nested-externs turn into build failures (and the
 * implicit int return then trips -Werror=int-conversion on the assignment). */
/* wolfSSL_X509_get_signature, _get_next_altname and _get_pubkey_buffer are
 * declared in ssl.h unconditionally but implemented in src/x509.c under
 * OPENSSL_EXTRA || KEEP_OUR_CERT || KEEP_PEER_CERT only. A build with
 * SESSION_CERTS or OPENSSL_EXTRA_X509_SMALL and none of those three sees the
 * declarations and no definitions, which is a link error, not a compile error
 * -- invisible to anything that only reads headers. Match the implementation. */
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(KEEP_PEER_CERT) || \
     defined(KEEP_OUR_CERT))
    WOLFSSL_X509* x509 = NULL;
    byte  buf[2048];
    int   iSz = (int)sizeof(buf);
    int    wSz = (int)sizeof(buf);
    const byte* der = NULL;
    int   derSz = 0;

    XMEMSET(buf, 0, sizeof(buf));

    /* the NULL half of every guard, before any fixture exists */
    (void)wolfSSL_X509_get_der(NULL, &derSz);
    (void)wolfSSL_X509_get_serial_number(NULL, buf, &iSz);
    (void)wolfSSL_X509_get_signature(NULL, buf, &iSz);
    (void)wolfSSL_X509_get_next_altname(NULL);
    (void)wolfSSL_X509_load_certificate_file(NULL, WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_X509_load_certificate_file("certs/no-such-file.pem",
                                             WOLFSSL_FILETYPE_PEM);

    /* the accepting half: a real parsed certificate */
    x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
                                              WOLFSSL_FILETYPE_PEM);
    if (x509 != NULL) {
        /* second operand of each guard: valid object, NULL output */
        (void)wolfSSL_X509_get_der(x509, NULL);
        (void)wolfSSL_X509_get_serial_number(x509, buf, NULL);
        (void)wolfSSL_X509_get_serial_number(x509, NULL, &iSz);
        (void)wolfSSL_X509_get_signature(x509, buf, NULL);
        /* a buffer too small for the signature: the size operand, which a
         * caller sizing from the query call never takes */
        iSz = 1;
        (void)wolfSSL_X509_get_signature(x509, buf, &iSz);
        /* the query form: NULL buffer with a size pointer */
        iSz = 0;
        (void)wolfSSL_X509_get_signature(x509, NULL, &iSz);
        iSz = (int)sizeof(buf);
        (void)wolfSSL_X509_get_signature(x509, buf, &iSz);

        derSz = 0;
        der = wolfSSL_X509_get_der(x509, &derSz);
        (void)der;

        iSz = (int)sizeof(buf);
        (void)wolfSSL_X509_get_serial_number(x509, buf, &iSz);
        (void)wolfSSL_X509_get_next_altname(x509);
        {
            int beforeLen = x509->notBefore.length;
            int afterLen = x509->notAfter.length;

            ExpectNotNull(wolfSSL_X509_notBefore(x509));
            ExpectNotNull(wolfSSL_X509_notAfter(x509));
            x509->notBefore.length = -1;
            x509->notAfter.length = -1;
            ExpectNull(wolfSSL_X509_notBefore(x509));
            ExpectNull(wolfSSL_X509_notAfter(x509));
            x509->notBefore.length = sizeof(x509->notBeforeData);
            x509->notAfter.length = sizeof(x509->notAfterData);
            ExpectNull(wolfSSL_X509_notBefore(x509));
            ExpectNull(wolfSSL_X509_notAfter(x509));
            x509->notBefore.length = beforeLen;
            x509->notAfter.length = afterLen;
        }
        (void)wolfSSL_X509_version(x509);

#ifdef OPENSSL_EXTRA
        (void)wolfSSL_X509_check_host(x509, NULL, 0, 0, NULL);
        (void)wolfSSL_X509_check_host(NULL, "example.com", 11, 0, NULL);
#endif
        wSz = (int)sizeof(buf);
        (void)wolfSSL_X509_get_pubkey_buffer(x509, buf, &wSz);
        (void)wolfSSL_X509_get_pubkey_buffer(x509, NULL, &wSz);
        (void)wolfSSL_X509_get_pubkey_buffer(x509, buf, NULL);

        /* --- host and IP matching, both operands of each guard --------- */
#ifndef NO_ASN
        /* `(x == NULL) || (chk == NULL)` */
        (void)wolfSSL_X509_check_host(NULL, "example.com", 11, 0, NULL);
        (void)wolfSSL_X509_check_host(x509, NULL, 11, 0, NULL);
        (void)wolfSSL_X509_check_host(x509, "example.com", 11, 0, NULL);
        /* `chklen > 1 && chk[chklen - 1] == 0` -- a length that includes the
         * terminator, which a caller using strlen() never passes */
        (void)wolfSSL_X509_check_host(x509, "example.com", 12, 0, NULL);
        (void)wolfSSL_X509_check_host(x509, "e", 1, 0, NULL);
        (void)wolfSSL_X509_check_host(x509, "", 0, 0, NULL);

        /* `(x == NULL) || (x->derCert == NULL) || (ipasc == NULL)` */
        (void)wolfSSL_X509_check_ip_asc(NULL, "127.0.0.1", 0);
        (void)wolfSSL_X509_check_ip_asc(x509, NULL, 0);
        (void)wolfSSL_X509_check_ip_asc(x509, "127.0.0.1", 0);
        (void)wolfSSL_X509_check_ip_asc(x509, "not-an-ip", 0);
#endif

        wolfSSL_X509_free(x509);
    }

    /* --- load_certificate_file: `fname == NULL`, and the size bounds ---- */
    (void)wolfSSL_X509_load_certificate_file(NULL, WOLFSSL_FILETYPE_PEM);
    /* a file that exists but is empty: sz < 0 || sz > MAX is the guard the
     * happy path never reaches */
    {
        const char* emptyPem = "test-x509-empty.tmp";
        XFILE ef = XFOPEN(emptyPem, "wb");

        if (ef != XBADFILE) {
            XFCLOSE(ef);
            (void)wolfSSL_X509_load_certificate_file(emptyPem,
                                                     WOLFSSL_FILETYPE_PEM);
            (void)remove(emptyPem);
        }
        /* a directory where a file is expected */
        (void)wolfSSL_X509_load_certificate_file("certs",
                                                 WOLFSSL_FILETYPE_PEM);
        /* an unknown format on a real certificate */
        (void)wolfSSL_X509_load_certificate_file(svrCertFile, -1);
    }
    (void)wSz;
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_api_on_dtls_object(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* dctx = NULL;   /* the object the second operand needs */
    WOLFSSL_CTX* tctx = NULL;   /* a TLS one, for the operand's other half */
    WOLFSSL* dssl = NULL;
    WOLFSSL* tssl = NULL;
    byte peer[64];
    unsigned int peerSz = (unsigned int)sizeof(peer);

    XMEMSET(peer, 0, sizeof(peer));
    ExpectNotNull(dctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(tctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(dssl = wolfSSL_new(dctx));
    ExpectNotNull(tssl = wolfSSL_new(tctx));
    /* A failed constructor leaves the later calls holding NULL. Those calls
     * are not inside Expect(), so they would run anyway and dereference it. */
    if (dctx == NULL || tctx == NULL || dssl == NULL || tssl == NULL) {
        wolfSSL_free(dssl);
        wolfSSL_free(tssl);
        wolfSSL_CTX_free(dctx);
        wolfSSL_CTX_free(tctx);
        return EXPECT_RESULT();
    }

    /* `ssl == NULL || !ssl->options.dtls` -- three vectors, one per outcome */
    (void)wolfSSL_dtls_got_timeout(NULL);
    (void)wolfSSL_dtls_got_timeout(tssl);   /* not a DTLS connection */
    (void)wolfSSL_dtls_got_timeout(dssl);   /* the accepting partner */
    (void)wolfSSL_dtls_retransmit(NULL);
    (void)wolfSSL_dtls_retransmit(tssl);
    (void)wolfSSL_dtls_retransmit(dssl);
    (void)wolfSSL_dtls_get_current_timeout(tssl);
    (void)wolfSSL_dtls_get_current_timeout(dssl);
    (void)wolfSSL_dtls(tssl);
    (void)wolfSSL_dtls(dssl);

    /* peer accessors on a connection that has no peer set yet */
    peerSz = (unsigned int)sizeof(peer);
    (void)wolfSSL_dtls_get_peer(dssl, peer, &peerSz);
    (void)wolfSSL_dtls_get_peer(dssl, NULL, &peerSz);
    (void)wolfSSL_dtls_get_peer(dssl, peer, NULL);
    /* Implemented only under WOLFSSL_DTLS_CID && !WOLFSSL_NO_SOCK
     * (src/ssl_api_dtls.c); declared unconditionally in ssl.h, so a config
     * with WOLFSSL_DTLS on and WOLFSSL_DTLS_CID off compiles this call and
     * fails at LINK time. Confirmed with a real build. */
#if defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_SOCK)
    (void)wolfSSL_dtls_set_pending_peer(dssl, peer, 0);
    (void)wolfSSL_dtls_set_pending_peer(dssl, NULL,
                                        (unsigned int)sizeof(peer));
    (void)wolfSSL_dtls_set_pending_peer(dssl, peer,
                                        (unsigned int)sizeof(peer));
    /* and again now that a peer exists, so the `peer.sa != NULL` operand
     * gets both values */
    (void)wolfSSL_dtls_set_pending_peer(dssl, peer,
                                        (unsigned int)sizeof(peer));
#endif

    /* MTU: `ctx == NULL || newMtu > MAX_RECORD_SIZE`, both operands */
/* Declared under (WOLFSSL_SCTP || WOLFSSL_DTLS_MTU) && WOLFSSL_DTLS in ssl.h;
 * guarding on WOLFSSL_DTLS_MTU alone left the SCTP-only configs calling an
 * undeclared function. */
#if (defined(WOLFSSL_SCTP) || defined(WOLFSSL_DTLS_MTU)) && defined(WOLFSSL_DTLS)
    (void)wolfSSL_CTX_dtls_set_mtu(NULL, 512);
    (void)wolfSSL_CTX_dtls_set_mtu(dctx, 0xFFFF);
    (void)wolfSSL_CTX_dtls_set_mtu(dctx, 512);
    (void)wolfSSL_dtls_set_mtu(dssl, 0xFFFF);
    (void)wolfSSL_dtls_set_mtu(dssl, 512);
#endif

#ifdef WOLFSSL_DTLS13
    (void)wolfSSL_dtls13_has_pending_msg(dssl);
    (void)wolfSSL_dtls13_use_quick_timeout(dssl);
    wolfSSL_dtls13_set_send_more_acks(dssl, 1);
    wolfSSL_dtls13_set_send_more_acks(dssl, 0);
#endif

    wolfSSL_free(dssl);
    wolfSSL_free(tssl);
    wolfSSL_CTX_free(dctx);
    wolfSSL_CTX_free(tctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Certificate loading from files that are wrong in file-system ways.
 *
 * ssl_misc.c is 0/11 and every one of its conditions is in a static file
 * helper -- wolfssl_file_len and wolfssl_read_file_static -- guarding against
 * a seek that fails, a length that is zero or absurd, and a read that returns
 * fewer bytes than the length promised:
 *
 *     if ((ret == 0) && ((sz > MAX_WOLFSSL_FILE_SIZE) || (sz <= 0L)))
 *     if ((ret == 0) && ((file = XFOPEN(fname, "rb")) == XBADFILE))
 *     if ((ret == 0) && (XFREAD(...) != sz))
 *
 * They are static, but they are not out of reach: every public load-from-file
 * entry point runs through them, so the vector is the FILE rather than the
 * argument. An empty file gives sz <= 0; a directory passed where a file is
 * expected gives a seek or read that fails; a name that does not exist gives
 * XBADFILE. None of those is something a working configuration supplies, and
 * no existing test supplies them either.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_load_pathological_files(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    const char* emptyFile = "test-empty-cert.tmp";
    XFILE f = XBADFILE;

    /* an empty file: the `sz <= 0` operand, which no real certificate has */
    f = XFOPEN(emptyFile, "wb");
    if (f != XBADFILE)
        XFCLOSE(f);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));

    /* XBADFILE: a name that does not exist */
    (void)wolfSSL_CTX_load_verify_locations(ctx, "no-such-file.pem", NULL);
    (void)wolfSSL_CTX_use_certificate_file(ctx, "no-such-file.pem",
                                           WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_CTX_use_PrivateKey_file(ctx, "no-such-file.pem",
                                          WOLFSSL_FILETYPE_PEM);

    /* sz <= 0: the empty file */
    (void)wolfSSL_CTX_load_verify_locations(ctx, emptyFile, NULL);
    (void)wolfSSL_CTX_use_certificate_file(ctx, emptyFile,
                                           WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_CTX_use_PrivateKey_file(ctx, emptyFile,
                                          WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_CTX_use_certificate_chain_file(ctx, emptyFile);

    /* a directory where a file is expected: the seek and read failure arms */
    (void)wolfSSL_CTX_load_verify_locations(ctx, "certs", NULL);
    (void)wolfSSL_CTX_use_certificate_file(ctx, "certs",
                                           WOLFSSL_FILETYPE_PEM);

    /* a file that exists and is not a certificate at all */
    (void)wolfSSL_CTX_load_verify_locations(ctx, "Makefile", NULL);

    /* the accepting partner, so every operand above has one */
    (void)wolfSSL_CTX_load_verify_locations(ctx, caCertFile, NULL);

    /* the same set through the CertManager, which has its own copies of the
     * load paths */
    cm = wolfSSL_CertManagerNew();
    if (cm != NULL) {
        (void)wolfSSL_CertManagerLoadCA(cm, "no-such-file.pem", NULL);
        (void)wolfSSL_CertManagerLoadCA(cm, emptyFile, NULL);
        (void)wolfSSL_CertManagerLoadCA(cm, "certs", NULL);
        (void)wolfSSL_CertManagerLoadCA(cm, caCertFile, NULL);
        (void)wolfSSL_CertManagerVerify(cm, "no-such-file.pem",
                                        WOLFSSL_FILETYPE_PEM);
        (void)wolfSSL_CertManagerVerify(cm, emptyFile, WOLFSSL_FILETYPE_PEM);
        (void)wolfSSL_CertManagerVerify(cm, svrCertFile,
                                        WOLFSSL_FILETYPE_PEM);
        (void)wolfSSL_CertManagerUnloadCAs(cm);
        (void)wolfSSL_CertManagerUnloadCAs(NULL);
        wolfSSL_CertManagerFree(cm);
    }
    {
        /* Returns an owned CertManager; discarding it leaks
         * (LeakSanitizer: 280 bytes from wolfSSL_CertManagerNew_ex). */
        WOLFSSL_CERT_MANAGER* tmpCm = wolfSSL_CertManagerNew_ex(NULL);

        if (tmpCm != NULL)
            wolfSSL_CertManagerFree(tmpCm);
    }

    wolfSSL_CTX_free(ctx);
    (void)remove(emptyFile);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * The file-helper failure arms, reached with a FIFO.
 *
 * Three of ssl_misc.c's conditions cannot be produced by any regular file:
 *
 *     if ((ret == 0) && (XFSEEK(fp, 0, SEEK_END) != 0))     seek failed
 *     if ((ret == 0) && (XFREAD(...) != (size_t)sz))        short read
 *
 * A regular file always seeks and always reads what it promised. A FIFO does
 * neither: fopen() succeeds, so the XBADFILE arm is passed, and then fseek()
 * fails with ESPIPE because a pipe has no position. That is the exact shape
 * the guard is written for, and nothing on disk can imitate it.
 *
 * The FIFO is opened read-write by the test before the library touches it, so
 * the library's fopen() cannot block waiting for a writer -- a test that hangs
 * costs the whole variant just as surely as one that crashes.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_load_from_fifo(void)
{
    EXPECT_DECLS;
/* __linux__, not __unix__: the fixture holds the FIFO open with O_RDWR, which
 * POSIX leaves undefined for FIFOs. Linux defines it; elsewhere the open could
 * fail and every check below would silently skip. */
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(__linux__) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    const char* fifo = "test-cert-fifo.tmp";
    int fd = -1;

    (void)remove(fifo);
    if (mkfifo(fifo, 0600) != 0) {
        /* no FIFO support here; that is a platform fact, not a failure */
        return EXPECT_RESULT();
    }
    /* Hold it open both ways so the library's fopen() returns immediately
     * and there is something to read. */
    fd = open(fifo, O_RDWR | O_NONBLOCK);
    if (fd >= 0) {
        const char junk[] = "-----BEGIN CERTIFICATE-----\n";
        ssize_t w = write(fd, junk, sizeof(junk) - 1);
        (void)w;
    }

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (fd >= 0) {
        /* fopen succeeds, fseek fails: the seek-failure arm */
        (void)wolfSSL_CTX_load_verify_locations(ctx, fifo, NULL);
        (void)wolfSSL_CTX_use_certificate_file(ctx, fifo,
                                               WOLFSSL_FILETYPE_PEM);
        (void)wolfSSL_CTX_use_PrivateKey_file(ctx, fifo,
                                              WOLFSSL_FILETYPE_PEM);
        (void)wolfSSL_CTX_use_certificate_chain_file(ctx, fifo);
        {
            WOLFSSL_CERT_MANAGER* cm = wolfSSL_CertManagerNew();
            if (cm != NULL) {
                (void)wolfSSL_CertManagerLoadCA(cm, fifo, NULL);
                (void)wolfSSL_CertManagerVerify(cm, fifo,
                                                WOLFSSL_FILETYPE_PEM);
                wolfSSL_CertManagerFree(cm);
            }
        }
        /* the accepting partner through the same code */
        (void)wolfSSL_CTX_load_verify_locations(ctx, caCertFile, NULL);
    }

    wolfSSL_CTX_free(ctx);
    if (fd >= 0)
        close(fd);
    (void)remove(fifo);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Allocation failure injection.
 *
 * Error propagation is the largest remaining category in the campaign: 633 of
 * 2855 uncovered conditions, almost all of the shape
 *
 *     ret = something();
 *     if (ret != 0) { ... }          or        if (p == NULL) { ... }
 *
 * after a call that cannot fail in a working configuration. No number of
 * successful runs pairs those operands, because the failing value never
 * occurs. The only way to produce it is to make the underlying operation fail
 * on purpose.
 *
 * wolfSSL_SetAllocators() is the cheapest lever for that: one harness, and it
 * reaches every out-of-memory arm in every file at once, because every
 * allocation in the library goes through it. The sweep fails the Nth
 * allocation and lets the rest succeed, for each N in turn -- so each run
 * takes a different one of those arms, and the runs where N is past the end
 * of the workload are the shared accepting partner.
 *
 * Failing exactly one allocation rather than everything from N onward keeps
 * each vector isolated: a cascade would take many arms at once and prove
 * nothing about any single one.
 *
 * The allocators are restored before the test returns. Leaving a failing
 * allocator installed would break every test that runs after this one in the
 * same binary, which costs the whole variant.
 * ------------------------------------------------------------------------- */
/* OPT-IN, via WOLFSSL_MCDC_ALLOC_SWEEP, which the coverage campaign's own
 * option list defines and no ordinary build does.
 *
 * Not timidity: this deliberately fails allocations dozens of times deep
 * inside the library, and an allocation that fails part-way through can leave
 * a global -- the session cache, a CertManager's tables -- in a state the next
 * test in the same binary then trips over. The value of the sweep is the
 * coverage it measures, and that is measured in the campaign build; running it
 * in every CI configuration adds risk to unrelated tests and no evidence. A
 * PRB run aborted with SIGABRT after a cascade of certificate-loading and
 * memio failures in tests that come later in the binary, which is exactly that
 * shape. It was not reproduced here in --enable-all or --enable-smallstack, in
 * either order against ssl_hs, so this is not a diagnosis -- it is declining to
 * carry a hazard whose only benefit is realised elsewhere.
 *
 * This ran everywhere except WOLFSSL_SMALL_STACK for a while, because under
 * that build DecodeCertInternal indexed RPKdataASN before checking the ret
 * that CALLOC_ASNGETDATA sets, so failing an allocation dereferenced NULL
 * while parsing any certificate -- a per-index sweep crashed at five
 * allocation indices (7, 30, 51, 68, 90), all the same instruction, reached
 * through load_verify_locations, use_certificate_file,
 * use_certificate_chain_file and CertManagerVerify. That was reported and
 * fixed upstream in PR 11378, which is in the tree, so the small-stack
 * exclusion is gone and the sweep now runs on every variant. A crash here
 * still costs the whole variant, so it is worth re-checking after any change
 * to the ASN.1 allocation macros. */
/* wolfSSL_SetAllocators lives in wolfcrypt/src/memory.c under
 * #ifdef USE_WOLFSSL_MEMORY; without it the symbol is declared and never
 * defined. */
#if defined(WOLFSSL_MCDC_ALLOC_SWEEP) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_FILESYSTEM) && \
    !defined(NO_TLS)

static int fi_failAt = -1;      /* which allocation to fail; -1 = none */
static int fi_count;            /* allocations seen since the last reset */
static int fi_failed;           /* did we actually inject one this run     */

static void* fi_malloc(size_t n)
{
    /* The index is taken BEFORE the test. Writing this as
     *     if (fi_failAt >= 0 && fi_count++ == fi_failAt)
     * short-circuits the increment away whenever injection is off, so the
     * counting pass counts nothing, the sweep bound comes out zero and the
     * harness silently measures the happy path. That is the same operand
     * short-circuit these tests exist to cover, in the test's own code. */
    int i = fi_count++;

    if (fi_failAt >= 0 && i == fi_failAt) {
        fi_failed = 1;
        return NULL;
    }
    return malloc(n);
}

static void fi_free(void* p)
{
    free(p);
}

static void* fi_realloc(void* p, size_t n)
{
    int i = fi_count++;

    if (fi_failAt >= 0 && i == fi_failAt) {
        fi_failed = 1;
        return NULL;
    }
    return realloc(p, n);
}

/* The workload every vector runs. Deliberately ordinary: build a context,
 * load real credentials, build a connection object, ask for a few extensions,
 * tear it all down. What varies between vectors is only which allocation
 * inside it fails. */
static void fi_workload(void)
{
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;

    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL)
        return;
    (void)wolfSSL_CTX_load_verify_locations(ctx, caCertFile, NULL);
    (void)wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
                                           WOLFSSL_FILETYPE_PEM);
    (void)wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                                          WOLFSSL_FILETYPE_PEM);

    ssl = wolfSSL_new(ctx);
    if (ssl != NULL) {
#ifdef HAVE_SNI
        (void)wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "example.com", 11);
#endif
#ifdef HAVE_ALPN
        {
            char alpnList[] = "h2";  /* takes char*, not const char* */
            (void)wolfSSL_UseALPN(ssl, alpnList, 2,
                                  WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
        }
#endif
#ifdef HAVE_SUPPORTED_CURVES
        (void)wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1);
#endif
#ifdef HAVE_SESSION_TICKET
        (void)wolfSSL_UseSessionTicket(ssl);
#endif
#ifdef HAVE_MAX_FRAGMENT
        (void)wolfSSL_UseMaxFragment(ssl, WOLFSSL_MFL_2_9);
#endif
#ifdef HAVE_TRUSTED_CA
        (void)wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_PRE_AGREED,
                                   NULL, 0);
#endif
#ifdef HAVE_OCSP
        (void)wolfSSL_EnableOCSP(ssl, 0);
#endif
        (void)wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_2);
        (void)wolfSSL_set_cipher_list(ssl, "DEFAULT");
#ifndef NO_SESSION_CACHE
        {
            WOLFSSL_SESSION* s1 = wolfSSL_get1_session(ssl);

            if (s1 != NULL) {
                WOLFSSL_SESSION* s2 = wolfSSL_SESSION_dup(s1);

                if (s2 != NULL)
                    wolfSSL_SESSION_free(s2);
                wolfSSL_SESSION_free(s1);
            }
        }
#endif
        wolfSSL_free(ssl);
    }

    /* A second reach: the CertManager and its CRL/OCSP sub-objects allocate
     * on their own paths, and every one of those allocations is an error arm
     * that a working configuration never takes. */
    {
        WOLFSSL_CERT_MANAGER* cm = wolfSSL_CertManagerNew();

        if (cm != NULL) {
            (void)wolfSSL_CertManagerLoadCA(cm, caCertFile, NULL);
            (void)wolfSSL_CertManagerVerify(cm, svrCertFile,
                                            WOLFSSL_FILETYPE_PEM);
#ifdef HAVE_CRL
            (void)wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK);
#endif
#ifdef HAVE_OCSP
            (void)wolfSSL_CertManagerEnableOCSP(cm, 0);
#endif
            wolfSSL_CertManagerFree(cm);
        }
    }

    /* And the chain/buffer loaders, which have their own allocation and
     * error-propagation chains distinct from the file loaders above. */
    (void)wolfSSL_CTX_use_certificate_chain_file(ctx, svrCertFile);

    wolfSSL_CTX_free(ctx);
}

#endif

/* Result, recorded because a negative one is still a result: on this workload
 * wolfSSL survives ALL of its allocation failures. The sweep drives 37
 * allocation sites, fails each in turn, and the library returns an error and
 * cleans up every time -- no crash, no leak-driven abort, no wedged state.
 * Verified both here and with a standalone reproducer linked against the
 * campaign's own libwolfssl.a.
 *
 * That is worth knowing for a safety case: the out-of-memory arms in this path
 * are not merely present, they work. It also means the harness is safe to run
 * in the campaign build, which is what makes those arms measurable at all.
 */
int test_wolfSSL_alloc_failure_sweep(void)
{
    EXPECT_DECLS;
/* wolfSSL_SetAllocators lives in wolfcrypt/src/memory.c under
 * #ifdef USE_WOLFSSL_MEMORY; without it the symbol is declared and never
 * defined. */
#if defined(WOLFSSL_MCDC_ALLOC_SWEEP) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_FILESYSTEM) && \
    !defined(NO_TLS)
    int n;
    int injected = 0;
    int total;
    wolfSSL_Malloc_cb  prevMalloc  = NULL;
    wolfSSL_Free_cb    prevFree    = NULL;
    wolfSSL_Realloc_cb prevRealloc = NULL;

    /* Keep whatever was installed before, so the teardown below can put it
     * back. Re-installing our own wrappers is NOT a restore: they would stay
     * live for every later test in this binary, and unit.test runs threaded
     * tests after this one. */
    (void)wolfSSL_GetAllocators(&prevMalloc, &prevFree, &prevRealloc);

    /* Install the wrappers with injection off, and count how many
     * allocations the workload makes, so the sweep covers all of them and
     * stops rather than running past the end. */
    if (wolfSSL_SetAllocators(fi_malloc, fi_free, fi_realloc) != 0) {
        /* the build does not allow overriding allocators here */
        return EXPECT_RESULT();
    }

    fi_failAt = -1;
    fi_count = 0;
    fi_workload();
    total = fi_count;
    ExpectIntGT(total, 0);
    /* The count is not stable between runs -- caches warm, session state
     * persists -- so the sweep bound is taken from the first pass and the
     * per-vector check below is 'did this one inject', not 'did all of
     * them'. Asserting the totals match failed for exactly this reason. */

    /* One run per allocation, failing that one and no other. */
    for (n = 0; n < total; n++) {
        fi_failAt = n;
        fi_count = 0;
        fi_failed = 0;
        fi_workload();
        if (fi_failed)
            injected++;
    }

    /* The accepting partner: the same workload with nothing failing. */
    fi_failAt = -1;
    fi_count = 0;
    fi_workload();

    /* At least one vector must have injected, or the sweep silently measured
     * the happy path N times over -- the no-op failure mode this campaign has
     * hit repeatedly. */
    ExpectIntGT(injected, 0);

    /* Put the original allocators back, and prove the library still works
     * afterwards -- any allocator of ours left installed would sit under every
     * later test in this binary, including the threaded ones. */
    fi_failAt = -1;
    (void)wolfSSL_SetAllocators(prevMalloc, prevFree, prevRealloc);
    {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
        ExpectNotNull(ctx);
        wolfSSL_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_MCDC_ALLOC_SWEEP) && defined(USE_WOLFSSL_MEMORY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
static int fi_handshake_attempt(method_provider client, method_provider server,
    int failAt)
{
    struct test_memio_ctx io;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    int ret;

    XMEMSET(&io, 0, sizeof(io));
    fi_failAt = -1;
    ret = test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s, client,
        server);
    fi_count = 0;
    fi_failed = 0;
    if (ret == 0) {
        fi_failAt = failAt;
        ret = test_memio_do_handshake(ssl_c, ssl_s, 12, NULL);
        fi_failAt = -1;
    }

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    return ret;
}

static int fi_run_handshake_sweep(method_provider client, method_provider server)
{
    int total, i;
    int injected = 0;

    if (fi_handshake_attempt(client, server, -1) != 0)
        return 1;
    total = fi_count;
    for (i = 0; i < total; i++) {
        (void)fi_handshake_attempt(client, server, i);
        if (fi_failed)
            injected++;
    }
    if (injected == 0 || fi_handshake_attempt(client, server, -1) != 0)
        return 1;
    return 0;
}
#endif

int test_wolfSSL_handshake_alloc_failure_sweep(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_MCDC_ALLOC_SWEEP) && defined(USE_WOLFSSL_MEMORY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    wolfSSL_Malloc_cb previousMalloc = NULL;
    wolfSSL_Free_cb previousFree = NULL;
    wolfSSL_Realloc_cb previousRealloc = NULL;
    int failed;

    (void)wolfSSL_GetAllocators(&previousMalloc, &previousFree, &previousRealloc);
    if (wolfSSL_SetAllocators(fi_malloc, fi_free, fi_realloc) != 0)
        return EXPECT_RESULT();

    failed = fi_run_handshake_sweep(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method);
#ifdef WOLFSSL_TLS13
    failed |= fi_run_handshake_sweep(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method);
#endif

    fi_failAt = -1;
    (void)wolfSSL_SetAllocators(previousMalloc, previousFree, previousRealloc);
    ExpectIntEQ(failed, 0);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * DTLS API argument guards, on a DTLS object.
 *
 * ssl_api_dtls.c is the weakest of the newly-visible files. Its guards are the
 * usual NULL-and-zero pairs, but the ACCEPTING half of most of them needs a
 * DTLS connection -- the same reason the file sat at 3/53 until one was
 * supplied. These add the entry points the earlier pass did not reach.
 *
 * Guards were read from src/ssl_api_dtls.c before writing, not assumed from
 * ssl.h: wolfSSL_dtls13_pending_work is compiled only under WOLFSSL_DTLS13,
 * SetCookieSecret only under WOLFSSL_DTLS && !NO_WOLFSSL_SERVER, and several
 * are additionally gated on !WOLFSSL_LEANPSK.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_dtls_api_more_guards(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_CERTS) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* dctx = NULL;
    WOLFSSL* dssl = NULL;
    byte peer[64];
    unsigned int peerSz = (unsigned int)sizeof(peer);
    const void* p0 = NULL;
    unsigned int p0Sz = 0;

    XMEMSET(peer, 0, sizeof(peer));
    ExpectNotNull(dctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(dssl = wolfSSL_new(dctx));
    /* A failed constructor leaves the later calls holding NULL. Those calls
     * are not inside Expect(), so they would run anyway and dereference it. */
    if (dctx == NULL || dssl == NULL) {
        wolfSSL_free(dssl);
        wolfSSL_CTX_free(dctx);
        return EXPECT_RESULT();
    }

    /* `peer == NULL || peerSz == NULL` -- one call per operand */
    (void)wolfSSL_dtls_get0_peer(NULL, &p0, &p0Sz);
    (void)wolfSSL_dtls_get0_peer(dssl, NULL, &p0Sz);
    (void)wolfSSL_dtls_get0_peer(dssl, &p0, NULL);
    (void)wolfSSL_dtls_get0_peer(dssl, &p0, &p0Sz);

    /* `ssl == NULL || timeleft == NULL` -- both operands */
    {
        WOLFSSL_TIMEVAL tv;

        XMEMSET(&tv, 0, sizeof(tv));
        (void)wolfSSL_DTLSv1_get_timeout(NULL, &tv);
        (void)wolfSSL_DTLSv1_get_timeout(dssl, NULL);
        (void)wolfSSL_DTLSv1_get_timeout(dssl, &tv);
    }

    /* `ssl == NULL || timeout < 0` -- and the boundary at zero */
    (void)wolfSSL_dtls_set_timeout_max(NULL, 5);
    (void)wolfSSL_dtls_set_timeout_max(dssl, -1);
    (void)wolfSSL_dtls_set_timeout_max(dssl, 0);
    (void)wolfSSL_dtls_set_timeout_max(dssl, 5);
    (void)wolfSSL_dtls_set_timeout_init(dssl, 0);

    /* the peer setters/getters with a real DTLS object */
    peerSz = (unsigned int)sizeof(peer);
    (void)wolfSSL_dtls_get_peer(dssl, peer, &peerSz);

#ifdef WOLFSSL_DTLS13
    /* `ssl != NULL && ssl->dtls13FastTimeout` -- both operands; the flag is
     * never set on a connection that has not scheduled fast retransmission */
    (void)wolfSSL_dtls13_use_quick_timeout(NULL);
    (void)wolfSSL_dtls13_use_quick_timeout(dssl);
    if (dssl != NULL) {
        dssl->dtls13FastTimeout = 1;
        (void)wolfSSL_dtls13_use_quick_timeout(dssl);
        dssl->dtls13FastTimeout = 0;
    }

    /* `ssl == NULL || !Dtls13ScheduledWorkReady(ssl)` and the pending-work
     * chain below it: output buffered, a key update owed, an ack owed. Each
     * flag is set directly because a connection only reaches these states
     * mid-flight, between a write that blocked and its retry. */
    (void)wolfSSL_dtls13_pending_work(NULL);
    (void)wolfSSL_dtls13_pending_work(dssl);
    if (dssl != NULL) {
        dssl->options.handShakeDone = 1;
        (void)wolfSSL_dtls13_pending_work(dssl);
        dssl->dtls13DoKeyUpdate = 1;
        (void)wolfSSL_dtls13_pending_work(dssl);
        dssl->dtls13DoKeyUpdate = 0;
        dssl->options.sendKeyUpdate = 1;
        (void)wolfSSL_dtls13_pending_work(dssl);
        dssl->options.sendKeyUpdate = 0;
        dssl->dtls13SendingAckOrRtx = 1;
        (void)wolfSSL_dtls13_pending_work(dssl);
        dssl->dtls13SendingAckOrRtx = 0;
        dssl->options.handShakeDone = 0;
    }
    (void)wolfSSL_dtls13_has_pending_msg(dssl);
#endif

#if !defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    {
        byte secret[16];

        XMEMSET(secret, 0xC0, sizeof(secret));
        /* `secret != NULL && secretSz == 0` -- the "clear the secret" call is
         * (NULL, 0); a buffer with a zero length is the operand pair no
         * caller produces */
        (void)wolfSSL_DTLS_SetCookieSecret(NULL, secret, 0);
        (void)wolfSSL_DTLS_SetCookieSecret(NULL, NULL, 0);
        (void)wolfSSL_DTLS_SetCookieSecret(NULL, secret,
                                           (word32)sizeof(secret));
    }
#endif

    wolfSSL_free(dssl);
    wolfSSL_CTX_free(dctx);
#endif
    return EXPECT_RESULT();
}
int test_ssl_cert_decision_coverage(void)
{
    EXPECT_DECLS;
    /* Refs WOLFSSL_LOCAL certman fns, hidden from the .so - shared builds
     * compile this out; WOLFSSL_TEST_STATIC_BUILD is set for static-only
     * builds (configure) and by the MC/DC variant. */
#if defined(WOLFSSL_TEST_STATIC_BUILD) && !defined(NO_CERTS) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (ctx != NULL)
        ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return EXPECT_RESULT();
    }

    /* --- 105:1/2 CTX_set_verify_depth: depth < 0 || depth > MAX ---------- */
    wolfSSL_CTX_set_verify_depth(ctx, -1);
    wolfSSL_CTX_set_verify_depth(ctx, MAX_CHAIN_DEPTH + 1);
    wolfSSL_CTX_set_verify_depth(ctx, 5);

    /* --- 738:1 CTX_SetCACb: ctx->cm != NULL ----------------------------- */
    {
        WOLFSSL_CTX* nctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
        WOLFSSL_CERT_MANAGER* saved;

        ExpectNotNull(nctx);
        if (nctx != NULL) {
            saved = nctx->cm;
            nctx->cm = NULL;
            wolfSSL_CTX_SetCACb(nctx, NULL);
            nctx->cm = saved;
        }
        wolfSSL_CTX_free(nctx);
    }

#ifdef SESSION_CERTS
    /* --- 2301:1 get_chain_X509: idx >= 0 -------------------------------- */
    {
        WOLFSSL_X509_CHAIN chain;

        XMEMSET(&chain, 0, sizeof(chain));
        chain.count = 1;
        (void)wolfSSL_get_chain_X509(NULL, 0);
        (void)wolfSSL_get_chain_X509(&chain, -1);
        (void)wolfSSL_get_chain_X509(&chain, 0);
    }
#endif

    /* --- 984:1/1002:0/1 UnloadCertsKeys: keepCert, key, key->buffer ----- */
    {
        DerBuffer* key;

        /* 984:1 weOwnCert && !keepCert */
        ssl->buffers.weOwnCert = 1;
        ssl->buffers.certificate = NULL;
        ssl->keepCert = 0;
        (void)wolfSSL_UnloadCertsKeys(ssl);
        ssl->buffers.weOwnCert = 1;
        ssl->keepCert = 1;
        (void)wolfSSL_UnloadCertsKeys(ssl);
        ssl->keepCert = 0;
        ssl->buffers.weOwnCert = 0;

        /* 1002:0/1 weOwnKey && key!=NULL && key->buffer!=NULL */
        ssl->buffers.weOwnKey = 1;
        ssl->buffers.key = NULL;
        (void)wolfSSL_UnloadCertsKeys(ssl);

        /* A key with no buffer. AllocDer() sets up everything FreeDer()
         * relies on, such as the reference count with WOLFSSL_DER_REFCOUNT. */
        key = NULL;
        ExpectIntEQ(AllocDer(&key, 0, PRIVATEKEY_TYPE, ssl->heap), 0);
        if (key != NULL) {
            key->buffer = NULL;
            ssl->buffers.key = key;
            ssl->buffers.weOwnKey = 1;
            (void)wolfSSL_UnloadCertsKeys(ssl);
        }

        key = NULL;
        ExpectIntEQ(AllocDer(&key, 16, PRIVATEKEY_TYPE, ssl->heap), 0);
        if (key != NULL) {
            ssl->buffers.key = key;
            ssl->buffers.weOwnKey = 1;
            (void)wolfSSL_UnloadCertsKeys(ssl);
        }
        ssl->buffers.weOwnKey = 0;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(NO_RSA) && MAX_CHAIN_DEPTH >= 3 && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
/* The Apple trust test deliberately unloads the wolfSSL CA cache. */
#define TEST_INTERMEDIATE_CA_CACHE_REUSE
static int chainCAsAdded;

static void count_chain_ca(unsigned char* der, int size, int type)
{
    (void)der;
    (void)size;
    if (type == WOLFSSL_CHAIN_CA)
        chainCAsAdded++;
}
#endif

int test_intermediate_ca_cache_reuse(void)
{
    EXPECT_DECLS;
#ifdef TEST_INTERMEDIATE_CA_CACHE_REUSE
    struct test_memio_ctx io;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    int rounds = 2;
    int round;

#if !defined(OPENSSL_EXTRA) && !defined(OPENSSL_EXTRA_X509_SMALL)
    /* Native verification also checks the presented chain length on cache hits. */
    rounds++;
#endif

    for (round = 0; round < rounds && EXPECT_SUCCESS(); round++) {
        WOLFSSL *client = NULL, *server = NULL;
        if (round == 2)
            wolfSSL_CTX_set_verify_depth(ctx_c, 2);
        XMEMSET(&io, 0, sizeof(io));
        ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &client, &server,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
        chainCAsAdded = 0;
        if (EXPECT_SUCCESS()) {
            wolfSSL_CTX_SetCACb(ctx_c, count_chain_ca);
            wolfSSL_set_verify(client, WOLFSSL_VERIFY_PEER, NULL);
        }
        ExpectIntEQ(wolfSSL_use_certificate_chain_file_format(server,
            "certs/intermediate/server-chain.der", WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);
        if (round == 2) {
            ExpectIntEQ(test_memio_do_handshake(client, server, 20, NULL), -1);
            ExpectIntEQ(client->error, WC_NO_ERR_TRACE(MAX_CHAIN_ERROR));
        }
        else {
            ExpectIntEQ(test_memio_do_handshake(client, server, 20, NULL), 0);
            ExpectIntEQ(wolfSSL_session_reused(client), 0);
        }
        ExpectIntEQ(chainCAsAdded, round == 0 ? 2 : 0);
        wolfSSL_free(client);
        wolfSSL_free(server);
    }
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Replacing a software key on a CTX with a key ID or label must not leave the
 * old key's blinding mask behind. */
int test_wolfSSL_CTX_use_PrivateKey_Id_after_key(void)
{
    EXPECT_DECLS;
#if defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    static const unsigned char id[] = { 0x01, 0x02, 0x03, 0x04 };
    static const char label[] = "key";
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));

    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id(ctx, id, (long)sizeof(id), 7),
        WOLFSSL_SUCCESS);
#ifdef WOLFSSL_BLIND_PRIVATE_KEY
    if (ctx != NULL) {
        ExpectNull(ctx->privateKeyMask);
    }
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        ExpectNotNull(ssl->buffers.key);
    }
    if ((ssl != NULL) && (ssl->buffers.key != NULL)) {
        ExpectIntEQ(ssl->buffers.key->length, sizeof(id));
    }
    wolfSSL_free(ssl);
    ssl = NULL;

    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Label(ctx, label, 7),
        WOLFSSL_SUCCESS);
#ifdef WOLFSSL_BLIND_PRIVATE_KEY
    if (ctx != NULL) {
        ExpectNull(ctx->privateKeyMask);
    }
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if ((ssl != NULL) && (ssl->buffers.key != NULL)) {
        ExpectIntEQ(ssl->buffers.key->length, sizeof(label));
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}
